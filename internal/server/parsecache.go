package server

import (
	"fmt"
	"log"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"rampart/internal/audit"
	"rampart/internal/fwanalysis"
	"rampart/internal/model"
	"rampart/internal/project"
)

// parseCache memoizes the parse result per firewall and invalidates on
// upload/delete/rename. Parsing is cheap (ms), so an in-memory cache is
// enough; the uploaded files on disk are the source of truth.
//
// Concurrency: requests for the same firewall share one in-flight parse
// (otherwise N concurrent requests parse N times), and every invalidate bumps
// a per-firewall generation. A parse only stores its result when the
// generation did not change while it ran: a parse that raced with an
// upload/delete (and may have read a half-replaced file) must never populate
// the cache after the invalidation, and a request made after the invalidation
// never joins a parse that started before it.
type parseCache struct {
	mu       sync.Mutex
	m        map[string]*parseResult
	gen      map[string]uint64
	inflight map[string]*parseCall
	order    []string // cached ids, oldest first (eviction order)

	afterParse func() // test seam: runs at the end of every real parse
}

type parseCall struct {
	gen  uint64
	done chan struct{}
	res  *parseResult
}

type parseResult struct {
	top *model.TopLevel
	ctx *fwanalysis.Ctx // for /api/review
	err error
	// transient marks an error that says nothing about the config (the
	// server was busy): it is returned but never cached
	transient bool

	// audit findings memoized for one rule-set version: a parseResult is
	// replaced on every invalidation, so the cache key is effectively
	// (firewall generation, Rules.Version)
	auditMu  sync.Mutex
	auditVer string
	auditRes []model.Finding
}

// findings returns the audit findings for this parse under the store's
// current rules, computing them at most once per rule-set version (the
// audit is quadratic in policies; /audit and /review both ask for it).
// The returned slice is shared: callers must not modify it.
func (r *parseResult) findings(st *audit.Store) ([]model.Finding, *audit.Rules) {
	rs := st.Get()
	r.auditMu.Lock()
	defer r.auditMu.Unlock()
	if r.auditRes == nil || r.auditVer != rs.Version {
		res := audit.Run(&r.top.Sites[0], r.ctx, rs)
		if res == nil {
			res = []model.Finding{}
		}
		r.auditRes, r.auditVer = res, rs.Version
	}
	return r.auditRes, rs
}

func newParseCache() *parseCache {
	return &parseCache{
		m:        map[string]*parseResult{},
		gen:      map[string]uint64{},
		inflight: map[string]*parseCall{},
	}
}

// maxCachedParses bounds memory: every entry keeps the parsed model and the
// raw config tree (with its secrets) of one firewall. A variable for tests.
var maxCachedParses = 64

// store adds a result, evicting the oldest entries beyond the bound.
// Callers hold c.mu.
func (c *parseCache) store(id string, r *parseResult) {
	if _, ok := c.m[id]; !ok {
		c.order = append(c.order, id)
	}
	c.m[id] = r
	for len(c.order) > maxCachedParses {
		delete(c.m, c.order[0])
		c.order = c.order[1:]
	}
}

func (c *parseCache) invalidate(fwID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, fwID)
	for i, id := range c.order {
		if id == fwID {
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
	c.gen[fwID]++
}

// parseFirewall parses one firewall's uploaded files (cached, deduplicated).
func (c *parseCache) parseFirewall(s *Store, fw *Firewall) *parseResult {
	c.mu.Lock()
	if r, ok := c.m[fw.ID]; ok {
		c.mu.Unlock()
		return r
	}
	if call, ok := c.inflight[fw.ID]; ok && call.gen == c.gen[fw.ID] {
		c.mu.Unlock()
		<-call.done
		return call.res
	}
	call := &parseCall{gen: c.gen[fw.ID], done: make(chan struct{})}
	c.inflight[fw.ID] = call
	c.mu.Unlock()

	// whatever happens (including a parser panic on hostile input), waiters
	// are released and the in-flight slot is freed
	defer func() {
		c.mu.Lock()
		if c.inflight[fw.ID] == call {
			delete(c.inflight, fw.ID)
		}
		if call.gen == c.gen[fw.ID] && !call.res.transient { // not invalidated while we parsed
			c.store(fw.ID, call.res)
		}
		c.mu.Unlock()
		close(call.done)
	}()
	call.res = c.parse(s, fw)
	return call.res
}

// parseBudget is how long a request waits for one parse. Parsers take no
// context, so an over-budget parse cannot be cancelled: its goroutine runs to
// completion in the background and its result is dropped, but the waiting
// requests get an error and that error is cached (until the next upload), so
// a pathological file cannot start a new runaway parse per request. The size,
// depth and line caps in the parsers bound the work itself. A variable for tests.
var parseBudget = 30 * time.Second

// parseSlots bounds how many parses run at once, abandoned (over-budget)
// ones included: they keep their slot until they really finish, so repeated
// uploads of a pathological file cannot pile up CPU- and memory-hungry
// goroutines. A variable for tests.
var parseSlots = make(chan struct{}, max(2, min(4, runtime.NumCPU())))

// parse runs parseNow under parseBudget.
func (c *parseCache) parse(s *Store, fw *Firewall) *parseResult {
	return c.parseMode(s, fw, true)
}

// parseFile parses one named config file of a firewall without caching the
// result and without writing anything back to the firewall row (a comparison
// must never change which file is active or fix the vendor). It still uses the
// parse slots and the time budget.
func (c *parseCache) parseFile(s *Store, fw *Firewall, file string) *parseResult {
	cp := *fw
	cp.ActiveFile = file
	return c.parseMode(s, &cp, false)
}

// parseMode is parse; persist says whether the parse may write the detected
// vendor and the legacy active file back to the firewall row.
func (c *parseCache) parseMode(s *Store, fw *Firewall, persist bool) *parseResult {
	local := *fw        // the background parse may outlive this request: never share fw with it
	slots := parseSlots // the goroutine releases on the channel it acquired from
	select {
	case slots <- struct{}{}:
	case <-time.After(parseBudget):
		return &parseResult{transient: true, err: fmt.Errorf("the server is busy parsing other configs — try again in a moment")}
	}
	done := make(chan *parseResult, 1)
	go func() {
		defer func() { <-slots }()
		done <- c.parseNow(s, &local, persist)
	}()
	select {
	case r := <-done:
		fw.Vendor, fw.ActiveFile = local.Vendor, local.ActiveFile // persisted-on-parse fields
		return r
	case <-time.After(parseBudget):
		log.Printf("[!] parse of firewall %s exceeded %s; abandoned", fw.ID, parseBudget)
		return &parseResult{err: fmt.Errorf("parsing took longer than %s and was abandoned — upload a smaller or simpler config", parseBudget)}
	}
}

// parseNow does the actual work; a parser panic becomes an error result.
func (c *parseCache) parseNow(s *Store, fw *Firewall, persist bool) (r *parseResult) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[!] parser panic for firewall %s: %v\n%s", fw.ID, p, debug.Stack())
			r = &parseResult{err: fmt.Errorf("config could not be parsed (internal parser error)")}
		}
	}()
	r = &parseResult{}
	spec, err := firewallSpec(s, fw)
	if err != nil {
		r.err = err
	} else {
		top, sites, err := project.BuildProject([]project.Spec{spec}, "auto")
		r.top, r.err = top, err
		if err == nil && len(sites) > 0 {
			r.ctx = sites[0].Ctx
		}
		// upload date of the parsed file: the subtitle fallback for configs
		// that carry no date of their own (e.g. FortiGate "show" exports)
		if r.err == nil && len(r.top.Sites) > 0 && len(spec.Files) == 1 {
			if files, ferr := s.ListFiles(fw.ID); ferr == nil {
				for _, f := range files {
					if f.Name == filepath.Base(spec.Files[0]) && len(f.UploadedAt) >= 10 {
						r.top.Sites[0].Meta.UploadedAt = f.UploadedAt[:10]
					}
				}
			}
		}
		// the vendor is always fixed: once auto-detection from the uploaded
		// files succeeds, persist the detected vendor on the firewall row,
		// so the entry is no longer "auto" afterwards
		if persist && r.err == nil && len(r.top.Sites) > 0 {
			detected := r.top.Sites[0].Meta.Vendor
			if detected != "" && detected != "auto" && (fw.Vendor == "" || fw.Vendor == "auto") {
				if uerr := s.UpdateFirewall(fw.ID, fw.Name, detected, fw.ActiveFile); uerr == nil {
					fw.Vendor = detected
				}
			}
		}
		// legacy rows (pre single-active): while config files exist, exactly one
		// is active — pick the first by name and persist it
		if persist && r.err == nil && fw.ActiveFile == "" {
			if files, ferr := s.ListFiles(fw.ID); ferr == nil {
				for _, f := range files {
					if !isCountersName(f.Name) {
						if uerr := s.UpdateFirewall(fw.ID, fw.Name, fw.Vendor, f.Name); uerr == nil {
							fw.ActiveFile = f.Name
						}
						break
					}
				}
			}
		}
	}
	if c.afterParse != nil {
		c.afterParse()
	}
	return r
}

// firewallSpec maps a firewall row + its files on disk to a project.Spec.
// Exactly one config file is ever parsed: the active one (fw.ActiveFile),
// falling back to the first config file by name for legacy rows.
func firewallSpec(s *Store, fw *Firewall) (project.Spec, error) {
	files, err := s.ListFiles(fw.ID)
	if err != nil {
		return project.Spec{}, err
	}
	var cfgAll []string
	counters := ""
	for _, f := range files {
		p := filepath.Join(s.uploadDir(fw.ID), f.Name)
		if isCountersName(f.Name) {
			counters = p
		} else {
			cfgAll = append(cfgAll, p)
		}
	}
	if len(cfgAll) == 0 {
		return project.Spec{}, fmt.Errorf("no config files uploaded yet")
	}
	pick := cfgAll[0] // ListFiles is ORDER BY name
	if fw.ActiveFile != "" {
		for _, f := range files {
			if f.Name == fw.ActiveFile && !isCountersName(f.Name) {
				pick = filepath.Join(s.uploadDir(fw.ID), f.Name)
			}
		}
	}
	return project.Spec{Name: fw.Name, Files: []string{pick}, Counters: counters, Vendor: fw.Vendor}, nil
}
