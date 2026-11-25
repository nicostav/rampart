package server

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
	"fwreview/internal/project"
)

// parseCache memoizes the parse result per firewall and invalidates on
// upload/delete/rename. Parsing is cheap (ms), so an in-memory cache is
// enough; the uploaded files on disk are the source of truth.
type parseCache struct {
	mu sync.Mutex
	m  map[string]*parseResult
}

type parseResult struct {
	top *model.TopLevel
	ctx *fwanalysis.Ctx // for /api/review
	err error
}

func newParseCache() *parseCache { return &parseCache{m: map[string]*parseResult{}} }

func (c *parseCache) invalidate(fwID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, fwID)
}

// parseFirewall parses one firewall's uploaded files (cached).
func (c *parseCache) parseFirewall(s *Store, fw *Firewall) *parseResult {
	c.mu.Lock()
	if r, ok := c.m[fw.ID]; ok {
		c.mu.Unlock()
		return r
	}
	c.mu.Unlock()

	r := &parseResult{}
	spec, err := firewallSpec(s, fw)
	if err != nil {
		r.err = err
	} else {
		top, sites, err := project.BuildProject([]project.Spec{spec}, "auto")
		r.top, r.err = top, err
		if err == nil && len(sites) > 0 {
			r.ctx = sites[0].Ctx
		}
		// the vendor is always fixed: once auto-detection from the uploaded
		// files succeeds, persist the detected vendor on the firewall row,
		// so the entry is no longer "auto" afterwards
		if r.err == nil && len(r.top.Sites) > 0 {
			detected := r.top.Sites[0].Meta.Vendor
			if detected != "" && detected != "auto" && (fw.Vendor == "" || fw.Vendor == "auto") {
				if uerr := s.UpdateFirewall(fw.ID, fw.Name, detected, fw.ActiveFile); uerr == nil {
					fw.Vendor = detected
				}
			}
		}
		// legacy rows (pre single-active): while config files exist, exactly one
		// is active — pick the first by name and persist it
		if r.err == nil && fw.ActiveFile == "" {
			if files, ferr := s.ListFiles(fw.ID); ferr == nil {
				for _, f := range files {
					if !strings.HasSuffix(f.Name, ".json") {
						if uerr := s.UpdateFirewall(fw.ID, fw.Name, fw.Vendor, f.Name); uerr == nil {
							fw.ActiveFile = f.Name
						}
						break
					}
				}
			}
		}
	}

	c.mu.Lock()
	c.m[fw.ID] = r
	c.mu.Unlock()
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
		if strings.HasSuffix(f.Name, ".json") {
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
			if f.Name == fw.ActiveFile && !strings.HasSuffix(f.Name, ".json") {
				pick = filepath.Join(s.uploadDir(fw.ID), f.Name)
			}
		}
	}
	return project.Spec{Name: fw.Name, Files: []string{pick}, Counters: counters, Vendor: fw.Vendor}, nil
}
