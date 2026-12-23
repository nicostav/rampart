package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"rampart/internal/audit"
	"rampart/internal/fwanalysis"
	"rampart/internal/model"
	"rampart/internal/vendors"
)

const maxUploadBytes = 64 << 20 // 64 MB total per request

// Storage quotas (an authenticated user could otherwise fill the disk with
// unlimited 64 MB requests). Real exports are a few MB.
// (vars, not consts, so tests can lower them.)
var (
	maxFileBytes          = 32 << 20  // one config file
	maxFilesPerFirewall   = 50        // files kept per firewall
	maxBytesPerFirewall   = 128 << 20 // total bytes kept per firewall
	maxFirewallsPerTenant = 100       // shared by all members of a tenant
)

// maxReviewSites bounds one /api/review request (cross-site linking is
// quadratic in the number of sites).
const maxReviewSites = 20

var fwIDRe = regexp.MustCompile(`^[0-9a-f]{16}$`)
var safeNameRe = regexp.MustCompile(`^[\w.\-]+$`)

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	writeJSONBody(w, v)
}

// writeJSONBody encodes v; a failure here is almost always a client that went
// away, so it is logged, not escalated.
func writeJSONBody(w http.ResponseWriter, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("[!] writing JSON response: %v", err)
	}
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

// writeErrCode is writeErr plus a short machine-readable code.
func writeErrCode(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": msg, "code": code})
}

// sanitizeName keeps a flat, safe filename (no path traversal, no spaces).
func sanitizeName(name string) string {
	name = filepath.Base(name)
	name = strings.TrimSpace(name)
	if len(name) > 100 {
		name = name[:100]
	}
	if name == "" || name == "." || name == ".." || !safeNameRe.MatchString(name) {
		return ""
	}
	return name
}

// ---- auth ----

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	ipKey := "ip:" + ip
	// every attempt is counted up front and refunded on success, so parallel
	// guesses cannot slip past the limit while earlier ones are still hashing
	if !s.limiter.take(ipKey) {
		writeErr(w, http.StatusTooManyRequests, "too many login attempts, try again later")
		return
	}
	var body struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		s.limiter.refund(ipKey)
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	userKey := limiterUserKey(body.Name)
	if !s.userLimiter.take(userKey) {
		s.limiter.refund(ipKey)
		writeErr(w, http.StatusTooManyRequests, "too many login attempts, try again later")
		return
	}
	refund := func() {
		s.limiter.refund(ipKey)
		s.userLimiter.refund(userKey)
	}
	u, err := s.Store.UserByName(body.Name)
	if err != nil {
		refund()
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	hash := dummyHash
	if u != nil {
		hash = u.PassHash
	}
	if !acquireScrypt(r.Context()) {
		refund()
		writeErr(w, http.StatusServiceUnavailable, "server busy, try again shortly")
		return
	}
	ok := verifyPassword(body.Password, hash)
	releaseScrypt()
	// disabled accounts get the same answer as a wrong password
	if u == nil || !ok || u.Disabled {
		who := "(unknown user)"
		if u != nil {
			who = u.Name
		} else if looksLikeUserName(body.Name) {
			who = body.Name
		}
		s.Store.Audit(who, "login-failed", ip)
		writeErr(w, http.StatusUnauthorized, "invalid name or password")
		return
	}
	refund() // success: only failed attempts count against the limits
	tok, tokHash, err := newToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "token error")
		return
	}
	if err := s.Store.CreateSession(tokHash, u.ID, time.Now().Add(sessionTTL)); err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: tok, Path: "/",
		Expires:  time.Now().Add(sessionTTL),
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.secureCookie(r),
	})
	s.Store.TouchLogin(u.ID)
	s.Store.Audit(u.Name, "login", ip)
	writeJSON(w, http.StatusOK, map[string]any{"name": u.Name, "admin": u.IsAdmin})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		sum := sha256Sum(c.Value)
		s.Store.DeleteSession(sum)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/",
		Expires: time.Unix(0, 0), HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.secureCookie(r)})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleMe: "admin" is kept for the existing UI and means system admin, which
// no longer implies any access to firewall data; "tenants" lists memberships.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	tenants, err := s.Store.TenantsForUser(u.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": u.ID, "name": u.Name, "admin": u.IsAdmin, "system_admin": u.IsAdmin, "tenants": tenants,
		"must_change_password": u.MustChangePassword,
	})
}

// handleAbout reports what is running: build version, Go runtime and the
// active audit rule-set. Behind auth like the rest of the API.
func (s *Server) handleAbout(w http.ResponseWriter, r *http.Request) {
	v := s.version
	if v == "" {
		v = "dev"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":          "Rampart",
		"version":       v,
		"go_version":    runtime.Version(),
		"rules_version": s.rules.Get().Version,
	})
}

// handleVendors lists the registered vendors (stable key + display label) so
// the UI builds its type selector from the parsers that exist.
func (s *Server) handleVendors(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"vendors": vendors.List()})
}

// ---- firewalls ----

type firewallJSON struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Vendor     string      `json:"vendor"`
	ActiveFile string      `json:"active_file"` // "" = all uploaded files are merged
	Owner      string      `json:"owner"`
	Created    string      `json:"created"`
	Files      []FileEntry `json:"files"`
	FilesLen   int         `json:"file_count"`
	TenantID   int64       `json:"tenant_id"`
	Tenant     string      `json:"tenant"` // tenant name
	Role       string      `json:"role"`   // caller's role in the tenant
}

func toFirewallJSON(f *Firewall, files []FileEntry) firewallJSON {
	return firewallJSON{ID: f.ID, Name: f.Name, Vendor: f.Vendor, ActiveFile: f.ActiveFile,
		Owner: f.Owner, Created: f.Created, Files: files, FilesLen: len(files)}
}

// firewallView is toFirewallJSON plus the tenant and the caller's role in it.
func (s *Server) firewallView(u *User, f *Firewall, files []FileEntry) firewallJSON {
	j := toFirewallJSON(f, files)
	j.TenantID = f.TenantID
	if t, _ := s.Store.GetTenant(f.TenantID); t != nil {
		j.Tenant = t.Name
	}
	j.Role, _ = s.tenantRole(u, f.TenantID)
	return j
}

// handleListFirewalls returns the firewalls of every tenant the caller is a
// member of. System admins get no extra visibility.
func (s *Server) handleListFirewalls(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	mine, err := s.Store.TenantsForUser(u.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	member := map[int64]TenantRole{}
	for _, t := range mine {
		member[t.ID] = t
	}
	fws, err := s.Store.ListFirewalls()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	allFiles, err := s.Store.ListAllFiles()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	out := []firewallJSON{}
	for i := range fws {
		t, ok := member[fws[i].TenantID]
		if !ok {
			continue
		}
		j := toFirewallJSON(&fws[i], allFiles[fws[i].ID])
		j.TenantID, j.Tenant, j.Role = t.ID, t.Name, t.Role
		out = append(out, j)
	}
	writeJSON(w, http.StatusOK, map[string]any{"firewalls": out})
}

// createTenantFor picks the tenant a new firewall goes into. An explicit
// tenant_id must be one the caller belongs to (404 otherwise: no existence
// oracle) and allow creation (403). Without it the caller must have exactly one
// tenant where they may create firewalls. Writes the error response itself.
func (s *Server) createTenantFor(w http.ResponseWriter, u *User, wanted int64) (TenantRole, bool) {
	mine, err := s.Store.TenantsForUser(u.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return TenantRole{}, false
	}
	if wanted != 0 {
		for _, t := range mine {
			if t.ID != wanted {
				continue
			}
			if !Can(t.Role, ActCreate) {
				writeErrCode(w, http.StatusForbidden, "forbidden", "insufficient permissions to create firewalls in this tenant")
				return TenantRole{}, false
			}
			return t, true
		}
		writeErr(w, http.StatusNotFound, "no such tenant")
		return TenantRole{}, false
	}
	var cands []TenantRole
	for _, t := range mine {
		if Can(t.Role, ActCreate) {
			cands = append(cands, t)
		}
	}
	switch len(cands) {
	case 0:
		writeErrCode(w, http.StatusForbidden, "forbidden", "you are not an editor or admin of any tenant")
	case 1:
		return cands[0], true
	default:
		writeErrCode(w, http.StatusBadRequest, "tenant_required", "tenant_id required: you can create firewalls in several tenants")
	}
	return TenantRole{}, false
}

func (s *Server) handleCreateFirewall(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var body struct {
		Name     string `json:"name"`
		Vendor   string `json:"vendor"`
		TenantID int64  `json:"tenant_id"` // optional when the caller has exactly one eligible tenant
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil || strings.TrimSpace(body.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}
	vendor := body.Vendor
	if vendor == "" {
		vendor = "auto" // placeholder only — fixed to the detected vendor on first parse
	} else if _, ok := vendors.Get(vendor); !ok {
		writeErr(w, http.StatusBadRequest, "unknown vendor "+vendor+" (known: "+strings.Join(vendors.Names(), ", ")+")")
		return
	}
	tn, ok := s.createTenantFor(w, u, body.TenantID)
	if !ok {
		return
	}
	if n, err := s.Store.CountFirewallsByTenant(tn.ID); err == nil && n >= maxFirewallsPerTenant {
		writeErr(w, http.StatusTooManyRequests, "firewall limit reached (max "+strconv.Itoa(maxFirewallsPerTenant)+" per tenant)")
		return
	}
	fw := Firewall{ID: newID(), Name: strings.TrimSpace(body.Name), Vendor: vendor, Owner: u.Name, Created: now(),
		TenantID: tn.ID, CreatedByID: u.ID}
	if err := s.Store.CreateFirewall(fw); err != nil {
		serverErr(w, r, http.StatusInternalServerError, "create_failed", "could not create firewall", err)
		return
	}
	s.Store.AuditIn(fw.TenantID, u.Name, "firewall-create", fw.ID+" "+fw.Name)
	s.cache.invalidate(fw.ID)
	files, _ := s.Store.ListFiles(fw.ID)
	writeJSON(w, http.StatusCreated, s.firewallView(u, &fw, files))
}

// getFW loads a firewall by path id and checks that the caller's role in its
// tenant allows act. Non-members (and everyone for tenant-less firewalls) get
// the same 404 as for a nonexistent id; members with too low a role get 403.
func (s *Server) getFW(w http.ResponseWriter, r *http.Request, act Action) *Firewall {
	id := r.PathValue("id")
	if !fwIDRe.MatchString(id) {
		writeErr(w, http.StatusNotFound, "no such firewall")
		return nil
	}
	fw, err := s.Store.GetFirewall(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return nil
	}
	if fw == nil {
		writeErr(w, http.StatusNotFound, "no such firewall")
		return nil
	}
	role, err := s.tenantRole(currentUser(r), fw.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return nil
	}
	if role == "" {
		// 404, not 403: don't reveal that someone else's firewall ID exists
		writeErr(w, http.StatusNotFound, "no such firewall")
		return nil
	}
	if !Can(role, act) {
		writeErrCode(w, http.StatusForbidden, "forbidden", "insufficient permissions")
		return nil
	}
	return fw
}

func (s *Server) handleGetFirewall(w http.ResponseWriter, r *http.Request) {
	fw := s.getFW(w, r, ActRead)
	if fw == nil {
		return
	}
	files, _ := s.Store.ListFiles(fw.ID)
	writeJSON(w, http.StatusOK, s.firewallView(currentUser(r), fw, files))
}

func (s *Server) handleUpdateFirewall(w http.ResponseWriter, r *http.Request) {
	fw := s.getFW(w, r, ActWrite)
	if fw == nil {
		return
	}
	// the file list read below must not change under us (a concurrent file
	// delete could leave active_file pointing at a removed file)
	fw, unlock := s.lockedFW(w, fw)
	if fw == nil {
		return
	}
	defer unlock()
	var body struct {
		Name       string  `json:"name"`
		Vendor     string  `json:"vendor"`
		ActiveFile *string `json:"active_file"` // nil = unchanged, "" = merge all files, else one file
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(body.Name) != "" {
		fw.Name = strings.TrimSpace(body.Name)
	}
	if body.Vendor != "" {
		if _, ok := vendors.Get(body.Vendor); !ok {
			writeErr(w, http.StatusBadRequest, "unknown vendor "+body.Vendor+" (known: "+strings.Join(vendors.Names(), ", ")+")")
			return
		}
		fw.Vendor = body.Vendor
	}
	if body.ActiveFile != nil {
		name := *body.ActiveFile
		files, err := s.Store.ListFiles(fw.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "db error")
			return
		}
		configs := 0
		exists := false
		for _, f := range files {
			if isCountersName(f.Name) {
				continue // counters file, not a selectable config
			}
			configs++
			if f.Name == name {
				exists = true
			}
		}
		// there is always exactly one active config while files exist
		if name == "" && configs > 0 {
			writeErr(w, http.StatusBadRequest, "active_file must name one of the uploaded config files")
			return
		}
		if sanitizeName(name) != name {
			writeErr(w, http.StatusBadRequest, "bad file name")
			return
		}
		if name != "" && !exists {
			writeErr(w, http.StatusBadRequest, "no such uploaded file: "+name)
			return
		}
		fw.ActiveFile = name
	}
	if err := s.Store.UpdateFirewall(fw.ID, fw.Name, fw.Vendor, fw.ActiveFile); err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	s.Store.AuditIn(fw.TenantID, currentUser(r).Name, "firewall-update", fw.ID+" active_file="+fw.ActiveFile)
	s.cache.invalidate(fw.ID)
	files, _ := s.Store.ListFiles(fw.ID)
	writeJSON(w, http.StatusOK, s.firewallView(currentUser(r), fw, files))
}

func (s *Server) handleDeleteFirewall(w http.ResponseWriter, r *http.Request) {
	fw := s.getFW(w, r, ActDelete)
	if fw == nil {
		return
	}
	defer s.lockFW(fw.ID)()
	if err := s.Store.DeleteFirewall(fw.ID); err != nil {
		serverErr(w, r, http.StatusInternalServerError, "delete_failed", "could not delete firewall", err)
		return
	}
	s.Store.AuditIn(fw.TenantID, currentUser(r).Name, "firewall-delete", fw.ID+" "+fw.Name)
	s.cache.invalidate(fw.ID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- upload / files ----

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	fw := s.getFW(w, r, ActWrite)
	if fw == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	// Stream the parts straight into the firewall's upload dir. ParseMultipartForm
	// buffered up to 32 MB per request in RAM and spilled the rest to os.TempDir(),
	// which does not exist in the scratch image (32-64 MB uploads failed).
	mr, err := r.MultipartReader()
	if err != nil {
		writeErr(w, http.StatusBadRequest, "expected a multipart/form-data upload")
		return
	}
	u := currentUser(r)
	var saved, rejected []string
	failCode, failMsg := 0, ""
	fileParts := 0

	// uploads can be large on a LAN: lift the short server-wide deadlines for
	// this request only (errors mean the writer does not support deadlines)
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(5 * time.Minute))
	rc.SetWriteDeadline(time.Now().Add(5 * time.Minute))

	// one writer per firewall: concurrent uploads/deletes of the same file
	// must not interleave (and the quotas below must see a stable file set)
	fw, unlock := s.lockedFW(w, fw)
	if fw == nil {
		return // deleted while this request waited for the lock
	}
	dir := s.Store.uploadDir(fw.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		unlock()
		writeErr(w, http.StatusInternalServerError, "cannot store file")
		return
	}
	existing, err := s.Store.ListFiles(fw.ID)
	if err != nil {
		unlock()
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	sizes := map[string]int64{}
	oldRows := map[string]FileEntry{}
	var total int64
	hadConfig := false // a usable config exists that a bad upload must not replace
	for _, f := range existing {
		sizes[f.Name] = f.Size
		oldRows[f.Name] = f
		total += f.Size
		if !isCountersName(f.Name) {
			hadConfig = true
		}
	}
	// replaced files are kept as hard links (name starts with .upload-, so backups
	// and restore ignore them) until the batch is known to parse
	prevs := map[string]string{}
	defer func() {
		for _, p := range prevs {
			os.Remove(p)
		}
	}()
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			failCode, failMsg = uploadReadError(err)
			break
		}
		if (part.FormName() != "files" && part.FormName() != "file") || part.FileName() == "" {
			continue // not a file field
		}
		fileParts++
		name := sanitizeName(part.FileName())
		if name == "" {
			rejected = append(rejected, part.FileName())
			continue
		}
		// quotas: replacing a file does not count as a new one
		old, replacing := sizes[name]
		if !replacing && len(sizes) >= maxFilesPerFirewall {
			failCode, failMsg = http.StatusTooManyRequests,
				"too many files for this firewall (max "+strconv.Itoa(maxFilesPerFirewall)+"); delete some first"
			break
		}
		limit := min(int64(maxFileBytes), int64(maxBytesPerFirewall)-(total-old))
		if limit <= 0 {
			failCode, failMsg = http.StatusRequestEntityTooLarge,
				"storage quota for this firewall is used up (max "+strconv.Itoa(maxBytesPerFirewall>>20)+" MB)"
			break
		}
		if _, kept := prevs[name]; !kept && replacing {
			link := filepath.Join(dir, ".upload-prev-"+strconv.Itoa(len(prevs)))
			os.Remove(link)
			if err := os.Link(filepath.Join(dir, name), link); err == nil {
				prevs[name] = link
			}
		}
		n, code, msg := saveUpload(dir, name, part, limit)
		if msg != "" {
			failCode, failMsg = code, msg+" ("+name+")"
			break
		}
		if err := s.Store.AddFile(fw.ID, name, n, u.Name); err != nil {
			failCode, failMsg = http.StatusInternalServerError, "db error"
			break
		}
		total += n - old
		sizes[name] = n
		saved = append(saved, name)
	}
	// Whatever was saved before a failure is on disk and in the DB, so it is
	// audited, activated and the cache invalidated no matter how the batch ended.
	// A batch that does not parse must not take over a firewall that has a working
	// config: the files are rolled back (replaced ones restored) and nothing changes.
	// A firewall without any config yet keeps the files so the error can be fixed.
	if len(saved) > 0 && hadConfig {
		candidate := ""
		for i := len(saved) - 1; i >= 0; i-- {
			if !isCountersName(saved[i]) {
				candidate = saved[i]
				break
			}
		}
		if candidate != "" {
			test := *fw
			test.ActiveFile = candidate
			if pr := s.cache.parse(s.Store, &test); pr.err != nil {
				for _, name := range saved {
					if p, ok := prevs[name]; ok {
						if err := os.Rename(p, filepath.Join(dir, name)); err != nil {
							log.Printf("[!] upload rollback: restoring %s/%s: %v", fw.ID, name, err)
						}
						delete(prevs, name)
						old := oldRows[name]
						s.Store.AddFile(fw.ID, name, old.Size, old.UploadedBy)
					} else {
						s.Store.DeleteFile(fw.ID, name)
					}
				}
				s.cache.invalidate(fw.ID)
				s.Store.AuditIn(fw.TenantID, u.Name, "upload-rejected", fw.ID+": "+strings.Join(saved, ", ")+" — "+s.publicErr(pr.err))
				unlock()
				writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
					"error": "not saved: " + shortParseErr(s.publicErr(pr.err)),
					"saved": []string{}, "rejected": rejected,
				})
				return
			}
		}
	}
	if len(saved) > 0 {
		s.Store.AuditIn(fw.TenantID, u.Name, "upload", fw.ID+": "+strings.Join(saved, ", "))
		// a fresh upload always becomes the active config (last non-.json file of the batch)
		for i := len(saved) - 1; i >= 0; i-- {
			if !isCountersName(saved[i]) {
				s.Store.SetActiveFile(fw.ID, saved[i])
				fw.ActiveFile = saved[i]
				break
			}
		}
		s.cache.invalidate(fw.ID)
	}
	unlock()
	if failMsg != "" {
		writeJSON(w, failCode, map[string]any{"error": failMsg, "saved": saved, "rejected": rejected})
		return
	}
	if fileParts == 0 {
		writeErr(w, http.StatusBadRequest, "no files in form field 'files'")
		return
	}
	if len(saved) == 0 {
		writeErr(w, http.StatusBadRequest, "no usable filenames: "+strings.Join(rejected, ", "))
		return
	}

	resp := map[string]any{"saved": saved, "rejected": rejected}
	pr := s.cache.parseFirewall(s.Store, fw)
	if pr.err != nil {
		// kept (first upload of the firewall) but unusable: leave a trace in the audit log
		s.Store.AuditIn(fw.TenantID, u.Name, "upload-parse-error", fw.ID+": "+strings.Join(saved, ", ")+" — "+s.publicErr(pr.err))
		resp["parse"] = map[string]any{"ok": false, "error": s.publicErr(pr.err)}
	} else {
		site := pr.top.Sites[0]
		resp["parse"] = map[string]any{
			"ok": true, "site": site.ID, "vendor": site.Meta.Vendor,
			"policies": len(site.Policies), "zones": len(site.Zones),
			"objects": len(site.Addresses), "warnings": site.Meta.Warnings,
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// saveUpload stores one uploaded part as dir/name atomically: the content goes
// to a temp file in the same directory and is renamed into place only after it
// was written and synced completely. A failed or oversized upload therefore
// never truncates or removes the previously stored file of that name (the old
// code os.Create'd the target first). On failure it returns the HTTP status
// and a client-safe message (no internal paths).
//
// At most limit bytes are accepted; a longer part is rejected with 413 and
// nothing is stored.
func saveUpload(dir, name string, src io.Reader, limit int64) (n int64, code int, msg string) {
	tmp, err := os.CreateTemp(dir, ".upload-*") // 0600
	if err != nil {
		return 0, http.StatusInternalServerError, "cannot store file"
	}
	tmpPath := tmp.Name()
	n, err = io.Copy(tmp, io.LimitReader(src, limit+1)) // +1 to detect "over the limit"
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmpPath)
		code, msg := uploadReadError(err)
		return 0, code, msg
	}
	if n > limit {
		os.Remove(tmpPath)
		return 0, http.StatusRequestEntityTooLarge, "file too large (max " + strconv.FormatInt(limit>>20, 10) + " MB)"
	}
	if err := os.Rename(tmpPath, filepath.Join(dir, name)); err != nil {
		os.Remove(tmpPath)
		return 0, http.StatusInternalServerError, "cannot store file"
	}
	return n, 0, ""
}

// uploadReadError maps an error from reading the request body to a status and
// a client-safe message.
func uploadReadError(err error) (int, string) {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		return http.StatusRequestEntityTooLarge, "upload too large (max " + strconv.Itoa(maxUploadBytes>>20) + " MB per request)"
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, multipart.ErrMessageTooLarge) {
		return http.StatusBadRequest, "malformed or truncated multipart body"
	}
	return http.StatusInternalServerError, "write failed"
}

// fwLock is one firewall's mutation lock. refs counts the requests holding or
// waiting for it, so the map entry can be removed when the last one is done.
type fwLock struct {
	mu   sync.Mutex
	refs int
}

// lockFW serializes mutations (upload, update, delete) of one firewall's files.
// It returns the unlock func. The entry exists only while somebody holds or
// waits for it, so the map does not grow with every firewall ever created.
func (s *Server) lockFW(id string) func() {
	s.fwLocksMu.Lock()
	if s.fwLocks == nil {
		s.fwLocks = map[string]*fwLock{}
	}
	l := s.fwLocks[id]
	if l == nil {
		l = &fwLock{}
		s.fwLocks[id] = l
	}
	l.refs++
	s.fwLocksMu.Unlock()

	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		s.fwLocksMu.Lock()
		if l.refs--; l.refs == 0 {
			delete(s.fwLocks, id)
		}
		s.fwLocksMu.Unlock()
	}
}

// lockedFW takes the firewall's lock and re-reads the firewall: getFW ran
// before the lock, so a delete may have won in between. It returns nil (lock
// released, error written) when the firewall is gone.
func (s *Server) lockedFW(w http.ResponseWriter, fw *Firewall) (*Firewall, func()) {
	unlock := s.lockFW(fw.ID)
	cur, err := s.Store.GetFirewall(fw.ID)
	if err != nil {
		unlock()
		writeErr(w, http.StatusInternalServerError, "db error")
		return nil, nil
	}
	if cur == nil {
		unlock()
		writeErr(w, http.StatusNotFound, "no such firewall")
		return nil, nil
	}
	return cur, unlock
}

func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request) {
	fw := s.getFW(w, r, ActRead)
	if fw == nil {
		return
	}
	files, err := s.Store.ListFiles(fw.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": files})
}

func (s *Server) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	fw := s.getFW(w, r, ActWrite)
	if fw == nil {
		return
	}
	name := r.PathValue("name")
	if sanitizeName(name) != name {
		writeErr(w, http.StatusBadRequest, "bad file name")
		return
	}
	defer s.lockFW(fw.ID)()
	if err := s.Store.DeleteFile(fw.ID, name); err != nil {
		serverErr(w, r, http.StatusInternalServerError, "delete_failed", "could not delete file", err)
		return
	}
	s.Store.AuditIn(fw.TenantID, currentUser(r).Name, "file-delete", fw.ID+": "+name)
	s.cache.invalidate(fw.ID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- parsed data ----

// GET /api/firewalls/{id}/data → the single-firewall data.json payload.
func (s *Server) handleFirewallData(w http.ResponseWriter, r *http.Request) {
	fw := s.getFW(w, r, ActRead)
	if fw == nil {
		return
	}
	pr := s.cache.parseFirewall(s.Store, fw)
	if pr.err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "parse error: "+s.publicErr(pr.err))
		return
	}
	writeJSON(w, http.StatusOK, pr.top)
}

// GET /api/firewalls/{id}/audit → the config-audit findings for one firewall,
// computed from the YAML rule set (hot-reloaded from <dataDir>/rules.yaml).
func (s *Server) handleFirewallAudit(w http.ResponseWriter, r *http.Request) {
	fw := s.getFW(w, r, ActRead)
	if fw == nil {
		return
	}
	pr := s.cache.parseFirewall(s.Store, fw)
	if pr.err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "parse error: "+s.publicErr(pr.err))
		return
	}
	findings, rs := pr.findings(s.rules)
	writeJSON(w, http.StatusOK, map[string]any{
		"site":           pr.top.Sites[0].ID,
		"vendor":         pr.top.Sites[0].Meta.Vendor,
		"rules_version":  rs.Version,
		"rules_warnings": rs.Warnings,
		"findings":       findings,
	})
}

// reviewSites validates, authorizes and parses the firewalls of a multi-site
// request (review, trace). It writes the error response itself and returns
// ok=false then. Every id is validated and authorized before any is parsed, and
// all must belong to one tenant.
func (s *Server) reviewSites(w http.ResponseWriter, r *http.Request, ids []string) (sites []fwanalysis.SiteCtx, siteData []model.Site, prs []*parseResult, ok bool) {
	u := currentUser(r)
	seenIDs := map[string]bool{}
	for _, id := range ids { // validate everything before parsing anything
		if !fwIDRe.MatchString(id) {
			writeErr(w, http.StatusBadRequest, "bad id "+id)
			return nil, nil, nil, false
		}
		if seenIDs[id] {
			writeErr(w, http.StatusBadRequest, "duplicate id "+id)
			return nil, nil, nil, false
		}
		seenIDs[id] = true
	}
	// authorize every id before parsing any: one foreign or missing id fails the
	// whole request with the same 404, independent of the order of the ids
	fws := make([]*Firewall, 0, len(ids))
	for _, id := range ids {
		fw, err := s.Store.GetFirewall(id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "db error")
			return nil, nil, nil, false
		}
		role := ""
		if fw != nil {
			if role, err = s.tenantRole(u, fw.TenantID); err != nil {
				writeErr(w, http.StatusInternalServerError, "db error")
				return nil, nil, nil, false
			}
		}
		if fw == nil || !Can(role, ActRead) {
			// same answer for "missing" and "not yours": no existence oracle
			writeErr(w, http.StatusNotFound, "no such firewall "+id)
			return nil, nil, nil, false
		}
		fws = append(fws, fw)
	}
	// a review compares firewalls of one tenant only. This runs after the
	// authorization loop on purpose: every id is already known to be readable by
	// the caller, so the answer reveals nothing about foreign or missing ids
	for _, fw := range fws[1:] {
		if fw.TenantID != fws[0].TenantID {
			writeErr(w, http.StatusBadRequest, "a review can only combine firewalls of the same tenant")
			return nil, nil, nil, false
		}
	}
	seenSite := map[string]bool{}
	for _, fw := range fws {
		pr := s.cache.parseFirewall(s.Store, fw)
		if pr.err != nil {
			writeErr(w, http.StatusUnprocessableEntity, fw.Name+": "+s.publicErr(pr.err))
			return nil, nil, nil, false
		}
		// LinkSites writes "Peer: …" info into the zones: link private clones,
		// never the cached per-firewall data (shared by all requests)
		cc := pr.ctx.CloneForLinking()
		// site ids are firewall names, which are not unique: two firewalls
		// named alike would collide in links and in the audits map, so make
		// the ids unique within this review (same scheme as project.BuildProject)
		siteID := fw.Name
		for seenSite[siteID] {
			siteID += "'"
		}
		seenSite[siteID] = true
		sites = append(sites, fwanalysis.SiteCtx{ID: siteID, Ctx: cc})
		prs = append(prs, pr)
		site := pr.top.Sites[0]
		site.ID = siteID
		site.Zones = cc.Data.Zones
		siteData = append(siteData, site)
	}
	return sites, siteData, prs, true
}

// POST /api/review {"ids": [...]} → combined multi-site payload
// ({sites, links, paths, one_sided}) via fwanalysis.LinkSites, plus the
// per-site audit findings under "audits".
func (s *Server) handleReview(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil || len(body.IDs) == 0 {
		writeErr(w, http.StatusBadRequest, "ids required")
		return
	}
	// LinkSites is O(sites²) over tunnels and path computation is worse: bound
	// the request, and reject duplicates (they only multiply the work)
	if len(body.IDs) > maxReviewSites {
		writeErr(w, http.StatusBadRequest, "too many firewalls in one review (max "+strconv.Itoa(maxReviewSites)+")")
		return
	}
	sites, siteData, prs, ok := s.reviewSites(w, r, body.IDs)
	if !ok {
		return
	}
	links, paths, oneSided, cross, err := fwanalysis.LinkSitesCross(sites)
	if err != nil {
		serverErr(w, r, http.StatusInternalServerError, "link_failed", "could not link the sites", err)
		return
	}
	rs := s.rules.Get()
	audits := map[string][]model.Finding{}
	for i := range siteData {
		findings, _ := prs[i].findings(s.rules)
		audits[siteData[i].ID] = findings // keyed by site id, like RAW.sites in the UI
	}
	// cross-site findings (both ends of a link): only a multi-site review has them
	for id, fs := range audit.RunCross(cross, rs) {
		for i := range siteData {
			if siteData[i].ID == id {
				audit.TagFamily(fs, siteData[i].Policies)
			}
		}
		merged := append(append([]model.Finding{}, audits[id]...), fs...)
		audit.SortFindings(merged)
		audits[id] = merged
	}
	writeJSON(w, http.StatusOK, struct {
		model.TopLevel
		Audits        map[string][]model.Finding `json:"audits"`
		RulesVersion  string                     `json:"rules_version"`
		RulesWarnings []string                   `json:"rules_warnings,omitempty"`
	}{
		TopLevel: model.TopLevel{
			Generated: now(),
			Sites:     siteData,
			Links:     links,
			Paths:     paths,
			OneSided:  oneSided,
		},
		Audits:        audits,
		RulesVersion:  rs.Version,
		RulesWarnings: rs.Warnings,
	})
}

func sha256Sum(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// truncate shortens s to at most n bytes without splitting a UTF-8 rune.
// maxLoggedUnknownName bounds the typed name of an unknown account that is
// written to the audit log.
const maxLoggedUnknownName = 32

// looksLikeUserName reports whether a typed name that matches no account may
// be logged as typed (guessed names such as "admin" or "root" stay visible).
// Anything longer, with whitespace or odd characters is more likely a pasted
// password or junk and is logged as "(unknown user)" instead.
func looksLikeUserName(n string) bool {
	if !validUserName(n) || utf8.RuneCountInString(n) > maxLoggedUnknownName {
		return false
	}
	return !strings.ContainsFunc(n, unicode.IsSpace)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// POST /api/trace {"ids": [...], "from": "<firewall id>", "src": "...", "dst": "...",
// "proto": "tcp", "port": 443, "src_zone": "", "dst_zone": ""} → hop-by-hop
// result of fwanalysis.Trace over the given firewalls (same authorization and
// limits as /api/review: read access to every id, one tenant).
func (s *Server) handleTrace(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs     []string `json:"ids"`
		From    string   `json:"from"`
		Src     string   `json:"src"`
		Dst     string   `json:"dst"`
		Proto   string   `json:"proto"`
		Port    *int     `json:"port"`
		SrcZone string   `json:"src_zone"`
		DstZone string   `json:"dst_zone"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil || len(body.IDs) == 0 {
		writeErr(w, http.StatusBadRequest, "ids required")
		return
	}
	if len(body.IDs) > maxReviewSites {
		writeErr(w, http.StatusBadRequest, "too many firewalls in one trace (max "+strconv.Itoa(maxReviewSites)+")")
		return
	}
	from := slices.Index(body.IDs, body.From)
	if from < 0 {
		writeErr(w, http.StatusBadRequest, "from must be one of ids")
		return
	}
	port := -1 // icmp: any type
	if body.Port != nil {
		port = *body.Port
	}
	sites, _, _, ok := s.reviewSites(w, r, body.IDs)
	if !ok {
		return
	}
	res, err := fwanalysis.Trace(sites, fwanalysis.TraceQuery{
		FromSite: sites[from].ID, SrcZone: body.SrcZone, DstZone: body.DstZone,
		Src: body.Src, Dst: body.Dst, Proto: body.Proto, Port: port,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// shortParseErr trims a parse error for the upload dialog: no "site X: " prefix
// and no trailing hint after " — " (the audit log keeps the full text).
func shortParseErr(msg string) string {
	if strings.HasPrefix(msg, "site ") {
		if i := strings.Index(msg, ": "); i >= 0 {
			msg = msg[i+2:]
		}
	}
	if i := strings.Index(msg, " — "); i >= 0 {
		msg = msg[:i]
	}
	return msg
}
