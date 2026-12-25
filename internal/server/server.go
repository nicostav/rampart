// Package server is the HTTP layer: auth, firewall CRUD, upload endpoint,
// /api/firewalls/<id>/data, /api/review, and the static UI from web/.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"rampart/internal/audit"
)

type ctxKey int

const userCtxKey ctxKey = 0

// Server wires the store, parse cache and HTTP handlers.
type Server struct {
	Store       *Store
	WebDir      string
	cache       *parseCache
	limiter     *rateLimiter
	userLimiter *rateLimiter
	// createLimiter bounds account creation by tenant admins (system admins exempt)
	createLimiter *rateLimiter
	rules         *audit.Store       // YAML rule set, hot-reloaded from <DataDir>/rules.yaml
	trusted       []netip.Prefix     // proxies whose X-Forwarded-For is honored (default: none)
	cookieSecure  CookieSecure       // when the session cookie gets the Secure flag (default: auto)
	fwLocksMu     sync.Mutex         // guards fwLocks
	fwLocks       map[string]*fwLock // firewall id -> lock; present only while held or awaited
	backup        backupState        // scheduled backups (backup_sched.go)
	version       string             // build version shown in the About dialog ("dev" when unstamped)
}

// SetVersion records the build version reported by GET /api/about.
func (s *Server) SetVersion(v string) { s.version = v }

func New(st *Store, webDir string) *Server {
	return &Server{
		Store:         st,
		WebDir:        webDir,
		cache:         newParseCache(),
		limiter:       newRateLimiter(10, 5*time.Minute),
		userLimiter:   newRateLimiter(20, 5*time.Minute),
		createLimiter: newRateLimiter(30, time.Hour),
		rules:         audit.NewStore(filepath.Join(st.DataDir, "rules.yaml")),
	}
}

// Handler builds the root http.Handler: no-store everywhere, API behind auth.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)

	authed := http.NewServeMux()
	authed.HandleFunc("GET /api/me", s.handleMe)
	authed.HandleFunc("GET /api/about", s.handleAbout)
	authed.HandleFunc("GET /api/vendors", s.handleVendors)
	authed.HandleFunc("POST /api/me/password", s.handleChangePassword)
	authed.HandleFunc("GET /api/audit", s.handleAuditLog)

	// users: platform administration (create is shared with tenant admins and
	// checks its own permissions)
	authed.HandleFunc("GET /api/users", s.requireSystemAdmin(s.handleListUsers))
	authed.HandleFunc("POST /api/users", s.handleCreateUser)
	authed.HandleFunc("PATCH /api/users/{id}", s.requireSystemAdmin(s.handlePatchUser))
	authed.HandleFunc("DELETE /api/users/{id}", s.requireSystemAdmin(s.handleDeleteUser))
	authed.HandleFunc("POST /api/users/{id}/reset-password", s.requireSystemAdmin(s.handleResetPassword))

	// tenants and memberships
	authed.HandleFunc("GET /api/tenants", s.handleListTenants)
	authed.HandleFunc("POST /api/tenants", s.requireSystemAdmin(s.handleCreateTenant))
	authed.HandleFunc("PATCH /api/tenants/{tid}", s.requireSystemAdmin(s.handleRenameTenant))
	authed.HandleFunc("DELETE /api/tenants/{tid}", s.requireSystemAdmin(s.handleDeleteTenant))
	authed.HandleFunc("GET /api/tenants/{tid}/members", s.handleListMembers)
	authed.HandleFunc("POST /api/tenants/{tid}/members", s.handleAddMember)
	authed.HandleFunc("PATCH /api/tenants/{tid}/members/{uid}", s.handleUpdateMember)
	authed.HandleFunc("DELETE /api/tenants/{tid}/members/{uid}", s.handleRemoveMember)

	// scheduled backups: platform data (all tenants), system admins only
	authed.HandleFunc("GET /api/admin/backup", s.requireSystemAdmin(s.handleBackupStatus))
	authed.HandleFunc("PUT /api/admin/backup", s.requireSystemAdmin(s.handleBackupSettings))
	authed.HandleFunc("GET /api/admin/backups", s.requireSystemAdmin(s.handleBackupList))
	authed.HandleFunc("POST /api/admin/backups", s.requireSystemAdmin(s.handleBackupRun))

	authed.HandleFunc("GET /api/firewalls", s.handleListFirewalls)
	authed.HandleFunc("POST /api/firewalls", s.handleCreateFirewall)
	authed.HandleFunc("GET /api/firewalls/{id}", s.handleGetFirewall)
	authed.HandleFunc("PATCH /api/firewalls/{id}", s.handleUpdateFirewall)
	authed.HandleFunc("DELETE /api/firewalls/{id}", s.handleDeleteFirewall)
	authed.HandleFunc("POST /api/firewalls/{id}/upload", s.handleUpload)
	authed.HandleFunc("GET /api/firewalls/{id}/files", s.handleListFiles)
	authed.HandleFunc("DELETE /api/firewalls/{id}/files/{name}", s.handleDeleteFile)
	authed.HandleFunc("GET /api/firewalls/{id}/data", s.handleFirewallData)
	authed.HandleFunc("GET /api/firewalls/{id}/audit", s.handleFirewallAudit)
	authed.HandleFunc("GET /api/firewalls/{id}/diff", s.handleFirewallDiff)
	authed.HandleFunc("POST /api/review", s.handleReview)
	authed.HandleFunc("POST /api/audit/export", s.handleAuditExport)
	authed.HandleFunc("POST /api/trace", s.handleTrace)
	mux.Handle("/api/", s.requireAuth(jsonErrors(authed)))

	// liveness/readiness for the container healthcheck: no auth, no data
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.Store.Ping(ctx); err != nil {
			http.Error(w, "db unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok\n"))
	})

	// static UI
	mux.Handle("GET /static/", http.StripPrefix("/static/", staticHandler(s.WebDir+"/static")))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, s.WebDir+"/index.html")
	})
	// top-level pages (login is public; the APIs enforce auth)
	for _, page := range []string{"index.html", "login.html", "dashboard.html", "admin.html"} {
		mux.HandleFunc("GET /"+page, func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, s.WebDir+"/"+page)
		})
	}

	// anything else: a styled 404 page (API and /static/ misses keep their own plain/JSON 404)
	mux.HandleFunc("/", s.notFoundPage) // method-less: "GET /" would conflict with "/api/"

	return s.accessLog(s.secure(mux))
}

// notFoundPage serves web/404.html with status 404 for unknown top-level paths.
func (s *Server) notFoundPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	page, err := os.ReadFile(s.WebDir + "/404.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	if r.Method != http.MethodHead {
		w.Write(page)
	}
}

// housekeeping purges expired sessions and old audit rows at start and then
// every interval, until stop is closed.
func (s *Server) housekeeping(stop <-chan struct{}, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.Store.Housekeeping(); err != nil {
			log.Printf("[!] housekeeping: %v", err)
		}
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

// Run starts the HTTP server and blocks until SIGINT/SIGTERM, then drains
// in-flight requests (uploads included) before returning.
func (s *Server) Run(addr string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("[+] Serving on http://%s/ (data dir %s)", addr, s.Store.DataDir)
	return s.Serve(ctx, ln)
}

// Serve serves on ln until ctx is cancelled, then shuts down gracefully
// (up to 30 s for in-flight requests). Timeouts are short by default; the
// upload handler extends its own deadlines.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
	stop := make(chan struct{})
	defer close(stop)
	go s.housekeeping(stop, time.Hour)
	go s.backupLoop(stop)

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Printf("[+] Shutting down (draining in-flight requests)…")
	sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		srv.Close()
		return err
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	s.backup.wg.Wait() // let a running backup finish before the store is closed
	return nil
}

// CookieSecure decides when the session cookie carries the Secure flag.
type CookieSecure string

const (
	// CookieSecureAuto sets Secure when the request is HTTPS (direct TLS, or a
	// trusted proxy announcing it). Plain HTTP keeps working. This is the default.
	CookieSecureAuto CookieSecure = "auto"
	// CookieSecureAlways always sets Secure, whatever the request looks like.
	// For deployments behind a TLS proxy; browsers do not send the cookie back
	// over plain HTTP (except to localhost in some of them), so login fails there.
	CookieSecureAlways CookieSecure = "always"
	// CookieSecureNever never sets Secure.
	CookieSecureNever CookieSecure = "never"
)

// ParseCookieSecure parses auto|always|never (case-insensitive); empty = auto.
func ParseCookieSecure(v string) (CookieSecure, error) {
	switch m := CookieSecure(strings.ToLower(strings.TrimSpace(v))); m {
	case "":
		return CookieSecureAuto, nil
	case CookieSecureAuto, CookieSecureAlways, CookieSecureNever:
		return m, nil
	}
	return "", fmt.Errorf("invalid cookie-secure %q (want auto, always or never)", v)
}

// SetCookieSecure sets the Secure-flag policy of the session cookie. Call it
// before serving.
func (s *Server) SetCookieSecure(m CookieSecure) { s.cookieSecure = m }

// secureCookie reports whether the session cookie gets the Secure flag.
func (s *Server) secureCookie(r *http.Request) bool {
	switch s.cookieSecure {
	case CookieSecureAlways:
		return true
	case CookieSecureNever:
		return false
	}
	return s.isHTTPS(r)
}

// isHTTPS reports whether the client connection is TLS: directly, or via a
// trusted proxy that says so in X-Forwarded-Proto.
func (s *Server) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if len(s.trusted) == 0 {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !s.isTrusted(peer) {
		return false
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// crossSite reports whether a state-changing request comes from another site.
// Browsers send Sec-Fetch-Site; Origin is the fallback for older ones. Requests
// with neither (curl, scripts) are not browser-driven and are allowed.
func crossSite(r *http.Request) bool {
	if sf := r.Header.Get("Sec-Fetch-Site"); sf != "" {
		return sf != "same-origin" && sf != "none"
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		return err != nil || !strings.EqualFold(u.Host, r.Host)
	}
	return false
}

const csp = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; " +
	"object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"

// secure sets the response security headers and rejects cross-site writes.
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy", csp)
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if s.isHTTPS(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if crossSite(r) {
				writeErr(w, http.StatusForbidden, "cross-site request rejected")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// requireAuth wraps API routes: everything under /api/ except /api/login
// needs a valid session cookie.
func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "not logged in")
			return
		}
		u, err := s.Store.SessionUser(sha256Sum(c.Value))
		if err != nil || u == nil {
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		setLogUser(r, u.Name)
		// a pending password change (new account, admin reset) blocks everything
		// except reading /api/me and changing the password
		if u.MustChangePassword && !(r.Method == http.MethodGet && r.URL.Path == "/api/me") &&
			!(r.Method == http.MethodPost && r.URL.Path == "/api/me/password") {
			writeErrCode(w, http.StatusForbidden, "password_change_required", "you must change your password first")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userCtxKey, u)))
	})
}

func currentUser(r *http.Request) *User {
	u, _ := r.Context().Value(userCtxKey).(*User)
	return u
}

func newID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error()) // no safe fallback for identifiers
	}
	return hex.EncodeToString(b)
}

// ParseTrustedProxies parses a comma-separated list of CIDRs and/or bare IPs
// (e.g. "172.16.0.0/12, 10.0.0.5"). Empty input yields no trusted proxies.
func ParseTrustedProxies(csv string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(csv, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("trusted proxy %q: not an IP or CIDR", f)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

// SetTrustedProxies sets the peers allowed to supply X-Forwarded-For. Call it
// before serving. With none configured (the default) the header is ignored.
func (s *Server) SetTrustedProxies(p []netip.Prefix) { s.trusted = p }

func (s *Server) isTrusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range s.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// clientIP returns the address used for login rate limiting and the audit
// log. X-Forwarded-For is honored only when the TCP peer is a configured
// trusted proxy; otherwise any client could pick its own IP per request and
// defeat the limiter. Behind trusted proxies the right-most hop that is not
// itself a trusted proxy is the client (left-most entries are client-supplied).
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || len(s.trusted) == 0 || !s.isTrusted(peer) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break // garbage hop: stop trusting the chain, use what we have
		}
		if !s.isTrusted(a) {
			return a.Unmap().String()
		}
	}
	return host
}
