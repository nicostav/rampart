// Package server is the HTTP layer: auth, firewall CRUD, upload endpoint,
// /api/firewalls/<id>/data, /api/review, and the static UI from web/.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"fwreview/internal/audit"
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
	rules       *audit.Store   // YAML rule set, hot-reloaded from <DataDir>/rules.yaml
	trusted     []netip.Prefix // proxies whose X-Forwarded-For is honored (default: none)
	fwLocks     sync.Map       // firewall id -> *sync.Mutex, serializes file mutations
}

func New(st *Store, webDir string) *Server {
	return &Server{
		Store:       st,
		WebDir:      webDir,
		cache:       newParseCache(),
		limiter:     newRateLimiter(10, 5*time.Minute),
		userLimiter: newRateLimiter(20, 5*time.Minute),
		rules:       audit.NewStore(filepath.Join(st.DataDir, "rules.yaml")),
	}
}

// Handler builds the root http.Handler: no-store everywhere, API behind auth.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)

	authed := http.NewServeMux()
	authed.HandleFunc("GET /api/me", s.handleMe)
	authed.HandleFunc("POST /api/users", s.handleCreateUser) // admin only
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
	authed.HandleFunc("POST /api/review", s.handleReview)
	mux.Handle("/api/", s.requireAuth(authed))

	// static UI
	mux.Handle("GET /static/", http.StripPrefix("/static/",
		http.FileServer(http.Dir(s.WebDir+"/static"))))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, s.WebDir+"/index.html")
	})
	// top-level pages (login is public; the APIs enforce auth)
	for _, page := range []string{"index.html", "login.html", "dashboard.html"} {
		mux.HandleFunc("GET /"+page, func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, s.WebDir+"/"+page)
		})
	}

	return noStore(mux)
}

// Run starts the HTTP server (with sane timeouts) and blocks.
func (s *Server) Run(addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute, // uploads can be large on a LAN
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	log.Printf("[+] Serving on http://%s/ (data dir %s)", addr, s.Store.DataDir)
	return srv.ListenAndServe()
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// requireAuth wraps API routes: everything under /api/ except /api/login
// needs a valid session cookie.
func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/login") {
			next.ServeHTTP(w, r)
			return
		}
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
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userCtxKey, u)))
	})
}

func currentUser(r *http.Request) *User {
	u, _ := r.Context().Value(userCtxKey).(*User)
	return u
}

// canAccess: owner or admin.
func canAccess(u *User, f *Firewall) bool {
	return u != nil && (u.IsAdmin || f.Owner == u.Name)
}

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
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
