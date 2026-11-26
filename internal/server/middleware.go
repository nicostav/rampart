package server

import (
	"context"
	"log"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"time"
)

// ---- request info, access log, panic recovery ----

type reqInfoKey struct{}

// reqInfo is filled in as a request moves through the handlers so the access
// log (which wraps everything) can name the authenticated user.
type reqInfo struct{ user string }

// statusRecorder remembers the status code and whether headers went out.
type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusRecorder) WriteHeader(code int) {
	if !w.wrote {
		w.status, w.wrote = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusRecorder) Write(b []byte) (int, error) {
	if !w.wrote {
		w.status, w.wrote = http.StatusOK, true
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the real writer (deadlines).
func (w *statusRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// accessLog logs one line per request (method, path, status, duration, user,
// client IP) and turns handler panics into a logged 500. The query string is
// not logged. /healthz is skipped: the container probes it every few seconds.
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		info := &reqInfo{}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		r = r.WithContext(context.WithValue(r.Context(), reqInfoKey{}, info))
		defer func() {
			if p := recover(); p != nil {
				if p == http.ErrAbortHandler {
					panic(p) // net/http's own abort signal
				}
				log.Printf("[!] panic serving %s %s: %v\n%s", r.Method, r.URL.Path, p, debug.Stack())
				if !rec.wrote {
					writeErrCode(rec, http.StatusInternalServerError, "internal_error", "internal error")
				}
			}
			if r.URL.Path == "/healthz" {
				return
			}
			user := info.user
			if user == "" {
				user = "-"
			}
			log.Printf("%s %s %d %s user=%s ip=%s", r.Method, r.URL.Path, rec.status,
				time.Since(start).Round(time.Millisecond), user, s.clientIP(r))
		}()
		next.ServeHTTP(rec, r)
	})
}

func setLogUser(r *http.Request, name string) {
	if info, ok := r.Context().Value(reqInfoKey{}).(*reqInfo); ok {
		info.user = name
	}
}

// ---- JSON error bodies for mux-generated 404/405 ----

// jsonErrors rewrites the plain-text 404/405 that http.ServeMux generates for
// unknown API paths / wrong methods into the API's JSON error shape.
func jsonErrors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(&jsonErrWriter{ResponseWriter: w}, r)
	})
}

type jsonErrWriter struct {
	http.ResponseWriter
	swallow bool
}

func (w *jsonErrWriter) WriteHeader(code int) {
	if (code == http.StatusNotFound || code == http.StatusMethodNotAllowed) &&
		strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		msg, c := "not found", "not_found"
		if code == http.StatusMethodNotAllowed {
			msg, c = "method not allowed", "method_not_allowed"
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Del("X-Content-Type-Options")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.ResponseWriter.WriteHeader(code)
		writeJSONBody(w.ResponseWriter, map[string]any{"error": msg, "code": c})
		w.swallow = true
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *jsonErrWriter) Write(b []byte) (int, error) {
	if w.swallow {
		return len(b), nil // drop the mux's text body
	}
	return w.ResponseWriter.Write(b)
}

func (w *jsonErrWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// ---- static files ----

// staticHandler serves dir under /static/: directories are not listed
// (404, not an index) and data.json — the pure-static CLI fallback, never
// needed in server mode and possibly a stale parse of someone's config — is
// not served.
func staticHandler(dir string) http.Handler {
	fs := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "" || strings.HasSuffix(p, "/") || strings.EqualFold(p, "data.json") {
			http.NotFound(w, r)
			return
		}
		fs.ServeHTTP(w, r)
	})
}

// ---- error hygiene ----

var uploadPathRe = regexp.MustCompile(`[^\s"']*uploads/[0-9a-f]{16}/`)

// publicErr makes an internal error text safe to show: server paths (data
// dir, upload dirs) are stripped, the rest of the message is kept because for
// parse errors it is what tells the user what is wrong with their file.
func (s *Server) publicErr(err error) string {
	msg := uploadPathRe.ReplaceAllString(err.Error(), "")
	if s.Store != nil && s.Store.DataDir != "" {
		msg = strings.ReplaceAll(msg, s.Store.DataDir, "")
	}
	return msg
}

// serverErr logs the real error and answers with generic text and a short code.
func serverErr(w http.ResponseWriter, r *http.Request, status int, code, public string, err error) {
	log.Printf("[!] %s %s: %s: %v", r.Method, r.URL.Path, code, err)
	writeErrCode(w, status, code, public)
}
