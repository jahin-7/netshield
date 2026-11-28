package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Version is set by the daemon.
var Version = "dev"

// CookieName is the session cookie.
const CookieName = "ns_session"

// Config is the HTTP server configuration.
type Config struct {
	WebDir         string // built dashboard files; empty serves the API only
	CookieSecure   bool   // set the Secure flag (always true behind HTTPS)
	MaxBodyBytes   int64  // JSON request bodies
	MaxUploadBytes int64  // file submissions
}

// Server is the dashboard's HTTP API.
type Server struct {
	Auth    *Auth
	Backend *Backend
	Cfg     Config
	Started time.Time

	mux   *http.ServeMux
	limit *loginLimiter
}

// NewServer wires the routes.
func NewServer(a *Auth, b *Backend, c Config) *Server {
	if c.MaxBodyBytes == 0 {
		c.MaxBodyBytes = 64 << 10
	}
	if c.MaxUploadBytes == 0 {
		c.MaxUploadBytes = 64 << 20
	}
	s := &Server{Auth: a, Backend: b, Cfg: c, Started: time.Now().UTC(), mux: http.NewServeMux(), limit: &loginLimiter{hits: map[string][]time.Time{}}}
	s.routes()
	return s
}

// Handler returns the full handler with the security headers applied.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		s.mux.ServeHTTP(w, r)
	})
}

// ---- helpers ----

type apiError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, apiError{Error: msg, Code: code})
}

// serverError hides internal detail from the client.
func serverError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, ErrNotConfigured) || errors.Is(err, os.ErrNotExist) {
		fail(w, http.StatusNotFound, "not-configured", "this part of NetShield is not set up on this server")
		return
	}
	fail(w, http.StatusInternalServerError, "internal", "the server could not complete the request")
	fmt.Fprintf(os.Stderr, "api: %s %s: %v\n", r.Method, r.URL.Path, err)
}

// userError is a rejection by a validated backend rule; its text is meant for the administrator.
func userError(w http.ResponseWriter, err error) {
	fail(w, http.StatusUnprocessableEntity, "rejected", err.Error())
}

// clientAddr is the address of the client. The API only listens on loopback,
// and Tailscale Serve is the one local proxy in front of it; when a request
// comes from loopback and carries an X-Forwarded-For address, that is the
// tailnet address of the device, which is what rate limits and audit records
// should name. From any other peer the header is ignored, so it cannot be
// used to dodge a limit.
func clientAddr(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		h = r.RemoteAddr
	}
	if a, err := netip.ParseAddr(h); err == nil && a.IsLoopback() {
		if v := forwardedFor(r); v != "" {
			return v
		}
	}
	return h
}

// forwardedFor returns the last X-Forwarded-For entry if it is an IP address.
func forwardedFor(r *http.Request) string {
	v := r.Header.Get("X-Forwarded-For")
	if v == "" {
		return ""
	}
	if i := strings.LastIndex(v, ","); i >= 0 {
		v = v[i+1:]
	}
	a, err := netip.ParseAddr(strings.TrimSpace(v))
	if err != nil {
		return ""
	}
	return a.String()
}

// tailnetUser is the identity Tailscale Serve vouches for, only trusted from loopback.
func tailnetUser(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	if a, err := netip.ParseAddr(h); err != nil || !a.IsLoopback() {
		return ""
	}
	u := r.Header.Get("Tailscale-User-Login")
	if len(u) > 200 || strings.ContainsAny(u, "\r\n") {
		return ""
	}
	return u
}

func clientIP(r *http.Request) netip.Addr {
	a, err := netip.ParseAddr(clientAddr(r))
	if err != nil || !a.Is4() {
		return netip.Addr{}
	}
	return a
}

func (s *Server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		fail(w, http.StatusUnsupportedMediaType, "bad-content-type", "send application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.Cfg.MaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "bad-request", "the request body is not valid")
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		fail(w, http.StatusBadRequest, "bad-request", "the request body is not valid")
		return false
	}
	return true
}

// ---- authentication middleware ----

type ctxKey int

const (
	sessKey ctxKey = iota
	auditKey
)

type auditInfo struct{ Detail map[string]any }

func note(r *http.Request, k string, v any) {
	if a, ok := r.Context().Value(auditKey).(*auditInfo); ok {
		a.Detail[k] = v
	}
}

func (s *Server) session(r *http.Request) (*Session, error) {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return nil, ErrLogin
	}
	return s.Auth.Session(c.Value)
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }

// read serves a GET for any signed-in user.
func (s *Server) read(h func(w http.ResponseWriter, r *http.Request, u *Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, err := s.session(r)
		if err != nil {
			fail(w, http.StatusUnauthorized, "unauthenticated", "sign in to continue")
			return
		}
		h(w, r, u)
	}
}

// adminRead serves a GET that only an administrator may see.
func (s *Server) adminRead(h func(w http.ResponseWriter, r *http.Request, u *Session)) http.HandlerFunc {
	return s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		if u.Role != RoleAdmin {
			fail(w, http.StatusForbidden, "forbidden", "this needs an administrator account")
			return
		}
		h(w, r, u)
	})
}

// change serves an administrator's state-changing request. It requires a
// session, the admin role, the CSRF token, a same-origin request and, for the
// handler's own use, writes an audit record whatever the outcome.
func (s *Server) change(event string, h func(w http.ResponseWriter, r *http.Request, u *Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, err := s.session(r)
		if err != nil {
			fail(w, http.StatusUnauthorized, "unauthenticated", "sign in to continue")
			return
		}
		if !sameOrigin(r) || !equalToken(r.Header.Get("X-CSRF-Token"), u.CSRF) {
			s.Auth.Audit(u.User, u.Role, clientAddr(r), "refused-csrf", map[string]any{"path": r.URL.Path})
			fail(w, http.StatusForbidden, "csrf", "the request did not come from the dashboard")
			return
		}
		if u.Role != RoleAdmin {
			s.Auth.Audit(u.User, u.Role, clientAddr(r), "refused-forbidden", map[string]any{"path": r.URL.Path, "wanted": event})
			fail(w, http.StatusForbidden, "forbidden", "this needs an administrator account")
			return
		}
		info := &auditInfo{Detail: map[string]any{}}
		r = r.WithContext(context.WithValue(r.Context(), auditKey, info))
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		h(sw, r, u)
		info.Detail["status"] = sw.status
		info.Detail["path"] = r.URL.Path
		if err := s.Auth.Audit(u.User, u.Role, clientAddr(r), event, info.Detail); err != nil {
			fmt.Fprintf(os.Stderr, "api: audit write failed: %v\n", err)
		}
	}
}

// sameOrigin accepts a request with no Origin header (not a browser form) or
// an Origin whose host is the host the request was addressed to.
func sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

type loginLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

// allow permits 10 login attempts per address per minute.
func (l *loginLimiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := now.Add(-time.Minute)
	keep := l.hits[ip][:0]
	for _, t := range l.hits[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if len(keep) >= 10 {
		l.hits[ip] = keep
		return false
	}
	l.hits[ip] = append(keep, now)
	if len(l.hits) > 10000 {
		l.hits = map[string][]time.Time{}
	}
	return true
}

// ---- routes ----

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok"})
	})
	m.HandleFunc("POST /api/v1/auth/login", s.login)
	m.HandleFunc("POST /api/v1/auth/logout", s.logout)
	m.HandleFunc("GET /api/v1/auth/me", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		writeJSON(w, 200, map[string]any{"user": u.User, "role": u.Role, "csrf": u.CSRF, "expires": u.Expires})
	}))

	m.HandleFunc("GET /api/v1/overview", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		writeJSON(w, 200, s.Backend.Overview(r.Context()))
	}))

	s.deviceRoutes()
	s.securityRoutes()
	s.networkRoutes()
	s.firewallRoutes()
	s.scannerRoutes()
	s.endpointRoutes()
	s.reportRoutes()
	s.notifyRoutes()
	s.storageRoutes()
	s.remoteRoutes()
	s.systemRoutes()

	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		fail(w, http.StatusNotFound, "not-found", "no such endpoint")
	})
	m.HandleFunc("/", s.static)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string `json:"name"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !sameOrigin(r) {
		fail(w, http.StatusForbidden, "csrf", "the request did not come from the dashboard")
		return
	}
	if !s.decode(w, r, &in) {
		return
	}
	ip := clientAddr(r)
	if !s.limit.allow(ip, time.Now()) {
		fail(w, http.StatusTooManyRequests, "rate-limited", "too many sign-in attempts; wait a minute")
		return
	}
	tok, sess, err := s.Auth.Login(strings.ToLower(strings.TrimSpace(in.Name)), in.Password, in.Code, ip)
	switch {
	case errors.Is(err, ErrLocked):
		fail(w, http.StatusTooManyRequests, "locked", "this account is temporarily locked after repeated failures")
		return
	case errors.Is(err, ErrLogin):
		fail(w, http.StatusUnauthorized, "invalid-credentials", "invalid credentials")
		return
	case err != nil:
		serverError(w, r, err)
		return
	}
	if tu := tailnetUser(r); tu != "" {
		s.Auth.Audit(sess.User, sess.Role, ip, "remote-access", map[string]string{"tailnet_user": tu})
	}
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: tok, Path: "/", HttpOnly: true, Secure: s.Cfg.CookieSecure,
		SameSite: http.SameSiteStrictMode, Expires: sess.Expires})
	writeJSON(w, 200, map[string]any{"user": sess.User, "role": sess.Role, "csrf": sess.CSRF, "expires": sess.Expires})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	u, err := s.session(r)
	if err != nil {
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	if !sameOrigin(r) || !equalToken(r.Header.Get("X-CSRF-Token"), u.CSRF) {
		fail(w, http.StatusForbidden, "csrf", "the request did not come from the dashboard")
		return
	}
	c, _ := r.Cookie(CookieName)
	s.Auth.Logout(c.Value)
	s.Auth.Audit(u.User, u.Role, clientAddr(r), "logout", nil)
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", HttpOnly: true, Secure: s.Cfg.CookieSecure, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// static serves the built dashboard, falling back to index.html so client
// routes survive a reload.
func (s *Server) static(w http.ResponseWriter, r *http.Request) {
	if s.Cfg.WebDir == "" {
		fail(w, http.StatusNotFound, "not-found", "the dashboard files are not installed")
		return
	}
	root := os.DirFS(s.Cfg.WebDir)
	p := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if p == "" {
		p = "index.html"
	}
	if st, err := fs.Stat(root, p); err != nil || st.IsDir() {
		p = "index.html"
	}
	if p == "index.html" {
		w.Header().Set("Cache-Control", "no-store")
	} else if strings.HasPrefix(p, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	http.ServeFileFS(w, r, root, p)
}

// ---- small shared handlers ----

func qInt(r *http.Request, k string, def, max int) int {
	n, err := strconv.Atoi(r.URL.Query().Get(k))
	if err != nil || n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

func (s *Server) systemRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/v1/settings", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		out := map[string]any{
			"version": Version,
			"server":  s.serverHealth(),
			"authentication": map[string]any{
				"password_hash": "argon2id", "totp_required": true, "min_password_length": MinPasswordLen,
				"session_idle_minutes": int(s.Auth.Idle.Minutes()), "session_max_hours": int(s.Auth.Max.Hours()),
				"lockout_after_failures": maxFailures, "lockout_minutes": int(lockDuration.Minutes()),
			},
			"you": map[string]any{"user": u.User, "role": u.Role},
		}
		if u.Role == RoleAdmin {
			users, err := s.Auth.Users()
			if err != nil {
				serverError(w, r, err)
				return
			}
			out["users"] = users
		}
		writeJSON(w, 200, out)
	}))
	m.HandleFunc("GET /api/v1/audit", s.adminRead(func(w http.ResponseWriter, r *http.Request, u *Session) {
		l, err := s.Auth.AuditLog(qInt(r, "limit", 200, 1000))
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{"entries": l})
	}))
}

func (s *Server) serverHealth() map[string]any {
	h := map[string]any{"now": time.Now().UTC(), "started": s.Started, "uptime_seconds": int(time.Since(s.Started).Seconds())}
	var st syscall.Statfs_t
	if err := syscall.Statfs(s.Backend.StateDir, &st); err == nil {
		h["disk_free_bytes"] = st.Bavail * uint64(st.Bsize)
		h["disk_total_bytes"] = st.Blocks * uint64(st.Bsize)
	}
	return h
}
