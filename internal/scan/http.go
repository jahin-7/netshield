package scan

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// Server is the local upload endpoint. It listens on loopback only and
// requires a bearer token; the dashboard's accounts replace the token later.
type Server struct {
	Svc   *Service
	Token string
}

// Handler returns the endpoint's routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/scan", s.auth(s.upload))
	mux.HandleFunc("GET /v1/scans/{id}", s.auth(s.get))
	return mux
}

// HTTPServer wraps the handler with timeouts and size limits for the
// listener.
func (s *Server) HTTPServer(addr string) *http.Server {
	t := time.Duration(s.Svc.Cfg.TimeoutSeconds) * time.Second
	return &http.Server{
		Addr: addr, Handler: s.Handler(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: t,
		WriteTimeout:   t + time.Duration(s.Svc.Cfg.Engine.StartSeconds)*time.Second + 10*time.Second,
		IdleTimeout:    30 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if s.Token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or wrong token"})
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) upload(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > s.Svc.Cfg.MaxBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "file exceeds the size limit"})
		return
	}
	rec, err := s.Svc.Scan(r.Context(), r.Body, r.URL.Query().Get("name"), "http")
	switch {
	case errors.Is(err, ErrRateLimited):
		w.Header().Set("Retry-After", "60")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrBusy):
		w.Header().Set("Retry-After", "5")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
	case rec != nil && rec.Verdict == VerdictRejected:
		code := http.StatusUnprocessableEntity
		if rec.Reason == "too-large" {
			code = http.StatusRequestEntityTooLarge
		}
		writeJSON(w, code, rec)
	case err != nil && rec == nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "scan failed"})
	default:
		// A scan that could not complete still returns its record, with verdict
		// "error": the file is held, never reported clean.
		writeJSON(w, http.StatusOK, rec)
	}
}

func (s *Server) get(w http.ResponseWriter, r *http.Request) {
	rec, err := s.Svc.DB.Get(r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such scan"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "lookup failed"})
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// IdleStop stops the on-demand engine after IdleStopSeconds without a scan,
// returning the memory it holds. It runs until ctx ends.
func (s *Service) IdleStop(ctx context.Context) {
	idle := time.Duration(s.Cfg.Engine.IdleStopSeconds) * time.Second
	if s.Engine == nil || idle == 0 {
		return
	}
	if s.LastUsed().IsZero() {
		s.touch() // an engine started by another process idles from now
	}
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if s.now().Sub(s.LastUsed()) > idle {
				if _, ok := s.Engine.Running(); ok {
					s.mu.Lock()
					_ = s.Engine.Stop()
					s.mu.Unlock()
					_ = s.DB.Audit(s.now(), "system", "engine-idle-stop", "", map[string]int{"idle_seconds": int(idle.Seconds())})
				}
			}
		}
	}
}
