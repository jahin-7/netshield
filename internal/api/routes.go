package api

import (
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

type confirmed struct {
	Confirm bool   `json:"confirm"`
	Reason  string `json:"reason"`
}

// need rejects a change that was not explicitly confirmed or has no reason.
func (c confirmed) need(w http.ResponseWriter, reason bool) bool {
	if !c.Confirm {
		fail(w, http.StatusBadRequest, "confirmation-required", "this action needs explicit confirmation")
		return false
	}
	if reason && (strings.TrimSpace(c.Reason) == "" || utf8.RuneCountInString(c.Reason) > 300) {
		fail(w, http.StatusBadRequest, "reason-required", "give a reason of up to 300 characters")
		return false
	}
	return true
}

func backendFail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, ErrNotConfigured) || errors.Is(err, os.ErrNotExist) {
		serverError(w, r, err)
		return
	}
	userError(w, err)
}

func pathID(r *http.Request) (int64, bool) {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return n, err == nil && n > 0
}

func (s *Server) deviceRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/v1/devices", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		l, err := s.Backend.Devices()
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{"devices": l, "as_of": s.Backend.now(), "online_window_minutes": int(onlineWindow.Minutes())})
	}))
	m.HandleFunc("POST /api/v1/devices/{mac}/name", s.change("device-rename", func(w http.ResponseWriter, r *http.Request, u *Session) {
		var in struct {
			Name string `json:"name"`
		}
		if !s.decode(w, r, &in) {
			return
		}
		note(r, "mac", r.PathValue("mac"))
		note(r, "name", in.Name)
		if err := s.Backend.SetDeviceName(r.PathValue("mac"), in.Name); err != nil {
			backendFail(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	}))
	m.HandleFunc("POST /api/v1/devices/{mac}/group", s.change("device-group", func(w http.ResponseWriter, r *http.Request, u *Session) {
		var in struct {
			Group string `json:"group"`
		}
		if !s.decode(w, r, &in) {
			return
		}
		note(r, "mac", r.PathValue("mac"))
		note(r, "group", in.Group)
		if err := s.Backend.SetDeviceGroup(r.PathValue("mac"), in.Group); err != nil {
			backendFail(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	}))
}

func (s *Server) securityRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/v1/security/alerts", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		q := r.URL.Query()
		l, err := s.Backend.Alerts(AlertQuery{Device: q.Get("device"), Level: q.Get("level"), Suppressed: q.Get("suppressed") == "1", Limit: qInt(r, "limit", 200, 1000)})
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{"alerts": l, "as_of": s.Backend.now()})
	}))
	m.HandleFunc("GET /api/v1/security/findings", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		q := r.URL.Query()
		l, err := s.Backend.Findings(q.Get("device"), q.Get("level"), qInt(r, "limit", 200, 1000))
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{"findings": l, "as_of": s.Backend.now(), "note": "A score is an indicator with its reasons, not proof of compromise."})
	}))
	m.HandleFunc("GET /api/v1/security/findings/{id}", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		id, ok := pathID(r)
		if !ok {
			fail(w, http.StatusBadRequest, "bad-request", "bad id")
			return
		}
		f, err := s.Backend.Finding(id)
		if err != nil {
			serverError(w, r, err)
			return
		}
		if f == nil {
			fail(w, http.StatusNotFound, "not-found", "no finding for that alert (correlation may not have run yet)")
			return
		}
		writeJSON(w, 200, f)
	}))
	m.HandleFunc("GET /api/v1/security/sensor", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		st, err := s.Backend.IDSStatus(r.Context())
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, 200, st)
	}))
}

func (s *Server) networkRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/v1/bandwidth", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		v, err := s.Backend.Bandwidth(r.Context())
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, 200, v)
	}))
	m.HandleFunc("GET /api/v1/dns", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		v, err := s.Backend.DNS(r.Context())
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, 200, v)
	}))
	m.HandleFunc("GET /api/v1/dns/queries", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		q := r.URL.Query()
		l, err := s.Backend.DNSQueries(q.Get("device"), q.Get("decision"), qInt(r, "limit", 200, 1000))
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{"queries": l})
	}))
}

func (s *Server) firewallRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/v1/firewall", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		v, err := s.Backend.Firewall(r.Context())
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, 200, v)
	}))
	m.HandleFunc("GET /api/v1/firewall/audit", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		l, err := s.Backend.FirewallAudit(qInt(r, "limit", 100, 500))
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{"entries": l})
	}))
	m.HandleFunc("POST /api/v1/firewall/actions", s.change("firewall-propose", func(w http.ResponseWriter, r *http.Request, u *Session) {
		var in struct {
			ProposeRequest
			Confirm bool `json:"confirm"`
		}
		if !s.decode(w, r, &in) {
			return
		}
		note(r, "kind", in.Kind)
		note(r, "target", in.Target)
		note(r, "reason", in.Reason)
		if !(confirmed{Confirm: in.Confirm, Reason: in.Reason}).need(w, true) {
			return
		}
		a, err := s.Backend.ProposeAction(r.Context(), u.User, clientIP(r), in.ProposeRequest)
		if err != nil {
			backendFail(w, r, err)
			return
		}
		note(r, "action", a.ID)
		writeJSON(w, 200, map[string]any{"action": a, "warnings": a.Warnings})
	}))
	m.HandleFunc("POST /api/v1/firewall/actions/{id}/approve", s.change("firewall-approve", func(w http.ResponseWriter, r *http.Request, u *Session) {
		id, ok := pathID(r)
		var in confirmed
		if !ok || !s.decode(w, r, &in) || !in.need(w, false) {
			if !ok {
				fail(w, http.StatusBadRequest, "bad-request", "bad id")
			}
			return
		}
		note(r, "action", id)
		a, err := s.Backend.ApproveAction(r.Context(), u.User, clientIP(r), id)
		if err != nil {
			backendFail(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{"action": a, "warnings": a.Warnings})
	}))
	for _, op := range []string{"reject", "lift"} {
		op := op
		m.HandleFunc("POST /api/v1/firewall/actions/{id}/"+op, s.change("firewall-"+op, func(w http.ResponseWriter, r *http.Request, u *Session) {
			id, ok := pathID(r)
			var in confirmed
			if !ok {
				fail(w, http.StatusBadRequest, "bad-request", "bad id")
				return
			}
			if !s.decode(w, r, &in) || !in.need(w, true) {
				return
			}
			note(r, "action", id)
			note(r, "reason", in.Reason)
			var err error
			if op == "reject" {
				err = s.Backend.RejectAction(u.User, id, in.Reason)
			} else {
				err = s.Backend.LiftAction(r.Context(), u.User, id, in.Reason)
			}
			if err != nil {
				backendFail(w, r, err)
				return
			}
			writeJSON(w, 200, map[string]bool{"ok": true})
		}))
	}
}

func (s *Server) scannerRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/v1/scanner", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		v, err := s.Backend.Scanner(r.Context())
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, 200, v)
	}))
	m.HandleFunc("GET /api/v1/scanner/{id}", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		v, err := s.Backend.ScanRecord(r.PathValue("id"))
		if err != nil || v == nil {
			fail(w, http.StatusNotFound, "not-found", "no such scan")
			return
		}
		writeJSON(w, 200, v)
	}))
	// The file arrives as the raw request body (not multipart); the scanner
	// streams it to private storage and applies its own size limit.
	m.HandleFunc("POST /api/v1/scanner/upload", s.change("scan-upload", func(w http.ResponseWriter, r *http.Request, u *Session) {
		name := r.URL.Query().Get("name")
		if name == "" || len(name) > 255 {
			fail(w, http.StatusBadRequest, "bad-request", "name the file (up to 255 characters)")
			return
		}
		note(r, "name", name)
		body := http.MaxBytesReader(w, r.Body, s.Cfg.MaxUploadBytes)
		sc, err := s.Backend.Upload(r.Context(), body, name, u.User)
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) || errors.Is(err, io.ErrUnexpectedEOF) {
				fail(w, http.StatusRequestEntityTooLarge, "too-large", "the file is larger than the upload limit")
				return
			}
			backendFail(w, r, err)
			return
		}
		note(r, "scan", sc.ID)
		note(r, "verdict", sc.Verdict)
		writeJSON(w, 200, sc)
	}))
	for _, op := range []string{"release", "delete"} {
		op := op
		m.HandleFunc("POST /api/v1/scanner/{id}/"+op, s.change("scan-"+op, func(w http.ResponseWriter, r *http.Request, u *Session) {
			var in confirmed
			if !s.decode(w, r, &in) || !in.need(w, true) {
				return
			}
			note(r, "scan", r.PathValue("id"))
			note(r, "reason", in.Reason)
			var err error
			var loc string
			if op == "release" {
				loc, err = s.Backend.ReleaseScan(r.PathValue("id"), u.User, in.Reason)
			} else {
				err = s.Backend.DeleteScan(r.PathValue("id"), u.User, in.Reason)
			}
			if err != nil {
				backendFail(w, r, err)
				return
			}
			writeJSON(w, 200, map[string]any{"ok": true, "location": loc})
		}))
	}
}

func (s *Server) endpointRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/v1/endpoints", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		v, err := s.Backend.Endpoints()
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, 200, v)
	}))
	m.HandleFunc("GET /api/v1/endpoints/events", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		q := r.URL.Query()
		l, err := s.Backend.EndpointEvents(q.Get("device"), q.Get("agent"), qInt(r, "limit", 200, 1000))
		if err != nil {
			serverError(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{"events": l})
	}))
	m.HandleFunc("POST /api/v1/endpoints/agents/{id}/approve", s.change("endpoint-approve", func(w http.ResponseWriter, r *http.Request, u *Session) {
		var in struct {
			confirmed
			Device string `json:"device"`
			Note   string `json:"note"`
		}
		if !s.decode(w, r, &in) || !in.confirmed.need(w, false) {
			return
		}
		if strings.TrimSpace(in.Note) == "" {
			fail(w, http.StatusBadRequest, "reason-required", "record the device owner's consent in the note")
			return
		}
		note(r, "agent", r.PathValue("id"))
		note(r, "device", in.Device)
		note(r, "consent", in.Note)
		if err := s.Backend.ApproveAgent(r.PathValue("id"), in.Device, u.User, in.Note); err != nil {
			backendFail(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	}))
	m.HandleFunc("POST /api/v1/endpoints/agents/{id}/revoke", s.change("endpoint-revoke", func(w http.ResponseWriter, r *http.Request, u *Session) {
		var in confirmed
		if !s.decode(w, r, &in) || !in.need(w, true) {
			return
		}
		note(r, "agent", r.PathValue("id"))
		note(r, "reason", in.Reason)
		if err := s.Backend.RevokeAgent(r.PathValue("id"), u.User, in.Reason); err != nil {
			backendFail(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	}))
}
