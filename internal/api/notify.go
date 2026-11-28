package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/jahin-7/netshield/internal/corr"
	"github.com/jahin-7/netshield/internal/notify"
	"github.com/jahin-7/netshield/internal/response"
)

// notifyEngine opens the notification store with the configured adapter. The
// returned func closes it. A missing configuration file is ErrNotConfigured.
func (b *Backend) notifyEngine() (*notify.Engine, func(), error) {
	if b.NotifyPath == "" || !has(b.NotifyPath) {
		return nil, nil, ErrNotConfigured
	}
	cfg, err := notify.LoadConfig(b.NotifyPath)
	if err != nil {
		return nil, nil, err
	}
	dir := b.path("notify")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	db, err := notify.OpenDB(filepath.Join(dir, "notify.db"))
	if err != nil {
		return nil, nil, err
	}
	e := &notify.Engine{DB: db, Cfg: cfg, Now: b.Now}
	if cfg.Enabled {
		e.N = notify.NewNTFY(cfg.NTFY)
	}
	return e, func() { db.Close() }, nil
}

// Titles are fixed sentences. Nothing from the network goes into them.
const (
	titleFinding = "A security finding needs review."
	titlePending = "A firewall action is waiting for your approval."
	titleActive  = "A firewall response is in effect."
	titleFailed  = "A firewall response failed to apply."
)

// notifyCandidates turns stored findings and responses into alerts.
func (b *Backend) notifyCandidates() ([]notify.Alert, error) {
	var out []notify.Alert
	var errs []error
	since := b.now().Add(-24 * time.Hour).Unix()
	if p := b.path("corr", "corr.db"); has(p) {
		db, err := corr.OpenDB(p)
		if err == nil {
			var l []corr.Finding
			l, err = db.ListFindings(corr.FindingFilter{MinScore: 70, Limit: 200})
			db.Close()
			for _, f := range l {
				if f.LastTS < since {
					continue
				}
				sev := "high"
				if f.Confidence == "corroborated" {
					sev = "critical"
				}
				out = append(out, notify.Alert{Ref: "finding:" + strconv.FormatInt(f.AlertID, 10), Key: "finding:" + f.DeviceIP, Severity: sev, Source: "correlation", Title: titleFinding})
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	if p := filepath.Join(b.path("response"), "response.db"); has(p) {
		db, err := response.OpenDB(p)
		if err == nil {
			var l []response.Action
			l, err = db.List(200, response.StatusPending, response.StatusActive, response.StatusFailed)
			db.Close()
			for _, a := range l {
				if a.CreatedAt.Unix() < since && a.Status != response.StatusPending {
					continue
				}
				al := notify.Alert{Ref: "action:" + strconv.FormatInt(a.ID, 10) + ":" + a.Status, Key: "action:" + a.Kind, Source: "response"}
				switch a.Status {
				case response.StatusPending:
					al.Severity, al.Title = "medium", titlePending
				case response.StatusActive:
					al.Severity, al.Title = "high", titleActive
				default:
					al.Severity, al.Title = "high", titleFailed
				}
				out = append(out, al)
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	out = append(out, b.healthAlerts()...)
	return out, errors.Join(errs...)
}

// NotifyRun is the notification worker's pass: submit new alerts, retry
// failed pushes, send the quiet-hours digest and prune old records. It
// returns how many alerts it submitted.
func (b *Backend) NotifyRun(ctx context.Context) (int, error) {
	e, done, err := b.notifyEngine()
	if err != nil {
		return 0, err
	}
	defer done()
	cands, scanErr := b.notifyCandidates()
	n := 0
	var errs []error
	for _, a := range cands {
		st, err := e.Submit(ctx, a)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if st != "duplicate" {
			n++
		}
	}
	if err := e.Flush(ctx); err != nil {
		errs = append(errs, err)
	}
	if err := e.DB.Prune(b.now(), e.Cfg.RetentionDays); err != nil {
		errs = append(errs, err)
	}
	return n, errors.Join(append(errs, scanErr)...)
}

// NotificationsView is the notifications screen.
type NotificationsView struct {
	Enabled  bool           `json:"enabled"`
	Settings map[string]any `json:"settings"`
	Counts   map[string]int `json:"counts"`
	Inbox    []notify.Entry `json:"inbox"`
}

// Notifications returns the inbox and the non-secret settings.
func (b *Backend) Notifications(limit int) (*NotificationsView, error) {
	e, done, err := b.notifyEngine()
	if err != nil {
		return nil, err
	}
	defer done()
	in, err := e.DB.Inbox(limit)
	if err != nil {
		return nil, err
	}
	counts, err := e.DB.Counts()
	if err != nil {
		return nil, err
	}
	c := e.Cfg
	return &NotificationsView{Enabled: c.Enabled, Counts: counts, Inbox: in, Settings: map[string]any{
		"min_level": c.MinLevel, "quiet_start": c.QuietStart, "quiet_end": c.QuietEnd, "timezone": c.Timezone,
		"critical_bypass_quiet": c.CriticalBypassQuiet, "cooldown_minutes": c.CooldownMinutes, "max_per_hour": c.MaxPerHour,
		"server": ntfyHost(c), "token_configured": c.NTFY.TokenFile != "",
	}}, nil
}

func ntfyHost(c *notify.Config) string {
	if !c.Enabled {
		return ""
	}
	return c.NTFY.URL // the topic and token are never shown
}

// TestNotification sends a test push.
func (b *Backend) TestNotification(ctx context.Context) error {
	e, done, err := b.notifyEngine()
	if err != nil {
		return err
	}
	defer done()
	return e.SendTest(ctx)
}

func (s *Server) notifyRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/v1/notifications", s.read(func(w http.ResponseWriter, r *http.Request, u *Session) {
		v, err := s.Backend.Notifications(qInt(r, "limit", 100, 500))
		if err != nil {
			backendFail(w, r, err)
			return
		}
		writeJSON(w, 200, v)
	}))
	m.HandleFunc("POST /api/v1/notifications/test", s.change("notification-test", func(w http.ResponseWriter, r *http.Request, u *Session) {
		var in confirmed
		if !s.decode(w, r, &in) || !in.need(w, false) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		if err := s.Backend.TestNotification(ctx); err != nil {
			note(r, "error", err.Error())
			backendFail(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	}))
}
