package notify

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// maxAttempts is how many times one push is tried before it stays failed.
const maxAttempts = 3

// Engine decides whether an alert is pushed and records what happened.
type Engine struct {
	DB  *DB
	N   Notifier
	Cfg *Config
	Now func() time.Time
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

// Submit records an alert in the inbox and pushes it unless a rule holds it
// back. It returns the delivery status. An alert whose Ref was seen before is
// ignored, so scanning the same events twice never sends twice.
func (e *Engine) Submit(ctx context.Context, a Alert) (string, error) {
	if Rank(a.Severity) < 0 {
		return "", fmt.Errorf("unknown severity %q", a.Severity)
	}
	now := e.now()
	a.TS = now.Unix()
	id, err := e.DB.insertAlert(a)
	if err != nil {
		return "", err
	}
	if id == 0 {
		return "duplicate", nil
	}
	status, errText := e.decide(ctx, a, now)
	attempts := 0
	if status == Sent || status == Failed {
		attempts = 1
	}
	return status, e.DB.addDelivery(id, now, status, attempts, errText)
}

// decide applies the rules in order: disabled, threshold, cooldown, quiet
// hours, rate limit, then the push itself.
func (e *Engine) decide(ctx context.Context, a Alert, now time.Time) (string, string) {
	c := e.Cfg
	switch {
	case !c.Enabled || e.N == nil:
		return Disabled, ""
	case Rank(a.Severity) < Rank(c.MinLevel):
		return BelowThreshold, ""
	}
	last, err := e.DB.lastSentFor(a.Key)
	if err != nil {
		return Failed, "database: " + err.Error()
	}
	if last != 0 && now.Sub(time.Unix(last, 0)) < time.Duration(c.CooldownMinutes)*time.Minute {
		return SuppressedCooldown, ""
	}
	if c.Quiet(now) && !(c.CriticalBypassQuiet && a.Severity == "critical") {
		return Held, ""
	}
	n, err := e.DB.sentSince(now.Add(-time.Hour))
	if err != nil {
		return Failed, "database: " + err.Error()
	}
	if n >= c.MaxPerHour {
		return SuppressedRate, ""
	}
	return e.push(ctx, a)
}

func (e *Engine) message(a Alert) Message {
	return Message{
		Title:    "NetShield: " + a.Severity + " alert",
		Body:     a.Title + " Open the dashboard to review.",
		Severity: a.Severity,
		Click:    strings.TrimRight(e.Cfg.DashboardURL, "/"),
	}
}

func (e *Engine) push(ctx context.Context, a Alert) (string, string) {
	if err := e.N.Send(ctx, e.message(a)); err != nil {
		return Failed, err.Error()
	}
	return Sent, ""
}

// Flush does the periodic work: retries failed pushes, and once quiet hours
// end sends a single digest for what was held. Run it from a timer.
func (e *Engine) Flush(ctx context.Context) error {
	c := e.Cfg
	if !c.Enabled || e.N == nil {
		return nil
	}
	now := e.now()
	failed, err := e.DB.byStatus(Failed, 50)
	if err != nil {
		return err
	}
	for _, f := range failed {
		if f.Attempts >= maxAttempts || now.Sub(time.Unix(f.TS, 0)) > 24*time.Hour {
			continue
		}
		if c.Quiet(now) && !(c.CriticalBypassQuiet && f.Severity == "critical") {
			continue
		}
		st, msg := e.push(ctx, f.Alert)
		if err := e.DB.setDelivery(f.did, now, st, f.Attempts+1, msg); err != nil {
			return err
		}
	}
	if c.Quiet(now) {
		return nil
	}
	held, err := e.DB.byStatus(Held, 1000)
	if err != nil || len(held) == 0 {
		return err
	}
	top := "low"
	for _, h := range held {
		if Rank(h.Severity) > Rank(top) {
			top = h.Severity
		}
	}
	msg := Message{
		Title:    "NetShield: " + top + " alert",
		Body:     fmt.Sprintf("%d alert(s) were held during quiet hours. Open the dashboard to review.", len(held)),
		Severity: top,
		Click:    strings.TrimRight(c.DashboardURL, "/"),
	}
	if err := e.N.Send(ctx, msg); err != nil {
		return fmt.Errorf("digest not sent, alerts stay held: %w", err)
	}
	for _, h := range held {
		if err := e.DB.setDelivery(h.did, now, HeldSent, 1, ""); err != nil {
			return err
		}
	}
	return nil
}

// SendTest pushes a test message through the real adapter.
func (e *Engine) SendTest(ctx context.Context) error {
	if !e.Cfg.Enabled || e.N == nil {
		return fmt.Errorf("notifications are not enabled")
	}
	return e.N.Send(ctx, Message{Title: "NetShield: test", Body: "This is a test notification. Nothing needs attention.", Severity: "low", Click: strings.TrimRight(e.Cfg.DashboardURL, "/")})
}
