package endpoint

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Alert is the part of a Wazuh alert this adapter keeps. Raw log lines and
// free-form data fields are deliberately not read.
type Alert struct {
	ID          string // Wazuh's unique alert id
	Time        time.Time
	AgentID     string
	AgentName   string
	AgentIP     string
	RuleID      string
	Level       int
	Description string
	Groups      []string
	// File-integrity details, when the alert comes from syscheck.
	Path     string
	FIMEvent string // added, modified, deleted
	SHA256   string
	Size     int64
}

type wazuhAlert struct {
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Rule      struct {
		ID          string   `json:"id"`
		Level       int      `json:"level"`
		Description string   `json:"description"`
		Groups      []string `json:"groups"`
	} `json:"rule"`
	Agent struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		IP   string `json:"ip"`
	} `json:"agent"`
	Syscheck *struct {
		Path       string `json:"path"`
		Event      string `json:"event"`
		SHA256     string `json:"sha256_after"`
		SizeAfter  string `json:"size_after"`
		SHA256Prev string `json:"sha256_before"`
	} `json:"syscheck"`
}

// ErrNotAlert is returned for JSON that is not a usable Wazuh alert.
var ErrNotAlert = errors.New("not a Wazuh alert")

// ParseAlert reads one Wazuh alert (a line of alerts.json or a webhook body).
func ParseAlert(data []byte) (*Alert, error) {
	var w wazuhAlert
	if err := json.Unmarshal(data, &w); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotAlert, err)
	}
	if w.ID == "" || w.Rule.ID == "" || w.Agent.ID == "" {
		return nil, fmt.Errorf("%w: id, rule.id and agent.id are required", ErrNotAlert)
	}
	if !safeToken(w.ID) || !safeToken(w.Agent.ID) {
		return nil, fmt.Errorf("%w: unexpected characters in an identifier", ErrNotAlert)
	}
	ts, err := time.Parse("2006-01-02T15:04:05.000-0700", w.Timestamp)
	if err != nil {
		if ts, err = time.Parse(time.RFC3339Nano, w.Timestamp); err != nil {
			return nil, fmt.Errorf("%w: bad timestamp %q", ErrNotAlert, w.Timestamp)
		}
	}
	a := &Alert{ID: w.ID, Time: ts.UTC(), AgentID: w.Agent.ID, AgentName: clip(w.Agent.Name, 100), AgentIP: clip(w.Agent.IP, 45),
		RuleID: clip(w.Rule.ID, 16), Level: w.Rule.Level, Description: clip(w.Rule.Description, 200), Groups: w.Rule.Groups}
	if len(a.Groups) > 16 {
		a.Groups = a.Groups[:16]
	}
	if s := w.Syscheck; s != nil {
		a.Path, a.FIMEvent, a.SHA256 = clip(s.Path, 400), clip(s.Event, 16), clip(s.SHA256, 64)
		fmt.Sscanf(s.SizeAfter, "%d", &a.Size)
	}
	return a, nil
}

func safeToken(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (a *Alert) hasGroup(set []string) bool {
	if len(set) == 0 {
		return true
	}
	for _, g := range a.Groups {
		for _, w := range set {
			if g == w {
				return true
			}
		}
	}
	return false
}
