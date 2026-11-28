// Package notify delivers short, content-free alerts to the owner's phone. It
// sends to a self-hosted ntfy server reached over the private network. A
// message carries a severity and a link to the dashboard, never a device
// name, address, domain or file name: whoever can read a lock-screen or a
// push relay learns that something needs attention, and nothing else.
package notify

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Severity levels, lowest first.
var levels = []string{"info", "low", "medium", "high", "critical"}

// Rank orders a severity; an unknown one ranks as -1.
func Rank(s string) int {
	for i, l := range levels {
		if l == s {
			return i
		}
	}
	return -1
}

// Config is the notification configuration.
type Config struct {
	Version             int    `json:"version"`
	Enabled             bool   `json:"enabled"`
	NTFY                NTFY   `json:"ntfy"`
	MinLevel            string `json:"min_level"`             // alerts below this are kept in the inbox but not pushed
	QuietStart          string `json:"quiet_start"`           // local HH:MM
	QuietEnd            string `json:"quiet_end"`             // local HH:MM; start == end means no quiet hours
	Timezone            string `json:"timezone"`              // for quiet hours
	CriticalBypassQuiet bool   `json:"critical_bypass_quiet"` // critical alerts are pushed during quiet hours
	CooldownMinutes     int    `json:"cooldown_minutes"`      // one push per alert key in this time
	MaxPerHour          int    `json:"max_per_hour"`          // pushes per hour, whatever the key
	DashboardURL        string `json:"dashboard_url"`         // link target, for example the Tailscale Serve address
	RetentionDays       int    `json:"retention_days"`
}

// NTFY is the ntfy server and topic.
type NTFY struct {
	URL       string `json:"url"`        // https://host, or http:// only on loopback or the tailnet
	Topic     string `json:"topic"`      // acts like a password on a shared server
	TokenFile string `json:"token_file"` // optional access token, absolute path, mode 0600
}

var topicRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// LoadConfig reads a configuration file, rejecting unknown fields.
func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	return &c, c.Validate()
}

// privateHost reports whether plain HTTP to host stays on this machine or the
// tailnet, where WireGuard already encrypts it.
func privateHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".ts.net") {
		return true
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return a.IsLoopback() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

func parseClock(s string) (int, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, fmt.Errorf("%q is not HH:MM", s)
	}
	return t.Hour()*60 + t.Minute(), nil
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported notification config version %d", c.Version)
	}
	if Rank(c.MinLevel) < 0 {
		return fmt.Errorf("min_level must be one of %v", levels)
	}
	if _, err := parseClock(c.QuietStart); err != nil {
		return fmt.Errorf("quiet_start: %w", err)
	}
	if _, err := parseClock(c.QuietEnd); err != nil {
		return fmt.Errorf("quiet_end: %w", err)
	}
	if _, err := time.LoadLocation(c.Timezone); err != nil || c.Timezone == "" {
		return fmt.Errorf("timezone %q is not a known timezone", c.Timezone)
	}
	if c.CooldownMinutes < 1 || c.CooldownMinutes > 24*60 {
		return fmt.Errorf("cooldown_minutes must be 1 to 1440")
	}
	if c.MaxPerHour < 1 || c.MaxPerHour > 120 {
		return fmt.Errorf("max_per_hour must be 1 to 120")
	}
	if c.RetentionDays < 1 {
		return fmt.Errorf("retention_days must be at least 1")
	}
	if c.DashboardURL != "" {
		u, err := url.Parse(c.DashboardURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			return fmt.Errorf("dashboard_url must be an http(s) URL without credentials")
		}
	}
	if !c.Enabled {
		return nil
	}
	u, err := url.Parse(c.NTFY.URL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("ntfy.url must be a plain server address such as https://ntfy.example")
	}
	switch u.Scheme {
	case "https":
	case "http":
		host, _, err := net.SplitHostPort(u.Host)
		if err != nil {
			host = u.Hostname()
		}
		if !privateHost(host) {
			return fmt.Errorf("ntfy.url uses plain http to %q; use https, or an address on this machine or the tailnet", host)
		}
	default:
		return fmt.Errorf("ntfy.url must be http or https")
	}
	if !topicRe.MatchString(c.NTFY.Topic) {
		return fmt.Errorf("ntfy.topic must be 8 to 64 letters, digits, - or _ (a long random name; it is the only secret on an open server)")
	}
	if c.NTFY.TokenFile != "" && !filepath.IsAbs(c.NTFY.TokenFile) {
		return fmt.Errorf("ntfy.token_file must be an absolute path")
	}
	return nil
}

// Loc returns the quiet-hours timezone.
func (c *Config) Loc() *time.Location {
	l, err := time.LoadLocation(c.Timezone)
	if err != nil {
		return time.UTC
	}
	return l
}

// Quiet reports whether t falls in the quiet hours.
func (c *Config) Quiet(t time.Time) bool {
	s, _ := parseClock(c.QuietStart)
	e, _ := parseClock(c.QuietEnd)
	if s == e {
		return false
	}
	l := t.In(c.Loc())
	m := l.Hour()*60 + l.Minute()
	if s < e {
		return m >= s && m < e
	}
	return m >= s || m < e
}
