// Package dnsfilter implements NetShield's DNS threat protection: threat-feed
// ingestion with provenance and staleness, per-device policy, allow and deny
// rules with expiry and audit, Unbound configuration generation, query
// logging, and resolver-bypass reporting.
package dnsfilter

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/jahin-7/netshield/internal/config"
)

// Actions a category can have.
const (
	ActionBlock   = "block"
	ActionObserve = "observe" // resolve normally but record "would block"
	ActionAllow   = "allow"
)

// Categories lists the known threat categories. Anything unlisted is "unknown".
var Categories = []string{"malware", "phishing", "c2", "adult", "ads", "unknown"}

// Config is the DNS protection configuration.
type Config struct {
	Version         int               `json:"version"`
	Listen          string            `json:"listen"`   // NetShield's LAN address
	Upstream        []string          `json:"upstream"` // resolvers Unbound forwards to
	HealthName      string            `json:"health_name"`
	Categories      map[string]string `json:"categories"`
	BlockConfidence float64           `json:"block_min_confidence"`
	Feeds           []Feed            `json:"feeds"`
	Devices         []Device          `json:"devices,omitempty"`
	RetentionDays   int               `json:"retention_days"`
}

// Feed is one threat-intelligence source.
type Feed struct {
	Name       string  `json:"name"`
	Category   string  `json:"category"`
	Format     string  `json:"format"` // hosts or domains
	Path       string  `json:"path,omitempty"`
	URL        string  `json:"url,omitempty"` // https only
	Confidence float64 `json:"confidence"`
	MaxAge     string  `json:"max_age"`
}

// Device overrides category actions for one LAN device.
type Device struct {
	IP    string   `json:"ip"`
	Name  string   `json:"name,omitempty"`
	Block []string `json:"block,omitempty"` // categories to block for this device
	Allow []string `json:"allow,omitempty"` // categories to allow for this device
}

var feedName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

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
	return &c, nil
}

func knownCategory(c string) bool {
	for _, k := range Categories {
		if k == c {
			return true
		}
	}
	return false
}

// MaxAgeOf parses a feed's max age.
func (f Feed) MaxAgeOf() time.Duration {
	d, _ := time.ParseDuration(f.MaxAge)
	return d
}

// Action returns the global action for a category; unknown or unlisted
// categories default to observe rather than block.
func (c *Config) Action(category string) string {
	if a, ok := c.Categories[category]; ok {
		return a
	}
	return ActionObserve
}

// Validate checks the configuration against the gateway configuration.
func (c *Config) Validate(gw *config.Config) error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported dns config version %d", c.Version)
	}
	lan, err := gw.LAN().Prefix()
	if err != nil {
		return err
	}
	if a, err := netip.ParseAddr(c.Listen); err != nil || a != lan.Addr() {
		return fmt.Errorf("listen %q must be the LAN gateway address %s (never a wildcard or WAN address)", c.Listen, lan.Addr())
	}
	if len(c.Upstream) == 0 {
		return fmt.Errorf("at least one upstream resolver is required")
	}
	for _, u := range c.Upstream {
		if _, err := netip.ParseAddr(u); err != nil {
			return fmt.Errorf("upstream %q is not an IP address", u)
		}
	}
	if _, ok := NormalizeDomain(c.HealthName); !ok {
		return fmt.Errorf("health_name %q is not a valid domain", c.HealthName)
	}
	for cat, act := range c.Categories {
		if !knownCategory(cat) {
			return fmt.Errorf("unknown category %q", cat)
		}
		if act != ActionBlock && act != ActionObserve && act != ActionAllow {
			return fmt.Errorf("category %q: action %q must be block, observe or allow", cat, act)
		}
	}
	if c.BlockConfidence < 0 || c.BlockConfidence > 1 {
		return fmt.Errorf("block_min_confidence must be between 0 and 1")
	}
	if c.RetentionDays < 1 || c.RetentionDays > 365 {
		return fmt.Errorf("retention_days must be between 1 and 365")
	}
	seen := map[string]bool{}
	for _, f := range c.Feeds {
		if !feedName.MatchString(f.Name) || seen[f.Name] {
			return fmt.Errorf("feed name %q is invalid or duplicated", f.Name)
		}
		seen[f.Name] = true
		if !knownCategory(f.Category) {
			return fmt.Errorf("feed %q: unknown category %q", f.Name, f.Category)
		}
		if f.Format != "hosts" && f.Format != "domains" {
			return fmt.Errorf("feed %q: format must be hosts or domains", f.Name)
		}
		if (f.Path == "") == (f.URL == "") {
			return fmt.Errorf("feed %q: set exactly one of path or url", f.Name)
		}
		if f.URL != "" && !strings.HasPrefix(f.URL, "https://") {
			return fmt.Errorf("feed %q: url must use https", f.Name)
		}
		if f.Confidence < 0 || f.Confidence > 1 {
			return fmt.Errorf("feed %q: confidence must be between 0 and 1", f.Name)
		}
		if d, err := time.ParseDuration(f.MaxAge); err != nil || d < time.Hour {
			return fmt.Errorf("feed %q: max_age %q must be a duration of at least 1h", f.Name, f.MaxAge)
		}
	}
	devs := map[string]bool{}
	for _, d := range c.Devices {
		a, err := netip.ParseAddr(d.IP)
		if err != nil || !a.Is4() || !lan.Contains(a) || a == lan.Addr() {
			return fmt.Errorf("device ip %q must be a client address inside %s", d.IP, lan.Masked())
		}
		if devs[d.IP] {
			return fmt.Errorf("duplicate device %s", d.IP)
		}
		devs[d.IP] = true
		for _, list := range [][]string{d.Block, d.Allow} {
			for _, cat := range list {
				if !knownCategory(cat) {
					return fmt.Errorf("device %s: unknown category %q", d.IP, cat)
				}
			}
		}
	}
	return nil
}
