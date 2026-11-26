// Package ids integrates Suricata as a passive intrusion detection sensor:
// configuration and process management, rule-source tracking, EVE JSON
// ingestion into a normalised event schema with device attribution, and
// suppression. Nothing here ever blocks traffic.
package ids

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

// Config is the IDS configuration.
type Config struct {
	Version        int          `json:"version"`
	Interface      string       `json:"interface"` // must be the gateway's LAN interface
	RuleSources    []RuleSource `json:"rule_sources"`
	Devices        []DeviceName `json:"devices,omitempty"`
	Memory         Memory       `json:"memory"`
	QueueSize      int          `json:"queue_size"`
	BatchSize      int          `json:"batch_size"`
	DedupWindowSec int          `json:"dedup_window_seconds"`
	RetentionDays  int          `json:"retention_days"`
}

// RuleSource is one rule file or feed.
type RuleSource struct {
	Name   string `json:"name"`
	Path   string `json:"path,omitempty"`
	URL    string `json:"url,omitempty"` // https only
	MaxAge string `json:"max_age"`
}

// DeviceName gives a LAN address a display name for alert attribution.
type DeviceName struct {
	IP   string `json:"ip"`
	Name string `json:"name"`
}

// Memory caps Suricata's main memory pools, in megabytes.
type Memory struct {
	FlowMB       int `json:"flow_mb"`
	StreamMB     int `json:"stream_mb"`
	ReassemblyMB int `json:"reassembly_mb"`
	DefragMB     int `json:"defrag_mb"`
	HostMB       int `json:"host_mb"`
	MaxPending   int `json:"max_pending_packets"`
}

var sourceName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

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

// MaxAgeOf parses a source's maximum age.
func (s RuleSource) MaxAgeOf() time.Duration {
	d, _ := time.ParseDuration(s.MaxAge)
	return d
}

// Validate checks the configuration against the gateway configuration.
func (c *Config) Validate(gw *config.Config) error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported ids config version %d", c.Version)
	}
	if c.Interface != gw.LAN().Name {
		return fmt.Errorf("interface %q must be the gateway's LAN interface %q: sensing there sees real client addresses before NAT", c.Interface, gw.LAN().Name)
	}
	if len(c.RuleSources) == 0 {
		return fmt.Errorf("at least one rule source is required")
	}
	seen := map[string]bool{}
	for _, s := range c.RuleSources {
		if !sourceName.MatchString(s.Name) || seen[s.Name] {
			return fmt.Errorf("rule source name %q is invalid or duplicated", s.Name)
		}
		seen[s.Name] = true
		if (s.Path == "") == (s.URL == "") {
			return fmt.Errorf("rule source %q: set exactly one of path or url", s.Name)
		}
		if s.URL != "" && !strings.HasPrefix(s.URL, "https://") {
			return fmt.Errorf("rule source %q: url must use https", s.Name)
		}
		if d, err := time.ParseDuration(s.MaxAge); err != nil || d < time.Hour {
			return fmt.Errorf("rule source %q: max_age %q must be at least 1h", s.Name, s.MaxAge)
		}
	}
	lan, err := gw.LAN().Prefix()
	if err != nil {
		return err
	}
	for _, d := range c.Devices {
		a, err := netip.ParseAddr(d.IP)
		if err != nil || !lan.Contains(a) || d.Name == "" {
			return fmt.Errorf("device %q: need a LAN address inside %s and a name", d.IP, lan.Masked())
		}
	}
	for name, v := range map[string][3]int{
		"flow_mb": {c.Memory.FlowMB, 8, 1024}, "stream_mb": {c.Memory.StreamMB, 8, 2048},
		"reassembly_mb": {c.Memory.ReassemblyMB, 8, 2048}, "defrag_mb": {c.Memory.DefragMB, 4, 512},
		"host_mb": {c.Memory.HostMB, 4, 512}, "max_pending_packets": {c.Memory.MaxPending, 64, 65535},
		"queue_size": {c.QueueSize, 16, 1_000_000}, "batch_size": {c.BatchSize, 1, 10_000},
		"retention_days": {c.RetentionDays, 1, 365},
	} {
		if v[0] < v[1] || v[0] > v[2] {
			return fmt.Errorf("%s %d must be between %d and %d", name, v[0], v[1], v[2])
		}
	}
	if c.BatchSize > c.QueueSize {
		return fmt.Errorf("batch_size must not exceed queue_size")
	}
	if c.DedupWindowSec < 0 || c.DedupWindowSec > 3600 {
		return fmt.Errorf("dedup_window_seconds must be between 0 and 3600")
	}
	return nil
}
