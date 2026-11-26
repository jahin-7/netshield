package diag

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"
)

// Target is a named probe destination.
type Target struct {
	Name    string `json:"name"`
	Target  string `json:"target"`
	Medium  string `json:"medium,omitempty"`  // lan devices: wired, wifi, unknown
	Primary bool   `json:"primary,omitempty"` // dns resolvers
}

// LinkSpec names an interface whose link details should be read.
type LinkSpec struct {
	Iface string `json:"iface"`
	Kind  string `json:"kind"` // ethernet or wifi
}

// Config is the diagnostics configuration.
type Config struct {
	Version    int         `json:"version"`
	Timezone   string      `json:"timezone,omitempty"` // report display zone, default Asia/Dhaka
	Upstream   *Target     `json:"upstream,omitempty"`
	External   []Target    `json:"external"`
	DNS        DNSConfig   `json:"dns"`
	TCP        []Target    `json:"tcp,omitempty"`
	LANDevices []Target    `json:"lan_devices,omitempty"`
	Links      []LinkSpec  `json:"links,omitempty"`
	Interfaces []string    `json:"interfaces,omitempty"`
	Thresholds *Thresholds `json:"thresholds,omitempty"`
}

// DNSConfig lists the lookup name and the resolvers to compare.
type DNSConfig struct {
	Query     string   `json:"query"`
	Resolvers []Target `json:"resolvers"`
}

// LoadConfig reads and validates a diagnostics configuration.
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

// Location returns the report time zone.
func (c *Config) Location() *time.Location {
	name := c.Timezone
	if name == "" {
		name = "Asia/Dhaka"
	}
	if loc, err := time.LoadLocation(name); err == nil {
		return loc
	}
	return time.UTC
}

// Th returns the configured thresholds or the defaults.
func (c *Config) Th() Thresholds {
	if c.Thresholds != nil {
		return *c.Thresholds
	}
	return DefaultThresholds()
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported diagnostics config version %d", c.Version)
	}
	if len(c.External) == 0 {
		return fmt.Errorf("at least one external target is required")
	}
	seen := map[string]bool{}
	checkIP := func(group string, ts []Target) error {
		for _, t := range ts {
			if t.Name == "" || seen[group+"/"+t.Name] {
				return fmt.Errorf("%s: empty or duplicate name %q", group, t.Name)
			}
			seen[group+"/"+t.Name] = true
			if _, err := netip.ParseAddr(t.Target); err != nil {
				return fmt.Errorf("%s %q: target %q is not an IP address", group, t.Name, t.Target)
			}
			switch t.Medium {
			case "", "wired", "wifi", "unknown":
			default:
				return fmt.Errorf("%s %q: medium %q must be wired, wifi or unknown", group, t.Name, t.Medium)
			}
		}
		return nil
	}
	if c.Upstream != nil {
		if err := checkIP("upstream", []Target{*c.Upstream}); err != nil {
			return err
		}
	}
	for g, ts := range map[string][]Target{"external": c.External, "lan_devices": c.LANDevices, "dns": c.DNS.Resolvers} {
		if err := checkIP(g, ts); err != nil {
			return err
		}
	}
	for _, t := range c.TCP {
		if _, _, err := net.SplitHostPort(t.Target); err != nil {
			return fmt.Errorf("tcp %q: target %q must be host:port", t.Name, t.Target)
		}
	}
	if len(c.DNS.Resolvers) > 0 && c.DNS.Query == "" {
		return fmt.Errorf("dns.query is required when resolvers are configured")
	}
	for _, l := range c.Links {
		if l.Kind != "ethernet" && l.Kind != "wifi" {
			return fmt.Errorf("link %q: kind must be ethernet or wifi", l.Iface)
		}
	}
	return nil
}
