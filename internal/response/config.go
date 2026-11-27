// Package response is NetShield's enforcement policy service. It is the only
// code that blocks anything on its own account. It is off until an
// administrator approves an action, uses one NetShield-owned nftables table,
// gives every action an expiry, a reason and an audit trail, and refuses to
// touch the gateway, its upstream, or any address on the protected list.
package response

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
)

// Config is the response policy configuration.
type Config struct {
	Version           int      `json:"version"`
	Protected         []string `json:"protected"`            // addresses or networks that can never be blocked (admin hosts, upstream DNS)
	DefaultTTLSeconds int      `json:"default_ttl_seconds"`  // used when a request names no expiry
	MaxTTLSeconds     int      `json:"max_ttl_seconds"`      // longest allowed expiry
	MaxActive         int      `json:"max_active"`           // active plus pending actions
	MinBlockPrefixLen int      `json:"min_block_prefix_len"` // refuse remote networks broader than this
}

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

// Validate checks ranges and the protected list.
func (c *Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported response config version %d", c.Version)
	}
	if c.MaxTTLSeconds < 60 || c.MaxTTLSeconds > 90*86400 {
		return fmt.Errorf("max_ttl_seconds %d out of range 60..7776000", c.MaxTTLSeconds)
	}
	if c.DefaultTTLSeconds < 60 || c.DefaultTTLSeconds > c.MaxTTLSeconds {
		return fmt.Errorf("default_ttl_seconds %d must be between 60 and max_ttl_seconds", c.DefaultTTLSeconds)
	}
	if c.MaxActive < 1 || c.MaxActive > 5000 {
		return fmt.Errorf("max_active %d out of range 1..5000", c.MaxActive)
	}
	if c.MinBlockPrefixLen < 8 || c.MinBlockPrefixLen > 32 {
		return fmt.Errorf("min_block_prefix_len %d out of range 8..32", c.MinBlockPrefixLen)
	}
	for _, p := range c.Protected {
		if _, err := ParseTarget(p); err != nil {
			return fmt.Errorf("protected %q: %w", p, err)
		}
	}
	return nil
}

// ParseTarget parses an IPv4 address or network into a prefix.
func ParseTarget(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		if !a.Is4() {
			return netip.Prefix{}, fmt.Errorf("%q is not IPv4 (IPv6 is blocked at the gateway)", s)
		}
		return netip.PrefixFrom(a, 32), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%q is not an IPv4 address or network", s)
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("%q has host bits set; use %s", s, p.Masked())
	}
	return p, nil
}
