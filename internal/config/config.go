// Package config defines NetShield's declarative gateway configuration and
// the validation that keeps it away from interfaces it must not touch.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"time"
)

// Roles an interface can have.
const (
	RoleWAN = "wan"
	RoleLAN = "lan"
)

// Config is the gateway configuration.
type Config struct {
	Version    int         `json:"version"`
	Interfaces []Interface `json:"interfaces"`
	NAT        bool        `json:"nat"`
	IPv6       string      `json:"ipv6"` // only "block" is supported
}

// Interface is one interface and its role.
type Interface struct {
	Name    string `json:"name"`
	Role    string `json:"role"`
	Address string `json:"address"`           // CIDR, for example 10.99.1.1/24
	Gateway string `json:"gateway,omitempty"` // WAN only
	DHCP    *DHCP  `json:"dhcp,omitempty"`    // LAN only
}

// DHCP describes the lease pool served on a LAN interface.
type DHCP struct {
	RangeStart string   `json:"range_start"`
	RangeEnd   string   `json:"range_end"`
	Lease      string   `json:"lease"`
	DNS        []string `json:"dns,omitempty"`
}

// Policy decides which interface names may be managed. It is chosen by the
// caller (a command-line mode), never by the configuration file itself.
type Policy struct {
	NamePattern *regexp.Regexp
}

// LabPolicy only permits the namespace lab's interfaces.
func LabPolicy() Policy {
	return Policy{NamePattern: regexp.MustCompile(`^nsl-[a-z0-9-]+$`)}
}

// Load reads and decodes a configuration file, rejecting unknown fields.
func Load(path string) (*Config, error) {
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

// WAN returns the WAN interface. Validate guarantees exactly one.
func (c *Config) WAN() Interface { return c.byRole(RoleWAN) }

// LAN returns the LAN interface. Validate guarantees exactly one.
func (c *Config) LAN() Interface { return c.byRole(RoleLAN) }

func (c *Config) byRole(role string) Interface {
	for _, i := range c.Interfaces {
		if i.Role == role {
			return i
		}
	}
	return Interface{}
}

// Prefix returns the parsed address with its network prefix.
func (i Interface) Prefix() (netip.Prefix, error) { return netip.ParsePrefix(i.Address) }

// Validate checks the configuration against a policy. It reports the first
// problem found.
func (c *Config) Validate(p Policy) error {
	if p.NamePattern == nil {
		return errors.New("no interface policy: refusing to validate")
	}
	if c.Version != 1 {
		return fmt.Errorf("unsupported config version %d", c.Version)
	}
	if c.IPv6 != "block" {
		return fmt.Errorf(`ipv6 must be "block" (got %q); dual-stack is not supported yet`, c.IPv6)
	}
	seen := map[string]bool{}
	var wans, lans int
	var prefixes []netip.Prefix
	for _, i := range c.Interfaces {
		if len(i.Name) == 0 || len(i.Name) > 15 {
			return fmt.Errorf("interface name %q must be 1-15 characters", i.Name)
		}
		if !p.NamePattern.MatchString(i.Name) {
			return fmt.Errorf("interface %q is not permitted by the current mode", i.Name)
		}
		if seen[i.Name] {
			return fmt.Errorf("duplicate interface %q", i.Name)
		}
		seen[i.Name] = true
		pfx, err := i.Prefix()
		if err != nil || !pfx.Addr().Is4() {
			return fmt.Errorf("interface %q: address %q must be an IPv4 CIDR", i.Name, i.Address)
		}
		for _, o := range prefixes {
			if o.Masked().Overlaps(pfx.Masked()) {
				return fmt.Errorf("interface %q: subnet %s overlaps %s", i.Name, pfx.Masked(), o.Masked())
			}
		}
		prefixes = append(prefixes, pfx)
		switch i.Role {
		case RoleWAN:
			wans++
			if err := validateWAN(i, pfx); err != nil {
				return err
			}
		case RoleLAN:
			lans++
			if err := validateLAN(i, pfx); err != nil {
				return err
			}
		default:
			return fmt.Errorf("interface %q: unknown role %q", i.Name, i.Role)
		}
	}
	if wans != 1 || lans != 1 {
		return fmt.Errorf("need exactly one wan and one lan interface (got %d wan, %d lan)", wans, lans)
	}
	return nil
}

func validateWAN(i Interface, pfx netip.Prefix) error {
	gw, err := netip.ParseAddr(i.Gateway)
	if err != nil || !pfx.Contains(gw) || gw == pfx.Addr() {
		return fmt.Errorf("interface %q: gateway %q must be another address inside %s", i.Name, i.Gateway, pfx.Masked())
	}
	if i.DHCP != nil {
		return fmt.Errorf("interface %q: dhcp is only valid on a lan interface", i.Name)
	}
	return nil
}

func validateLAN(i Interface, pfx netip.Prefix) error {
	if i.Gateway != "" {
		return fmt.Errorf("interface %q: lan interfaces take no gateway", i.Name)
	}
	if i.DHCP == nil {
		return fmt.Errorf("interface %q: lan needs a dhcp section", i.Name)
	}
	start, err1 := netip.ParseAddr(i.DHCP.RangeStart)
	end, err2 := netip.ParseAddr(i.DHCP.RangeEnd)
	if err1 != nil || err2 != nil || !pfx.Contains(start) || !pfx.Contains(end) || start.Compare(end) > 0 {
		return fmt.Errorf("interface %q: dhcp range must be an ordered pair inside %s", i.Name, pfx.Masked())
	}
	if gw := pfx.Addr(); start.Compare(gw) <= 0 && gw.Compare(end) <= 0 {
		return fmt.Errorf("interface %q: dhcp range must not include the gateway address %s", i.Name, gw)
	}
	d, err := time.ParseDuration(i.DHCP.Lease)
	if err != nil || d < 2*time.Minute {
		return fmt.Errorf("interface %q: dhcp lease %q must be a duration of at least 2m", i.Name, i.DHCP.Lease)
	}
	for _, s := range i.DHCP.DNS {
		if _, err := netip.ParseAddr(s); err != nil {
			return fmt.Errorf("interface %q: dns server %q is not an IP address", i.Name, s)
		}
	}
	return nil
}
