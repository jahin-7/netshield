package config

import (
	"strings"
	"testing"
)

func valid() *Config {
	return &Config{
		Version: 1,
		NAT:     true,
		IPv6:    "block",
		Interfaces: []Interface{
			{Name: "nsl-gw-wan", Role: RoleWAN, Address: "10.99.0.2/30", Gateway: "10.99.0.1"},
			{Name: "nsl-br0", Role: RoleLAN, Address: "10.99.1.1/24",
				DHCP: &DHCP{RangeStart: "10.99.1.100", RangeEnd: "10.99.1.199", Lease: "1h"}},
		},
	}
}

func TestValidateAccepts(t *testing.T) {
	if err := valid().Validate(LabPolicy()); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRejects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"physical wan name", func(c *Config) { c.Interfaces[0].Name = "enp3s0" }, "not permitted"},
		{"physical lan name", func(c *Config) { c.Interfaces[1].Name = "wlp1s0" }, "not permitted"},
		{"name too long", func(c *Config) { c.Interfaces[1].Name = "nsl-aaaaaaaaaaaaaaaa" }, "1-15"},
		{"duplicate", func(c *Config) { c.Interfaces[1].Name = "nsl-gw-wan" }, "duplicate"},
		{"bad version", func(c *Config) { c.Version = 2 }, "version"},
		{"ipv6 allowed", func(c *Config) { c.IPv6 = "allow" }, "ipv6"},
		{"ipv6 address", func(c *Config) { c.Interfaces[0].Address = "fd00::2/64" }, "IPv4"},
		{"overlap", func(c *Config) { c.Interfaces[1].Address = "10.99.0.1/24" }, "overlaps"},
		{"gateway outside subnet", func(c *Config) { c.Interfaces[0].Gateway = "10.99.9.1" }, "gateway"},
		{"gateway equals address", func(c *Config) { c.Interfaces[0].Gateway = "10.99.0.2" }, "gateway"},
		{"range outside subnet", func(c *Config) { c.Interfaces[1].DHCP.RangeEnd = "10.99.2.5" }, "dhcp range"},
		{"range reversed", func(c *Config) {
			c.Interfaces[1].DHCP.RangeStart, c.Interfaces[1].DHCP.RangeEnd = "10.99.1.199", "10.99.1.100"
		}, "dhcp range"},
		{"range includes gateway", func(c *Config) { c.Interfaces[1].DHCP.RangeStart = "10.99.1.1" }, "gateway address"},
		{"lease too short", func(c *Config) { c.Interfaces[1].DHCP.Lease = "10s" }, "lease"},
		{"missing dhcp", func(c *Config) { c.Interfaces[1].DHCP = nil }, "dhcp section"},
		{"unknown role", func(c *Config) { c.Interfaces[0].Role = "dmz" }, "unknown role"},
		{"two wans", func(c *Config) {
			c.Interfaces[1].Role, c.Interfaces[1].Gateway, c.Interfaces[1].DHCP = RoleWAN, "10.99.1.2", nil
		}, "exactly one"},
		{"bad dns", func(c *Config) { c.Interfaces[1].DHCP.DNS = []string{"nope"} }, "dns server"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := valid()
			tc.mutate(c)
			err := c.Validate(LabPolicy())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestValidateNeedsPolicy(t *testing.T) {
	if err := valid().Validate(Policy{}); err == nil {
		t.Fatal("empty policy must be refused")
	}
}
