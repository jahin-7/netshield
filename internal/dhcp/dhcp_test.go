package dhcp

import (
	"strings"
	"testing"

	"github.com/jahin-7/netshield/internal/config"
)

func TestRender(t *testing.T) {
	c := &config.Config{
		Version: 1, IPv6: "block",
		Interfaces: []config.Interface{
			{Name: "nsl-gw-wan", Role: config.RoleWAN, Address: "10.99.0.2/30", Gateway: "10.99.0.1"},
			{Name: "nsl-br0", Role: config.RoleLAN, Address: "10.99.1.1/24",
				DHCP: &config.DHCP{RangeStart: "10.99.1.100", RangeEnd: "10.99.1.199", Lease: "1h", DNS: []string{"10.99.1.1"}}},
		},
	}
	out, err := Render(c, "/x/leases")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"port=0", "interface=nsl-br0", "bind-interfaces",
		"dhcp-range=10.99.1.100,10.99.1.199,255.255.255.0,3600s",
		"dhcp-option=option:router,10.99.1.1",
		"dhcp-option=option:dns-server,10.99.1.1",
		"dhcp-leasefile=/x/leases",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	c.Interfaces[1].DHCP.DNS = nil
	out, _ = Render(c, "/x/leases")
	if strings.Contains(out, "dns-server") {
		t.Error("no dns option expected when none configured")
	}
}
