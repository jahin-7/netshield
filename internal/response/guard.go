package response

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/jahin-7/netshield/internal/config"
)

// Guard decides what must never be blocked. It is rebuilt from the gateway
// configuration every time, so a changed protected list takes effect at the
// next reconcile.
type Guard struct {
	LAN       netip.Prefix
	Gateway   netip.Addr
	protected []netip.Prefix
	reasons   map[netip.Prefix]string
}

// NewGuard protects the gateway's own addresses, its upstream router, the
// configured admin hosts and any extra addresses (for example the address of
// the SSH session running the command).
func NewGuard(gw *config.Config, c *Config, extra ...netip.Addr) (*Guard, error) {
	lan, err := gw.LAN().Prefix()
	if err != nil {
		return nil, err
	}
	wan := gw.WAN()
	g := &Guard{LAN: lan.Masked(), Gateway: lan.Addr(), reasons: map[netip.Prefix]string{}}
	add := func(p netip.Prefix, why string) {
		g.protected = append(g.protected, p)
		g.reasons[p] = why
	}
	add(netip.PrefixFrom(lan.Addr(), 32), "the gateway's LAN address")
	if wp, err := wan.Prefix(); err == nil {
		add(netip.PrefixFrom(wp.Addr(), 32), "the gateway's WAN address")
	}
	if wan.Gateway != "" {
		if a, err := netip.ParseAddr(wan.Gateway); err == nil {
			add(netip.PrefixFrom(a, 32), "the upstream router")
		}
	}
	for _, s := range c.Protected {
		p, err := ParseTarget(s)
		if err != nil {
			return nil, err
		}
		add(p, "on the protected list")
	}
	for _, a := range extra {
		if a.IsValid() {
			add(netip.PrefixFrom(a, 32), "the address of this administrator session")
		}
	}
	return g, nil
}

// Protected returns the protected prefixes in a stable order.
func (g *Guard) Protected() []netip.Prefix {
	out := append([]netip.Prefix(nil), g.protected...)
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// protectedBy returns why p overlaps a protected prefix, or "".
func (g *Guard) protectedBy(p netip.Prefix) string {
	for _, q := range g.protected {
		if q.Overlaps(p) {
			return fmt.Sprintf("%s overlaps %s (%s)", p, q, g.reasons[q])
		}
	}
	return ""
}

func special(p netip.Prefix) string {
	a := p.Addr()
	switch {
	case a.IsUnspecified() || p.Bits() == 0:
		return "the whole internet or an unspecified address"
	case a.IsLoopback():
		return "a loopback address"
	case a.IsMulticast():
		return "a multicast address"
	case a.IsLinkLocalUnicast():
		return "a link-local address"
	case a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return "the broadcast address"
	}
	return ""
}

// CheckBlock validates a remote address or network to block.
func (g *Guard) CheckBlock(p netip.Prefix, c *Config) error {
	if why := special(p); why != "" {
		return fmt.Errorf("refusing to block %s: %s", p, why)
	}
	if p.Bits() < c.MinBlockPrefixLen {
		return fmt.Errorf("refusing to block %s: broader than /%d", p, c.MinBlockPrefixLen)
	}
	if g.LAN.Overlaps(p) {
		return fmt.Errorf("refusing to block %s: it overlaps the LAN %s; use quarantine for a device", p, g.LAN)
	}
	if why := g.protectedBy(p); why != "" {
		return fmt.Errorf("refusing to block %s: %s", p, why)
	}
	return nil
}

// CheckQuarantine validates a LAN device address.
func (g *Guard) CheckQuarantine(a netip.Addr) error {
	if !g.LAN.Contains(a) {
		return fmt.Errorf("refusing to quarantine %s: not inside the LAN %s", a, g.LAN)
	}
	if a == g.LAN.Masked().Addr() || a == lastAddr(g.LAN) {
		return fmt.Errorf("refusing to quarantine %s: network or broadcast address", a)
	}
	if why := g.protectedBy(netip.PrefixFrom(a, 32)); why != "" {
		return fmt.Errorf("refusing to quarantine %s: %s", a, why)
	}
	return nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	host := 32 - p.Bits()
	for i := 0; i < host; i++ {
		b[3-i/8] |= 1 << (i % 8)
	}
	return netip.AddrFrom4(b)
}
