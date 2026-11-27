package response

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
)

// Neighbor is one entry of the gateway's ARP table.
type Neighbor struct{ IP, MAC, State string }

// ParseNeigh reads `ip -4 neigh show` output, skipping entries without a
// hardware address.
func ParseNeigh(out string) []Neighbor {
	var res []Neighbor
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || !strings.Contains(line, "lladdr") {
			continue
		}
		var mac string
		for i, w := range f {
			if w == "lladdr" && i+1 < len(f) {
				mac = strings.ToLower(f[i+1])
			}
		}
		state := f[len(f)-1]
		if _, err := netip.ParseAddr(f[0]); err == nil && macRe.MatchString(mac) {
			res = append(res, Neighbor{IP: f[0], MAC: mac, State: state})
		}
	}
	return res
}

func (m *Manager) neighbors(ctx context.Context) ([]Neighbor, error) {
	if m.Neigh != nil {
		return m.Neigh(ctx)
	}
	out, err := m.Run.Run(ctx, "", "ip", "-4", "neigh", "show")
	if err != nil {
		return nil, err
	}
	return ParseNeigh(out), nil
}

// ipForMAC returns the device's address. When the table holds several for one
// hardware address (a device that changed address), a recently confirmed
// entry beats a stale one; the first listed wins a tie.
func ipForMAC(n []Neighbor, mac string) (string, bool) {
	best, rank := "", 99
	for _, e := range n {
		if mac == "" || e.MAC != mac {
			continue
		}
		r := map[string]int{"REACHABLE": 0, "PERMANENT": 0, "DELAY": 1, "PROBE": 1}[e.State]
		if _, known := map[string]bool{"REACHABLE": true, "PERMANENT": true, "DELAY": true, "PROBE": true}[e.State]; !known {
			r = 2
		}
		if r < rank {
			best, rank = e.IP, r
		}
	}
	return best, best != ""
}

func macForIP(n []Neighbor, ip string) (string, bool) {
	for _, e := range n {
		if e.IP == ip {
			return e.MAC, true
		}
	}
	return "", false
}

// resolveDevice fills a.IP and a.MAC from an IPv4 address or a MAC. A device
// whose hardware address matches any protected host is refused even if it
// has a different IP, so an admin machine cannot be quarantined by MAC.
func (m *Manager) resolveDevice(ctx context.Context, a *Action, target string) error {
	target = strings.ToLower(strings.TrimSpace(target))
	neigh, nerr := m.neighbors(ctx)
	switch {
	case macRe.MatchString(target):
		a.MAC = target
		if ip, ok := ipForMAC(neigh, target); ok {
			a.IP = ip
		}
		if a.IP == "" {
			return fmt.Errorf("MAC %s is not in the gateway's neighbour table: the device has not been seen recently (%v)", target, nerr)
		}
	default:
		addr, err := netip.ParseAddr(target)
		if err != nil || !addr.Is4() {
			return fmt.Errorf("%q is neither an IPv4 address nor a MAC address", target)
		}
		a.IP = addr.String()
		if mac, ok := macForIP(neigh, a.IP); ok {
			a.MAC = mac
		}
	}
	addr, _ := netip.ParseAddr(a.IP)
	if err := m.Guard.CheckQuarantine(addr); err != nil {
		return err
	}
	if a.MAC != "" {
		for _, p := range m.Guard.Protected() {
			if p.Bits() == 32 {
				if pm, ok := macForIP(neigh, p.Addr().String()); ok && pm == a.MAC {
					return fmt.Errorf("refusing to quarantine %s: its hardware address belongs to protected host %s", a.MAC, p.Addr())
				}
			}
		}
	}
	a.Warnings = nil
	switch {
	case a.MAC == "":
		a.Warnings = append(a.Warnings, "no hardware address known: only the current IP is blocked, so the device can escape by changing its address")
	case privateMAC(a.MAC):
		a.Warnings = append(a.Warnings, "this looks like a randomised (private) MAC address; if the device rotates it, quarantine will no longer match. Set the device to use its fixed address on this network")
	}
	a.Target = a.IP
	if a.MAC != "" {
		a.Target = a.MAC
	}
	return nil
}

// privateMAC reports whether a hardware address has the locally-administered
// bit set, which phones and laptops use for randomised addresses.
func privateMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	var b byte
	if _, err := fmt.Sscanf(mac[:2], "%02x", &b); err != nil {
		return false
	}
	return b&0x02 != 0
}
