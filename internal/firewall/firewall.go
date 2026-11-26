// Package firewall compiles the gateway configuration into a NetShield-owned
// nftables ruleset and applies it transactionally with rollback. It only ever
// touches the tables named below and never flushes the host ruleset.
package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jahin-7/netshield/internal/config"
	"github.com/jahin-7/netshield/internal/execx"
)

// Tables owned by NetShield.
const (
	TableV4 = "netshield"
	TableV6 = "netshield6"
)

const defaultForwardPath = "/proc/sys/net/ipv4/ip_forward"

// Compile renders the ruleset for a validated configuration. The leading
// add/delete pair makes the load replace any previous version of the same
// table atomically within a single nft transaction.
func Compile(c *config.Config) string {
	wan, lan := c.WAN(), c.LAN()
	lanPfx, _ := lan.Prefix()

	var b strings.Builder
	fmt.Fprintf(&b, "add table ip %s\ndelete table ip %s\n", TableV4, TableV4)
	fmt.Fprintf(&b, "table ip %s {\n", TableV4)
	// Clients that talk to a DNS resolver other than NetShield are recorded
	// here (counters per client). This only observes; nothing is blocked.
	b.WriteString("\tset dns_bypass {\n\t\ttype ipv4_addr\n\t\tflags dynamic,timeout\n\t\ttimeout 1h\n\t\tsize 256\n\t\tcounter\n\t}\n")
	b.WriteString("\tchain ns_forward {\n")
	b.WriteString("\t\ttype filter hook forward priority 0; policy drop;\n")
	b.WriteString("\t\tct state established,related accept\n")
	b.WriteString("\t\tct state invalid drop\n")
	gw := lanPfx.Addr()
	fmt.Fprintf(&b, "\t\tiifname %q oifname %q udp dport 53 ip daddr != %s add @dns_bypass { ip saddr counter }\n", lan.Name, wan.Name, gw)
	fmt.Fprintf(&b, "\t\tiifname %q oifname %q tcp dport { 53, 853 } ip daddr != %s add @dns_bypass { ip saddr counter }\n", lan.Name, wan.Name, gw)
	fmt.Fprintf(&b, "\t\tiifname %q oifname %q accept\n", lan.Name, wan.Name)
	b.WriteString("\t}\n")
	if c.NAT {
		b.WriteString("\tchain ns_postrouting {\n")
		b.WriteString("\t\ttype nat hook postrouting priority 100; policy accept;\n")
		fmt.Fprintf(&b, "\t\toifname %q ip saddr %s masquerade\n", wan.Name, lanPfx.Masked())
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")

	// IPv6 is blocked at the gateway until dual-stack has its own tests.
	fmt.Fprintf(&b, "add table ip6 %s\ndelete table ip6 %s\n", TableV6, TableV6)
	fmt.Fprintf(&b, "table ip6 %s {\n", TableV6)
	b.WriteString("\tchain ns_forward6 {\n")
	b.WriteString("\t\ttype filter hook forward priority 0; policy drop;\n")
	b.WriteString("\t}\n}\n")
	return b.String()
}

// BypassClient is a LAN client seen talking to a DNS resolver other than
// NetShield, with its packet count.
type BypassClient struct {
	IP      string `json:"ip"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

// ParseBypass reads `nft -j list set ip netshield dns_bypass` output.
func ParseBypass(data []byte) ([]BypassClient, error) {
	var doc struct {
		Nftables []struct {
			Set struct {
				Elem []struct {
					Elem struct {
						Val     string `json:"val"`
						Counter struct {
							Packets int64 `json:"packets"`
							Bytes   int64 `json:"bytes"`
						} `json:"counter"`
					} `json:"elem"`
				} `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse nft set: %w", err)
	}
	var out []BypassClient
	for _, n := range doc.Nftables {
		for _, e := range n.Set.Elem {
			if e.Elem.Val != "" {
				out = append(out, BypassClient{IP: e.Elem.Val, Packets: e.Elem.Counter.Packets, Bytes: e.Elem.Counter.Bytes})
			}
		}
	}
	return out, nil
}

// Bypass returns the clients recorded as using another DNS resolver.
func (m *Manager) Bypass(ctx context.Context) ([]BypassClient, error) {
	out, err := m.Run.Run(ctx, "", "nft", "-j", "list", "set", "ip", TableV4, "dns_bypass")
	if err != nil {
		return nil, err
	}
	return ParseBypass([]byte(out))
}

// Manager applies and rolls back the ruleset.
type Manager struct {
	Run         execx.Runner
	StateDir    string
	ForwardPath string // IPv4 forwarding sysctl file; defaults to /proc/sys/net/ipv4/ip_forward
}

// State is what Apply saved so Rollback can restore the previous situation.
type State struct {
	HadV4       bool      `json:"had_v4"`
	V4          string    `json:"v4,omitempty"`
	HadV6       bool      `json:"had_v6"`
	V6          string    `json:"v6,omitempty"`
	PrevForward string    `json:"prev_forward"`
	AppliedAt   time.Time `json:"applied_at"`
}

// ErrNoState means nothing has been applied (or it was already rolled back).
var ErrNoState = errors.New("no applied state to roll back")

func (m *Manager) forwardPath() string {
	if m.ForwardPath != "" {
		return m.ForwardPath
	}
	return defaultForwardPath
}

func (m *Manager) statePath() string { return filepath.Join(m.StateDir, "firewall-state.json") }

// Plan returns the exact actions Apply would take, without taking them.
func (m *Manager) Plan(c *config.Config) string {
	var b strings.Builder
	b.WriteString("# 1. record current NetShield tables and ip_forward for rollback\n")
	fmt.Fprintf(&b, "nft list table ip %s\nnft list table ip6 %s\n", TableV4, TableV6)
	fmt.Fprintf(&b, "# 2. enable IPv4 forwarding\necho 1 > %s\n", m.forwardPath())
	b.WriteString("# 3. load ruleset atomically: nft -f -\n")
	b.WriteString(Compile(c))
	return b.String()
}

func (m *Manager) snapshot(ctx context.Context, family, table string) (string, bool, error) {
	out, err := m.Run.Run(ctx, "", "nft", "list", "table", family, table)
	if err != nil {
		if strings.Contains(err.Error(), "No such file or directory") {
			return "", false, nil
		}
		return "", false, err
	}
	return out, true, nil
}

// Apply loads the ruleset and enables forwarding. The first successful apply
// records the pre-NetShield state; later applies keep that original so one
// rollback returns to it. If loading fails, everything is restored.
func (m *Manager) Apply(ctx context.Context, c *config.Config) error {
	if err := os.MkdirAll(m.StateDir, 0o700); err != nil {
		return err
	}
	if _, err := m.loadState(); errors.Is(err, ErrNoState) {
		st := &State{AppliedAt: time.Now().UTC()}
		if st.V4, st.HadV4, err = m.snapshot(ctx, "ip", TableV4); err != nil {
			return fmt.Errorf("snapshot: %w", err)
		}
		if st.V6, st.HadV6, err = m.snapshot(ctx, "ip6", TableV6); err != nil {
			return fmt.Errorf("snapshot: %w", err)
		}
		prev, err := os.ReadFile(m.forwardPath())
		if err != nil {
			return fmt.Errorf("read ip_forward: %w", err)
		}
		st.PrevForward = strings.TrimSpace(string(prev))
		if err := m.saveState(st); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	if _, err := m.Run.Run(ctx, Compile(c), "nft", "-f", "-"); err != nil {
		_ = m.Rollback(ctx)
		return fmt.Errorf("load ruleset: %w", err)
	}
	if err := os.WriteFile(m.forwardPath(), []byte("1\n"), 0o644); err != nil {
		_ = m.Rollback(ctx)
		return fmt.Errorf("enable forwarding: %w", err)
	}
	return nil
}

// Rollback restores the state recorded by the first Apply.
func (m *Manager) Rollback(ctx context.Context) error {
	st, err := m.loadState()
	if err != nil {
		return err
	}
	var b strings.Builder
	restore := func(family, table string, had bool, saved string) {
		fmt.Fprintf(&b, "add table %s %s\ndelete table %s %s\n", family, table, family, table)
		if had {
			b.WriteString(saved)
			b.WriteString("\n")
		}
	}
	restore("ip", TableV4, st.HadV4, st.V4)
	restore("ip6", TableV6, st.HadV6, st.V6)
	if _, err := m.Run.Run(ctx, b.String(), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("restore ruleset: %w", err)
	}
	if st.PrevForward != "" {
		if err := os.WriteFile(m.forwardPath(), []byte(st.PrevForward+"\n"), 0o644); err != nil {
			return fmt.Errorf("restore ip_forward: %w", err)
		}
	}
	return os.Remove(m.statePath())
}

// Health verifies that the running system matches the configuration.
func (m *Manager) Health(ctx context.Context, c *config.Config) error {
	v4, ok, err := m.snapshot(ctx, "ip", TableV4)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("table ip %s is not loaded", TableV4)
	}
	if !strings.Contains(v4, "ns_forward") || (c.NAT && !strings.Contains(v4, "masquerade")) {
		return errors.New("loaded ruleset is missing expected chains or NAT")
	}
	if _, ok, err := m.snapshot(ctx, "ip6", TableV6); err != nil || !ok {
		return fmt.Errorf("table ip6 %s is not loaded", TableV6)
	}
	fw, err := os.ReadFile(m.forwardPath())
	if err != nil || strings.TrimSpace(string(fw)) != "1" {
		return errors.New("ipv4 forwarding is not enabled")
	}
	for _, i := range c.Interfaces {
		out, err := m.Run.Run(ctx, "", "ip", "-4", "-o", "addr", "show", "dev", i.Name)
		if err != nil {
			return fmt.Errorf("interface %s: %w", i.Name, err)
		}
		if !strings.Contains(out, i.Address) {
			return fmt.Errorf("interface %s does not have address %s", i.Name, i.Address)
		}
	}
	return nil
}

// Cleanup removes NetShield's tables without restoring any earlier state.
func (m *Manager) Cleanup(ctx context.Context) error {
	script := fmt.Sprintf("add table ip %s\ndelete table ip %s\nadd table ip6 %s\ndelete table ip6 %s\n",
		TableV4, TableV4, TableV6, TableV6)
	if _, err := m.Run.Run(ctx, script, "nft", "-f", "-"); err != nil {
		return err
	}
	if err := os.Remove(m.statePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (m *Manager) loadState() (*State, error) {
	data, err := os.ReadFile(m.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoState
	}
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("corrupt state file: %w", err)
	}
	return &st, nil
}

func (m *Manager) saveState(st *State) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.statePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.statePath())
}
