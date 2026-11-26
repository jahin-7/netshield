package firewall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jahin-7/netshield/internal/config"
	"github.com/jahin-7/netshield/internal/execx"
)

func testConfig() *config.Config {
	return &config.Config{
		Version: 1, NAT: true, IPv6: "block",
		Interfaces: []config.Interface{
			{Name: "nsl-gw-wan", Role: config.RoleWAN, Address: "10.99.0.2/30", Gateway: "10.99.0.1"},
			{Name: "nsl-br0", Role: config.RoleLAN, Address: "10.99.1.1/24",
				DHCP: &config.DHCP{RangeStart: "10.99.1.100", RangeEnd: "10.99.1.199", Lease: "1h"}},
		},
	}
}

func newManager(t *testing.T, run execx.Runner, fwd string) *Manager {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ip_forward")
	if err := os.WriteFile(p, []byte(fwd+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return &Manager{Run: run, StateDir: t.TempDir(), ForwardPath: p}
}

func forward(t *testing.T, m *Manager) string {
	t.Helper()
	b, err := os.ReadFile(m.ForwardPath)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestCompile(t *testing.T) {
	out := Compile(testConfig())
	for _, want := range []string{
		"add table ip netshield\ndelete table ip netshield",
		`iifname "nsl-br0" oifname "nsl-gw-wan" accept`,
		`oifname "nsl-gw-wan" ip saddr 10.99.1.0/24 masquerade`,
		"policy drop",
		"table ip6 netshield6",
		"set dns_bypass",
		`udp dport 53 ip daddr != 10.99.1.1 add @dns_bypass { ip saddr counter }`,
		`tcp dport { 53, 853 } ip daddr != 10.99.1.1 add @dns_bypass`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("ruleset missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "flush") {
		t.Error("ruleset must never flush")
	}
}

func TestCompileWithoutNAT(t *testing.T) {
	c := testConfig()
	c.NAT = false
	if out := Compile(c); strings.Contains(out, "masquerade") {
		t.Errorf("NAT disabled but masquerade present:\n%s", out)
	}
}

func notFound(c execx.Call) (string, error) {
	if c.Name == "nft" && len(c.Args) > 0 && c.Args[0] == "list" {
		return "", errors.New("Error: No such file or directory")
	}
	return "", nil
}

func TestApplyAndRollbackWhenNothingExisted(t *testing.T) {
	fake := &execx.Fake{Handler: notFound}
	m := newManager(t, fake, "0")
	if err := m.Apply(context.Background(), testConfig()); err != nil {
		t.Fatal(err)
	}
	if got := forward(t, m); got != "1" {
		t.Fatalf("ip_forward = %q after apply", got)
	}
	if err := m.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := forward(t, m); got != "0" {
		t.Fatalf("ip_forward = %q after rollback, want 0", got)
	}
	last := fake.Calls[len(fake.Calls)-1]
	if strings.Contains(last.Stdin, "table ip netshield {") {
		t.Errorf("rollback must delete, not recreate, tables:\n%s", last.Stdin)
	}
	if err := m.Rollback(context.Background()); !errors.Is(err, ErrNoState) {
		t.Fatalf("second rollback = %v, want ErrNoState", err)
	}
}

func TestRollbackRestoresPreviousTable(t *testing.T) {
	saved := "table ip netshield {\n\tchain old { }\n}"
	fake := &execx.Fake{Handler: func(c execx.Call) (string, error) {
		if c.Name == "nft" && len(c.Args) > 3 && c.Args[3] == "netshield" {
			return saved, nil
		}
		return notFound(c)
	}}
	m := newManager(t, fake, "1")
	if err := m.Apply(context.Background(), testConfig()); err != nil {
		t.Fatal(err)
	}
	if err := m.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	last := fake.Calls[len(fake.Calls)-1]
	if !strings.Contains(last.Stdin, "chain old") {
		t.Errorf("previous table not restored:\n%s", last.Stdin)
	}
}

func TestSecondApplyKeepsOriginalState(t *testing.T) {
	fake := &execx.Fake{Handler: notFound}
	m := newManager(t, fake, "0")
	for i := 0; i < 2; i++ {
		if err := m.Apply(context.Background(), testConfig()); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := forward(t, m); got != "0" {
		t.Fatalf("rollback after two applies restored %q, want the original 0", got)
	}
}

func TestApplyFailureRollsBack(t *testing.T) {
	fake := &execx.Fake{Handler: func(c execx.Call) (string, error) {
		if c.Name == "nft" && len(c.Args) > 0 && c.Args[0] == "-f" && strings.Contains(c.Stdin, "table ip netshield {") {
			return "", errors.New("syntax error")
		}
		return notFound(c)
	}}
	m := newManager(t, fake, "0")
	if err := m.Apply(context.Background(), testConfig()); err == nil {
		t.Fatal("expected apply to fail")
	}
	if got := forward(t, m); got != "0" {
		t.Fatalf("ip_forward = %q after failed apply", got)
	}
	if _, err := os.Stat(m.statePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("state file should be gone after automatic rollback")
	}
}

func TestPlanMakesNoChanges(t *testing.T) {
	fake := &execx.Fake{}
	m := newManager(t, fake, "0")
	plan := m.Plan(testConfig())
	if len(fake.Calls) != 0 || forward(t, m) != "0" {
		t.Fatal("Plan must not run commands or change forwarding")
	}
	if !strings.Contains(plan, "nft -f -") || !strings.Contains(plan, "masquerade") {
		t.Errorf("plan incomplete:\n%s", plan)
	}
}

func TestHealth(t *testing.T) {
	ruleset := "table ip netshield { chain ns_forward { } chain ns_postrouting { masquerade } }"
	fake := &execx.Fake{Handler: func(c execx.Call) (string, error) {
		switch c.Name {
		case "nft":
			return ruleset, nil
		case "ip":
			if c.Args[len(c.Args)-1] == "nsl-gw-wan" {
				return "2: nsl-gw-wan inet 10.99.0.2/30 scope global", nil
			}
			return "3: nsl-br0 inet 10.99.1.1/24 scope global", nil
		}
		return "", nil
	}}
	m := newManager(t, fake, "1")
	if err := m.Health(context.Background(), testConfig()); err != nil {
		t.Fatal(err)
	}
	m2 := newManager(t, fake, "0")
	if err := m2.Health(context.Background(), testConfig()); err == nil {
		t.Fatal("health must fail when forwarding is off")
	}
}

func TestParseBypass(t *testing.T) {
	in := `{"nftables":[{"metainfo":{}},{"set":{"name":"dns_bypass","elem":[
 {"elem":{"val":"10.99.1.12","expires":3599,"counter":{"packets":4,"bytes":147}}},
 {"elem":{"val":"10.99.1.13","counter":{"packets":1,"bytes":60}}}]}}]}`
	got, err := ParseBypass([]byte(in))
	if err != nil || len(got) != 2 || got[0].IP != "10.99.1.12" || got[0].Packets != 4 || got[1].Bytes != 60 {
		t.Fatalf("got %+v, %v", got, err)
	}
	empty, err := ParseBypass([]byte(`{"nftables":[{"set":{"name":"dns_bypass"}}]}`))
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty set: %+v, %v", empty, err)
	}
	if _, err := ParseBypass([]byte("nope")); err == nil {
		t.Error("garbage accepted")
	}
}
