package qos

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jahin-7/netshield/internal/config"
	"github.com/jahin-7/netshield/internal/execx"
)

func gateway() *config.Config {
	return &config.Config{Version: 1, NAT: true, IPv6: "block", Interfaces: []config.Interface{
		{Name: "nsl-gw-wan", Role: config.RoleWAN, Address: "10.99.0.2/30", Gateway: "10.99.0.1"},
		{Name: "nsl-br0", Role: config.RoleLAN, Address: "10.99.1.1/24",
			DHCP: &config.DHCP{RangeStart: "10.99.1.100", RangeEnd: "10.99.1.199", Lease: "1h"}},
	}}
}

func base(mode string) *Config {
	return &Config{
		Version: 1, Mode: mode, UploadKbit: 20000, DownloadKbit: 20000, IFB: "nsl-ifb0",
		GroupPriority: map[string]string{"work": "high", "guest": "low"},
		Devices: []Device{
			{IP: "10.99.1.11", Name: "c1", Group: "work"},
			{IP: "10.99.1.12", Name: "c2"},
			{IP: "10.99.1.13", Name: "c3", Group: "guest"},
		},
	}
}

func plan(t *testing.T, q *Config) string {
	t.Helper()
	if err := q.Validate(gateway(), config.LabPolicy()); err != nil {
		t.Fatal(err)
	}
	return PlanText(Plan(q, "nsl-br0"))
}

func TestPlanModes(t *testing.T) {
	tests := []struct {
		mode string
		want []string
		deny []string
	}{
		{ModeFIFO, []string{"htb default 10", "bfifo limit"}, []string{"cake", "drr"}},
		{ModeCake, []string{"dev nsl-ifb0 root cake bandwidth 20000kbit besteffort dual-srchost",
			"dev nsl-br0 root cake bandwidth 20000kbit besteffort dual-dsthost"}, []string{"htb"}},
		{ModeDRR, []string{"drr", "classid 10:1 drr quantum 1514", "classid 10:ff drr", "flowid 10:ff"}, []string{"cake"}},
		{ModePriority, []string{"prio bands 3", "match ip src 10.99.1.11/32 flowid 10:1",
			"match ip src 10.99.1.12/32 flowid 10:2", "match ip src 10.99.1.13/32 flowid 10:3"}, nil},
		{ModeSafePriority, []string{"htb default 12", "classid 1:11 htb rate 10000kbit ceil 20000kbit prio 0",
			"classid 1:13 htb rate 4000kbit ceil 20000kbit prio 2", "match ip dst 10.99.1.13/32 flowid 1:13"}, []string{"prio bands"}},
	}
	for _, tc := range tests {
		t.Run(tc.mode, func(t *testing.T) {
			out := plan(t, base(tc.mode))
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("plan missing %q:\n%s", w, out)
				}
			}
			for _, d := range tc.deny {
				if strings.Contains(out, d) {
					t.Errorf("plan unexpectedly contains %q:\n%s", d, out)
				}
			}
			for _, w := range []string{"qdisc add dev nsl-br0 handle ffff: ingress", "action mirred egress redirect dev nsl-ifb0"} {
				if !strings.Contains(out, w) {
					t.Errorf("plan missing ingress redirect %q", w)
				}
			}
		})
	}
}

func TestCapsForceHTBWrapperAndFilters(t *testing.T) {
	q := base(ModeCake)
	q.Devices[1].CapUpKbit = 5000
	q.Devices[1].CapDownKbit = 3000
	out := plan(t, q)
	for _, w := range []string{
		"htb default 10",
		"classid 1:20 htb rate 5000kbit ceil 5000kbit",
		"classid 1:20 htb rate 3000kbit ceil 3000kbit",
		"match ip src 10.99.1.12/32 flowid 1:20",
		"match ip dst 10.99.1.12/32 flowid 1:20",
		"cake bandwidth 20000kbit besteffort dual-srchost",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("plan missing %q:\n%s", w, out)
		}
	}
}

func TestDRRSkipsCappedDevices(t *testing.T) {
	q := base(ModeDRR)
	q.Devices[0].CapUpKbit = 1000
	out := plan(t, q)
	if strings.Count(out, "match ip src 10.99.1.11/32") != 1 || strings.Contains(out, "src 10.99.1.11/32 flowid 10:") {
		t.Errorf("capped device must be steered only to its cap class:\n%s", out)
	}
}

func TestPlanClearsFirstAndIsBestEffort(t *testing.T) {
	cmds := Plan(base(ModeCake), "nsl-br0")
	for _, c := range cmds[:3] {
		if !c.IgnoreErr || c.Args[2] != "del" {
			t.Errorf("first commands must be best-effort deletes, got %v", c)
		}
	}
	for _, c := range cmds {
		for _, a := range c.Args {
			if a == "flush" {
				t.Error("plan must never flush")
			}
		}
	}
}

func TestValidateRejects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"bad mode", func(q *Config) { q.Mode = "turbo" }, "unknown mode"},
		{"version", func(q *Config) { q.Version = 3 }, "version"},
		{"rate too low", func(q *Config) { q.UploadKbit = 10 }, "upload_kbit"},
		{"physical ifb", func(q *Config) { q.IFB = "ifb0" }, "not permitted"},
		{"ifb collides", func(q *Config) { q.IFB = "nsl-br0" }, "collides"},
		{"device outside lan", func(q *Config) { q.Devices[0].IP = "192.168.1.5" }, "inside"},
		{"device is gateway", func(q *Config) { q.Devices[0].IP = "10.99.1.1" }, "inside"},
		{"duplicate", func(q *Config) { q.Devices[1].IP = q.Devices[0].IP }, "duplicate"},
		{"bad priority", func(q *Config) { q.Devices[0].Priority = "urgent" }, "priority"},
		{"bad group priority", func(q *Config) { q.GroupPriority["work"] = "max" }, "priority"},
		{"bad group name", func(q *Config) { q.GroupPriority["Bad Group"] = "low" }, "group name"},
		{"cap above link", func(q *Config) { q.Devices[0].CapUpKbit = 999999 }, "cap_up_kbit"},
		{"cap too small", func(q *Config) { q.Devices[0].CapDownKbit = 5 }, "cap_down_kbit"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			q := base(ModeCake)
			tc.mutate(q)
			err := q.Validate(gateway(), config.LabPolicy())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestApplyAndRollback(t *testing.T) {
	fake := &execx.Fake{Handler: func(c execx.Call) (string, error) {
		if c.Name == "ip" && c.Args[0] == "link" && c.Args[1] == "show" {
			return "", errors.New("Device does not exist") // IFB absent
		}
		return "", nil
	}}
	m := &Manager{Run: fake, StateDir: t.TempDir(), LAN: "nsl-br0"}
	if err := m.Apply(context.Background(), base(ModeCake)); err != nil {
		t.Fatal(err)
	}
	var created bool
	for _, c := range fake.Calls {
		if c.Name == "ip" && len(c.Args) > 2 && c.Args[0] == "link" && c.Args[1] == "add" {
			created = true
		}
	}
	if !created {
		t.Error("IFB device was not created")
	}
	fake.Calls = nil
	if err := m.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	var deleted bool
	for _, c := range fake.Calls {
		if c.Name == "ip" && c.Args[0] == "link" && c.Args[1] == "del" {
			deleted = true
		}
	}
	if !deleted {
		t.Error("rollback did not delete the IFB device it created")
	}
	if err := m.Rollback(context.Background()); !errors.Is(err, ErrNoState) {
		t.Fatalf("second rollback = %v", err)
	}
}

func TestRollbackKeepsPreexistingIFB(t *testing.T) {
	fake := &execx.Fake{} // ip link show succeeds: IFB already exists
	m := &Manager{Run: fake, StateDir: t.TempDir(), LAN: "nsl-br0"}
	if err := m.Apply(context.Background(), base(ModeFIFO)); err != nil {
		t.Fatal(err)
	}
	fake.Calls = nil
	if err := m.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range fake.Calls {
		if c.Name == "ip" && c.Args[1] == "del" {
			t.Error("rollback deleted an IFB device it did not create")
		}
	}
}

func TestApplyFailureRollsBack(t *testing.T) {
	fake := &execx.Fake{Handler: func(c execx.Call) (string, error) {
		if c.Name == "tc" && len(c.Args) > 2 && c.Args[0] == "filter" {
			return "", errors.New("RTNETLINK answers: Invalid argument")
		}
		return "", nil
	}}
	m := &Manager{Run: fake, StateDir: t.TempDir(), LAN: "nsl-br0"}
	if err := m.Apply(context.Background(), base(ModePriority)); err == nil {
		t.Fatal("expected failure")
	}
	if _, err := os.Stat(m.statePath()); !errors.Is(err, os.ErrNotExist) {
		t.Error("state should be removed after automatic rollback")
	}
}

func TestParseQdiscs(t *testing.T) {
	in := `[{"kind":"cake","handle":"8008:","root":true,"bytes":1000,"packets":10,"drops":2,"overlimits":1,"requeues":0,"backlog":0}]`
	q, err := ParseQdiscs([]byte(in))
	if err != nil || len(q) != 1 || q[0].Kind != "cake" || q[0].Drops != 2 || !q[0].Root {
		t.Fatalf("got %+v, %v", q, err)
	}
	if _, err := ParseQdiscs([]byte("nope")); err == nil {
		t.Error("garbage accepted")
	}
}

func TestModeSwitchDoesNotRecreateIFB(t *testing.T) {
	exists := false
	fake := &execx.Fake{Handler: func(c execx.Call) (string, error) {
		if c.Name == "ip" && c.Args[0] == "link" && c.Args[1] == "show" && !exists {
			return "", errors.New("Device does not exist")
		}
		if c.Name == "ip" && c.Args[0] == "link" && c.Args[1] == "add" {
			if exists {
				return "", errors.New("RTNETLINK answers: File exists")
			}
			exists = true
		}
		return "", nil
	}}
	m := &Manager{Run: fake, StateDir: t.TempDir(), LAN: "nsl-br0"}
	for _, mode := range []string{ModeFIFO, ModeCake, ModeDRR} {
		if err := m.Apply(context.Background(), base(mode)); err != nil {
			t.Fatalf("apply %s: %v", mode, err)
		}
	}
	fake.Calls = nil
	if err := m.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	var deleted bool
	for _, c := range fake.Calls {
		deleted = deleted || (c.Name == "ip" && c.Args[1] == "del")
	}
	if !deleted {
		t.Error("IFB created by the first apply must be removed on rollback")
	}
}
