// Package qos builds and applies NetShield's bandwidth scheduling using Linux
// traffic control. Upload is shaped on the LAN interface's ingress, redirected
// through an IFB device, because that is the last point where packets still
// carry the client's real address (before NAT). Download is shaped on the LAN
// interface's egress. Per-device classification therefore always matches real
// client IPs.
package qos

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/jahin-7/netshield/internal/config"
)

// Scheduling modes.
const (
	ModeFIFO         = "fifo"          // baseline: rate-limited deep queue
	ModeCake         = "cake"          // per-host fair share
	ModeDRR          = "drr"           // deficit round robin per device
	ModePriority     = "priority"      // strict priority bands
	ModeSafePriority = "safe-priority" // priority with guaranteed minimum shares
)

// Modes lists every supported mode.
var Modes = []string{ModeFIFO, ModeCake, ModeDRR, ModePriority, ModeSafePriority}

const (
	maxDevices = 64
	fifoBytes  = 500000 // deep queue so the baseline shows bufferbloat
)

// Config is the QoS configuration.
type Config struct {
	Version       int               `json:"version"`
	Mode          string            `json:"mode"`
	UploadKbit    int               `json:"upload_kbit"`
	DownloadKbit  int               `json:"download_kbit"`
	IFB           string            `json:"ifb"`
	GroupPriority map[string]string `json:"group_priority,omitempty"`
	Devices       []Device          `json:"devices,omitempty"`
}

// Device is a per-device QoS entry, matched by IP.
type Device struct {
	IP          string `json:"ip"`
	Name        string `json:"name,omitempty"`
	Group       string `json:"group,omitempty"`
	Priority    string `json:"priority,omitempty"` // overrides the group's priority
	CapUpKbit   int    `json:"cap_up_kbit,omitempty"`
	CapDownKbit int    `json:"cap_down_kbit,omitempty"`
}

var (
	priorities = map[string]int{"high": 1, "normal": 2, "low": 3}
	groupName  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// Cmd is one command to run. IgnoreErr marks best-effort cleanup steps.
type Cmd struct {
	Args      []string
	IgnoreErr bool
}

// String renders the command for plans and logs.
func (c Cmd) String() string { return strings.Join(c.Args, " ") }

// Validate checks the QoS configuration against the gateway configuration.
func (q *Config) Validate(gw *config.Config, p config.Policy) error {
	if q.Version != 1 {
		return fmt.Errorf("unsupported qos config version %d", q.Version)
	}
	valid := false
	for _, m := range Modes {
		valid = valid || m == q.Mode
	}
	if !valid {
		return fmt.Errorf("unknown mode %q (valid: %s)", q.Mode, strings.Join(Modes, ", "))
	}
	for _, r := range []struct {
		n string
		v int
	}{{"upload_kbit", q.UploadKbit}, {"download_kbit", q.DownloadKbit}} {
		if r.v < 1000 || r.v > 10_000_000 {
			return fmt.Errorf("%s %d must be between 1000 and 10000000", r.n, r.v)
		}
	}
	if p.NamePattern == nil || !p.NamePattern.MatchString(q.IFB) || len(q.IFB) > 15 {
		return fmt.Errorf("ifb name %q is not permitted by the current mode", q.IFB)
	}
	for _, i := range gw.Interfaces {
		if i.Name == q.IFB {
			return fmt.Errorf("ifb name %q collides with a gateway interface", q.IFB)
		}
	}
	for g, pr := range q.GroupPriority {
		if !groupName.MatchString(g) {
			return fmt.Errorf("invalid group name %q", g)
		}
		if _, ok := priorities[pr]; !ok {
			return fmt.Errorf("group %q: priority %q must be high, normal or low", g, pr)
		}
	}
	if len(q.Devices) > maxDevices {
		return fmt.Errorf("at most %d devices are supported", maxDevices)
	}
	lan, err := gw.LAN().Prefix()
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, d := range q.Devices {
		a, err := netip.ParseAddr(d.IP)
		if err != nil || !a.Is4() || !lan.Contains(a) || a == lan.Addr() {
			return fmt.Errorf("device ip %q must be a client address inside %s", d.IP, lan.Masked())
		}
		if seen[d.IP] {
			return fmt.Errorf("duplicate device %s", d.IP)
		}
		seen[d.IP] = true
		if d.Group != "" && !groupName.MatchString(d.Group) {
			return fmt.Errorf("device %s: invalid group %q", d.IP, d.Group)
		}
		if d.Priority != "" {
			if _, ok := priorities[d.Priority]; !ok {
				return fmt.Errorf("device %s: priority %q must be high, normal or low", d.IP, d.Priority)
			}
		}
		if err := checkCap(d.IP, "cap_up_kbit", d.CapUpKbit, q.UploadKbit); err != nil {
			return err
		}
		if err := checkCap(d.IP, "cap_down_kbit", d.CapDownKbit, q.DownloadKbit); err != nil {
			return err
		}
	}
	return nil
}

func checkCap(ip, name string, v, limit int) error {
	if v != 0 && (v < 100 || v > limit) {
		return fmt.Errorf("device %s: %s %d must be 0 or between 100 and the link rate %d", ip, name, v, limit)
	}
	return nil
}

func (q *Config) priorityOf(d Device) string {
	if d.Priority != "" {
		return d.Priority
	}
	if p, ok := q.GroupPriority[d.Group]; ok {
		return p
	}
	return "normal"
}

// Plan returns the full ordered command list for the configuration on the
// given LAN interface. It changes nothing.
func Plan(q *Config, lan string) []Cmd {
	var cmds []Cmd
	tc := func(args ...string) { cmds = append(cmds, Cmd{Args: append([]string{"tc"}, args...)}) }
	cmds = append(cmds, clearCmds(lan, q.IFB)...)
	cmds = append(cmds, Cmd{Args: []string{"ip", "link", "set", q.IFB, "up"}})

	up := tree{dev: q.IFB, rate: q.UploadKbit, match: "src",
		caps: func(d Device) int { return d.CapUpKbit }}
	down := tree{dev: lan, rate: q.DownloadKbit, match: "dst",
		caps: func(d Device) int { return d.CapDownKbit }}
	cmds = append(cmds, up.build(q)...)
	cmds = append(cmds, down.build(q)...)

	// Redirect the LAN's ingress (client -> internet) through the IFB device.
	tc("qdisc", "add", "dev", lan, "handle", "ffff:", "ingress")
	tc("filter", "add", "dev", lan, "parent", "ffff:", "protocol", "ip", "prio", "1",
		"u32", "match", "u32", "0", "0", "action", "mirred", "egress", "redirect", "dev", q.IFB)
	return cmds
}

// clearCmds removes NetShield's qdiscs from the LAN and IFB devices. They are
// best effort because the qdiscs may not exist yet.
func clearCmds(lan, ifb string) []Cmd {
	mk := func(a ...string) Cmd {
		return Cmd{Args: append([]string{"tc", "qdisc", "del", "dev"}, a...), IgnoreErr: true}
	}
	return []Cmd{mk(lan, "root"), mk(lan, "ingress"), mk(ifb, "root")}
}

type tree struct {
	dev   string
	rate  int
	match string // "src" for upload, "dst" for download
	caps  func(Device) int
}

func kbit(n int) string { return fmt.Sprintf("%dkbit", n) }

func (t tree) host() string {
	if t.match == "src" {
		return "dual-srchost"
	}
	return "dual-dsthost"
}

func (t tree) build(q *Config) []Cmd {
	var cmds []Cmd
	tc := func(args ...string) { cmds = append(cmds, Cmd{Args: append([]string{"tc"}, args...)}) }
	filter := func(parent, ip, flowid string, prio int) {
		tc("filter", "add", "dev", t.dev, "parent", parent, "protocol", "ip", "prio", fmt.Sprint(prio),
			"u32", "match", "ip", t.match, ip+"/32", "flowid", flowid)
	}

	var capped, plain []Device
	for _, d := range q.Devices {
		if t.caps(d) > 0 {
			capped = append(capped, d)
		} else {
			plain = append(plain, d)
		}
	}
	if q.Mode == ModeCake && len(capped) == 0 {
		tc("qdisc", "replace", "dev", t.dev, "root", "cake", "bandwidth", kbit(t.rate), "besteffort", t.host())
		return cmds
	}

	def := "10"
	if q.Mode == ModeSafePriority {
		def = "12"
	}
	tc("qdisc", "replace", "dev", t.dev, "root", "handle", "1:", "htb", "default", def)
	tc("class", "add", "dev", t.dev, "parent", "1:", "classid", "1:1", "htb", "rate", kbit(t.rate), "ceil", kbit(t.rate))

	for i, d := range capped {
		id := fmt.Sprintf("1:%x", 0x20+i)
		c := kbit(t.caps(d))
		tc("class", "add", "dev", t.dev, "parent", "1:1", "classid", id, "htb", "rate", c, "ceil", c)
		tc("qdisc", "add", "dev", t.dev, "parent", id, "fq_codel")
		filter("1:", d.IP, id, 1)
	}

	switch q.Mode {
	case ModeFIFO:
		tc("class", "add", "dev", t.dev, "parent", "1:1", "classid", "1:10", "htb", "rate", kbit(t.rate), "ceil", kbit(t.rate))
		tc("qdisc", "add", "dev", t.dev, "parent", "1:10", "handle", "10:", "bfifo", "limit", fmt.Sprint(fifoBytes))
	case ModeCake:
		tc("class", "add", "dev", t.dev, "parent", "1:1", "classid", "1:10", "htb", "rate", kbit(t.rate), "ceil", kbit(t.rate))
		tc("qdisc", "add", "dev", t.dev, "parent", "1:10", "handle", "10:", "cake", "bandwidth", kbit(t.rate), "besteffort", t.host())
	case ModeDRR:
		tc("class", "add", "dev", t.dev, "parent", "1:1", "classid", "1:10", "htb", "rate", kbit(t.rate), "ceil", kbit(t.rate))
		tc("qdisc", "add", "dev", t.dev, "parent", "1:10", "handle", "10:", "drr")
		for i, d := range plain {
			id := fmt.Sprintf("10:%x", i+1)
			tc("class", "add", "dev", t.dev, "parent", "10:", "classid", id, "drr", "quantum", "1514")
			tc("qdisc", "add", "dev", t.dev, "parent", id, "fq_codel")
			filter("10:", d.IP, id, 1)
		}
		// DRR drops packets that match no class, so add a catch-all class.
		tc("class", "add", "dev", t.dev, "parent", "10:", "classid", "10:ff", "drr", "quantum", "1514")
		tc("qdisc", "add", "dev", t.dev, "parent", "10:ff", "fq_codel")
		tc("filter", "add", "dev", t.dev, "parent", "10:", "protocol", "ip", "prio", "100",
			"u32", "match", "u32", "0", "0", "flowid", "10:ff")
	case ModePriority:
		tc("class", "add", "dev", t.dev, "parent", "1:1", "classid", "1:10", "htb", "rate", kbit(t.rate), "ceil", kbit(t.rate))
		tc("qdisc", "add", "dev", t.dev, "parent", "1:10", "handle", "10:", "prio", "bands", "3",
			"priomap", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1")
		for b := 1; b <= 3; b++ {
			tc("qdisc", "add", "dev", t.dev, "parent", fmt.Sprintf("10:%d", b), "fq_codel")
		}
		for _, d := range plain {
			filter("10:", d.IP, fmt.Sprintf("10:%d", priorities[q.priorityOf(d)]), 1)
		}
	case ModeSafePriority:
		// Guaranteed minimum shares so the lowest class cannot starve.
		shares := []struct {
			id    string
			pct   int
			prio  int
			label string
		}{{"1:11", 50, 0, "high"}, {"1:12", 30, 1, "normal"}, {"1:13", 20, 2, "low"}}
		for _, s := range shares {
			tc("class", "add", "dev", t.dev, "parent", "1:1", "classid", s.id, "htb",
				"rate", kbit(t.rate*s.pct/100), "ceil", kbit(t.rate), "prio", fmt.Sprint(s.prio))
			tc("qdisc", "add", "dev", t.dev, "parent", s.id, "fq_codel")
		}
		for _, d := range plain {
			filter("1:", d.IP, fmt.Sprintf("1:1%d", priorities[q.priorityOf(d)]), 1)
		}
	}
	return cmds
}

// PlanText renders a plan for humans.
func PlanText(cmds []Cmd) string {
	var b strings.Builder
	for _, c := range cmds {
		if c.IgnoreErr {
			b.WriteString("-")
		}
		b.WriteString(c.String())
		b.WriteString("\n")
	}
	return b.String()
}
