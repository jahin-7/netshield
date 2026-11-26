package diag

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jahin-7/netshield/internal/execx"
	"github.com/jahin-7/netshield/internal/qosbench"
)

// Prober runs measurements. Proc and Sys are the filesystem roots used for
// host metrics, replaceable in tests.
type Prober struct {
	Run  execx.Runner
	Proc string
	Sys  string
}

func (p *Prober) proc() string {
	if p.Proc != "" {
		return p.Proc
	}
	return "/proc"
}

func (p *Prober) sys() string {
	if p.Sys != "" {
		return p.Sys
	}
	return "/sys"
}

var (
	pingTime  = regexp.MustCompile(`time=([0-9.]+) ?ms`)
	pingStats = regexp.MustCompile(`(\d+) packets transmitted, (\d+) (?:packets )?received`)
)

// parsePing extracts reply times and counts from ping output.
func parsePing(out string) (rtts []float64, sent, recv int, ok bool) {
	for _, m := range pingTime.FindAllStringSubmatch(out, -1) {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			rtts = append(rtts, v)
		}
	}
	if m := pingStats.FindStringSubmatch(out); m != nil {
		sent, _ = strconv.Atoi(m[1])
		recv, _ = strconv.Atoi(m[2])
		ok = true
	}
	return rtts, sent, recv, ok
}

// Ping measures loss, latency and jitter to a target with ICMP.
func (p *Prober) Ping(ctx context.Context, class Class, name, target, medium string, count int, interval time.Duration) Probe {
	pr := Probe{Class: class, Name: name, Target: target, Medium: medium}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(count)*interval+4*time.Second)
	defer cancel()
	out, err := p.Run.Run(ctx, "", "ping", "-n", "-c", strconv.Itoa(count), "-i", fmt.Sprintf("%.2f", interval.Seconds()), "-W", "1", target)
	rtts, sent, recv, parsed := parsePing(out)
	if !parsed {
		pr.Error = lastLine(err, out)
		return pr
	}
	pr.Sent, pr.Recv = sent, recv
	if sent > 0 {
		pr.LossPct = 100 * float64(sent-recv) / float64(sent)
	}
	pr.OK = recv > 0
	if len(rtts) > 0 {
		pr.RTTAvgMS = qosbench.Mean(rtts)
		pr.RTTP95MS = qosbench.Percentile(rtts, 95)
		pr.RTTMaxMS = qosbench.Percentile(rtts, 100)
		var d float64
		for i := 1; i < len(rtts); i++ {
			if rtts[i] > rtts[i-1] {
				d += rtts[i] - rtts[i-1]
			} else {
				d += rtts[i-1] - rtts[i]
			}
		}
		if len(rtts) > 1 {
			pr.JitterMS = d / float64(len(rtts)-1)
		}
	}
	if !pr.OK {
		pr.Error = "no replies"
	}
	return pr
}

func lastLine(err error, out string) string {
	s := strings.TrimSpace(out)
	if s == "" && err != nil {
		s = err.Error()
	}
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// DNS times one lookup against a specific resolver without touching the
// system's resolver configuration.
func (p *Prober) DNS(ctx context.Context, name, server, query string, primary bool, timeout time.Duration) Probe {
	pr := Probe{Class: ClassDNS, Name: name, Target: server, Primary: primary}
	addr := server
	if _, _, err := net.SplitHostPort(server); err != nil {
		addr = net.JoinHostPort(server, "53")
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: timeout}
		return d.DialContext(ctx, "udp", addr)
	}}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	ips, err := r.LookupHost(ctx, query)
	pr.LatencyMS = float64(time.Since(start).Microseconds()) / 1000
	if err != nil {
		pr.Error = shorten(err.Error())
		return pr
	}
	pr.OK = len(ips) > 0
	return pr
}

// TCP times a TCP connection to host:port.
func (p *Prober) TCP(ctx context.Context, name, target string, timeout time.Duration) Probe {
	pr := Probe{Class: ClassTCP, Name: name, Target: target}
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", target)
	pr.LatencyMS = float64(time.Since(start).Microseconds()) / 1000
	if err != nil {
		pr.Error = shorten(err.Error())
		return pr
	}
	c.Close()
	pr.OK = true
	return pr
}

func shorten(s string) string {
	if len(s) > 100 {
		return s[:100]
	}
	return s
}

func readFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(b), err
}

// cpuTimes returns idle and total jiffies from the first line of /proc/stat.
func cpuTimes(stat string) (idle, total float64, ok bool) {
	sc := bufio.NewScanner(strings.NewReader(stat))
	if !sc.Scan() {
		return 0, 0, false
	}
	f := strings.Fields(sc.Text())
	if len(f) < 6 || f[0] != "cpu" {
		return 0, 0, false
	}
	for i, s := range f[1:] {
		v, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return 0, 0, false
		}
		total += v
		if i == 3 || i == 4 { // idle and iowait
			idle += v
		}
	}
	return idle, total, true
}

func memAvailMB(meminfo string) (int64, bool) {
	for _, l := range strings.Split(meminfo, "\n") {
		if strings.HasPrefix(l, "MemAvailable:") {
			f := strings.Fields(l)
			if len(f) >= 2 {
				if kb, err := strconv.ParseInt(f[1], 10, 64); err == nil {
					return kb / 1024, true
				}
			}
		}
	}
	return 0, false
}

func ifaceCounters(sys, name string) (IfaceCounters, error) {
	c := IfaceCounters{Name: name}
	for file, dst := range map[string]*int64{"rx_errors": &c.RxErrors, "tx_errors": &c.TxErrors, "rx_dropped": &c.RxDropped, "tx_dropped": &c.TxDropped} {
		s, err := readFile(filepath.Join(sys, "class", "net", name, "statistics", file))
		if err != nil {
			return c, err
		}
		v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil {
			return c, err
		}
		*dst = v
	}
	return c, nil
}

// HostMetrics samples CPU over window and reads memory, load and interface
// counters. Anything unreadable is returned as unavailable.
func (p *Prober) HostMetrics(ctx context.Context, ifaces []string, window time.Duration) (Host, []Unavailable) {
	var h Host
	var un []Unavailable
	s0, err0 := readFile(filepath.Join(p.proc(), "stat"))
	select {
	case <-time.After(window):
	case <-ctx.Done():
	}
	s1, err1 := readFile(filepath.Join(p.proc(), "stat"))
	i0, t0, ok0 := cpuTimes(s0)
	i1, t1, ok1 := cpuTimes(s1)
	if err0 != nil || err1 != nil || !ok0 || !ok1 || t1 <= t0 {
		un = append(un, Unavailable{"host CPU", "could not read /proc/stat"})
	} else {
		h.CPUBusyPct = 100 * (1 - (i1-i0)/(t1-t0))
	}
	if mi, err := readFile(filepath.Join(p.proc(), "meminfo")); err == nil {
		if mb, ok := memAvailMB(mi); ok {
			h.MemAvailMB = mb
		}
	} else {
		un = append(un, Unavailable{"host memory", err.Error()})
	}
	if la, err := readFile(filepath.Join(p.proc(), "loadavg")); err == nil {
		if f := strings.Fields(la); len(f) > 0 {
			h.Load1, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	for _, n := range ifaces {
		c, err := ifaceCounters(p.sys(), n)
		if err != nil {
			un = append(un, Unavailable{"interface counters " + n, "not readable"})
			continue
		}
		h.Ifaces = append(h.Ifaces, c)
	}
	return h, un
}

var (
	ethSpeed  = regexp.MustCompile(`Speed: (\S+)`)
	ethDuplex = regexp.MustCompile(`Duplex: (\S+)`)
	ethLink   = regexp.MustCompile(`Link detected: (\S+)`)
	iwSignal  = regexp.MustCompile(`signal: (-?\d+) dBm`)
	iwTxRate  = regexp.MustCompile(`tx bitrate: ([0-9.]+ \S+)`)
)

// ParseEthtool summarises `ethtool IFACE` output.
func ParseEthtool(out string) (string, bool) {
	link := ethLink.FindStringSubmatch(out)
	if link == nil {
		return "", false
	}
	parts := []string{"link " + link[1]}
	if m := ethSpeed.FindStringSubmatch(out); m != nil {
		parts = append(parts, "speed "+m[1])
	}
	if m := ethDuplex.FindStringSubmatch(out); m != nil {
		parts = append(parts, "duplex "+m[1])
	}
	return strings.Join(parts, ", "), true
}

// ParseIw summarises `iw dev IFACE link` output. A disconnected radio is
// reported as not ok.
func ParseIw(out string) (string, bool) {
	if strings.Contains(out, "Not connected") {
		return "", false
	}
	sig := iwSignal.FindStringSubmatch(out)
	if sig == nil {
		return "", false
	}
	d := "signal " + sig[1] + " dBm"
	if m := iwTxRate.FindStringSubmatch(out); m != nil {
		d += ", tx bitrate " + m[1]
	}
	return d, true
}

// Link collects ethtool or iw data for one interface.
func (p *Prober) Link(ctx context.Context, iface, kind string) (*Link, *Unavailable) {
	switch kind {
	case "ethernet":
		out, err := p.Run.Run(ctx, "", "ethtool", iface)
		if d, ok := ParseEthtool(out); err == nil && ok {
			return &Link{Iface: iface, Kind: kind, Detail: d}, nil
		}
		return nil, &Unavailable{"ethernet link " + iface, "ethtool reported no usable data"}
	case "wifi":
		out, err := p.Run.Run(ctx, "", "iw", "dev", iface, "link")
		if d, ok := ParseIw(out); err == nil && ok {
			return &Link{Iface: iface, Kind: kind, Detail: d}, nil
		}
		return nil, &Unavailable{"wifi radio statistics " + iface, "not connected or not reported by the driver"}
	}
	return nil, &Unavailable{"link " + iface, "unknown link kind " + kind}
}

// Route returns the first line of `ip route get TARGET`.
func (p *Prober) Route(ctx context.Context, target string) (string, bool) {
	out, err := p.Run.Run(ctx, "", "ip", "route", "get", target)
	if err != nil {
		return "", false
	}
	line := strings.TrimSpace(strings.SplitN(out, "\n", 2)[0])
	return target + ": " + line, line != ""
}
