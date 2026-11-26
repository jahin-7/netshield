package diag

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/execx"
)

const pingOut = `PING 10.0.0.1 (10.0.0.1) 56(84) bytes of data.
64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=10.0 ms
64 bytes from 10.0.0.1: icmp_seq=2 ttl=64 time=20.0 ms
64 bytes from 10.0.0.1: icmp_seq=4 ttl=64 time=30.0 ms

--- 10.0.0.1 ping statistics ---
4 packets transmitted, 3 received, 25% packet loss, time 600ms
`

func TestPing(t *testing.T) {
	fake := &execx.Fake{Handler: func(execx.Call) (string, error) { return pingOut, nil }}
	p := (&Prober{Run: fake}).Ping(context.Background(), ClassExternal, "t1", "10.0.0.1", "", 4, 200*time.Millisecond)
	if !p.OK || p.Sent != 4 || p.Recv != 3 || p.LossPct != 25 || p.RTTAvgMS != 20 || p.JitterMS != 10 {
		t.Errorf("unexpected probe %+v", p)
	}
	if p.RTTP95MS < 29 {
		t.Errorf("p95 = %v", p.RTTP95MS)
	}
}

func TestPingFailures(t *testing.T) {
	allLost := "--- x ---\n10 packets transmitted, 0 received, 100% packet loss, time 9ms\n"
	p := (&Prober{Run: &execx.Fake{Handler: func(execx.Call) (string, error) { return allLost, nil }}}).
		Ping(context.Background(), ClassExternal, "t", "10.0.0.9", "", 10, 200*time.Millisecond)
	if p.OK || p.LossPct != 100 || p.Error == "" {
		t.Errorf("all-lost probe: %+v", p)
	}
	unreach := &execx.Fake{Handler: func(execx.Call) (string, error) { return "", errFake("ping: connect: Network is unreachable") }}
	p = (&Prober{Run: unreach}).Ping(context.Background(), ClassExternal, "t", "10.0.0.9", "", 10, 200*time.Millisecond)
	if p.OK || p.Error != "ping: connect: Network is unreachable" {
		t.Errorf("unreachable probe: %+v", p)
	}
}

type errFake string

func (e errFake) Error() string { return string(e) }

func TestTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pr := (&Prober{}).TCP(context.Background(), "local", ln.Addr().String(), time.Second)
	if !pr.OK {
		t.Errorf("connect failed: %+v", pr)
	}
	ln.Close()
	pr = (&Prober{}).TCP(context.Background(), "closed", ln.Addr().String(), time.Second)
	if pr.OK || pr.Error == "" {
		t.Errorf("closed port reported OK: %+v", pr)
	}
}

func TestDNSUnreachable(t *testing.T) {
	pr := (&Prober{}).DNS(context.Background(), "x", "127.0.0.1:1", "example.test", true, 500*time.Millisecond)
	if pr.OK || pr.Error == "" || !pr.Primary {
		t.Errorf("unreachable resolver reported OK: %+v", pr)
	}
}

func TestHostMetrics(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("proc/stat", "cpu  100 0 100 700 100 0 0 0 0 0\n")
	write("proc/meminfo", "MemTotal: 8000000 kB\nMemAvailable: 2048000 kB\n")
	write("proc/loadavg", "0.52 0.40 0.30 1/200 999\n")
	for f, v := range map[string]string{"rx_errors": "1", "tx_errors": "2", "rx_dropped": "3", "tx_dropped": "4"} {
		write("sys/class/net/eth9/statistics/"+f, v+"\n")
	}
	pr := &Prober{Proc: filepath.Join(root, "proc"), Sys: filepath.Join(root, "sys")}
	// Advance the counters during the sampling window: 400 busy of 800 total.
	go func() {
		time.Sleep(50 * time.Millisecond)
		write("proc/stat", "cpu  300 0 300 1100 100 0 0 0 0 0\n")
	}()
	h, un := pr.HostMetrics(context.Background(), []string{"eth9", "missing0"}, 200*time.Millisecond)
	if h.CPUBusyPct < 49 || h.CPUBusyPct > 51 {
		t.Errorf("cpu = %v, want about 50", h.CPUBusyPct)
	}
	if h.MemAvailMB != 2000 || h.Load1 != 0.52 {
		t.Errorf("mem/load wrong: %+v", h)
	}
	if len(h.Ifaces) != 1 || h.Ifaces[0].TxDropped != 4 {
		t.Errorf("interface counters wrong: %+v", h.Ifaces)
	}
	if len(un) != 1 || un[0].Item != "interface counters missing0" {
		t.Errorf("unavailable should list the missing interface only: %+v", un)
	}
}

func TestParseEthtoolAndIw(t *testing.T) {
	if d, ok := ParseEthtool("Settings for eth0:\n\tSpeed: 1000Mb/s\n\tDuplex: Full\n\tLink detected: yes\n"); !ok || d != "link yes, speed 1000Mb/s, duplex Full" {
		t.Errorf("ethtool: %q %v", d, ok)
	}
	if _, ok := ParseEthtool("garbage"); ok {
		t.Error("garbage ethtool output accepted")
	}
	iw := "Connected to aa:bb:cc:dd:ee:ff (on wlp1s0)\n\tsignal: -55 dBm\n\ttx bitrate: 866.7 MBit/s VHT-MCS 9\n"
	if d, ok := ParseIw(iw); !ok || d != "signal -55 dBm, tx bitrate 866.7 MBit/s" {
		t.Errorf("iw: %q %v", d, ok)
	}
	if _, ok := ParseIw("Not connected."); ok {
		t.Error("disconnected radio reported as data")
	}
}

func TestLinkUnavailableIsRecorded(t *testing.T) {
	fake := &execx.Fake{Handler: func(execx.Call) (string, error) { return "Not connected.\n", nil }}
	l, un := (&Prober{Run: fake}).Link(context.Background(), "wlp1s0", "wifi")
	if l != nil || un == nil {
		t.Fatalf("expected unavailable, got %+v %+v", l, un)
	}
}
