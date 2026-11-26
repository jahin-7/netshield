package qosbench

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeIperf(t *testing.T, path string, mbit []float64, server bool) {
	t.Helper()
	var iv []map[string]any
	for _, m := range mbit {
		iv = append(iv, map[string]any{"sum": map[string]any{"bytes": m * 1e6 / 8, "seconds": 1.0}})
	}
	doc := map[string]any{"intervals": iv}
	if server {
		doc = map[string]any{"intervals": []any{}, "server_output_json": map[string]any{"intervals": iv}}
	}
	data, _ := json.Marshal(doc)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func makeRun(t *testing.T, root, name string, m Meta, rates map[string][]float64, ping string) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(m)
	_ = os.WriteFile(filepath.Join(dir, "meta.json"), data, 0o644)
	for c, r := range rates {
		writeIperf(t, filepath.Join(dir, c+".json"), r, m.UDP)
	}
	_ = os.WriteFile(filepath.Join(dir, "ping.txt"), []byte(ping), 0o644)
}

const pingText = `64 bytes from 10.99.100.1: icmp_seq=1 ttl=63 time=10.0 ms
64 bytes from 10.99.100.1: icmp_seq=2 ttl=63 time=20.0 ms
64 bytes from 10.99.100.1: icmp_seq=3 ttl=63 time=30.0 ms
3 packets transmitted, 3 received, 0% packet loss, time 400ms
`

func TestLoadRunAndAggregate(t *testing.T) {
	root := t.TempDir()
	for rep := 1; rep <= 2; rep++ {
		makeRun(t, root, fmt.Sprintf("fair__cake__%d", rep),
			Meta{Scenario: "fair", Mode: "cake", Rep: rep, WarmupS: 1, LinkKbit: 30000, Clients: []string{"c1", "c2", "c3"}},
			map[string][]float64{"c1": {0, 10, 10, 10}, "c2": {0, 10, 10, 10}, "c3": {0, 10, 10, 10}}, pingText)
		makeRun(t, root, fmt.Sprintf("fair__fifo__%d", rep),
			Meta{Scenario: "fair", Mode: "fifo", Rep: rep, WarmupS: 1, LinkKbit: 30000, Clients: []string{"c1", "c2", "c3"}},
			map[string][]float64{"c1": {0, 24, 24, 24}, "c2": {0, 3, 3, 3}, "c3": {0, 3, 3, 0.1}}, pingText)
	}
	runs, err := LoadAll(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 4 {
		t.Fatalf("loaded %d runs", len(runs))
	}
	sums := Aggregate(runs)
	if len(sums) != 2 || sums[0].Mode != "fifo" || sums[1].Mode != "cake" {
		t.Fatalf("unexpected order: %+v", sums)
	}
	fifo, cake := sums[0], sums[1]
	if cake.Reps != 2 || cake.JainMean < 0.999 || cake.TotalMbit < 29.9 {
		t.Errorf("cake summary wrong: %+v", cake)
	}
	if fifo.JainMean > 0.6 {
		t.Errorf("fifo should be unfair, Jain = %v", fifo.JainMean)
	}
	if fifo.StarveMean["c3"] != 1 || fifo.StarveLongest["c3"] != 1 {
		t.Errorf("starvation not detected: %+v", fifo)
	}
	if cake.PingP50 != 20 || cake.PingP99 < 29 {
		t.Errorf("ping percentiles wrong: %+v", cake)
	}
	md := Markdown(sums)
	if !strings.Contains(md, "| cake | 2 |") || !strings.Contains(md, "## fair") {
		t.Errorf("markdown missing rows:\n%s", md)
	}
}

func TestUDPUsesServerSide(t *testing.T) {
	root := t.TempDir()
	makeRun(t, root, "u__cake__1",
		Meta{Scenario: "u", Mode: "cake", Rep: 1, WarmupS: 0, LinkKbit: 10000, UDP: true, Clients: []string{"c1"}},
		map[string][]float64{"c1": {5, 5}}, pingText)
	r, err := LoadRun(filepath.Join(root, "u__cake__1"))
	if err != nil || r.ClientMbit["c1"] < 4.9 {
		t.Fatalf("got %+v, %v", r, err)
	}
}

func TestLoadRunRejectsBadInput(t *testing.T) {
	root := t.TempDir()
	if _, err := LoadAll(root); err == nil {
		t.Error("empty directory accepted")
	}
	makeRun(t, root, "x__cake__1", Meta{Scenario: "x", Mode: "cake", WarmupS: 5, LinkKbit: 1000, Clients: []string{"c1"}},
		map[string][]float64{"c1": {1, 2}}, "")
	if _, err := LoadRun(filepath.Join(root, "x__cake__1")); err == nil {
		t.Error("run shorter than warm-up accepted")
	}
}
