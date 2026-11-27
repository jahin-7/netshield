// Command correval replays captured Suricata and Zeek output through the
// alert ingestor and the correlation engine in a throwaway database and prints
// a summary. It exists to evaluate the scoring rules on real captures (for
// example public datasets replayed offline); it never touches a network.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/jahin-7/netshield/internal/corr"
	"github.com/jahin-7/netshield/internal/ids"
)

func main() {
	eve := flag.String("eve", "", "Suricata eve.json")
	zeek := flag.String("zeek", "", "directory of Zeek JSON logs")
	lan := flag.String("lan", "", "LAN prefix of the capture, for example 192.168.3.0/24")
	gw := flag.String("gateway", "", "gateway address inside the LAN (default: first host)")
	work := flag.String("work", "", "empty working directory for the throwaway databases")
	flag.Parse()
	if *eve == "" || *lan == "" || *work == "" {
		fmt.Fprintln(os.Stderr, "usage: correval --eve FILE --lan CIDR --work DIR [--zeek DIR] [--gateway IP]")
		os.Exit(2)
	}
	if err := run(*eve, *zeek, *lan, *gw, *work); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(eve, zeek, lan, gw, work string) error {
	prefix, err := netip.ParsePrefix(lan)
	if err != nil {
		return err
	}
	gwIP := prefix.Masked().Addr().Next()
	if gw != "" {
		if gwIP, err = netip.ParseAddr(gw); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(work, 0o700); err != nil {
		return err
	}
	idb, err := ids.OpenDB(filepath.Join(work, "ids.db"))
	if err != nil {
		return err
	}
	defer idb.Close()
	cdb, err := corr.OpenDB(filepath.Join(work, "corr.db"))
	if err != nil {
		return err
	}
	defer cdb.Close()

	const forever = 365 * 100 // captures are old; never prune them
	now := time.Now()
	icfg := &ids.Config{QueueSize: 4096, BatchSize: 200, DedupWindowSec: 60, RetentionDays: forever}
	im, err := (&ids.Ingestor{DB: idb, Cfg: icfg, LAN: prefix}).Ingest(context.Background(), eve, now)
	if err != nil {
		return err
	}
	ccfg := &corr.Config{Version: 1, ZeekDir: zeek, WindowSec: 120, SkewToleranceSec: 30, LargeUploadBytes: 1 << 20,
		BatchSize: 200, RetentionDays: forever, BenignDomains: []string{"ubuntu.com", "microsoft.com", "windowsupdate.com", "debian.org"}}
	cm, err := (&corr.Ingestor{DB: cdb, Cfg: ccfg, LAN: prefix, Gateway: gwIP}).Ingest(context.Background(), eve, now)
	if err != nil {
		return err
	}
	eng := &corr.Engine{DB: cdb, Cfg: ccfg, Alerts: idb, LAN: prefix, Gateway: gwIP}
	fs, err := eng.Run(now)
	if err != nil {
		return err
	}

	byLevel, byConf, byRule := map[string]int{}, map[string]int{}, map[string]int{}
	bySig := map[string]int{}
	for _, f := range fs {
		byLevel[f.Level]++
		byConf[f.Confidence]++
		bySig[f.Signature]++
		for _, r := range f.Reasons {
			byRule[r.Rule]++
		}
	}
	type kv struct {
		K string `json:"signature"`
		N int    `json:"findings"`
	}
	var top []kv
	for k, n := range bySig {
		top = append(top, kv{k, n})
	}
	sort.Slice(top, func(i, j int) bool { return top[i].N > top[j].N || top[i].N == top[j].N && top[i].K < top[j].K })
	if len(top) > 8 {
		top = top[:8]
	}
	scores := make([]int, 0, len(fs))
	for _, f := range fs {
		scores = append(scores, f.Score)
	}
	sort.Ints(scores)
	pct := func(p int) int {
		if len(scores) == 0 {
			return 0
		}
		return scores[(len(scores)-1)*p/100]
	}
	out := map[string]any{
		"ids_ingest": im, "corr_ingest": cm, "findings": len(fs),
		"by_level": byLevel, "by_confidence": byConf, "rules_fired": byRule,
		"score_p50": pct(50), "score_p90": pct(90), "score_max": pct(100), "top_signatures": top,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
