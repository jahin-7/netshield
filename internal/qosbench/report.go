package qosbench

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/jahin-7/netshield/internal/qos"
)

// Meta describes one experiment run (written by the benchmark script).
type Meta struct {
	Scenario        string   `json:"scenario"`
	Mode            string   `json:"mode"`
	Rep             int      `json:"rep"`
	DurationS       int      `json:"duration_s"`
	WarmupS         int      `json:"warmup_s"`
	LinkKbit        int      `json:"link_kbit"`
	Clients         []string `json:"clients"`
	UDP             bool     `json:"udp"`
	CPUBusyPct      float64  `json:"cpu_busy_pct"`
	MemAvailStartKB int64    `json:"mem_avail_start_kb"`
	MemAvailEndKB   int64    `json:"mem_avail_end_kb"`
}

// RunResult holds the metrics of one run.
type RunResult struct {
	Meta          Meta
	ClientMbit    map[string]float64
	TotalMbit     float64
	Jain          float64
	StarveSecs    map[string]int
	StarveLongest map[string]int
	PingP50       float64
	PingP95       float64
	PingP99       float64
	PingLoss      float64
	Drops         int64
}

type iperfInterval struct {
	Sum struct {
		Bytes   float64 `json:"bytes"`
		Seconds float64 `json:"seconds"`
	} `json:"sum"`
}

type iperfJSON struct {
	Intervals    []iperfInterval `json:"intervals"`
	ServerOutput *struct {
		Intervals []iperfInterval `json:"intervals"`
	} `json:"server_output_json"`
}

func series(path string, udp bool) ([]float64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var j iperfJSON
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	iv := j.Intervals
	if udp && j.ServerOutput != nil && len(j.ServerOutput.Intervals) > 0 {
		iv = j.ServerOutput.Intervals
	}
	out := make([]float64, 0, len(iv))
	for _, i := range iv {
		if i.Sum.Seconds <= 0 {
			continue
		}
		out = append(out, i.Sum.Bytes*8/i.Sum.Seconds/1e6)
	}
	return out, nil
}

var (
	pingTime = regexp.MustCompile(`time=([0-9.]+) ms`)
	pingLoss = regexp.MustCompile(`([0-9.]+)% packet loss`)
)

func parsePing(text string) (rtts []float64, loss float64) {
	for _, m := range pingTime.FindAllStringSubmatch(text, -1) {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			rtts = append(rtts, v)
		}
	}
	if m := pingLoss.FindStringSubmatch(text); m != nil {
		loss, _ = strconv.ParseFloat(m[1], 64)
	}
	return rtts, loss
}

var leafKinds = map[string]bool{"cake": true, "fq_codel": true, "bfifo": true, "pfifo": true}

func leafDrops(s *qos.Stats) int64 {
	var n int64
	for _, list := range [][]qos.Qdisc{s.Upload, s.Download} {
		for _, q := range list {
			if leafKinds[q.Kind] {
				n += q.Drops
			}
		}
	}
	return n
}

func loadStats(path string) (*qos.Stats, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s qos.Stats
	return &s, json.Unmarshal(data, &s)
}

// LoadRun reads one run directory and computes its metrics.
func LoadRun(dir string) (*RunResult, error) {
	data, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		return nil, err
	}
	var m Meta
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s/meta.json: %w", dir, err)
	}
	if len(m.Clients) == 0 || m.LinkKbit <= 0 {
		return nil, fmt.Errorf("%s: incomplete meta.json", dir)
	}
	r := &RunResult{Meta: m, ClientMbit: map[string]float64{}, StarveSecs: map[string]int{}, StarveLongest: map[string]int{}}
	threshold := 0.05 * float64(m.LinkKbit) / 1000 / float64(len(m.Clients))
	var means []float64
	for _, c := range m.Clients {
		s, err := series(filepath.Join(dir, c+".json"), m.UDP)
		if err != nil {
			return nil, err
		}
		if len(s) <= m.WarmupS {
			return nil, fmt.Errorf("%s: %s has only %d samples", dir, c, len(s))
		}
		steady := s[m.WarmupS:]
		mean := Mean(steady)
		r.ClientMbit[c] = mean
		r.TotalMbit += mean
		means = append(means, mean)
		r.StarveSecs[c], r.StarveLongest[c] = Starvation(steady, threshold)
	}
	r.Jain = Jain(means)

	if p, err := os.ReadFile(filepath.Join(dir, "ping.txt")); err == nil {
		rtts, loss := parsePing(string(p))
		r.PingLoss = loss
		if len(rtts) > 0 {
			r.PingP50, r.PingP95, r.PingP99 = Percentile(rtts, 50), Percentile(rtts, 95), Percentile(rtts, 99)
		}
	}
	before, e1 := loadStats(filepath.Join(dir, "stats-before.json"))
	after, e2 := loadStats(filepath.Join(dir, "stats-after.json"))
	if e1 == nil && e2 == nil {
		r.Drops = leafDrops(after) - leafDrops(before)
	}
	return r, nil
}

// LoadAll reads every run directory under root.
func LoadAll(root string) ([]*RunResult, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var runs []*RunResult
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		r, err := LoadRun(filepath.Join(root, e.Name()))
		if err != nil {
			return nil, err
		}
		runs = append(runs, r)
	}
	if len(runs) == 0 {
		return nil, fmt.Errorf("no runs found in %s", root)
	}
	return runs, nil
}

// Summary aggregates the repetitions of one scenario and mode.
type Summary struct {
	Scenario      string             `json:"scenario"`
	Mode          string             `json:"mode"`
	Reps          int                `json:"reps"`
	Clients       []string           `json:"clients"`
	ClientMbit    map[string]float64 `json:"client_mbit_mean"`
	TotalMbit     float64            `json:"total_mbit_mean"`
	JainMean      float64            `json:"jain_mean"`
	JainSD        float64            `json:"jain_sd"`
	PingP50       float64            `json:"ping_p50_ms"`
	PingP95       float64            `json:"ping_p95_ms"`
	PingP99       float64            `json:"ping_p99_ms"`
	StarveMean    map[string]float64 `json:"starvation_seconds_mean"`
	StarveLongest map[string]int     `json:"starvation_longest_run_max"`
	DropsMean     float64            `json:"drops_mean"`
	CPUBusyMean   float64            `json:"cpu_busy_pct_mean"`
	MemUsedKBMean float64            `json:"mem_used_kb_mean"`
}

// Aggregate groups runs by scenario and mode.
func Aggregate(runs []*RunResult) []Summary {
	groups := map[[2]string][]*RunResult{}
	for _, r := range runs {
		k := [2]string{r.Meta.Scenario, r.Meta.Mode}
		groups[k] = append(groups[k], r)
	}
	var out []Summary
	for k, rs := range groups {
		s := Summary{Scenario: k[0], Mode: k[1], Reps: len(rs), Clients: rs[0].Meta.Clients,
			ClientMbit: map[string]float64{}, StarveMean: map[string]float64{}, StarveLongest: map[string]int{}}
		var jain, total, p50, p95, p99, drops, cpu, mem []float64
		per := map[string][]float64{}
		starve := map[string][]float64{}
		for _, r := range rs {
			jain = append(jain, r.Jain)
			total = append(total, r.TotalMbit)
			p50, p95, p99 = append(p50, r.PingP50), append(p95, r.PingP95), append(p99, r.PingP99)
			drops = append(drops, float64(r.Drops))
			cpu = append(cpu, r.Meta.CPUBusyPct)
			mem = append(mem, float64(r.Meta.MemAvailStartKB-r.Meta.MemAvailEndKB))
			for _, c := range s.Clients {
				per[c] = append(per[c], r.ClientMbit[c])
				starve[c] = append(starve[c], float64(r.StarveSecs[c]))
				if r.StarveLongest[c] > s.StarveLongest[c] {
					s.StarveLongest[c] = r.StarveLongest[c]
				}
			}
		}
		for _, c := range s.Clients {
			s.ClientMbit[c], s.StarveMean[c] = Mean(per[c]), Mean(starve[c])
		}
		s.TotalMbit, s.JainMean, s.JainSD = Mean(total), Mean(jain), StdDev(jain)
		s.PingP50, s.PingP95, s.PingP99 = Mean(p50), Mean(p95), Mean(p99)
		s.DropsMean, s.CPUBusyMean, s.MemUsedKBMean = Mean(drops), Mean(cpu), Mean(mem)
		out = append(out, s)
	}
	order := map[string]int{}
	for i, m := range qos.Modes {
		order[m] = i
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Scenario != out[j].Scenario {
			return out[i].Scenario < out[j].Scenario
		}
		return order[out[i].Mode] < order[out[j].Mode]
	})
	return out
}

// Markdown renders the summaries as one table per scenario.
func Markdown(sums []Summary) string {
	var b strings.Builder
	b.WriteString("# QoS experiment report\n\n")
	b.WriteString("Throughput is the mean per-client rate after the warm-up seconds. Jain is computed over the per-client means (1 = equal, 1/n = one client takes all). Latency is ping under load from the last client. Starvation counts one-second samples below 5% of an equal share.\n")
	scen := ""
	for _, s := range sums {
		if s.Scenario != scen {
			scen = s.Scenario
			fmt.Fprintf(&b, "\n## %s\n\n| mode | n | per-client Mbit/s | total | Jain (sd) | ping p50/p95/p99 ms | starved s (per client) | drops | CPU %% |\n|---|---|---|---|---|---|---|---|---|\n", scen)
		}
		var per, starve []string
		for _, c := range s.Clients {
			per = append(per, fmt.Sprintf("%.1f", s.ClientMbit[c]))
			starve = append(starve, fmt.Sprintf("%.1f", s.StarveMean[c]))
		}
		fmt.Fprintf(&b, "| %s | %d | %s | %.1f | %.3f (%.3f) | %.1f / %.1f / %.1f | %s | %.0f | %.0f |\n",
			s.Mode, s.Reps, strings.Join(per, " / "), s.TotalMbit, s.JainMean, s.JainSD,
			s.PingP50, s.PingP95, s.PingP99, strings.Join(starve, " / "), s.DropsMean, s.CPUBusyMean)
	}
	return b.String()
}
