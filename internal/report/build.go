package report

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jahin-7/netshield/internal/corr"
	"github.com/jahin-7/netshield/internal/devices"
	"github.com/jahin-7/netshield/internal/diag"
	"github.com/jahin-7/netshield/internal/dnsfilter"
	"github.com/jahin-7/netshield/internal/endpoint"
	"github.com/jahin-7/netshield/internal/ids"
	"github.com/jahin-7/netshield/internal/response"
)

// Source names, used in coverage and warnings.
const (
	SrcDiag     = "diagnostics"
	SrcDNS      = "dns"
	SrcIDS      = "ids"
	SrcFindings = "correlation"
	SrcEndpoint = "endpoint"
	SrcResponse = "response"
	SrcDevices  = "devices"
)

// SourceState says whether a source could be read at all.
type SourceState struct {
	Configured bool
	Err        string
}

// Input is everything stored for the window, already filtered to it.
type Input struct {
	Kind    Kind
	From    time.Time
	To      time.Time
	Now     time.Time
	Loc     *time.Location
	Subject string // incident: device address

	// Truncated names sources whose stored records exceeded what was read.
	Truncated []string

	Sources  map[string]SourceState
	Diag     []*diag.Snapshot
	IDS      []ids.StoredEvent
	Findings []corr.Finding
	DNS      []dnsfilter.QueryRecord
	Endpoint []endpoint.Event
	Actions  []response.Action
	Devices  []devices.Device
}

var titles = map[Kind]string{
	DailyOps:      "Daily operations report",
	WeeklyNetwork: "Weekly network health report",
	WeeklySec:     "Weekly security report",
	MonthlyOwner:  "Monthly owner summary",
	Incident:      "Incident report",
}

// Build assembles a report. It validates the window and template and records
// a coverage line for every source the template reads.
func Build(in Input) (*Report, error) {
	if !in.Kind.Valid() {
		return nil, fmt.Errorf("unknown report kind %q", in.Kind)
	}
	if !in.To.After(in.From) {
		return nil, fmt.Errorf("the report window must end after it starts")
	}
	if in.Kind == Incident && strings.TrimSpace(in.Subject) == "" {
		return nil, fmt.Errorf("an incident report needs the device address it is about")
	}
	if in.Loc == nil {
		in.Loc = time.UTC
	}
	r := &Report{
		Schema: SchemaVersion, Kind: in.Kind, Title: titles[in.Kind], Subject: in.Subject,
		GeneratedAt: in.Now.UTC(), From: in.From.UTC(), To: in.To.UTC(), Timezone: in.Loc.String(),
		Coverage: []Coverage{}, Warnings: []string{}, Sections: []Section{},
	}
	b := &builder{in: in, r: r}
	switch in.Kind {
	case DailyOps:
		b.network(false)
		b.devices()
		b.securityCounts()
		b.actions()
	case WeeklyNetwork:
		b.network(true)
		b.devices()
	case WeeklySec:
		b.securityCounts()
		b.dns()
		b.findings()
		b.actions()
	case MonthlyOwner:
		b.network(false)
		b.devices()
		b.securityCounts()
		b.findings()
		b.actions()
	case Incident:
		b.incident()
	}
	b.finish()
	return r, nil
}

type builder struct {
	in   Input
	r    *Report
	seen map[string]bool
}

func (b *builder) loc(t time.Time) string { return t.In(b.in.Loc).Format("2006-01-02 15:04") }
func (b *builder) unix(s int64) string    { return b.loc(time.Unix(s, 0)) }
func utcUnix(s int64) string              { return time.Unix(s, 0).UTC().Format(time.RFC3339) }
func itoa(n int) string                   { return strconv.Itoa(n) }

func (b *builder) add(s Section) { b.r.Sections = append(b.r.Sections, s) }

func (b *builder) cover(c Coverage) {
	if b.seen == nil {
		b.seen = map[string]bool{}
	}
	b.seen[c.Source] = true
	b.r.Coverage = append(b.r.Coverage, c)
	switch c.Status {
	case CovNotConfigured:
		b.r.Warnings = append(b.r.Warnings, fmt.Sprintf("%s is not set up on this machine, so this report has no %s data.", c.Source, c.Source))
	case CovError:
		b.r.Warnings = append(b.r.Warnings, fmt.Sprintf("%s could not be read (%s); its section is missing, not zero.", c.Source, c.Note))
	case CovNoData:
		b.r.Warnings = append(b.r.Warnings, fmt.Sprintf("%s stored nothing in this window; an empty section means no records, not a clean bill of health.", c.Source))
	}
}

// state returns a non-ok coverage line for a source that cannot back a
// section, or false when the source is readable.
func (b *builder) state(src string) (Coverage, bool) {
	st, ok := b.in.Sources[src]
	switch {
	case ok && st.Err != "":
		return Coverage{Source: src, Status: CovError, Note: st.Err}, true
	case !ok || !st.Configured:
		return Coverage{Source: src, Status: CovNotConfigured}, true
	}
	return Coverage{}, false
}

func span(c *Coverage, first, last int64) {
	if c.Records == 0 {
		return
	}
	c.First, c.Last = utcUnix(first), utcUnix(last)
}

func (b *builder) finish() {
	for _, src := range b.in.Truncated {
		b.r.Warnings = append(b.r.Warnings, fmt.Sprintf("%s has more records in this window than were read; its counts are lower bounds.", src))
	}
	sort.SliceStable(b.r.Coverage, func(i, j int) bool { return b.r.Coverage[i].Source < b.r.Coverage[j].Source })
	// The reader must always be able to tell inferred from measured.
	b.r.Warnings = append(b.r.Warnings, "Sections marked inferred are conclusions drawn from the measurements, not measurements, and can be wrong.")
}

// network summarises active probes per target.
func (b *builder) network(detail bool) {
	if c, bad := b.state(SrcDiag); bad {
		b.cover(c)
		return
	}
	c := Coverage{Source: SrcDiag, Status: CovOK, Records: len(b.in.Diag), HoursIn: hoursIn(b.in.From, b.in.To)}
	if len(b.in.Diag) == 0 {
		c.Status = CovNoData
		b.cover(c)
		return
	}
	hours := map[int64]bool{}
	type agg struct {
		class, name, target string
		runs, fails         int
		lossSum, rttSum     float64
		rttN                int
		p95Max, latSum      float64
		latN                int
	}
	probes := map[string]*agg{}
	var order []string
	var first, last int64 = 1 << 62, 0
	var gap time.Duration
	var prev time.Time
	snaps := append([]*diag.Snapshot(nil), b.in.Diag...)
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Time.Before(snaps[j].Time) })
	for _, s := range snaps {
		t := s.Time.Unix()
		hours[t/3600] = true
		first, last = min(first, t), max(last, t)
		if !prev.IsZero() && s.Time.Sub(prev) > gap {
			gap = s.Time.Sub(prev)
		}
		prev = s.Time
		for _, p := range s.Probes {
			k := string(p.Class) + "|" + p.Name + "|" + p.Target
			a := probes[k]
			if a == nil {
				a = &agg{class: string(p.Class), name: p.Name, target: p.Target}
				probes[k] = a
				order = append(order, k)
			}
			a.runs++
			if !p.OK {
				a.fails++
			}
			if p.Sent > 0 {
				a.lossSum += p.LossPct
			}
			if p.Recv > 0 {
				a.rttSum += p.RTTAvgMS
				a.rttN++
				a.p95Max = max(a.p95Max, p.RTTP95MS)
			}
			if p.LatencyMS > 0 {
				a.latSum += p.LatencyMS
				a.latN++
			}
		}
	}
	c.HoursWith = len(hours)
	span(&c, first, last)
	c.Note = fmt.Sprintf("%d runs; longest gap between runs %s", len(snaps), gap.Round(time.Minute))
	b.cover(c)
	if c.HoursWith < c.HoursIn {
		b.r.Warnings = append(b.r.Warnings, fmt.Sprintf("Diagnostics have measurements in %d of %d hours of this window.", c.HoursWith, c.HoursIn))
	}

	t := Table{Name: "probes", Columns: []string{"class", "name", "target", "runs", "failed runs", "avg loss %", "avg rtt ms", "worst p95 ms", "avg dns/tcp ms"}}
	for _, k := range order {
		a := probes[k]
		loss, rtt, lat := "-", "-", "-"
		if a.runs > 0 {
			loss = fmt.Sprintf("%.1f", a.lossSum/float64(a.runs))
		}
		if a.rttN > 0 {
			rtt = fmt.Sprintf("%.1f", a.rttSum/float64(a.rttN))
		}
		if a.latN > 0 {
			lat = fmt.Sprintf("%.1f", a.latSum/float64(a.latN))
		}
		p95 := "-"
		if a.p95Max > 0 {
			p95 = fmt.Sprintf("%.1f", a.p95Max)
		}
		t.Rows = append(t.Rows, []string{a.class, a.name, a.target, itoa(a.runs), itoa(a.fails), loss, rtt, p95, lat})
	}
	sec := Section{Title: "Network measurements", Basis: Measured, Note: "Active probes run by NetShield. Averages are over stored runs only.", Tables: []Table{t}}

	var bloat Table
	bloat.Name, bloat.Columns = "latency-under-load", []string{"time", "server", "idle avg ms", "loaded avg ms", "loaded p95 ms", "up Mbit/s", "down Mbit/s", "scheduler"}
	for _, s := range snaps {
		if x := s.Bloat; x != nil {
			bloat.Rows = append(bloat.Rows, []string{b.loc(x.Time), x.Server, f1(x.UnloadedAvgMS), f1(x.LoadedAvgMS), f1(x.LoadedP95MS), f1(x.UpMbit), f1(x.DownMbit), x.Scheduler})
		}
	}
	if len(bloat.Rows) > 0 {
		sec.Tables = append(sec.Tables, bloat)
	}
	b.add(sec)

	// Diagnoses are the engine's conclusions: inferred, with their own label.
	type dg struct {
		title, conf string
		n           int
		last        time.Time
		evidence    string
	}
	ds := map[string]*dg{}
	var dorder []string
	for _, s := range snaps {
		for _, d := range s.Diagnoses {
			x := ds[d.ID+"|"+string(d.Confidence)]
			if x == nil {
				x = &dg{title: d.Title, conf: string(d.Confidence)}
				ds[d.ID+"|"+string(d.Confidence)] = x
				dorder = append(dorder, d.ID+"|"+string(d.Confidence))
			}
			x.n++
			x.last = s.Time
			x.evidence = strings.Join(d.Evidence, "; ")
		}
	}
	if len(dorder) > 0 {
		dt := Table{Name: "diagnoses", Columns: []string{"finding", "confidence label", "runs", "last seen", "evidence from last run"}}
		for _, k := range dorder {
			x := ds[k]
			dt.Rows = append(dt.Rows, []string{x.title, x.conf, itoa(x.n), b.loc(x.last), x.evidence})
		}
		b.add(Section{Title: "Diagnoses", Basis: Inferred, Note: "Conclusions from the measurements above. Only 'Confirmed measurement' is a direct reading; the other labels are judgements.", Tables: []Table{dt}})
	}
	if detail {
		ht := Table{Name: "host-health", Columns: []string{"stat", "value"}}
		var maxCPU, maxLoad float64
		minMem := int64(1 << 40)
		for _, s := range snaps {
			maxCPU, maxLoad = max(maxCPU, s.Host.CPUBusyPct), max(maxLoad, s.Host.Load1)
			minMem = min(minMem, s.Host.MemAvailMB)
		}
		ht.Rows = [][]string{{"peak CPU busy %", f1(maxCPU)}, {"peak load (1 min)", fmt.Sprintf("%.2f", maxLoad)}, {"lowest memory available MB", strconv.FormatInt(minMem, 10)}}
		b.add(Section{Title: "NetShield host", Basis: Measured, Tables: []Table{ht}})
	}
}

func f1(v float64) string { return fmt.Sprintf("%.1f", v) }

func hoursIn(from, to time.Time) int { return int(to.Sub(from).Hours() + 0.5) }

func (b *builder) devices() {
	if c, bad := b.state(SrcDevices); bad {
		b.cover(c)
		return
	}
	c := Coverage{Source: SrcDevices, Status: CovOK}
	t := Table{Name: "devices", Columns: []string{"name", "mac", "last address", "group", "first seen", "last seen", "seen in window"}}
	var first, last int64 = 1 << 62, 0
	n := 0
	for _, d := range b.in.Devices {
		in := d.LastSeen >= b.in.From.Unix() && d.FirstSeen < b.in.To.Unix()
		if in {
			n++
		}
		name := d.DisplayName
		if name == "" {
			name = d.Hostname
		}
		t.Rows = append(t.Rows, []string{name, d.MAC, d.IP, d.Group, b.unix(d.FirstSeen), b.unix(d.LastSeen), yesno(in)})
		first, last = min(first, d.FirstSeen), max(last, d.LastSeen)
	}
	c.Records = len(b.in.Devices)
	span(&c, first, last)
	if c.Records == 0 {
		c.Status = CovNoData
	}
	b.cover(c)
	b.add(Section{Title: "Devices", Basis: Measured, Note: fmt.Sprintf("%d known devices, %d seen in this window. A device that was not seen may simply have been off.", len(b.in.Devices), n), Tables: []Table{t}})
}

func yesno(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// securityCounts counts IDS alerts and endpoint events by level.
func (b *builder) securityCounts() {
	if c, bad := b.state(SrcIDS); bad {
		b.cover(c)
	} else {
		c := Coverage{Source: SrcIDS, Status: CovOK, Records: len(b.in.IDS)}
		var first, last int64 = 1 << 62, 0
		byLevel, bySig := map[string]int{}, map[string]int{}
		suppressed := 0
		for _, e := range b.in.IDS {
			first, last = min(first, e.Time), max(last, e.LastTime)
			if e.Suppressed {
				suppressed += e.Count
				continue
			}
			byLevel[e.Level] += e.Count
			bySig[e.Signature] += e.Count
		}
		span(&c, first, last)
		if c.Records == 0 {
			c.Status = CovNoData
		}
		b.cover(c)
		lt := Table{Name: "ids-alerts-by-level", Columns: []string{"level", "alerts"}}
		for _, l := range sortedKeys(byLevel) {
			lt.Rows = append(lt.Rows, []string{l, itoa(byLevel[l])})
		}
		st := Table{Name: "ids-top-signatures", Columns: []string{"signature", "alerts"}}
		for _, k := range topN(bySig, 10) {
			st.Rows = append(st.Rows, []string{k, itoa(bySig[k])})
		}
		b.add(Section{Title: "Intrusion detection alerts", Basis: Measured,
			Note:   fmt.Sprintf("Counts of what Suricata reported, not proof of an attack. %d alerts were suppressed by owner rules and are not counted.", suppressed),
			Tables: []Table{lt, st}})
	}
	if c, bad := b.state(SrcEndpoint); bad {
		b.cover(c)
		return
	}
	c := Coverage{Source: SrcEndpoint, Status: CovOK, Records: len(b.in.Endpoint)}
	byAgent := map[string]int{}
	var first, last int64 = 1 << 62, 0
	for _, e := range b.in.Endpoint {
		byAgent[e.AgentID]++
		first, last = min(first, e.Time.Unix()), max(last, e.Time.Unix())
	}
	span(&c, first, last)
	if c.Records == 0 {
		c.Status = CovNoData
	}
	b.cover(c)
	t := Table{Name: "endpoint-events-by-agent", Columns: []string{"agent", "events"}}
	for _, k := range sortedKeys(byAgent) {
		t.Rows = append(t.Rows, []string{k, itoa(byAgent[k])})
	}
	b.add(Section{Title: "Endpoint events", Basis: Measured, Tables: []Table{t}})
}

func (b *builder) dns() {
	if c, bad := b.state(SrcDNS); bad {
		b.cover(c)
		return
	}
	c := Coverage{Source: SrcDNS, Status: CovOK, Records: len(b.in.DNS)}
	var first, last int64 = 1 << 62, 0
	dec := map[string]int{}
	blocked := map[string]int{}
	for _, q := range b.in.DNS {
		first, last = min(first, q.TS), max(last, q.TS)
		dec[q.Decision]++
		if q.Decision != "allow" && q.Decision != "allowed" {
			blocked[q.QName]++
		}
	}
	span(&c, first, last)
	if c.Records == 0 {
		c.Status = CovNoData
	}
	b.cover(c)
	d := Table{Name: "dns-decisions", Columns: []string{"decision", "queries"}}
	for _, k := range sortedKeys(dec) {
		d.Rows = append(d.Rows, []string{k, itoa(dec[k])})
	}
	t := Table{Name: "dns-top-non-allowed", Columns: []string{"domain", "queries"}}
	for _, k := range topN(blocked, 10) {
		t.Rows = append(t.Rows, []string{k, itoa(blocked[k])})
	}
	b.add(Section{Title: "DNS decisions", Basis: Measured, Note: "Metadata only: domain names and decisions, no page content.", Tables: []Table{d, t}})
}

func (b *builder) findings() {
	if c, bad := b.state(SrcFindings); bad {
		b.cover(c)
		return
	}
	c := Coverage{Source: SrcFindings, Status: CovOK, Records: len(b.in.Findings)}
	var first, last int64 = 1 << 62, 0
	t := Table{Name: "findings", Columns: []string{"time", "device", "signature", "score", "level", "confidence", "attribution", "why"}}
	fs := append([]corr.Finding(nil), b.in.Findings...)
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].Score > fs[j].Score })
	for _, f := range fs {
		first, last = min(first, f.TS), max(last, f.LastTS)
		who := f.DeviceName
		if who == "" {
			who = f.DeviceIP
		}
		var why []string
		for _, r := range f.Reasons {
			why = append(why, fmt.Sprint(r))
		}
		t.Rows = append(t.Rows, []string{b.unix(f.TS), who, f.Signature, itoa(f.Score), f.Level, f.Confidence, f.Attribution, strings.Join(why, "; ")})
	}
	span(&c, first, last)
	if c.Records == 0 {
		c.Status = CovNoData
	}
	b.cover(c)
	b.add(Section{Title: "Correlated findings", Basis: Inferred, Note: "Scores combine alerts with other evidence. 'alert-only' means nothing else corroborated the alert.", Tables: []Table{t}})
}

func (b *builder) actions() {
	if c, bad := b.state(SrcResponse); bad {
		b.cover(c)
		return
	}
	c := Coverage{Source: SrcResponse, Status: CovOK, Records: len(b.in.Actions)}
	var first, last int64 = 1 << 62, 0
	t := Table{Name: "response-actions", Columns: []string{"id", "kind", "target", "status", "reason", "requested by", "approved by", "created", "ended"}}
	for _, a := range b.in.Actions {
		first, last = min(first, a.CreatedAt.Unix()), max(last, a.CreatedAt.Unix())
		ended := ""
		if !a.EndedAt.IsZero() {
			ended = b.loc(a.EndedAt)
		}
		t.Rows = append(t.Rows, []string{strconv.FormatInt(a.ID, 10), a.Kind, a.Target, a.Status, a.Reason, a.RequestedBy, a.ApprovedBy, b.loc(a.CreatedAt), ended})
	}
	span(&c, first, last)
	if c.Records == 0 {
		c.Status = CovNoData
	}
	b.cover(c)
	b.add(Section{Title: "Firewall responses and quarantines", Basis: Measured, Tables: []Table{t}})
}

// incident reports everything stored about one device in the window.
func (b *builder) incident() {
	b.securityCounts()
	b.dns()
	b.findings()
	b.actions()
	if c, bad := b.state(SrcIDS); !bad {
		_ = c
		t := Table{Name: "ids-events", Columns: []string{"time", "signature", "level", "action", "peer", "count"}}
		for _, e := range b.in.IDS {
			peer := e.DstIP
			if e.DstIP == b.in.Subject || e.DeviceIP == b.in.Subject && e.DstIP == e.DeviceIP {
				peer = e.SrcIP
			}
			t.Rows = append(t.Rows, []string{b.unix(e.Time), e.Signature, e.Level, e.Action, peer, itoa(e.Count)})
		}
		if len(t.Rows) > 0 {
			b.add(Section{Title: "Alert timeline", Basis: Measured, Tables: []Table{t}})
		}
	}
}

func sortedKeys(m map[string]int) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func topN(m map[string]int, n int) []string {
	ks := sortedKeys(m)
	sort.SliceStable(ks, func(i, j int) bool { return m[ks[i]] > m[ks[j]] })
	if len(ks) > n {
		ks = ks[:n]
	}
	return ks
}
