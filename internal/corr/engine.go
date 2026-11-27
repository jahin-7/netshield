package corr

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/jahin-7/netshield/internal/dnsfilter"
	"github.com/jahin-7/netshield/internal/ids"
)

// RulesVersion identifies the scoring rules. Bump it when a rule changes so
// stored findings can be told apart.
const RulesVersion = 1

// Confidence labels.
const (
	ConfCorroborated = "corroborated" // independent context supports the alert
	ConfAlertOnly    = "alert-only"   // nothing but the alert itself
	ConfAmbiguous    = "ambiguous"    // the device cannot be named reliably
)

// Alerts and DNSLog are the engine's read-only inputs.
type Alerts interface {
	Alerts(limit int) ([]ids.StoredEvent, error)
}

// DNSLog returns DNS filter decisions for a client between two Unix seconds.
type DNSLog interface {
	Queries(clientIP string, fromSec, toSec int64) ([]dnsfilter.QueryRecord, error)
}

// Engine turns alerts plus surrounding metadata into scored findings.
type Engine struct {
	DB      *DB
	Cfg     *Config
	Alerts  Alerts
	DNS     DNSLog
	LAN     netip.Prefix
	Gateway netip.Addr
	Names   map[string]string
}

func levelOf(score int) string {
	switch {
	case score >= 70:
		return "high"
	case score >= 40:
		return "medium"
	}
	return "low"
}

func severityPoints(level string) int {
	switch level {
	case "high":
		return 40
	case "medium":
		return 25
	}
	return 10
}

func (e *Engine) benign(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, d := range e.Cfg.BenignDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return d
		}
	}
	return ""
}

// Run scores every stored, unsuppressed alert and saves the findings.
func (e *Engine) Run(now time.Time) ([]Finding, error) {
	alerts, err := e.Alerts.Alerts(5000)
	if err != nil {
		return nil, err
	}
	// Alerts for the same signature on several devices at about the same time.
	byDev := map[int64]map[string]bool{}
	for _, a := range alerts {
		byDev[a.SID] = map[string]bool{}
	}
	win := int64(e.Cfg.WindowSec) * 1000
	for _, a := range alerts {
		for _, b := range alerts {
			if a.SID == b.SID && b.DeviceIP != "" && b.Time <= a.LastTime+win && b.LastTime >= a.Time-win {
				byDev[a.SID][b.DeviceIP] = true
			}
		}
	}
	var out []Finding
	for _, a := range alerts {
		peers := make([]string, 0, len(byDev[a.SID]))
		for ip := range byDev[a.SID] {
			peers = append(peers, ip)
		}
		sort.Strings(peers)
		f, err := e.Score(a, peers)
		if err != nil {
			return nil, err
		}
		if err := e.DB.SaveFinding(f, now); err != nil {
			return nil, err
		}
		out = append(out, *f)
	}
	return out, nil
}

// Score applies the deterministic rules to one alert. peers lists the devices
// that raised the same signature in the same window.
func (e *Engine) Score(a ids.StoredEvent, peers []string) (*Finding, error) {
	f := &Finding{AlertID: a.ID, TS: a.Time, LastTS: a.LastTime, DeviceIP: a.DeviceIP, DeviceName: a.DeviceName,
		SID: a.SID, Signature: a.Signature, Attribution: "device"}
	add := func(rule string, pts int, detail string) {
		f.Reasons = append(f.Reasons, Reason{Rule: rule, Points: pts, Detail: detail})
		f.Score += pts
	}
	add("alert-severity", severityPoints(a.Level), fmt.Sprintf("IDS rated the alert %s (severity %d)", a.Level, a.Severity))
	if a.Count >= 5 {
		add("alert-repeated", 10, fmt.Sprintf("the alert repeated %d times", a.Count))
	}

	ambiguous := a.DeviceIP == "" || a.DeviceIP == e.Gateway.String()
	remote := a.DstIP
	if ip, _ := netip.ParseAddr(a.DstIP); e.LAN.Contains(ip) {
		remote = a.SrcIP
	}
	if ambiguous {
		f.Attribution = "ambiguous"
		f.DeviceIP = ""
		add("ambiguous-attribution", 0, "the alert cannot be tied to one LAN device (address translation or the gateway itself); device-specific context was not used")
	} else if err := e.deviceContext(f, a, remote, add); err != nil {
		return nil, err
	}

	if len(peers) >= 2 {
		add("widespread", 10, fmt.Sprintf("the same signature fired for %d devices (%s) in the same window", len(peers), strings.Join(peers, ", ")))
		f.Evidence = append(f.Evidence, Evidence{Source: "ids", Summary: "peers: " + strings.Join(peers, ", ")})
	}

	if f.Score < 0 {
		f.Score = 0
	}
	if ambiguous && f.Score > 50 {
		add("cap-ambiguous", 50-f.Score, "score capped at 50 because the device is uncertain")
	}
	if f.Score > 100 {
		f.Score = 100
	}
	f.Level = levelOf(f.Score)
	switch {
	case ambiguous:
		f.Confidence = ConfAmbiguous
	case e.corroborated(f):
		f.Confidence = ConfCorroborated
	default:
		f.Confidence = ConfAlertOnly
	}
	return f, nil
}

func (e *Engine) corroborated(f *Finding) bool {
	for _, r := range f.Reasons {
		switch r.Rule {
		case "dns-blocked-recently", "large-upload":
			if r.Points > 0 {
				return true
			}
		}
	}
	return false
}

func (e *Engine) deviceContext(f *Finding, a ids.StoredEvent, remote string, add func(string, int, string)) error {
	win := int64(e.Cfg.WindowSec) * 1000
	from := a.Time - win - int64(e.Cfg.SkewToleranceSec)*1000
	to := a.LastTime + win + int64(e.Cfg.SkewToleranceSec)*1000
	recs, err := e.DB.ListMeta(MetaFilter{DeviceIP: a.DeviceIP, FromMS: from, ToMS: to, Limit: 2000})
	if err != nil {
		return err
	}
	var qs []dnsfilter.QueryRecord
	if e.DNS != nil {
		if qs, err = e.DNS.Queries(a.DeviceIP, from/1000, to/1000); err != nil {
			return err
		}
	}

	// DNS visibility: without any DNS data the "direct IP" rule would be a guess.
	dnsSeen := len(qs) > 0
	explained := ""
	var explainer *Meta
	for i := range recs {
		r := recs[i]
		switch r.Kind {
		case KindDNS:
			dnsSeen = true
			for _, ans := range r.Answers {
				if ans == remote && r.QName != "" && r.TS <= a.LastTime+int64(e.Cfg.SkewToleranceSec)*1000 && explained == "" {
					explained, explainer = r.QName, &recs[i]
				}
			}
		case KindTLS:
			if r.DstIP == remote && explained == "" && r.SNI != "" {
				explained, explainer = r.SNI, &recs[i]
			}
		}
	}

	// Blocked lookups by this device just before the alert.
	seen := map[string]bool{}
	for _, q := range qs {
		if q.Decision == dnsfilter.DecisionBlocked && q.TS*1000 <= a.LastTime+int64(e.Cfg.SkewToleranceSec)*1000 && !seen[q.QName] {
			seen[q.QName] = true
			add("dns-blocked-recently", 20, fmt.Sprintf("the device looked up %s, which DNS protection blocks (%s)", q.QName, q.Reason))
			f.Evidence = append(f.Evidence, Evidence{Source: "dns-filter",
				Summary: fmt.Sprintf("%s %s %s %s", time.Unix(q.TS, 0).UTC().Format(time.RFC3339), q.QName, q.QType, q.Decision)})
			break // one DNS signal per alert; more lookups are not more evidence
		}
	}

	switch {
	case explained != "":
		if d := e.benign(explained); d != "" {
			add("benign-update-host", -25, fmt.Sprintf("the remote host %s was reached via %s, a configured update domain (%s)", remote, explained, d))
		} else {
			add("dns-explains-connection", -5, fmt.Sprintf("the remote host %s was reached via a normal lookup of %s", remote, explained))
		}
		if explainer != nil {
			f.Evidence = append(f.Evidence, Evidence{Source: "meta", ID: explainer.ID,
				Summary: fmt.Sprintf("%s %s %s", explainer.Source, explainer.Kind, explained)})
		}
	case dnsSeen:
		add("direct-ip-connection", 10, fmt.Sprintf("no lookup or TLS name was seen for %s although the device's DNS was visible", remote))
	default:
		add("no-dns-visibility", 0, "no DNS data for this device in the window; direct-IP behaviour could not be judged")
	}

	var up int64
	var upID int64
	for _, r := range recs {
		if r.Kind == KindConn && r.DstIP == remote && r.OrigBytes > up {
			up, upID = r.OrigBytes, r.ID
		}
	}
	if up >= e.Cfg.LargeUploadBytes {
		add("large-upload", 15, fmt.Sprintf("%d bytes were sent to %s in the window", up, remote))
		f.Evidence = append(f.Evidence, Evidence{Source: "meta", ID: upID, Summary: fmt.Sprintf("conn to %s, %d bytes up", remote, up)})
	}
	return nil
}

// EstimateSkew returns the median timestamp difference (b minus a) between
// connection records the two sources both saw, matched by five-tuple and
// started within a minute of each other. ok is false with fewer than three
// matching pairs.
func EstimateSkew(a, b []Meta) (ms int64, ok bool) {
	key := func(m Meta) string {
		return fmt.Sprintf("%s|%d|%s|%d|%s", m.SrcIP, m.SrcPort, m.DstIP, m.DstPort, m.Proto)
	}
	idx := map[string][]Meta{}
	for _, m := range a {
		if m.Kind == KindConn {
			idx[key(m)] = append(idx[key(m)], m)
		}
	}
	var diffs []int64
	for _, m := range b {
		if m.Kind != KindConn {
			continue
		}
		for _, x := range idx[key(m)] {
			if d := m.TS - x.TS; d > -60_000 && d < 60_000 {
				diffs = append(diffs, d)
				break
			}
		}
	}
	if len(diffs) < 3 {
		return 0, false
	}
	sort.Slice(diffs, func(i, j int) bool { return diffs[i] < diffs[j] })
	return diffs[len(diffs)/2], true
}
