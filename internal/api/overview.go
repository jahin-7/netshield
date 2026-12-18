package api

import (
	"context"
	"time"
)

// onlineWindow is how recently a device must have been seen to count as online.
const onlineWindow = 15 * time.Minute

// Protection is the state of one protective service.
type Protection struct {
	Name   string `json:"name"`
	State  string `json:"state"` // ok, degraded, off, unknown
	Detail string `json:"detail,omitempty"`
}

// Overview is the landing page. Every figure comes from a store or a live
// check; a section that cannot be read says so instead of showing zero.
type Overview struct {
	AsOf        time.Time      `json:"as_of"`
	Devices     map[string]int `json:"devices"`
	Alerts      map[string]int `json:"alerts_24h"`
	Findings    map[string]int `json:"findings"`
	Firewall    map[string]int `json:"firewall"`
	Scans       map[string]int `json:"scans"`
	Agents      map[string]int `json:"agents"`
	Protection  []Protection   `json:"protection"`
	LastCheckup time.Time      `json:"last_diagnostics,omitempty"`
	Diagnoses   int            `json:"open_diagnoses"`
	Notes       []string       `json:"notes"`
}

// Overview gathers the landing page.
func (b *Backend) Overview(ctx context.Context) *Overview {
	now := b.now()
	o := &Overview{AsOf: now, Devices: map[string]int{}, Alerts: map[string]int{}, Findings: map[string]int{},
		Firewall: map[string]int{}, Scans: map[string]int{}, Agents: map[string]int{}, Protection: []Protection{}, Notes: []string{}}
	note := func(s string) { o.Notes = append(o.Notes, s) }

	if devs, err := b.Devices(); err != nil {
		note("devices: " + err.Error())
	} else {
		o.Devices["total"] = len(devs)
		for _, d := range devs {
			if now.Sub(time.Unix(d.LastSeen, 0)) <= onlineWindow {
				o.Devices["online"]++
			}
			o.Devices["group:"+d.Group]++
		}
	}

	since := now.Add(-24 * time.Hour).UnixMilli() // alert times are in milliseconds
	if al, err := b.Alerts(AlertQuery{Limit: 1000}); err != nil {
		note("alerts: " + err.Error())
	} else {
		for _, a := range al {
			if a.LastTime >= since {
				o.Alerts[a.Level]++
				o.Alerts["total"]++
			}
		}
	}
	if fs, err := b.Findings("", "", 1000); err != nil {
		note("findings: " + err.Error())
	} else {
		for _, f := range fs {
			o.Findings[f.Level]++
			o.Findings["total"]++
		}
	}

	pctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	if b.RespPath != "" {
		if fw, err := b.Firewall(pctx); err != nil {
			note("firewall: " + err.Error())
			o.Protection = append(o.Protection, Protection{Name: "Firewall response", State: "unknown", Detail: err.Error()})
		} else {
			o.Firewall["active"], o.Firewall["pending"] = fw.Active, fw.Pending
			p := Protection{Name: "Firewall response", State: "ok", Detail: fw.Mode}
			if fw.Warning != "" {
				p.State, p.Detail = "degraded", fw.Warning
			}
			o.Protection = append(o.Protection, p)
		}
	}
	if b.DNSPath != "" {
		if d, err := b.DNS(pctx); err != nil {
			o.Protection = append(o.Protection, Protection{Name: "DNS protection", State: "unknown", Detail: err.Error()})
		} else {
			p := Protection{Name: "DNS protection", State: "ok"}
			switch {
			case !d.Running:
				p.State, p.Detail = "off", "the resolver is not running"
			case !d.Healthy:
				p.State, p.Detail = "degraded", d.Error
			case d.StaleFeeds > 0:
				p.State, p.Detail = "degraded", "some blocklist feeds are stale; blocking uses the last good data"
			}
			o.Protection = append(o.Protection, p)
		}
	}
	if b.IDSPath != "" {
		if s, err := b.IDSStatus(pctx); err != nil {
			o.Protection = append(o.Protection, Protection{Name: "Intrusion detection", State: "unknown", Detail: err.Error()})
		} else {
			p := Protection{Name: "Intrusion detection", State: "ok", Detail: "passive sensor, alerts only"}
			switch {
			case !s.Running:
				p.State, p.Detail = "off", "the sensor is not running"
			case !s.Healthy:
				p.State, p.Detail = "degraded", s.Error
			}
			o.Protection = append(o.Protection, p)
		}
	}
	if b.ScanPath != "" {
		if sc, err := b.Scanner(pctx); err != nil {
			o.Protection = append(o.Protection, Protection{Name: "File scanner", State: "unknown", Detail: err.Error()})
		} else {
			o.Scans = sc.Counts
			p := Protection{Name: "File scanner", State: "ok", Detail: "engine " + sc.Engine}
			if sc.Engine == "stopped" {
				p.Detail = "engine stopped (starts on demand)"
			}
			o.Protection = append(o.Protection, p)
		}
	}
	if b.EndpointPath != "" {
		if e, err := b.Endpoints(); err != nil {
			o.Protection = append(o.Protection, Protection{Name: "Endpoint agents", State: "unknown", Detail: err.Error()})
		} else {
			for _, a := range e.Agents {
				o.Agents[a.Health]++
			}
			o.Agents["total"] = len(e.Agents)
			p := Protection{Name: "Endpoint agents", State: "ok"}
			if len(e.Agents) == 0 {
				p.State, p.Detail = "off", "no agents enrolled"
			}
			for _, a := range e.Agents {
				if a.Health == "stale" || a.Health == "disconnected" {
					p.State, p.Detail = "degraded", "an approved agent has stopped reporting"
				}
			}
			o.Protection = append(o.Protection, p)
		}
	}
	if bw, err := b.Bandwidth(pctx); err == nil {
		if len(bw.History) > 0 {
			o.LastCheckup = bw.History[0].Time
			o.Diagnoses = len(bw.History[0].Diagnoses)
		}
		if b.QoSPath != "" {
			p := Protection{Name: "Fair-share bandwidth", State: "ok", Detail: "mode " + bw.Mode}
			if bw.StatsError != "" {
				p.State, p.Detail = "unknown", "scheduler counters unavailable"
			}
			o.Protection = append(o.Protection, p)
		}
	}
	o.Protection = append(o.Protection, b.healthProtections()...)
	return o
}
