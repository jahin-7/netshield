package diag

import (
	"fmt"
	"strings"
)

func (t Thresholds) degraded(p Probe) bool {
	if !p.OK {
		return true
	}
	switch p.Class {
	case ClassLANDevice:
		return p.LossPct >= t.LossPct || p.RTTAvgMS > t.LANRTTMS
	case ClassUpstream:
		return p.LossPct >= t.LossPct || p.RTTAvgMS > t.UpstreamRTTMS
	case ClassExternal:
		return p.LossPct >= t.LossPct || p.RTTAvgMS > t.ExternalRTTMS
	case ClassDNS:
		return p.LatencyMS > t.DNSMS
	case ClassTCP:
		return p.LatencyMS > t.ExternalRTTMS
	}
	return false
}

func describe(p Probe) string {
	switch {
	case !p.OK && p.Error != "":
		return fmt.Sprintf("%s (%s): failed: %s", p.Name, p.Target, p.Error)
	case !p.OK:
		return fmt.Sprintf("%s (%s): no reply", p.Name, p.Target)
	case p.Class == ClassDNS || p.Class == ClassTCP:
		return fmt.Sprintf("%s (%s): %.0f ms", p.Name, p.Target, p.LatencyMS)
	}
	return fmt.Sprintf("%s (%s): loss %.0f%%, avg %.0f ms, p95 %.0f ms", p.Name, p.Target, p.LossPct, p.RTTAvgMS, p.RTTP95MS)
}

func names(ps []Probe) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.Name
	}
	return out
}

func evidence(ps []Probe) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = describe(p)
	}
	return out
}

// Diagnose applies the evidence rules to a snapshot. persisted maps a
// diagnosis ID to the number of immediately preceding snapshots that also
// produced it; sustained problems earn higher confidence.
func Diagnose(s *Snapshot, th Thresholds, persisted map[string]int) []Diagnosis {
	var lan, ext, dns, tcp []Probe
	var upstream *Probe
	for i, p := range s.Probes {
		switch p.Class {
		case ClassLANDevice:
			lan = append(lan, p)
		case ClassExternal:
			ext = append(ext, p)
		case ClassDNS:
			dns = append(dns, p)
		case ClassTCP:
			tcp = append(tcp, p)
		case ClassUpstream:
			upstream = &s.Probes[i]
		}
	}
	if len(s.Probes) == 0 {
		return []Diagnosis{{ID: "D-INSUFFICIENT", Title: "No probes ran", Confidence: Insufficient,
			Evidence: []string{"the snapshot contains no measurements"}, NextTest: "check the diagnostics configuration and run again"}}
	}

	// A busy NetShield host makes every other measurement unreliable, so check
	// it first and refuse to blame anything else.
	var out []Diagnosis
	hostBad := s.Host.CPUBusyPct >= th.CPUBusyPct || (s.Host.MemAvailMB > 0 && s.Host.MemAvailMB < th.MinMemMB)
	if hostBad {
		ev := []string{fmt.Sprintf("host CPU busy %.0f%% (threshold %.0f%%), memory available %d MB", s.Host.CPUBusyPct, th.CPUBusyPct, s.Host.MemAvailMB)}
		out = append(out, Diagnosis{ID: "D-HOST", Title: "NetShield host is overloaded", Confidence: Likely, Evidence: ev,
			NextTest: "reduce inspection load (Suricata/Zeek) or free memory, then run diagnostics again"})
		for _, p := range s.Probes {
			if th.degraded(p) {
				out = append(out, Diagnosis{ID: "D-INSUFFICIENT", Title: "Network attribution withheld", Confidence: Insufficient,
					Evidence: []string{"some probes look degraded, but they were measured while the NetShield host was overloaded"},
					NextTest: "fix the host load first, then repeat the measurement"})
				break
			}
		}
		return out
	}

	var lanDeg, lanOK []Probe
	for _, p := range lan {
		if th.degraded(p) {
			lanDeg = append(lanDeg, p)
		} else {
			lanOK = append(lanOK, p)
		}
	}
	allWifi := len(lanDeg) > 0
	for _, p := range lanDeg {
		allWifi = allWifi && p.Medium == "wifi"
	}
	wiredOK := false
	for _, p := range lanOK {
		wiredOK = wiredOK || p.Medium == "wired"
	}
	switch {
	case len(lanDeg) == 0:
	case len(lan) >= 2 && len(lanDeg) >= 2 && float64(len(lanDeg))/float64(len(lan)) >= 0.66:
		out = append(out, Diagnosis{ID: "D-LAN", Title: "Likely a local router, access point or LAN problem", Confidence: Likely,
			Evidence: append([]string{fmt.Sprintf("%d of %d LAN devices degraded while the NetShield host is healthy", len(lanDeg), len(lan))}, evidence(lanDeg)...),
			Affected: names(lanDeg), NextTest: "check the access point, switch and cabling; compare a wired device against a Wi-Fi device"})
	case allWifi && wiredOK:
		out = append(out, Diagnosis{ID: "D-WIFI", Title: "Likely a Wi-Fi problem", Confidence: Likely,
			Evidence: append([]string{"wired devices are healthy but Wi-Fi devices are degraded"}, evidence(lanDeg)...),
			Affected: names(lanDeg), NextTest: "check signal strength, channel and distance for the affected devices"})
	case allWifi:
		out = append(out, Diagnosis{ID: "D-WIFI", Title: "Possible Wi-Fi problem", Confidence: Possible,
			Evidence: append([]string{"only Wi-Fi devices are degraded and there is no healthy wired device to compare against"}, evidence(lanDeg)...),
			Affected: names(lanDeg), NextTest: "test one wired device on the same access point as a control"})
	case len(lanDeg) == 1 && len(lanOK) >= 1:
		out = append(out, Diagnosis{ID: "D-CLIENT", Title: "Likely a problem on one device", Confidence: Likely,
			Evidence: append([]string{"one device is degraded while other devices on the same LAN are healthy"}, evidence(lanDeg)...),
			Affected: names(lanDeg), NextTest: "check that device's adapter, driver, VPN and local load"})
	default:
		out = append(out, Diagnosis{ID: "D-CLIENT", Title: "Possible problem on several devices", Confidence: Possible,
			Evidence: append([]string{"some, but not most, LAN devices are degraded"}, evidence(lanDeg)...),
			Affected: names(lanDeg), NextTest: "look for what the affected devices share (access point, band, location)"})
	}

	upstreamBad := upstream != nil && th.degraded(*upstream)
	if upstreamBad {
		out = append(out, Diagnosis{ID: "D-UPSTREAM", Title: "Likely a problem at the upstream router/ONU or WAN handoff", Confidence: Likely,
			Evidence: []string{describe(*upstream), "the next hop beyond NetShield is degraded, so later hops cannot be judged"},
			Affected: []string{upstream.Name}, NextTest: "check the ONU/modem lights, cable and its own status page"})
	}

	var extDeg []Probe
	for _, p := range ext {
		if th.degraded(p) {
			extDeg = append(extDeg, p)
		}
	}
	extAllFail := len(ext) > 0 && len(extDeg) == len(ext)
	switch {
	case len(extDeg) == 0:
	case len(ext) < th.MinExternal:
		out = append(out, Diagnosis{ID: "D-INSUFFICIENT", Title: "Not enough independent targets to attribute the problem", Confidence: Insufficient,
			Evidence: append([]string{fmt.Sprintf("%d external target(s) configured, %d needed", len(ext), th.MinExternal)}, evidence(extDeg)...),
			NextTest: "configure at least three independent external targets"})
	case len(extDeg) == 1:
		out = append(out, Diagnosis{ID: "D-DEST", Title: "Likely a problem with one destination, not enough evidence to blame the ISP", Confidence: Likely,
			Evidence: append([]string{fmt.Sprintf("1 of %d independent targets is degraded; the others are healthy", len(ext))}, evidence(extDeg)...),
			Affected: names(extDeg), NextTest: "try the destination from another network or at another time"})
	case upstreamBad:
		// Already explained by the upstream diagnosis.
	case len(extDeg) >= 2 && float64(len(extDeg))/float64(len(ext)) >= 0.6:
		conf := Possible
		ev := []string{fmt.Sprintf("%d of %d independent targets degraded at the same time", len(extDeg), len(ext))}
		if persisted["D-WAN"] >= 2 {
			conf = Likely
			ev = append(ev, fmt.Sprintf("the same pattern appeared in the previous %d snapshots", persisted["D-WAN"]))
		}
		if len(lan) == 0 {
			ev = append(ev, "no LAN devices were probed, so a local cause is not excluded")
		} else if len(lanDeg) == 0 {
			ev = append(ev, "LAN devices and the NetShield host are healthy")
		}
		out = append(out, Diagnosis{ID: "D-WAN", Title: "Possible WAN, ISP or upstream path problem (this is not proof of an ISP fault)", Confidence: conf,
			Evidence: append(ev, evidence(extDeg)...), Affected: names(extDeg),
			NextTest: "keep the time series, repeat later, and check the ISP's status page before contacting support"})
	default:
		out = append(out, Diagnosis{ID: "D-DEST", Title: "Possible problem with several destinations", Confidence: Possible,
			Evidence: append([]string{fmt.Sprintf("%d of %d independent targets degraded, not a clear majority", len(extDeg), len(ext))}, evidence(extDeg)...),
			Affected: names(extDeg), NextTest: "repeat the run to see whether the same targets stay degraded"})
	}

	var primary *Probe
	var alts []Probe
	for i, p := range dns {
		if p.Primary && primary == nil {
			primary = &dns[i]
		} else {
			alts = append(alts, p)
		}
	}
	if primary != nil && th.degraded(*primary) && !extAllFail {
		var altOK *Probe
		for i, a := range alts {
			if !th.degraded(a) {
				altOK = &alts[i]
				break
			}
		}
		if altOK != nil {
			out = append(out, Diagnosis{ID: "D-DNS", Title: "The primary DNS resolver is failing while an alternate answers", Confidence: Confirmed,
				Evidence: []string{describe(*primary), describe(*altOK)}, Affected: []string{primary.Name},
				NextTest: "switch the upstream resolver in NetShield's DNS settings (nothing was changed automatically)"})
		} else {
			out = append(out, Diagnosis{ID: "D-DNS", Title: "Likely a DNS problem", Confidence: Likely,
				Evidence: append([]string{"DNS is failing while direct probes to IP addresses still work"}, describe(*primary)), Affected: []string{primary.Name},
				NextTest: "test an alternate resolver and check the resolver's reachability"})
		}
	}

	if b := s.Bloat; b != nil && b.UnloadedAvgMS > 0 {
		ratio, delta := b.LoadedAvgMS/b.UnloadedAvgMS, b.LoadedAvgMS-b.UnloadedAvgMS
		if ratio >= th.BloatRatio && delta >= th.BloatDeltaMS {
			out = append(out, Diagnosis{ID: "D-BLOAT", Title: "Bufferbloat: latency rises sharply under load", Confidence: Confirmed,
				Evidence: []string{fmt.Sprintf("average latency %.0f ms idle vs %.0f ms under load (%.0fx), p95 %.0f ms; scheduler: %s",
					b.UnloadedAvgMS, b.LoadedAvgMS, ratio, b.LoadedP95MS, orNone(b.Scheduler))},
				NextTest: "apply CAKE fair-share at slightly below the measured line rate and repeat this test to compare"})
		}
	}

	if len(out) == 0 {
		var bad []string
		for _, p := range tcp {
			if th.degraded(p) {
				bad = append(bad, describe(p))
			}
		}
		if len(bad) > 0 {
			return []Diagnosis{{ID: "D-DEST", Title: "Possible problem reaching a service", Confidence: Possible, Evidence: bad,
				NextTest: "repeat the run and test the service from another network"}}
		}
		return []Diagnosis{{ID: "D-OK", Title: "No fault detected in this window", Confidence: Confirmed,
			Evidence: []string{fmt.Sprintf("%d probes healthy, host CPU %.0f%%", len(s.Probes), s.Host.CPUBusyPct)},
			NextTest: "none needed; intermittent problems may need repeated runs"}}
	}
	return out
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "unknown"
	}
	return s
}
