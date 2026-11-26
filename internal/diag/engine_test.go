package diag

import "testing"

func lan(name, medium string, bad bool) Probe {
	p := Probe{Class: ClassLANDevice, Name: name, Target: "10.0.0." + name, Medium: medium, OK: true, Sent: 10, Recv: 10, RTTAvgMS: 1, RTTP95MS: 2}
	if bad {
		p.LossPct, p.RTTAvgMS = 25, 120
	}
	return p
}

func ext(name string, bad bool) Probe {
	p := Probe{Class: ClassExternal, Name: name, Target: "203.0.113." + name, OK: true, Sent: 10, Recv: 10, RTTAvgMS: 20}
	if bad {
		p.LossPct, p.RTTAvgMS = 30, 400
	}
	return p
}

func upstream(bad bool) Probe {
	p := Probe{Class: ClassUpstream, Name: "wan-gateway", Target: "10.0.0.1", OK: true, RTTAvgMS: 2}
	if bad {
		p.OK, p.LossPct = false, 100
	}
	return p
}

func dnsProbe(name string, primary, bad bool) Probe {
	p := Probe{Class: ClassDNS, Name: name, Target: "9.9.9.9", Primary: primary, OK: !bad, LatencyMS: 15}
	if bad {
		p.Error = "timeout"
	}
	return p
}

func healthyHost() Host { return Host{CPUBusyPct: 10, MemAvailMB: 4000} }

func has(ds []Diagnosis, id string) *Diagnosis {
	for i := range ds {
		if ds[i].ID == id {
			return &ds[i]
		}
	}
	return nil
}

func ids(ds []Diagnosis) []string {
	var out []string
	for _, d := range ds {
		out = append(out, d.ID+"/"+string(d.Confidence))
	}
	return out
}

func TestRules(t *testing.T) {
	th := DefaultThresholds()
	healthyExt := []Probe{ext("1", false), ext("2", false), ext("3", false)}
	tests := []struct {
		name      string
		probes    []Probe
		host      Host
		persisted map[string]int
		want      string     // expected diagnosis ID
		conf      Confidence // expected confidence
		notWant   []string   // IDs that must not appear
	}{
		{"healthy", append([]Probe{lan("a", "wired", false), upstream(false), dnsProbe("p", true, false)}, healthyExt...),
			healthyHost(), nil, "D-OK", Confirmed, []string{"D-WAN", "D-LAN", "D-DNS"}},
		{"whole LAN degraded", append([]Probe{lan("a", "wired", true), lan("b", "wifi", true), lan("c", "wired", true)}, healthyExt...),
			healthyHost(), nil, "D-LAN", Likely, []string{"D-WAN", "D-WIFI", "D-CLIENT"}},
		{"wifi only, wired control healthy", append([]Probe{lan("a", "wired", false), lan("b", "wifi", true), lan("c", "wifi", true), lan("d", "wired", false)}, healthyExt...),
			healthyHost(), nil, "D-WIFI", Likely, []string{"D-WAN", "D-LAN"}},
		{"wifi only, no wired control", append([]Probe{lan("a", "wifi", true), lan("b", "wifi", false)}, healthyExt...),
			healthyHost(), nil, "D-WIFI", Possible, []string{"D-WAN"}},
		{"one wired device", append([]Probe{lan("a", "wired", true), lan("b", "wired", false), lan("c", "wifi", false)}, healthyExt...),
			healthyHost(), nil, "D-CLIENT", Likely, []string{"D-WAN", "D-WIFI", "D-LAN"}},
		{"one destination", []Probe{lan("a", "wired", false), ext("1", true), ext("2", false), ext("3", false)},
			healthyHost(), nil, "D-DEST", Likely, []string{"D-WAN"}},
		{"all externals degraded, first time", []Probe{lan("a", "wired", false), upstream(false), ext("1", true), ext("2", true), ext("3", true)},
			healthyHost(), nil, "D-WAN", Possible, nil},
		{"all externals degraded, persistent", []Probe{lan("a", "wired", false), upstream(false), ext("1", true), ext("2", true), ext("3", true)},
			healthyHost(), map[string]int{"D-WAN": 2}, "D-WAN", Likely, nil},
		{"upstream next hop down", []Probe{lan("a", "wired", false), upstream(true), ext("1", true), ext("2", true), ext("3", true)},
			healthyHost(), nil, "D-UPSTREAM", Likely, []string{"D-WAN"}},
		{"too few external targets", []Probe{lan("a", "wired", false), ext("1", true)},
			healthyHost(), nil, "D-INSUFFICIENT", Insufficient, []string{"D-WAN", "D-DEST"}},
		{"dns failing, alternate answers", append([]Probe{lan("a", "wired", false), dnsProbe("primary", true, true), dnsProbe("alt", false, false)}, healthyExt...),
			healthyHost(), nil, "D-DNS", Confirmed, []string{"D-WAN"}},
		{"dns failing, no alternate", append([]Probe{lan("a", "wired", false), dnsProbe("primary", true, true)}, healthyExt...),
			healthyHost(), nil, "D-DNS", Likely, []string{"D-WAN"}},
		{"dns and everything failing is not a DNS diagnosis", []Probe{lan("a", "wired", false), dnsProbe("primary", true, true), ext("1", true), ext("2", true), ext("3", true)},
			healthyHost(), nil, "D-WAN", Possible, []string{"D-DNS"}},
		{"host overloaded, externals degraded", []Probe{ext("1", true), ext("2", true), ext("3", true)},
			Host{CPUBusyPct: 98, MemAvailMB: 4000}, nil, "D-HOST", Likely, []string{"D-WAN", "D-DEST", "D-LAN"}},
		{"host low memory", []Probe{ext("1", false)}, Host{CPUBusyPct: 5, MemAvailMB: 50}, nil, "D-HOST", Likely, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ds := Diagnose(&Snapshot{Probes: tc.probes, Host: tc.host}, th, tc.persisted)
			d := has(ds, tc.want)
			if d == nil {
				t.Fatalf("want %s, got %v", tc.want, ids(ds))
			}
			if d.Confidence != tc.conf {
				t.Errorf("%s confidence = %s, want %s", tc.want, d.Confidence, tc.conf)
			}
			if len(d.Evidence) == 0 || d.NextTest == "" {
				t.Errorf("%s must carry evidence and a next test: %+v", tc.want, d)
			}
			for _, n := range tc.notWant {
				if has(ds, n) != nil {
					t.Errorf("unexpected %s in %v", n, ids(ds))
				}
			}
		})
	}
}

func TestHostOverloadSuppressesAttribution(t *testing.T) {
	ds := Diagnose(&Snapshot{Probes: []Probe{ext("1", true), ext("2", true), ext("3", true)}, Host: Host{CPUBusyPct: 99, MemAvailMB: 4000}},
		DefaultThresholds(), nil)
	if has(ds, "D-HOST") == nil || has(ds, "D-INSUFFICIENT") == nil {
		t.Fatalf("expected host overload plus withheld attribution, got %v", ids(ds))
	}
}

func TestBufferbloat(t *testing.T) {
	th := DefaultThresholds()
	bad := &Bloat{UnloadedAvgMS: 10, LoadedAvgMS: 250, LoadedP95MS: 300, Scheduler: "fifo"}
	ds := Diagnose(&Snapshot{Probes: []Probe{ext("1", false)}, Host: healthyHost(), Bloat: bad}, th, nil)
	if d := has(ds, "D-BLOAT"); d == nil || d.Confidence != Confirmed {
		t.Fatalf("bufferbloat not confirmed: %v", ids(ds))
	}
	good := &Bloat{UnloadedAvgMS: 10, LoadedAvgMS: 14, Scheduler: "cake"}
	if ds := Diagnose(&Snapshot{Probes: []Probe{ext("1", false)}, Host: healthyHost(), Bloat: good}, th, nil); has(ds, "D-BLOAT") != nil {
		t.Errorf("small increase flagged as bufferbloat: %v", ids(ds))
	}
}

func TestNoProbes(t *testing.T) {
	ds := Diagnose(&Snapshot{}, DefaultThresholds(), nil)
	if len(ds) != 1 || ds[0].Confidence != Insufficient {
		t.Fatalf("got %v", ids(ds))
	}
}

// The central safety property: no scenario except a WAN-wide one may yield an
// ISP/WAN attribution.
func TestNeverBlamesWANForNonWANFaults(t *testing.T) {
	th := DefaultThresholds()
	healthyExt := []Probe{ext("1", false), ext("2", false), ext("3", false)}
	cases := [][]Probe{
		append([]Probe{lan("a", "wired", true), lan("b", "wired", true)}, healthyExt...),
		append([]Probe{lan("a", "wifi", true), lan("b", "wired", false)}, healthyExt...),
		{ext("1", true), ext("2", false), ext("3", false)},
		append([]Probe{dnsProbe("p", true, true)}, healthyExt...),
	}
	for i, probes := range cases {
		if has(Diagnose(&Snapshot{Probes: probes, Host: healthyHost()}, th, nil), "D-WAN") != nil {
			t.Errorf("case %d produced a WAN attribution", i)
		}
	}
}
