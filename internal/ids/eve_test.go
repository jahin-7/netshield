package ids

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Lines captured from Suricata 8.0.3 in the lab.
const (
	realAlert = `{"timestamp":"2026-11-26T19:28:03.558269+0600","flow_id":990373117088417,"in_iface":"nsl-br0","event_type":"alert","src_ip":"10.99.1.12","src_port":47533,"dest_ip":"10.99.100.10","dest_port":53,"proto":"UDP","ip_v":4,"pkt_src":"wire/pcap","community_id":"1:BF+0BBTkGbE6gIlVY6rgakE4jJg=","tx_id":0,"alert":{"action":"allowed","gid":1,"signature_id":9000002,"rev":1,"signature":"NETSHIELD TEST DNS marker","category":"Misc activity","severity":3},"app_proto":"dns","direction":"to_server"}`
	realStats = `{"timestamp":"2026-11-26T19:28:03.000000+0600","event_type":"stats","stats":{"uptime":15,"capture":{"kernel_packets":4,"kernel_drops":1,"errors":0},"detect":{"engines":[{"id":0,"rules_loaded":4,"rules_failed":1,"rules_skipped":0}]}}}`
)

func TestParseRealAlert(t *testing.T) {
	kind, ev, _, err := ParseEVE([]byte(realAlert))
	if err != nil || kind != KindAlert {
		t.Fatalf("kind=%s err=%v", kind, err)
	}
	want := time.Date(2026, 11, 26, 13, 28, 3, 558269000, time.UTC)
	if !ev.Time.Equal(want) {
		t.Errorf("time = %v, want %v (the +0600 offset must be applied)", ev.Time, want)
	}
	if ev.SrcIP != "10.99.1.12" || ev.DstPort != 53 || ev.Proto != "UDP" || ev.SID != 9000002 || ev.Severity != 3 || ev.Level != "low" ||
		ev.Direction != "to_server" || ev.FlowID != 990373117088417 || ev.Action != "allowed" || ev.Category != "Misc activity" ||
		ev.AppProto != "dns" || ev.Schema != SchemaVersion || !strings.HasPrefix(ev.CommunityID, "1:") {
		t.Errorf("unexpected event %+v", ev)
	}
}

func TestParseRealStats(t *testing.T) {
	kind, _, st, err := ParseEVE([]byte(realStats))
	if err != nil || kind != KindStats {
		t.Fatalf("kind=%s err=%v", kind, err)
	}
	if st.KernelPackets != 4 || st.KernelDrops != 1 || st.RulesLoaded != 4 || st.RulesFailed != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestParseOtherAndLevels(t *testing.T) {
	if kind, _, _, err := ParseEVE([]byte(`{"timestamp":"2026-11-26T19:28:03.5+0600","event_type":"flow","src_ip":"1.2.3.4"}`)); err != nil || kind != KindOther {
		t.Errorf("flow: kind=%s err=%v", kind, err)
	}
	for sev, want := range map[int]string{1: "high", 2: "medium", 3: "low", 0: "low", 9: "low"} {
		if got := Level(sev); got != want {
			t.Errorf("Level(%d) = %s, want %s", sev, got, want)
		}
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	good := func(mutate func(m map[string]any)) []byte {
		var m map[string]any
		_ = json.Unmarshal([]byte(realAlert), &m)
		mutate(m)
		b, _ := json.Marshal(m)
		return b
	}
	cases := map[string][]byte{
		"not json":        []byte(`{"event_type":`),
		"empty":           nil,
		"no alert object": good(func(m map[string]any) { delete(m, "alert") }),
		"bad timestamp":   good(func(m map[string]any) { m["timestamp"] = "yesterday" }),
		"bad src ip":      good(func(m map[string]any) { m["src_ip"] = "not-an-ip" }),
		"missing dest ip": good(func(m map[string]any) { delete(m, "dest_ip") }),
		"port too large":  good(func(m map[string]any) { m["src_port"] = 70000 }),
		"no sid":          good(func(m map[string]any) { m["alert"].(map[string]any)["signature_id"] = 0 }),
		"stats no object": []byte(`{"timestamp":"2026-11-26T19:28:03.5+0600","event_type":"stats"}`),
	}
	for name, line := range cases {
		if _, _, _, err := ParseEVE(line); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestPayloadsAreNeverKept(t *testing.T) {
	var m map[string]any
	_ = json.Unmarshal([]byte(realAlert), &m)
	m["payload"] = "c2VjcmV0"
	m["payload_printable"] = "secret"
	m["packet"] = "AAAA"
	m["http"] = map[string]any{"url": "/secret?token=abc"}
	line, _ := json.Marshal(m)
	_, ev, _, err := ParseEVE(line)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(ev)
	for _, forbidden := range []string{"secret", "c2VjcmV0", "AAAA", "token", "payload", "packet"} {
		if strings.Contains(string(out), forbidden) {
			t.Errorf("normalised event leaks %q: %s", forbidden, out)
		}
	}
}

func TestFieldsAreSanitised(t *testing.T) {
	var m map[string]any
	_ = json.Unmarshal([]byte(realAlert), &m)
	m["alert"].(map[string]any)["signature"] = "bad\nname\x00" + strings.Repeat("x", 500)
	line, _ := json.Marshal(m)
	_, ev, _, err := ParseEVE(line)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(ev.Signature, "\n\x00") || len(ev.Signature) > 256 {
		t.Errorf("signature not sanitised: %q", ev.Signature)
	}
}

func FuzzParseEVE(f *testing.F) {
	for _, s := range []string{realAlert, realStats, `{}`, `[]`, `{"event_type":"alert"}`, `{"event_type":"alert","alert":{}}`,
		`{"event_type":"stats","stats":{}}`, "\x00\xff", `{"timestamp":"x","event_type":"alert","alert":{"signature_id":-1}}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		kind, ev, st, err := ParseEVE(line)
		if err != nil {
			if kind != "" || ev != nil || st != nil {
				t.Fatalf("error with non-empty results: %q", line)
			}
			return
		}
		if kind == KindAlert {
			if ev == nil || ev.SID <= 0 || ev.Severity < 1 || ev.SrcIP == "" || ev.DstIP == "" || ev.SrcPort < 0 || ev.SrcPort > 65535 {
				t.Fatalf("invalid alert accepted: %+v from %q", ev, line)
			}
			if strings.ContainsAny(ev.Signature+ev.Category, "\n\r\x00") {
				t.Fatalf("control characters kept in %+v", ev)
			}
		}
		if kind == KindStats && st == nil {
			t.Fatal("stats kind without stats")
		}
	})
}
