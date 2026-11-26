package ids

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// SchemaVersion is the version of the normalised event schema. Bump it when
// fields change so stored events stay interpretable.
const SchemaVersion = 1

// Event is a normalised IDS alert. It never contains packet payloads.
type Event struct {
	Schema      int       `json:"schema"`
	Time        time.Time `json:"time"`
	SrcIP       string    `json:"src_ip"`
	SrcPort     int       `json:"src_port"`
	DstIP       string    `json:"dst_ip"`
	DstPort     int       `json:"dst_port"`
	Proto       string    `json:"proto"`
	FlowID      int64     `json:"flow_id"`
	CommunityID string    `json:"community_id,omitempty"`
	SID         int64     `json:"sid"`
	GID         int       `json:"gid"`
	Rev         int       `json:"rev"`
	Signature   string    `json:"signature"`
	Category    string    `json:"category"`
	Severity    int       `json:"severity"` // 1 highest .. 3 lowest
	Level       string    `json:"level"`    // high, medium or low
	Action      string    `json:"action"`   // allowed in passive mode
	Direction   string    `json:"direction"`
	AppProto    string    `json:"app_proto,omitempty"`
	Iface       string    `json:"iface,omitempty"`
}

// Stats is a Suricata engine statistics sample.
type Stats struct {
	Time          time.Time `json:"time"`
	KernelPackets int64     `json:"kernel_packets"`
	KernelDrops   int64     `json:"kernel_drops"`
	RulesLoaded   int       `json:"rules_loaded"`
	RulesFailed   int       `json:"rules_failed"`
}

// Kinds of EVE line ParseEVE recognises.
const (
	KindAlert = "alert"
	KindStats = "stats"
	KindOther = "other"
)

type eveLine struct {
	Timestamp   string `json:"timestamp"`
	EventType   string `json:"event_type"`
	SrcIP       string `json:"src_ip"`
	SrcPort     int    `json:"src_port"`
	DestIP      string `json:"dest_ip"`
	DestPort    int    `json:"dest_port"`
	Proto       string `json:"proto"`
	FlowID      uint64 `json:"flow_id"`
	CommunityID string `json:"community_id"`
	InIface     string `json:"in_iface"`
	AppProto    string `json:"app_proto"`
	Direction   string `json:"direction"`
	Alert       *struct {
		Action    string `json:"action"`
		GID       int    `json:"gid"`
		SID       int64  `json:"signature_id"`
		Rev       int    `json:"rev"`
		Signature string `json:"signature"`
		Category  string `json:"category"`
		Severity  int    `json:"severity"`
	} `json:"alert"`
	Stats *struct {
		Capture struct {
			Packets int64 `json:"kernel_packets"`
			Drops   int64 `json:"kernel_drops"`
		} `json:"capture"`
		Detect struct {
			Engines []struct {
				Loaded int `json:"rules_loaded"`
				Failed int `json:"rules_failed"`
			} `json:"engines"`
		} `json:"detect"`
	} `json:"stats"`
}

const evTimeLayout = "2006-01-02T15:04:05.999999-0700"

func parseTime(s string) (time.Time, error) {
	if t, err := time.Parse(evTimeLayout, s); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return t.UTC(), err
}

// Level maps Suricata's severity (1 is most severe) to a label.
func Level(sev int) string {
	switch sev {
	case 1:
		return "high"
	case 2:
		return "medium"
	}
	return "low"
}

func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}

// ParseEVE decodes one EVE JSON line. Alerts become normalised Events, stats
// lines become Stats and everything else is reported as KindOther. Payload and
// packet fields are never read.
func ParseEVE(line []byte) (kind string, ev *Event, st *Stats, err error) {
	var l eveLine
	if err := json.Unmarshal(line, &l); err != nil {
		return "", nil, nil, fmt.Errorf("malformed json: %w", err)
	}
	switch l.EventType {
	case "alert":
		if l.Alert == nil {
			return "", nil, nil, errors.New("alert without alert object")
		}
		t, err := parseTime(l.Timestamp)
		if err != nil {
			return "", nil, nil, fmt.Errorf("bad timestamp: %w", err)
		}
		src, err1 := netip.ParseAddr(l.SrcIP)
		dst, err2 := netip.ParseAddr(l.DestIP)
		if err1 != nil || err2 != nil {
			return "", nil, nil, errors.New("alert without valid addresses")
		}
		if l.SrcPort < 0 || l.SrcPort > 65535 || l.DestPort < 0 || l.DestPort > 65535 {
			return "", nil, nil, errors.New("port out of range")
		}
		if l.Alert.SID <= 0 {
			return "", nil, nil, errors.New("alert without signature id")
		}
		sev := l.Alert.Severity
		if sev < 1 {
			sev = 3
		}
		return KindAlert, &Event{
			Schema: SchemaVersion, Time: t, SrcIP: src.String(), SrcPort: l.SrcPort, DstIP: dst.String(), DstPort: l.DestPort,
			Proto: clean(l.Proto, 16), FlowID: int64(l.FlowID), CommunityID: clean(l.CommunityID, 64),
			SID: l.Alert.SID, GID: l.Alert.GID, Rev: l.Alert.Rev, Signature: clean(l.Alert.Signature, 256),
			Category: clean(l.Alert.Category, 128), Severity: sev, Level: Level(sev), Action: clean(l.Alert.Action, 16),
			Direction: clean(l.Direction, 16), AppProto: clean(l.AppProto, 32), Iface: clean(l.InIface, 32),
		}, nil, nil
	case "stats":
		if l.Stats == nil {
			return "", nil, nil, errors.New("stats without stats object")
		}
		t, err := parseTime(l.Timestamp)
		if err != nil {
			return "", nil, nil, fmt.Errorf("bad timestamp: %w", err)
		}
		s := &Stats{Time: t, KernelPackets: l.Stats.Capture.Packets, KernelDrops: l.Stats.Capture.Drops}
		for _, e := range l.Stats.Detect.Engines {
			s.RulesLoaded += e.Loaded
			s.RulesFailed += e.Failed
		}
		return KindStats, nil, s, nil
	}
	return KindOther, nil, nil, nil
}
