// Package corr ingests connection, DNS and TLS metadata (from Suricata's EVE
// log and from Zeek's JSON logs) and correlates it with IDS alerts and DNS
// filter decisions into scored, fully explained findings. Everything is
// deterministic: each finding lists the rules that fired, their points and the
// evidence records behind them. Nothing here blocks traffic.
package corr

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SchemaVersion is the version of the stored metadata schema.
const SchemaVersion = 1

// Record kinds.
const (
	KindConn = "conn"
	KindDNS  = "dns"
	KindTLS  = "tls"
)

// Sources.
const (
	SourceEVE  = "suricata"
	SourceZeek = "zeek"
)

// ErrIgnored marks a well-formed line that carries no metadata we keep.
var ErrIgnored = errors.New("ignored")

// Rec is one normalised metadata record. No payloads are ever stored.
type Rec struct {
	Kind    string
	Source  string
	TS      int64 // milliseconds since the epoch, after skew correction
	SrcIP   string
	SrcPort int
	DstIP   string
	DstPort int
	Proto   string

	// conn
	DurMS       int64
	OrigBytes   int64
	RespBytes   int64
	State       string
	CommunityID string

	// dns; Response is true when SrcIP is the resolver answering DstIP
	QName    string
	QType    string
	RCode    string
	Answers  []string
	Response bool

	// tls
	SNI        string
	TLSVersion string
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

const eveLayout = "2006-01-02T15:04:05.999999-0700"

func parseISO(s string) (time.Time, error) {
	if t, err := time.Parse(eveLayout, s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339Nano, s)
}

type eveMeta struct {
	Timestamp   string `json:"timestamp"`
	EventType   string `json:"event_type"`
	SrcIP       string `json:"src_ip"`
	SrcPort     int    `json:"src_port"`
	DestIP      string `json:"dest_ip"`
	DestPort    int    `json:"dest_port"`
	Proto       string `json:"proto"`
	CommunityID string `json:"community_id"`
	DNS         *struct {
		Type    string `json:"type"`
		RCode   string `json:"rcode"`
		Queries []struct {
			RRName string `json:"rrname"`
			RRType string `json:"rrtype"`
		} `json:"queries"`
		Answers []struct {
			RData string `json:"rdata"`
		} `json:"answers"`
	} `json:"dns"`
	TLS *struct {
		SNI     string `json:"sni"`
		Version string `json:"version"`
	} `json:"tls"`
	Flow *struct {
		BytesToServer int64  `json:"bytes_toserver"`
		BytesToClient int64  `json:"bytes_toclient"`
		Start         string `json:"start"`
		Age           int64  `json:"age"`
		State         string `json:"state"`
	} `json:"flow"`
}

// ParseEVE decodes the metadata event types of a Suricata EVE line (dns, tls,
// flow). Alerts, statistics and everything else return ErrIgnored. Payload and
// packet fields are never read.
func ParseEVE(line []byte) (*Rec, error) {
	var e eveMeta
	if err := json.Unmarshal(line, &e); err != nil {
		return nil, fmt.Errorf("malformed json: %w", err)
	}
	switch e.EventType {
	case "dns", "tls", "flow":
	default:
		return nil, ErrIgnored
	}
	ts, err := parseISO(e.Timestamp)
	if err != nil {
		return nil, fmt.Errorf("bad timestamp %q", e.Timestamp)
	}
	r := &Rec{Source: SourceEVE, TS: ts.UnixMilli(), SrcIP: e.SrcIP, SrcPort: e.SrcPort, DstIP: e.DestIP, DstPort: e.DestPort,
		Proto: strings.ToLower(clean(e.Proto, 12)), CommunityID: clean(e.CommunityID, 64)}
	if r.SrcIP == "" || r.DstIP == "" {
		return nil, errors.New("missing addresses")
	}
	switch e.EventType {
	case "dns":
		// Only responses are kept: they carry the answers and the result code.
		if e.DNS == nil || e.DNS.Type != "response" || len(e.DNS.Queries) == 0 || e.DNS.Queries[0].RRName == "" {
			return nil, ErrIgnored
		}
		r.Kind = KindDNS
		r.Response = true
		r.QName = strings.ToLower(clean(e.DNS.Queries[0].RRName, 255))
		r.QType = clean(e.DNS.Queries[0].RRType, 16)
		r.RCode = clean(e.DNS.RCode, 16)
		for _, a := range e.DNS.Answers {
			if len(r.Answers) < 32 && a.RData != "" {
				r.Answers = append(r.Answers, clean(a.RData, 255))
			}
		}
	case "tls":
		if e.TLS == nil {
			return nil, ErrIgnored
		}
		r.Kind = KindTLS
		r.SNI = strings.ToLower(clean(e.TLS.SNI, 255))
		r.TLSVersion = clean(e.TLS.Version, 32)
	case "flow":
		if e.Flow == nil {
			return nil, ErrIgnored
		}
		r.Kind = KindConn
		r.OrigBytes, r.RespBytes = e.Flow.BytesToServer, e.Flow.BytesToClient
		r.DurMS = e.Flow.Age * 1000
		r.State = clean(e.Flow.State, 24)
		if st, err := parseISO(e.Flow.Start); err == nil {
			r.TS = st.UnixMilli() // a flow is dated by its start, not its end
		}
	}
	return r, nil
}

type zeekLine struct {
	TS       json.RawMessage `json:"ts"`
	OrigH    string          `json:"id.orig_h"`
	OrigP    int             `json:"id.orig_p"`
	RespH    string          `json:"id.resp_h"`
	RespP    int             `json:"id.resp_p"`
	Proto    string          `json:"proto"`
	Duration float64         `json:"duration"`
	OrigB    int64           `json:"orig_bytes"`
	RespB    int64           `json:"resp_bytes"`
	ConnSt   string          `json:"conn_state"`
	CID      string          `json:"community_id"`
	Query    string          `json:"query"`
	QType    string          `json:"qtype_name"`
	RCode    string          `json:"rcode_name"`
	Answers  []string        `json:"answers"`
	SName    string          `json:"server_name"`
	Version  string          `json:"version"`
}

func zeekTime(raw json.RawMessage) (time.Time, error) {
	var f float64
	if err := json.Unmarshal(raw, &f); err == nil && f > 0 {
		return time.UnixMilli(int64(f * 1000)), nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return parseISO(s)
	}
	return time.Time{}, errors.New("bad ts")
}

// ParseZeek decodes one Zeek JSON log line. log is the log's name without the
// extension: "conn", "dns" or "ssl"; any other log returns ErrIgnored. Both
// Zeek's epoch-seconds and ISO timestamp styles are accepted.
func ParseZeek(log string, line []byte) (*Rec, error) {
	var kind string
	switch log {
	case "conn":
		kind = KindConn
	case "dns":
		kind = KindDNS
	case "ssl":
		kind = KindTLS
	default:
		return nil, ErrIgnored
	}
	var z zeekLine
	if err := json.Unmarshal(line, &z); err != nil {
		return nil, fmt.Errorf("malformed json: %w", err)
	}
	ts, err := zeekTime(z.TS)
	if err != nil {
		return nil, err
	}
	if z.OrigH == "" || z.RespH == "" {
		return nil, errors.New("missing addresses")
	}
	r := &Rec{Kind: kind, Source: SourceZeek, TS: ts.UnixMilli(), SrcIP: z.OrigH, SrcPort: z.OrigP, DstIP: z.RespH, DstPort: z.RespP,
		Proto: strings.ToLower(clean(z.Proto, 12)), CommunityID: clean(z.CID, 64)}
	switch kind {
	case KindConn:
		r.DurMS = int64(z.Duration * 1000)
		r.OrigBytes, r.RespBytes = z.OrigB, z.RespB
		r.State = clean(z.ConnSt, 24)
	case KindDNS:
		if z.Query == "" {
			return nil, ErrIgnored
		}
		r.QName = strings.ToLower(clean(z.Query, 255))
		r.QType = clean(z.QType, 16)
		r.RCode = clean(z.RCode, 16)
		r.Response = len(z.Answers) > 0 || z.RCode != ""
		for _, a := range z.Answers {
			if len(r.Answers) < 32 {
				r.Answers = append(r.Answers, clean(a, 255))
			}
		}
		// Zeek logs a DNS exchange once, from the client's point of view.
		r.Response = false
	case KindTLS:
		r.SNI = strings.ToLower(clean(z.SName, 255))
		r.TLSVersion = clean(z.Version, 32)
	}
	return r, nil
}
