package dnsfilter

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"time"
)

var queryLine = regexp.MustCompile(`^\[(\d+)\] unbound\[\d+:\d+\] info: (\S+) (\S+) (\S+) IN\s*$`)

// ParseQueryLine reads one Unbound query-log line.
func ParseQueryLine(line string) (ts int64, client, qname, qtype string, ok bool) {
	m := queryLine.FindStringSubmatch(line)
	if m == nil {
		return 0, "", "", "", false
	}
	ts, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, "", "", "", false
	}
	return ts, m[2], m[3], m[4], true
}

// Ingest reads new query-log lines, annotates each with the policy decision
// and device name, stores them, and applies the retention period. The read
// position is kept so each line is stored once. Queries NetShield made itself
// (health checks) are skipped.
func Ingest(db *DB, cfg *Config, e *Engine, logPath string, now time.Time) (int, error) {
	f, err := os.Open(logPath)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	offStr, err := db.GetKV("log_offset")
	if err != nil {
		return 0, err
	}
	off, _ := strconv.ParseInt(offStr, 10, 64)
	if off > fi.Size() { // the log was rotated or truncated
		off = 0
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return 0, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return 0, err
	}
	end := bytes.LastIndexByte(data, '\n') + 1 // only complete lines
	names := map[string]string{}
	for _, d := range cfg.Devices {
		names[d.IP] = d.Name
	}
	var recs []QueryRecord
	for _, line := range bytes.Split(data[:end], []byte{'\n'}) {
		ts, client, qname, qtype, ok := ParseQueryLine(string(line))
		if !ok || client == cfg.Listen {
			continue
		}
		dec := e.Decide(client, qname)
		recs = append(recs, QueryRecord{TS: ts, ClientIP: client, DeviceName: names[client], QName: trimDot(qname),
			QType: qtype, Decision: dec.Action, Reason: dec.Reason})
	}
	if err := db.RecordQueries(recs); err != nil {
		return 0, err
	}
	if err := db.SetKV("log_offset", strconv.FormatInt(off+int64(end), 10)); err != nil {
		return 0, err
	}
	if _, err := db.PruneQueries(now, cfg.RetentionDays); err != nil {
		return 0, fmt.Errorf("prune: %w", err)
	}
	return len(recs), nil
}

func trimDot(s string) string {
	if n := len(s); n > 0 && s[n-1] == '.' {
		return s[:n-1]
	}
	return s
}
