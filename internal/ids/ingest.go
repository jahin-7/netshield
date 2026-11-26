package ids

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"sync/atomic"
	"time"
)

const maxLineBytes = 64 * 1024

// Metrics describes one ingestion pass.
type Metrics struct {
	Lines       int64 `json:"lines"`
	Alerts      int64 `json:"alerts"`
	Stored      int64 `json:"stored"`
	Deduped     int64 `json:"deduped"`
	Suppressed  int64 `json:"suppressed"`
	StatsEvents int64 `json:"stats_events"`
	Ignored     int64 `json:"ignored"`
	Malformed   int64 `json:"malformed"`
	Oversize    int64 `json:"oversize"`
	MaxQueue    int   `json:"max_queue_depth"`
}

// Ingestor turns Suricata's EVE log into stored, attributed events.
//
// A reader goroutine feeds a bounded channel and the writer drains it in
// batches. When the writer is slower than the log, the channel fills and the
// reader blocks: memory stays bounded, nothing is dropped (the log file itself
// is the buffer), and the read position only advances with each committed
// batch, so every line is stored exactly once.
type Ingestor struct {
	DB    *DB
	Cfg   *Config
	LAN   netip.Prefix
	Names map[string]string // device address -> display name
	Delay func()            // called after each batch (tests only)
}

type item struct {
	end      int64
	data     []byte
	oversize bool
}

// Ingest reads the EVE log from the stored position to its last complete line.
func (in *Ingestor) Ingest(ctx context.Context, path string, now time.Time) (Metrics, error) {
	var m Metrics
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return m, nil
	}
	if err != nil {
		return m, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return m, err
	}
	offStr, err := in.DB.GetKV("eve_offset")
	if err != nil {
		return m, err
	}
	start, _ := strconv.ParseInt(offStr, 10, 64)
	if start > fi.Size() { // the log was rotated or truncated
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return m, err
	}
	sups, err := in.DB.ActiveSuppressions(now)
	if err != nil {
		return m, err
	}

	ch := make(chan item, in.Cfg.QueueSize)
	var maxDepth atomic.Int64
	go func() {
		defer close(ch)
		br := bufio.NewReaderSize(f, maxLineBytes)
		off := start
		send := func(it item) bool {
			select {
			case ch <- it:
				if d := int64(len(ch)); d > maxDepth.Load() {
					maxDepth.Store(d)
				}
				return true
			case <-ctx.Done():
				return false
			}
		}
		for {
			line, err := br.ReadSlice('\n')
			switch {
			case err == nil:
				off += int64(len(line))
				data := append([]byte(nil), line[:len(line)-1]...)
				if !send(item{end: off, data: data}) {
					return
				}
			case errors.Is(err, bufio.ErrBufferFull):
				n := int64(len(line))
				for {
					more, e2 := br.ReadSlice('\n')
					n += int64(len(more))
					if e2 == nil {
						break
					}
					if !errors.Is(e2, bufio.ErrBufferFull) {
						return // incomplete oversize line: leave it for the next pass
					}
				}
				off += n
				if !send(item{end: off, oversize: true}) {
					return
				}
			default: // EOF: an incomplete last line stays unread
				return
			}
		}
	}()

	batch := make([]item, 0, in.Cfg.BatchSize)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := in.writeBatch(batch, sups, now, &m); err != nil {
			return err
		}
		batch = batch[:0]
		if in.Delay != nil {
			in.Delay()
		}
		return nil
	}
	for it := range ch {
		batch = append(batch, it)
		if len(batch) >= in.Cfg.BatchSize {
			if err := flush(); err != nil {
				cancelDrain(ch)
				return m, err
			}
		}
	}
	if err := flush(); err != nil {
		return m, err
	}
	m.MaxQueue = int(maxDepth.Load())
	if _, err := in.DB.PruneEvents(now, in.Cfg.RetentionDays); err != nil {
		return m, fmt.Errorf("prune: %w", err)
	}
	return m, ctx.Err()
}

func cancelDrain(ch chan item) {
	go func() {
		for range ch {
		}
	}()
}

func (in *Ingestor) device(ev *Event) (ip, name string) {
	src, _ := netip.ParseAddr(ev.SrcIP)
	dst, _ := netip.ParseAddr(ev.DstIP)
	switch {
	case in.LAN.Contains(src):
		ip = ev.SrcIP
	case in.LAN.Contains(dst):
		ip = ev.DstIP
	}
	return ip, in.Names[ip]
}

func (in *Ingestor) writeBatch(batch []item, sups []Suppression, now time.Time, m *Metrics) error {
	tx, err := in.DB.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	window := int64(in.Cfg.DedupWindowSec) * 1000
	for _, it := range batch {
		m.Lines++
		if it.oversize {
			m.Oversize++
			continue
		}
		kind, ev, st, err := ParseEVE(it.data)
		switch {
		case err != nil:
			m.Malformed++
		case kind == KindStats:
			m.StatsEvents++
			b, _ := json.Marshal(st)
			if _, err := tx.Exec(`INSERT INTO kv (k, v) VALUES ('ids_stats', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, string(b)); err != nil {
				return err
			}
		case kind == KindAlert:
			m.Alerts++
			if err := in.storeAlert(tx, ev, it.end, sups, window, m); err != nil {
				return err
			}
		default:
			m.Ignored++
		}
	}
	if _, err := tx.Exec(`INSERT INTO kv (k, v) VALUES ('eve_offset', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`,
		strconv.FormatInt(batch[len(batch)-1].end, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

func (in *Ingestor) storeAlert(tx *sql.Tx, ev *Event, end int64, sups []Suppression, window int64, m *Metrics) error {
	ts := ev.Time.UnixMilli()
	if window > 0 {
		var id int64
		err := tx.QueryRow(`SELECT id FROM ids_events WHERE sid = ? AND src_ip = ? AND dst_ip = ? AND dst_port = ? AND proto = ? AND last_ts >= ?
			ORDER BY last_ts DESC LIMIT 1`, ev.SID, ev.SrcIP, ev.DstIP, ev.DstPort, ev.Proto, ts-window).Scan(&id)
		if err == nil {
			m.Deduped++
			_, err := tx.Exec(`UPDATE ids_events SET count = count + 1, last_ts = MAX(last_ts, ?) WHERE id = ?`, ts, id)
			return err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	devIP, devName := in.device(ev)
	dir := ev.Direction
	if dir == "" {
		if src, _ := netip.ParseAddr(ev.SrcIP); in.LAN.Contains(src) {
			dir = "outbound"
		} else {
			dir = "inbound"
		}
	}
	var sup int
	var reason string
	for _, s := range sups {
		if s.matches(ev) {
			sup, reason = 1, fmt.Sprintf("suppression %d: %s", s.ID, s.Reason)
			m.Suppressed++
			break
		}
	}
	m.Stored++
	_, err := tx.Exec(`INSERT INTO ids_events (schema, ts, last_ts, count, src_ip, src_port, dst_ip, dst_port, proto, flow_id, community_id, sid, gid, rev,
		signature, category, severity, level, action, direction, app_proto, iface, device_ip, device_name, suppressed, suppress_reason, raw_offset)
		VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.Schema, ts, ts, ev.SrcIP, ev.SrcPort, ev.DstIP, ev.DstPort, ev.Proto, ev.FlowID, ev.CommunityID, ev.SID, ev.GID, ev.Rev,
		ev.Signature, ev.Category, ev.Severity, ev.Level, ev.Action, dir, ev.AppProto, ev.Iface, devIP, devName, sup, reason, end)
	return err
}

// LatestStats returns the newest engine statistics seen in the log.
func (d *DB) LatestStats() (*Stats, error) {
	v, err := d.GetKV("ids_stats")
	if err != nil || v == "" {
		return nil, err
	}
	var s Stats
	return &s, json.Unmarshal([]byte(v), &s)
}

// Follow ingests repeatedly until ctx is cancelled.
func (in *Ingestor) Follow(ctx context.Context, path string, every time.Duration, report func(Metrics, error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		m, err := in.Ingest(ctx, path, time.Now())
		report(m, err)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
