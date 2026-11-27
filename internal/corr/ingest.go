package corr

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const maxLineBytes = 64 * 1024

// Metrics describes one ingestion pass.
type Metrics struct {
	Lines     int64            `json:"lines"`
	Stored    map[string]int64 `json:"stored"` // by source/kind
	Ignored   int64            `json:"ignored"`
	Malformed int64            `json:"malformed"`
	Oversize  int64            `json:"oversize"`
	Future    int64            `json:"future_dated"`
	Ambiguous int64            `json:"ambiguous"`
}

// Ingestor reads metadata logs into the database. It reads each file in small
// batches, so memory is bounded by one line, and commits the read position in
// the same transaction as each batch: every line is stored exactly once.
type Ingestor struct {
	DB      *DB
	Cfg     *Config
	LAN     netip.Prefix
	Gateway netip.Addr // the gateway's own LAN address
}

// Attribute names the LAN device behind a record. A record is ambiguous when
// neither side is a LAN client (the sensor saw post-NAT or foreign traffic) or
// the only LAN side is the gateway itself.
func (in *Ingestor) Attribute(src, dst string) (device string, ambiguous bool) {
	s, _ := netip.ParseAddr(src)
	d, _ := netip.ParseAddr(dst)
	sl := in.LAN.Contains(s) && s != in.Gateway
	dl := in.LAN.Contains(d) && d != in.Gateway
	switch {
	case sl && !dl:
		return src, false
	case dl && !sl:
		return dst, false
	}
	return "", true // both, neither or only the gateway
}

func (m *Metrics) store(r *Rec) {
	if m.Stored == nil {
		m.Stored = map[string]int64{}
	}
	m.Stored[r.Source+"/"+r.Kind]++
}

// Ingest reads the EVE log and any Zeek logs from their stored positions.
func (in *Ingestor) Ingest(ctx context.Context, eve string, now time.Time) (Metrics, error) {
	var m Metrics
	if eve != "" {
		if err := in.file(ctx, eve, "off:eve", func(l []byte) (*Rec, error) { return ParseEVE(l) }, now, &m); err != nil {
			return m, err
		}
	}
	if in.Cfg.ZeekDir != "" {
		for _, log := range []string{"conn", "dns", "ssl"} {
			log := log
			if err := in.file(ctx, filepath.Join(in.Cfg.ZeekDir, log+".log"), "off:zeek:"+log,
				func(l []byte) (*Rec, error) { return ParseZeek(log, l) }, now, &m); err != nil {
				return m, err
			}
		}
	}
	if _, err := in.DB.PruneMeta(now, in.Cfg.RetentionDays); err != nil {
		return m, err
	}
	return m, ctx.Err()
}

type pending struct {
	end int64
	rec *Rec
}

func (in *Ingestor) file(ctx context.Context, path, key string, parse func([]byte) (*Rec, error), now time.Time, m *Metrics) error {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	offStr, err := in.DB.GetKV(key)
	if err != nil {
		return err
	}
	off, _ := strconv.ParseInt(offStr, 10, 64)
	if off > fi.Size() { // rotated or truncated: start again
		off = 0
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return err
	}
	br := bufio.NewReaderSize(f, maxLineBytes)
	var batch []pending
	lastEnd := off
	flush := func() error {
		if lastEnd == off && len(batch) == 0 {
			return nil
		}
		if err := in.write(key, batch, lastEnd, now); err != nil {
			return err
		}
		batch, off = batch[:0], lastEnd
		return nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := br.ReadSlice('\n')
		switch {
		case err == nil:
			lastEnd += int64(len(line))
			m.Lines++
			rec, perr := parse(line[:len(line)-1])
			switch {
			case errors.Is(perr, ErrIgnored):
				m.Ignored++
			case perr != nil:
				m.Malformed++
			default:
				in.prepare(rec, now, m)
				batch = append(batch, pending{end: lastEnd, rec: rec})
			}
		case errors.Is(err, bufio.ErrBufferFull):
			n := int64(len(line))
			for {
				more, e2 := br.ReadSlice('\n')
				n += int64(len(more))
				if e2 == nil {
					lastEnd += n
					m.Lines++
					m.Oversize++
					break
				}
				if !errors.Is(e2, bufio.ErrBufferFull) { // incomplete oversize line: wait
					return flush()
				}
			}
		default: // EOF: an incomplete last line stays unread
			return flush()
		}
		if len(batch) >= in.Cfg.BatchSize {
			if err := flush(); err != nil {
				return err
			}
		}
	}
}

// prepare applies the source's clock correction and counts what the record is.
func (in *Ingestor) prepare(r *Rec, now time.Time, m *Metrics) {
	r.TS += in.Cfg.SkewMS[r.Source]
	m.store(r)
	if r.TS > now.Add(time.Duration(in.Cfg.SkewToleranceSec)*time.Second).UnixMilli() {
		m.Future++
	}
	if _, amb := in.Attribute(r.SrcIP, r.DstIP); amb {
		m.Ambiguous++
	}
}

func (in *Ingestor) write(key string, batch []pending, end int64, now time.Time) error {
	tx, err := in.DB.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	limit := now.Add(time.Duration(in.Cfg.SkewToleranceSec) * time.Second).UnixMilli()
	for _, p := range batch {
		if err := in.insert(tx, p.rec, limit); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, key, strconv.FormatInt(end, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

func (in *Ingestor) insert(tx *sql.Tx, r *Rec, futureLimit int64) error {
	device, amb := in.Attribute(r.SrcIP, r.DstIP)
	fut := 0
	if r.TS > futureLimit {
		fut = 1
	}
	ambI := 0
	if amb {
		ambI = 1
	}
	_, err := tx.Exec(`INSERT INTO meta (schema, kind, source, ts, src_ip, src_port, dst_ip, dst_port, proto, device_ip, ambiguous, future,
		dur_ms, orig_bytes, resp_bytes, state, community_id, qname, qtype, rcode, answers, sni, tls_version)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		SchemaVersion, r.Kind, r.Source, r.TS, r.SrcIP, r.SrcPort, r.DstIP, r.DstPort, r.Proto, device, ambI, fut,
		r.DurMS, r.OrigBytes, r.RespBytes, r.State, r.CommunityID, r.QName, r.QType, r.RCode, strings.Join(r.Answers, ","), r.SNI, r.TLSVersion)
	return err
}
