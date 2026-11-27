package corr

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// DB stores metadata records, findings and small bits of state.
type DB struct{ db *sql.DB }

// OpenDB opens or creates the correlation database.
func OpenDB(path string) (*DB, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	const schema = `
CREATE TABLE IF NOT EXISTS meta (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	schema INTEGER NOT NULL,
	kind TEXT NOT NULL, source TEXT NOT NULL,
	ts INTEGER NOT NULL,
	src_ip TEXT NOT NULL, src_port INTEGER NOT NULL,
	dst_ip TEXT NOT NULL, dst_port INTEGER NOT NULL,
	proto TEXT NOT NULL,
	device_ip TEXT NOT NULL DEFAULT '',
	ambiguous INTEGER NOT NULL DEFAULT 0,
	future INTEGER NOT NULL DEFAULT 0,
	dur_ms INTEGER NOT NULL DEFAULT 0, orig_bytes INTEGER NOT NULL DEFAULT 0, resp_bytes INTEGER NOT NULL DEFAULT 0,
	state TEXT NOT NULL DEFAULT '', community_id TEXT NOT NULL DEFAULT '',
	qname TEXT NOT NULL DEFAULT '', qtype TEXT NOT NULL DEFAULT '', rcode TEXT NOT NULL DEFAULT '', answers TEXT NOT NULL DEFAULT '',
	sni TEXT NOT NULL DEFAULT '', tls_version TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS meta_device_ts ON meta(device_ip, ts);
CREATE INDEX IF NOT EXISTS meta_ts ON meta(ts);
CREATE TABLE IF NOT EXISTS findings (
	alert_id INTEGER PRIMARY KEY,
	rules_version INTEGER NOT NULL,
	ts INTEGER NOT NULL, last_ts INTEGER NOT NULL,
	device_ip TEXT NOT NULL, device_name TEXT NOT NULL,
	sid INTEGER NOT NULL, signature TEXT NOT NULL,
	score INTEGER NOT NULL, level TEXT NOT NULL,
	confidence TEXT NOT NULL, attribution TEXT NOT NULL,
	reasons TEXT NOT NULL, evidence TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_score ON findings(score);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &DB{db: db}, nil
}

// Close releases the database.
func (d *DB) Close() error { return d.db.Close() }

// GetKV returns a stored value, or "" when unset.
func (d *DB) GetKV(k string) (string, error) {
	var v string
	err := d.db.QueryRow(`SELECT v FROM kv WHERE k = ?`, k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetKV stores a value.
func (d *DB) SetKV(k, v string) error {
	_, err := d.db.Exec(`INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, k, v)
	return err
}

// Meta is a stored metadata record.
type Meta struct {
	ID        int64    `json:"id"`
	Kind      string   `json:"kind"`
	Source    string   `json:"source"`
	TS        int64    `json:"ts"`
	SrcIP     string   `json:"src_ip"`
	SrcPort   int      `json:"src_port"`
	DstIP     string   `json:"dst_ip"`
	DstPort   int      `json:"dst_port"`
	Proto     string   `json:"proto"`
	DeviceIP  string   `json:"device_ip,omitempty"`
	Ambiguous bool     `json:"ambiguous,omitempty"`
	Future    bool     `json:"future,omitempty"`
	DurMS     int64    `json:"dur_ms,omitempty"`
	OrigBytes int64    `json:"orig_bytes,omitempty"`
	RespBytes int64    `json:"resp_bytes,omitempty"`
	State     string   `json:"state,omitempty"`
	QName     string   `json:"qname,omitempty"`
	QType     string   `json:"qtype,omitempty"`
	RCode     string   `json:"rcode,omitempty"`
	Answers   []string `json:"answers,omitempty"`
	SNI       string   `json:"sni,omitempty"`
}

const metaCols = `id, kind, source, ts, src_ip, src_port, dst_ip, dst_port, proto, device_ip, ambiguous, future,
	dur_ms, orig_bytes, resp_bytes, state, qname, qtype, rcode, answers, sni`

func scanMeta(rows *sql.Rows) ([]Meta, error) {
	var out []Meta
	for rows.Next() {
		var m Meta
		var amb, fut int
		var answers string
		if err := rows.Scan(&m.ID, &m.Kind, &m.Source, &m.TS, &m.SrcIP, &m.SrcPort, &m.DstIP, &m.DstPort, &m.Proto, &m.DeviceIP, &amb, &fut,
			&m.DurMS, &m.OrigBytes, &m.RespBytes, &m.State, &m.QName, &m.QType, &m.RCode, &answers, &m.SNI); err != nil {
			return nil, err
		}
		m.Ambiguous, m.Future = amb == 1, fut == 1
		if answers != "" {
			m.Answers = strings.Split(answers, ",")
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// MetaFilter selects metadata records.
type MetaFilter struct {
	Kind     string
	DeviceIP string
	FromMS   int64
	ToMS     int64 // 0 means no upper bound
	Limit    int
}

// ListMeta returns usable (not future-dated) records in time order.
func (d *DB) ListMeta(f MetaFilter) ([]Meta, error) {
	q := `SELECT ` + metaCols + ` FROM meta WHERE future = 0 AND ts >= ?`
	args := []any{f.FromMS}
	if f.ToMS > 0 {
		q += ` AND ts <= ?`
		args = append(args, f.ToMS)
	}
	if f.Kind != "" {
		q += ` AND kind = ?`
		args = append(args, f.Kind)
	}
	if f.DeviceIP != "" {
		q += ` AND device_ip = ?`
		args = append(args, f.DeviceIP)
	}
	if f.Limit <= 0 {
		f.Limit = 1000
	}
	q += ` ORDER BY ts, id LIMIT ?`
	args = append(args, f.Limit)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMeta(rows)
}

// MetaByID returns one record.
func (d *DB) MetaByID(id int64) (*Meta, error) {
	rows, err := d.db.Query(`SELECT `+metaCols+` FROM meta WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list, err := scanMeta(rows)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// PruneMeta deletes records and findings older than the retention period.
func (d *DB) PruneMeta(now time.Time, days int) (int64, error) {
	cut := now.AddDate(0, 0, -days).UnixMilli()
	res, err := d.db.Exec(`DELETE FROM meta WHERE ts < ?`, cut)
	if err != nil {
		return 0, err
	}
	if _, err := d.db.Exec(`DELETE FROM findings WHERE last_ts < ?`, cut); err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Counts returns the number of stored records per kind and source.
func (d *DB) Counts() (map[string]int64, error) {
	rows, err := d.db.Query(`SELECT source || '/' || kind, COUNT(*) FROM meta GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var k string
		var n int64
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// Reason is one scoring rule that fired.
type Reason struct {
	Rule   string `json:"rule"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

// Evidence points at a stored record that supports a reason.
type Evidence struct {
	Source  string `json:"source"` // meta, dns-filter or ids
	ID      int64  `json:"id,omitempty"`
	Summary string `json:"summary"`
}

// Finding is one scored, explained alert.
type Finding struct {
	AlertID     int64      `json:"alert_id"`
	TS          int64      `json:"ts"`
	LastTS      int64      `json:"last_ts"`
	DeviceIP    string     `json:"device_ip,omitempty"`
	DeviceName  string     `json:"device_name,omitempty"`
	SID         int64      `json:"sid"`
	Signature   string     `json:"signature"`
	Score       int        `json:"score"`
	Level       string     `json:"level"`
	Confidence  string     `json:"confidence"` // corroborated, alert-only or ambiguous
	Attribution string     `json:"attribution"`
	Reasons     []Reason   `json:"reasons"`
	Evidence    []Evidence `json:"evidence"`
}

// SaveFinding inserts or refreshes a finding.
func (d *DB) SaveFinding(f *Finding, now time.Time) error {
	rs, _ := json.Marshal(f.Reasons)
	ev, _ := json.Marshal(f.Evidence)
	_, err := d.db.Exec(`INSERT INTO findings (alert_id, rules_version, ts, last_ts, device_ip, device_name, sid, signature, score, level, confidence, attribution, reasons, evidence, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(alert_id) DO UPDATE SET rules_version = excluded.rules_version, ts = excluded.ts, last_ts = excluded.last_ts, device_ip = excluded.device_ip,
			device_name = excluded.device_name, score = excluded.score, level = excluded.level, confidence = excluded.confidence,
			attribution = excluded.attribution, reasons = excluded.reasons, evidence = excluded.evidence, updated_at = excluded.updated_at`,
		f.AlertID, RulesVersion, f.TS, f.LastTS, f.DeviceIP, f.DeviceName, f.SID, f.Signature, f.Score, f.Level, f.Confidence, f.Attribution,
		string(rs), string(ev), now.Unix())
	return err
}

// FindingFilter selects findings.
type FindingFilter struct {
	DeviceIP string
	Level    string
	MinScore int
	AlertID  int64
	Limit    int
}

// ListFindings returns findings, highest score first.
func (d *DB) ListFindings(f FindingFilter) ([]Finding, error) {
	q := `SELECT alert_id, ts, last_ts, device_ip, device_name, sid, signature, score, level, confidence, attribution, reasons, evidence
		FROM findings WHERE score >= ?`
	args := []any{f.MinScore}
	if f.DeviceIP != "" {
		q += ` AND device_ip = ?`
		args = append(args, f.DeviceIP)
	}
	if f.Level != "" {
		q += ` AND level = ?`
		args = append(args, f.Level)
	}
	if f.AlertID != 0 {
		q += ` AND alert_id = ?`
		args = append(args, f.AlertID)
	}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	q += ` ORDER BY score DESC, last_ts DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		var x Finding
		var rs, ev string
		if err := rows.Scan(&x.AlertID, &x.TS, &x.LastTS, &x.DeviceIP, &x.DeviceName, &x.SID, &x.Signature, &x.Score, &x.Level, &x.Confidence,
			&x.Attribution, &rs, &ev); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(rs), &x.Reasons); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(ev), &x.Evidence); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
