package ids

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// DB stores events, suppression rules, audit records and small bits of state.
type DB struct{ db *sql.DB }

// OpenDB opens or creates the IDS database.
func OpenDB(path string) (*DB, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	const schema = `
CREATE TABLE IF NOT EXISTS ids_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	schema INTEGER NOT NULL,
	ts INTEGER NOT NULL,
	last_ts INTEGER NOT NULL,
	count INTEGER NOT NULL DEFAULT 1,
	src_ip TEXT NOT NULL, src_port INTEGER NOT NULL,
	dst_ip TEXT NOT NULL, dst_port INTEGER NOT NULL,
	proto TEXT NOT NULL,
	flow_id INTEGER NOT NULL,
	community_id TEXT NOT NULL DEFAULT '',
	sid INTEGER NOT NULL, gid INTEGER NOT NULL, rev INTEGER NOT NULL,
	signature TEXT NOT NULL, category TEXT NOT NULL,
	severity INTEGER NOT NULL, level TEXT NOT NULL,
	action TEXT NOT NULL, direction TEXT NOT NULL,
	app_proto TEXT NOT NULL DEFAULT '', iface TEXT NOT NULL DEFAULT '',
	device_ip TEXT NOT NULL DEFAULT '', device_name TEXT NOT NULL DEFAULT '',
	suppressed INTEGER NOT NULL DEFAULT 0, suppress_reason TEXT NOT NULL DEFAULT '',
	raw_offset INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ids_events_dedup ON ids_events(sid, src_ip, dst_ip, last_ts);
CREATE INDEX IF NOT EXISTS ids_events_ts ON ids_events(last_ts);
CREATE INDEX IF NOT EXISTS ids_events_device ON ids_events(device_ip, last_ts);
CREATE TABLE IF NOT EXISTS ids_suppress (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	sid INTEGER NOT NULL,
	src_cidr TEXT NOT NULL DEFAULT '', dst_cidr TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0, removed_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ids_audit (
	id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &DB{db: db}, nil
}

// Close releases the database.
func (d *DB) Close() error { return d.db.Close() }

// GetKV and SetKV store small bits of state such as the read offset.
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

// Audit records an action.
func (d *DB) Audit(now time.Time, action string, detail any) error {
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(`INSERT INTO ids_audit (ts, action, detail) VALUES (?, ?, ?)`, now.Unix(), action, string(b))
	return err
}

// AuditEntry is one audit record.
type AuditEntry struct {
	TS     int64  `json:"ts"`
	Action string `json:"action"`
	Detail string `json:"detail"`
}

// AuditLog returns recent audit entries, newest first.
func (d *DB) AuditLog(limit int) ([]AuditEntry, error) {
	rows, err := d.db.Query(`SELECT ts, action, detail FROM ids_audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.TS, &e.Action, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Suppression silences a known-benign signature, optionally for a source or
// destination network. Suppressed alerts are still stored, flagged.
type Suppression struct {
	ID        int64     `json:"id"`
	SID       int64     `json:"sid"`
	SrcCIDR   string    `json:"src_cidr,omitempty"`
	DstCIDR   string    `json:"dst_cidr,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

func parseCIDR(s string) (netip.Prefix, error) {
	if s == "" {
		return netip.Prefix{}, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an address or CIDR", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// AddSuppression creates a suppression rule.
func (d *DB) AddSuppression(now time.Time, sid int64, src, dst, reason string, expires time.Time) (int64, error) {
	if sid <= 0 {
		return 0, errors.New("sid must be positive")
	}
	for _, c := range []string{src, dst} {
		if _, err := parseCIDR(c); err != nil {
			return 0, err
		}
	}
	if len(reason) > 200 || strings.ContainsAny(reason, "\n\r\x00") {
		return 0, errors.New("reason must be at most 200 characters on one line")
	}
	var exp int64
	if !expires.IsZero() {
		if !expires.After(now) {
			return 0, errors.New("expiry must be in the future")
		}
		exp = expires.Unix()
	}
	res, err := d.db.Exec(`INSERT INTO ids_suppress (sid, src_cidr, dst_cidr, reason, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
		sid, src, dst, reason, now.Unix(), exp)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	return id, d.Audit(now, "suppress-add", map[string]any{"id": id, "sid": sid, "src": src, "dst": dst, "expires": exp, "reason": reason})
}

// ActiveSuppressions returns the rules that are in force at now.
func (d *DB) ActiveSuppressions(now time.Time) ([]Suppression, error) {
	rows, err := d.db.Query(`SELECT id, sid, src_cidr, dst_cidr, reason, created_at, expires_at FROM ids_suppress
		WHERE removed_at = 0 AND (expires_at = 0 OR expires_at > ?) ORDER BY id`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Suppression
	for rows.Next() {
		var s Suppression
		var created, exp int64
		if err := rows.Scan(&s.ID, &s.SID, &s.SrcCIDR, &s.DstCIDR, &s.Reason, &created, &exp); err != nil {
			return nil, err
		}
		s.CreatedAt = time.Unix(created, 0).UTC()
		if exp > 0 {
			s.ExpiresAt = time.Unix(exp, 0).UTC()
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// RemoveSuppression retires a rule.
func (d *DB) RemoveSuppression(now time.Time, id int64) error {
	res, err := d.db.Exec(`UPDATE ids_suppress SET removed_at = ? WHERE id = ? AND removed_at = 0`, now.Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("no such active suppression")
	}
	return d.Audit(now, "suppress-remove", map[string]any{"id": id})
}

// matches reports whether the suppression applies to an event.
func (s Suppression) matches(ev *Event) bool {
	if s.SID != ev.SID {
		return false
	}
	for _, c := range []struct{ cidr, ip string }{{s.SrcCIDR, ev.SrcIP}, {s.DstCIDR, ev.DstIP}} {
		if c.cidr == "" {
			continue
		}
		p, err := parseCIDR(c.cidr)
		a, err2 := netip.ParseAddr(c.ip)
		if err != nil || err2 != nil || !p.Contains(a) {
			return false
		}
	}
	return true
}

// StoredEvent is an event as stored, with attribution and dedup information.
type StoredEvent struct {
	ID             int64  `json:"id"`
	Time           int64  `json:"time"`
	LastTime       int64  `json:"last_time"`
	Count          int    `json:"count"`
	SrcIP          string `json:"src_ip"`
	SrcPort        int    `json:"src_port"`
	DstIP          string `json:"dst_ip"`
	DstPort        int    `json:"dst_port"`
	Proto          string `json:"proto"`
	FlowID         int64  `json:"flow_id"`
	SID            int64  `json:"sid"`
	Signature      string `json:"signature"`
	Category       string `json:"category"`
	Severity       int    `json:"severity"`
	Level          string `json:"level"`
	Action         string `json:"action"`
	Direction      string `json:"direction"`
	DeviceIP       string `json:"device_ip,omitempty"`
	DeviceName     string `json:"device_name,omitempty"`
	Suppressed     bool   `json:"suppressed"`
	SuppressReason string `json:"suppress_reason,omitempty"`
	RawOffset      int64  `json:"raw_offset"`
}

// EventFilter selects events to list.
type EventFilter struct {
	DeviceIP          string
	Level             string
	IncludeSuppressed bool
	SID               int64
	Limit             int
}

// ListEvents returns events, newest first.
func (d *DB) ListEvents(f EventFilter) ([]StoredEvent, error) {
	q := `SELECT id, ts, last_ts, count, src_ip, src_port, dst_ip, dst_port, proto, flow_id, sid, signature, category,
		severity, level, action, direction, device_ip, device_name, suppressed, suppress_reason, raw_offset FROM ids_events WHERE 1=1`
	var args []any
	if f.DeviceIP != "" {
		q += ` AND device_ip = ?`
		args = append(args, f.DeviceIP)
	}
	if f.Level != "" {
		q += ` AND level = ?`
		args = append(args, f.Level)
	}
	if f.SID != 0 {
		q += ` AND sid = ?`
		args = append(args, f.SID)
	}
	if !f.IncludeSuppressed {
		q += ` AND suppressed = 0`
	}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	q += ` ORDER BY last_ts DESC, id DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredEvent
	for rows.Next() {
		var e StoredEvent
		var sup int
		if err := rows.Scan(&e.ID, &e.Time, &e.LastTime, &e.Count, &e.SrcIP, &e.SrcPort, &e.DstIP, &e.DstPort, &e.Proto, &e.FlowID, &e.SID,
			&e.Signature, &e.Category, &e.Severity, &e.Level, &e.Action, &e.Direction, &e.DeviceIP, &e.DeviceName, &sup, &e.SuppressReason, &e.RawOffset); err != nil {
			return nil, err
		}
		e.Suppressed = sup == 1
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneEvents deletes events whose last occurrence is older than the
// retention period.
func (d *DB) PruneEvents(now time.Time, days int) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM ids_events WHERE last_ts < ?`, now.AddDate(0, 0, -days).UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Alerts returns the newest unsuppressed events; the correlation engine reads
// alerts through it.
func (d *DB) Alerts(limit int) ([]StoredEvent, error) {
	return d.ListEvents(EventFilter{Limit: limit})
}

// HasEvent reports whether an event with this id is stored.
func (d *DB) HasEvent(id int64) bool {
	var n int
	return d.db.QueryRow(`SELECT COUNT(*) FROM ids_events WHERE id = ?`, id).Scan(&n) == nil && n > 0
}
