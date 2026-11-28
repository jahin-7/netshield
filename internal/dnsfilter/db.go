package dnsfilter

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// DB holds rules, the audit log, query history and false-positive reports.
type DB struct{ db *sql.DB }

// OpenDB opens or creates the DNS database.
func OpenDB(path string) (*DB, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	const schema = `
CREATE TABLE IF NOT EXISTS rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL,
	domain TEXT NOT NULL,
	device_ip TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL DEFAULT 0,
	removed_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS audit (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts INTEGER NOT NULL,
	action TEXT NOT NULL,
	detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS queries (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts INTEGER NOT NULL,
	client_ip TEXT NOT NULL,
	device_name TEXT NOT NULL DEFAULT '',
	qname TEXT NOT NULL,
	qtype TEXT NOT NULL,
	decision TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS queries_ts ON queries(ts);
CREATE INDEX IF NOT EXISTS queries_client ON queries(client_ip, ts);
CREATE TABLE IF NOT EXISTS false_positives (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts INTEGER NOT NULL,
	domain TEXT NOT NULL,
	device_ip TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'open',
	resolved_at INTEGER NOT NULL DEFAULT 0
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

// Rule is an owner-created allow or deny rule.
type Rule struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"` // allow or deny
	Domain    string    `json:"domain"`
	DeviceIP  string    `json:"device_ip,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitempty"` // zero: never
}

// Audit records an action.
func (d *DB) Audit(now time.Time, action string, detail any) error {
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(`INSERT INTO audit (ts, action, detail) VALUES (?, ?, ?)`, now.Unix(), action, string(b))
	return err
}

// AuditEntry is one audit record.
type AuditEntry struct {
	TS     int64  `json:"ts"`
	Action string `json:"action"`
	Detail string `json:"detail"`
}

// AuditLog returns the most recent audit entries, newest first.
func (d *DB) AuditLog(limit int) ([]AuditEntry, error) {
	rows, err := d.db.Query(`SELECT ts, action, detail FROM audit ORDER BY id DESC LIMIT ?`, limit)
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

// AddRule creates an allow or deny rule. expires of zero means no expiry.
func (d *DB) AddRule(now time.Time, kind, domain, deviceIP, reason string, expires time.Time) (int64, error) {
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("rule kind %q must be allow or deny", kind)
	}
	dom, ok := NormalizeDomain(domain)
	if !ok {
		return 0, fmt.Errorf("%q is not a valid domain", domain)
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
	res, err := d.db.Exec(`INSERT INTO rules (kind, domain, device_ip, reason, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
		kind, dom, deviceIP, reason, now.Unix(), exp)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	return id, d.Audit(now, "rule-add", map[string]any{"id": id, "kind": kind, "domain": dom, "device": deviceIP, "expires": exp, "reason": reason})
}

// ActiveRules returns rules that are not removed and not expired at now.
func (d *DB) ActiveRules(now time.Time) ([]Rule, error) {
	rows, err := d.db.Query(`SELECT id, kind, domain, device_ip, reason, created_at, expires_at FROM rules
		WHERE removed_at = 0 AND (expires_at = 0 OR expires_at > ?) ORDER BY id`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Rule
	for rows.Next() {
		var r Rule
		var created, exp int64
		if err := rows.Scan(&r.ID, &r.Kind, &r.Domain, &r.DeviceIP, &r.Reason, &created, &exp); err != nil {
			return nil, err
		}
		r.CreatedAt = time.Unix(created, 0).UTC()
		if exp > 0 {
			r.ExpiresAt = time.Unix(exp, 0).UTC()
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RemoveRule marks a rule removed.
func (d *DB) RemoveRule(now time.Time, id int64) error {
	res, err := d.db.Exec(`UPDATE rules SET removed_at = ? WHERE id = ? AND removed_at = 0`, now.Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("no such active rule")
	}
	return d.Audit(now, "rule-remove", map[string]any{"id": id})
}

// ExpireRules marks expired rules removed and audits each one. It returns how
// many expired.
func (d *DB) ExpireRules(now time.Time) (int, error) {
	rows, err := d.db.Query(`SELECT id, kind, domain FROM rules WHERE removed_at = 0 AND expires_at > 0 AND expires_at <= ?`, now.Unix())
	if err != nil {
		return 0, err
	}
	type ex struct {
		id           int64
		kind, domain string
	}
	var list []ex
	for rows.Next() {
		var e ex
		if err := rows.Scan(&e.id, &e.kind, &e.domain); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, e)
	}
	rows.Close()
	for _, e := range list {
		if _, err := d.db.Exec(`UPDATE rules SET removed_at = ? WHERE id = ?`, now.Unix(), e.id); err != nil {
			return 0, err
		}
		if err := d.Audit(now, "rule-expired", map[string]any{"id": e.id, "kind": e.kind, "domain": e.domain}); err != nil {
			return 0, err
		}
	}
	return len(list), nil
}

// QueryRecord is one logged DNS query with its policy decision.
type QueryRecord struct {
	TS         int64  `json:"ts"`
	ClientIP   string `json:"client_ip"`
	DeviceName string `json:"device_name,omitempty"`
	QName      string `json:"qname"`
	QType      string `json:"qtype"`
	Decision   string `json:"decision"`
	Reason     string `json:"reason,omitempty"`
}

// RecordQueries stores a batch of queries.
func (d *DB) RecordQueries(qs []QueryRecord) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range qs {
		if _, err := tx.Exec(`INSERT INTO queries (ts, client_ip, device_name, qname, qtype, decision, reason) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			q.TS, q.ClientIP, q.DeviceName, q.QName, q.QType, q.Decision, q.Reason); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PruneQueries deletes queries older than the retention period.
func (d *DB) PruneQueries(now time.Time, days int) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM queries WHERE ts < ?`, now.AddDate(0, 0, -days).Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListQueries returns recent queries, newest first, optionally filtered.
func (d *DB) ListQueries(clientIP, decision string, limit int) ([]QueryRecord, error) {
	q := `SELECT ts, client_ip, device_name, qname, qtype, decision, reason FROM queries WHERE 1=1`
	var args []any
	if clientIP != "" {
		q += ` AND client_ip = ?`
		args = append(args, clientIP)
	}
	if decision != "" {
		q += ` AND decision = ?`
		args = append(args, decision)
	}
	q += ` ORDER BY ts DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueryRecord
	for rows.Next() {
		var r QueryRecord
		if err := rows.Scan(&r.TS, &r.ClientIP, &r.DeviceName, &r.QName, &r.QType, &r.Decision, &r.Reason); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FalsePositive is an owner report that a block was wrong.
type FalsePositive struct {
	ID       int64  `json:"id"`
	TS       int64  `json:"ts"`
	Domain   string `json:"domain"`
	DeviceIP string `json:"device_ip,omitempty"`
	Note     string `json:"note,omitempty"`
	Status   string `json:"status"` // open, allowed or confirmed-block
}

// ReportFalsePositive records a false-positive report.
func (d *DB) ReportFalsePositive(now time.Time, domain, deviceIP, note string) (int64, error) {
	dom, ok := NormalizeDomain(domain)
	if !ok {
		return 0, fmt.Errorf("%q is not a valid domain", domain)
	}
	if len(note) > 200 || strings.ContainsAny(note, "\n\r\x00") {
		return 0, errors.New("note must be at most 200 characters on one line")
	}
	res, err := d.db.Exec(`INSERT INTO false_positives (ts, domain, device_ip, note) VALUES (?, ?, ?, ?)`, now.Unix(), dom, deviceIP, note)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	return id, d.Audit(now, "false-positive-report", map[string]any{"id": id, "domain": dom, "device": deviceIP})
}

// ListFalsePositives returns reports, newest first.
func (d *DB) ListFalsePositives() ([]FalsePositive, error) {
	rows, err := d.db.Query(`SELECT id, ts, domain, device_ip, note, status FROM false_positives ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FalsePositive
	for rows.Next() {
		var f FalsePositive
		if err := rows.Scan(&f.ID, &f.TS, &f.Domain, &f.DeviceIP, &f.Note, &f.Status); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ResolveFalsePositive closes a report as allowed or confirmed-block.
func (d *DB) ResolveFalsePositive(now time.Time, id int64, status string) error {
	if status != "allowed" && status != "confirmed-block" {
		return errors.New("status must be allowed or confirmed-block")
	}
	res, err := d.db.Exec(`UPDATE false_positives SET status = ?, resolved_at = ? WHERE id = ? AND status = 'open'`, status, now.Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("no such open report")
	}
	return d.Audit(now, "false-positive-resolve", map[string]any{"id": id, "status": status})
}

// GetKV and SetKV store small bits of state such as the log offset.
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

// Queries returns one client's queries between two Unix times (inclusive),
// oldest first.
func (d *DB) Queries(clientIP string, fromSec, toSec int64) ([]QueryRecord, error) {
	rows, err := d.db.Query(`SELECT ts, client_ip, device_name, qname, qtype, decision, reason FROM queries
		WHERE client_ip = ? AND ts >= ? AND ts <= ? ORDER BY ts, id LIMIT 5000`, clientIP, fromSec, toSec)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueryRecord
	for rows.Next() {
		var r QueryRecord
		if err := rows.Scan(&r.TS, &r.ClientIP, &r.DeviceName, &r.QName, &r.QType, &r.Decision, &r.Reason); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Window returns up to limit queries from every client in [fromSec, toSec],
// oldest first. A result of exactly limit rows may be incomplete.
func (d *DB) Window(fromSec, toSec int64, limit int) ([]QueryRecord, error) {
	rows, err := d.db.Query(`SELECT ts, client_ip, device_name, qname, qtype, decision, reason FROM queries
		WHERE ts >= ? AND ts <= ? ORDER BY ts, id LIMIT ?`, fromSec, toSec, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueryRecord
	for rows.Next() {
		var q QueryRecord
		if err := rows.Scan(&q.TS, &q.ClientIP, &q.DeviceName, &q.QName, &q.QType, &q.Decision, &q.Reason); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}
