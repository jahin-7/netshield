package endpoint

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// DB stores agents, events and the audit trail.
type DB struct {
	db     *sql.DB
	OSUser string
}

// OpenDB opens or creates the endpoint database.
func OpenDB(path string) (*DB, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	const schema = `
CREATE TABLE IF NOT EXISTS agents (
	agent_id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '',
	os TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '', api_status TEXT NOT NULL DEFAULT '',
	last_keepalive INTEGER NOT NULL DEFAULT 0, last_event INTEGER NOT NULL DEFAULT 0,
	first_seen INTEGER NOT NULL, approved_name TEXT NOT NULL DEFAULT '', device_mac TEXT NOT NULL DEFAULT '',
	approved_by TEXT NOT NULL DEFAULT '', approved_at INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
	revoked_at INTEGER NOT NULL DEFAULT 0, revoke_reason TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS events (
	id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id TEXT NOT NULL UNIQUE, ts INTEGER NOT NULL,
	agent_id TEXT NOT NULL, rule_id TEXT NOT NULL, level INTEGER NOT NULL, description TEXT NOT NULL,
	groups TEXT NOT NULL, path TEXT NOT NULL DEFAULT '', fim_event TEXT NOT NULL DEFAULT '',
	sha256 TEXT NOT NULL DEFAULT '', size INTEGER NOT NULL DEFAULT 0, received INTEGER NOT NULL, source TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_agent ON events(agent_id, ts);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, n INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
	id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL, os_user TEXT NOT NULL DEFAULT '',
	event TEXT NOT NULL, agent_id TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL
);`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &DB{db: db}, nil
}

// Close releases the database.
func (d *DB) Close() error { return d.db.Close() }

// Audit records an event.
func (d *DB) Audit(now time.Time, actor, event, agentID string, detail any) error {
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(`INSERT INTO audit (ts, actor, os_user, event, agent_id, detail) VALUES (?, ?, ?, ?, ?, ?)`,
		now.Unix(), actor, d.OSUser, event, agentID, string(b))
	return err
}

// AuditEntry is one audit record.
type AuditEntry struct {
	Time    time.Time `json:"time"`
	Actor   string    `json:"actor"`
	OSUser  string    `json:"os_user,omitempty"`
	Event   string    `json:"event"`
	AgentID string    `json:"agent_id,omitempty"`
	Detail  string    `json:"detail"`
}

// AuditLog returns the newest entries first.
func (d *DB) AuditLog(limit int) ([]AuditEntry, error) {
	rows, err := d.db.Query(`SELECT ts, actor, os_user, event, agent_id, detail FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ts int64
		if err := rows.Scan(&ts, &e.Actor, &e.OSUser, &e.Event, &e.AgentID, &e.Detail); err != nil {
			return nil, err
		}
		e.Time = time.Unix(ts, 0).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// Agent is one Wazuh agent as this adapter knows it.
type Agent struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	IP            string    `json:"ip"`
	OS            string    `json:"os,omitempty"`
	Version       string    `json:"version,omitempty"`
	APIStatus     string    `json:"api_status,omitempty"`
	LastKeepAlive time.Time `json:"last_keepalive,omitempty"`
	LastEvent     time.Time `json:"last_event,omitempty"`
	FirstSeen     time.Time `json:"first_seen"`
	ApprovedName  string    `json:"approved_name,omitempty"` // the agent name the approval is bound to
	DeviceMAC     string    `json:"device_mac,omitempty"`
	ApprovedBy    string    `json:"approved_by,omitempty"`
	ApprovedAt    time.Time `json:"approved_at,omitempty"`
	Note          string    `json:"note,omitempty"`
	RevokedAt     time.Time `json:"revoked_at,omitempty"`
	RevokeReason  string    `json:"revoke_reason,omitempty"`
}

// Approved reports whether the agent may have its events stored.
func (a *Agent) Approved() bool {
	return !a.ApprovedAt.IsZero() && a.RevokedAt.IsZero() && a.DeviceMAC != ""
}

func ts(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func fromUnix(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(n, 0).UTC()
}

const agentCols = `agent_id, name, ip, os, version, api_status, last_keepalive, last_event, first_seen, approved_name, device_mac,
	approved_by, approved_at, note, revoked_at, revoke_reason`

func scanAgent(sc interface{ Scan(...any) error }) (*Agent, error) {
	var a Agent
	var ka, le, fs, ap, rv int64
	if err := sc.Scan(&a.ID, &a.Name, &a.IP, &a.OS, &a.Version, &a.APIStatus, &ka, &le, &fs, &a.ApprovedName, &a.DeviceMAC,
		&a.ApprovedBy, &ap, &a.Note, &rv, &a.RevokeReason); err != nil {
		return nil, err
	}
	a.LastKeepAlive, a.LastEvent, a.FirstSeen, a.ApprovedAt, a.RevokedAt = fromUnix(ka), fromUnix(le), fromUnix(fs), fromUnix(ap), fromUnix(rv)
	return &a, nil
}

// ErrNoAgent means the agent has never been seen.
var ErrNoAgent = errors.New("no such agent")

// Agent returns one agent.
func (d *DB) Agent(id string) (*Agent, error) {
	a, err := scanAgent(d.db.QueryRow(`SELECT `+agentCols+` FROM agents WHERE agent_id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoAgent
	}
	return a, err
}

// Agents lists all agents.
func (d *DB) Agents() ([]Agent, error) {
	rows, err := d.db.Query(`SELECT ` + agentCols + ` FROM agents ORDER BY agent_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// Seen records an agent's name and address from an alert or the manager API.
// A new agent starts unapproved; nothing here ever approves one. It returns
// whether the agent is new.
func (d *DB) Seen(now time.Time, id, name, ip string) (isNew bool, err error) {
	res, err := d.db.Exec(`INSERT OR IGNORE INTO agents (agent_id, name, ip, first_seen) VALUES (?, ?, ?, ?)`, id, name, ip, now.Unix())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		_, err = d.db.Exec(`UPDATE agents SET name = CASE WHEN ? != '' THEN ? ELSE name END, ip = CASE WHEN ? != '' THEN ? ELSE ip END WHERE agent_id = ?`,
			name, name, ip, ip, id)
	}
	return n > 0, err
}

// APIInfo is what the manager API reports about an agent.
type APIInfo struct {
	ID, Name, IP, OS, Version, Status string
	LastKeepAlive                     time.Time
}

// SetAPI stores the manager API's view of an agent.
func (d *DB) SetAPI(now time.Time, a APIInfo) (isNew bool, err error) {
	isNew, err = d.Seen(now, a.ID, a.Name, a.IP)
	if err != nil {
		return
	}
	_, err = d.db.Exec(`UPDATE agents SET os = ?, version = ?, api_status = ?, last_keepalive = ? WHERE agent_id = ?`,
		a.OS, a.Version, a.Status, ts(a.LastKeepAlive), a.ID)
	return
}

func (d *DB) touchEvent(id string, t time.Time) error {
	_, err := d.db.Exec(`UPDATE agents SET last_event = MAX(last_event, ?) WHERE agent_id = ?`, t.Unix(), id)
	return err
}

func (d *DB) approve(id, name, mac, by, note string, now time.Time) error {
	_, err := d.db.Exec(`UPDATE agents SET approved_name = ?, device_mac = ?, approved_by = ?, approved_at = ?, note = ?, revoked_at = 0, revoke_reason = '' WHERE agent_id = ?`,
		name, mac, by, now.Unix(), note, id)
	return err
}

func (d *DB) revoke(id, reason string, now time.Time) error {
	_, err := d.db.Exec(`UPDATE agents SET revoked_at = ?, revoke_reason = ? WHERE agent_id = ?`, now.Unix(), reason, id)
	return err
}

// Count adds to a named counter (dropped, filtered and similar).
func (d *DB) Count(name string) error {
	_, err := d.db.Exec(`INSERT INTO counters (name, n) VALUES (?, 1) ON CONFLICT(name) DO UPDATE SET n = n + 1`, name)
	return err
}

// Counters returns all counters.
func (d *DB) Counters() (map[string]int, error) {
	rows, err := d.db.Query(`SELECT name, n FROM counters`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// GetKV and SetKV keep small bits of state such as file offsets.
func (d *DB) GetKV(k string) string {
	var v string
	_ = d.db.QueryRow(`SELECT v FROM kv WHERE k = ?`, k).Scan(&v)
	return v
}

// SetKV stores a value.
func (d *DB) SetKV(k, v string) error {
	_, err := d.db.Exec(`INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, k, v)
	return err
}

// Event is a stored endpoint event.
type Event struct {
	ID          int64     `json:"id"`
	AlertID     string    `json:"alert_id"`
	Time        time.Time `json:"time"`
	AgentID     string    `json:"agent_id"`
	RuleID      string    `json:"rule_id"`
	Level       int       `json:"level"`
	Description string    `json:"description"`
	Groups      []string  `json:"groups"`
	Path        string    `json:"path,omitempty"`
	FIMEvent    string    `json:"fim_event,omitempty"`
	SHA256      string    `json:"sha256,omitempty"`
	Size        int64     `json:"size,omitempty"`
	Source      string    `json:"source"`
}

// AddEvent stores an alert once; it reports false for a duplicate.
func (d *DB) AddEvent(a *Alert, now time.Time, source string) (bool, error) {
	res, err := d.db.Exec(`INSERT OR IGNORE INTO events (alert_id, ts, agent_id, rule_id, level, description, groups, path, fim_event, sha256, size, received, source)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.Time.Unix(), a.AgentID, a.RuleID, a.Level, a.Description, strings.Join(a.Groups, ","), a.Path, a.FIMEvent, a.SHA256, a.Size, now.Unix(), source)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// Events returns stored events newest first, optionally for one agent.
func (d *DB) Events(agentID string, limit int) ([]Event, error) {
	q, args := `SELECT id, alert_id, ts, agent_id, rule_id, level, description, groups, path, fim_event, sha256, size, source FROM events`, []any{}
	if agentID != "" {
		q += ` WHERE agent_id = ?`
		args = append(args, agentID)
	}
	rows, err := d.db.Query(q+` ORDER BY ts DESC, id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var t int64
		var g string
		if err := rows.Scan(&e.ID, &e.AlertID, &t, &e.AgentID, &e.RuleID, &e.Level, &e.Description, &g, &e.Path, &e.FIMEvent, &e.SHA256, &e.Size, &e.Source); err != nil {
			return nil, err
		}
		e.Time = time.Unix(t, 0).UTC()
		if g != "" {
			e.Groups = strings.Split(g, ",")
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Prune deletes events older than the retention period.
func (d *DB) Prune(now time.Time, days int) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM events WHERE ts < ?`, now.AddDate(0, 0, -days).Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
