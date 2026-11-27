package response

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// Action kinds.
const (
	KindIP         = "ip"         // block a remote address or network
	KindQuarantine = "quarantine" // cut one LAN device off
	KindDomain     = "domain"     // DNS deny rule, enforced by the DNS filter
)

// Action statuses. Only "active" means something is being enforced.
const (
	StatusPending  = "pending"
	StatusActive   = "active"
	StatusRejected = "rejected"
	StatusLifted   = "lifted"
	StatusExpired  = "expired"
	StatusFailed   = "failed"
)

// Action is one administrator-approved (or proposed) response.
type Action struct {
	ID          int64     `json:"id"`
	Kind        string    `json:"kind"`
	Target      string    `json:"target"` // network, device address or domain
	MAC         string    `json:"mac,omitempty"`
	IP          string    `json:"ip,omitempty"` // quarantine: current address of the device
	Status      string    `json:"status"`
	Reason      string    `json:"reason"`
	SourceAlert int64     `json:"source_alert,omitempty"`
	TTLSeconds  int       `json:"ttl_seconds"`
	RequestedBy string    `json:"requested_by"`
	ApprovedBy  string    `json:"approved_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	ApprovedAt  time.Time `json:"approved_at,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	EndedAt     time.Time `json:"ended_at,omitempty"`
	EndReason   string    `json:"end_reason,omitempty"`
	Error       string    `json:"error,omitempty"`
	AuditID     int64     `json:"audit_id"`
	DNSRule     int64     `json:"dns_rule,omitempty"`
	// Warnings are advice for the administrator, shown once and not stored.
	Warnings []string `json:"-"`
}

// DB stores actions and the audit trail.
type DB struct {
	db *sql.DB
	// OSUser is the operating-system account running the command, recorded
	// in every audit entry next to the claimed actor.
	OSUser string
}

// OpenDB opens or creates the response database.
func OpenDB(path string) (*DB, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	const schema = `
CREATE TABLE IF NOT EXISTS actions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL, target TEXT NOT NULL,
	mac TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL, reason TEXT NOT NULL,
	source_alert INTEGER NOT NULL DEFAULT 0, ttl_seconds INTEGER NOT NULL,
	requested_by TEXT NOT NULL, approved_by TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL, approved_at INTEGER NOT NULL DEFAULT 0,
	expires_at INTEGER NOT NULL DEFAULT 0, ended_at INTEGER NOT NULL DEFAULT 0,
	end_reason TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '',
	audit_id INTEGER NOT NULL DEFAULT 0, dns_rule INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS actions_status ON actions(status);
CREATE TABLE IF NOT EXISTS audit (
	id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
	event TEXT NOT NULL, action_id INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL,
	os_user TEXT NOT NULL DEFAULT ''
);`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	// Databases created before os_user existed: add the column, ignore "duplicate".
	_, _ = db.Exec(`ALTER TABLE audit ADD COLUMN os_user TEXT NOT NULL DEFAULT ''`)
	return &DB{db: db}, nil
}

// Close releases the database.
func (d *DB) Close() error { return d.db.Close() }

// Audit records an event and returns its id.
func (d *DB) Audit(now time.Time, actor, event string, actionID int64, detail any) (int64, error) {
	b, err := json.Marshal(detail)
	if err != nil {
		return 0, err
	}
	res, err := d.db.Exec(`INSERT INTO audit (ts, actor, event, action_id, detail, os_user) VALUES (?, ?, ?, ?, ?, ?)`,
		now.Unix(), actor, event, actionID, string(b), d.OSUser)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// AuditEntry is one audit record.
type AuditEntry struct {
	ID       int64     `json:"id"`
	Time     time.Time `json:"time"`
	Actor    string    `json:"actor"`
	OSUser   string    `json:"os_user,omitempty"`
	Event    string    `json:"event"`
	ActionID int64     `json:"action_id,omitempty"`
	Detail   string    `json:"detail"`
}

// AuditLog returns the newest entries first; actionID 0 means all actions.
func (d *DB) AuditLog(limit int, actionID int64) ([]AuditEntry, error) {
	q, args := `SELECT id, ts, actor, event, action_id, detail, os_user FROM audit`, []any{}
	if actionID != 0 {
		q += ` WHERE action_id = ?`
		args = append(args, actionID)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	rows, err := d.db.Query(q, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ts int64
		if err := rows.Scan(&e.ID, &ts, &e.Actor, &e.Event, &e.ActionID, &e.Detail, &e.OSUser); err != nil {
			return nil, err
		}
		e.Time = time.Unix(ts, 0).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

const actionCols = `id, kind, target, mac, ip, status, reason, source_alert, ttl_seconds, requested_by, approved_by,
	created_at, approved_at, expires_at, ended_at, end_reason, error, audit_id, dns_rule`

func scanAction(sc interface{ Scan(...any) error }) (*Action, error) {
	var a Action
	var created, approved, expires, ended int64
	if err := sc.Scan(&a.ID, &a.Kind, &a.Target, &a.MAC, &a.IP, &a.Status, &a.Reason, &a.SourceAlert, &a.TTLSeconds,
		&a.RequestedBy, &a.ApprovedBy, &created, &approved, &expires, &ended, &a.EndReason, &a.Error, &a.AuditID, &a.DNSRule); err != nil {
		return nil, err
	}
	a.CreatedAt = time.Unix(created, 0).UTC()
	if approved > 0 {
		a.ApprovedAt = time.Unix(approved, 0).UTC()
	}
	if expires > 0 {
		a.ExpiresAt = time.Unix(expires, 0).UTC()
	}
	if ended > 0 {
		a.EndedAt = time.Unix(ended, 0).UTC()
	}
	return &a, nil
}

// ErrNotFound means no action has that id.
var ErrNotFound = errors.New("no such action")

// Get returns one action.
func (d *DB) Get(id int64) (*Action, error) {
	a, err := scanAction(d.db.QueryRow(`SELECT `+actionCols+` FROM actions WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

// List returns actions with the given statuses (all when none), newest first.
func (d *DB) List(limit int, statuses ...string) ([]Action, error) {
	q, args := `SELECT `+actionCols+` FROM actions`, []any{}
	if len(statuses) > 0 {
		q += ` WHERE status IN (` + strings.TrimSuffix(strings.Repeat("?,", len(statuses)), ",") + `)`
		for _, s := range statuses {
			args = append(args, s)
		}
	}
	q += ` ORDER BY id DESC LIMIT ?`
	rows, err := d.db.Query(q, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Action
	for rows.Next() {
		a, err := scanAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// Active returns enforced actions in creation order.
func (d *DB) Active() ([]Action, error) {
	list, err := d.List(1<<30, StatusActive)
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	return list, err
}

// CountOpen counts active and pending actions.
func (d *DB) CountOpen() (n int, err error) {
	err = d.db.QueryRow(`SELECT COUNT(*) FROM actions WHERE status IN ('active','pending')`).Scan(&n)
	return
}

func (d *DB) insert(a *Action) error {
	res, err := d.db.Exec(`INSERT INTO actions (kind, target, mac, ip, status, reason, source_alert, ttl_seconds, requested_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.Kind, a.Target, a.MAC, a.IP, a.Status, a.Reason, a.SourceAlert, a.TTLSeconds, a.RequestedBy, a.CreatedAt.Unix())
	if err != nil {
		return err
	}
	a.ID, _ = res.LastInsertId()
	return nil
}

func (d *DB) setStatus(id int64, status string, now time.Time, endReason, errText string) error {
	var ended int64
	if status != StatusActive && status != StatusPending {
		ended = now.Unix()
	}
	_, err := d.db.Exec(`UPDATE actions SET status = ?, ended_at = ?, end_reason = ?, error = ? WHERE id = ?`,
		status, ended, endReason, errText, id)
	return err
}

func (d *DB) activate(a *Action) error {
	_, err := d.db.Exec(`UPDATE actions SET status = 'active', approved_by = ?, approved_at = ?, expires_at = ?, ended_at = 0,
		end_reason = '', error = '', mac = ?, ip = ?, dns_rule = ? WHERE id = ?`,
		a.ApprovedBy, a.ApprovedAt.Unix(), a.ExpiresAt.Unix(), a.MAC, a.IP, a.DNSRule, a.ID)
	return err
}

func (d *DB) setAudit(id, auditID int64) error {
	_, err := d.db.Exec(`UPDATE actions SET audit_id = ? WHERE id = ?`, auditID, id)
	return err
}

func (d *DB) setIP(id int64, ip string) error {
	_, err := d.db.Exec(`UPDATE actions SET ip = ? WHERE id = ?`, ip, id)
	return err
}

func (a *Action) String() string {
	return fmt.Sprintf("#%d %s %s (%s)", a.ID, a.Kind, a.Target, a.Status)
}
