package notify

import (
	"database/sql"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// DB holds the alert inbox and the delivery history.
type DB struct{ db *sql.DB }

// Delivery statuses.
const (
	Sent               = "sent"
	Failed             = "failed"
	Held               = "held" // quiet hours; a digest goes out afterwards
	HeldSent           = "held-digest-sent"
	SuppressedCooldown = "suppressed-cooldown"
	SuppressedRate     = "suppressed-rate"
	BelowThreshold     = "below-threshold"
	Disabled           = "disabled"
)

// OpenDB opens or creates the notification database.
func OpenDB(path string) (*DB, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	const schema = `
CREATE TABLE IF NOT EXISTS alerts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ref TEXT NOT NULL UNIQUE,
	key TEXT NOT NULL,
	ts INTEGER NOT NULL,
	severity TEXT NOT NULL,
	source TEXT NOT NULL,
	title TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts (ts);
CREATE TABLE IF NOT EXISTS deliveries (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	alert_id INTEGER NOT NULL REFERENCES alerts(id),
	ts INTEGER NOT NULL,
	status TEXT NOT NULL,
	attempts INTEGER NOT NULL DEFAULT 0,
	error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS deliveries_status ON deliveries (status, ts);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &DB{db: db}, nil
}

// Close releases the database.
func (d *DB) Close() error { return d.db.Close() }

// GetKV and SetKV keep small bits of state such as scan cursors.
func (d *DB) GetKV(k string) string {
	var v string
	if d.db.QueryRow(`SELECT v FROM kv WHERE k = ?`, k).Scan(&v) != nil {
		return ""
	}
	return v
}

// SetKV stores a value.
func (d *DB) SetKV(k, v string) error {
	_, err := d.db.Exec(`INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, k, v)
	return err
}

// Alert is one inbox entry.
type Alert struct {
	ID       int64  `json:"id"`
	Ref      string `json:"ref"` // unique per underlying event; a repeat is ignored
	Key      string `json:"-"`   // groups alerts for cooldown; may name a device, so it is never sent out
	TS       int64  `json:"ts"`
	Severity string `json:"severity"`
	Source   string `json:"source"`
	Title    string `json:"title"` // generic text, never network data
}

// Entry is an alert with its delivery outcome.
type Entry struct {
	Alert
	Status   string `json:"status"`
	Attempts int    `json:"attempts"`
	Error    string `json:"error,omitempty"`
	TSDeliv  int64  `json:"delivery_ts"`

	did int64 // delivery row, for updates
}

// insertAlert returns the new ID, or 0 when the ref was already recorded.
func (d *DB) insertAlert(a Alert) (int64, error) {
	res, err := d.db.Exec(`INSERT OR IGNORE INTO alerts (ref, key, ts, severity, source, title) VALUES (?, ?, ?, ?, ?, ?)`,
		a.Ref, a.Key, a.TS, a.Severity, a.Source, a.Title)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, nil
	}
	return res.LastInsertId()
}

func (d *DB) addDelivery(alertID int64, now time.Time, status string, attempts int, errText string) error {
	_, err := d.db.Exec(`INSERT INTO deliveries (alert_id, ts, status, attempts, error) VALUES (?, ?, ?, ?, ?)`, alertID, now.Unix(), status, attempts, errText)
	return err
}

// lastSentFor returns when a push for the key last succeeded, or 0.
func (d *DB) lastSentFor(key string) (int64, error) {
	var ts sql.NullInt64
	err := d.db.QueryRow(`SELECT MAX(d.ts) FROM deliveries d JOIN alerts a ON a.id = d.alert_id WHERE a.key = ? AND d.status = ?`, key, Sent).Scan(&ts)
	return ts.Int64, err
}

// sentSince counts successful pushes since t.
func (d *DB) sentSince(t time.Time) (n int, err error) {
	err = d.db.QueryRow(`SELECT COUNT(*) FROM deliveries WHERE status IN (?, ?) AND ts >= ?`, Sent, HeldSent, t.Unix()).Scan(&n)
	return
}

// Inbox returns alerts with their latest delivery outcome, newest first.
func (d *DB) Inbox(limit int) ([]Entry, error) {
	rows, err := d.db.Query(`SELECT a.id, a.ref, a.key, a.ts, a.severity, a.source, a.title, d.status, d.attempts, d.error, d.ts
		FROM alerts a JOIN deliveries d ON d.id = (SELECT MAX(id) FROM deliveries WHERE alert_id = a.id)
		ORDER BY a.id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.Ref, &e.Key, &e.TS, &e.Severity, &e.Source, &e.Title, &e.Status, &e.Attempts, &e.Error, &e.TSDeliv); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (d *DB) byStatus(status string, limit int) ([]Entry, error) {
	rows, err := d.db.Query(`SELECT a.id, a.ref, a.key, a.ts, a.severity, a.source, a.title, d.id, d.status, d.attempts, d.error, d.ts
		FROM deliveries d JOIN alerts a ON a.id = d.alert_id
		WHERE d.status = ? AND d.id = (SELECT MAX(id) FROM deliveries WHERE alert_id = a.id) ORDER BY d.id LIMIT ?`, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.Ref, &e.Key, &e.TS, &e.Severity, &e.Source, &e.Title, &e.did, &e.Status, &e.Attempts, &e.Error, &e.TSDeliv); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (d *DB) setDelivery(id int64, now time.Time, status string, attempts int, errText string) error {
	_, err := d.db.Exec(`UPDATE deliveries SET ts = ?, status = ?, attempts = ?, error = ? WHERE id = ?`, now.Unix(), status, attempts, errText, id)
	return err
}

// Counts returns deliveries by latest status.
func (d *DB) Counts() (map[string]int, error) {
	rows, err := d.db.Query(`SELECT d.status, COUNT(*) FROM alerts a JOIN deliveries d ON d.id = (SELECT MAX(id) FROM deliveries WHERE alert_id = a.id) GROUP BY d.status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var s string
		var n int
		if err := rows.Scan(&s, &n); err != nil {
			return nil, err
		}
		out[s] = n
	}
	return out, rows.Err()
}

// Prune removes alerts and deliveries older than the retention period.
func (d *DB) Prune(now time.Time, days int) error {
	cut := now.AddDate(0, 0, -days).Unix()
	if _, err := d.db.Exec(`DELETE FROM deliveries WHERE alert_id IN (SELECT id FROM alerts WHERE ts < ?)`, cut); err != nil {
		return err
	}
	_, err := d.db.Exec(`DELETE FROM alerts WHERE ts < ?`, cut)
	return err
}
