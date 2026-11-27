package scan

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// Verdicts.
const (
	VerdictClean      = "clean"
	VerdictInfected   = "infected"   // ClamAV signature match
	VerdictSuspicious = "suspicious" // YARA match only
	VerdictError      = "error"      // could not be scanned: never treated as clean
	VerdictRejected   = "rejected"   // refused before scanning
)

// Locations of the stored file.
const (
	LocClean      = "clean"
	LocQuarantine = "quarantine"
	LocUnscanned  = "unscanned"
	LocReleased   = "released"
	LocDeleted    = "deleted"
	LocNone       = "none" // rejected uploads keep no file
)

// Scan is the record of one uploaded file.
type Scan struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	SHA256        string    `json:"sha256"`
	Size          int64     `json:"size"`
	DetectedType  string    `json:"detected_type"`
	Executable    bool      `json:"executable"`
	NameMismatch  bool      `json:"name_mismatch"`
	Verdict       string    `json:"verdict"`
	Signature     string    `json:"signature,omitempty"`
	YaraMatches   []string  `json:"yara_matches,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	Engine        string    `json:"engine,omitempty"`
	SigVersion    string    `json:"signature_version,omitempty"`
	YaraRules     string    `json:"yara_rules_sha256,omitempty"`
	Location      string    `json:"location"`
	CreatedAt     time.Time `json:"created_at"`
	ScannedAt     time.Time `json:"scanned_at,omitempty"`
	ReleasedAt    time.Time `json:"released_at,omitempty"`
	ReleasedBy    string    `json:"released_by,omitempty"`
	ReleaseReason string    `json:"release_reason,omitempty"`
}

// DB stores scan records and the audit trail.
type DB struct {
	db     *sql.DB
	OSUser string // the account running the command, recorded in every audit entry
}

// OpenDB opens or creates the scan database.
func OpenDB(path string) (*DB, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	const schema = `
CREATE TABLE IF NOT EXISTS scans (
	id TEXT PRIMARY KEY, name TEXT NOT NULL, sha256 TEXT NOT NULL DEFAULT '', size INTEGER NOT NULL DEFAULT 0,
	detected_type TEXT NOT NULL DEFAULT '', executable INTEGER NOT NULL DEFAULT 0, name_mismatch INTEGER NOT NULL DEFAULT 0,
	verdict TEXT NOT NULL, signature TEXT NOT NULL DEFAULT '', yara_matches TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '', engine TEXT NOT NULL DEFAULT '', sig_version TEXT NOT NULL DEFAULT '',
	yara_rules TEXT NOT NULL DEFAULT '', location TEXT NOT NULL,
	created_at INTEGER NOT NULL, scanned_at INTEGER NOT NULL DEFAULT 0,
	released_at INTEGER NOT NULL DEFAULT 0, released_by TEXT NOT NULL DEFAULT '', release_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS scans_created ON scans(created_at);
CREATE INDEX IF NOT EXISTS scans_sha ON scans(sha256);
CREATE TABLE IF NOT EXISTS audit (
	id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL, os_user TEXT NOT NULL DEFAULT '',
	event TEXT NOT NULL, scan_id TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL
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
func (d *DB) Audit(now time.Time, actor, event, scanID string, detail any) error {
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(`INSERT INTO audit (ts, actor, os_user, event, scan_id, detail) VALUES (?, ?, ?, ?, ?, ?)`,
		now.Unix(), actor, d.OSUser, event, scanID, string(b))
	return err
}

// AuditEntry is one audit record.
type AuditEntry struct {
	ID     int64     `json:"id"`
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	OSUser string    `json:"os_user,omitempty"`
	Event  string    `json:"event"`
	ScanID string    `json:"scan_id,omitempty"`
	Detail string    `json:"detail"`
}

// AuditLog returns the newest entries first; an empty scanID means all.
func (d *DB) AuditLog(limit int, scanID string) ([]AuditEntry, error) {
	q, args := `SELECT id, ts, actor, os_user, event, scan_id, detail FROM audit`, []any{}
	if scanID != "" {
		q += ` WHERE scan_id = ?`
		args = append(args, scanID)
	}
	rows, err := d.db.Query(q+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ts int64
		if err := rows.Scan(&e.ID, &ts, &e.Actor, &e.OSUser, &e.Event, &e.ScanID, &e.Detail); err != nil {
			return nil, err
		}
		e.Time = time.Unix(ts, 0).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

const scanCols = `id, name, sha256, size, detected_type, executable, name_mismatch, verdict, signature, yara_matches, reason,
	engine, sig_version, yara_rules, location, created_at, scanned_at, released_at, released_by, release_reason`

func scanRow(sc interface{ Scan(...any) error }) (*Scan, error) {
	var s Scan
	var exec, mism int
	var yara string
	var created, scanned, released int64
	if err := sc.Scan(&s.ID, &s.Name, &s.SHA256, &s.Size, &s.DetectedType, &exec, &mism, &s.Verdict, &s.Signature, &yara,
		&s.Reason, &s.Engine, &s.SigVersion, &s.YaraRules, &s.Location, &created, &scanned, &released, &s.ReleasedBy, &s.ReleaseReason); err != nil {
		return nil, err
	}
	s.Executable, s.NameMismatch = exec == 1, mism == 1
	if yara != "" {
		s.YaraMatches = strings.Split(yara, ",")
	}
	s.CreatedAt = time.Unix(created, 0).UTC()
	if scanned > 0 {
		s.ScannedAt = time.Unix(scanned, 0).UTC()
	}
	if released > 0 {
		s.ReleasedAt = time.Unix(released, 0).UTC()
	}
	return &s, nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Save inserts or replaces a scan record.
func (d *DB) Save(s *Scan) error {
	_, err := d.db.Exec(`INSERT OR REPLACE INTO scans (`+scanCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		s.ID, s.Name, s.SHA256, s.Size, s.DetectedType, b2i(s.Executable), b2i(s.NameMismatch), s.Verdict, s.Signature,
		strings.Join(s.YaraMatches, ","), s.Reason, s.Engine, s.SigVersion, s.YaraRules, s.Location,
		s.CreatedAt.Unix(), unixOrZero(s.ScannedAt), unixOrZero(s.ReleasedAt), s.ReleasedBy, s.ReleaseReason)
	return err
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// ErrNotFound means no scan has that id.
var ErrNotFound = errors.New("no such scan")

// Get returns one scan.
func (d *DB) Get(id string) (*Scan, error) {
	s, err := scanRow(d.db.QueryRow(`SELECT `+scanCols+` FROM scans WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return s, err
}

// List returns scans newest first, optionally of one verdict.
func (d *DB) List(limit int, verdict string) ([]Scan, error) {
	q, args := `SELECT `+scanCols+` FROM scans`, []any{}
	if verdict != "" {
		q += ` WHERE verdict = ?`
		args = append(args, verdict)
	}
	rows, err := d.db.Query(q+` ORDER BY created_at DESC, rowid DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Scan
	for rows.Next() {
		s, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *s)
	}
	return out, rows.Err()
}

// CountSince counts uploads recorded at or after t.
func (d *DB) CountSince(t time.Time) (n int, err error) {
	err = d.db.QueryRow(`SELECT COUNT(*) FROM scans WHERE created_at >= ?`, t.Unix()).Scan(&n)
	return
}

// Counts returns the number of scans per verdict.
func (d *DB) Counts() (map[string]int, error) {
	rows, err := d.db.Query(`SELECT verdict, COUNT(*) FROM scans GROUP BY verdict`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var v string
		var n int
		if err := rows.Scan(&v, &n); err != nil {
			return nil, err
		}
		out[v] = n
	}
	return out, rows.Err()
}
