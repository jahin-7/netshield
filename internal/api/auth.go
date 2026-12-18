package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// Roles. A viewer can read every screen; only an admin can change anything.
const (
	RoleAdmin  = "admin"
	RoleViewer = "viewer"
)

// Login lockout: after maxFailures wrong attempts the account is locked.
const (
	maxFailures  = 5
	lockDuration = 15 * time.Minute
)

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9._-]{1,31}$`)

// ErrLogin is the only login failure shown to a client, so it never reveals
// whether the account exists, the password was wrong or the code was wrong.
var ErrLogin = errors.New("invalid credentials")

// ErrLocked is returned while an account is locked after repeated failures.
var ErrLocked = errors.New("account temporarily locked")

// User is one dashboard account.
type User struct {
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	LastLogin time.Time `json:"last_login,omitempty"`
	Locked    bool      `json:"locked"`
}

// Session is an authenticated browser session.
type Session struct {
	User    string
	Role    string
	CSRF    string
	Created time.Time
	Expires time.Time
	IP      string
}

// AuditEntry is one dashboard audit record.
type AuditEntry struct {
	ID     int64           `json:"id"`
	Time   time.Time       `json:"time"`
	User   string          `json:"user"`
	Role   string          `json:"role,omitempty"`
	IP     string          `json:"ip,omitempty"`
	Event  string          `json:"event"`
	Detail json.RawMessage `json:"detail,omitempty"`
}

// Auth stores accounts, sessions and the dashboard audit trail.
type Auth struct {
	db   *sql.DB
	Now  func() time.Time
	Idle time.Duration // a session unused for this long ends
	Max  time.Duration // a session ends this long after login regardless

	mu sync.Mutex // serialises login checks per process
	// dummy is verified against when the account does not exist, so a login for
	// an unknown name costs the same as a real one.
	dummy string
}

// OpenAuth opens or creates the dashboard database.
func OpenAuth(path string) (*Auth, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for _, s := range []string{
		`CREATE TABLE IF NOT EXISTS users (
			name TEXT PRIMARY KEY, role TEXT NOT NULL, pass_hash TEXT NOT NULL, totp_secret TEXT NOT NULL,
			totp_last_step INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
			failures INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL, last_login INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			id_hash TEXT PRIMARY KEY, user TEXT NOT NULL, role TEXT NOT NULL, csrf TEXT NOT NULL,
			created INTEGER NOT NULL, last_seen INTEGER NOT NULL, expires INTEGER NOT NULL, ip TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, user TEXT NOT NULL, role TEXT NOT NULL,
			ip TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS audit_ts ON audit (ts)`,
	} {
		if _, err := db.Exec(s); err != nil {
			db.Close()
			return nil, err
		}
	}
	// The audit log is a hash chain: each row carries the hash of the row before it. Rows written before the
	// chain existed have an empty hash and are verified from the first chained row on.
	for _, col := range []string{"prev", "hash"} {
		if _, err := db.Exec(`ALTER TABLE audit ADD COLUMN ` + col + ` TEXT NOT NULL DEFAULT ''`); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			db.Close()
			return nil, err
		}
	}
	d, err := HashPassword("not-a-real-account-password")
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Auth{db: db, Idle: 30 * time.Minute, Max: 12 * time.Hour, dummy: d}, nil
}

// Close closes the database.
func (a *Auth) Close() error { return a.db.Close() }

func (a *Auth) now() time.Time {
	if a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

// AddUser creates an account with a fresh TOTP secret, which is returned once
// so the owner can enrol an authenticator app.
func (a *Auth) AddUser(name, role, password string) (secret string, err error) {
	if !nameRe.MatchString(name) {
		return "", errors.New("account name must be 2-32 characters: lower-case letters, digits, '.', '_' or '-', starting with a letter")
	}
	if role != RoleAdmin && role != RoleViewer {
		return "", fmt.Errorf("role must be %s or %s", RoleAdmin, RoleViewer)
	}
	if err := CheckPassword(name, password); err != nil {
		return "", err
	}
	h, err := HashPassword(password)
	if err != nil {
		return "", err
	}
	secret, err = NewTOTPSecret()
	if err != nil {
		return "", err
	}
	_, err = a.db.Exec(`INSERT INTO users (name, role, pass_hash, totp_secret, created_at) VALUES (?, ?, ?, ?, ?)`,
		name, role, h, secret, a.now().Unix())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return "", fmt.Errorf("account %q already exists", name)
		}
		return "", err
	}
	return secret, nil
}

// SetPassword replaces an account's password and ends all its sessions.
func (a *Auth) SetPassword(name, password string) error {
	if err := CheckPassword(name, password); err != nil {
		return err
	}
	h, err := HashPassword(password)
	if err != nil {
		return err
	}
	res, err := a.db.Exec(`UPDATE users SET pass_hash = ?, failures = 0, locked_until = 0 WHERE name = ?`, h, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("no account %q", name)
	}
	_, err = a.db.Exec(`DELETE FROM sessions WHERE user = ?`, name)
	return err
}

// ResetTOTP issues a new secret (for a lost phone) and ends all sessions.
func (a *Auth) ResetTOTP(name string) (string, error) {
	s, err := NewTOTPSecret()
	if err != nil {
		return "", err
	}
	res, err := a.db.Exec(`UPDATE users SET totp_secret = ?, totp_last_step = 0 WHERE name = ?`, s, name)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", fmt.Errorf("no account %q", name)
	}
	_, err = a.db.Exec(`DELETE FROM sessions WHERE user = ?`, name)
	return s, err
}

// SetEnabled disables or re-enables an account; disabling ends its sessions.
func (a *Auth) SetEnabled(name string, on bool) error {
	v := 0
	if on {
		v = 1
	}
	res, err := a.db.Exec(`UPDATE users SET enabled = ? WHERE name = ?`, v, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("no account %q", name)
	}
	if !on {
		_, err = a.db.Exec(`DELETE FROM sessions WHERE user = ?`, name)
	}
	return err
}

// Users lists accounts (never secrets or hashes).
func (a *Auth) Users() ([]User, error) {
	rows, err := a.db.Query(`SELECT name, role, enabled, created_at, last_login, locked_until FROM users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := a.now().Unix()
	var out []User
	for rows.Next() {
		var u User
		var en int
		var c, l, lock int64
		if err := rows.Scan(&u.Name, &u.Role, &en, &c, &l, &lock); err != nil {
			return nil, err
		}
		u.Enabled = en == 1
		u.CreatedAt = time.Unix(c, 0).UTC()
		if l > 0 {
			u.LastLogin = time.Unix(l, 0).UTC()
		}
		u.Locked = lock > now
		out = append(out, u)
	}
	return out, rows.Err()
}

// Login verifies password and TOTP code and starts a session. It returns the
// opaque session token (only ever sent in a cookie) and the session.
func (a *Auth) Login(name, password, code, ip string) (token string, s *Session, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	var role, hash, secret string
	var last, failures, lockedUntil int64
	var enabled int
	row := a.db.QueryRow(`SELECT role, pass_hash, totp_secret, totp_last_step, enabled, failures, locked_until FROM users WHERE name = ?`, name)
	switch e := row.Scan(&role, &hash, &secret, &last, &enabled, &failures, &lockedUntil); {
	case errors.Is(e, sql.ErrNoRows):
		VerifyPassword(password, a.dummy)
		a.auditLocked(now, name, "", ip, "login-failed", map[string]string{"why": "unknown account"})
		return "", nil, ErrLogin
	case e != nil:
		return "", nil, e
	}
	if lockedUntil > now.Unix() {
		a.auditLocked(now, name, role, ip, "login-refused", map[string]string{"why": "locked"})
		return "", nil, ErrLocked
	}
	passOK := VerifyPassword(password, hash)
	step, codeOK := VerifyTOTP(secret, code, now, last)
	if enabled != 1 || !passOK || !codeOK {
		failures++
		lock := int64(0)
		if failures >= maxFailures {
			lock = now.Add(lockDuration).Unix()
			failures = 0
		}
		a.db.Exec(`UPDATE users SET failures = ?, locked_until = ? WHERE name = ?`, failures, lock, name)
		why := "wrong password"
		switch {
		case enabled != 1:
			why = "account disabled"
		case passOK:
			why = "wrong or reused code"
		}
		a.auditLocked(now, name, role, ip, "login-failed", map[string]string{"why": why})
		if lock != 0 {
			a.auditLocked(now, name, role, ip, "account-locked", map[string]any{"minutes": int(lockDuration.Minutes())})
		}
		return "", nil, ErrLogin
	}
	if _, err := a.db.Exec(`UPDATE users SET totp_last_step = ?, failures = 0, locked_until = 0, last_login = ? WHERE name = ?`, step, now.Unix(), name); err != nil {
		return "", nil, err
	}
	tok, err := randomToken(32)
	if err != nil {
		return "", nil, err
	}
	csrf, err := randomToken(24)
	if err != nil {
		return "", nil, err
	}
	s = &Session{User: name, Role: role, CSRF: csrf, Created: now, Expires: now.Add(a.Max), IP: ip}
	if _, err := a.db.Exec(`INSERT INTO sessions (id_hash, user, role, csrf, created, last_seen, expires, ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		hashToken(tok), name, role, csrf, now.Unix(), now.Unix(), s.Expires.Unix(), ip); err != nil {
		return "", nil, err
	}
	a.auditLocked(now, name, role, ip, "login", nil)
	return tok, s, nil
}

// Session resolves a token to a live session and slides its idle timeout. The
// role is read from the account each time, so a demotion or disabling takes
// effect on the next request.
func (a *Auth) Session(token string) (*Session, error) {
	if len(token) < 20 || len(token) > 200 {
		return nil, ErrLogin
	}
	now := a.now()
	var s Session
	var created, lastSeen, expires int64
	var role string
	var enabled int
	err := a.db.QueryRow(`SELECT s.user, u.role, u.enabled, s.csrf, s.created, s.last_seen, s.expires, s.ip
		FROM sessions s JOIN users u ON u.name = s.user WHERE s.id_hash = ?`, hashToken(token)).
		Scan(&s.User, &role, &enabled, &s.CSRF, &created, &lastSeen, &expires, &s.IP)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrLogin
	}
	if err != nil {
		return nil, err
	}
	if enabled != 1 || now.Unix() >= expires || now.Sub(time.Unix(lastSeen, 0)) > a.Idle {
		a.db.Exec(`DELETE FROM sessions WHERE id_hash = ?`, hashToken(token))
		return nil, ErrLogin
	}
	a.db.Exec(`UPDATE sessions SET last_seen = ? WHERE id_hash = ?`, now.Unix(), hashToken(token))
	s.Role = role
	s.Created = time.Unix(created, 0).UTC()
	s.Expires = time.Unix(expires, 0).UTC()
	return &s, nil
}

// Logout ends a session.
func (a *Auth) Logout(token string) error {
	_, err := a.db.Exec(`DELETE FROM sessions WHERE id_hash = ?`, hashToken(token))
	return err
}

// PruneSessions removes expired sessions.
func (a *Auth) PruneSessions() error {
	now := a.now()
	_, err := a.db.Exec(`DELETE FROM sessions WHERE expires <= ? OR last_seen < ?`, now.Unix(), now.Add(-a.Idle).Unix())
	return err
}

// Audit records an event.
func (a *Auth) Audit(user, role, ip, event string, detail any) error {
	return a.auditLocked(a.now(), user, role, ip, event, detail)
}

func (a *Auth) auditLocked(now time.Time, user, role, ip, event string, detail any) error {
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	if detail == nil {
		b = []byte("{}")
	}
	ctx := context.Background()
	// BEGIN IMMEDIATE takes the write lock before the previous hash is read, so two processes (the daemon and
	// the user command) cannot both chain onto the same row.
	conn, err := a.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	var prev string
	if err := conn.QueryRowContext(ctx, `SELECT hash FROM audit ORDER BY id DESC LIMIT 1`).Scan(&prev); err != nil && !errors.Is(err, sql.ErrNoRows) {
		conn.ExecContext(ctx, `ROLLBACK`)
		return err
	}
	h := auditHash(prev, now.Unix(), user, role, ip, event, string(b))
	if _, err := conn.ExecContext(ctx, `INSERT INTO audit (ts, user, role, ip, event, detail, prev, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		now.Unix(), user, role, ip, event, string(b), prev, h); err != nil {
		conn.ExecContext(ctx, `ROLLBACK`)
		return err
	}
	_, err = conn.ExecContext(ctx, `COMMIT`)
	return err
}

func auditHash(prev string, ts int64, user, role, ip, event, detail string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x1f%d\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s", prev, ts, user, role, ip, event, detail)))
	return hex.EncodeToString(sum[:])
}

// AuditVerify walks the log from the oldest chained row. It returns the number of chained rows checked, the
// hash of the newest row (keep it somewhere the database cannot reach, such as the backup report, to also
// catch rows cut from the end) and an error naming the first row that does not fit: an edited row, a deleted
// row or an inserted one. Rows written before the chain existed are skipped.
func (a *Auth) AuditVerify() (checked int, head string, err error) {
	rows, err := a.db.Query(`SELECT id, ts, user, role, ip, event, detail, prev, hash FROM audit ORDER BY id`)
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()
	chained := false
	for rows.Next() {
		var id, ts int64
		var user, role, ip, event, detail, prev, hash string
		if err := rows.Scan(&id, &ts, &user, &role, &ip, &event, &detail, &prev, &hash); err != nil {
			return checked, head, err
		}
		if hash == "" {
			if chained {
				return checked, head, fmt.Errorf("audit row %d has no hash after chained rows: the log was tampered with", id)
			}
			continue
		}
		if chained && prev != head {
			return checked, head, fmt.Errorf("audit row %d does not follow the row before it: a row was deleted or inserted", id)
		}
		if !chained && prev != "" {
			return checked, head, fmt.Errorf("audit row %d is the first chained row but names a predecessor: rows before it were deleted", id)
		}
		if want := auditHash(prev, ts, user, role, ip, event, detail); want != hash {
			return checked, head, fmt.Errorf("audit row %d was edited: its contents do not match its hash", id)
		}
		chained, head = true, hash
		checked++
	}
	return checked, head, rows.Err()
}

// AuditLog returns the newest entries first.
func (a *Auth) AuditLog(limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := a.db.Query(`SELECT id, ts, user, role, ip, event, detail FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ts int64
		var d string
		if err := rows.Scan(&e.ID, &ts, &e.User, &e.Role, &e.IP, &e.Event, &d); err != nil {
			return nil, err
		}
		e.Time = time.Unix(ts, 0).UTC()
		e.Detail = json.RawMessage(d)
		out = append(out, e)
	}
	return out, rows.Err()
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func equalToken(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
