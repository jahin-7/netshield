// Package sqlitedb opens NetShield's SQLite databases with private file permissions.
//
// SQLite creates a database with the process umask. The services run with UMask=0077, but a command
// run by hand (for example "netshieldd user add" through sudo -u) gets the login umask, usually 0022,
// and would leave a database every local user can read. Open creates the file as 0600 and tightens an
// existing one, so the permissions are right however the database was first created.
package sqlitedb

import (
	"database/sql"
	"errors"
	"io/fs"
	"os"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// Open creates path as a private file if it is missing, removes group and other access from it and
// from any journal left beside it, and opens it with a five-second busy timeout.
func Open(path string) (*sql.DB, error) {
	if err := Private(path); err != nil {
		return nil, err
	}
	return sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
}

// Private creates path as an empty 0600 file if it does not exist and clears group and other
// permission bits on it and on its rollback journal.
func Private(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	for _, p := range []string{path, path + "-journal"} {
		st, err := os.Stat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if m := st.Mode().Perm(); m&0o077 != 0 {
			if err := os.Chmod(p, m&^0o077); err != nil {
				return err
			}
		}
	}
	return nil
}
