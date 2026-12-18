package sqlitedb

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func TestOpenCreatesAPrivateDatabaseUnderALooseUmask(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	p := filepath.Join(t.TempDir(), "x.db")
	db, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE t (a INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, p); m != 0o600 {
		t.Fatalf("new database has mode %04o, want 0600", m)
	}
}

func TestOpenTightensAnExistingDatabaseAndJournal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.db")
	os.WriteFile(p, nil, 0o644)
	os.WriteFile(p+"-journal", nil, 0o664)
	db, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if m := mode(t, p); m != 0o600 {
		t.Fatalf("database left at %04o", m)
	}
	if m := mode(t, p+"-journal"); m != 0o600 {
		t.Fatalf("journal left at %04o", m)
	}
}
