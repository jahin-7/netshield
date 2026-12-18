package main

import (
	"os"
	"strings"
	"testing"
)

func TestRunVersion(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if code := run([]string{"-version"}, f); code != 0 {
		t.Fatalf("exit code %d, want 0", code)
	}
}

func TestRunBadFlag(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if code := run([]string{"-nope"}, f); code != 2 {
		t.Fatalf("exit code %d, want 2", code)
	}
}

func TestServeRejectsFlagsAfterTheCommand(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// A trailing --listen would otherwise be ignored and the default address used.
	if code := run([]string{"-state-dir", t.TempDir(), "serve", "--listen", "0.0.0.0:1"}, f); code != 2 {
		t.Fatalf("exit code %d, want 2", code)
	}
}

func TestLoopbackOnly(t *testing.T) {
	for addr, ok := range map[string]bool{"127.0.0.1:8480": true, "[::1]:8480": true, "localhost:1": true, "0.0.0.0:8480": false, "10.99.1.1:8480": false, ":8480": false, "[::]:8480": false, "192.168.1.5:80": false} {
		if got := loopbackOnly(addr) == nil; got != ok {
			t.Errorf("%s: allowed=%v, want %v", addr, got, ok)
		}
	}
}

func TestReportsDueBuildsOnceThenNothing(t *testing.T) {
	dir := t.TempDir()
	run1 := func() string {
		out, err := os.CreateTemp(dir, "out")
		if err != nil {
			t.Fatal(err)
		}
		defer out.Close()
		if code := run([]string{"--state-dir", dir, "reports-due"}, out); code != 0 {
			t.Fatalf("exit %d", code)
		}
		b, _ := os.ReadFile(out.Name())
		return string(b)
	}
	if first := run1(); strings.Count(first, "built") != 4 {
		t.Fatalf("first run: %q", first)
	}
	if second := run1(); !strings.Contains(second, "no reports due") {
		t.Fatalf("second run: %q", second)
	}
}

// config-check runs as root from the upgrade script, so it must not create anything in the state directory
// (a root-owned database there would stop the service), and it must fail on an invalid file.
func TestConfigCheckTouchesNothingAndFailsOnABadFile(t *testing.T) {
	dir := t.TempDir()
	state := dir + "/never-created"
	bad := dir + "/notify.json"
	if err := os.WriteFile(bad, []byte(`{"version":1,"enabled":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := os.CreateTemp(dir, "out")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if code := run([]string{"--state-dir", state, "--config", dir + "/none.json", "--notify", dir + "/none2.json", "config-check"}, out); code != 0 {
		t.Fatalf("missing files are not an error: exit %d", code)
	}
	if code := run([]string{"--state-dir", state, "--config", dir + "/none.json", "--notify", bad, "config-check"}, out); code != 1 {
		t.Fatalf("an invalid file must exit 1, got %d", code)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatal("config-check created the state directory")
	}
}
