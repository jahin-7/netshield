package main

import (
	"os"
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
