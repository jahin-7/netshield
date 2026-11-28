package report

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A full disk makes writes fail. RLIMIT_FSIZE makes them fail the same way
// without needing root: a child process is limited to small files and tries
// to store a large report.
func TestDiskFullLeavesNoPartialReport(t *testing.T) {
	if os.Getenv("NS_DISKFULL_CHILD") == "1" {
		diskFullChild()
		return
	}
	dir := t.TempDir()
	s := &Store{Dir: dir}
	small := base(t, DailyOps)
	rep, _ := Build(small)
	if err := s.Save("m-existing-1", rep); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestDiskFullLeavesNoPartialReport")
	cmd.Env = append(os.Environ(), "NS_DISKFULL_CHILD=1", "NS_DIR="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "PASS") {
		t.Fatalf("child did not run its test:\n%s", out)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.Name() != "m-existing-1.json" {
			t.Errorf("a failed save left %s behind", e.Name())
		}
	}
	if got, err := s.Get("m-existing-1"); err != nil || got.Title != rep.Title {
		t.Errorf("an existing report was damaged: %v", err)
	}
}

func diskFullChild() {
	dir := os.Getenv("NS_DIR")
	signal.Ignore(syscall.SIGXFSZ) // otherwise the kernel kills the process
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 1024, Max: 1024}); err != nil {
		println("setrlimit:", err.Error())
		os.Exit(1)
	}
	big := &Report{Schema: 1, Kind: DailyOps, Title: strings.Repeat("x", 8192), Warnings: []string{}, Coverage: []Coverage{}, Sections: []Section{}}
	err := (&Store{Dir: dir}).Save("m-big-2", big)
	if err == nil {
		println("FAIL: a save beyond the file-size limit reported success")
		os.Exit(1)
	}
	if _, serr := os.Stat(filepath.Join(dir, "m-big-2.json")); serr == nil {
		println("FAIL: a partial report file exists")
		os.Exit(1)
	}
	println("PASS")
	os.Exit(0)
}
