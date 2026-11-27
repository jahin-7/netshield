package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jahin-7/netshield/internal/execx"
)

// EngineManager starts and stops an unprivileged clamd that NetShield owns.
// Loading the full signature database takes about 1.2 GB of RAM, so the daemon
// runs on demand rather than all the time.
type EngineManager struct {
	Run         execx.Runner
	Dir         string // the scan state directory
	Binary      string
	DatabaseDir string
	MaxBytes    int64
}

func (e *EngineManager) runDir() string { return filepath.Join(e.Dir, "run") }

// Socket is the daemon's private unix socket.
func (e *EngineManager) Socket() string  { return filepath.Join(e.runDir(), "clamd.sock") }
func (e *EngineManager) pidPath() string { return filepath.Join(e.runDir(), "clamd.pid") }

// LogPath is the daemon's log file.
func (e *EngineManager) LogPath() string { return filepath.Join(e.runDir(), "clamd.log") }

// RenderConf produces the clamd configuration. No User line: the daemon runs
// as whoever started it, which is never root.
func (e *EngineManager) RenderConf() string {
	var b strings.Builder
	fmt.Fprintf(&b, "LocalSocket %s\nLocalSocketMode 600\nFixStaleSocket yes\n", e.Socket())
	fmt.Fprintf(&b, "PidFile %s\nLogFile %s\nLogTime yes\n", e.pidPath(), e.LogPath())
	fmt.Fprintf(&b, "DatabaseDirectory %s\n", e.DatabaseDir)
	fmt.Fprintf(&b, "StreamMaxLength %d\nMaxFileSize %d\nMaxScanSize %d\n", e.MaxBytes, e.MaxBytes, 4*e.MaxBytes)
	b.WriteString("MaxThreads 2\nConcurrentDatabaseReload no\nSelfCheck 0\nForeground no\n")
	return b.String()
}

// Running returns the daemon's process id when it is alive.
func (e *EngineManager) Running() (int, bool) {
	data, err := os.ReadFile(e.pidPath())
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 {
		return 0, false
	}
	return pid, syscall.Kill(pid, 0) == nil
}

// Start launches clamd. It returns once the process is up; the caller waits
// for the signature database to load by pinging.
func (e *EngineManager) Start(ctx context.Context) error {
	if _, ok := e.Running(); ok {
		return nil
	}
	if err := os.MkdirAll(e.runDir(), 0o700); err != nil {
		return err
	}
	conf := filepath.Join(e.runDir(), "clamd.conf")
	if err := os.WriteFile(conf, []byte(e.RenderConf()), 0o600); err != nil {
		return err
	}
	_ = os.Remove(e.pidPath())
	if _, err := e.Run.Run(ctx, "", e.Binary, "-c", conf); err != nil {
		return fmt.Errorf("start clamd: %w (see %s)", err, e.LogPath())
	}
	for i := 0; i < 100; i++ {
		if _, ok := e.Running(); ok {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("clamd did not start")
}

// Stop terminates the daemon.
func (e *EngineManager) Stop() error {
	pid, ok := e.Running()
	if !ok {
		return nil
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return err
	}
	for i := 0; i < 200; i++ {
		if _, ok := e.Running(); !ok {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("clamd did not stop")
}
