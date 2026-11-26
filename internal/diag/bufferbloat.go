package diag

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jahin-7/netshield/internal/execx"
)

// BloatConfig describes one latency-under-load test.
type BloatConfig struct {
	Server      string        // iperf3 server that generates the load
	Target      string        // ping target during the test (defaults to Server)
	Duration    time.Duration // length of each direction
	Scheduler   string        // label recorded with the result
	MinInterval time.Duration // refuse to run again sooner than this
	StateDir    string
	Acknowledge bool // the caller accepted that the test uses all bandwidth
}

func lastBloatPath(stateDir string) string { return filepath.Join(diagDir(stateDir), "last-bloat-run") }

// checkAllowed enforces the acknowledgement and the rate limit.
func (c BloatConfig) checkAllowed(now time.Time) error {
	if !c.Acknowledge {
		return errors.New("this test saturates the connection for about twice the duration and disrupts calls and games; pass --yes to run it")
	}
	if c.Duration < 4*time.Second || c.Duration > 60*time.Second {
		return errors.New("duration must be between 4s and 60s")
	}
	data, err := os.ReadFile(lastBloatPath(c.StateDir))
	if err != nil {
		return nil
	}
	last, err := time.Parse(time.RFC3339, string(data))
	if err == nil && now.Sub(last) < c.MinInterval {
		return fmt.Errorf("a bufferbloat test ran %s ago; the minimum interval is %s", now.Sub(last).Round(time.Second), c.MinInterval)
	}
	return nil
}

func iperfMbit(out string) (float64, error) {
	var j struct {
		End struct {
			SumReceived struct {
				BitsPerSecond float64 `json:"bits_per_second"`
			} `json:"sum_received"`
		} `json:"end"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(out), &j); err != nil {
		return 0, fmt.Errorf("parse iperf3 output: %w", err)
	}
	if j.Error != "" {
		return 0, errors.New(j.Error)
	}
	return j.End.SumReceived.BitsPerSecond / 1e6, nil
}

// RunBufferbloat measures idle latency, then latency while uploading and
// while downloading, and records the worse of the two loaded results.
func RunBufferbloat(ctx context.Context, run execx.Runner, c BloatConfig) (*Bloat, error) {
	now := time.Now().UTC()
	if err := c.checkAllowed(now); err != nil {
		return nil, err
	}
	if c.Target == "" {
		c.Target = c.Server
	}
	if err := os.MkdirAll(diagDir(c.StateDir), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(lastBloatPath(c.StateDir), []byte(now.Format(time.RFC3339)), 0o600); err != nil {
		return nil, err
	}
	pr := &Prober{Run: run}
	idle := pr.Ping(ctx, ClassExternal, "idle", c.Target, "", pingCount, pingInterval)
	if !idle.OK {
		return nil, fmt.Errorf("target %s did not answer the idle latency test", c.Target)
	}
	secs := int(c.Duration.Seconds())
	b := &Bloat{Time: now, Server: c.Server, Scheduler: c.Scheduler, DurationS: secs,
		UnloadedAvgMS: idle.RTTAvgMS, UnloadedP95MS: idle.RTTP95MS}

	for _, reverse := range []bool{false, true} {
		mbit, loaded, err := measureLoaded(ctx, run, pr, c, secs, reverse)
		if err != nil {
			return nil, err
		}
		if reverse {
			b.DownMbit = mbit
		} else {
			b.UpMbit = mbit
		}
		if loaded.RTTAvgMS > b.LoadedAvgMS {
			b.LoadedAvgMS = loaded.RTTAvgMS
		}
		if loaded.RTTP95MS > b.LoadedP95MS {
			b.LoadedP95MS = loaded.RTTP95MS
		}
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	name := "bloat-" + now.Format("20060102T150405Z") + ".json"
	return b, os.WriteFile(filepath.Join(diagDir(c.StateDir), name), data, 0o600)
}

// measureLoaded runs one load direction while pinging. iperf3 servers stay
// "busy" for a moment after a test, so a busy answer is retried.
func measureLoaded(ctx context.Context, run execx.Runner, pr *Prober, c BloatConfig, secs int, reverse bool) (float64, Probe, error) {
	args := []string{"-c", c.Server, "-t", strconv.Itoa(secs), "-P", "4", "-J"}
	if reverse {
		args = append(args, "-R")
	}
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 || reverse {
			select {
			case <-time.After(1500 * time.Millisecond):
			case <-ctx.Done():
				return 0, Probe{}, ctx.Err()
			}
		}
		var wg sync.WaitGroup
		var loaded Probe
		var out string
		var runErr error
		wg.Add(2)
		go func() { defer wg.Done(); out, runErr = run.Run(ctx, "", "iperf3", args...) }()
		go func() {
			defer wg.Done()
			time.Sleep(time.Second) // let the load build up
			loaded = pr.Ping(ctx, ClassExternal, "loaded", c.Target, "", (secs-2)*5, pingInterval)
		}()
		wg.Wait()
		mbit, err := iperfMbit(out)
		if runErr == nil && err == nil {
			return mbit, loaded, nil
		}
		if err == nil {
			err = runErr
		}
		lastErr = fmt.Errorf("load generator: %w", err)
		if !strings.Contains(strings.ToLower(err.Error()), "busy") {
			return 0, Probe{}, lastErr
		}
	}
	return 0, Probe{}, lastErr
}

// LatestBloat returns the newest stored bufferbloat result no older than
// maxAge, or nil.
func LatestBloat(stateDir string, maxAge time.Duration) *Bloat {
	entries, err := os.ReadDir(diagDir(stateDir))
	if err != nil {
		return nil
	}
	var newest string
	for _, e := range entries {
		if len(e.Name()) > 6 && e.Name()[:6] == "bloat-" && e.Name() > newest {
			newest = e.Name()
		}
	}
	if newest == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(diagDir(stateDir), newest))
	if err != nil {
		return nil
	}
	var b Bloat
	if json.Unmarshal(data, &b) != nil || time.Since(b.Time) > maxAge {
		return nil
	}
	return &b
}

// CompareBloat describes the change between two results (before and after a
// scheduler change).
func CompareBloat(before, after *Bloat) string {
	if before == nil || after == nil || before.LoadedAvgMS <= 0 {
		return "no comparison available"
	}
	return fmt.Sprintf("loaded latency %.0f ms (%s) -> %.0f ms (%s), %.0f%% lower; throughput up %.1f -> %.1f Mbit/s, down %.1f -> %.1f Mbit/s",
		before.LoadedAvgMS, orNone(before.Scheduler), after.LoadedAvgMS, orNone(after.Scheduler),
		100*(before.LoadedAvgMS-after.LoadedAvgMS)/before.LoadedAvgMS, before.UpMbit, after.UpMbit, before.DownMbit, after.DownMbit)
}
