package api

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/ids"
	"github.com/jahin-7/netshield/internal/sqlitedb"
)

// Alert times are stored in milliseconds; only the last day's alerts may be counted.
func TestOverviewCountsOnlyTheLastDaysAlerts(t *testing.T) {
	b, _ := hardeningBackend(t)
	p := filepath.Join(b.StateDir, "ids", "ids.db")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := ids.OpenDB(p)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	db, err := sqlitedb.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	for i, at := range []time.Time{now.Add(-2 * time.Hour), now.Add(-72 * time.Hour)} {
		ms := at.UnixMilli()
		if _, err := db.Exec(`INSERT INTO ids_events (schema, ts, last_ts, src_ip, src_port, dst_ip, dst_port, proto, flow_id,
			sid, gid, rev, signature, category, severity, level, action, direction)
			VALUES (1, ?, ?, '10.0.0.2', 1000, '10.0.0.9', 53, 'UDP', ?, 1, 1, 1, 'test', 'test', 3, 'low', 'allowed', 'to_server')`,
			ms, ms, i+1); err != nil {
			t.Fatal(err)
		}
	}
	o := b.Overview(context.Background())
	if o.Alerts["total"] != 1 {
		t.Fatalf("only the alert from the last day may be counted, got %v", o.Alerts)
	}
}
