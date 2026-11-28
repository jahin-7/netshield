package report

import (
	"testing"
	"time"
)

func TestDueWindow(t *testing.T) {
	loc := dhaka(t)
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	cases := []struct {
		kind     Kind
		now      string
		from, to string
	}{
		{DailyOps, "2026-11-28 06:59", "2026-11-26 00:00", "2026-11-27 00:00"},
		{DailyOps, "2026-11-28 07:00", "2026-11-27 00:00", "2026-11-28 00:00"},
		{WeeklySec, "2026-11-30 07:00", "2026-11-23 00:00", "2026-11-30 00:00"}, // Monday
		{WeeklySec, "2026-12-02 12:00", "2026-11-23 00:00", "2026-11-30 00:00"}, // catch-up: one week only
		{WeeklySec, "2026-11-30 06:00", "2026-11-16 00:00", "2026-11-23 00:00"},
		{MonthlyOwner, "2026-12-01 07:30", "2026-11-01 00:00", "2026-12-01 00:00"},
		{MonthlyOwner, "2026-12-01 01:00", "2026-10-01 00:00", "2026-11-01 00:00"},
	}
	for _, c := range cases {
		from, to, ok := DueWindow(c.kind, at(c.now), loc)
		if !ok || !from.Equal(at(c.from)) || !to.Equal(at(c.to)) {
			t.Errorf("%s at %s: got %v..%v", c.kind, c.now, from.In(loc), to.In(loc))
		}
	}
	if _, _, ok := DueWindow(Incident, time.Now(), loc); ok {
		t.Error("incident reports must not be scheduled")
	}
}
