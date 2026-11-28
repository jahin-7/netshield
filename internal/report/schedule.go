package report

import "time"

// RunHour is the local hour at which a finished period's report is built.
const RunHour = 7

// Scheduled lists the templates that are built automatically. Incident
// reports are always on demand.
var Scheduled = []Kind{DailyOps, WeeklyNetwork, WeeklySec, MonthlyOwner}

func dayStart(t time.Time) time.Time {
	y, m, d := t.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, t.Location())
}

// boundary returns the latest period start at or before t and the start of
// the period before it.
func boundary(k Kind, t time.Time) (cur, prev time.Time) {
	switch k {
	case WeeklyNetwork, WeeklySec:
		d := dayStart(t)
		back := (int(d.Weekday()) + 6) % 7 // days since Monday
		cur = d.AddDate(0, 0, -back)
		return cur, cur.AddDate(0, 0, -7)
	case MonthlyOwner:
		y, m, _ := t.Date()
		cur = time.Date(y, m, 1, 0, 0, 0, 0, t.Location())
		return cur, cur.AddDate(0, -1, 0)
	}
	cur = dayStart(t)
	return cur, cur.AddDate(0, 0, -1)
}

// DueWindow returns the most recent finished period of a scheduled template
// whose build time (RunHour on its first day after the period) has passed.
// Only that one period is returned, so a machine that was off for a week
// builds one catch-up report, not seven.
func DueWindow(k Kind, now time.Time, loc *time.Location) (from, to time.Time, ok bool) {
	scheduled := false
	for _, s := range Scheduled {
		scheduled = scheduled || s == k
	}
	if !scheduled {
		return from, to, false
	}
	t := now.In(loc)
	cur, prev := boundary(k, t)
	if t.Before(cur.Add(RunHour * time.Hour)) {
		cur, prev = boundary(k, cur.Add(-time.Second))
	}
	return prev.UTC(), cur.UTC(), true
}
