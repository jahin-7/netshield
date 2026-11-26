package diag

import (
	"context"
	"sync"
	"time"
)

const (
	pingCount    = 10
	pingInterval = 200 * time.Millisecond
	hostWindow   = 2 * time.Second
	probeTimeout = 2 * time.Second
)

// Collect runs every configured probe concurrently and returns a snapshot
// (without diagnoses). It reads and measures only; it changes nothing.
func (p *Prober) Collect(ctx context.Context, c *Config) *Snapshot {
	s := &Snapshot{Time: time.Now().UTC()}
	var mu sync.Mutex
	var wg sync.WaitGroup
	results := map[int]Probe{}
	idx := 0
	add := func(f func() Probe) {
		i := idx
		idx++
		wg.Add(1)
		go func() {
			defer wg.Done()
			pr := f()
			mu.Lock()
			results[i] = pr
			mu.Unlock()
		}()
	}
	if c.Upstream != nil {
		u := *c.Upstream
		add(func() Probe { return p.Ping(ctx, ClassUpstream, u.Name, u.Target, "", pingCount, pingInterval) })
	}
	for _, t := range c.External {
		t := t
		add(func() Probe { return p.Ping(ctx, ClassExternal, t.Name, t.Target, "", pingCount, pingInterval) })
	}
	for _, t := range c.LANDevices {
		t := t
		m := t.Medium
		if m == "" {
			m = "unknown"
		}
		add(func() Probe { return p.Ping(ctx, ClassLANDevice, t.Name, t.Target, m, pingCount, pingInterval) })
	}
	for _, r := range c.DNS.Resolvers {
		r := r
		add(func() Probe { return p.DNS(ctx, r.Name, r.Target, c.DNS.Query, r.Primary, probeTimeout) })
	}
	for _, t := range c.TCP {
		t := t
		add(func() Probe { return p.TCP(ctx, t.Name, t.Target, probeTimeout) })
	}

	var un []Unavailable
	wg.Add(1)
	go func() {
		defer wg.Done()
		h, u := p.HostMetrics(ctx, c.Interfaces, hostWindow)
		mu.Lock()
		s.Host, un = h, append(un, u...)
		mu.Unlock()
	}()
	wg.Wait()

	for i := 0; i < idx; i++ {
		s.Probes = append(s.Probes, results[i])
	}
	for _, l := range c.Links {
		if link, u := p.Link(ctx, l.Iface, l.Kind); link != nil {
			s.Links = append(s.Links, *link)
		} else if u != nil {
			un = append(un, *u)
		}
	}
	for _, t := range c.External {
		if r, ok := p.Route(ctx, t.Target); ok {
			s.Routes = append(s.Routes, r)
		}
	}
	un = append(un, Unavailable{"router CPU, memory, temperature and WAN statistics", "no read-only SNMP or router API collector is configured"})
	s.Unavailable = un
	return s
}
