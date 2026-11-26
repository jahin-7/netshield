package devices

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTemp(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestObserveKeepsOwnerData(t *testing.T) {
	s := openTemp(t)
	t0 := time.Unix(1000, 0)
	if err := s.Observe(t0, []Observation{{MAC: "AA:BB:CC:00:00:01", IP: "10.0.0.5", Hostname: "phone", Source: "dhcp"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetName("aa:bb:cc:00:00:01", "Mum's phone"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetGroup("aa:bb:cc:00:00:01", "family"); err != nil {
		t.Fatal(err)
	}
	// Later sighting: new IP, no hostname. Name, group, hostname survive.
	if err := s.Observe(time.Unix(2000, 0), []Observation{{MAC: "aa:bb:cc:00:00:01", IP: "10.0.0.9", Source: "neighbour"}}); err != nil {
		t.Fatal(err)
	}
	devs, err := s.List()
	if err != nil || len(devs) != 1 {
		t.Fatalf("list = %v, %v", devs, err)
	}
	d := devs[0]
	if d.IP != "10.0.0.9" || d.DisplayName != "Mum's phone" || d.Group != "family" || d.Hostname != "phone" {
		t.Errorf("unexpected device %+v", d)
	}
	if d.FirstSeen != 1000 || d.LastSeen != 2000 {
		t.Errorf("timestamps %d/%d", d.FirstSeen, d.LastSeen)
	}
}

func TestValidation(t *testing.T) {
	s := openTemp(t)
	if err := s.Observe(time.Now(), []Observation{{MAC: "not-a-mac", IP: "10.0.0.1"}}); err == nil {
		t.Error("bad MAC accepted")
	}
	if err := s.Observe(time.Now(), []Observation{{MAC: "aa:bb:cc:00:00:01", IP: "nope"}}); err == nil {
		t.Error("bad IP accepted")
	}
	if err := s.SetGroup("aa:bb:cc:00:00:01", "family"); err == nil {
		t.Error("group set on unknown device")
	}
	_ = s.Observe(time.Now(), []Observation{{MAC: "aa:bb:cc:00:00:01", IP: "10.0.0.1"}})
	if err := s.SetGroup("aa:bb:cc:00:00:01", "bogus"); err == nil {
		t.Error("unknown group accepted")
	}
	if err := s.SetName("aa:bb:cc:00:00:01", strings.Repeat("x", 65)); err == nil {
		t.Error("overlong name accepted")
	}
}

func TestListSortedByIP(t *testing.T) {
	s := openTemp(t)
	_ = s.Observe(time.Now(), []Observation{
		{MAC: "aa:bb:cc:00:00:01", IP: "10.0.0.100"},
		{MAC: "aa:bb:cc:00:00:02", IP: "10.0.0.20"},
	})
	devs, _ := s.List()
	if devs[0].IP != "10.0.0.20" {
		t.Errorf("not numerically sorted: %v", devs)
	}
}

func TestParseLeases(t *testing.T) {
	now := time.Unix(5000, 0)
	in := "6000 aa:bb:cc:00:00:01 10.0.0.5 laptop 01:aa\n" +
		"4000 aa:bb:cc:00:00:02 10.0.0.6 expired *\n" +
		"0 aa:bb:cc:00:00:03 10.0.0.7 * *\n" +
		"garbage\n"
	obs, err := ParseLeases(strings.NewReader(in), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 2 || obs[0].Hostname != "laptop" || obs[1].Hostname != "" {
		t.Errorf("unexpected observations %+v", obs)
	}
}

func TestParseNeighbours(t *testing.T) {
	in := `[
 {"dst":"10.0.0.5","dev":"br0","lladdr":"aa:bb:cc:00:00:01","state":["REACHABLE"]},
 {"dst":"10.0.0.6","dev":"br0","state":["FAILED"]},
 {"dst":"10.0.0.7","dev":"br0","lladdr":"aa:bb:cc:00:00:03","state":["FAILED"]},
 {"dst":"fe80::1","dev":"br0","lladdr":"aa:bb:cc:00:00:04","state":["STALE"]},
 {"dst":"10.0.1.5","dev":"other","lladdr":"aa:bb:cc:00:00:05","state":["REACHABLE"]},
 {"dst":"10.0.0.8","lladdr":"aa:bb:cc:00:00:08","state":["STALE"]}
]`
	obs, err := ParseNeighbours([]byte(in), "br0")
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 2 || obs[0].IP != "10.0.0.5" || obs[1].IP != "10.0.0.8" {
		t.Errorf("unexpected observations %+v", obs)
	}
	if _, err := ParseNeighbours([]byte("not json"), "br0"); err == nil {
		t.Error("malformed input accepted")
	}
}

func TestRestoreReplaces(t *testing.T) {
	s := openTemp(t)
	_ = s.Observe(time.Now(), []Observation{{MAC: "aa:bb:cc:00:00:01", IP: "10.0.0.1"}})
	err := s.Restore([]Device{{MAC: "aa:bb:cc:00:00:09", IP: "10.0.0.9", Group: "iot", FirstSeen: 1, LastSeen: 2}})
	if err != nil {
		t.Fatal(err)
	}
	devs, _ := s.List()
	if len(devs) != 1 || devs[0].MAC != "aa:bb:cc:00:00:09" {
		t.Errorf("restore did not replace: %+v", devs)
	}
}
