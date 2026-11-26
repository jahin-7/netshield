package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jahin-7/netshield/internal/config"
	"github.com/jahin-7/netshield/internal/devices"
)

func sample() (*config.Config, []devices.Device) {
	c := &config.Config{Version: 1, NAT: true, IPv6: "block", Interfaces: []config.Interface{
		{Name: "nsl-gw-wan", Role: config.RoleWAN, Address: "10.99.0.2/30", Gateway: "10.99.0.1"},
	}}
	return c, []devices.Device{{MAC: "aa:bb:cc:00:00:01", IP: "10.99.1.5", DisplayName: "TV", Group: "iot"}}
}

func TestRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "b.json")
	c, d := sample()
	if err := Create(p, c, d, time.Unix(100, 0)); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", fi.Mode().Perm())
	}
	b, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if b.Devices[0].DisplayName != "TV" || b.Config.WAN().Name != "nsl-gw-wan" {
		t.Errorf("round trip lost data: %+v", b)
	}
}

func TestTamperDetected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "b.json")
	c, d := sample()
	if err := Create(p, c, d, time.Unix(100, 0)); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(strings.Replace(string(data), "TV", "XX", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("tampering not detected: %v", err)
	}
}

func TestNoOverwrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "b.json")
	c, d := sample()
	if err := Create(p, c, d, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := Create(p, c, d, time.Now()); err == nil {
		t.Fatal("overwrote an existing backup")
	}
}
