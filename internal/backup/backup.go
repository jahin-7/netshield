// Package backup writes and verifies bundles of NetShield-owned
// configuration: the gateway config and the device inventory. It never reads
// or writes anything outside those.
package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/jahin-7/netshield/internal/config"
	"github.com/jahin-7/netshield/internal/devices"
)

// Bundle is the on-disk backup format.
type Bundle struct {
	Version   int              `json:"version"`
	CreatedAt time.Time        `json:"created_at"`
	Config    *config.Config   `json:"config"`
	Devices   []devices.Device `json:"devices"`
	SHA256    string           `json:"sha256"` // over the bundle with this field empty
}

func checksum(b Bundle) (string, error) {
	b.SHA256 = ""
	data, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// Create writes a bundle to path with owner-only permissions. It refuses to
// overwrite an existing file.
func Create(path string, c *config.Config, devs []devices.Device, now time.Time) error {
	b := Bundle{Version: 1, CreatedAt: now.UTC(), Config: c, Devices: devs}
	sum, err := checksum(b)
	if err != nil {
		return err
	}
	b.SHA256 = sum
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if _, err := os.Stat(path); err == nil {
		os.Remove(tmp)
		return fmt.Errorf("%s already exists", path)
	}
	return os.Rename(tmp, path)
}

// Load reads a bundle and verifies its checksum.
func Load(path string) (*Bundle, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("decode backup: %w", err)
	}
	if b.Version != 1 || b.Config == nil {
		return nil, errors.New("unsupported or incomplete backup")
	}
	want, err := checksum(b)
	if err != nil {
		return nil, err
	}
	if b.SHA256 != want {
		return nil, errors.New("backup checksum mismatch: file is corrupt or was modified")
	}
	return &b, nil
}
