package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/jahin-7/netshield/internal/execx"
)

// YaraScanner runs the yara command over a stored file with a pinned ruleset.
// yara reads the file as data; it does not run it.
type YaraScanner struct {
	Run    execx.Runner
	Binary string
	Rules  string
	SHA256 string // pinned ruleset hash
}

// RulesHash returns the hash of the ruleset on disk.
func (y *YaraScanner) RulesHash() (string, error) {
	b, err := os.ReadFile(y.Rules)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// Check verifies that the ruleset is the pinned one and that yara accepts it.
func (y *YaraScanner) Check(ctx context.Context) error {
	got, err := y.RulesHash()
	if err != nil {
		return err
	}
	if got != strings.ToLower(y.SHA256) {
		return fmt.Errorf("yara ruleset %s has sha256 %s, expected the pinned %s", y.Rules, got, y.SHA256)
	}
	if _, err := y.Run.Run(ctx, "", y.Binary, y.Rules, os.DevNull); err != nil {
		return fmt.Errorf("yara rejected the ruleset: %w", err)
	}
	return nil
}

// Scan returns the names of the rules matching path.
func (y *YaraScanner) Scan(ctx context.Context, path string) ([]string, error) {
	out, err := y.Run.Run(ctx, "", y.Binary, "-a", "20", y.Rules, path)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) >= 2 {
			names = append(names, f[0])
		}
	}
	return names, nil
}
