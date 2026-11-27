package scan

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// CheckNoExec verifies that dir lives on a mount (its own or a parent's) with noexec, nosuid and nodev,
// reading mountinfo (the format of /proc/self/mountinfo). The kernel then
// refuses to execute anything stored there, whatever its mode.
func CheckNoExec(dir string, mountinfo io.Reader) error {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	best, opts := "", ""
	sc := bufio.NewScanner(mountinfo)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 {
			continue
		}
		mp := unescapeMount(f[4])
		if (real == mp || strings.HasPrefix(real, strings.TrimSuffix(mp, "/")+"/")) && len(mp) >= len(best) {
			best, opts = mp, f[5]
		}
	}
	if best == "" {
		return fmt.Errorf("no mount found for %s", real)
	}
	have := map[string]bool{}
	for _, o := range strings.Split(opts, ",") {
		have[o] = true
	}
	var missing []string
	for _, want := range []string{"noexec", "nosuid", "nodev"} {
		if !have[want] {
			missing = append(missing, want)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s is on the mount %s, which lacks %s: run scripts/setup/root-setup-scan-mount.sh (or mount the store noexec,nosuid,nodev)",
			real, best, strings.Join(missing, ","))
	}
	return nil
}

func unescapeMount(s string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(s)
}

// checkNoExecProc applies CheckNoExec to the running system.
func checkNoExecProc(dir string) error {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	defer f.Close()
	return CheckNoExec(dir, f)
}
