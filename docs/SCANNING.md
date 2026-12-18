# Controlled file scanning and quarantine (phase 8)

Validated against a real ClamAV 1.5.4 with its real signature database (28194) and a real YARA 4.5.5 (`tests/lab/test_scan.sh`, 59 checks, plus the `internal/scan` unit tests). Only the harmless EICAR test string and benign fixtures are used; no malware exists in this repository or in the tests. `netshieldctl scan ...`, configured by `configs/scan-lab.json` (`--scan FILE`).

**What this is, and is not.** A file scanner you submit files to. It does not look inside the network traffic passing through the gateway: most downloads are encrypted and the gateway cannot (and by design does not) decrypt them. It is meant for files you choose to check: a download before opening it, an email attachment, a file a family member is unsure about.

## The pipeline

1. **Upload.** `scan file PATH`, or `POST /v1/scan?name=...` on the loopback endpoint (`scan serve`, bearer token in a 0600 file). The body is streamed straight into a private staging directory: created exclusively (`O_EXCL`, `O_NOFOLLOW`), mode 0600, under the scan state directory, never under any web root. Reading stops one byte past the size limit, so an oversize upload cannot fill the disk.
2. **Hash and type.** SHA-256 is computed while streaming. The type comes from the file's first bytes, not its name; an executable (ELF, PE, Mach-O, script) with a document or image name, or a known type with the wrong extension, is flagged `name_mismatch`. The original name is shortened and sanitised for display and is never used in a path (files are stored under a random id).
3. **ClamAV.** The staged file is sent to clamd with its documented `INSTREAM` command over a private unix socket (mode 600). The engine and signature versions are recorded with the result.
4. **Optional YARA.** If configured, `yara` runs with a ruleset pinned by SHA-256. A ruleset that does not match its hash, or that yara rejects, stops the service from starting. A YARA-only match is `suspicious` and is held the same way.
5. **Placement.** `clean` goes to `clean/`, `infected` and `suspicious` to `quarantine/`, and anything that could not be scanned (engine down, timeout, error reply) to `unscanned/` with verdict `error`. **A failure to scan is never reported or stored as clean.** All files are mode 0400, all directories 0700 (tightened at start-up, and a symlinked directory is refused).

## Quarantine, release and deletion

- Nothing is ever deleted automatically. The only file NetShield removes by itself is the partial copy of an upload it just refused (too large, empty, blocked type), and that is recorded.
- `scan release ID --reason TEXT` is the explicit approval to take a file out of quarantine. It needs an actor and a reason, re-hashes the file first and refuses if it changed since it was scanned, moves it to `released/` (still 0400, not executable) and audits it. After that the file is yours.
- `scan delete ID --reason TEXT` is the only way to delete, also explicit and audited.
- `scan rescan ID` scans a stored file again (for example after a signature update) and moves it if the verdict changed.

## Limits and safety

- Size limit (25 MiB in the lab config, configurable up to 1 GiB), rate limit (global, per minute, rejected uploads count too), per-scan time limit (a timeout is an `error`, not a pass), a cap on concurrent scans (excess gets "busy"), and HTTP timeouts. The endpoint binds only to a loopback address (the configuration is rejected otherwise).
- **Never executed.** The package starts no process by itself (a unit test enforces that it does not import `os/exec`); the only external commands are `clamd` (started by NetShield, unprivileged) and `yara` (fixed arguments, the stored path last). Files are only read as data. The lab test uploads a script that would create a marker file if run and checks the marker never appears and no stored file has an execute bit.
- **Unprivileged.** clamd runs as your user (checked), with no `User` directive, on a mode-600 socket. Ubuntu's AppArmor profile still confines it; one local rule grants it only the scan store.
- **`noexec` store.** The store lives on a `noexec,nosuid,nodev` mount, set up by `scripts/setup/root-setup-scan-mount.sh`: `/var/lib/netshield-scan` for the lab tests, which run as the operator's account, and `/var/lib/netshield/scan` owned by the `netshield` account for the gateway role (`--store /var/lib/netshield/scan --owner netshield`). The lab store is kept outside `/var/lib/netshield` because that directory is private to the service account, and with `require_noexec` (on in the lab config) the scanner **refuses to start** if its data directory is not on such a mount. So the kernel refuses to execute anything stored there, whatever its mode: the lab test places an executable script in the store and shows it will not run, and shows a quarantined file still cannot run after its owner sets the execute bit.

## Test results

- Clean file: clean, SHA-256 equal to `sha256sum`, engine and signature versions recorded, mode 0400. clamd starts on demand (about 9 s the first time with the full database).
- EICAR: detected (`Eicar-Test-Signature`), command exits non-zero, moved to quarantine (0400, directory 0700, bytes identical). EICAR inside a zip is detected.
- Release without a reason and release of a file changed in quarantine are refused; release with a reason works; delete is explicit; the audit trail shows scan, release, delete and rescan with the OS account.
- Oversize, empty and rate-limited uploads are refused with nothing stored; the HTTP endpoint answers 401 without the right token, 413, 422 and 429 correctly, and returns the infected verdict for EICAR.
- A YARA test rule matches only a made-up marker string; a wrong pinned hash is refused.
- clamd stops itself after an idle period and its memory is returned.

## Cost

clamd with the full signature database peaked at **989 MB** resident on this laptop (measured). That is why it starts on demand and stops after `idle_stop_seconds` (default 300 in `configs/scan-lab.json`): with Suricata (about 456 MB), Zeek (about 256 MB) and Unbound running, an always-on clamd would eat most of the remaining headroom (D-019). A scan that has to start the engine waits for the signatures to load.

## Limits

- **Signature-based, so not complete.** ClamAV only catches what it has a signature for. A clean verdict means "no known signature matched", not "safe". EICAR is matched only as a whole file: it is not found when buried inside a script (the lab test records this). Encrypted archives cannot be opened and are not inspected.
- **Isolation is process-level, not user-level.** The scanner is its own process (`scan serve` and clamd), separate from anything else NetShield runs, but it runs as the same account as the other tools. A dedicated user and a systemd sandbox arrive with hardening (phase 11).
- **Authentication is a static bearer token** on loopback. Real accounts and a UI come with the dashboard (phase 10).
- The rate limit is global, not per client (every client is loopback).
- Clean files accumulate because nothing is deleted automatically; delete them explicitly when the disk matters.
- Signature freshness depends on the packaged `clamav-freshclam` service; `scan status` shows the version in use. Rescans after an update are manual.

## Setup steps (root, run by the owner)

1. `scripts/setup/root-setup-scan.sh`: ClamAV, YARA and the signature database.
2. `scripts/setup/root-setup-scan-mount.sh`: the `noexec,nosuid,nodev` store, persisted in `/etc/fstab` with `nofail`.
3. `scripts/setup/root-setup-scan-apparmor.sh`: lets Ubuntu's confined clamd use the store (`/etc/apparmor.d/local/usr.sbin.clamd`).

Each has `--uninstall` except step 1.
