# Backup and restore (phase 10.5, step C)

Decision D-017: a nightly encrypted restic backup to the local disk, a weekly encrypted copy to a second machine (the MacBook), and a weekly restore test.

## What is backed up

`netshieldd backup` copies into a scratch directory, then stores that in a restic repository:

- every SQLite database under the state directory, copied with `VACUUM INTO` so the copy is consistent while the services run (accounts and TOTP secrets, devices, IDS, DNS, correlation, response, endpoint, notification stores);
- `reports/` and `diag/`;
- the two small secrets that cannot be recreated: `endpoint/secret` and `notify/ntfy-token`;
- the `*.json` configuration files in `config_dir` (`/etc/netshield`).

**Not backed up, on purpose:** the file-scan quarantine (it may hold malicious files), earlier restore tests, the backup's own scratch space, Tailscale's state (a restored machine joins the tailnet again with a fresh key) and the restic password file.

Everything in the repository is encrypted by restic (AES-256, key derived from the password file). The test suite checks that none of a database row, a secret or a quarantined file appears in clear in the repository. Because the backup holds password hashes and TOTP secrets, it is only ever stored in encrypted form; the scratch directory is removed after every run, whether it succeeded or not.

The scratch directory and the password file must live outside the state directory; the backup refuses to run otherwise.

## Safety checks

- Free space is checked first: the data size plus 20% plus `min_free_mb`. With less, nothing starts and the failure is recorded.
- After storing, the policy is applied (`keep` daily, weekly, monthly, with `--prune`) and a 5% sample of the stored data is read back and verified (`restic check --read-data-subset 5%`).
- Each run records its outcome in `<state>/backup/{backup,copy,restore-test}.json`. A failed run, a missing run, or a good backup older than 36 hours raises a notification (`high`) and shows on the dashboard overview as degraded. A disk below 15% or 2 GB free is `high`, below 5% or 512 MB `critical`.

## Weekly copy

`netshieldd backup-copy` runs `restic copy` into `copy_repo` (for example `sftp:user@macbook:/path`) with its own password, then checks a sample of it. The copy can be restored with only the copy's password, which the tests verify. Keep that password somewhere other than this server: a password manager is the right place. Without it the copy cannot be read, and neither can the main repository if this machine is lost.

## Restore test (the drill)

`netshieldd restore-test` restores the newest snapshot into `<state>/restore-test`, runs SQLite's integrity check on every database in it, builds a daily report from the restored data alone, removes the scratch copy, and records the result. A restore test failure raises a notification. It is run weekly by a timer; run it by hand after any change to the backup configuration.

## Restoring for real

1. Stop the services (`systemctl stop 'netshield-*'`), keeping forwarding up if the gateway is in use.
2. `restic --repo REPO --password-file PWFILE restore latest --target /tmp/ns-restore`. The snapshot holds the staging path (`<staging>/state` and `<staging>/config`).
3. Copy `<staging>/state/*` into the state directory and `<staging>/config/*.json` into `/etc/netshield`, as the service accounts' owner, mode 600/700.
4. Start the services and sign in. Check Overview for the backup and disk indicators, and regenerate the last report to confirm the data is complete.
5. Remove `/tmp/ns-restore`; it holds secrets in clear.

## Failure behaviour (tested)

| Event | Outcome |
|---|---|
| Disk too full to start | refuses, nothing staged, failure recorded and alerted |
| Disk fills during staging | the copy fails with an I/O error, restic is not run, scratch removed, failure recorded |
| Disk fills while saving a report | the save fails, no partial file, existing reports untouched |
| restic fails | failure recorded and alerted; the previous good snapshot stays |
| Wrong repository password | restore fails; nothing is read |
| Damaged database in a restore | the drill fails on the integrity check |

## Owner setup (run as root; the code never does this)

Listed in `docs/PHASE_10_5_OWNER_CHECKLIST.md`: create the repository password file, `restic init`, the staging and repository directories, and the second repository.
