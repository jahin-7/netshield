# systemd deployment

All of this is installed by the owner, as root, after reading it. Nothing here is installed or enabled by the code. The step-by-step list with rollback for each step is `docs/PHASE_10_5_OWNER_CHECKLIST.md`.

## Layout

| Path | Contents |
|---|---|
| `/usr/local/bin/netshieldd`, `netshieldctl` | the binaries |
| `/usr/local/share/netshield/dashboard` | the built web files |
| `/etc/netshield/` | configuration (`root:netshield`, directory 750, files 640) and `netshield.env` |
| `/var/lib/netshield` | state: databases, reports, snapshots (`netshield:netshield`, 700) |
| `/var/backups/netshield` | the local restic repository and the backup scratch area (`netshield:netshield`, 700) |

One system account, `netshield` (no login shell), owns all of it. Splitting privileged actions into a separate helper is phase 11; until then the API and the response loop keep `CAP_NET_ADMIN` and no other unit has any capability (the diagnostics run keeps `CAP_NET_RAW` for `ping`).

## Units

| Unit | Type | When | Notes |
|---|---|---|---|
| `netshield-api` | service | always (`netshield.target`) | loopback `127.0.0.1:8480`; published with Tailscale Serve |
| `netshield-response` | service | always, **gateway target** | blocks return after a reboot; `CAP_NET_ADMIN` |
| `netshield-ids-ingest`, `netshield-corr` | service | always, **gateway target** | read the IDS and Zeek logs into the databases |
| `netshield-endpoint` | service | always, **gateway target** | loopback webhook receiver for Wazuh |
| `netshield-dns-ingest` | timer | every minute | **gateway target** |
| `netshield-diag` | timer | every 30 minutes | never runs the bufferbloat test; **gateway target** |
| `netshield-reports` | timer | hourly | builds only finished periods that have no report yet |
| `netshield-notify` | timer | every minute | |
| `netshield-backup` | timer | 03:15 daily | |
| `netshield-backup-copy` | timer | Sunday 04:30 | skipped, not failed, until `backup.json` names a `copy_repo` |
| `netshield-restore-test` | timer | Sunday 06:00 | |
| `netshield-scan` | service | **not** in the target | enable only after the scan mount and AppArmor setup |

**Two targets.** `netshield.target` is what a server needs: the API, reports, notifications and backups. `netshield-gateway.target` holds the units that exist only when this machine is the gateway (response, IDS and DNS ingest, correlation, endpoint, diagnostics). Enable it in phase 12, after their configuration files are in `/etc/netshield/`: `sudo systemctl enable --now netshield-gateway.target`. Each of those units also carries a `ConditionPathExists` on its configuration, so a missing file skips the unit (shown as inactive) instead of crash-looping. Found on the host: with everything in one target and no gateway configuration, `netshield-dns-ingest` failed about a thousand times.

**Drop-in order.** systemd applies drop-ins after the unit file, so a directive in the shared `10-hardening.conf` overrides the same directive in a unit file. Per-unit privileges are therefore in `netshield-<unit>.service.d/20-privileges.conf` (response: `CAP_NET_ADMIN`; diagnostics: `CAP_NET_RAW` and a filter that allows `ping`'s privilege drop; restore drill: `fchownat`). The API has none on a server; `gateway-role/netshield-api.service.d/20-gateway-caps.conf` gives it `CAP_NET_ADMIN` for the gateway role. `tests/deploy/test_shadowed_directives.sh` fails the project check if a unit file sets a directive the shared file overrides. `netshield-doctor.service` runs the self-check on demand: `sudo systemctl start netshield-doctor`.

A killed restic leaves a lock that stops the next prune. The backup, copy and restore code runs `restic unlock` (stale locks only) first.

`netshield-.service.d/10-hardening.conf` applies to every unit whose name starts with `netshield-`: non-root user, strict file-system protection, no new privileges, no capabilities, an allow-list of system calls with privileged and resource-control calls removed, no writable executable memory, address families limited to Unix and IP, 30 seconds to stop. Each unit file adds only what it needs.

## What was checked, and what was not

Checked in the lab (no root): every unit passes `systemd-analyze verify` (which found the misplaced restart limit, now fixed); `systemd-analyze security` rates them 1.4 to 1.5 (OK); the real `netshieldd` and the real restic run correctly under the seccomp filter, no-new-privileges and write-xor-execute settings in a transient user service. That run found that `restic restore` is killed by the shared system-call filter, so the restore-test unit alone allows the `@chown` group.

Not checked (needs root, so it is in the owner checklist): the mount-namespace protections (`ProtectSystem`, `PrivateTmp`, `ReadWritePaths`, `CapabilityBoundingSet`) under a real system manager, boot ordering, and the reboot and restart behaviour.

## Log rotation and the journal

`deploy/logrotate/netshield` rotates the raw tool logs the ingest services read (they are otherwise never trimmed). `deploy/journald/netshield.conf` keeps the journal on disk, capped at 400 MB, with at least 1 GB left free.
