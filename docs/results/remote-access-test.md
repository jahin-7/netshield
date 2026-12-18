# Remote access test record

Host: the NetShield laptop (Ubuntu), 2026-11-28. Tailnet name and device list are not recorded here.
Nothing secret is in this file.

| Test | Result | Notes |
|---|---|---|
| Test push received on a phone | pass | Android phone (S10), through the self-hosted ntfy. First attempts returned 401: the ntfy token belonged to a user without write access and the token file held another token. Fixed on the host; the push then arrived. |
| Phone reached the server over the tailnet | pass | The access log shows the phone's tailnet address reaching the dashboard. |
| Dashboard sign-in from the phone over mobile data | pass | 2026-12-18 17:12 UTC: Android phone signed in with password and authenticator code; the server's access log shows `login` and `remote-access` from a tailnet address (not the laptop). The owner reports the phone was on mobile data. The earlier failure was the password typed wrongly on the phone keyboard. |
| Dashboard not reachable from a non-tailnet device | **open** | Not run. |
| Public IP: nothing open on 443, 8443, 8480, 2586 | **open** | Not run. Funnel status shows nothing published to the internet. |
| Unapproved or foreign tailnet device refused | **open** | Not run. Device approval is on. |
| Remote access page: all checks ok | pass | Five checks ok: Tailscale running, Funnel off, published privately, key expiry disabled, restricted tag. |
| Reboot: services and timers up, blocks restored | pass (server role) | 2026-12-18: after `systemctl reboot -i`, uptime 2 min; API, Tailscale and ntfy active without logging in to anything; `systemctl --failed` empty; five timers scheduled; Serve restored (tailnet only), Funnel off; health ok. The response loop is a gateway-role unit and is not in this host's target, so "blocks restored" is not applicable here (phase 12). |
| Power off 30 min: catch-up reports built | **open** | Not run. |
| ISP down 5 min: local ok, gaps shown | **open** | Not run. |
| Tailscale stopped: remote down, forwarding unaffected | pass | Page showed "Tailscale is running: bad"; local dashboard kept answering; Serve config came back after restart; Funnel stayed off. |
| Report worker killed: no partial report | **inconclusive** | The worker finishes in about 0.2 s and the kill landed after. The lab test (80 random kills) covers it. |
| Restore drill passed | pass | "restore test passed" from the real restore under the hardened unit. |
| Backup run | pass | Encrypted restic backup completed; Overview shows Backups ok and Disk space ok. |

## Not run (accepted for this phase)

Power off 30 minutes, ISP down 5 minutes, a port scan of the public address from outside, and a foreign or unapproved tailnet device. Listening sockets were checked on the host instead: the dashboard and ntfy listen on loopback only, 443 and 8443 only on the Tailscale interface, nothing on the Wi-Fi address; Funnel is off and device approval is on. The report-worker kill is covered by the lab test (80 random kills) because the worker finishes in about 0.2 s.
A second `S10+` entry (an old registration of the same phone) is listed in the tailnet; delete the offline one in the admin console.

## Found on the host

- `backup.json` had not been installed, so the first backup failed with "not configured". Installed from `configs/backup-lab.json`.
- The restore drill was killed with "bad system call" (syscall 260, `fchownat`). The shared hardening drop-in applies after the unit file, so the unit-level allow was overridden. Moved the unit's filter into `netshield-restore-test.service.d/20-restore.conf`, which sorts after the shared drop-in. The drill then passed.
- The ntfy user was created by hand as a plain user. Changed to admin so the notification token can publish.
- Three weeks later (2026-12-18) the host showed: uptime 3 weeks (no reboot had happened); `netshield-response`, `-corr`, `-ids-ingest`, `-endpoint`, `-dns-ingest` and `-diag` failing because `/etc/netshield/gateway.json` and the other gateway configuration were never installed (`dns-ingest` about 1,000 failures); the backup failing for weeks on a stale restic lock; `logrotate` failing on the scan log directory. Fixed: the gateway units moved to `netshield-gateway.target` (phase 12) and skip when their configuration is missing; the weekly copy skips until `copy_repo` is set; `restic unlock` (stale locks only) now runs before backup, copy and restore, with a test that kills a real restic and checks the next backup clears its lock; the scan log was dropped from the logrotate file. After the fix: backup, restore drill and logrotate pass and `systemctl --failed` is empty.
- `suricata.service` (phase 5, not a NetShield unit) was failed; its failed state was cleared and it was not started. It is not part of 10.5.
