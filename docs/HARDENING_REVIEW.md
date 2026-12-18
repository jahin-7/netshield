# Phase 11 security and production-readiness review

Scope: service privileges, API binding, authentication, secret storage, logs, event retention, firewall rollback, feed validation, update rollback, backup and restore, systemd dependencies and failure modes. No physical network change was made. Findings are ranked; each says how it was checked.

"Verified" means a command or test showed it on this host or in the lab. "Read" means the code was read but not exercised in this review.

## What was found good (verified)

| Area | Evidence |
|---|---|
| API binding | the daemon refuses a non-loopback listen address; on the host the dashboard is on `127.0.0.1:8480`, ntfy on `127.0.0.1:2586`, 443 and 8443 only on the Tailscale interface (`ss -ltn`) |
| Public exposure | `tailscale funnel status` shows nothing public; the tailnet policy has no funnel attribute; device approval is on |
| Sessions and cookies | cookie is `HttpOnly`, `SameSite=Strict`, `Secure` by default; 30 minute idle and 12 hour absolute expiry; sessions ended on password change (read) |
| Response headers | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, a CSP restricted to `'self'`, `Cache-Control: no-store` on API responses (read) |
| Login protection | per-address rate limit, per-account lockout, constant-time dummy hash for unknown accounts, audit of failures (read; rate limit and lockout have tests) |
| Privileges | systemd exposure score 1.5 (OK) for the API; no capabilities except the API and response loop; system-call allow-list; `MemoryDenyWriteExecute` |
| Secrets | token and password files are mode 600 and owned by `netshield`; the push text contains no device names or addresses; token and topic are scrubbed from errors (tests) |
| Backups | encrypted restic repository; the plaintext marker never appears in the repository; the restore drill restores, checks the databases and rebuilds a report (host, 2026-12-18) |
| Retention | each store has a prune (`ids`, `corr`, `dnsfilter`, `endpoint`, `notify`) |

## Findings

Severity: **H** act before the phase is called done, **M** should be fixed in this phase, **L** record and accept.

| ID | Sev | Finding | How found | Proposed fix |
|---|---|---|---|---|
| R1 | M | The API process still holds `CAP_NET_ADMIN` (the firewall and DNS actions run inside it). A flaw in the web layer would reach the firewall. | read of the unit and the 10.5 notes | move the response and DNS actions out of the API process, or at minimum give the response loop its own account; see task 1 |
| R2 | M | Audit log has no tamper evidence and no retention: rows can be edited or deleted by anything that can write the database, and it grows without bound. | read of `auditLocked` and the schema | chain each row to the previous row's hash, add `netshieldctl audit verify`, add a long retention (for example 400 days) with the verify run before a prune |
| R3 | M | Failed or stale updates (DNS feeds, IDS rules) are recorded in files but do not appear on Overview or raise a notification. | read of `feeds.go` and `health.go` | add feed and rule age to the health checks and alerts (task 7, 10) |
| R4 | M | Nothing checks that secret files have the right mode and owner after an install or an upgrade. A world-readable `restic-password` would go unnoticed. | the permission fix steps in the 10.5 checklist are manual | `netshieldctl doctor` checks every secret and config file, owner, mode and that no secret sits in the staging or backup config directory |
| R5 | M | Configuration is validated when a service starts, so a bad file is found only by a crash loop (seen on the host). | the gateway units that crash-looped for weeks | `netshieldd config check` validates every file; run as `ExecStartPre` for the API so a bad config keeps the old service state visible |
| R6 | M | No upgrade path: binaries are copied over the old ones with no way back. | read of the install steps | `deploy/upgrade.sh` keeps the previous binaries and the previous unit files and a pre-upgrade backup; `deploy/rollback.sh` restores them; `deploy/uninstall.sh` removes the units and, only if asked, the data |
| R7 | M | The ntfy token and the dashboard credentials were handled in a chat during setup. | the setup session | owner action: rotate the dashboard password and the ntfy password (documented in `docs/RECOVERY.md`) |
| R8 | L | Two files are written mode 0644 by `qosbench` and the firewall forward flag. | `grep` for write modes | the qos output holds no secrets and `/proc/sys` needs the mode; no change |
| R9 | L | `suricata.service` from the distribution was failed on the host and is not under NetShield's units. | host | out of scope for the control plane; its health check is part of task 7 once the gateway role is enabled |
| R10 | L | The gateway-role units had no configuration on the host. | host | fixed in 10.5: separate `netshield-gateway.target`, `ConditionPathExists` on each unit |

## Not verified in this review

- The mount-namespace protections under a real system manager (verified on the host for the API and restore units only through `systemd-analyze` and a working run).
- The behaviour of the response loop, DNS and IDS with a real gateway (phase 12).
- The power-off and ISP-down tests from the 10.5 checklist.
- An outside port scan of the public address.

## Approved scope

The fixes R1 to R7 are the work of this phase, as agreed in the plan. Anything found later and not listed here is added to this table and reported before it is fixed.
