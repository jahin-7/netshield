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

| ID | Sev | Finding | How found | Fix | Status |
|---|---|---|---|---|---|
| R1 | M | The API process is designed to hold `CAP_NET_ADMIN` (on a server that is not a gateway it holds none, see R11) (the firewall and DNS actions run inside it). A flaw in the web layer would reach the firewall. | read of the unit and the 10.5 notes | move the response and DNS actions out of the API process, or at minimum give the response loop its own account; see task 1 | **deferred to phase 12.** On the server role the API now runs with no capabilities, so the risk applies only once the gateway drop-in is installed. Every dashboard action that changes the firewall or DNS (quarantine, release, resolver reload) calls `nft` or the resolver from inside the API process, so removing the capability means moving all of them behind a queue that the privileged response loop executes. That is a refactor of the action path that can only be tested against the real gateway. Risk that remains, and what limits it today: the process has only `CAP_NET_ADMIN`, a system-call allow-list, `NoNewPrivileges`, no write access outside its state, loopback-only listening, admin-only authenticated mutating endpoints and an audit trail. Design for phase 12: the API writes a signed action row; `netshield-response` executes only actions it can validate against policy. |
| R2 | M | Audit log has no tamper evidence and no retention: rows can be edited or deleted by anything that can write the database, and it grows without bound. | read of `auditLocked` and the schema | chain each row to the previous row's hash, add `netshieldctl audit verify`, add a long retention (for example 400 days) with the verify run before a prune | **done.** Hash-chained rows written under an immediate transaction; `netshieldd audit-verify` and `doctor` verify it; tests for edit, delete, first-row delete, insert and two concurrent writers. Retention is not implemented on purpose: pruning would break the chain unless the head is anchored elsewhere, and the log grows by well under a megabyte a year at this event rate. Tail truncation is caught only if the head hash is recorded outside the database (it is printed by `audit-verify`). |
| R3 | M | Failed or stale updates (DNS feeds, IDS rules) are recorded in files but do not appear on Overview or raise a notification. | read of `feeds.go` and `health.go` | add feed and rule age to the health checks and alerts (task 7, 10) | **done.** Overview shows "DNS feeds" and "IDS rules" with each source's state, and a push is raised once a day. Test: `TestStaleFeedAndRuleUpdateAreVisibleAndAlert`. |
| R4 | M | Nothing checks that secret files have the right mode and owner after an install or an upgrade. A world-readable `restic-password` would go unnoticed. | the permission fix steps in the 10.5 checklist are manual | `netshieldctl doctor` checks every secret and config file, owner, mode and that no secret sits in the staging or backup config directory | **done.** `netshieldd doctor` and Overview line "Secret file permissions". Tests: `TestDoctorFlagsSecretsAndStateReadableByOthers`. Run it on the host after any install: `sudo -u netshield netshieldd ... doctor`. |
| R5 | M | Configuration is validated when a service starts, so a bad file is found only by a crash loop (seen on the host). | the gateway units that crash-looped for weeks | `netshieldd config check` validates every file; run as `ExecStartPre` for the API so a bad config keeps the old service state visible | **done, differently from the proposal.** `netshieldd config-check` validates every file; the upgrade script runs it before changing anything; Overview and a push report a bad file. It does not gate the API's start: a typo in one optional file must not take the dashboard down. |
| R6 | M | No upgrade path: binaries are copied over the old ones with no way back. | read of the install steps | `deploy/upgrade.sh` keeps the previous binaries and the previous unit files and a pre-upgrade backup; `deploy/rollback.sh` restores them; `deploy/uninstall.sh` removes the units and, only if asked, the data | **done in the lab.** `deploy/install/upgrade.sh`, `rollback.sh`, `uninstall.sh` with a 40-check sandbox test (good upgrade, config rejected, backup failed, failed install, unhealthy new version, manual rollback, uninstall with and without purge). Not yet run on the host. |
| R7 | M | The ntfy token and the dashboard credentials were handled in a chat during setup. | the setup session | owner action: rotate the dashboard password and the ntfy password (documented in `docs/RECOVERY.md`) | **owner action** (the passwords were handled in a chat during setup): see `docs/RECOVERY.md` section 7. |
| R8 | L | Two files are written mode 0644 by `qosbench` and the firewall forward flag. | `grep` for write modes | the qos output holds no secrets and `/proc/sys` needs the mode; no change | accepted: no secrets in the QoS output and `/proc/sys` needs the mode. |
| R9 | L | `suricata.service` from the distribution was failed on the host and is not under NetShield's units. | host | out of scope for the control plane; its health check is part of task 7 once the gateway role is enabled | accepted: not a NetShield unit; its health check is part of the gateway role (phase 12). |
| R11 | **H** | The shared hardening drop-in is applied after each unit file and resets `CapabilityBoundingSet`, `AmbientCapabilities` and `RestrictAddressFamilies`. The API, response loop and diagnostics therefore ran with no capabilities and no netlink, and the unit comments that said otherwise were wrong. Nothing failed on this server (the gateway role is not running), but in phase 12 the firewall actions, the response loop and `ping` would have failed silently. | the audit of the running host: `CapEff` of the API process was 0 while its unit asked for `CAP_NET_ADMIN`; `systemctl cat` showed the order | per-unit `20-privileges.conf` drop-ins for response and diag; the API keeps no capabilities on a server, its gateway-role capability is a drop-in installed in phase 12; `tests/deploy/test_shadowed_directives.sh` fails if a unit file sets a directive the shared file overrides; the system-call needs of `nft`, `ip` and `ping` were measured with strace against the shared filter (nft and ip need nothing blocked; ping needs `capset` and `setuid`, so only the diagnostics unit lifts the `@privileged` deny) | **done**; verified with `systemctl show` on the host |
| R10 | L | The gateway-role units had no configuration on the host. | host | fixed in 10.5: separate `netshield-gateway.target`, `ConditionPathExists` on each unit | done in 10.5: `netshield-gateway.target` and `ConditionPathExists` on each unit. |

## Not verified in this review

- The mount-namespace protections under a real system manager (verified on the host for the API and restore units only through `systemd-analyze` and a working run).
- The behaviour of the response loop, DNS and IDS with a real gateway (phase 12).
- The power-off and ISP-down tests from the 10.5 checklist.
- An outside port scan of the public address.

## Status after implementation

R2 to R6 are implemented and tested; R1 is deferred to phase 12 with the reasons above; R7 is the owner's. Failure outcomes and the verification matrix are in `docs/HARDENING_TESTS.md`; recovery is in `docs/RECOVERY.md`.

## Approved scope

The fixes R1 to R7 are the work of this phase, as agreed in the plan. Anything found later and not listed here is added to this table and reported before it is fixed.
