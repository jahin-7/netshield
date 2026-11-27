# Decisions

Log of settled design decisions. Date format: YYYY-MM-DD. Status: **decided** unless noted.

| ID | Decision | Date |
|---|---|---|
| D-001 | Purpose: learning/portfolio project and a real deployment on the owner's own home network. Home only; no hostel or third-party networks. | 2026-11-26 |
| D-002 | Scope: the full roadmap (phases 0-18), built incrementally, one phase at a time. No MVP cut. | 2026-11-26 |
| D-003 | Stack: Go backend, React + TypeScript + Vite dashboard, SQLite storage. | 2026-11-26 |
| D-004 | Host: the MSI Modern 14 B5M laptop is the dedicated always-on server. Other services on it run only in containers or VMs; gateway services take resource priority. | 2026-11-26 |
| D-005 | Target topology A: ONU -> NetShield (PPPoE, USB Ethernet) -> Cudy WR3000S in AP mode. Two wired USB RTL8153 gigabit adapters. Interface roles are configuration, never hard-coded. | 2026-11-26 |
| D-006 | Interim option B2 (one-armed gateway on the existing 192.168.10.0/24, NetShield as DHCP/DNS authority, Cudy keeps PPPoE) is allowed as a stepping stone. Not enforced; bypassable by manual gateway settings; accepted for a household with no technical users. | 2026-11-26 |
| D-007 | Test path: (1) rootless namespace lab, (2) Wi-Fi WAN + one wired test device, (3) evening cutover window with runbook and rollback. The Cudy is untouched until cutover and the owner changes it by hand. | 2026-11-26 |
| D-008 | Privilege model: rootless user+network namespaces by default. Anything needing real root is a script or step list the owner reads and runs. Automated tooling never runs sudo. | 2026-11-26 |
| D-009 | IPv4 only at first; IPv6 explicitly blocked at the gateway. Dual-stack later, with leak tests. | 2026-11-26 |
| D-010 | QoS: CAKE per-host fair-share is the production default. DRR and priority are selectable comparison modes for benchmarks. Shape a few percent below the measured line rate (nominal 40 Mbps). | 2026-11-26 |
| D-011 | DNS: Unbound plus blocklists (final choice after the phase 4 compatibility test). DoT/DoH bypass is alert-only at first. | 2026-11-26 |
| D-012 | Quarantine and guest isolation: nftables per-device rules (MAC/IP). No VLANs unless capable hardware is added. | 2026-11-26 |
| D-013 | Remote access: Tailscale free plan first, behind a swappable overlay adapter. Dashboard binds to loopback only and is published through Tailscale Serve. No Funnel, no port forwarding. Admin devices: Windows PC, MacBook, two Android phones. | 2026-11-26 |
| D-014 | Dashboard login: local accounts, Argon2id, mandatory TOTP, roles admin and viewer, session expiry. | 2026-11-26 |
| D-015 | Notifications: self-hosted ntfy reached over the tailnet, minimal message content, no external relay. | 2026-11-26 |
| D-016 | Retention (configurable): DNS logs 90 days, security events 90 days, metric rollups 1 year. Metadata only; no payloads or URLs. A household monitoring notice is posted. | 2026-11-26 |
| D-017 | Backups: nightly encrypted restic to the local disk, plus a weekly encrypted copy to the MacBook. Weekly restore test. | 2026-11-26 |
| D-018 | Power: mini UPS for ONU and Cudy; laptop battery with graceful shutdown at low charge; 80% charge cap if the BIOS supports it. | 2026-11-26 |
| D-019 | RAM staging (about 6.6 GB usable): core services first, then Suricata (passive), then Zeek only if measured headroom allows. ClamAV runs on demand. Wazuh manager is hosted off this machine or skipped. | 2026-11-26 |
| D-022 | Extra memory: add compressed zram plus an NVMe swapfile as a safety net so gateway services are not OOM-killed. Swap is not a substitute for RAM: gateway services get cgroup memory protection (`MemoryLow`, low OOM score) and later workloads (for example a Minecraft server in a container) get hard memory limits. Setup steps are run by the owner. | 2026-11-26 |
| D-023 | Go toolchain: `go.mod` pins `toolchain go1.26.11`. The distro package (1.26.8) has known `net/http` and `crypto/x509` vulnerabilities that become reachable once feeds are fetched over HTTPS. Release builds must use at least this toolchain; `govulncheck` is part of the quality gate. | 2026-11-26 |
| D-024 | IDS: Suricata runs passively (af-packet IDS mode, `host-mode: sniffer-only`) on the gateway LAN interface, where packets still carry real client addresses. Payload and packet logging are off. Inline IPS and NFQUEUE are not configured. Alerts are stored in a versioned normalised schema with device attribution; no automatic response exists. | 2026-11-26 |
| D-025 | Metadata and correlation: Zeek is not in Ubuntu's repositories (only a third-party build service), so installing it is an owner-run root step that adds the Zeek project's own repository with a dedicated keyring. Phase 6 reads Suricata's dns, tls and flow records and Zeek's JSON logs, both tested live in the lab. Zeek idles at about 256 MB (D-019 budget check). Scoring is deterministic and explained; nothing responds automatically. | 2026-11-27 |
| D-026 | Response: enforcement is a separate policy service in its own nftables table (`netshield_resp`), observe-only by default, with no automatic blocking in the code. Every action needs a reason, an expiry and an approver, is audited, and is refused if it touches the gateway, its upstream, the protected list or the admin session. Quarantine is MAC-and-IP based on the gateway; same-segment traffic stays out of reach until the access point or hardware allows isolation. Fails open on reboot. | 2026-11-27 |
| D-027 | File scanning: a submit-a-file service, not traffic inspection. Uploads stream into a private staging directory, are hashed and typed, scanned by an unprivileged on-demand clamd over INSTREAM and optionally by a hash-pinned YARA ruleset. A scan failure is never a pass. Flagged files go to a 0700/0400 quarantine; nothing is ever deleted automatically; release and delete need an explicit actor and reason and are audited; no code path executes a file; the store is a noexec,nosuid,nodev mount and the scanner refuses to start without it. clamd (about 1 GB resident) starts on demand and stops when idle. ClamAV and YARA are installed by the owner via a root script. | 2026-11-27 |
| D-028 | Endpoint telemetry: a Wazuh adapter, not NetShield code on endpoints. The manager is hosted off this machine and pushes HMAC-signed alerts (TLS beyond loopback); NetShield also reads the manager's agent list through a read-only, certificate-verified API client. No agent's data is stored until its device owner approves it (named approver, consent note, existing device); approvals bind to the agent's name. Only configured alert levels and groups are kept, with no raw log text. No response command exists in the adapter and active response stays disabled everywhere. Tested with a real Wazuh 4.14.11 manager and agent in rootless podman; podman is an owner-installed test dependency only. | 2026-11-27 |
| D-029 | Dashboard: `netshieldd` serves a versioned JSON API and the built React app on loopback only, behind local accounts with Argon2id, mandatory TOTP, roles, CSRF, same-origin checks, lock-out, session expiry and an audit log. The browser only calls the API; the API only uses the same service packages as the CLI, so guards and audit are shared. Every change needs confirmation and, where it matters, a reason. Screens without a backend (reports, notifications, remote access) say so instead of showing placeholder data. Accounts are created by the owner on the server, not in the web page. | 2026-11-28 |
| D-020 | Repository: private, `~/netshield`, secret scanning from the first commit, commits authored solely by the owner. | 2026-11-26 |
| D-021 | Workflow per phase: plan, owner approval, implement with tests in the lab, owner runs root steps, commit after owner OK. No automated looping. | 2026-11-26 |

## Open facts (do not block phases 0-11)

- Whether Exord applies CGNAT to the PPPoE session.
- Whether the ONU exposes an Ethernet handoff the laptop can dial PPPoE over.
- Whether Exord provides IPv6 (irrelevant while IPv6 is blocked).
- What other servers will run on this machine (a Minecraft server is planned later, in a container with a memory limit).
- Measured real line rate and the owner's actual USB port behaviour with two adapters.
