# Threat model and risk register

## Assets

- Household connectivity (a gateway outage disconnects everyone).
- Device inventory, DNS and traffic metadata (reveals household behaviour).
- Admin credentials, PPPoE credentials, overlay and notification tokens.
- Gateway configuration and firewall policy integrity.

## Actors

| Actor | Capability |
|---|---|
| Remote internet attacker | Scans, exploits exposed services. Goal: reach the dashboard or LAN. |
| Compromised household device | Has LAN access; may scan, beacon, or attack the gateway. |
| Malicious website / malware | Reaches devices through ordinary browsing. |
| Lost or stolen admin device | Holds overlay access and a dashboard session. |
| The operator (mistakes) | A bad rule or config can lock everyone out. Highest-likelihood actor. |

## What NetShield does not claim

It cannot decrypt TLS, detect every malware family, or replace endpoint antivirus. Alerts are indicators, not proof of compromise. Per-device policy on the LAN is best-effort against a user who deliberately changes settings.

## Risk register

| ID | Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|---|
| R1 | Routing or firewall mistake disconnects the household | high | high | Namespace lab first; dry-run, atomic apply, rollback timer; NetShield-owned nftables table only; cutover runbook and cable fallback |
| R2 | Gateway down (crash, power, update) stops all traffic | medium | high | Control plane separate from forwarding; systemd restart policy; UPS plus graceful shutdown; documented bypass (cable back to Cudy) |
| R3 | Dashboard exposed to the internet or LAN guests | low | high | Loopback bind; Tailscale Serve only; no Funnel or port forward; local login with TOTP |
| R4 | Overlay or admin device compromised | low | high | Device approval, least-privilege grants, session expiry, revocation steps |
| R5 | Secrets leak (PPPoE, tokens) via repo, logs or prompts | medium | high | Root-only secret files, secret scanning, redaction, never paste secrets into tools |
| R6 | False-positive blocks hurt legitimate use | medium | medium | Observe-only first, allowlists, expiring blocks, audit log, one-command rollback |
| R7 | Resource exhaustion on 6.6 GB RAM / 12 threads | high | medium | Staged feature enablement by measured RAM; ClamAV on demand; bounded queues and retention |
| R8 | Metadata privacy: DNS logs reveal household behaviour | medium | medium | Metadata only, 90-day retention, authenticated reports, encrypted backups, household notice |
| R9 | Backup loss or corruption | medium | medium | Nightly local plus weekly copy to the MacBook, weekly restore test |
| R10 | CGNAT or ISP behaviour breaks assumptions (remote access, PPPoE over the ONU) | medium | medium | Treat as unconfirmed; overlay with NAT traversal; verify before Phase 12 |
| R11 | IPv6 path bypasses policy | medium | medium | IPv6 blocked at gateway until dual-stack tests exist |
| R12 | USB adapter instability under sustained load | medium | medium | RTL8153 chipset, disable USB autosuspend, soak test before cutover |

## Data policy

Collected: device identity, DNS query metadata, connection metadata, alert records, health measurements. Not collected by default: packet payloads, URLs, credentials, TLS plaintext.
