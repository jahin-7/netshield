# Dashboard and administration API (phase 10)

A responsive web dashboard (React, TypeScript, Vite) and the HTTP API behind it, served by `netshieldd`. Validated against the real stack in the lab (`tests/lab/test_dashboard.sh`, 108 checks: real nftables, real ClamAV, real Suricata alert record, real stores), plus Go unit tests (`internal/api`, with the race detector) and frontend tests (`apps/dashboard`).

## Rules this phase keeps

- **Every dashboard action is a validated backend call.** The browser only calls `/api/v1/...`. The server calls the same service packages the command-line tool uses, so a guard refusal in the CLI is the same refusal in the UI. No shell is run by the API or the page, and the page never touches firewall or network configuration.
- **Authenticated, authorised, audited, reversible.** Every endpoint except `/api/v1/health` and the sign-in itself needs a session. Changes need the administrator role, a CSRF token and a same-origin request, are written to the dashboard audit log whether they succeed or are refused, and (for firewall, scanner and agent actions) also appear in that subsystem's own audit trail with the dashboard account as the actor. Firewall actions can be lifted, agents revoked, quarantine released; deletion of a held file is the one irreversible action and needs an explicit reason.
- **No invented numbers.** A screen whose backend does not exist yet (reports, notifications, remote access) says so. A subsystem with no configuration says "not set up". A section that cannot be read is listed as a note on the overview instead of showing zero.

## Accounts and sign-in (D-014)

- Local accounts, **Argon2id** password hashes (64 MiB, 3 passes, 2 lanes, per-account random salt), at least 12 characters, not containing the account name.
- **Mandatory TOTP** (RFC 6238, SHA-1, 6 digits, 30 s) for every sign-in; ±1 step of clock drift; a code can be used once (a replay of the same code is refused). The implementation is checked against the RFC's test vectors.
- Roles **admin** and **viewer**. The role is read from the account on every request, so demoting or disabling an account takes effect immediately.
- A wrong password, wrong code, unknown account and disabled account all return the same message, and a login for an unknown name does the same hashing work, so nothing reveals which part failed.
- Five wrong attempts lock the account for 15 minutes; at most 10 sign-in attempts per minute per client address.
- Sessions: a random 256-bit token in an `HttpOnly`, `SameSite=Strict` cookie (`Secure` unless explicitly turned off for plain-HTTP loopback testing); only its SHA-256 is stored. They end after 30 minutes idle or 12 hours in total, at logout, when the password or authenticator secret is reset, or when the account is disabled.
- Accounts are managed on the server by the owner, not through the web page:

```
netshieldd --state-dir DIR user add NAME --role admin|viewer --generate     # prints a generated password and the authenticator secret once
netshieldd --state-dir DIR user list | passwd NAME | totp NAME | disable NAME | enable NAME
```

## Serving

`netshieldd [flags] serve` listens on a **loopback address only** (a non-loopback `--listen` is refused, and so are flags placed after `serve`, which the first test run showed would otherwise be silently ignored). `--web DIR` serves the built dashboard and falls back to `index.html` so deep links work. Publish it to your devices over Tailscale Serve (D-013, phase 10.5); never forward a port. The same response headers apply everywhere: a strict content-security policy (no inline script or style, no framing), `nosniff`, `no-referrer`, `Cache-Control: no-store` on every API response.

Request rules: JSON bodies only (a form post gets 415), unknown fields refused, bodies limited to 64 KiB, uploads to 64 MiB (the scanner enforces its own, smaller limit), `Origin` must match the host, CSRF token compared in constant time.

## Screens

| Screen | Shows | Actions (admin) |
|---|---|---|
| Overview | devices online, 24 h alerts, scored findings, pending approvals, per-service protection status, last diagnostics | |
| Devices | inventory, online state, highest finding score, bandwidth policy | rename, change group |
| Bandwidth | scheduler mode, rates, per-device limits, live qdisc counters, latency/loss history, diagnoses | |
| Security | sensor health, scored findings with every reason and evidence item, raw alerts, suppressed alerts | propose quarantine from a finding |
| DNS protection | resolver health, feed freshness, manual rules, false-positive reports, recent queries | |
| Firewall | pending and active actions, protected list, history | propose, approve, reject, lift |
| File scanner | engine state, limits, results, held files | upload and scan, release, delete |
| Endpoint agents | agents with health, mapped device, consent note, events | approve (device + consent note), revoke |
| Reports | stored reports, generate (admin), PDF/CSV/JSON download; see REPORT_SCHEMA.md | generate |
| Notifications, Remote access | "not available yet" (phase 10.5) | |
| Settings | server health, sign-in policy, accounts, dashboard audit log | |

Every screen shows loading, empty, error, "not set up", "not allowed" and stale-data states (a failed refresh keeps the old data on screen under a warning). Every response is parsed against a zod schema; a shape the page does not expect is an error, not a silent blank. The layout works at phone width (drawer navigation, scrollable tables, 40 px touch targets) and follows the system light or dark setting.

## What the lab test proves (`tests/lab/test_dashboard.sh`)

An unauthenticated request is refused everywhere; sign-in needs the password and a fresh code; a viewer can read but not change; a change without a CSRF token, from a foreign origin, without confirmation or without a reason is refused. An approved block really cuts a lab client off and **lifting it restores access**; the guard refuses the gateway, upstream, protected host, the whole LAN and 0.0.0.0/0 through the dashboard exactly as in the CLI; a device is quarantined by hardware address from its page. A real ClamAV scan of a clean file and of EICAR works through the upload, an oversize file is never reported clean, release needs a reason. Agent approval needs the owner's consent note and a known device. Both audit trails record the account, and no password, authenticator secret or session token appears in the audit log or the server log. The host network is unchanged.

## Limits

- **Notifications, remote access and most of settings are phase 10.5.** The dashboard is not yet reachable from outside; do not expose it.
- **Live per-device traffic is not recorded**, so the device and bandwidth screens show scheduler counters and probe history, not per-device throughput charts.
- **DNS rules and feed changes are made with the command-line tool** (they need a confirm-or-roll-back apply); the DNS screen shows them. Firewall domain blocks proposed from the dashboard still need `dns apply`.
- **Privilege.** The API process currently runs the same code as the CLI, so it needs the privileges those actions need. Splitting a privileged helper from the unprivileged web process is phase 11. Until then run it only on loopback behind the overlay.
- **Authenticator secrets are stored in the dashboard database** (file mode 600, directory 700) because TOTP needs the secret; anyone who can read that file can generate codes. Backups of it must be encrypted (phase 10.5).
- **Sessions are in SQLite and survive a restart;** CSRF tokens are per session. There is no per-device session list or remote "sign out everywhere" button yet (disabling the account does it).
- **Browser-level tests.** The page is covered by type checking, 17 unit/component tests and the API tests; a real-browser end-to-end run was not done (the sandbox refused to download a test browser). Open it in your own browser and check the phone layout before relying on it.
- Time is shown in the viewer's timezone with the UTC time in the tooltip; the configurable report timezone arrives with reports.
