# NetShield

A self-hosted security gateway for a home network, running on Linux. It does five things:

- **Watches** every device on the network.
- **Shares** the internet line fairly.
- **Blocks** malicious domains.
- **Detects** suspicious traffic and scans files.
- **Reports** what it found, with the evidence behind every finding.

It never blocks anything automatically: every action is approved by the owner, expires on its own, and is recorded.

## Video

[![Watch the NetShield video](https://img.youtube.com/vi/eJ85WQeHJQU/maxresdefault.jpg)](https://youtu.be/eJ85WQeHJQU)

In the video, the gateway pages of the dashboard are shown with sample data. The lab tests then run live and prove each gateway feature.

## Features

| | |
|---|---|
| **Devices** | Inventory from DHCP leases, with names, groups (family, guest, IoT, work) and a risk score |
| **Fair bandwidth** | Linux `tc` with CAKE, deficit round robin, HTB and priority modes, per-device caps, and latency history |
| **DNS protection** | Unbound resolver with malware, phishing, command-and-control and ad feeds, plus per-device allow and deny rules |
| **Intrusion detection** | Passive Suricata and Zeek, and a correlation engine that gives every finding a score with its reasons |
| **Firewall response** | nftables actions that are proposed, approved by an administrator, time-limited and audited; protected hosts can never be blocked |
| **File scanner** | ClamAV and YARA, on a mount where nothing can run; a failed scan is never treated as clean |
| **Endpoint agents** | Wazuh agents, stored only after the device owner's consent |
| **Reports** | Daily, weekly and monthly reports as PDF, CSV and JSON; missing data is shown as a gap |
| **Notifications** | Pushes to the owner's phone through a self-hosted ntfy server, with quiet hours and a cool-down |
| **Remote access** | Private Tailscale network only; nothing is published to the internet |
| **Dashboard security** | argon2id passwords, an authenticator code at every sign-in, lockout, CSRF protection, and a hash-chained audit log |
| **Operations** | Hardened systemd services and timers, encrypted backups with weekly restore drills, and upgrades that roll back automatically |

## Built with

Go, SQLite, React and TypeScript, nftables, `tc`, Unbound, Suricata, Zeek, ClamAV, YARA, Wazuh, ntfy, Tailscale, systemd and restic.

## Tests

- **621 checks in 11 lab suites.** They run in an isolated virtual network built from Linux namespaces, so the real network is never touched.
- **48 install and upgrade checks.**
- **A gate before every change:** Go tests, `go vet`, staticcheck, govulncheck, the dashboard tests, and a scan for leaked secrets.

```
./scripts/check.sh                 # the gate
bash tests/lab/test_gateway.sh     # one lab suite (see docs/LAB_SETUP.md)
```

## Documents

- [Technical report](docs/REPORT.md): challenges and how they were solved.
- [Threat model](docs/THREAT_MODEL.md), [hardening review](docs/HARDENING_REVIEW.md), [decisions](docs/DECISIONS.md).
- Per-feature notes: [gateway](docs/GATEWAY.md), [bandwidth](docs/QOS.md), [DNS](docs/DNS.md), [IDS](docs/IDS.md), [correlation](docs/CORRELATION.md), [response](docs/RESPONSE.md), [scanning](docs/SCANNING.md), [endpoints](docs/ENDPOINT.md), [dashboard](docs/DASHBOARD.md), [remote access](docs/REMOTE_ACCESS_THREAT_MODEL.md).
