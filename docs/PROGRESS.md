# Progress

Each phase is done only when its acceptance gate passes. Gates are defined in the project brief.

| Phase | Name | Status |
|---|---|---|
| 0 | Discovery, requirements, threat model | done (committed) |
| 1 | Repository foundation and namespace lab | done; dashboard (TypeScript) skeleton deferred to phase 10 |
| 2 | Gateway routing and device inventory | done in the lab (physical interfaces refused until phase 12) |
| 3 | Fair-share scheduling (CAKE/DRR/priority) | done in the lab; see docs/QOS.md (iperf interval-accounting caveat noted) |
| 3.5 | Diagnostics and root-cause analysis | done in the lab; see docs/DIAGNOSTICS.md (MTR, SNMP and wired-vs-Wi-Fi iperf tests not implemented) |
| 4 | DNS threat protection | done in the lab with a real Unbound; see docs/DNS.md |
| 5 | Suricata passive IDS | done in the lab with a real Suricata; see docs/IDS.md |
| 6 | Metadata and event correlation | done in the lab with real Suricata and real Zeek; see docs/CORRELATION.md |
| 7 | Firewall response and quarantine | done in the lab with a real nftables; see docs/RESPONSE.md |
| 8 | File scanning | done with a real ClamAV and YARA; see docs/SCANNING.md |
| 9 | Endpoint telemetry (Wazuh, hosted off this machine) | done with a real Wazuh 4.14.11 manager and agent in rootless podman; see docs/ENDPOINT.md |
| 10 | Dashboard | done in the lab with the real stack (108 checks); no real-browser run yet; see docs/DASHBOARD.md |
| 10.5 | Always-on server, remote access, reports, alerts | built and tested in the lab (reports, notifications with a real ntfy, encrypted backup and restore drill with a real restic, systemd units, remote-access checks); installed and run on the host: services, Tailscale Serve, ntfy push, backup and restore drill pass. Still open: mobile-data sign-in, not-public checks, reboot, power-off and ISP-down tests; see docs/results/remote-access-test.md |
| 11 | Hardening | not started |
| 12 | Physical deployment (stages 2 and 3) | not started |
| 13-18 | Multi-WAN, routing, Plexo, MPTCP, mesh, workspace | not started |

## Next step

Owner finishes the open rows in `docs/results/remote-access-test.md` (mobile-data sign-in, not-public checks, reboot, power-off, ISP-down). Phase 10.5 is marked done only when those pass. The dashboard has now been used in a real browser on the laptop; the phone view is not reviewed.
