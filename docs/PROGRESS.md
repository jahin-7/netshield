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
| 10.5 | Always-on server, remote access, reports, alerts | done on the host: reports, ntfy push to a phone, encrypted backup and restore drill, hardened systemd units, Tailscale Serve (tailnet only, Funnel off), reboot and phone sign-in over the tailnet tested; power-off, ISP-down and outside port-scan not run (see docs/results/remote-access-test.md) |
| 11 | Hardening | not started |
| 12 | Physical deployment (stages 2 and 3) | not started |
| 13-18 | Multi-WAN, routing, Plexo, MPTCP, mesh, workspace | not started |

## Next step

Phase 11 (hardening): plan it, get approval, then implement. Still open from earlier phases: the gateway-role units (`netshield-gateway.target`) are for phase 12; the second backup repository on the MacBook (set `copy_repo`); delete the stale duplicate phone in the Tailscale admin console; the power-off, ISP-down and outside port-scan rows of the remote-access test.
