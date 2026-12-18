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
| 11 | Hardening | built and tested in the lab: review report, config-check, doctor, tamper-evident audit log, stale-feed and permission health, upgrade/rollback/uninstall, recovery guide, failure matrix. The privilege split of the API process is deferred to phase 12 (needs the real gateway). Host steps are the owner's; see docs/PHASE_11_OWNER_CHECKLIST.md |
| 12 | Physical deployment (stages 2 and 3) | not started |
| 13-18 | Multi-WAN, routing, Plexo, MPTCP, mesh, workspace | not started |

## Next step

Owner works through `docs/PHASE_11_OWNER_CHECKLIST.md` (upgrade on the host, run `doctor`, rotate the setup-chat secrets). Phase 11 is marked done after the upgrade and `doctor` pass on the host. Phase 12 (physical deployment) starts only when you ask. Open: the 10.5 power-off, ISP-down and port-scan rows; the second backup repository.
