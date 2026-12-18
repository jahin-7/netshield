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
| 11 | Hardening | done: review (R1-R11), config-check, doctor (also a systemd unit), tamper-evident audit log, stale-feed and permission health, upgrade/rollback/uninstall (run on the host), recovery guide, failure matrix. The host audit found and fixed capabilities silently cleared by the shared hardening drop-in. Deferred to phase 12: moving the API's firewall and DNS actions out of the API process (R1), the throughput benchmark on real hardware. See docs/HARDENING_REVIEW.md and docs/HARDENING_TESTS.md |
| 12 | Physical deployment (stages 2 and 3) | not started |
| 13-18 | Multi-WAN, routing, Plexo, MPTCP, mesh, workspace | not started |

## Next step

Phase 12 (controlled physical deployment) starts only when you ask; it needs the USB Ethernet adapters and a plan you approve first. Before it: the gateway-role capabilities drop-in (`deploy/systemd/gateway-role/`), the gateway configuration in `/etc/netshield/` and `netshield-gateway.target`. Open from earlier: the 10.5 power-off, ISP-down and outside port-scan rows; the second backup repository (`copy_repo`); rotate the dashboard and ntfy passwords that appeared in the setup chat (`docs/RECOVERY.md` section 7); remove the temporary sudo rule.
