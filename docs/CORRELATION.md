# Metadata and event correlation (phase 6)

`netshieldctl corr ...`, configured by `configs/corr-lab.json` (`--corr FILE`). **Nothing is ever blocked; findings are indicators, not proof.**

## Sources

- **Suricata (real, tested):** the sensor now also writes `dns`, `tls` and `flow` records to its EVE log. Only DNS responses are kept (they carry the answers and result code); flows are dated by their start. No payloads.
- **Zeek (real, tested):** Zeek 9.0.1 (LTS, from the Zeek project's own repository via `scripts/setup/root-setup-zeek.sh`) runs in the lab on the LAN interface with JSON logs. `conn.log`, `dns.log` and `ssl.log` are read from `zeek_dir` (epoch or ISO timestamps). The lab test watches the same traffic with Suricata and Zeek, ingests both and checks that they agree (clock skew near zero). Zeek's `ssl.log` was not exercised because the lab has no TLS traffic. The repository's signing key expires 2026-12-02; refresh it before then to keep upgrading.
- **DNS filter log:** the existing Unbound decisions (blocked or allowed, with the reason).

Both metadata sources become one normalised record (schema 1) with the attributed device. Each file has its own stored read position, committed with each batch, so every line is stored exactly once; partial and oversize lines are handled, a truncated log restarts. Retention follows `retention_days`.

## Scoring (rules version 1)

Each IDS alert gets a score from 0 to 100 and a label (high 70+, medium 40+, low). Every point comes from a named rule shown in `corr explain ID`, with the records behind it.

| rule | points | when |
|---|---|---|
| alert-severity | +40 / +25 / +10 | IDS severity high / medium / low |
| alert-repeated | +10 | the deduplicated alert occurred 5 or more times |
| dns-blocked-recently | +20 | the device looked up a domain the DNS filter blocks, within the window |
| direct-ip-connection | +10 | the device started the connection, its DNS was visible, but the remote address was never looked up |
| inbound-initiated | 0 | the remote host connected to the device, so lookup-based rules do not apply |
| attack-response | +25 | the signature is in the ET/GPL ATTACK_RESPONSE category (traffic that looks like the result of a successful attack) |
| persistent-remote | +15 | one remote host raised three or more distinct signatures against the device in the window |
| no-dns-visibility | 0 | no DNS data for the device in the window; stated, not guessed |
| dns-explains-connection | -5 | the remote address came from a normal lookup |
| benign-update-host | -25 | the remote host was reached via a configured update domain |
| large-upload | +15 | at least `large_upload_bytes` went from the device to the remote host in the window |
| widespread | +10 | the same signature fired for two or more devices in the window |
| ambiguous-attribution / cap | 0 / cap 50 | the device cannot be named (see below) |

Confidence is **corroborated** when independent context (a blocked lookup, a large upload, a persistent remote or an attack-response signature) supports the alert, **alert-only** when only the alert exists, and **ambiguous** when attribution failed. A benign-host match or a widespread signature never counts as corroboration. Findings are always stored; a low score hides nothing.

## Hard cases

- **Clock skew:** `skew_ms` corrects a source's timestamps at ingest. Records dated more than `skew_tolerance_seconds` in the future are stored but flagged and excluded from correlation. The context window is widened by the tolerance. `corr skew` estimates the offset between Suricata and Zeek from connections both saw (median of at least three matches; otherwise "insufficient evidence").
- **NAT and attribution:** the sensor sits on the LAN side, so client addresses are real. A record or alert whose only LAN side is the gateway itself, or with no single LAN client, is marked ambiguous: no device-specific rule is applied, and the score is capped at medium.
- **Benign updates:** configured update domains lower the score but never below zero, and the finding stays visible.

## Results (`tests/lab/test_corr.sh`, 31 checks; `internal/corr` unit tests; fuzzed parsers)

Real Suricata metadata flowed from three lab devices: a device that resolved an update host scored lowest and was alert-only; one with a blocked lookup, a direct-IP connection and a 3 MB upload was corroborated and high; one with no DNS data was alert-only with the gap stated. One finding exists per unsuppressed alert, re-runs are identical, findings sort by score, `explain` prints each rule and the caveat, no payload content reaches the database, and the host network is unchanged. Real Zeek logs were ingested with answers and device attribution, malformed lines were skipped, and the skew between the two sensors came out near zero. A 3.2 s skew estimate and the unit tests for correction use synthetic data.

## Limits

- Zeek `ssl.log` parsing is tested on a fixture only; the lab has no TLS traffic.
- Zeek uses about 256 MB resident when idle with default scripts; with Suricata (456 MB with ET Open) and Unbound (10 MB) that is about 720 MB before traffic load, which fits the budget. Not yet measured under sustained load.
- Scores are heuristics with fixed weights. They were checked against public captures (see `docs/DATASETS.md`) but not tuned on real household traffic, and no finding reaches the high band on that data.
- Suricata flow records appear only after the flow ends or times out, so findings for live connections lag by up to about 15 s.
- The blocked-lookup fixture in the lab test is injected into the DNS log; the full chain with Unbound running is covered by the separate DNS tests.
- Device names still come from the IDS configuration list.
