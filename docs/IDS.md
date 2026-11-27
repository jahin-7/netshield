# Passive intrusion detection (phase 5)

Lab-validated against a real Suricata 8.0.3. `netshieldctl ids ...`, configured by `configs/ids-lab.json` (`--ids FILE`). **Nothing is ever blocked.**

## Passive by construction

- Suricata reads copies of packets from the gateway's LAN interface (`af-packet`, `host-mode: sniffer-only`). It sits on the LAN side so alerts carry the real client address, not the post-NAT gateway address.
- The generated configuration has no `copy-mode`, no NFQUEUE and no inline settings. Unit tests and the lab test both assert this, and also that the sensor's command line has no queue option and the gateway firewall has no queue verdict.
- Payload and packet logging are disabled, and the event parser never reads those fields even if they appear. From phase 6 the sensor also writes `dns`, `tls` and `flow` metadata records (names, addresses, byte counts, no content) for the correlation layer; the alert ingestor ignores them.
- Traffic keeps flowing the same whether the sensor runs, fails or is stopped (checked).

## Rules

- A rule source is a local file or an `https://` URL. `ids rules update` fetches it and has Suricata itself validate it (`suricata -T`) before it replaces the stored rules. A rule file the engine rejects, an empty one, or one that shrinks by more than half is refused and the previous rules stay in use. Failures are audited.
- Each source records its origin, SHA-256, rule count, last attempt, last success and last error. State is fresh, stale (older than `max_age`), missing or error; `ids status` warns when any source is not fresh.
- `drop`, `reject` and `pass` rules are counted and called out: in IDS mode they only alert, so nobody should mistake them for protection.
- The test rules in `testdata/ids/` use the local SID range (9000000+) and fire only on made-up marker strings. No live malware is used.

## Applying the sensor

`ids apply` writes a numbered version (configuration plus a private copy of the rules), validates it with `suricata -T`, restarts the sensor and waits for statistics written *after* the restart that show every provided rule loaded and none failed. If that fails, the previous version is started again. It has the same confirm-or-roll-back timer as the other phases, and `ids rollback` returns to the previous version. An invalid rule file at apply time changes nothing.

The first version of this health check accepted statistics written just before the restart, which the "5 rules loaded" test exposed. It now reads only what the new process wrote, by file offset, and checks the rule count.

## Event ingestion

`ids ingest` (or `--follow`) reads Suricata's EVE log into SQLite.

- **Bounded queue and backpressure.** A reader feeds a fixed-size channel and a writer drains it in batches. A slow writer makes the reader block, so memory stays bounded and nothing is dropped (the log file is the buffer). The read position advances in the same transaction as each batch, so every line is stored exactly once. Half-written last lines wait for the next pass, and a truncated log restarts from the beginning.
- **Malformed input.** Invalid JSON, oversize lines and bad fields are skipped and counted. The parser is covered by unit tests and a fuzz target (1.7 million executions without a failure).
- **Normalised schema (version 1):** time (UTC), source and destination address and port, protocol, flow ID, community ID, rule ID/generator/revision, signature, category, severity and level (high/medium/low), action, direction, application protocol, interface, attributed device, and a byte offset back into the raw log. No payloads.
- **Device attribution:** the LAN-side address (source or destination) is the device; display names come from the `devices` list in the configuration.
- **Deduplication:** repeated alerts with the same rule, endpoints, port and protocol inside `dedup_window_seconds` become one row with a count and a last-seen time.
- **Suppression:** rules by signature, optionally limited to a source or destination network, optionally expiring, with a reason and an audit record. Suppressed alerts are still stored, flagged and hidden by default, so nothing silently disappears.
- **Retention:** events whose last occurrence is older than `retention_days` (default 90) are deleted.

## Acceptance results (`tests/lab/test_ids.sh`, 60 checks)

- Marker alerts fire for HTTP, DNS and ICMP, each attributed to the right device with the right rule ID, severity and direction, a flow ID, a current UTC time, and a raw-log reference.
- Benign lab traffic (web requests, DNS lookups, ping, a 3-second `iperf3` run) produced no unexplained alerts. Only the four marker rules ever fired, and exactly one event was high severity.
- No payload or packet data is stored, the generated config is passive, and the firewall has no queue verdicts.
- Deduplication, suppression (hidden by default, visible with a reason, expiring) and the audit trail work. Garbage in the log is skipped and ingestion continues.
- Rule updates: engine-rejected rules and suspicious shrinkage are refused and the old rules keep running. A valid larger set is applied and reported as 5 rules loaded. Stale rules are visible.
- A refused apply, an unconfirmed apply and an explicit rollback all leave a healthy sensor on the intended version.
- Traffic flowed normally with the sensor running, and with it stopped. Kernel drop rate was under 1%.

## Resource use (measured on this laptop)

| rule set | rules loaded | sensor memory | CPU at 20 Mbit/s | capture drops |
|---|---|---|---|---|
| NetShield test rules | 4 | 30 MB | negligible | 0 |
| Emerging Threats Open | 53,593 enabled of 69,568 | 456 MB (peak 461 MB) | 3.3% of one core | 0 |

The ET Open run was a one-off experiment, not part of the automated tests (it needs the network). Memory scales with the rule set, so it fits the RAM budget alongside Unbound (10 MB). An apply briefly runs the old sensor and the `suricata -T` check together, roughly 1 GB for about 20 seconds, and takes about 45 seconds in total with that rule set.

## Limits

- Encrypted traffic is not decrypted; after the TLS handshake only metadata is inspectable.
- Alerts are indicators, not proof of compromise. Correlating them with DNS and connection context is Phase 6.
- Device names come from the configuration list, not yet the live device inventory.
- Inline IPS is deliberately not implemented. Moving selected rules to blocking is a later, separately validated step.
- A real deployment runs Suricata as a system service with the packaged rules directory; the lab runs it unprivileged under the user-namespace sandbox. That belongs to Phase 12.
