# DNS threat protection (phase 4)

Lab-validated against a real Unbound. `netshieldctl dns ...`, configured by `configs/dns-lab.json` (`--dns FILE`).

## How it works

NetShield runs Unbound on its LAN address only (never a wildcard or WAN address; validation refuses it), forwarding to the configured upstream. Threat feeds become `local-zone: ... always_nxdomain` entries; blocked names answer NXDOMAIN, including their subdomains. IPv6 is off in the resolver, matching the IPv4-only policy.

One policy engine (`internal/dnsfilter/engine.go`) both generates the Unbound configuration and annotates logged queries, so what is logged can never disagree with what was enforced. The integration test checks this against the real resolver for 36 client/domain pairs.

## Feeds

- Formats: `hosts` (`0.0.0.0 domain`) and `domains` (one per line). Sources: a local file or an `https://` URL (HTTP is refused).
- Names are validated (no IP addresses, `localhost`, single labels or bad characters); invalid lines are skipped and counted.
- Provenance is stored per feed: source, SHA-256, entry count, last attempt, last success, last error.
- Updates are atomic. A failed fetch keeps the previous data and is audited. A feed that shrinks by more than half is rejected as suspect. An empty feed is rejected.
- State is `fresh`, `stale` (older than the feed's `max_age`), `missing` (never updated) or `error` (latest update failed). Stale data is still used (old protection beats none) but `dns status` warns.

## Policy

- Categories: malware, phishing, c2, adult, ads, unknown. Each is `block`, `observe` or `allow`. **Anything not listed defaults to observe.** A feed with confidence below `block_min_confidence` is downgraded from block to observe.
- **Observe** means the query resolves normally and is logged as `observed` ("would block").
- Per-device overrides can `block` or `allow` categories for one device.
- **Rules** (stored in SQLite, audited): allow or deny a domain, optionally for one device, optionally expiring. A rule beats feeds. The most specific rule wins; allow beats deny at equal specificity. Expired rules are retired (and audited) at the next apply.

### Per-device enforcement

Unbound views can add blocks for a device, but a `transparent` zone inside a view does not stop the fallback to the global block, so exceptions cannot be done that way. NetShield therefore uses a view (with `view-first`) for extra blocks and `local-zone-override ... always_transparent` for per-device allows. This was found by the integration test and confirmed empirically against Unbound 1.24.

## Applying changes safely

`dns apply` writes a numbered version directory, validates it with `unbound-checkconf` (an invalid config changes nothing), restarts the resolver on it and runs a health lookup. If the health check fails, the previous version is started again. It has the same confirm-or-roll-back timer as the other phases; `dns rollback` returns to the previous version. The three most recent versions are kept.

## Query log

`dns ingest` reads Unbound's query log from the last position, tags each query with the device name and policy decision, and stores it in SQLite. NetShield's own health lookups are skipped. Queries older than `retention_days` (default 90) are deleted. Only metadata is stored: time, client, name, type, decision.

## Resolver bypass (alert-only)

The NetShield firewall table counts, per LAN client, packets to any other DNS server on port 53 or to port 853 (DNS over TLS). `dns bypass` lists those clients and audits new activity. Nothing is blocked or redirected, and encrypted DNS over HTTPS cannot be detected by port, so it is not covered. Blocking port 853 is a later, validated step.

## False positives

`dns fp report DOMAIN [--device IP] [--note ..] [--allow 24h]` records the report and can add a temporary allow rule. `dns fp resolve ID allowed|confirmed-block` closes it. `dns audit` shows every rule change, feed update and apply.

## Acceptance results (`tests/lab/test_dns.sh`, 74 checks)

- Controlled test domains from the lab-only `.lab` zone are blocked for a selected client; an allowlisted domain stays reachable; a stale feed is visible.
- Malware, phishing and hosts-format entries block; ads are observe-only; a low-confidence feed does not block.
- Per-device allow and block overrides, rule expiry, device-specific rules and audit all work end to end.
- A failed apply (unreachable upstream) restores the previous configuration; an unconfirmed apply rolls back; a wildcard listen address is refused.
- The resolver used 10 MB of memory in the test.

## Limits

- DNSSEC validation is not enabled; the lab forwards to a non-validating resolver. Enable it with the real upstream.
- Decisions in the query log are computed with the rules and feeds at ingest time, so a rule changed between a query and its ingest can annotate it differently.
- The lab runs Unbound unprivileged without the system AppArmor profile. A real deployment runs it as the `unbound` user under that profile, with its configuration under `/etc/unbound`; that belongs to Phase 12.
- Feeds here are small test files. Real feeds can hold hundreds of thousands of names; per-device block views multiply that, so the compiler refuses a device with more than 500,000 differences.
