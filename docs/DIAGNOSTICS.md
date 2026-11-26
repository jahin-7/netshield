# Network diagnostics (phase 3.5)

Lab-validated. `netshieldctl diag run|history|report|bufferbloat`, configured by `configs/diag-lab.json` (`--diag FILE`). Probes only read and measure; nothing changes router settings, DNS settings, firewall rules or QoS.

## What is measured

| layer | how | class |
|---|---|---|
| LAN devices | ICMP loss, latency, jitter from NetShield to each device (tagged wired / wifi / unknown) | `lan-device` |
| Upstream next hop | ICMP to the WAN gateway | `upstream` |
| Internet path | ICMP to at least three independent external targets | `external` |
| DNS | one lookup per resolver, without touching system resolver settings; the primary is compared with alternates | `dns` |
| Services | TCP connect time to host:port | `tcp` |
| NetShield host | CPU (sampled over 2s), load, available memory, interface error/drop counters | host |
| Links | `ethtool` for Ethernet, `iw` for Wi-Fi | links |
| Routes | `ip route get` per external target (kept for change tracking) | routes |
| Latency under load | idle vs loaded latency with an `iperf3` load, user-triggered and rate-limited | bloat |

Anything not available is recorded under "Not measured" with the reason and is never guessed: router CPU, memory, temperature and WAN statistics (no read-only SNMP/router collector is configured yet), Wi-Fi radio data when no radio is connected, and so on.

## How conclusions are reached

Each diagnosis carries a confidence label, its evidence, the affected devices and the next test:

- **Confirmed measurement**: a directly observed fact (for example the primary resolver failing while an alternate answers; loaded latency many times the idle latency).
- **Likely**: the measurements point one way and other causes were checked.
- **Possible**: consistent with the data but not established.
- **Insufficient evidence**: the data cannot support a conclusion.

Rules, in order:

1. **Host first.** If NetShield's own CPU or memory is saturated, every network measurement is unreliable. The result is "host overloaded" plus "attribution withheld"; nothing else is blamed.
2. **LAN.** Most LAN devices degraded: likely local router/AP/LAN. Only Wi-Fi devices degraded with a healthy wired control: likely Wi-Fi (possible without a control). One device degraded while others are healthy: likely that device.
3. **Upstream next hop** degraded: likely the ONU/modem or WAN handoff; later hops cannot be judged.
4. **External targets.** One of three degraded: likely a destination problem, "not enough evidence to blame the ISP". Most degraded at once with LAN and host healthy: *possible* WAN/ISP/upstream, upgraded to *likely* only after the same pattern persists across consecutive snapshots. Fewer than three configured targets: insufficient evidence.
5. **DNS.** Primary failing or slow while direct probes work: likely DNS; if an alternate resolver answers, it is a confirmed measurement. If everything is failing, DNS is not singled out.
6. **Bufferbloat.** Loaded latency at least 5x idle and at least 50 ms higher: confirmed, with a CAKE recommendation and a before/after comparison.

A WAN or ISP attribution is never "Confirmed" and always says it is not proof of an ISP fault.

## Bufferbloat test

`diag bufferbloat --server IP --yes` measures idle latency, then latency while uploading and while downloading (4 parallel streams, 4-60 s each). It refuses without `--yes` (it saturates the connection and disrupts calls), refuses to run again within `--min-interval` (default 30 minutes), and records the scheduler label so before/after runs can be compared. The load generator needs an `iperf3` server you control.

The NetShield host does not shape its own traffic; QoS applies to forwarded LAN traffic. To see the effect of CAKE, run the test from a LAN device (the lab test runs it inside a client namespace). Run from the gateway itself it measures the raw line.

## Snapshots and reports

Snapshots are stored under `<state-dir>/diag/` (owner-only, newest 500 kept). `diag report` exports the latest as Markdown with the time in the configured zone (default Asia/Dhaka; stored as UTC), the findings, measurements, links and the "Not measured" list. No packet payloads are collected.

## Acceptance results (lab, `tests/lab/test_diag.sh`, 62 checks)

| injected fault | result |
|---|---|
| none | No fault detected (confirmed healthy) |
| one Wi-Fi device lossy and slow | Likely Wi-Fi problem |
| one wired device lossy and slow | Likely single-device problem |
| delay and loss on every LAN device | Likely local router/AP/LAN problem |
| primary DNS resolver down, alternate up | Confirmed: primary resolver failing |
| one external target blackholed | Likely destination-specific problem |
| all external targets degraded, next hop fine | Possible WAN/ISP/upstream, Likely after 3 consecutive runs |
| the same, with only one external target configured | Insufficient evidence |
| all CPUs saturated while the WAN is also degraded | Host overloaded, attribution withheld |
| deep FIFO queue under load | Confirmed bufferbloat (idle 0.1 ms, loaded 201 ms); after CAKE loaded latency is back under 1 ms |

Across every scenario except the WAN-wide one, the number of WAN/ISP attributions was zero.

## Limits

- Latency to a LAN device is measured from NetShield, so a path that is fine from NetShield but bad between two clients is not seen.
- Wi-Fi vs wired depends on the medium tags in the configuration (later: from the device inventory).
- ICMP can be rate-limited or deprioritised by routers and ISPs; multiple targets and repeated runs are the defence, not a single ping.
- Lab latencies are virtual; thresholds (defaults in `DefaultThresholds`) need tuning against your real connection before they are trusted.
- MTR, SNMP/router APIs and active throughput tests between a wired and a Wi-Fi client are not implemented yet; they are listed as unavailable rather than faked.
