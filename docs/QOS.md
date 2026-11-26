# Fair-share scheduling (phase 3)

Lab only. `netshieldctl qos plan|apply|rollback|status|stats|report`, configured by `configs/qos-lab.json`.

## Design

- **Upload** (client to internet) is shaped on the LAN interface's *ingress*, redirected through an IFB device. That is the last point where packets still carry the client's real address; after NAT every client looks like the gateway, so per-device rules could not match.
- **Download** is shaped on the LAN interface's *egress*, where the destination is the real client address.
- Both directions use the same scheduling tree, so one device rule applies to both.
- `apply` creates the IFB device only if it does not exist, records that, and rolls back only what it created. It has the same confirm-or-roll-back timer as the firewall, and any failed command rolls everything back.

## Modes

| mode | what it builds | purpose |
|---|---|---|
| `fifo` | HTB at the link rate with a deep byte FIFO | baseline (shows bufferbloat) |
| `cake` | CAKE with per-host isolation (`dual-srchost` / `dual-dsthost`) | production default: fair share |
| `drr` | HTB, then a DRR class per device (quantum 1514) plus a catch-all class, fq_codel leaves | byte-fair round robin |
| `priority` | HTB, then 3 strict priority bands chosen per device or group | shows the starvation risk |
| `safe-priority` | HTB classes guaranteed 50/30/20% with borrowing up to the link | priority without starvation |

Per-device caps (`cap_up_kbit`, `cap_down_kbit`) add a capped HTB class steered by IP in front of any mode. Priority comes from the device's `priority`, else its group's entry in `group_priority`, else `normal`.

## Results (lab, 20 Mbit/s each way, 5 repetitions per cell)

Full tables: `docs/results/qos-lab/report.md`; machine-readable `summary.json`; environment `manifest.json`. Raw iperf3/ping/tc data stays in `~/netshield-results/qos-full` (about 100 run directories).

| scenario | fifo | cake | drr | priority | safe-priority |
|---|---|---|---|---|---|
| fair_up, Jain (3 clients; one uses 4 streams) | 0.980 | **0.999** | 0.999 | 0.333 | 0.867 |
| fair_down, Jain | 0.797 | **0.998** | **1.000** | 0.467 | 0.874 |
| psize_up (1400/200/700 byte UDP), Jain | 0.859 | **0.974** | **0.975** | 0.463 | 0.837 |
| fair_up, ping p50 / p99 under load (ms) | 192 / 212 | **0.4 / 0.6** | 2.1 / 39 | n/a (starved) | 3.3 / 53 |
| fair_up, seconds starved (low client) | 0.4 | 0 | 0 | **4.0 of 4** | 0 |

What it shows:

- **CAKE** keeps near-equal shares and cuts loaded latency from about 190 ms (FIFO) to under 1 ms. It drops more packets (about 1000 per run) because it signals senders early.
- **DRR** is equally fair in bytes, including with unequal packet sizes, but its latency tail is worse than CAKE (p99 up to 39 ms).
- **FIFO** shows bufferbloat and uneven shares.
- **Strict priority** starves lower bands completely: the low client received 0 Mbit/s and its p95 latency was over 5 seconds. This is the expected risk, and the reason `safe-priority` exists.
- **Safe priority** gives roughly the configured 50/30/20 split (about 9.6 / 5.7 / 3.7 Mbit/s of 20) with no starved seconds. Its Jain index is lower because it is unequal by design.
- Host CPU stayed at 1-3% at 20 Mbit/s. This is whole-host busy time, so it says nothing about 1 Gbit/s load.

## Caveats (read before quoting numbers)

- **Some totals exceed the 20 Mbit link** (strict-priority rows about 26-28 Mbit/s, UDP rows about 22). This is a measurement artefact of per-client iperf3 interval accounting when flows starve or data arrives late. It is not shaping leakage: in a strict-priority download run, the LAN interface's own transmit counter measured 19.3 Mbit/s. The benchmark does not yet record the interface counters; adding them is a known follow-up.
- Lab links are virtual with no propagation delay and a lab-chosen 20 Mbit rate, not your real 40 Mbps line. Compare modes with each other; do not treat absolute latency as an ISP prediction. Before real use the rate must be set a few percent below the measured line rate.
- Latency is probed from the last client, which is also a bulk sender (and the low-priority client in priority modes).
- A starved second means below 5% of an equal share.
- Five repetitions; the report shows the standard deviation of Jain's index.

## Reproduce

```
make test         # includes tests/lab/test_qos.sh (39 checks)
make bench-qos    # about 15 minutes; REPS, DUR, WARM, SCENARIOS, MODES, OUT are tunable
```
