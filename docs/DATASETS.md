# Evaluation on public captures

The correlation rules were checked against real public captures replayed **offline** through Suricata 8.0.3 (full Emerging Threats Open rules, 53,085 loaded) and Zeek 9.0.1, then through the same ingestion and scoring code as live traffic (`cmd/correval`). Nothing was run live and no capture content was executed. Downloaded files live outside the repository and are not committed.

## Sources

| set | use | licence |
|---|---|---|
| DAPT2020 (Hugging Face `Anonymous-Bear/dapt-2020-pcaps`): Monday edge and private captures | benign baseline | not stated on the page |
| DAPT2020 Tuesday edge and private | attack day used to find the weaknesses below | not stated |
| DAPT2020 Wednesday edge | attack day, held out when the Tuesday rules were written | not stated |
| `cha0ss/cyborg-cage4-real-pcap-ids` (9,807 small captures) | attack packets from a simulated environment | MIT |

The DAPT licence is unstated, so the data is used for local evaluation only. Datasets considered but not used: flow-table sets (CIC-IDS2017, UNSW-NB15) carry labels but no per-device DNS or alerts, so they cannot exercise the correlation rules; `Zenodo-ML/Zeek-Flows-ISCX-IDS-2017` (CC-BY-4.0, labelled Zeek flows) was skipped because reading its parquet files needs a library that is not installed.

## Results (final rules)

| capture | raw alerts | findings | levels | corroborated | max score |
|---|---|---|---|---|---|
| Monday edge (benign) | 7 | 4 | 4 low | 0 | 25 |
| Tuesday edge (attacks) | 3,416 | 389 | 379 medium, 10 low | 370 | 65 |
| Wednesday edge (attacks) | 31 | 26 | 9 medium, 17 low | 3 | 60 |

- **Benign day:** no finding above low.
- **Parsing:** real Zeek conn, dns and ssl logs and Suricata dns, tls and flow records were ingested at tens of thousands of records per capture with zero malformed lines. Zeek's `ssl.log` is now exercised on real TLS.
- **Cross-check:** Zeek and Suricata saw about the same number of connections per capture (10,063 and 10,219 on Tuesday).

## What the real data found

1. `direct-ip-connection` fired on every inbound attack alert, which is wrong: an external attacker connecting to a server has no DNS lookup to show. It now applies only when the device started the connection, and inbound alerts say so. The large-upload rule was also changed to count bytes the device sent, whichever side opened the connection.
2. Tuesday's attacks stopped at medium because nothing separated a persistent attacker from a single probe. `persistent-remote` was added. **Caveat:** that was designed after looking at Tuesday, so Tuesday's improvement is not a fair test of it.
3. On Wednesday (held out from rule 2), an `ET ATTACK_RESPONSE Output of id command from HTTP server` alert, a strong sign of a compromised web server, scored only 25-35. `attack-response` was added, which now makes it corroborated. That change was informed by Wednesday, so Wednesday is no longer held out either.

## Limits of this evaluation

- No capture here has per-alert ground truth, so this shows separation between benign and attack days, not precision or recall.
- Scores top out at 65 even on attack days; the high band (70+) was never reached. Any later automatic response must not assume high scores exist yet.
- The DAPT captures are a small enterprise-style network, not a home network. Several benign-day Suricata alerts (for example "MS Terminal Server Traffic on Non-standard Port") would also appear in a household; none scored above low.
- Cyborg captures are mostly internal-to-internal packets, which the gateway view would not see; they only exercised ingestion (23,129 flow records, 2 findings).
- The weights are still hand-set. Do not read the table as tuned accuracy.
