# Network topology

## Current (untouched until cutover)

```text
Internet -- ONU -- Cudy WR3000S (PPPoE, NAT, DHCP, Wi-Fi) -- all devices
                        |
                  NetShield laptop (Wi-Fi client, 192.168.10.0/24)
```

## Stage 1: software lab (no real network)

Network namespaces and veth pairs inside the laptop: a gateway namespace, a WAN-side namespace, and several LAN clients. No physical interface is named anywhere in lab code.

## Stage 2: physical test, no router changes

```text
Cudy (unchanged) ~~Wi-Fi~~ NetShield laptop --USB Ethernet-- one test device (PC or MacBook)
```

Only the test device is behind NetShield. Everyone else keeps using the Cudy as before.

## Stage 3: target topology A (cutover)

```text
Internet -- ONU --Ethernet--> [adapter WAN] NetShield (PPPoE, nftables, CAKE, DNS, IDS)
                                          [adapter LAN] --Ethernet--> Cudy (AP mode) -- Wi-Fi devices
```

- NetShield dials PPPoE; credentials live only in a root-only file entered by the owner.
- NetShield is the only DHCP and DNS authority. LAN subnet is decided at the Phase 2 plan (the previously considered `192.168.136.0/24` applies to A; B2 keeps `192.168.10.0/24`).
- The Cudy runs AP-only: DHCP, NAT and PPPoE off, management address inside the NetShield LAN.
- IPv6 is blocked at the gateway.

### Optional interim B2 (one-armed gateway)

Cudy keeps PPPoE; NetShield sits on one Ethernet adapter in a Cudy LAN port; the Cudy's DHCP is off and NetShield hands out itself as gateway and DNS. Not enforced (a device with a manual gateway bypasses it). Reverts by turning the Cudy DHCP back on.

## Trust boundaries

1. Internet / ISP -- NetShield WAN interface.
2. NetShield LAN -- household devices (untrusted clients).
3. Admin devices -- reach the dashboard only over the tailnet, via Tailscale Serve on loopback.
4. Control plane (API, workers) -- never required for packet forwarding.

## Cutover and rollback (outline; the full runbook comes with Phase 12)

Before: back up the Cudy settings; confirm the ONU cable path; confirm console access on the laptop. During: evening window, rollback timer of 15 minutes. Rollback: ONU cable back into the Cudy WAN port, restore the Cudy settings backup, re-enable its DHCP.
