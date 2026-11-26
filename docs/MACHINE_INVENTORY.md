# Machine inventory

**Verified** facts were read from the machine on 2026-11-26 (read-only commands). **Assumed** items are marked.

## Host

| Item | Value | Status |
|---|---|---|
| Model | MSI Modern 14 B5M | verified |
| OS | Ubuntu 26.04.1 LTS (desktop session) | verified |
| Kernel | 7.0.0-38-generic | verified |
| CPU | AMD Ryzen 5 5500U, 12 threads | verified |
| RAM | 8 GB installed, about 6.6 GB visible (integrated GPU reserves the rest; BIOS may allow reducing it) | verified / assumed cause |
| Storage | one 238.5 GB NVMe (Kingston) | verified |
| Wired NIC | none built in | verified |
| Wi-Fi | MediaTek MT7921K (Wi-Fi 6E), driver `mt7921e`, interface `wlp1s0` | verified |
| USB | two xhci controllers with 10 Gbps root hubs; vendor spec lists 2x USB-A and 1x USB-C | verified (ports per vendor spec) |
| Current default route | via the Cudy over Wi-Fi, 192.168.10.0/24 | verified |

## Tooling present / absent

Present: `nft`, `tc`, Node. Absent: Go, Docker, Podman, Suricata, Zeek, ClamAV, Unbound, Tailscale.

## To buy / confirm

- Two USB gigabit Ethernet adapters with the RTL8153 chipset (one USB-C, one USB-A). Local availability and price are unverified.
- Optional RAM upgrade when prices fall (confirm whether the RAM is soldered before buying).

## Network equipment

| Item | Value | Status |
|---|---|---|
| Router / AP | Cudy WR3000S (MediaTek MT7981, 1 GbE WAN + 4 GbE LAN, stock AP mode) | verified from public specs |
| Upstream | Exord, PPPoE, nominal 40 Mbps | owner-stated |
| ONU / modem | model and Ethernet handoff unconfirmed | open |
| UPS | owner's mini UPS (powers ONU, intended for Cudy) | owner-stated |
| Households devices | about 10-12, on 2.4 GHz and 5 GHz | owner-stated |

Never record credentials, public IPs, MAC addresses, serial numbers or Wi-Fi names in this repository.
