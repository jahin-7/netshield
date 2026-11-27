# Firewall response and quarantine (phase 7)

Lab-validated with a real nftables in the namespace lab (`tests/lab/test_response.sh`, 82 checks, plus 19 unit tests). `netshieldctl response ...`, configured by `configs/response-lab.json` (`--response FILE`).

**NetShield is observe-only by default.** Nothing is blocked until an administrator approves an action. There is no automatic blocking in the code at all; "enable automatic blocking" is not a setting that exists. Adding it would be a separate, later, separately tested change.

## What it can do

| Action | Effect | Needs |
|---|---|---|
| `block-ip NET` | drops forwarded traffic to and from a remote address or network, and inbound traffic to the gateway from it | nothing else |
| `quarantine IP\|MAC` | drops everything a LAN device sends or receives through the gateway; it may only ask the gateway for DHCP | the device in the gateway's neighbour table |
| `block-domain DOMAIN` | adds a temporary deny rule to the DNS filter (phase 4) | `dns apply` afterwards |

Every action has a reason (required), an expiry (required, at most `max_ttl_seconds`, default 1 hour), the requester and approver, an optional source IDS alert id (checked to exist), and an audit id. `block-ip`, `quarantine` and `block-domain` approve and enforce in one step as the named administrator. `propose ...` stores the same request as *pending* with nothing enforced; `approve ID` or `reject ID` decides it later. The dashboard's approval button (phase 10) will use the same pending state.

```
netshieldctl response quarantine 10.99.1.12 --reason "beaconing, finding 17" --ttl 24h --alert 412
netshieldctl response lift 3                  # restore the device with one command
netshieldctl response list | status | audit
netshieldctl response reconcile [--follow]    # end expired actions, reload the table
netshieldctl response release-all             # emergency: remove everything
```

## One table, atomic, self-expiring

All enforcement lives in a single nftables table, `ip netshield_resp`, with its own hooks at priority -10 (ahead of the gateway firewall's table `netshield`, which it never touches). The database holds the truth; every change rebuilds the whole table from the active actions and loads it in one atomic `nft -f` transaction, so a reload never leaves a gap and a failed load changes nothing. Each element also carries its own nft timeout, so **a block ends at its expiry even if no NetShield process is running**; `reconcile` then records the expiry. With nothing active the table does not exist (observe-only is literally the absence of the table).

Re-applying the gateway firewall does not remove blocks (checked). `reconcile` repairs the table if something deleted it (checked) and re-reads quarantined devices' addresses so a device that changed IP stays quarantined; the hardware-address rule also holds in between (checked).

## Management lockout prevention

These are refused when proposed and again when approved, and an action that later overlaps the list is ended by `reconcile`:

- the gateway's LAN and WAN addresses and its upstream router (derived from the gateway configuration, so they cannot be forgotten);
- everything on the configuration's `protected` list (admin hosts, upstream DNS);
- the address of the SSH session running the command (`SSH_CONNECTION`);
- a device whose hardware address matches a protected host, even at another IP;
- the whole LAN, `0.0.0.0/0`, loopback, multicast, link-local, broadcast, anything broader than `min_block_prefix_len` (/24), and any network containing a protected address. Devices inside the LAN are quarantined, not blocked.

In the ruleset, traffic from protected hosts and replies to connections they started are accepted before any drop. A blocked remote still cannot start a connection to a protected host. `max_active` caps how many actions can be open at once.

## Recovery

- `netshieldctl response release-all` removes the table first (it works with a damaged database) and then marks active actions lifted.
- `sudo scripts/recovery/release-all.sh` does the same with only `nft`: no NetShield binary, no database, no network. It deletes the one table `netshield_resp` and nothing else. Run it from a console if the gateway is reachable only locally, then `response reconcile`/`release-all` once the CLI works again. Tested in the lab.
- Out of band, with nothing but a shell: `nft delete table ip netshield_resp`.
- `response status` warns when the table and the database disagree.

## Test results

- Proposal, rejection and refusal enforce nothing and leave no table.
- Approve blocks both lan2 and lan3 from the remote while another remote and the protected admin host are unaffected; `lift` restores access; the table disappears when nothing is active.
- 13 lockout attempts (gateway, WAN, upstream, protected list, `0.0.0.0/0`, LAN, loopback, containing networks, quarantining the admin host...) are refused, a missing reason and an over-long expiry are refused, and the gateway stays reachable from every client.
- Quarantined lan2 loses the internet and the gateway while lan1 and lan3 are unaffected; it keeps being blocked after changing its IP; `reconcile` follows it; `lift` restores it.
- A one-minute block ended on its own with no reconcile run.
- `release-all`, the standalone recovery script, table deletion behind NetShield's back, and a gateway firewall re-apply all behave as described.
- Unit tests cover partial failure (a failed load marks the action failed and nothing is blocked; a failed lift keeps the action active and says so; a failed DNS rule or a failed load after it is rolled back), expiry with a fake clock, allowlist precedence when the protected list changes, MAC and session-address protection, overlap and limit handling, and the audit trail.

## Limits

Fixed in code after the first version:

- **Randomised MACs:** quarantine now warns when the device's MAC has the locally-administered bit set (the mark of a randomised address) or when no MAC is known, and says what to change on the device. It cannot stop a device that rotates its MAC; it tells you before you rely on it.
- **Who did it:** every audit entry now records the operating-system account that ran the command next to the actor name that was claimed, so a made-up `--actor` is visible.
- **Reboots:** `scripts/systemd/netshield-response.service` runs `response reconcile --follow` with only `CAP_NET_ADMIN`, so blocks return after a reboot and expiries are recorded. It is not installed by anything and was not run under systemd (the lab has no systemd); phase 10.5 installs and tests it. Until then, nothing is enforced after a reboot, on purpose: a gateway that comes up blocking the wrong thing is worse.

Still open, and why:

- **Same-segment traffic is invisible.** The gateway never sees two Wi-Fi devices talk to each other, so quarantine cuts a device off from the internet and the gateway, not from its Wi-Fi neighbours. The fix is on the Cudy, not here: at cutover (phase 12) turn on its client/AP isolation setting (called "AP isolation" or "Isolate clients" on the Wi-Fi page, depending on firmware) and test with two phones that they can no longer ping each other. That also stops casting and printing between devices. Not testable in this lab, which has no access point.
- Domain blocks take effect when the DNS filter is next applied, and so does their expiry; they do not affect DoH/DoT or direct-IP connections.
- Actor names are not authenticated; the OS account is. Real accounts arrive with the dashboard (phase 10).
- Admin hosts keep access to blocked remotes and can reach quarantined devices (replies to their own connections), which is intentional for investigation.
- Phase 6 scores top out around 65 on real attack captures. Any future automatic response must not assume a "high" band exists.
- Only IPv4; IPv6 is blocked at the gateway.
