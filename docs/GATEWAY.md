# Gateway routing and device inventory (phase 2)

Phase 2 works only inside the namespace lab (`--mode lab`). Physical interfaces are refused by validation and by the mode flag.

## Configuration

`configs/lab.json` declares one WAN and one LAN interface, NAT, and the LAN DHCP pool. Roles are configuration, so the same model describes the final topology later. IPv6 must be `"block"`. Interface names must match the mode's policy (`nsl-*` in lab mode); the policy comes from the command line, never from the file.

## Commands

```
netshieldctl --config FILE --state-dir DIR <command>
  validate | plan | apply [--rollback-after D] [--auto-confirm] | confirm
  rollback | status | cleanup | dhcp start|stop
  devices scan|list|name MAC NAME|group MAC GROUP
  backup create FILE | restore FILE
```

- `plan` prints the exact ruleset and steps; it changes nothing.
- `apply` records the previous NetShield tables and `ip_forward`, loads the ruleset in one atomic nft transaction, enables forwarding, runs a health check, then waits for `confirm`. If it is not confirmed within `--rollback-after` (default 60s), or the health check fails, it rolls back by itself.
- Only the tables `ip netshield` and `ip6 netshield6` are touched. The host ruleset is never flushed.
- After a crash or kill during apply, `rollback` restores the recorded state.
- IPv6 forwarding is dropped by the `netshield6` table.

## Device inventory

Sources are the dnsmasq lease file and the neighbour table (`ip -j neigh`). The owner assigns a display name and one of: family, room, student, guest, work, iot, unassigned. Names and groups survive later sightings. Only metadata is stored (MAC, IP, hostname, timestamps).

## Backup

`backup create` writes the gateway config and device inventory to a 0600 file with a SHA-256 checksum and refuses to overwrite. `backup restore` verifies the checksum and re-validates the configuration before changing anything. It does not apply the ruleset; run `apply` afterwards.

## Lab-only details

- Inside the lab's user namespace `setgroups(2)` is denied, which makes dnsmasq abort while dropping privileges. `scripts/lab/nosetgroups.c` is a shim preloaded only by `lab-exec` to work around that. It is not used outside the lab.
- The lab gateway starts with forwarding off unless `LAB_PRENAT=1`, so NetShield has to provide forwarding and NAT itself.

## Tests

`make test` runs the Go unit tests, the lab tests, and `tests/lab/test_gateway.sh` (52 checks covering apply, NAT, rollback, the confirm timer, an interrupted apply, DHCP, device scan, backup and restore, non-lab interface refusal, and the host network being unchanged).
