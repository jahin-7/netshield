# Namespace lab

A disposable virtual network that runs entirely inside a private user, network and mount namespace. Nothing on the host network is touched.

## One-time setup (needs sudo, run by the owner)

```
sudo scripts/setup/root-setup.sh             # install
sudo scripts/setup/root-setup.sh --uninstall # remove
```

It installs packages, a root-owned copy of `unshare` that only the owner can execute, and an AppArmor profile that lets only that helper create user namespaces. Ubuntu restricts unprivileged user namespaces by default; this relaxes that for the owner's account only through the helper. The risk: any program running as the owner can use the helper to create namespaces.

## DNS phase setup (needs sudo, run by the owner)

```
sudo scripts/setup/root-setup-dns.sh             # install
sudo scripts/setup/root-setup-dns.sh --uninstall # remove the lab copies
```

It refreshes the package index, installs `unbound`, disables the system `unbound` service, and copies `unbound` and `unbound-checkconf` into the root-owned lab helper directory (runnable only by the owner) so they run in the lab without Ubuntu's AppArmor profile for `/usr/sbin/unbound`. `tests/lab/test_dns.sh` needs it.

## IDS phase setup (needs sudo, run by the owner)

```
sudo scripts/setup/root-setup-ids.sh
```

It installs `suricata` and `suricata-update` with apt (about 37 packages, mostly small DPDK libraries) and disables the `suricata` system service so only NetShield-managed instances run. Suricata has no AppArmor profile on this system, so it runs in the lab directly. `tests/lab/test_ids.sh` and `tests/lab/test_corr.sh` need it.

## Zeek (optional, needs sudo, run by the owner)

```
sudo scripts/setup/root-setup-zeek.sh
sudo scripts/setup/root-setup-zeek.sh --uninstall
```

Zeek is not in Ubuntu's repositories. The script adds the Zeek project's own repository (openSUSE build service, which does serve Ubuntu 26.04) with a dedicated keyring trusted only for that repository, then installs `zeek-lts-core` (about 55 MB under `/opt/zeek`, no service). The risk is trusting a third-party repository as root; the script prints the key fingerprint for you to check. `tests/lab/test_corr.sh` uses it when present.

## File scanning phase (needs sudo, run by the owner)

```
sudo /home/jahin7/netshield/scripts/setup/root-setup-scan.sh
```

Installs `clamav`, `clamav-daemon`, `clamav-freshclam` and `yara`, disables the packaged `clamav-daemon` service (NetShield runs its own unprivileged, on-demand clamd), downloads the signature database once and leaves the updater service running. 
Two more root steps make the store `noexec` and let the AppArmor-confined clamd use it:

```
sudo /home/jahin7/netshield/scripts/setup/root-setup-scan-mount.sh
sudo /home/jahin7/netshield/scripts/setup/root-setup-scan-apparmor.sh
```

`tests/lab/test_scan.sh` needs all three and uses no namespace.

## Endpoint telemetry phase (needs sudo once, run by the owner)

```
sudo /home/jahin7/netshield/scripts/setup/root-setup-podman.sh
```

Installs rootless podman with `slirp4netns`, `passt` and `uidmap`, and enables no system service. `tests/lab/test_endpoint.sh` then builds two images from Wazuh's own apt repository (`tests/lab/wazuh/Dockerfile`, 1.4 GB for the manager, first run only, needs the network) and runs a real Wazuh 4.14.11 manager and agent in one pod as your user. The Wazuh repository key's fingerprint is printed during the build (at the time of writing: `0DCF CA55 47B1 9D2A 6099 5060 96B3 EE5F 2911 1145`, "Wazuh Signing Key", expiring 2027-05-15); compare it with Wazuh's documentation. Remove everything with `podman pod rm -f nsl-wazuh; podman rmi nsl-wazuh-manager nsl-wazuh-agent`.

## Dashboard phase

Needs Node and npm (already present) and the scan setup above for the scanner checks. `tests/lab/test_dashboard.sh` builds the dashboard (`npm ci`, `npm run build` in `apps/dashboard`) and runs the real server and a scripted client in the lab; it needs no new system package. Frontend dependencies are pinned in `apps/dashboard/package-lock.json`; `make web-audit` runs `npm audit`.

## Response phase

`tests/lab/test_response.sh` needs no extra packages. `scripts/recovery/release-all.sh` is the standalone recovery script (root, only deletes the `netshield_resp` table); the test runs it inside the lab.

## Use

```
make lab-up      # build the topology
scripts/lab/lab-exec lan1 ping -c1 10.99.100.1
make lab-down    # remove everything
make test        # Go tests plus lab integration tests
```

## Topology

`nsl-lan1..3` (10.99.1.11-13) -> bridge `nsl-br0` in `nsl-gw` (10.99.1.1, NAT) -> `nsl-wan` (10.99.0.1, simulated internet 10.99.100.1).

## Safety guards

- Every namespace and interface is named `nsl-*`; any other name is refused (`lab_check_name`).
- Network-changing code refuses to run outside the lab user namespace (`lab_require_userns`).
- NAT and forwarding live in a lab-owned nftables table inside the gateway namespace.
- `make test` compares host links, addresses and routes before and after.
