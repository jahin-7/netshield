#!/usr/bin/env bash
# Emergency recovery: remove every NetShield response block and quarantine.
# It needs no NetShield binary, database or network, so it works from a
# console or a rescue shell when everything else is unreachable. Read it, then:
#   sudo scripts/recovery/release-all.sh
#
# It deletes exactly one nftables table, "netshield_resp", which holds only the
# administrator-approved blocks and quarantines. It does not touch the gateway
# firewall (table "netshield"), NAT, routes, interfaces or DNS. Afterwards run
# `netshieldctl response reconcile` (or `release-all`) so the action database
# agrees that nothing is enforced.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "run with sudo" >&2
  exit 1
fi
command -v nft >/dev/null || { echo "nft not found" >&2; exit 1; }

# "add" first so the delete succeeds whether or not the table exists.
nft -f - <<'NFT'
add table ip netshield_resp
delete table ip netshield_resp
NFT

if nft list table ip netshield_resp >/dev/null 2>&1; then
  echo "FAILED: table netshield_resp is still present" >&2
  exit 1
fi
echo "response enforcement removed (table netshield_resp is gone)."
echo "gateway firewall, NAT and routes were not changed."
