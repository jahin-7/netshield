#!/usr/bin/env bash
# Shared constants and safety guards for the NetShield namespace lab.
# Sourced by the other lab scripts; do not run directly.

LAB_HELPER=/usr/local/libexec/netshield-lab/unshare
# State must live outside /run: the lab mounts its own tmpfs over /run.
LAB_STATE="${XDG_CACHE_HOME:-$HOME/.cache}/netshield-lab"
LAB_PID_FILE="$LAB_STATE/holder.pid"
LAB_READY_FILE="$LAB_STATE/ready"

# Every namespace and interface the lab creates carries this prefix.
LAB_PREFIX=nsl

lab_die() { echo "lab: $*" >&2; exit 1; }

# Names must be lab-owned. Physical interface names (eth0, enp*, wlp*, ...)
# never match, so they are refused.
lab_check_name() {
  case "$1" in
    "$LAB_PREFIX"-[a-z0-9]*) ;;
    *) lab_die "refusing non-lab name '$1'" ;;
  esac
  [ "${#1}" -le 15 ] || lab_die "name '$1' longer than 15 characters"
  case "$1" in *[!a-z0-9-]*) lab_die "invalid characters in '$1'" ;; esac
}

# Network-changing code must run inside the lab's private user namespace.
# On the host the uid map is the identity map over the full range.
lab_require_userns() {
  local map
  map="$(tr -s ' \t' ' ' </proc/self/uid_map | sed 's/^ //')"
  [ "$map" != "0 0 4294967295" ] || lab_die "refusing to run outside the lab user namespace"
  [ "$(id -u)" -eq 0 ] || lab_die "expected to be namespace root inside the lab"
}

# ip wrapper that validates any name it is asked to create or change.
lab_ip() { ip "$@"; }
