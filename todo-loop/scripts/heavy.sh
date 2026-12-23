#!/usr/bin/env bash
# heavy: run a memory-heavy command (tests, export, build) only when the machine has room.
#
# Waits for one of HEAVY_SLOTS slots and for MemAvailable >= HEAVY_NEED_GB + HEAVY_RESERVE_GB,
# leaving HEAVY_RAMP_S after a start while that run is still going, so it can grow before
# the next is admitted.
# The command then runs in its own user scope with no memory limit: this script never kills
# it, and the journal records its memory peak. TMPDIR moves off the RAM-backed /tmp to
# ~/.cache/loop-tmp/<worktree>. heavy-watch.sh (started here) pauses runs if memory still
# runs short. Usage: heavy.sh <command> [args...]
set -u
[ $# -gt 0 ] || { echo "usage: heavy.sh <command> [args...]" >&2; exit 2; }
slots=${HEAVY_SLOTS:-2}
need=${HEAVY_NEED_GB:-8}
reserve=${HEAVY_RESERVE_GB:-12}
ramp=${HEAVY_RAMP_S:-60}
state=${HEAVY_STATE:-${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/heavy}
prefix=${HEAVY_PREFIX:-heavy}
here=$(dirname "$(readlink -f "$0")")
mkdir -p "$state"

avail_gb() { awk '/^MemAvailable:/ {print int($2 / 1048576)}' /proc/meminfo; }
# True when a slot other than $1 is held by a running command.
others_running() {
  for j in $(seq 1 "$slots"); do
    [ "$j" = "$1" ] || flock -n "$state/slot$j" true || return 0
  done
  return 1
}

top=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
case "${TMPDIR:-/tmp}" in
  /tmp|/tmp/*|/var/tmp|/var/tmp/*) export TMPDIR="$HOME/.cache/loop-tmp/$(basename "$top")" ;;
esac
mkdir -p "$TMPDIR"

[ -n "${HEAVY_NO_WATCH:-}" ] || "$here/heavy-watch.sh" --ensure

waited=0
while :; do
  for i in $(seq 1 "$slots"); do
    exec 9>"$state/slot$i"
    flock -n 9 || continue
    # One admission at a time, so two waiters cannot both pass the same memory reading.
    exec 8>"$state/admit"
    flock 8
    last=$(stat -c %Y "$state/last-start" 2>/dev/null || echo 0)
    if { [ $(( $(date +%s) - last )) -ge "$ramp" ] || ! others_running "$i"; } \
      && [ "$(avail_gb)" -ge $((need + reserve)) ]; then
      touch "$state/last-start"
      exec 8>&-
      [ "$waited" -gt 0 ] && echo "heavy: started after waiting ${waited}s" >&2
      # fd 9 stays open in the run, so the slot is held until it exits.
      exec systemd-run --user --scope --quiet --collect \
        --unit="$prefix-$(date +%s)-$$" --description="heavy: $*" -- "$@"
    fi
    exec 8>&- 9>&-
  done
  [ "$waited" -eq 0 ] && echo "heavy: waiting for a slot and $((need + reserve)) GB free" >&2
  sleep 5
  waited=$((waited + 5))
done
