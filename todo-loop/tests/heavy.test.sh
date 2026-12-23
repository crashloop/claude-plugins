#!/usr/bin/env bash
# Self-check for scripts/heavy.sh and scripts/heavy-watch.sh with tiny commands only.
set -u
here=$(dirname "$(readlink -f "$0")")
heavy=$here/../scripts/heavy.sh
watch=$here/../scripts/heavy-watch.sh
# The heavytest prefix keeps the watcher checks away from real runs.
export HEAVY_STATE=$(mktemp -d) HEAVY_NO_WATCH=1 HEAVY_PREFIX=heavytest
export HEAVY_RAMP_S=0 HEAVY_RESERVE_GB=0 HEAVY_NEED_GB=0
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fail=1; fi; }

out=$(TMPDIR=/tmp "$heavy" sh -c 'echo "$TMPDIR"; grep -o "heavytest-[0-9]*-[0-9]*.scope" /proc/self/cgroup')
check "TMPDIR moves to disk" "$(echo "$out" | head -1 | grep -c "$HOME/.cache/loop-tmp/")" 1
check "runs in its own heavy scope" "$(echo "$out" | tail -1 | grep -c '^heavytest-')" 1
"$heavy" sh -c 'exit 7'; check "passes the exit code through" "$?" 7

HEAVY_NEED_GB=100000 timeout 7 "$heavy" true 2>/dev/null
check "waits while memory is short" "$?" 124

HEAVY_SLOTS=1 "$heavy" sleep 8 &
sleep 2
HEAVY_SLOTS=1 timeout 4 "$heavy" true 2>/dev/null
check "waits for a free slot" "$?" 124
wait

touch "$HEAVY_STATE/last-start"
HEAVY_RAMP_S=3600 timeout 4 "$heavy" true 2>/dev/null
check "no ramp wait when nothing else runs" "$?" 0
"$heavy" sleep 8 &
sleep 2
HEAVY_RAMP_S=3600 timeout 4 "$heavy" true 2>/dev/null
check "ramp wait while another run grows" "$?" 124
wait

"$heavy" sleep 30 &
sleep 2
unit=$(systemctl --user list-units --type=scope --no-legend --plain 'heavytest-*.scope' | awk '{print $1}' | tail -1)
HEAVY_FLOOR_GB=100000 HEAVY_RESUME_GB=100000 timeout 5 "$watch" >/dev/null
check "watcher freezes when memory is short" "$(systemctl --user show -p FreezerState --value "$unit")" frozen
HEAVY_FLOOR_GB=0 HEAVY_RESUME_GB=0 timeout 5 "$watch" >/dev/null
check "watcher thaws when memory recovers" "$(systemctl --user show -p FreezerState --value "$unit")" running
systemctl --user stop "$unit"; wait 2>/dev/null

rm -rf "$HEAVY_STATE"
exit $fail
