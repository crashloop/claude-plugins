#!/usr/bin/env bash
# heavy-watch: pause heavy runs instead of letting the machine swap or oomd kill the session.
#
# Every HEAVY_WATCH_S seconds: if MemAvailable < HEAVY_FLOOR_GB, freeze the newest running
# heavy-*.scope; once MemAvailable >= HEAVY_RESUME_GB, thaw the oldest frozen one. Frozen
# runs keep their memory and resume where they stopped (timing-sensitive tests may then
# time out). `heavy-watch.sh --ensure` starts it once as the user service heavy-watch.
set -u
floor=${HEAVY_FLOOR_GB:-6}
resume=${HEAVY_RESUME_GB:-14}
every=${HEAVY_WATCH_S:-2}
prefix=${HEAVY_PREFIX:-heavy}

if [ "${1:-}" = "--ensure" ]; then
  systemctl --user is-active --quiet heavy-watch.service && exit 0
  systemd-run --user --quiet --unit=heavy-watch --collect -p Restart=on-failure \
    "$(readlink -f "$0")" 2>/dev/null || true
  exit 0
fi

avail_gb() { awk '/^MemAvailable:/ {print int($2 / 1048576)}' /proc/meminfo; }
# <prefix>-<epoch>-<pid>.scope names sort by start time.
scopes() {
  systemctl --user list-units --type=scope --no-legend --plain "$prefix-*.scope" \
    | awk '{print $1}' | sort -t- -k2,2n
}
freezer() { systemctl --user show -p FreezerState --value "$1"; }

while :; do
  avail=$(avail_gb)
  if [ "$avail" -lt "$floor" ]; then
    for s in $(scopes | tac); do
      if [ "$(freezer "$s")" = running ]; then
        systemctl --user freeze "$s" && echo "froze $s (MemAvailable ${avail} GB)"
        break
      fi
    done
  elif [ "$avail" -ge "$resume" ]; then
    for s in $(scopes); do
      if [ "$(freezer "$s")" = frozen ]; then
        systemctl --user thaw "$s" && echo "thawed $s (MemAvailable ${avail} GB)"
        break
      fi
    done
  fi
  sleep "$every"
done
