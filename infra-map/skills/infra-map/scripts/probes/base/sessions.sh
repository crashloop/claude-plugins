# id: base.sessions
# about: Every login the wtmp file and its rotations hold, in full; the current sessions.
# scope: host
# root: yes
# timeout: 30
# whole: yes
# limit: 16384

# Rotations (a name ending in a digit) come first, the live file last. last cannot read a
# compressed rotation: it is listed under files, not read.
if command -v last >/dev/null 2>&1; then
    echo '## files'
    find /var/log $IM_PRUNE -xdev -maxdepth 1 -type f -name 'wtmp*' -print0 2>/dev/null \
        | xargs -0 -r stat -c '%s %y %n' --
    echo '## last'
    find /var/log $IM_PRUNE -xdev -maxdepth 1 -type f -name 'wtmp*[0-9]' -print0 2>/dev/null \
        | xargs -0 -r -n 1 last -F -w -i -f 2>&1 || true
    find /var/log $IM_PRUNE -xdev -maxdepth 1 -type f -name wtmp -print0 2>/dev/null \
        | xargs -0 -r last -F -w -i -f 2>&1 || true
else
    echo '## last'
    echo 'no last'
fi
echo '## who'
who -u 2>&1 || true
