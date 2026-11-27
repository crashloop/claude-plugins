# id: base.pkg_history
# about: The whole apt history: every rotation in full, oldest file first.
# scope: host
# root: yes
# timeout: 30
# whole: yes
# limit: 16384

# Rotations go highest number (oldest) first, the live file last. Compressed files go
# through zcat, plain ones through cat: busybox zcat -f refuses plain text.
find /var/log/apt $IM_PRUNE -xdev -maxdepth 1 -type f -name 'history.log.*' -print \
    2>/dev/null | awk 'match($0, /history\.log\.[0-9]+/) {
        k = substr($0, RSTART + 12, RLENGTH - 12) + 0
        if (m < k) m = k
    }
    END {for (k = m; 0 <= k; k--) print k}' | while read -r n; do
    f=history.log
    if [ "$n" -gt 0 ]; then
        f="history.log.$n"
    fi
    find /var/log/apt $IM_PRUNE -xdev -maxdepth 1 -type f -name "$f.gz" -print 2>/dev/null \
        | sed 's/^/## file /'
    find /var/log/apt $IM_PRUNE -xdev -maxdepth 1 -type f -name "$f.gz" -print0 2>/dev/null \
        | xargs -0 -r zcat -f -- 2>/dev/null || true
    find /var/log/apt $IM_PRUNE -xdev -maxdepth 1 -type f -name "$f" -print 2>/dev/null \
        | sed 's/^/## file /'
    find /var/log/apt $IM_PRUNE -xdev -maxdepth 1 -type f -name "$f" -print0 2>/dev/null \
        | xargs -0 -r cat -- 2>/dev/null || true
done
