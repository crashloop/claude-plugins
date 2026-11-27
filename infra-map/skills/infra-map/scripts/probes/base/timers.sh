# id: base.timers
# about: systemd timers, the length of the at queue, and the active anacrontab lines.
# scope: host

if command -v systemctl >/dev/null 2>&1; then
    echo '## timers'
    systemctl list-timers --all --no-pager 2>&1 || true
fi
echo '## at queue'
if command -v atq >/dev/null 2>&1; then
    atq 2>/dev/null | wc -l
else
    echo 'no atq'
fi
echo '## anacrontab'
grep -s -v -E '^[[:space:]]*(#|$)' /etc/anacrontab || true
