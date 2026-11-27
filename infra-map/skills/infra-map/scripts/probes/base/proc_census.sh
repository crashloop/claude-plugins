# id: base.proc_census
# about: Process count per user and command, most frequent first.
# scope: both

echo '## total'
ls /proc | grep -c '^[0-9][0-9]*$' || true
echo '## per user and command'
if ps -e -o pid= >/dev/null 2>&1; then
    ps -e -o user:32=,comm= | sort | uniq -c | sort -rn | head -n 200
else
    ps -o user,comm 2>/dev/null | awk 'NR != 1 {print $1, $2}' | sort | uniq -c \
        | sort -rn | head -n 200
fi
