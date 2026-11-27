# id: base.histories
# about: Shell history files with size and date; top 40 commands; every line of each file.
# scope: both
# root: yes
# timeout: 30
# whole: yes
# limit: 16384

# Every line is printed: the full mask on the host and the second check handle secrets.
# Each command starts its own line (a count on the line before, a file on a `## file`
# line), because the mask reads a command from the start of a line.
echo '## files'
find /root /home $IM_PRUNE -xdev -maxdepth 2 -type f -name '.*_history' \
    -print0 2>/dev/null | xargs -0 -r stat -c '%u %s %y %n' --
echo '## top commands'
find /root /home $IM_PRUNE -xdev -maxdepth 2 -type f -name '.*_history' -print0 2>/dev/null \
    | xargs -0 -r cat -- | grep -v '^#' \
    | sed -e 's/^: [0-9]*:[0-9]*;//' -e 's/[[:space:]]*$//' | sort | uniq -c | sort -rn \
    | head -n 40 | awk '{n = $1; sub(/^ *[0-9]+ /, ""); print "count " n; print}'
find /root /home $IM_PRUNE -xdev -maxdepth 2 -type f -name '.*_history' -print0 2>/dev/null \
    | xargs -0 -r awk 'FNR == 1 {print "## file " FILENAME} !/^#/' || true
