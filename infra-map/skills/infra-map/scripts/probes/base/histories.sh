# id: base.histories
# about: Shell history files with size and date; top 40 commands; every line of each file.
# scope: both
# root: yes
# timeout: 30
# whole: yes
# limit: 16384

# Every line is printed: the full mask on the host and the second check handle secrets.
echo '## files'
find /root /home $IM_PRUNE -xdev -maxdepth 2 -type f -name '.*_history' \
    -print0 2>/dev/null | xargs -0 -r stat -c '%u %s %y %n' --
echo '## top commands'
find /root /home $IM_PRUNE -xdev -maxdepth 2 -type f -name '.*_history' -print0 2>/dev/null \
    | xargs -0 -r cat -- | grep -v '^#' \
    | sed -e 's/^: [0-9]*:[0-9]*;//' -e 's/[[:space:]]*$//' | sort | uniq -c | sort -rn \
    | head -n 40
echo '## lines'
find /root /home $IM_PRUNE -xdev -maxdepth 2 -type f -name '.*_history' -print0 2>/dev/null \
    | xargs -0 -r grep -H -v -e '^#' -- || true
