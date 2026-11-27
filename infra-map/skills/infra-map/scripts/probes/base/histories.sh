# id: base.histories
# about: Shell history files with size and date; top 40 commands; last 200 lines per file.
# scope: both
# root: yes
# timeout: 30

# Lines that may hold a secret are dropped here, before the mask sees anything. In the last
# lines the file name is searched too: a matching name drops lines, never adds them.
pat='-p[^ ]{3,}|pass|secret|token|apikey|api_key|key=|identified by|authorization|bearer'
pat="$pat|curl.* -u |://[^ /]*:[^ /]*@|akia|begin .*private|sshpass"
echo '## files'
find /root /home $IM_PRUNE -xdev -maxdepth 2 -type f -name '.*_history' \
    -print0 2>/dev/null | xargs -0 -r stat -c '%u %s %y %n' --
echo '## top commands'
find /root /home $IM_PRUNE -xdev -maxdepth 2 -type f -name '.*_history' -print0 2>/dev/null \
    | xargs -0 -r cat -- | grep -v -i -E -e "$pat" | grep -v '^#' \
    | sed -e 's/^: [0-9]*:[0-9]*;//' -e 's/[[:space:]]*$//' | sort | uniq -c | sort -rn \
    | head -n 40
echo '## last lines'
find /root /home $IM_PRUNE -xdev -maxdepth 2 -type f -name '.*_history' -print0 2>/dev/null \
    | xargs -0 -r grep -H -v -e '^#' -- | grep -v -i -E -e "$pat" | awk '
    function out(    i, s) {
        s = 1
        if (200 < n) s = n - 199
        for (i = s; i <= n; i++) print b[i % 200]
    }
    {
        f = substr($0, 1, index($0, ":") - 1)
        if (f != cur) {out(); cur = f; n = 0}
        n++
        b[n % 200] = $0
    }
    END {out()}'
