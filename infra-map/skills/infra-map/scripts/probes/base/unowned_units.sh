# id: base.unowned_units
# about: Unit files and init scripts that no package owns, with their date; rc.local lines.
# scope: host
# root: yes
# timeout: 30

if [ ! -d /var/lib/dpkg/info ]; then
    echo 'no dpkg database'
    exit 127
fi
# Owned paths first, then the found files; /usr/lib and /lib compare equal (merged /usr).
echo '## unowned'
{
    cat /var/lib/dpkg/info/*.list 2>/dev/null
    echo ':end'
    find /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system /etc/init.d \
        $IM_PRUNE -xdev -type f -print0 2>/dev/null | xargs -0 -r stat -c '%y %n' --
} | awk '
    $0 == ":end" {done = 1; next}
    done == 0 {p = $0; sub(/^\/usr\//, "/", p); own[p] = 1; next}
    {
        f = $0
        for (i = 0; i < 3; i++) f = substr(f, index(f, " ") + 1)
        p = f; sub(/^\/usr\//, "/", p)
        if (!(p in own) && !(p in seen)) {seen[p] = 1; print $1, f}
    }'
echo '## rc.local'
grep -s -v -E '^[[:space:]]*(#|$)' /etc/rc.local || true
