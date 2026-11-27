# id: base.pam
# about: PAM modules the configuration uses, and PAM module files no package owns.
# scope: host
# root: yes

echo '## in use'
grep -h -s -E '^[[:space:]]*-?(auth|account|session|password)[[:space:]]' /etc/pam.d/* \
    /etc/pam.conf | awk '
    {
        for (i = 2; i <= NF; i++) if ($i ~ /\.so$/ || $i ~ /^pam_/) {print $i; break}
    }' | sort | uniq -c
if [ ! -d /var/lib/dpkg/info ]; then
    echo '## unowned'
    echo 'no dpkg database'
    exit 0
fi
# Owned paths first, then the module files; /usr/lib and /lib compare equal (merged /usr).
echo '## unowned'
{
    cat /var/lib/dpkg/info/*.list 2>/dev/null
    echo ':end'
    find /lib/security /lib64/security /lib/*/security /usr/lib/security /usr/lib64/security \
        /usr/lib/*/security $IM_PRUNE -xdev -name '*.so' -printf '%p\n' 2>/dev/null
} | awk '
    $0 == ":end" {done = 1; next}
    done == 0 {if ($0 ~ /\/security\//) {p = $0; sub(/^\/usr\//, "/", p); own[p] = 1}; next}
    {
        p = $0; sub(/^\/usr\//, "/", p)
        if (!(p in own) && !(p in seen)) {seen[p] = 1; print "unowned", $0}
    }'
