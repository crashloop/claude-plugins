# id: base.empty_pw
# about: Accounts with an empty password field by name; locked and hashed ones as counts.
# scope: both
# root: yes

# Never prints a hash: only names with no password at all, and counts.
if [ ! -f /etc/shadow ]; then
    echo 'no /etc/shadow'
    exit 0
fi
awk -F: '
    $2 == "" {print "empty", $1; e++; next}
    $2 ~ /^[!*]/ {l++; next}
    {h++}
    END {print "count empty", e + 0; print "count locked", l + 0; print "count hashed", h + 0}
' /etc/shadow
