# id: base.sudoers
# about: Active sudoers lines per file, and when the account files last changed.
# scope: both
# root: yes

echo '## sudoers'
grep -H -s -v -E '^[[:space:]]*(#|$)' /etc/sudoers /etc/sudoers.d/* || true
grep -H -s -E '^[#@]include' /etc/sudoers /etc/sudoers.d/* || true
echo '## changed'
stat -c '%y %u:%g %a %n' /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers \
    /etc/sudoers.d /etc/sudoers.d/* 2>/dev/null || true
