# id: base.accounts
# about: Accounts as name:uid:gid:home:shell (no GECOS); members of sudo, admin, docker.
# scope: both

echo '## passwd'
if command -v getent >/dev/null 2>&1; then
    getent passwd | awk -F: '{print $1 ":" $3 ":" $4 ":" $6 ":" $7}'
else
    awk -F: '{print $1 ":" $3 ":" $4 ":" $6 ":" $7}' /etc/passwd
fi
echo '## groups'
if command -v getent >/dev/null 2>&1; then
    getent group sudo admin docker wheel || true
else
    grep -E '^(sudo|admin|docker|wheel):' /etc/group || true
fi
