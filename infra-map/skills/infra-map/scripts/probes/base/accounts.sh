# id: base.accounts
# about: Accounts as name:uid:gid:home:shell (no GECOS); members of sudo, admin, docker.
# scope: both

# The local files only: getent could ask a directory (LDAP, SSSD) over the network.
echo '## passwd'
awk -F: '{print $1 ":" $3 ":" $4 ":" $6 ":" $7}' /etc/passwd
echo '## groups'
grep -E '^(sudo|admin|docker|wheel):' /etc/group || true
