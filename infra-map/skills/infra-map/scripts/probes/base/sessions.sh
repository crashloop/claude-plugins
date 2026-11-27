# id: base.sessions
# about: The last 50 logins with full times and addresses, and the current sessions.
# scope: host
# root: yes

echo '## last'
if command -v last >/dev/null 2>&1; then
    last -n 50 -F -w -i 2>&1 || true
else
    echo 'no last'
fi
echo '## who'
who -u 2>&1 || true
