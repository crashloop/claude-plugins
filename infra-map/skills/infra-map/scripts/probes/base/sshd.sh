# id: base.sshd
# about: Effective SSH daemon settings (sshd -T) when sshd is installed; whether it runs.
# scope: both
# root: yes

if command -v sshd >/dev/null 2>&1; then
    echo '## sshd -T'
    sshd -T 2>&1 | sort || true
else
    echo '## sshd -T'
    echo 'not installed'
fi
if command -v pgrep >/dev/null 2>&1; then
    echo '## running'
    pgrep -l -x sshd || echo 'not running'
else
    echo '## running unsupported: no pgrep'
fi
