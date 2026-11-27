# id: base.preload
# about: The library preload file, and LD_PRELOAD lines in environment and start-up files.
# scope: both

echo '## ld.so.preload'
if [ -e /etc/ld.so.preload ]; then
    stat -c '%U %a %s %y %n' /etc/ld.so.preload
    cat /etc/ld.so.preload 2>&1 || true
else
    echo 'none'
fi
echo '## LD_PRELOAD'
grep -H -n -s LD_PRELOAD /etc/environment /etc/profile /etc/bash.bashrc /etc/bashrc \
    /etc/profile.d/* /etc/default/* /etc/systemd/system.conf /etc/systemd/system/*.service \
    /etc/systemd/system/*/*.conf | cut -c1-300 || true
