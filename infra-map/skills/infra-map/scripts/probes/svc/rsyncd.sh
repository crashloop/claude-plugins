# id: svc.rsyncd
# about: rsync daemon config (rsyncd.conf, rsyncd.d) and the mode of each secrets file.
# scope: both
# root: prefer
# limit: 1024

if [ ! -e /etc/rsyncd.conf ] && [ ! -d /etc/rsyncd.d ]; then
    exit 127
fi
echo '## config'
grep -H -s -v -E '^[[:space:]]*(#|$)' /etc/rsyncd.conf /etc/rsyncd.d/* || true
# A secrets file is only listed (ls), never opened.
echo '## secrets files'
grep -h -s -E '^[[:space:]]*secrets file[[:space:]]*=' /etc/rsyncd.conf /etc/rsyncd.d/* \
    | sed 's/^[^=]*=[[:space:]]*//' | sort -u | while read -r path; do
    if im_skip "$path"; then
        echo "$path excluded"
    elif [ -e "$path" ]; then
        ls -ldn -- "$path"
    else
        echo "$path absent"
    fi
done
