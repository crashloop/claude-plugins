# id: storage.mdstat
# about: Software RAID state as the kernel reports it (/proc/mdstat).
# scope: host

if [ -r /proc/mdstat ]; then
    cat /proc/mdstat
else
    echo 'no /proc/mdstat: the md driver is not loaded'
fi
