# id: base.blockdev
# about: Block devices in bytes with model, serial, file system and mount point (JSON).
# scope: host
# needs: lsblk

lsblk -J -b -o NAME,KNAME,TYPE,SIZE,ROTA,MODEL,SERIAL,FSTYPE,MOUNTPOINT,PKNAME 2>/dev/null \
    || lsblk -b -o NAME,KNAME,TYPE,SIZE,ROTA,MODEL,SERIAL,FSTYPE,MOUNTPOINT,PKNAME
