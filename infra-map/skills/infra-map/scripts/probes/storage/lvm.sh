# id: storage.lvm
# about: LVM physical volumes, volume groups and logical volumes, sizes in bytes.
# scope: host
# root: yes
# needs: lvs

# --readonly: no change, no activation and no metadata update (lvm(8)).
echo '## physical volumes'
pvs --readonly --units b --nosuffix 2>&1 || true
echo '## volume groups'
vgs --readonly --units b --nosuffix 2>&1 || true
echo '## logical volumes'
lvs -a --readonly --units b --nosuffix 2>&1 || true
