# id: base.ssh_keys
# about: Authorised SSH keys per file: owner, count, type, bits, fingerprint and options.
# scope: both
# root: yes
# mask: named

# Each key is named FILE#LINE. Key comments are never printed; ssh-keygen sees the name.
echo '## files'
find /root /home $IM_PRUNE -xdev -maxdepth 3 -type f -name 'authorized_keys*' \
    -print0 2>/dev/null | xargs -0 -r stat -c '%u %a %s %y %n' --
echo '## keys'
find /root /home $IM_PRUNE -xdev -maxdepth 3 -type f -name 'authorized_keys*' \
    -print0 2>/dev/null \
    | xargs -0 -r awk '
        /^[ \t]*#/ || NF == 0 {next}
        {
            for (i = 1; i <= NF; i++)
                if ($i ~ /^ssh-/ || $i ~ /^ecdsa-/ || $i ~ /^sk-/) break
            if (NF < i) {print "unknown", FILENAME "#" FNR; next}
            opts = "-"
            if (1 < i) {opts = $1; for (j = 2; j < i; j++) opts = opts " " $j}
            print "key", FILENAME "#" FNR, $i, opts
        }'
if command -v ssh-keygen >/dev/null 2>&1; then
    echo '## fingerprints'
    find /root /home $IM_PRUNE -xdev -maxdepth 3 -type f -name 'authorized_keys*' \
        -print0 2>/dev/null \
        | xargs -0 -r awk '
            /^[ \t]*#/ || NF == 0 {next}
            {
                for (i = 1; i <= NF; i++)
                    if ($i ~ /^ssh-/ || $i ~ /^ecdsa-/ || $i ~ /^sk-/) break
                if (i < NF) print $i, $(i + 1), FILENAME "#" FNR
            }' | ssh-keygen -l -f - 2>/dev/null || true
fi
