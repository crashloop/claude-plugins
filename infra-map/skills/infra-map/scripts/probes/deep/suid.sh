# id: deep.suid
# about: SUID and SGID files of the local file systems, each with its package or unowned.
# scope: both
# root: yes
# cost: heavy
# timeout: 600
# limit: 1024

# One walk per local mount; overlay only as a container's root. A path dpkg does not know
# is tried once more without /usr (merged /usr). Rows: owner, then ls -ldn.
set -f
mounts=$(awk 'index($2, "\\") == 0 && ($3 == "ext2" || $3 == "ext3" || $3 == "ext4" ||
    $3 == "xfs" || $3 == "btrfs" || $3 == "zfs" || $3 == "f2fs" ||
    ($3 == "overlay" && $2 == "/")) {print $2}' /proc/self/mounts | sort -u)
dpkg=
if command -v dpkg >/dev/null 2>&1; then
    dpkg=1
else
    echo '## owner unsupported: no dpkg'
fi
files=$(for m in $mounts; do
    if ! im_skip "$m"; then
        find "/${m#/}" $IM_PRUNE -xdev -type f \( -perm -4000 -o -perm -2000 \) -print \
            2>/dev/null
    fi
done | sort -u)
echo '## setuid and setgid files'
if [ -n "$files" ]; then
    printf '%s\n' "$files" | while read -r f; do
        owner=unknown
        if [ -n "$dpkg" ]; then
            owner=$(dpkg -S -- "$f" 2>/dev/null | grep -v '^diversion' | head -n 1 \
                | sed 's/: .*//')
            case "$f" in
                /usr/*)
                    if [ -z "$owner" ]; then
                        owner=$(dpkg -S -- "${f#/usr}" 2>/dev/null | grep -v '^diversion' \
                            | head -n 1 | sed 's/: .*//')
                    fi
                    ;;
            esac
            owner=${owner:-unowned}
        fi
        printf '%s\t%s\n' "$owner" "$(ls -ldn -- "$f")"
    done
fi
