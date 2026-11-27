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
# Container storage roots are pruned as in deep.filelist: the container walks list those
# files, and the host's dpkg would call every image's setuid binary unowned.
# daemon.json only as a regular file of at most 64 KB: a device or FIFO would hang.
conf=$(find /etc/docker $IM_PRUNE -xdev -maxdepth 1 -name daemon.json -size -65k -type f \
    -print0 2>/dev/null | xargs -0 -r head -c 65536 --)
data=$(printf '%s\n' "$conf" | tr '\n' ' ' \
    | sed -n 's/.*"data-root"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | sed 's,/*$,,')
if [ -n "$conf" ]; then
    state=read
elif [ -e /etc/docker/daemon.json ] || [ -L /etc/docker/daemon.json ]; then
    state=ignored
else
    state=absent
fi
echo "## pruned $(printf '%s\n' $IM_EXCLUDE /var/lib/docker /var/lib/containerd \
    /var/lib/containers $data | tr '\n' ' ')(daemon.json $state)"
files=$(for m in $mounts; do
    if ! im_skip "$m"; then
        find "/${m#/}" $IM_PRUNE \( -path /var/lib/docker -o -path /var/lib/containerd \
            -o -path /var/lib/containers -o -path "${data:-/var/lib/docker}" \) -prune \
            -o -xdev -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null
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
