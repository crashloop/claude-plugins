# id: base.modules
# about: Loaded kernel module count, the taint flag, and loaded modules no package owns.
# scope: host
# root: yes
# timeout: 30

echo '## count'
grep -c . /proc/modules || true
echo '## tainted'
cat /proc/sys/kernel/tainted
if [ ! -d /var/lib/dpkg/info ]; then
    echo '## unowned'
    echo 'no dpkg database'
    exit 0
fi
# Owned module files, then the module files of this kernel, then the loaded names. A loaded
# module whose file is unowned, or that has no file, is printed.
kver=$(uname -r)
echo '## unowned'
{
    cat /var/lib/dpkg/info/*.list 2>/dev/null
    echo ':files'
    find "/lib/modules/$kver" $IM_PRUNE -xdev -type f -name '*.ko*' -printf '%p\n' 2>/dev/null
    echo ':loaded'
    cat /proc/modules
} | awk '
    function name(p) {sub(/.*\//, "", p); sub(/\.ko.*$/, "", p); gsub(/-/, "_", p); return p}
    $0 == ":files" || $0 == ":loaded" {part = $0; next}
    part == "" {if ($0 ~ /\/modules\//) {p = $0; sub(/^\/usr\//, "/", p); own[p] = 1}; next}
    part == ":files" {
        p = $0; sub(/^\/usr\//, "/", p); m = name(p); file[m] = $0; ok[m] = (p in own); next
    }
    {
        if ($1 in file) {if (!ok[$1]) print "unowned", $1, file[$1]}
        else print "nofile", $1
    }'
