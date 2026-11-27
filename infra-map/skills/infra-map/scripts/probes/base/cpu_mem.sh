# id: base.cpu_mem
# about: Load average, memory in bytes, and the 25 heaviest processes by CPU and by memory.
# scope: both

# procps ps first, with numeric uids (a user name can need a directory lookup). When it
# fails or prints nothing (busybox), busybox ps, which has no sort.
echo '## loadavg'
cat /proc/loadavg
echo '## memory'
if command -v free >/dev/null 2>&1; then
    free -b
else
    cat /proc/meminfo
fi
cpu=$(ps -e -o pid,uid,pcpu,pmem,rss,etime,comm --sort=-pcpu 2>/dev/null | head -n 26)
mem=$(ps -e -o pid,uid,pcpu,pmem,rss,etime,comm --sort=-rss 2>/dev/null | head -n 26)
if [ -n "$cpu" ] && [ -n "$mem" ]; then
    echo '## by cpu'
    printf '%s\n' "$cpu"
    echo '## by memory'
    printf '%s\n' "$mem"
else
    echo '## by cpu unsupported: this ps cannot sort'
    echo '## by memory unsupported: this ps cannot sort'
    plain=$(ps -o pid,user,vsz,rss,comm 2>/dev/null | head -n 101)
    if [ -n "$plain" ]; then
        echo '## processes'
        printf '%s\n' "$plain"
    else
        echo '## processes unsupported: ps knows neither form'
    fi
fi
