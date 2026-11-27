# id: base.cpu_mem
# about: Load average, memory in bytes, and the 25 heaviest processes by CPU and by memory.
# scope: both

echo '## loadavg'
cat /proc/loadavg
echo '## memory'
if command -v free >/dev/null 2>&1; then
    free -b
else
    cat /proc/meminfo
fi
if ps -e -o pid= >/dev/null 2>&1; then
    echo '## by cpu'
    ps -e -o pid,user,pcpu,pmem,rss,etime,comm --sort=-pcpu | head -n 26
    echo '## by memory'
    ps -e -o pid,user,pcpu,pmem,rss,etime,comm --sort=-rss | head -n 26
else
    echo '## processes'
    ps 2>/dev/null | head -n 26
fi
