# id: svc.supervisor
# about: supervisord program, group and include sections, and supervisorctl status.
# scope: both
# root: prefer

if [ ! -e /etc/supervisor/supervisord.conf ] && [ ! -e /etc/supervisord.conf ] \
    && [ ! -d /etc/supervisor/conf.d ] && [ ! -d /etc/supervisord.d ]; then
    exit 127
fi
echo '## programs'
find /etc/supervisor /etc/supervisord.conf /etc/supervisord.d $IM_PRUNE -xdev -maxdepth 2 \
    -type f -print0 2>/dev/null | xargs -0 -r awk '
    /^[ \t]*[;#]/ || /^[ \t]*$/ {next}
    /^[ \t]*\[/ {
        s = $0
        sub(/^[ \t]*\[/, "", s)
        sub(/[:\]].*/, "", s)
        keep = s == "program" || s == "group" || s == "eventlistener" ||
            s == "fcgi-program" || s == "include"
    }
    keep {print FILENAME ": " $0}'
# The interpreter must not write bytecode files on the target.
if command -v supervisorctl >/dev/null 2>&1; then
    echo '## status'
    PYTHONDONTWRITEBYTECODE=1 supervisorctl status 2>&1 || true
else
    echo '## status unsupported: no supervisorctl'
fi
