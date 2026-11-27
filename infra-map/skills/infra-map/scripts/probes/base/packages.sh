# id: base.packages
# about: Installed packages: name, version, source name, source version, status (tabs).
# scope: both
# limit: 1024

if command -v dpkg-query >/dev/null 2>&1; then
    echo '## dpkg'
    dpkg-query -W -f \
'${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n'
elif [ -f /lib/apk/db/installed ]; then
    # apk records: P name, V version, o origin (source) package; blank line between.
    echo '## apk'
    awk -F: '
        $1 == "P" {p = substr($0, 3)}
        $1 == "V" {v = substr($0, 3)}
        $1 == "o" {o = substr($0, 3)}
        $0 == "" && p != "" {print p "\t" v "\t" o "\t" v "\tii"; p = ""; v = ""; o = ""}
        END {if (p != "") print p "\t" v "\t" o "\t" v "\tii"}' /lib/apk/db/installed
else
    exit 127
fi
