# id: base.proc_census
# about: Process count per user and command, most frequent first.
# scope: both

# procps ps with numeric uids (a user name can need a directory lookup); when it fails or
# prints nothing, busybox ps, whose user names come from the local files.
echo '## total'
ls /proc | grep -c '^[0-9][0-9]*$' || true
census=$(ps -e -o uid=,comm= 2>/dev/null | sort | uniq -c | sort -rn | head -n 200)
echo '## per user and command'
if [ -n "$census" ]; then
    printf '%s\n' "$census"
else
    ps -o user,comm 2>/dev/null | awk 'NR != 1 {print $1, $2}' | sort | uniq -c \
        | sort -rn | head -n 200
fi
