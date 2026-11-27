# id: base.startup
# about: Shell start-up file lines that download, decode, open a socket or run eval.
# scope: both
# root: yes

# The pattern is spelt out in each grep: the lint lets no expansion reach a command xargs
# runs. Only start-up file names are read in homes, never other dot files.
echo '## system'
grep -H -n -s -E -e 'curl|wget|fetch |nc |ncat|socat|/dev/tcp|/dev/udp|base64|xxd' \
    -e 'openssl enc|eval|python[23]? -c|perl -e|bash -i|sh -i' /etc/profile /etc/bash.bashrc \
    /etc/bashrc /etc/environment /etc/profile.d/* /etc/zsh/zshrc /etc/zsh/zprofile \
    | cut -c1-300 || true
echo '## homes'
find /root /home $IM_PRUNE -xdev -maxdepth 2 -name '.*profile' -type f -print0 2>/dev/null \
    | xargs -0 -r grep -H -n -s -E -e 'curl|wget|fetch |nc |ncat|socat|/dev/tcp|/dev/udp' \
        -e 'base64|xxd|openssl enc|eval|python[23]? -c|perl -e|bash -i|sh -i' -- \
    | cut -c1-300
find /root /home $IM_PRUNE -xdev -maxdepth 2 -name '.*shrc' -type f -print0 2>/dev/null \
    | xargs -0 -r grep -H -n -s -E -e 'curl|wget|fetch |nc |ncat|socat|/dev/tcp|/dev/udp' \
        -e 'base64|xxd|openssl enc|eval|python[23]? -c|perl -e|bash -i|sh -i' -- \
    | cut -c1-300
find /root /home $IM_PRUNE -xdev -maxdepth 2 -name '.*login' -type f -print0 2>/dev/null \
    | xargs -0 -r grep -H -n -s -E -e 'curl|wget|fetch |nc |ncat|socat|/dev/tcp|/dev/udp' \
        -e 'base64|xxd|openssl enc|eval|python[23]? -c|perl -e|bash -i|sh -i' -- \
    | cut -c1-300
