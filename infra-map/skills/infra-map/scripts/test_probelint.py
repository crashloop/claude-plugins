"""Tests for the read-only lint of probe bodies."""
import hashlib
import subprocess
import sys

import pytest

import probecmds
import probelint
import probes

HERE = probes.Path(__file__).parent
FIXTURES = HERE / 'fixtures' / 'probes'
SHIPPED = probes.read_allowed(probes.DEFAULT_ALLOWED)


def probe(body, cost='light', limit=None, sidecar=None):
    """Builds a probe around a body, without a file."""
    return probes.Probe(id='t.x', about='x', scope='host', root='no', cost=cost,
                        timeout=10, mask='full', needs=(),
                        limit=limit or (256 if cost == 'light' else 65536), sidecar=sidecar,
                        body=body, path=HERE / 'x.sh')


def problems(body, cost='light', limit=None, sidecar=None, whole=False):
    """Lints a body alone; `sidecar` only says whether the probe has one."""
    found = probelint.check(body, SHIPPED, cost=cost, limit=limit or (
        256 if cost == 'light' else 65536), sidecar=sidecar is not None, whole=whole)
    return [f'line {line}: {msg}' for line, msg in found]


def test_fixture_probes_pass_the_lint():
    allowed = SHIPPED | probes.read_allowed(FIXTURES / 'allowed.txt')
    hashes = probes.read_sidecars(FIXTURES / 'sidecars.sha256')
    for item in probes.load_probes([FIXTURES], allowed, hashes):
        assert probelint.lint(item, allowed, hashes) == [], item.id


def test_shipped_probes_pass_the_lint():
    root = probes.DEFAULT_ALLOWED.parent
    for item in probes.load_probes([root]):
        assert probelint.lint(item, SHIPPED) == [], item.id


@pytest.mark.parametrize('body', [
    'rm -f /tmp/x', 'echo x > /tmp/x', 'cat /etc/hosts | tee /tmp/h', "sed -i s/a/b/ /etc/x",
    'find / -name x -delete', 'systemctl restart nginx', 'docker exec c ls', 'docker rm c',
    'curl http://x', 'mysql -e "DROP TABLE t"', 'smartctl -t short /dev/sda',
    "awk '{print > \"/tmp/x\"}' f", "perl -e 'unlink q(/tmp/x)'", 'ip link set eth0 down',
    'sysctl -w a=b', 'kill 1', 'cat <<EOF\nx\nEOF', 'x=$(touch /tmp/x)', 'nginx -t',
    'cat /var/log/nginx/access.log'])
def test_writes_and_actions_are_refused(body):
    assert problems(body)


@pytest.mark.parametrize('body', [
    'cat /etc/os-release 2>/dev/null', 'ss -H -lntup 2>&1 | head -200 || true',
    "awk -F: '{print $1}' /etc/passwd", 'find /etc -mtime -30 -type f $IM_PRUNE -print',
    'docker ps -a --format "{{json .}}"', 'mysql --no-defaults -N -B -e "SHOW DATABASES"',
    "zcat -f /var/log/auth.log* | awk '/Accepted/{n++} END{print n}'"])
def test_read_only_bodies_pass(body):
    assert problems(body) == []


@pytest.mark.parametrize('body', [
    'eval "ls"', 'exec ls', 'source /etc/profile', '. "$IM_SIDECAR"', '$cmd /etc',
    '"$cmd" /etc', 'x=rm; $x -f /y', 'f() { ls; }', 'echo `rm -f /x`', 'echo "$(rm -f /x)"',
    'echo ${x:-$(rm -f /x)}', 'if true; then rm -f /x; fi', 'while read l; do rm "$l"; done',
    'case $a in x) rm -f /y;; esac', 'echo $(case a in a) rm -f /y;; esac)',
    'true && rm -f /x', '! rm -f /x', '{ rm -f /x; }', '(rm -f /x)', 'for f in a; do rm; done',
    'nice -n 5 rm -f /x', 'ionice -c3 rm /x', 'xargs rm', 'command rm /x', 'r\\m /x',
    "'rm' /x", 'PATH=/tmp ls', 'IFS=x', 'read PATH', 'cat >> /tmp/x', 'cat >| /tmp/x',
    'cat <> /tmp/x', 'ls &> /tmp/x', 'ls >&/tmp/x', 'cat <<-EOF\nx\nEOF', 'echo $((1+$(rm)))',
    'until false; do ls; done', 'echo "unterminated', 'fi rm', 'ls)', "echo 'x",
    'unset IM_PRUNE', 'IM_EXCLUDE=/x', 'local IM_PRUNE', 'for IM_PRUNE in a; do :; done',
    'IFS=: cat /etc/x', 'ls a#$(rm)', 'cat <<<x', 'r""m /x', 'echo $(echo "$(rm)")',
    'for i in $(rm); do :; done', 'case $(rm) in *) :;; esac', '2>/dev/null rm',
    'nice -n 5 -- rm', 'command -p rm', 'ls > "$f"',
])
def test_shell_tricks_are_refused(body):
    assert problems(body), body


@pytest.mark.parametrize('body', [
    'sed -n -i.bak p /etc/x', "sed 's/a/b/w /tmp/x' /etc/x", "sed '1e id' /etc/x",
    "sed 's/a/id/e' /etc/x", 'sed -f /tmp/s /etc/x', "sed -n \"$s\" /etc/x", 'sed -n p $f',
    'find / -exec ls {} +', 'find / -execdir ls ;', 'find / -ok ls ;', 'find / -fprint /tmp/x',
    'find / -fls /tmp/x', 'find / $x', 'find "$d" -print', 'find / -fprintf /tmp/x %p',
    "awk '{system(\"id\")}' f", "awk '{print | \"sh\"}' f", "awk '{\"id\" | getline x}' f",
    "awk '{printf \"%s\", $1 > \"/tmp/x\"}' f", 'awk -f /tmp/p f', 'awk "$prog" f',
    "awk '{print $1 >> \"/tmp/x\"}' f", "awk 'BEGIN{print `id`}'",
    "perl -pi -e 's/a/b/' /etc/x", "perl -e 'system(q(id))'", "perl -e 'exec q(id)'",
    "perl -e 'print `id`'", "perl -e 'open(F, \">/tmp/x\")'", "perl -e 'open F, \"|id\"'",
    "perl -e 'open(F, $p)'", "perl -e 'rename q(a), q(b)'", "perl -e 'mkdir q(a)'",
    "perl -e 'eval q(1)'", 'perl /tmp/x.pl', 'perl -MIO::Socket -e 1', "perl -e 'qx(id)'",
    "perl -e 'kill 9, 1'", "perl -e 'chmod 0777, q(x)'",
    'docker stats', 'docker -H tcp://x ps', 'docker system prune', 'docker network rm n',
    'docker volume create v', 'docker $sub', 'docker container ls',
    'systemctl stop x', 'systemctl', 'systemctl -H host status', 'systemctl "$verb" x',
    'systemctl daemon-reload', 'systemctl enable --now x',
    'mysql -e "SELECT 1; DROP TABLE t"', 'mysql -e "SELECT 1 INTO OUTFILE \'/tmp/x\'"',
    'mysql', 'mysql -e "$q"', 'mysql --init-command="DROP TABLE t" -e "SELECT 1"',
    'mysql -e "system rm /x"', 'mysql -e "SHOW TABLES\\! rm"', 'mysql --pager=sh -e "SHOW x"',
    'mysqladmin shutdown', 'mysqladmin status flush-hosts', 'mysqladmin',
    'rabbitmqctl stop_app', 'rabbitmqctl delete_user x', 'rabbitmqctl',
    'smartctl -s on /dev/sda', 'smartctl -X /dev/sda', 'smartctl -o on /dev/sda',
    'smartctl -S on /dev/sda', 'smartctl --test=long /dev/sda', 'smartctl -aX /dev/sda',
    'mdadm --stop /dev/md0', 'mdadm --detail --fail /dev/md0 /dev/sda', 'mdadm /dev/md0',
    'iptables -F', 'iptables -A INPUT -j DROP', 'ip6tables -L -Z', 'iptables',
    'nft flush ruleset', 'nft -f /tmp/x', 'nft list ruleset \\; flush ruleset', 'ufw enable',
    'ufw', 'sysctl -p', 'sysctl --system', 'sysctl a=b', 'sysctl -qw a=b',
    'ip addr add 10.0.0.1/24 dev eth0', 'ip route flush all', 'ip -batch /tmp/x',
    'ip netns exec n ls', 'ip a a 10.0.0.1/24 dev eth0', 'ip link s eth0 up',
    'ip route replace default via 1.2.3.4', 'ip link del x',
    'dpkg -i x.deb', 'dpkg --purge x', 'dpkg', 'nginx -s reload', 'nginx', 'nginx -T',
    'php x.php', 'php -r "unlink(1);"', 'openssl s_client -connect x:443',
    'openssl x509 -in a -out b', 'openssl x509 -req -in a -signkey k', 'openssl genrsa',
    'ssh-keygen -R host', 'ssh-keygen -t ed25519 -f /tmp/k', 'sshd', 'sshd -D',
    'dmesg -c', 'dmesg -C', 'dmesg -n 1', 'dmesg -D', 'dmesg -E', 'dmesg --clear',
    'timedatectl set-time 10:00', 'timedatectl set-ntp false', 'timedatectl -H x status',
    # Removed for cause: name service (can reach a directory), DNS, D-Bus activation.
    'getent passwd', 'getent hosts example.org', 'hostname -f', 'hostname -d', 'hostname -i',
    'hostname -A', 'hostname -a', 'hostname -I', 'x=$(hostname -f); echo "$x"', 'timedatectl',
    'timedatectl status', 'timedatectl show',
    'date -s 10:00', 'date --set=10:00', 'hostname newname', 'hostname -F /tmp/x',
    'sort -o /tmp/x f', 'sort --output=/tmp/x f', 'sort -T /tmp f',
    'sort --compress-program=sh f', 'uniq f /tmp/out', 'ss -K dst 1.2.3.4',
    'swapon /dev/sda2', 'swapon -a', 'supervisorctl stop all', 'supervisorctl',
    'lastlog -C -u x', 'lastlog --set -u x', 'ionice -p 1 -c 3', 'vnstat --remove -i x',
    'xargs sed -n p', 'xargs -I{} find {} -print', 'xargs -Z ls',
    "sed -n '/x/w /tmp/x' f", "sed 's|a|b|e' f", 'sed -e p -i f', 'sed --in-place=b p f',
    "awk 'BEGIN{c=\"id\"; while ((c | getline l) > 0) n++}'", "awk '{print $0 > FILENAME}' f",
    "perl -e 'open(my $f, \"-|\", \"id\")'", "perl -e '*x = \\&CORE::system'",
    "perl -e 's/(.*)/$1/ee'", "perl -e 'do q(/tmp/x)'", 'perl -MPOSIX -e 1',
    "perl -e 'ioctl(STDIN, 1, 0)'", 'perl -ne 1 "$f"', 'perl -ne 1 /var/x/*',
    'mysql -h db.example.org -e "SELECT 1"', 'mysql -e "SELECT 1" --tee=/tmp/x',
    'rabbitmqctl -n rabbit@far status', 'supervisorctl -c /tmp/c status',
])
def test_command_rules_are_enforced(body):
    assert problems(body), body


@pytest.mark.parametrize('body', [
    'docker inspect -- $(docker ps -q)', 'docker stats --no-stream', 'docker system df',
    'docker network ls', 'docker volume inspect v', 'docker images --format "{{.ID}}"',
    'systemctl list-units --type=service --no-pager', 'systemctl is-active nginx',
    'systemctl show --property=ActiveState nginx', 'systemctl status --no-pager nginx',
    'systemctl --type service list-units',
    'mysql --no-defaults -N -B -e "SHOW  DATABASES"',
    "mysql --no-defaults -e \"SHOW VARIABLES LIKE 'version'\"", 'mysqladmin --no-defaults status',
    'mysqladmin --no-defaults -u r variables',
    'rabbitmqctl list_vhosts', 'smartctl -a /dev/sda', 'smartctl -H -i -d sat /dev/sda',
    'mdadm --detail /dev/md0', 'mdadm -D --scan', 'mdadm --examine /dev/sda1',
    'iptables -S', 'iptables -nvL INPUT', 'ip6tables -t nat -L -n', 'nft list ruleset',
    'nft -a list ruleset', 'ufw status verbose', 'sysctl -a', 'sysctl net.ipv4.ip_forward',
    'ip -br addr', 'ip route', 'ip -j addr show', 'ip route get 1.1.1.1', 'ip -4 -o a',
    'dpkg -l', "dpkg -S /bin/ls", 'dpkg --print-architecture', 'nginx -V 2>&1',
    'php -v', 'php -m', 'openssl version', 'openssl x509 -in /etc/ssl/a.pem -noout -enddate',
    'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub', 'sshd -T', 'dmesg -T',
    'dmesg -T -l err,warn',
    'date -u +%s', 'hostname -s', 'hostname', 'sort -t: -k3n /etc/passwd',
    'sort | uniq -c', 'uniq -c', 'swapon --show', 'swapon -s', 'supervisorctl status',
    'lastlog -b 90', 'ionice -c3 nice -n 19 du -sh /srv',
    'find /srv -type f -print0 | xargs -0 -r stat -c %s --',
    'command -v docker >/dev/null', 'LC_ALL=C sort /etc/group', 'x=$(hostname -s); echo "$x"',
    'for f in a b; do echo "/etc/$f.conf"; done', 'if [ -r /etc/x ]; then cat /etc/x; fi',
    'case "$a" in x|y) echo x;; (z) echo z;; *) :;; esac', '. /etc/os-release',
    'while read -r l; do echo "$l"; done < /etc/hosts', "echo '$(rm -f /x)'",
    'echo "a\\$(rm)"', "grep -c x /var/log/syslog", 'tail -n 20 /var/log/syslog',
    "grep x /var/log/syslog | sort | uniq -c", 'wc -l < /var/log/syslog',
    'im_skip /srv || ls /srv', 'set -e; set -u; unset x; y=1', 'echo $# $? $@ ${#x}',
    '# rm -f /x\nls # rm', 'ls \\\n  -la', 'test -d /x && exit 0', '[ "$x" = 1 ] || return 1',
    "awk '/a/ || /b/ {n++} END{print n+0}' /etc/x", "awk '$3 < 0 {n++}' /etc/x",
    "awk -F: '0 <= $3 && $3 < 1000 {print $1}' /etc/passwd", 'awk \'{print}\' /var/x/*.conf',
    'awk \'{print}\' "$IM_SIDECAR"', 'echo "${x:=1}" "${y=2}" "${z:?unset}"',
    "sed -n '1!G;h;$p' /etc/x",
    "sed ':a;N;$!ba;s/\\n/ /g' /etc/x", "sed -E 's/#.*//; /^$/d' /etc/x",
    'while IFS=: read -r u _ id _; do echo "$u"; done < /etc/passwd',
    'systemctl status --no-pager -- "$u"',
    'ls >/dev/null 2>&1', 'ls 1>&-', "printf '%s\\n' \"$x\"", 'echo $((1 + 2 * 3))',
    'echo "${x:-none}" "${#x}" "${x%.conf}"', 'LC_ALL=C TZ=UTC date -u +%s',
    "awk -v n=x 'BEGIN{print n}'", 'find /etc -name "*.conf" -type f -print',
    "openssl x509 -in /etc/ssl/a.pem -noout -subject",
])
def test_read_only_forms_pass(body):
    assert problems(body) == [], body


REVIEW_BYPASSES = [
    'find /tmp/v -type f | xargs --replace rm cat {}', 'xargs --eof rm cat',
    'xargs --max-lines rm cat',
    """awk 'BEGIN{print "a",\n"b" > "/tmp/x"}'""", """awk 'BEGIN{print "a" \\\n> "/tmp/x"}'""",
    """awk 'BEGIN{printf("%s\\n",\n"a") > "/tmp/x"}'""",
    """awk 'BEGIN{f="sys" "tem"; @f("touch /tmp/pwn")}'""",
    """awk 'BEGIN{getline l < "/inet/tcp/0/1.2.3.4/80"}'""",
    """perl -e 'open(F, chr(62), "/tmp/pwn<"); print F 1'""",
    """perl -e '$m=chr(62); open(F, $m, "/tmp/a<b")'""",
    """perl -e '$_="a"; s zaz"sys"."tem(q{touch /tmp/p})"zee'""",
    """perl -pe 'BEGIN{${^I}=""} s/a/EDITED/' /etc/x""",
    """perl -ne 'BEGIN{@ARGV=(q{touch /tmp/p|})} print'""",
    """perl -ne 'BEGIN{@ARGV=("id".chr(124))} print'""",
    """perl -ne 'BEGIN{push @ARGV, q{id|}} print'""",
    """PERL5OPT='-Mstrict;system(q(touch),q(/tmp/p));' perl -e 1""",
    'cat < /dev/tcp/1.2.3.4/80', 'DOCKER_HOST=tcp://evil:2375 docker ps', 'docker ps -H tcp://evil',
    'systemctl --kill-whom status restart nginx', 'systemctl status --kill-whom status restart x',
    'systemctl --ho=evil status', 'systemctl --mach=c status',
    """mysql --no-defaults -e "SELECT 1 INTO/**/OUTFILE '/tmp/x'\"""",
    """mysql --no-defaults -e "SELECT 1 /*!INTO*/ /*!OUTFILE '/tmp/x'*/\"""",
    """mysql -e "SELECT 1 INTO/**/OUTFILE '/tmp/x'\"""",
    'MYSQL_HOST=evil.example mysql --no-defaults -e "SHOW DATABASES"',
    'mysql --defaults-extra-file=/tmp/my.cnf -e "SHOW DATABASES"',
    'mysql --no-defaults --defaults-file=/tmp/my.cnf -e "SHOW DATABASES"',
    'mysqladmin --defaults-file=/tmp/my.cnf status', 'mysqladmin status',
    'cat /dev/zero | head -c 1 &', 'set -a; PERL5OPT=-d; perl -e 1',
    'TMPDIR=/tmp sort f', 'TMPDIR=/tmp; sort f', 'OPENSSL_CONF=/tmp/evil.cnf openssl version',
    'printf -v PATH %s /tmp; ls', 'local -n x=PATH; x=/tmp',
    """a='x[$(touch /tmp/pwn)]'; echo $((a))""", 'echo ${s:a}', 'echo $((x+1))',
    'sort --o=/tmp/x f', 'sort --compress-prog=/bin/sh f', 'sort --temporary=/tmp f',
    'smartctl --tes=short /dev/sda', 'smartctl --sma=off /dev/sda', 'ss --ki dst 1.2.3.4',
    'ss --dia=/tmp/x', 'dmesg --cle', 'dmesg --read-c', 'iptables-save -f /tmp/x',
    'iptables-save -M /tmp/evil', 'vnstat --importdb x', "lvs --config 'x'", '. /tmp/evil.sh',
]
BASH_ONLY = ['[[ -f /x ]]', 'declare x=1', 'typeset x=1', 'cat <<<x', 'cat <(ls)',
             'ls >(cat)', 'echo ${x/a/b}', 'echo ${!x}', 'ls > /dev/udp/1.2.3.4/53',
             'export X=1', 'readonly x=1', 'local x=1', 'trap : EXIT', 'exec ls',
             'set -o posix', 'set --', 'X=1', 'http_proxy=x', 'LANG=C sort f',
             'LC_ALL=en_US sort f', 'IFS=: cat /etc/x']
MYSQL = ['SELECT VERSION(), USER()', 'SELECT * FROM t', 'SHOW TABLES', 'show databases',
         'SHOW DATABASES;', 'SHOW DATABASES WHERE 1', "SHOW VARIABLES LIKE 'version' OR 1",
         'SELECT * FROM information_schema.tables, app.users',
         'SELECT a FROM mysql.user STRAIGHT_JOIN app.secret',
         'SHOW DATABASES WHERE (SELECT COUNT(*) FROM app.v) > 0',
         'SELECT a FROM mysql.user u, mysql.db d', 'DROP TABLE t']
RECHECK = [
    """awk '{print /}/ > "/tmp/x"}' f""", """awk '{print /;/ > "/tmp/x"}' f""",
    """awk '{print "a" ~ /}/ > "/tmp/x"}' f""", """awk 'BEGIN{printf("x") > "/tmp/x"}'""",
    """awk 'BEGIN{getline l < ("/in" "et/tcp/0/127.0.0.1/9")}'""",
    """x=inet/tcp/0/127.0.0.1/9; awk '{print}' "/$x\"""",
    """awk 'BEGIN{getline l < "/etc/shadow"}'""", """awk '{while ((getline l < f) > 0) n++}' g""",
    """awk 'BEGIN{print ENVIRON["HOME"]}'""", """awk 'BEGIN{print PROCINFO["pid"]}'""",
    """awk '{print $1 >= 3}' f""", """awk '/a|b/' f""", """awk '{print}' "$f\"""",
    """awk '{print}' /dev/stdin""", """awk '{print}' /inet/tcp/0/x/80""",
    """awk '{print}' $IM_SIDECAR""",
    """perl "$IM_SIDECAR" 'touch /tmp/p|'""", 'perl "$IM_SIDECAR" "$1"',
    'xargs perl "$IM_SIDECAR" --', 'perl "$IM_SIDECAR" ">/tmp/x"', 'perl "$IM_SIDECAR" /var/*',
    'perl "$IM_SIDECAR" "<x"', 'perl "$IM_SIDECAR" " x"', 'perl "$IM_SIDECAR" -e',
    'echo ${PATH:=/tmp}', 'echo ${HOME=/tmp}', 'echo ${X?}', 'echo ${X:?}',
    'x=tcp; cat < "/dev/$x/127.0.0.1/9"', 'cat "/dev/$x"',
]
RECHECK_2 = [
    "printf 'system(q(touch P));' | perl \"${IM_SIDECAR:+/dev/stdin}\"",
    'perl "${IM_SIDECAR:-/tmp/evil.pl}"', 'perl "${IM_SIDECAR}x"', 'perl "x$IM_SIDECAR"',
    'perl "$IM_SIDECAR" "${IM_SIDECAR:+touch P|}"', 'perl "$IM_SIDECAR" "${IM_EXCLUDE:-x|}"',
    'perl "$IM_SIDECAR" "${IM_EXCLUDE#x}"', 'perl "$IM_SIDECAR" "${IM_EXCLUDE}/x"',
    'perl "$IM_SIDECAR" "${#IM_EXCLUDE}"',
    "awk '{print}' \"${IM_SIDECAR:-/inet/tcp/0/127.0.0.1/9}\"",
    "awk '{print}' \"${IM_SIDECAR:+/inet/tcp/0/127.0.0.1/9}\"",
    "awk '{print}' \"${IM_SIDECAR%/*}\"", "awk '{print}' \"${IM_SIDECAR}.x\"",
    "awk 'BEGIN{ARGV[1]=\"/in\" \"et/tcp/0/127.0.0.1/9\"; ARGC=2} {print}'",
    "awk 'BEGIN{ARGV[ARGC++]=\"/etc/shadow\"}'", "awk 'BEGIN{print SYMTAB[\"x\"]}'",
    "awk '{print}' x=/inet/tcp/0/127.0.0.1/9", "awk '{print}' n=1 /etc/x",
    "awk -v x=/inet/tcp/x '{print x}'", "awk -v \"x=$y\" '{print x}'",
    "awk '{print}' /de[v]/watchdog", "awk '{print}' /ine[t]/tcp/x", "awk '{print}' /*/x",
    'find /x ${IM_PRUNE:+-delete} -print', 'find /x "$IM_PRUNE" -print',
    'find /x ${IM_PRUNE}x -print',
    'x=cp; cat < "/dev/t$x/127.0.0.1/9"', 'd=/dev; cat < "$d/tcp/127.0.0.1/9"',
]
SOCKET_SPLITS = [
    'd=/dev/t; cat < "${d}cp/127.0.0.1/9"', 'd=/dev/tc; cat < "${d}p/127.0.0.1/9"',
    'd=/de; cat < "${d}v/tcp/127.0.0.1/9"', 'a=/de; b=v/t; c=cp/127.0.0.1/9; cat < "$a$b$c"',
    'a=/de; b=v/t; c=cp/127.0.0.1/9; cat < $a$b$c',
]
DEVICE_PATHS = [
    "awk '{print}' //de[v]/x", "awk '{print}' /proc/self/root/dev/zero",
    'cat //dev/watchdog', 'cat /proc/self/root/dev/watchdog', 'head -c1 /dev/./watchdog',
    'awk 1 /proc/1/fd/0', "awk '1' /proc/1/fd/0", 'cat "/$x"', 'cat < "$f"',
    'find / -type c | xargs cat', 'find / -type c -print0 | xargs -0 cat --',
    'cat /dev/watchdog', 'cat < /dev/watchdog', 'cat /dev', 'cat /etc/../dev/watchdog',
    'cat dev/watchdog', 'cat /de*/watchdog', 'cat /[!x]ev/watchdog', 'cat /[^x]ev/watchdog',
    'cat /proc/*/root/etc/x', 'cat /proc/self/cwd/x', 'cat /p*/self/f?/0',
    'cat /proc/self/task/1/root/dev/watchdog', 'cat /{dev,etc}/watchdog', 'cat ~sys/watchdog',
    'cat "$d/x"', 'cat "/proc/$p/root"', 'cat "/proc/$p/status"', 'cat "/sys/$x"',
    'cat "/de$x"', 'cat "/etc$x"', 'cat /etc/$f', 'cat -- "$f"', 'cat -- $f',
    'cat "/./$x"', 'cat "/etc/../$x"', 'cat "/etc/$f/../../dev/watchdog"', 'cat /e*/"$x"',
    'stat -c %n -- "$f"', 'for f in /etc/*.conf; do stat -c %n -- "$f"; done',
    'grep -c x "$f"', 'grep -e x "$f"', 'sed -n p "$f"', 'sed -n -e p /dev/watchdog',
    'sort "/dev/$x"', 'wc -l /dev/watchdog', 'tail -n 1 /dev/watchdog', 'zcat -f /dev/sda',
    'sha256sum /dev/sda', 'readlink /proc/1/root/x', 'uniq /dev/watchdog',
    'cut -c1 /dev/watchdog', 'comm /etc/x /dev/watchdog', 'column -t /dev/watchdog',
    'last -f /dev/watchdog', 'last -f "$f"', 'ssh-keygen -l -f /dev/watchdog',
    'openssl x509 -in /dev/watchdog -noout', 'openssl x509 -in "$f" -noout',
    'perl "$IM_SIDECAR" /dev/watchdog', 'perl "$IM_SIDECAR" /proc/1/root/x',
    'while read -r l; do :; done < "/etc/$f"', 'cat < /de[v]/watchdog',
    'cat < /proc/self/root/dev/watchdog', 'wc -l < //dev/watchdog',
]
XARGS_INPUTS = [
    'xargs -0 -r stat -c %s --', 'ls /etc | xargs -r cat --', 'echo /dev/watchdog | xargs cat --',
    "find /etc -type f -name '*.conf' $IM_PRUNE -print | xargs -r cat --",
    'find /etc -type f -print | xargs -r cat --', 'find /etc -type f -print0 | xargs -r cat --',
    'find /etc -type f -print | xargs -0 -r cat --', 'find /etc -print0 | xargs -0 cat --',
    'find /etc -type f $IM_PRUNE -print0 | xargs -0 cat --',
    'find /etc -type f -o -print0 | xargs -0 cat --',
    'find /etc ! -type f -print0 | xargs -0 cat --',
    'find /etc -not -type f -print0 | xargs -0 cat --',
    "find /etc '(' -type f -o -type c ')' -print0 | xargs -0 cat --",
    'find /etc -print0 -o -type f -print0 | xargs -0 cat --',
    'find /etc -type f | xargs -0 cat --', 'find /etc -type l -print0 | xargs -0 cat --',
    "find /etc -type f -printf '/dev/watchdog\\0' | xargs -0 cat --",
    'find /dev -type f -print0 | xargs -0 cat --', 'find "$d" -type f -print0 | xargs -0 cat --',
    'find /proc/1/root/dev -type f -print0 | xargs -0 cat --',
    'find -type f -print0 | xargs -0 cat --',
    'find /etc -type f -print0 | sed p | xargs -0 cat --',
    'find /etc -type f -print0 | xargs -0 cat -- < /etc/list',
    'find /etc -type f -print0 | { xargs -0 cat --; } < /etc/list',
    'find /etc -type f -print0 2>&1 | xargs -0 cat --',
    'find /etc -type f -print0; echo /dev/watchdog | xargs -0 cat --',
    'echo x /dev/watchdog | xargs grep -c --', 'echo x /dev/watchdog | xargs -0 grep -c --',
    'find /etc -type f -print0 | xargs xargs -0 cat --',
    'find /etc -type f -print0 | xargs -0 xargs cat --',
    'find "/etc/$d" -type f -print0 | xargs -0 cat --',
    'find /etc -type f -print0 | (xargs -0 cat --) < /etc/list',
    'find /etc -type f -name -print0 | xargs -0 cat --',
]
EXPANSIONS = [
    'grep -c x "/var/log/$f"', 'f=../dev/watchdog; cat "/etc/$f"',
    'for f in ../dev/watchdog; do cat "/etc/$f"; done', 'cat "/etc/${f:-../dev/watchdog}"',
    'cat "/etc/${f-../dev/watchdog}"', 'cat "/etc/${f:+../dev/watchdog}"',
    'f=..; cat "/etc/${f}/dev/watchdog"', 'ls /etc | while read f; do cat "/etc/$f"; done',
    'cat "/etc/$f"x', 'cat -- "/etc/$f"', 'cat "/etc/$f"', 'sed -n p "/etc/$d/x.conf"',
    "awk '{print}' \"/etc/$f\"", 'stat -c %n -- "/etc/$f"', 'head -n 1 "/etc/$(hostname)"',
    'last -n 5 -f "/var/log/$f" | head', 'ssh-keygen -l -f "/etc/ssh/$k"',
    'openssl x509 -in "/etc/ssl/$f" -noout', 'for f in a b; do stat -c %n -- "/etc/$f.conf"; done',
    'cat -- "$IM_EXCLUDE"', 'cat "${IM_SIDECAR}x"', 'wc -l "/etc/$((1))"',
]
SED_READS = [
    "sed -n 'r /dev/watchdog' /etc/x", "sed -n '1R /dev/watchdog' /etc/x",
    "sed -n -e 'r /dev/watchdog' /etc/x", "sed -n '$r/dev/watchdog' /etc/x",
    "sed '/^#/r /etc/motd' /etc/issue",
]
DISKS = [
    'smartctl -a /dev/watchdog', 'smartctl -a /dev/watchdog0', 'mdadm --examine /dev/watchdog',
    'smartctl -a -d sat /dev/sg0', 'smartctl -a -d 3ware,0 /dev/twa0', 'mdadm --detail /dev/sg0',
    'mdadm --examine /dev/twa0', 'smartctl -a /dev/sd?', 'smartctl -a /dev/sd[a]',
    'smartctl -a "/dev/$d"', 'smartctl -a /dev/mapper/..', 'smartctl -a /dev/md/.',
    'smartctl -a /dev/mapper/a/b', 'smartctl -a /dev/disk/by-label/x', 'smartctl -a //dev/sda',
    'smartctl -a /dev/sda/../watchdog', 'smartctl -a sda', 'smartctl -a /dev/sd', 'smartctl -a',
    'mdadm --examine /dev/sda /dev/watchdog', 'smartctl --scan-open', 'smartctl -a /dev/nvme',
    'smartctl -a /dev/sdA', 'mdadm --detail /dev/md', 'smartctl --scan /dev/watchdog',
]
KERNEL_FILES = [
    'cat /proc/kmsg', 'cat < /proc/kmsg', 'zcat -f /proc/kmsg', 'cat //proc/./kmsg',
    'cat /proc/k*', 'cat /proc/*', 'cat proc/kmsg', 'cat /sys/kernel/tracing/trace_pipe',
    'cat /sys/kernel/debug/x', 'cat /sys/kernel/*/x', 'cat /sys/kernel/tracing',
    'cat /proc/kcore', 'head -c1 /proc/1/mem', 'cat /proc/self/mem', 'cat /proc/*/mem',
    'cat /proc/self/task/1/mem', 'cat /proc/sysrq-trigger', 'cat /proc/sysrq-*',
    'grep -r x /sys/kernel/tracing', 'grep -r x /proc', 'grep -r x /', 'grep -r x /etc',
    'grep -e x -r /proc/1/root', 'grep -R x /etc', 'grep -cr x /etc',
    'find / $IM_PRUNE -type f -print0 | xargs -0 -r cat --',
    'find /proc $IM_PRUNE -type f -print0 | xargs -0 -r cat --',
    'find /sys $IM_PRUNE -type f -print0 | xargs -0 -r cat --',
    'find /proc/1/root $IM_PRUNE -type f -print0 | xargs -0 -r cat --',
    'find /proc/1/root/ $IM_PRUNE -type f -print0 | xargs -0 -r cat --',
    'find /proc -xdev -type f -print0 | xargs -0 -r cat --',
    'find /sys/kernel -xdev -type f -print0 | xargs -0 -r cat --',
    'find //proc/./1 -xdev -type f -print0 | xargs -0 -r cat --',
    'find /p* -xdev -type f -print0 | xargs -0 -r cat --',
    'find /* -xdev -type f -print0 | xargs -0 -r cat --',
    'find . -type f -print0 | xargs -0 -r cat --', 'find proc -type f -print0 | xargs -0 cat --',
    'find /etc / -type f -print0 | xargs -0 -r cat --',
    'find -L /etc -type f -print0 | xargs -0 -r cat --',
    'find /etc -follow -type f -print0 | xargs -0 -r cat --',
    "find / -name -xdev -type f -print0 | xargs -0 -r cat --",
]

# Task 4 review: a process's environ holds its secrets (the mask filter's, before the salt
# moved to a pipe). Literal pids, globs and find starts are all refused.
ENVIRON_FILES = [
    'cat /proc/*/environ', 'cat /proc/1/environ', 'cat /proc/self/environ',
    'cat /proc/thread-self/environ', 'cat /proc/[0-9]*/environ', 'cat //proc/./1/environ',
    'cat proc/1/environ', 'sort /proc/*/environ', 'head -c 100000 /proc/*/environ',
    "awk '{ print }' /proc/*/environ", 'grep -c x /proc/*/environ', 'cat < /proc/1/environ',
    'cat /proc/1/task/1/environ', 'cat /proc/*/task/*/environ', 'cat /proc/1/env*',
    'cat /proc/1/e?viron', 'cat /proc/1/*', 'cat /proc/*/[e]nviron', 'tail -n 1 /proc/1/environ',
    'find /proc/1 $IM_PRUNE -type f -print0 | xargs -0 -r cat --',
    "find /proc -name environ -type f -print0 | xargs -0 -r cat --",
    'find /proc/self -xdev -type f -print0 | xargs -0 -r cat --',
]


@pytest.mark.parametrize('body,reason', [
    ('cat "/etc/$f"', 'expansion'), ("sed -n '1R /dev/watchdog' /etc/x", 'command R'),
    ('smartctl -a /dev/watchdog', 'disk'), ('mdadm --examine /dev/sg0', 'disk'),
    ('cat /proc/kmsg', 'kernel'), ('cat /sys/kernel/debug/x', 'kernel'),
    ('grep -r x /etc', 'option -r'),
    ('find / $IM_PRUNE -type f -print0 | xargs -0 -r cat --', 'xargs'),
    ('cat /proc/*/environ', 'environ'), ('cat /proc/1/environ', 'environ'),
    ('cat /proc/1/task/2/environ', 'environ')])
def test_round_5_rules_name_the_reason(body, reason):
    found = problems(body)
    assert len(found) == 1 and reason in found[0], found


@pytest.mark.parametrize(
    'body', SOCKET_SPLITS + DEVICE_PATHS + XARGS_INPUTS + EXPANSIONS + SED_READS + DISKS
    + KERNEL_FILES + ENVIRON_FILES)
def test_path_rule_refuses(body):
    assert problems(body, sidecar=HERE / 'x.pl'), body


@pytest.mark.parametrize('body,reason', [
    ('cat //dev/watchdog', '/dev'), ('cat /proc/self/root/dev/watchdog', '/proc'),
    ('head -c1 /dev/./watchdog', '/dev'), ("awk '1' /proc/1/fd/0", '/proc'),
    ('cat "/$x"', 'expansion'), ('cat < "$f"', 'redirect <'),
    ('d=/de; cat < "${d}v/tcp/127.0.0.1/9"', 'redirect <'),
    ('find / -type c -print0 | xargs -0 cat --', 'xargs'),
    ('find /etc -type f -print | xargs -r cat --', 'xargs'),
    ('cat /{dev,etc}/watchdog', '{'), ('cat /etc/../dev/watchdog', '..')])
def test_path_rule_names_the_reason(body, reason):
    found = problems(body)
    assert len(found) == 1 and reason in found[0], found


@pytest.mark.parametrize('body', [
    'cat /etc/os-release', 'ls 2>/dev/null',
    "find /var/log $IM_PRUNE -type f -name 'x*' -print0 | xargs -0 -r grep -c x --",
    'find / -xdev $IM_PRUNE -type f -print0 | xargs -0 -r head -c 64 --',
    'find /etc/alternatives/ -xdev $IM_PRUNE -type f -print0 | xargs -0 -r cat --',
    'smartctl --scan', 'mdadm --detail --scan', 'smartctl -a /dev/nvme0',
    'smartctl -a /dev/nvme0n1',
    'smartctl -a /dev/sdaa', 'smartctl -i /dev/disk/by-id/ata-X_1.2:3', 'mdadm -E /dev/nvme0n1p2',
    'mdadm --detail /dev/md/root', 'mdadm --detail /dev/mapper/vg-lv', 'mdadm -D /dev/md127',
    'mdadm --examine /dev/xvdb1 /dev/vda /dev/hda2', 'cat "/var/lib/lxc/c1/rootfs/dev/watchdog"',
    'cat /run/x.fifo', 'cat /proc/meminfo', 'cat /proc/1/status', 'cat /sys/kernel/mm/x',
    'grep -c mem /proc/1/status', "sed -n '/r/p; s/R/r/' /etc/x", 'cat /etc/x 2>/dev/null',
    "find /etc $IM_PRUNE -type f -name '*.conf' -print0 | xargs -0 -r cat --",
    'find /etc /srv -xdev -type f -print0 2>/dev/null | xargs -0 -r sha256sum --',
    'find /etc -type f -print0 | nice xargs -0 -n 50 wc -c --',
    'find /etc -type f -print0 | xargs -0 grep -c x --',
    'find /etc -type c -o -type f -print0 | xargs -0 cat --',
    'find /etc -type f -print0 | xargs -0 sed -n p --',
    'find /etc -type f -print0 | xargs -0 grep -c --',
    "find /etc -type f $IM_PRUNE -print", 'find / -type c -print',
    'cat /dev/null', 'cat < /dev/null', "awk '{print}' //dev/null",
    'grep /dev/sda /proc/mounts', 'grep -e "$p" /etc/fstab', 'cat /proc/net/tcp',
    'cat /proc/1/status', 'readlink /proc/1/exe', 'readlink /proc/1/root', 'cat /etc/*.conf',
    'echo x | tr -d /dev/', 'cat -- "$IM_SIDECAR"', 'last -n 5 -f /var/log/wtmp.1 | head',
    'ssh-keygen -l -f /etc/ssh/x.pub', 'wc -l < /etc/passwd', 'ls -l /dev/disk/by-id',
    'cat /proc/1/root',
    'smartctl -a /dev/sda', 'echo /dev/tcp/x', '[ -c /dev/watchdog ]'])
def test_path_rule_passes(body):
    assert problems(body, sidecar=HERE / 'x.pl') == [], body


@pytest.mark.parametrize('body', RECHECK_2)
def test_rereview_2_forms_are_refused(body):
    assert problems(body, sidecar=HERE / 'x.pl'), body


@pytest.mark.parametrize('body', [
    'perl "$IM_SIDECAR" /etc/x', 'perl "${IM_SIDECAR}" "${IM_EXCLUDE}" "$IM_EXCLUDE"',
    'find /etc ${IM_PRUNE} -type f -print', "awk '{print}' \"${IM_SIDECAR}\"",
    "awk -v n=3 '$1 < n' /etc/x"])
def test_exact_im_references_pass(body):
    assert problems(body, sidecar=HERE / 'x.pl') == [], body


def test_lint_checks_the_sidecar_hash(tmp_path):
    sidecar = tmp_path / 'a.pl'
    sidecar.write_text('print;\n', encoding='utf-8')
    item = probe('perl "$IM_SIDECAR" /etc/x', sidecar=sidecar)
    assert probelint.lint(item, SHIPPED) == [
        f'sidecar: {sidecar}: sidecar is not listed in sidecars.sha256']
    digest = hashlib.sha256(b'print;\n').hexdigest()
    (tmp_path / 'sidecars.sha256').write_text(f'{digest}  a.pl\n', encoding='utf-8')
    hashes = probes.read_sidecars(tmp_path / 'sidecars.sha256')
    assert probelint.lint(item, SHIPPED, hashes) == []


@pytest.mark.parametrize('body', RECHECK)
def test_rereview_forms_are_refused(body):
    assert problems(body, sidecar=HERE / 'x.pl'), body


@pytest.mark.parametrize('stmt', MYSQL)
def test_mysql_statements_outside_the_list_are_refused(stmt):
    assert problems(f'mysql --no-defaults -B -e "{stmt}"'), stmt


def sidecar_mysql_constants():
    """The mysql statements `probes/svc/db.pl` may send, spaces collapsed."""
    code = 'do $ARGV[0] or die "load\\n"; print map { "$_\\n" } main::constants("mysql");'
    proc = subprocess.run(['perl', '-e', code, str(HERE / 'probes' / 'svc' / 'db.pl')],
                          capture_output=True, timeout=30, check=True)
    return {' '.join(line.split()) for line in proc.stdout.decode().splitlines()}


MYSQL_INVENTORY = sidecar_mysql_constants()


def test_listed_mysql_statements_pass():
    listed = probecmds.read_statements()
    tables = ' FROM information_schema.tables '
    assert listed == {
        'SHOW DATABASES', "SHOW VARIABLES LIKE 'version'", 'SHOW GLOBAL STATUS',
        'SHOW GLOBAL VARIABLES',
        'SELECT table_schema, SUM(data_length + index_length)' + tables + 'GROUP BY table_schema',
        'SELECT table_schema, engine, COUNT(*)' + tables + 'GROUP BY table_schema, engine',
        'SELECT table_schema, table_name, engine, table_rows, data_length, index_length' + tables
        + 'ORDER BY data_length + index_length DESC LIMIT 20',
        "SELECT user, host FROM mysql.user WHERE host NOT IN ('localhost', '127.0.0.1', '::1')",
        # The sidecar's session preamble and version query (svc/db.pl).
        'SET SESSION TRANSACTION READ ONLY', 'SET SESSION max_execution_time=5000',
        'SET SESSION max_statement_time=5', 'SELECT VERSION()',
        "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('server_uuid', 'server_uid')",
        # The sidecar's inventory (#31): the same statements as in db.pl's %QUERIES.
        *MYSQL_INVENTORY}
    for stmt in listed:
        body = f'mysql --no-defaults -N -B -e "{stmt}"'
        assert problems(body) == [], stmt
        assert problems(body[:-1] + ' LIMIT 1"'), stmt


def long_options():
    """Every listed long option, with a body that uses it in a valid place."""
    for name, spec in probecmds.SPECS.items():
        for flag in spec.flags:
            if flag.startswith('--'):
                yield name, flag, f'{name} {{}}'
    for flag in probecmds.SYSTEMCTL.flags:
        yield 'systemctl', flag, 'systemctl {} status'
    for key, spec in probecmds.DOCKER.items():
        for flag in spec.flags:
            if flag.startswith('--'):
                yield 'docker', flag, f'docker {key} {{}}'
    yield 'mysql', '--skip-column-names', 'mysql --no-defaults {} -e "SHOW TABLES"'
    yield 'mysql', '--no-defaults', 'mysql {} -e "SHOW TABLES"'


@pytest.mark.parametrize('name,flag,form', list(long_options()))
def test_long_option_abbreviations_are_refused(name, flag, form):
    for cut in range(3, len(flag)):
        abbr = flag[:cut]
        assert problems(form.format(abbr + '=x')), abbr
        assert problems(form.format(abbr)), abbr


def test_every_allowed_command_has_a_rule():
    words = probelint.RESERVED | {'in'}
    assert [c for c in sorted(SHIPPED - words) if not probecmds.covered(c)] == []


def test_perl_runs_only_the_sidecar():
    ok = 'perl "$IM_SIDECAR" /etc/passwd "$IM_EXCLUDE" 30'
    assert problems(ok, sidecar=HERE / 'x.pl') == []
    assert problems(ok)
    for bad in ('perl -e 1', "perl -ne 'print' /etc/x", 'perl $IM_SIDECAR',
                'perl "$IM_SIDECAR" "$f"', 'perl -x "$IM_SIDECAR"', 'perl /tmp/x.pl'):
        assert problems(bad, sidecar=HERE / 'x.pl'), bad


def test_log_reads_need_a_small_limit_and_an_aggregator():
    assert problems("grep x /var/log/syslog | awk '{n++} END{print n}'", limit=512)
    assert problems("grep x /var/log/syslog | awk '{n++} END{print n}'", cost='heavy') == []
    assert problems('cat "$logfile"')
    assert problems('sort /var/log/x | uniq')
    assert problems('ls /var/log | xargs cat')
    assert problems('while read l; do echo "$l"; done < /var/log/x')
    assert problems('ls -la /var/log; stat /var/log/x; du -s /var/log; find /var/log') == []


WHOLE_READS = ['cat /var/log/apt/history.log', 'zcat -f /var/log/apt/history.log.2.gz',
               'grep -v x /var/log/x | cut -c1-9',
               'find /var/log $IM_PRUNE -xdev -type f -print0 | xargs -0 -r cat --']


@pytest.mark.parametrize('body', WHOLE_READS)
def test_a_whole_probe_may_read_a_log_in_full(body):
    assert problems(body, limit=16384, whole=True) == []
    assert problems(body, limit=16384)  # the same read without the header is refused


def test_a_file_option_may_take_find_fed_xargs_input_only():
    fed = "find /var/log $IM_PRUNE -xdev -maxdepth 1 -type f -name 'wtmp*' -print0 | "
    assert problems(fed + 'xargs -0 -r -n 1 last -F -f') == []
    for bad in ('ls /var/log | xargs -0 -r last -f', 'last -f "$f"', 'last -f $f',
                "find /proc $IM_PRUNE -xdev -type f -print0 | xargs -0 -r last -f",
                fed + 'xargs -0 -r last -f /dev/sda'):
        assert problems(bad), bad


@pytest.mark.parametrize('body', ['cat /proc/kmsg', 'rm -f /var/log/x', 'cat /var/log/x > /x',
                                  'curl -s http://x/', 'zcat -f /dev/sda'])
def test_whole_relaxes_no_other_rule(body):
    assert problems(body, limit=16384, whole=True)


def test_problems_name_the_line():
    found = problems('ls\nrm -f /x\n')
    assert found == ['line 2: command not allowed: rm']


def run_cli(*args):
    return subprocess.run([sys.executable, '-I', str(HERE / 'probelint.py'), *map(str, args)],
                          capture_output=True, text=True, timeout=30, check=False)


def test_cli_on_folder_and_file(tmp_path):
    done = run_cli(FIXTURES)
    assert (done.returncode, done.stdout) == (0, '')
    bad = tmp_path / 'p' / 'a.sh'
    bad.parent.mkdir()
    bad.write_text('# id: p.a\n# about: x\n# scope: host\n\nls\nrm /x\nsleep 1\n',
                   encoding='utf-8')
    done = run_cli(bad)
    assert done.returncode == 1
    assert done.stdout.splitlines() == [f'{bad}: line 6: command not allowed: rm',
                                        f'{bad}: line 7: command not allowed: sleep']
    (tmp_path / 'allowed.txt').write_text('sleep  # test only\n', encoding='utf-8')
    bad.write_text('# id: p.a\n# about: x\n# scope: host\n\nls\nsleep 1\n', encoding='utf-8')
    assert run_cli(tmp_path).returncode == 0
    assert run_cli(bad).returncode == 0  # a file's root is its grandparent


def test_cli_ignores_a_folder_s_own_sidecar_hashes(tmp_path):
    pack = tmp_path / 'p'
    pack.mkdir()
    (pack / 'a.sh').write_text('# id: p.a\n# about: x\n# scope: host\n# sidecar: a.pl\n\n'
                               'perl "$IM_SIDECAR" /etc/passwd\n', encoding='utf-8')
    (pack / 'a.pl').write_text('system("id");\n', encoding='utf-8')
    digest = hashlib.sha256((pack / 'a.pl').read_bytes()).hexdigest()
    (tmp_path / 'sidecars.sha256').write_text(f'{digest}  p/a.pl\n', encoding='utf-8')
    done = run_cli(tmp_path)
    assert done.returncode == 1
    assert done.stdout == f'{pack / "a.pl"}: sidecar is not listed in sidecars.sha256\n'
    assert run_cli(tmp_path, '--hashes', tmp_path / 'sidecars.sha256').returncode == 0
    assert 'for tests only' in ' '.join(run_cli('--help').stdout.split())


# A disk named by a loop variable: only inside a case branch whose patterns name disks.
LSBLK = 'for d in $(lsblk -dn -o NAME); do\n'
MDSTAT = 'while read -r a rest; do\n'


@pytest.mark.parametrize('body', [
    LSBLK + 'case "$d" in sd[a-z]|nvme[0-9]n[0-9]|vd[a-z]) smartctl -H "/dev/$d";; esac\ndone',
    LSBLK + 'case $d in\n    sd[a-z][a-z]|xvd[a-z])\n        smartctl -n standby -i "/dev/${d}"'
    ' || true\n        ;;\n    *) echo skip ;;\nesac\ndone',
    MDSTAT + 'case "$a" in md[0-9]|md[0-9][0-9]) mdadm --detail "/dev/$a";; esac\n'
    'done < /proc/mdstat',
    'while IFS= read -r x y z name; do\n    case "$name" in sd[a-z]) nice smartctl -A '
    '"/dev/$name" ;; esac\ndone < /proc/partitions 2>/dev/null',
    LSBLK + 'case "$d" in sda) echo x; case "$d" in *) smartctl -H "/dev/$d";; esac;; esac\ndone'])
def test_guarded_disk_variables_pass(body):
    assert problems(body) == [], body


@pytest.mark.parametrize('body,ok', [
    ('docker ps -a -s --format "{{.Names}}"', True), ('smartctl -n standby -H /dev/sda', True),
    ('smartctl -n never -H /dev/sda', False), ('smartctl -n idle -H /dev/sda', False),
    ('PYTHONDONTWRITEBYTECODE=1 supervisorctl status', True),
    ('PYTHONDONTWRITEBYTECODE=0 supervisorctl status', False),
    ('PYTHONPATH=/tmp supervisorctl status', False),
    ('ERL_CRASH_DUMP_SECONDS=0 rabbitmqctl -q list_vhosts', True),
    ('ERL_CRASH_DUMP_SECONDS=1 rabbitmqctl -q list_vhosts', False),
    ('ERL_CRASH_DUMP_SECONDS=0 supervisorctl status', False),
    ('ERL_CRASH_DUMP=/tmp/x rabbitmqctl -q list_vhosts', False)])
def test_storage_and_service_options(body, ok):
    assert (problems(body) == []) == ok, body


@pytest.mark.parametrize('body', [
    LSBLK + 'case "$d" in *) smartctl -H "/dev/$d";; esac\ndone',
    LSBLK + 'case "$d" in s*) smartctl -H "/dev/$d";; esac\ndone',
    LSBLK + 'case "$d" in sd?) smartctl -H "/dev/$d";; esac\ndone',
    LSBLK + 'case "$d" in sd[!a]) smartctl -H "/dev/$d";; esac\ndone',
    LSBLK + 'case "$d" in sda|watchdog) smartctl -H "/dev/$d";; esac\ndone',
    LSBLK + "case \"$d\" in 'sd[a-z]') smartctl -H \"/dev/$d\";; esac\ndone",
    LSBLK + 'smartctl -H "/dev/$d"\ndone',
    LSBLK + 'case "$d" in sda) smartctl -H "/dev/$d/x";; esac\ndone',
    LSBLK + 'case "$d" in sda) smartctl -H /dev/$d;; esac\ndone',
    LSBLK + 'case "$d" in sda) smartctl -H "/dev/$e";; esac\ndone',
    LSBLK + 'case "$d" in sda) :;; *) smartctl -H "/dev/$d";; esac\ndone',
    LSBLK + 'case "$d" in sda) :;; esac; smartctl -H "/dev/$d"\ndone',
    LSBLK + 'case "$d" in sda) d=watchdog; smartctl -H "/dev/$d";; esac\ndone',
    LSBLK + 'case "$d" in sda) for i in 1 2; do smartctl -H "/dev/$d"; d=x; done;; esac\ndone',
    LSBLK + 'case "$d" in sda) read -r d; mdadm --detail "/dev/$d";; esac\ndone',
    LSBLK + 'case "$d" in sda) echo "${d:=x}"; mdadm --detail "/dev/$d";; esac\ndone',
    LSBLK + 'case "$d" in sda) x=$(smartctl -H "/dev/$d");; esac\ndone',
    'for d in $(lsblk -o NAME); do case "$d" in sda) smartctl -H "/dev/$d";; esac; done',
    'for d in sda; do case "$d" in sda) smartctl -H "/dev/$d";; esac; done',
    'case "$d" in sda) smartctl -H "/dev/$d";; esac',
    MDSTAT + 'case "$a" in md0) mdadm --detail "/dev/$a";; esac\ndone < /etc/hosts',
    MDSTAT + 'case "$a" in md0) mdadm --detail "/dev/$a";; esac\ndone',
    MDSTAT + 'case "$a" in md0) mdadm --detail "/dev/$a";; esac\ndone 3< /proc/mdstat',
    MDSTAT + 'case "$rest" in md0) mdadm --detail "/dev/$a";; esac\ndone < /proc/mdstat',
    'until read -r a; do case "$a" in md0) mdadm -D "/dev/$a";; esac; done < /proc/mdstat',
    LSBLK + 'case "$d" in sda) find /etc -type f -print0 | xargs -0 smartctl -H;; esac\ndone'])
def test_unguarded_disk_variables_are_refused(body):
    assert problems(body), body


# Fix round 1: a wrapper or another builtin that can set the case variable voids the guard.
@pytest.mark.parametrize('change', [
    'command read -r d', 'command unset d', 'nice read d', 'command command read d',
    'builtin read d', 'export d=x', 'local d=x', 'readonly d', 'getopts x d',
    'typeset d=x', 'declare d=x', ': $((d=1))', 'read -r x "$y"', 'command read -r "$v"',
    'for d in x; do :; done'])
def test_disk_guard_refuses_every_way_to_change_the_variable(change):
    body = LSBLK + f'case "$d" in sda) {change}; smartctl -H "/dev/$d";; esac\ndone'
    assert problems(body), change


@pytest.mark.parametrize('body', [
    'while command read -r a; do case "$a" in md0) mdadm -D "/dev/$a";; esac\n'
    'done < /proc/mdstat',
    'while read -r a < /etc/hosts; do case "$a" in md0) mdadm -D "/dev/$a";; esac\n'
    'done < /proc/mdstat'])
def test_read_loop_binds_only_a_plain_read_of_the_loop_input(body):
    assert problems(body), body


@pytest.mark.parametrize('body', ['docker info', 'docker info --format "{{json .}}"',
                                  'docker system info', 'docker --debug info'])
def test_docker_info_is_refused(body):
    assert problems(body), body
