"""Per-command rules of the probe lint: options, subcommands and embedded program text.

Each `Rules.c_<command>` check receives the command's argument words (`probelint.Word`) and
reports through `ctx.bad(line, message)`. Option parsing follows GNU conventions.
"""
import re


def show(word):
    """The word's text with each expansion shown as `$var`."""
    return word.text.replace('\0', '$var')


def has_flag(args, short, long):
    """True when a short option cluster holds `short` or a word equals `long`."""
    for w in args:
        t = w.lit or ''
        if t == long or (t.startswith('-') and not t.startswith('--') and short in t[1:]):
            return True
    return False


class Scan:
    """Options and operands of one command, parsed GNU style.

    `flags` holds (option, value) pairs; `pos` holds (word, free) pairs, where `free` means
    the operand follows `--` and cannot be read as an option.
    """

    def __init__(self, ctx, cmd, name, args, short='', short_arg='', long=(), long_arg=(),
                 forbid=(), permute=True, any_long=False):
        self.flags, self.pos = [], []

        def bad(msg):
            ctx.bad(cmd.line, f'{name}: {msg}')

        i, ended, stopped = 0, False, False
        while i < len(args):
            w = args[i]
            t = w.lit
            i += 1
            if ended or stopped or t is None or t == '-' or not t.startswith('-'):
                self.pos.append((w, ended))
                stopped = stopped or not permute
                continue
            if t == '--':
                ended = True
                continue
            if t.startswith('--'):
                key, eq, val = t.partition('=')
                if key in forbid:
                    bad(f'{key} is not allowed')
                elif key in long_arg and not eq:
                    val, i = self.value(args, i, bad, key)
                elif key not in long and key not in long_arg and not any_long:
                    bad(f'unknown option {key}')
                self.flags.append((key, val if eq or key in long_arg else None))
                continue
            for j, ch in enumerate(t[1:], 1):
                flag = '-' + ch
                if flag in forbid:
                    bad(f'{flag} is not allowed')
                if ch in short_arg:
                    if j + 1 < len(t):
                        val = t[j + 1:]
                    else:
                        val, i = self.value(args, i, bad, flag)
                    self.flags.append((flag, val))
                    break
                if ch not in short and flag not in forbid:
                    bad(f'unknown option {flag}')
                self.flags.append((flag, None))

    @staticmethod
    def value(args, i, bad, flag):
        """Takes the next word as the value of `flag`; returns (value, next index)."""
        if i >= len(args):
            bad(f'{flag} needs a value')
            return None, i
        if args[i].unq_exp:
            bad(f'the value of {flag} is an unquoted expansion')
        return args[i].lit, i + 1

    def has(self, *names):
        """True when any of the options was given."""
        return any(f in names for f, _ in self.flags)

    def values(self, *names):
        """The values given to the options, in order; None for a non-literal value."""
        return [v for f, v in self.flags if f in names]

    def fixed(self, ctx, cmd, name, start=0):
        """Refuses operands that could turn into options at run time."""
        for w, free in self.pos[start:]:
            if w.dyn and not free:
                ctx.bad(cmd.line, f'{name}: an argument from an expansion or xargs could '
                        'become an option; put it after --')
                return

    def words(self):
        """The operands' literal values; None for an expanded one."""
        return [w.lit for w, _ in self.pos]


def sed_script(text):
    """Problems in a sed script: the w, W and e commands and the s flags w and e."""
    found, i, n = [], 0, len(text)

    def regex_end(i, delim):
        while i < n and text[i] != '\n':
            if text[i] == '\\':
                i += 2
                continue
            if text[i] == delim:
                return i + 1
            i += 1
        return -1

    def to_separator(i):
        while i < n and text[i] not in ';\n':
            i += 1
        return i

    while i < n:
        if text[i] in ' \t\n;{}!':
            i += 1
            continue
        while i < n and (text[i].isdigit() or text[i] in '$,~+ '):
            i += 1
        if i < n and text[i] in '/\\':
            delim = '/' if text[i] == '/' else text[i + 1:i + 2]
            i = regex_end(i + (1 if text[i] == '/' else 2), delim)
            if i < 0:
                return found + ['sed: unterminated address']
            continue  # the address may go on with flags, a comma or a second address
        if i >= n:
            break
        c = text[i]
        i += 1
        if c in '{}!IM':
            continue
        if c in 'wWe':
            found.append(f'sed: command {c} is not allowed')
            i = to_separator(i)
        elif c in 'sy':
            delim = text[i:i + 1]
            if not delim or delim in '\\\n':
                return found + [f'sed: bad {c} command']
            i = regex_end(i + 1, delim)
            i = regex_end(i, delim) if i >= 0 else -1
            if i < 0:
                return found + [f'sed: unterminated {c} command']
            while c == 's' and i < n and text[i] in 'gpiImMe0123456789w':
                if text[i] in 'ew':
                    found.append(f'sed: flag {text[i]} is not allowed')
                i += 1
        elif c in 'aicrRbtTv:#dDgGhHlnNpPqQxz=FL':
            i = to_separator(i)
        else:
            return found + [f'sed: unknown command {c}']
    return found


def awk_strip(text):
    """Replaces awk string and regex literals with empty ones and drops comments."""
    out, i, n, prev = [], 0, len(text), ''
    while i < n:
        c = text[i]
        if c == '"' or (c == '/' and (prev == '' or prev in '(,~!{};&|\n=?:')):
            j, bracket = i + 1, False
            while j < n and text[j] != '\n' and (text[j] != c or bracket):
                if text[j] == '\\':
                    j += 1
                elif c == '/' and text[j] == '[':
                    bracket = True
                elif text[j] == ']':
                    bracket = False
                j += 1
            out.append(c + c)
            i, prev = j + 1, c
        elif c == '#':
            end = text.find('\n', i)
            i = n if end < 0 else end
        else:
            out.append(c)
            prev = c if not c.isspace() or c == '\n' else prev
            i += 1
    return ''.join(out)


AWK_CALLS = re.compile(r'\b(system|exec|unlink|rename|mkdir|open)\s*\(|`|@load|@include')
PERL_DENY = re.compile(
    r'\b(system|exec|qx|readpipe|unlink|rename|mkdir|rmdir|chmod|chown|chroot|kill|'
    r'truncate|symlink|link|utime|syscall|fork|eval|require|do|sysopen|pipe|socket|'
    r'socketpair|connect|bind|dbmopen|dump|setpgrp|setpriority|umask|ioctl|fcntl|msgsnd|'
    r'msgctl|shmwrite|shmctl|semop|semctl|CORE)\b'
    r'|`|\$\^I|\buse\s+(?!strict\b|warnings\b)')
PERL_SUBST_E = re.compile(r'(?<![\w$@%&])s\s*[^\w\s;]')
PERL_FLAGS_E = re.compile(r'[^\w\s][msixpodualngcr]*e[msixpodualngcre]*\b')


def perl_text(text):
    """Problems in perl program text: commands, file changes, eval and write opens."""
    found = []
    match = PERL_DENY.search(text)
    if match:
        word = {'`': 'a backquote', '$^I': 'in-place editing'}.get(match[0], match[0].strip())
        found.append(f'perl: {word} is not allowed')
    if PERL_SUBST_E.search(text) and PERL_FLAGS_E.search(text):
        found.append('perl: a substitution may carry the e flag')
    for m in re.finditer(r'\bopen\b', text):
        seg = text[m.end():].split(';', 1)[0]
        if re.search(r'[>|+]', seg) or '<' not in seg:
            found.append('perl: open must read with an explicit "<" mode')
            break
    return found


def sql_statement(stmt):
    """Problems in a `mysql -e` statement: one literal SELECT or SHOW, not into a file."""
    if stmt is None:
        return ['mysql: the statement must be literal']
    text = stmt.strip()
    text = text[:-1] if text.endswith(';') else text
    if ';' in text or '\\' in text or '\n' in text:
        return ['mysql: one statement only, without client commands']
    if not re.match(r'(?i)(SELECT|SHOW)\b', text):
        return ['mysql: only SELECT and SHOW statements are allowed']
    if re.search(r'(?i)\bINTO\s+(OUTFILE|DUMPFILE)\b', text):
        return ['mysql: SELECT INTO a file is not allowed']
    return []


SYSTEMCTL_SUBS = {'list-units', 'list-unit-files', 'list-timers', 'show', 'status', 'cat'}
DOCKER_SUBS = {'ps', 'inspect', 'version', 'info', 'images', 'port', 'top'}
DOCKER_PAIRS = {'system': {'df'}, 'network': {'ls', 'inspect'}, 'volume': {'ls', 'inspect'}}
LOCAL_HOSTS = {'localhost', '127.0.0.1', '::1'}
IP_FLAGS = {'4', '6', '0', 's', 'stats', 'statistics', 'd', 'details', 'o', 'oneline', 'br',
            'brief', 'j', 'json', 'p', 'pretty', 'c', 'color', 'h', 'human',
            'human-readable', 'r', 'resolve', 'a', 'all', 't', 'timestamp', 'ts', 'N',
            'numeric', 'iec'}
VNSTAT_DENY = {'-u', '-r', '--update', '--reset', '--add', '--remove', '--rename',
               '--setalias', '--force', '--create', '--delete', '--sync', '--enable',
               '--disable', '--cleartop', '--rebuildtotal', '--savemerged', '--nick'}


class Rules:
    """Per-command checks, named `c_<command>`; each reports through `ctx.bad`."""

    @staticmethod
    def unwrap(ctx, cmd, name, args):
        """Checks a wrapper's own options; returns the wrapped command words."""
        if name == 'command':
            scan = Scan(ctx, cmd, name, args, short='pvV', permute=False)
            return None if scan.has('-v', '-V') else [w for w, _ in scan.pos]
        if name == 'nice':
            if args and re.fullmatch(r'-\d+', args[0].lit or ''):
                args = args[1:]
            scan = Scan(ctx, cmd, name, args, short_arg='n', long_arg=('--adjustment',),
                        permute=False)
        elif name == 'ionice':
            scan = Scan(ctx, cmd, name, args, short='t', short_arg='cnpPu',
                        long=('--ignore',), long_arg=('--class', '--classdata'),
                        forbid=('-p', '-P', '-u', '--pid', '--pgid', '--uid'), permute=False)
        else:
            scan = Scan(ctx, cmd, name, args, short='0rtxp', short_arg='adEILnPs',
                        long=('--null', '--no-run-if-empty', '--verbose', '--exit',
                              '--interactive'),
                        long_arg=('--arg-file', '--delimiter', '--max-lines', '--max-args',
                                  '--max-procs', '--max-chars', '--replace', '--eof',
                                  '--process-slot-var'), permute=False)
        return [w for w, _ in scan.pos]

    @staticmethod
    def c_dot(ctx, cmd, name, args):
        if not args or args[0].lit is None:
            ctx.bad(cmd.line, '. needs a literal file')

    @staticmethod
    def c_sed(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='nrsuzE', short_arg='efil',
                    long=('--quiet', '--silent', '--regexp-extended', '--null-data',
                          '--zero-terminated', '--separate', '--unbuffered', '--posix',
                          '--debug', '--sandbox', '--follow-symlinks'),
                    long_arg=('--expression', '--file', '--line-length'),
                    forbid=('-i', '--in-place', '-f', '--file'))
        scripts = scan.values('-e', '--expression')
        if not scripts and scan.pos:
            scripts = [scan.pos.pop(0)[0].lit]
        for script in scripts:
            if script is None:
                ctx.bad(cmd.line, 'sed: the script must be literal')
            else:
                for msg in sed_script(script):
                    ctx.bad(cmd.line, msg)
        scan.fixed(ctx, cmd, name)

    @staticmethod
    def c_find(ctx, cmd, name, args):
        deny = {'-delete', '-exec', '-execdir', '-ok', '-okdir', '-fprint', '-fprint0',
                '-fprintf', '-fls'}
        for w in args:
            if w.lit in deny:
                ctx.bad(cmd.line, f'find: {w.lit} is not allowed')
            elif w.lit is None and w.dyn and not (w.text == '\0' and w.vars == ['IM_PRUNE']):
                ctx.bad(cmd.line, 'find: an expanded argument could become an expression')

    @staticmethod
    def c_awk(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short_arg='Fv',
                    long_arg=('--field-separator', '--assign'), permute=False)
        if not scan.pos:
            ctx.bad(cmd.line, 'awk: needs a program text')
            return
        word = scan.pos[0][0]
        if word.lit is None:
            ctx.bad(cmd.line, 'awk: the program text must be literal')
            return
        text = word.lit
        stripped = awk_strip(text)
        if AWK_CALLS.search(text) or AWK_CALLS.search(stripped):
            ctx.bad(cmd.line, 'awk: commands, file changes and extensions are not allowed')
        if re.search(r'(?<!\|)\|(?!\|)', stripped):
            ctx.bad(cmd.line, 'awk: pipes to or from a command are not allowed')
        if re.search(r'\bprintf?\b[^;}\n]*>', stripped):
            ctx.bad(cmd.line, 'awk: print to a file is not allowed')

    @staticmethod
    def c_perl(ctx, cmd, name, args):
        programs, i = [], 0
        while i < len(args):
            t = args[i].lit
            if t is None:
                ctx.bad(cmd.line, 'perl: an expanded argument could become a switch')
                return
            if t == '--' or not t.startswith('-') or t == '-':
                i += t == '--'
                break
            i += 1
            i = Rules.perl_switch(ctx, cmd, t, args, i, programs)
        if not programs:
            ctx.bad(cmd.line, 'perl: needs -e (a script file is not allowed)')
        for text in programs:
            if text is None:
                ctx.bad(cmd.line, 'perl: the program text must be literal')
                continue
            for msg in perl_text(text):
                ctx.bad(cmd.line, msg)
        if any(w.lit is None or w.glob for w in args[i:]):
            ctx.bad(cmd.line, 'perl: file arguments must be literal (perl opens them by name)')

    @staticmethod
    def perl_switch(ctx, cmd, t, args, i, programs):
        """Reads one switch word; collects -e programs; returns the next index."""
        j = 1
        while j < len(t):
            ch, rest = t[j], t[j + 1:]
            if ch in 'eE':
                if rest:
                    programs.append(rest)
                elif i < len(args):
                    programs.append(args[i].lit)
                    i += 1
                break
            if ch in 'l0':  # optional octal number, or 0x and hex digits
                j += 1
                if ch == '0' and t[j:j + 1] in ('x', 'X'):
                    j += 1
                    while j < len(t) and t[j] in '0123456789abcdefABCDEF':
                        j += 1
                while j < len(t) and t[j] in '01234567':
                    j += 1
                continue
            if ch in 'FC' or (ch in 'Mm' and rest in ('strict', 'warnings')):
                break  # the rest of the word is the switch's value
            if ch not in 'anpswWXtT':
                ctx.bad(cmd.line, f'perl: switch -{ch} is not allowed')
                break
            j += 1
        return i

    @staticmethod
    def c_docker(ctx, cmd, name, args):
        sub = args[0].lit if args else None
        second = args[1].lit if len(args) > 1 else None
        if sub in DOCKER_PAIRS:
            ok = second in DOCKER_PAIRS[sub]
        elif sub == 'stats':
            ok = any(w.lit == '--no-stream' for w in args[1:])
        else:
            ok = sub in DOCKER_SUBS
        if not ok:
            ctx.bad(cmd.line, 'docker: only ' + ', '.join(sorted(DOCKER_SUBS)) +
                    ', system df, stats --no-stream, network and volume ls or inspect')

    @staticmethod
    def c_systemctl(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='alqr', short_arg='tpsonHM',
                    long_arg=('--type', '--property', '--signal', '--output', '--lines',
                              '--state', '--root', '--job-mode', '--what'),
                    forbid=('-H', '--host', '-M', '--machine'), any_long=True)
        sub = scan.pos[0][0].lit if scan.pos else None
        if sub is None or not (sub in SYSTEMCTL_SUBS or sub.startswith('is-')):
            ctx.bad(cmd.line, 'systemctl: only list-units, list-unit-files, list-timers, '
                    'show, status, cat and is-*')
        scan.fixed(ctx, cmd, name)

    @staticmethod
    def c_mysql(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='NBsrtEHX', short_arg='uhPSDep',
                    long=('--batch', '--silent', '--skip-column-names', '--raw', '--table',
                          '--vertical', '--xml', '--html', '--column-names',
                          '--no-defaults'),
                    long_arg=('--user', '--host', '--port', '--socket', '--database',
                              '--execute', '--defaults-file', '--defaults-extra-file',
                              '--protocol', '--connect-timeout', '--default-character-set'))
        statements = scan.values('-e', '--execute')
        if not statements:
            ctx.bad(cmd.line, 'mysql: needs -e with a SELECT or SHOW statement')
        for stmt in statements:
            for msg in sql_statement(stmt):
                ctx.bad(cmd.line, msg)
        Rules.local_only(ctx, cmd, scan)
        if len(scan.pos) > 1:
            ctx.bad(cmd.line, 'mysql: at most one database name')
        scan.fixed(ctx, cmd, name)

    @staticmethod
    def local_only(ctx, cmd, scan):
        if any(v not in LOCAL_HOSTS for v in scan.values('-h', '--host')):
            ctx.bad(cmd.line, f'{cmd.name}: only a local host')

    @staticmethod
    def c_mysqladmin(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='sv', short_arg='uhPSp',
                    long_arg=('--user', '--host', '--port', '--socket', '--defaults-file'))
        Rules.local_only(ctx, cmd, scan)
        Rules.subcommands(ctx, cmd, name, scan, {'status', 'variables', 'extended-status',
                                                 'version'}, every=True)

    @staticmethod
    def subcommands(ctx, cmd, name, scan, allowed, every=False):
        words = scan.words()
        if not words or any(w not in allowed for w in (words if every else words[:1])):
            ctx.bad(cmd.line, f'{name}: only ' + ', '.join(sorted(allowed)))
        scan.fixed(ctx, cmd, name, 0 if every else 1)

    @staticmethod
    def c_rabbitmqctl(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='qsl', short_arg='ntp',
                    long=('--quiet', '--silent', '--longnames'),
                    long_arg=('--node', '--timeout', '--vhost', '--formatter'),
                    forbid=('-n', '--node'))  # another node is a network peer
        Rules.subcommands(ctx, cmd, name, scan, {'status', 'list_vhosts', 'list_users',
                                                 'version'})

    @staticmethod
    def c_supervisorctl(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short_arg='cupsi',
                    long_arg=('--configuration', '--username', '--password'),
                    forbid=('-s', '--serverurl', '-c', '--configuration', '-i',
                            '--interactive'), permute=False)  # a config can name a URL
        Rules.subcommands(ctx, cmd, name, scan, {'status', 'avail', 'version', 'pid'})

    @staticmethod
    def c_smartctl(ctx, cmd, name, args):
        deny = ('--test', '--smart', '--abort', '--offlineauto', '--saveauto', '--set')
        for w in args:
            t = w.lit or ''
            if t.startswith('--') and t.split('=')[0] in deny:
                ctx.bad(cmd.line, f'smartctl: {t.split("=")[0]} is not allowed')
            elif t.startswith('-') and not t.startswith('--') and set(t[1:]) & set('tsXoS'):
                ctx.bad(cmd.line, 'smartctl: -t, -s, -X, -o and -S are not allowed')
            elif w.dyn:
                ctx.bad(cmd.line, 'smartctl: an expanded argument could become an option')

    @staticmethod
    def c_mdadm(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='DEsbvYt',
                    long=('--detail', '--examine', '--scan', '--brief', '--verbose',
                          '--export', '--test'))
        if not scan.has('-D', '-E', '--detail', '--examine'):
            ctx.bad(cmd.line, 'mdadm: only --detail or --examine')
        scan.fixed(ctx, cmd, name)

    @staticmethod
    def c_iptables(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='SLnvxw', short_arg='t',
                    long=('--list', '--list-rules', '--numeric', '--verbose', '--exact',
                          '--line-numbers', '--wait'), long_arg=('--table',))
        if not scan.has('-S', '-L', '--list', '--list-rules'):
            ctx.bad(cmd.line, f'{name}: only -S or -L')
        scan.fixed(ctx, cmd, name)

    c_ip6tables = c_iptables

    @staticmethod
    def c_nft(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='ansjtyNSuTp',
                    long=('--handle', '--numeric', '--stateless', '--json', '--terse',
                          '--numeric-priority', '--reversedns', '--service', '--guid',
                          '--numeric-protocol', '--numeric-time'))
        words = scan.words()
        if (not words or None in words or (words[0].split() or [''])[0] != 'list'
                or any(';' in w or '\n' in w for w in words)):
            ctx.bad(cmd.line, 'nft: only list')

    @staticmethod
    def c_ufw(ctx, cmd, name, args):
        words = [w.lit for w in args]
        if not words or words[0] != 'status' or any(
                w not in ('verbose', 'numbered') for w in words[1:]):
            ctx.bad(cmd.line, 'ufw: only status')

    @staticmethod
    def c_sysctl(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='aAXnNebqhd', short_arg='r',
                    long=('--all', '--values', '--names', '--ignore', '--binary', '--quiet'),
                    long_arg=('--pattern',),
                    forbid=('-w', '-p', '-f', '--write', '--load', '--system'))
        if any('=' in (w.lit or '') for w, _ in scan.pos):
            ctx.bad(cmd.line, 'sysctl: setting a value is not allowed')
        scan.fixed(ctx, cmd, name)

    @staticmethod
    def c_ip(ctx, cmd, name, args):
        i = 0
        while i < len(args) and (args[i].lit or '').startswith('-'):
            opt = args[i].lit.lstrip('-')
            i += 1
            if opt in ('n', 'netns', 'f', 'family'):
                i += 1
            elif opt.split('=')[0] not in IP_FLAGS:
                ctx.bad(cmd.line, f'ip: option -{opt} is not allowed')
        words = args[i:]
        if words and words[0].lit is None or len(words) > 1 and words[1].lit not in (
                'show', 'list', 'lst', 'ls', 'get'):
            ctx.bad(cmd.line, 'ip: only show, list or get')

    @staticmethod
    def c_dpkg(ctx, cmd, name, args):
        ok = {'-S', '--search', '-l', '--list', '-L', '--listfiles', '--verify', '-V',
              '--print-architecture'}
        flags = [w.lit for w in args if (w.lit or '').startswith('-')]
        if not flags or any(f not in ok for f in flags):
            ctx.bad(cmd.line, 'dpkg: only -S, -l, -L, --verify, --print-architecture')
        if any(w.dyn for w in args):
            ctx.bad(cmd.line, 'dpkg: an expanded argument could become an option')

    @staticmethod
    def only_flags(ctx, cmd, name, args, ok):
        if not args or any(w.lit not in ok for w in args):
            ctx.bad(cmd.line, f'{name}: only ' + ', '.join(ok))

    @staticmethod
    def c_nginx(ctx, cmd, name, args):
        Rules.only_flags(ctx, cmd, name, args, ('-V', '-v'))

    @staticmethod
    def c_php(ctx, cmd, name, args):
        Rules.only_flags(ctx, cmd, name, args, ('-v', '-i', '-m'))

    @staticmethod
    def c_openssl(ctx, cmd, name, args):
        sub = args[0].lit if args else None
        if sub == 'version':
            if any(w.lit not in ('-a', '-v', '-b', '-o', '-f', '-p', '-d', '-e', '-c', '-r',
                                 '-m') for w in args[1:]):
                ctx.bad(cmd.line, 'openssl version: unknown option')
            return
        if sub != 'x509':
            ctx.bad(cmd.line, 'openssl: only x509 and version')
            return
        noarg = {'noout', 'text', 'subject', 'issuer', 'dates', 'enddate', 'startdate',
                 'serial', 'fingerprint', 'sha1', 'sha256', 'sha512', 'md5', 'hash',
                 'subject_hash', 'issuer_hash', 'email', 'purpose', 'pubkey', 'modulus',
                 'ocsp_uri', 'ocspid', 'alias', 'nocert'}
        witharg = {'in', 'inform', 'nameopt', 'certopt', 'ext', 'checkend'}
        i = 1
        while i < len(args):
            t, i = args[i].lit or '', i + 1
            if t[1:] in witharg and t.startswith('-'):
                if i < len(args) and args[i].unq_exp:
                    ctx.bad(cmd.line, f'openssl: the value of {t} is an unquoted expansion')
                i += 1
            elif not (t.startswith('-') and t[1:] in noarg):
                ctx.bad(cmd.line, f'openssl x509: {show(args[i - 1])} is not allowed')

    @staticmethod
    def c_ssh_keygen(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='lvq', short_arg='fE')
        if not scan.has('-l') or scan.pos:
            ctx.bad(cmd.line, 'ssh-keygen: only -l')

    @staticmethod
    def c_sshd(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='T', short_arg='Cf')
        if not scan.has('-T') or scan.pos:
            ctx.bad(cmd.line, 'sshd: only -T')

    @staticmethod
    def c_dmesg(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='deHkLPrStTuwWxcCDE', short_arg='flsFn',
                    forbid=('-c', '-C', '-n', '-D', '-E', '--clear', '--read-clear',
                            '--console-level', '--console-off', '--console-on'),
                    any_long=True)
        if scan.pos:
            ctx.bad(cmd.line, 'dmesg: takes no operand')

    @staticmethod
    def c_timedatectl(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='a', short_arg='pHM',
                    long=('--no-pager', '--all', '--value', '--no-ask-password'),
                    long_arg=('--property',), forbid=('-H', '--host', '-M', '--machine'))
        words = scan.words()
        if len(words) > 1 or words and words[0] not in ('status', 'show'):
            ctx.bad(cmd.line, 'timedatectl: only status or show')

    @staticmethod
    def c_date(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='uR', short_arg='dfrs',
                    long=('--utc', '--universal', '--rfc-email', '--debug', '--iso-8601',
                          '--rfc-3339'),
                    long_arg=('--date', '--file', '--reference'),
                    forbid=('-s', '--set'))
        if any(not (w.lit or '').startswith('+') for w, _ in scan.pos):
            ctx.bad(cmd.line, 'date: operands other than +FORMAT set the clock')

    @staticmethod
    def c_hostname(ctx, cmd, name, args):
        ok = {'-f', '-s', '-d', '-i', '-I', '-A', '-a', '-y', '-n', '-V', '--fqdn', '--long',
              '--short', '--domain', '--ip-address', '--all-ip-addresses', '--all-fqdns',
              '--alias', '--nis', '--yp', '--version'}
        if any(w.lit not in ok for w in args):
            ctx.bad(cmd.line, 'hostname: flags only (an operand sets the name)')

    @staticmethod
    def c_sort(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='bcCdfghiMnRrsuVzm', short_arg='ktSoT',
                    forbid=('-o', '-T', '--output', '--temporary-directory',
                            '--compress-program'), any_long=True)
        scan.fixed(ctx, cmd, name)

    @staticmethod
    def c_uniq(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short='cdDiuz', short_arg='fsw', any_long=True)
        if len(scan.pos) > 1:
            ctx.bad(cmd.line, 'uniq: a second operand is an output file')
        scan.fixed(ctx, cmd, name)

    @staticmethod
    def c_ss(ctx, cmd, name, args):
        for w in args:
            t = w.lit or ''
            if t in ('--kill', '--diag') or t.startswith('--diag=') or (
                    t[:1] == '-' and t[1:2] != '-' and set(t[1:]) & {'K', 'D'}):
                ctx.bad(cmd.line, 'ss: -K and -D are not allowed')
            elif w.dyn:
                ctx.bad(cmd.line, 'ss: an expanded argument could become an option')

    @staticmethod
    def c_swapon(ctx, cmd, name, args):
        ok = {'-s', '--summary', '--show', '--noheadings', '--bytes', '--raw', '-v',
              '--verbose'}
        words = [(w.lit or '').split('=')[0] for w in args]
        if not words or any(w not in ok for w in words) or not set(words) & {
                '-s', '--summary', '--show'}:
            ctx.bad(cmd.line, 'swapon: only --show or --summary')

    @staticmethod
    def c_lastlog(ctx, cmd, name, args):
        scan = Scan(ctx, cmd, name, args, short_arg='btuR',
                    long_arg=('--before', '--time', '--user', '--root'),
                    forbid=('-C', '-S', '--clear', '--set'))
        if scan.pos:
            ctx.bad(cmd.line, 'lastlog: takes no operand')

    @staticmethod
    def c_vnstat(ctx, cmd, name, args):
        for w in args:
            if (w.lit or '').split('=')[0] in VNSTAT_DENY:
                ctx.bad(cmd.line, f'vnstat: {w.lit} is not allowed')
            elif w.dyn:
                ctx.bad(cmd.line, 'vnstat: an expanded argument could become an option')
