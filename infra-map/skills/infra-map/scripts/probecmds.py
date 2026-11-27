"""Per-command rules of the probe lint: option allow-lists, verbs and embedded program text.

Every allowed command has an explicit list of the exact options it may use (`SPECS`) or a
custom check (`CHECKS`). An option not on the list is refused, and so is any abbreviation of a
long option. A long option whose value is optional takes it only as `--name=VALUE`. Checks get
the command's argument words (`probelint.Word`) and report through `ctx.bad(line, message)`.
"""
import re

MISSING = object()
VAL = 'val'    # a literal value
QVAL = 'qval'  # a literal value or a quoted expansion
OPT = 'opt'    # long only: `--name` or `--name=VALUE`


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


def parse_flags(text):
    """Reads a flag list such as `-n -k: -f:q -l:error|selftest --show?`.

    `:` marks a literal value, `:q` a value that may be a quoted expansion, `:a|b` a fixed set
    of values and a trailing `?` a long option whose value is optional.
    """
    flags = {}
    for item in text.split():
        if item.endswith('?'):
            flags[item[:-1]] = OPT
            continue
        name, colon, rule = item.partition(':')
        if not colon:
            flags[name] = None
        elif rule == '':
            flags[name] = VAL
        elif rule == 'q':
            flags[name] = QVAL
        else:
            flags[name] = frozenset(rule.split('|'))
    return flags


class Spec:
    """The options and operands one command may take.

    `operands` is `any` (an expansion must be quoted, start with a literal other than `-`, or
    follow `--`), `literal`, `none` or `free`. `stop` ends option parsing at the first operand.
    """

    def __init__(self, flags='', operands='any', most=None, numeric=False, stop=False):
        self.flags = parse_flags(flags)
        self.operands = operands
        self.most = most
        self.numeric = numeric
        self.stop = stop


def dynamic(w):
    """True when a word's value, or its first character, is only known at run time."""
    return w.lit is None or (w.glob and w.first_dyn)


def operand_ok(w, free):
    """True when an operand cannot turn into an option or into several words."""
    if not dynamic(w) or free:
        return True
    return not w.unq_exp and not w.first_dyn and not w.text.startswith('-')


def scan(ctx, cmd, name, args, spec):
    """Parses options against an allow-list; returns (flags, operands).

    `flags` holds (option, value) pairs. `operands` holds (word, free) pairs, where `free`
    means the operand follows `--`.
    """
    flags, ops = [], []

    def bad(msg):
        ctx.bad(cmd.line, f'{name}: {msg}')

    i, ended, stopped = 0, False, False
    while i < len(args):
        w = args[i]
        t = w.lit
        i += 1
        if ended or stopped or dynamic(w) or t == '-' or not t.startswith('-'):
            ops.append((w, ended))
            stopped = stopped or spec.stop
            continue
        if t == '--':
            ended = True
            continue
        if spec.numeric and re.fullmatch(r'-[0-9]+', t):
            flags.append(('-N', t[1:]))
            continue
        if t.startswith('--'):
            key, eq, val = t.partition('=')
            arity = spec.flags.get(key, MISSING)
            if arity is MISSING:
                bad(f'option {key} is not allowed')
            elif arity is None and eq:
                bad(f'{key} takes no value')
            elif arity not in (None, OPT) and not eq:
                if i >= len(args):  # every listed long option with a value requires one
                    bad(f'{key} needs a value')
                else:
                    word, val = args[i], args[i].lit
                    i += 1
                    if val is None and (arity != QVAL or word.unq_exp):
                        bad(f'the value of {key} must be literal')
            if isinstance(arity, frozenset) and val not in arity:
                bad(f'{key} {val} is not allowed')
            flags.append((key, val if eq or arity not in (None, OPT) else None))
            continue
        for j, ch in enumerate(t[1:], 1):
            flag = '-' + ch
            arity = spec.flags.get(flag, MISSING)
            if arity is MISSING or arity == OPT:
                bad(f'option {flag} is not allowed')
                break
            if arity is None:
                flags.append((flag, None))
                continue
            word = None
            if j + 1 < len(t):
                val = t[j + 1:]
            elif i < len(args):
                word, val = args[i], args[i].lit
                i += 1
            else:
                bad(f'{flag} needs a value')
                break
            if word is not None and val is None and (arity != QVAL or word.unq_exp):
                bad(f'the value of {flag} must be literal')
            elif isinstance(arity, frozenset) and val not in arity:
                bad(f'{flag} {val} is not allowed')
            flags.append((flag, val))
            break
    if spec.operands == 'none' and ops:
        bad('takes no operands')
    elif spec.most is not None and len(ops) > spec.most:
        bad(f'takes at most {spec.most} operand{"s" if spec.most > 1 else ""}')
    elif spec.operands == 'literal' and any(dynamic(w) for w, _ in ops):
        bad('operands must be literal')
    elif spec.operands == 'any' and not all(operand_ok(w, f) for w, f in ops):
        bad('an expanded operand could become an option; quote it after a literal or '
            'put it after --')
    return flags, ops


def given(flags, *names):
    """True when any of the options was given."""
    return any(f in names for f, _ in flags)


def literals(ops):
    """The operands' literal values; None for an expanded one."""
    return [None if dynamic(w) else w.lit for w, _ in ops]


SPECS = {
    'atq': Spec(operands='none'),
    'basename': Spec(most=2),
    'cat': Spec(),
    'column': Spec('-t -s:'),
    'comm': Spec('-1 -2 -3', most=2),
    'cut': Spec('-d: -f: -c:'),
    'df': Spec('-h -T -P -i -k -l'),
    'dirname': Spec(),
    'dmesg': Spec('-T --time-format:iso -l: -x', operands='none'),
    'dpkg-query': Spec('-W -l -s -S -L -f: --showformat:'),
    'du': Spec('-s -h -x -k -m -c -d:'),
    'findmnt': Spec('-n -l -r -J -o: -t:'),
    'free': Spec('-m -h -b -k -w -t', operands='none'),
    'getcap': Spec('-r -v'),
    'getent': Spec(),
    'grep': Spec('-c -i -v -E -F -h -H -l -n -o -q -r -s -w -x -e:q -m: -A: -B: -C:'),
    'head': Spec('-n: -c:', numeric=True),
    'hostname': Spec('-f -s -d -i -I -A -a', operands='none'),
    'id': Spec('-u -g -G -n -r', most=1),
    'iptables-save': Spec('-t:', operands='none'),
    'last': Spec('-n: -F -w -x -i -f:q', numeric=True),
    'lastlog': Spec('-b: -t: -u:', operands='none'),
    'ls': Spec('-l -a -A -d -h -n -i -R -t -r -S -1 -L'),
    'lsblk': Spec('-n -l -J -b -d -f -p -r -a -o:'),
    'lsmod': Spec(operands='none'),
    'lvs': Spec('-a -o: --noheadings --nosuffix --readonly --units: --separator:'),
    'nproc': Spec('--all', operands='none'),
    'pgrep': Spec('-a -l -f -x -c -u:'),
    'pvs': Spec('-a -o: --noheadings --nosuffix --readonly --units: --separator:'),
    'readlink': Spec('-f -e'),
    'sha256sum': Spec(),
    'smartctl': Spec('-a -x -H -i -A -j -l:error|selftest -d:', operands='literal'),
    'sort': Spec('-n -r -u -h -s -k: -t: -S:'),
    'ss': Spec('-H -l -n -t -u -p -a -e -i -o', operands='literal'),
    'stat': Spec('-c: -L -f -t'),
    'swapon': Spec('-s --summary --show? --noheadings --bytes --raw', operands='none'),
    'sysctl': Spec('-a -n -N -e', operands='literal'),
    'tail': Spec('-n: -c:', numeric=True),
    'tr': Spec('-d -s -c', operands='literal'),
    'uname': Spec('-a -s -r -m -n -v -o -p -i', operands='none'),
    'uniq': Spec('-c -d -u', most=1),
    'uptime': Spec('-p -s', operands='none'),
    'vgs': Spec('-a -o: --noheadings --nosuffix --readonly --units: --separator:'),
    'vmstat': Spec('-s -w -a -t -S:', operands='literal'),
    'vnstat': Spec('--json --oneline -i: -h -d -m', operands='none'),
    'wc': Spec('-l -c -w -m -L'),
    'who': Spec('-a -b -u -H -q', operands='none'),
    'zcat': Spec('-f'),
    'sleep': Spec(operands='literal', most=1),  # test fixtures only
    'yes': Spec(operands='literal', most=1),  # test fixtures only
}
FREE = {'echo', 'test', '[', ':', 'true', 'expr', 'exit', 'return', 'shift', 'im_skip'}
REFUSED = {'eval', 'exec', 'source', 'export', 'readonly', 'local', 'declare', 'typeset',
           'trap', 'alias', 'let'}
SOURCEABLE = {'/etc/os-release', '/usr/lib/os-release', '/etc/lsb-release'}
WRAPPERS = {'nice': Spec('-n:', stop=True), 'ionice': Spec('-c: -n: -t', stop=True),
            'xargs': Spec('-0 -r -n: -P:', stop=True)}


def unwrap(ctx, cmd, name, args):
    """Checks a wrapper's own options; returns the wrapped command words, or None."""
    if name == 'command':
        if args and args[0].lit == '-v':
            scan(ctx, cmd, name, args[1:], Spec(operands='literal'))
            return None  # a lookup runs nothing
        return list(args)
    _, ops = scan(ctx, cmd, name, args, WRAPPERS[name])
    return [w for w, _ in ops]


def check(ctx, cmd, name, args):
    """Applies the rules of one command (rules 3 and 4 and the option allow-lists)."""
    if name in FREE:
        return
    if name in SPECS:
        flags, ops = scan(ctx, cmd, name, args, SPECS[name])
        extra = POST.get(name)
        if extra:
            extra(ctx, cmd, flags, ops)
        return
    custom = CHECKS.get(name)
    if custom is None:
        ctx.bad(cmd.line, f'{name}: no rule for this command')
    else:
        custom(ctx, cmd, name, args)


def covered(name):
    """True when a command has a rule (an allow-list, a custom check or no options)."""
    return name in FREE or name in SPECS or name in CHECKS or name in WRAPPERS or (
        name == 'command')


# Post-scan checks for commands with an allow-list.

def post_smartctl(ctx, cmd, flags, ops):
    if not ops:
        ctx.bad(cmd.line, 'smartctl: needs a device')


def post_ss(ctx, cmd, flags, ops):
    if any('/' in (w.lit or '') for w, _ in ops):
        ctx.bad(cmd.line, 'ss: a filter must not hold a path')


def post_sysctl(ctx, cmd, flags, ops):
    if any('=' in (w.lit or '') or '/' in (w.lit or '') for w, _ in ops):
        ctx.bad(cmd.line, 'sysctl: setting a value is not allowed')


def post_swapon(ctx, cmd, flags, ops):
    if not given(flags, '-s', '--summary', '--show'):
        ctx.bad(cmd.line, 'swapon: only --show or --summary')


def post_vmstat(ctx, cmd, flags, ops):
    if any(not (w.lit or '').isdigit() for w, _ in ops):
        ctx.bad(cmd.line, 'vmstat: operands are a delay and a count')


POST = {'smartctl': post_smartctl, 'ss': post_ss, 'sysctl': post_sysctl,
        'swapon': post_swapon, 'vmstat': post_vmstat}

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


AWK_WORDS = re.compile(r'\b(system|close|fflush)\b|@|/inet|`')
SQL_TABLES = re.compile(r'(?i)^(information_schema|performance_schema)\.\w+$|^mysql\.user$')
SQL_FUNCS = {'COUNT', 'SUM', 'ROUND'}
SQL_KEYWORDS = {'IN', 'AND', 'OR', 'NOT', 'WHERE', 'ON'}
SQL_DENY = re.compile(r'(?i)\b(INTO|OUTFILE|DUMPFILE|LOAD|SLEEP|BENCHMARK|UNION)\b')
SQL_TOKEN = re.compile(r"\s+|'[^'\\]*'|[A-Za-z_][\w$]*(\.[A-Za-z_*][\w$]*)?|\d+(\.\d+)?|"
                       r"<=|>=|<>|!=|[=<>,()*./+%-]")


def awk_program(text):
    """Problems in an awk program: commands, pipes, extensions and print to a file."""
    joined = text.replace('\\\n', ' ')
    found = []
    if AWK_WORDS.search(joined):
        found.append('awk: system, close, fflush, @, /inet and backquotes are not allowed')
    stripped = awk_strip(joined)
    if re.search(r'(?<!\|)\|(?!\|)', stripped):
        found.append('awk: pipes to or from a command are not allowed')
    for m in re.finditer(r'\bprintf?\b', stripped):
        span = re.split(r'[;}]', stripped[m.end():], maxsplit=1)[0]
        if '>' in span:
            found.append('awk: print to a file is not allowed')
            break
    return found


def sql_statement(stmt):
    """Problems in a `mysql -e` statement, matched against an allow-list of shapes."""
    if stmt is None:
        return ['mysql: the statement must be literal']
    text = stmt.strip()
    text = text[:-1].rstrip() if text.endswith(';') else text
    if re.search(r"/\*|--|#|;|\\|\n|\"|`", text):
        return ['mysql: comments, double quotes, backquotes, escapes and a second statement '
                'are not allowed']
    if SQL_DENY.search(re.sub(r"'[^']*'", "''", text)):
        return ['mysql: INTO, OUTFILE, DUMPFILE, LOAD, SLEEP, BENCHMARK and UNION are not '
                'allowed']
    tokens, pos = [], 0
    while pos < len(text):
        m = SQL_TOKEN.match(text, pos)
        if not m:
            return [f'mysql: unexpected text at "{text[pos:pos + 10]}"']
        if not m[0].isspace():
            tokens.append(m[0])
        pos = m.end()
    upper = [t.upper() for t in tokens]
    if not upper or upper[0] not in ('SHOW', 'SELECT'):
        return ['mysql: only SHOW and SELECT statements are allowed']
    for k, tok in enumerate(upper[:-1]):
        if tokens[k + 1] == '(' and re.match(r'[A-Z_]', tok) and tok not in (
                SQL_FUNCS | SQL_KEYWORDS):
            return [f'mysql: function {tokens[k]} is not allowed']
    if upper[0] == 'SELECT':
        if upper.count('SELECT') > 1:
            return ['mysql: subqueries are not allowed']
        tables = [tokens[k + 1] for k, t in enumerate(upper[:-1]) if t in ('FROM', 'JOIN')]
        if 'FROM' not in upper or any(not SQL_TABLES.match(t) for t in tables):
            return ['mysql: SELECT only from information_schema, performance_schema or '
                    'mysql.user']
    return []


SIDECAR_DENY = re.compile(
    r'\b(system|exec|unlink|rename|qx)\b|`|\$\{\^I\}|\$\^I|\bsyscall\b(?![^;\n]*statx)')


def sidecar_problems(text):
    """Problems in a perl sidecar: commands, file changes and opens for writing."""
    found = []
    match = SIDECAR_DENY.search(text)
    if match:
        found.append(f'sidecar: {match[0]} is not allowed')
    for m in re.finditer(r'\bopen\s*\(', text):
        seg = text[m.end():].split(';', 1)[0]
        if re.search(r'[>|+]', seg) or '<' not in seg:
            found.append('sidecar: open must read with an explicit "<" mode')
            break
    return found


# Custom checks.

def c_dot(ctx, cmd, name, args):
    if len(args) != 1 or args[0].lit not in SOURCEABLE:
        ctx.bad(cmd.line, '.: only ' + ', '.join(sorted(SOURCEABLE)))


def c_set(ctx, cmd, name, args):
    if not args or any(w.lit not in ('-e', '-u', '-f') for w in args):
        ctx.bad(cmd.line, 'set: only -e, -u and -f')


def c_read(ctx, cmd, name, args):
    _, ops = scan(ctx, cmd, name, args, Spec('-r', operands='literal'))
    for w, _ in ops:
        if not ctx.var_ok(w.lit or ''):
            ctx.bad(cmd.line, f'read: {show(w)} is not a lowercase variable name')


def c_unset(ctx, cmd, name, args):
    if not args or any(not ctx.var_ok(w.lit or '') for w in args):
        ctx.bad(cmd.line, 'unset: only lowercase variable names')


def c_printf(ctx, cmd, name, args):
    if not args or args[0].lit is None or args[0].lit.startswith('-'):
        ctx.bad(cmd.line, 'printf: the format must be a literal that does not start with -')


def c_sed(ctx, cmd, name, args):
    flags, ops = scan(ctx, cmd, name, args, Spec('-n -E -r -e:'))
    scripts = [v for f, v in flags if f == '-e']
    if not scripts:
        if not ops:
            ctx.bad(cmd.line, 'sed: needs a script')
            return
        word = ops.pop(0)[0]
        scripts = [None if dynamic(word) else word.lit]
    for script in scripts:
        if script is None:
            ctx.bad(cmd.line, 'sed: the script must be literal')
        else:
            for msg in sed_script(script):
                ctx.bad(cmd.line, msg)


def c_awk(ctx, cmd, name, args):
    _, ops = scan(ctx, cmd, name, args, Spec('-F: -v:q', operands='free', stop=True))
    if not ops:
        ctx.bad(cmd.line, 'awk: needs a program text')
        return
    word = ops[0][0]
    if not word.sq_only:
        ctx.bad(cmd.line, 'awk: the program must be one single-quoted word')
    else:
        for msg in awk_program(word.lit):
            ctx.bad(cmd.line, msg)
    for w, free in ops[1:]:
        if '/inet' in w.text or not operand_ok(w, False) or (dynamic(w) and not
                                                              w.text.startswith('/')):
            ctx.bad(cmd.line, 'awk: a file operand must be literal or start with a literal /')


FIND_TESTS = parse_flags(
    '-name:q -iname:q -path:q -ipath:q -type: -mtime: -mmin: -ctime: -cmin: -atime: -amin: '
    '-newer:q -size: -perm: -user: -group: -uid: -gid: -nouser -nogroup -maxdepth: '
    '-mindepth: -xdev -mount -prune -o -or -a -and -not ! ( ) -print -print0 -printf: -ls '
    '-regex:q -links: -empty -readable -writable -executable -samefile:q -inum: -lname:q')


def c_find(ctx, cmd, name, args):
    i, paths = 0, True
    while i < len(args):
        w = args[i]
        i += 1
        if w.text == '\0' and w.vars == ['IM_PRUNE'] and w.unq_exp:
            paths = False
            continue
        t = None if dynamic(w) else w.lit
        if paths and (t is None or not (t.startswith('-') or t in ('!', '(', ')'))):
            if not operand_ok(w, False):
                ctx.bad(cmd.line, 'find: an expanded path could become an expression')
            continue
        paths = False
        arity = FIND_TESTS.get(t, MISSING) if t is not None else MISSING
        if arity is MISSING:
            ctx.bad(cmd.line, f'find: {show(w)} is not allowed')
            continue
        if arity is not None:
            if i >= len(args) or (dynamic(args[i]) and (arity != QVAL or args[i].unq_exp)):
                ctx.bad(cmd.line, f'find: {t} needs a literal value')
            i += 1


def c_perl(ctx, cmd, name, args):
    first = args[0] if args else None
    if not (first and first.text == '\0' and first.vars == ['IM_SIDECAR']
            and not first.unq_exp):
        ctx.bad(cmd.line, 'perl: only perl "$IM_SIDECAR" (the probe\'s sidecar) is allowed')
        return
    if not ctx.sidecar:
        ctx.bad(cmd.line, 'perl: the probe has no sidecar')
    for w in args[1:]:
        if dynamic(w) and not (w.text == '\0' and w.vars[0].startswith('IM_')
                               and not w.unq_exp):
            ctx.bad(cmd.line, 'perl: arguments must be literal or a quoted $IM_ variable')


def verb(ctx, cmd, name, ops, verbs, required=True):
    """Checks that the first operand is a literal verb from `verbs`."""
    words = literals(ops)
    if not words and not required:
        return None
    if not words or words[0] not in verbs:
        ctx.bad(cmd.line, f'{name}: only ' + ', '.join(sorted(verbs)))
        return None
    return words[0]


SYSTEMCTL = Spec('--no-pager --plain --full --all --type: --state: --property:')
SYSTEMCTL_VERBS = {'list-units', 'list-unit-files', 'list-timers', 'show', 'status', 'cat',
                   'is-active', 'is-enabled', 'is-failed', 'is-system-running'}


def c_systemctl(ctx, cmd, name, args):
    _, ops = scan(ctx, cmd, name, args, SYSTEMCTL)
    verb(ctx, cmd, name, ops, SYSTEMCTL_VERBS)


DOCKER = {
    'ps': Spec('-a -q --no-trunc --format:', operands='none'),
    'inspect': Spec('-f: --format: -s --type:'),
    'version': Spec('--format:', operands='none'),
    'info': Spec('--format:', operands='none'),
    'images': Spec('-a -q --no-trunc --digests --format:', operands='none'),
    'port': Spec(),
    'top': Spec(),
    'system df': Spec('-v --format:', operands='none'),
    'stats': Spec('-a --no-stream --no-trunc --format:'),
    'network ls': Spec('-q --no-trunc --format:', operands='none'),
    'network inspect': Spec('-f: --format:'),
    'volume ls': Spec('-q --format:', operands='none'),
    'volume inspect': Spec('-f: --format:'),
}


def c_docker(ctx, cmd, name, args):
    words = [w.lit for w in args[:2]]
    key = ' '.join(str(w) for w in words)
    if key not in DOCKER:
        key = str(words[0]) if words else ''
    if key not in DOCKER:
        ctx.bad(cmd.line, 'docker: only ' + ', '.join(sorted(DOCKER)))
        return
    flags, _ = scan(ctx, cmd, f'docker {key}', args[len(key.split()):], DOCKER[key])
    if key == 'stats' and not given(flags, '--no-stream'):
        ctx.bad(cmd.line, 'docker stats: needs --no-stream')


def c_mysql(ctx, cmd, name, args):
    if not args or args[0].lit != '--no-defaults':
        ctx.bad(cmd.line, f'{name}: the first argument must be --no-defaults')
        return
    if name == 'mysqladmin':
        _, ops = scan(ctx, cmd, name, args[1:], Spec('-u: -s', operands='literal'))
        words = literals(ops)
        allowed = {'status', 'variables', 'extended-status', 'version'}
        if not words or any(w not in allowed for w in words):
            ctx.bad(cmd.line, 'mysqladmin: only ' + ', '.join(sorted(allowed)))
        return
    flags, _ = scan(ctx, cmd, name, args[1:],
                    Spec('-N -B -s -e: --batch --skip-column-names -u:', operands='none'))
    statements = [v for f, v in flags if f == '-e']
    if len(statements) != 1:
        ctx.bad(cmd.line, 'mysql: needs one -e statement')
    for stmt in statements:
        for msg in sql_statement(stmt):
            ctx.bad(cmd.line, msg)


def c_verbs(spec, verbs, rest='literal', most=None):
    """Builds a check for a command whose first operand is a verb."""
    def run(ctx, cmd, name, args):
        _, ops = scan(ctx, cmd, name, args, spec)
        if verb(ctx, cmd, name, ops, verbs, required=most != 1) is None:
            return
        tail = ops[1:]
        if most is not None and len(ops) > most:
            ctx.bad(cmd.line, f'{name}: takes at most {most} operands')
        if rest == 'literal' and any(dynamic(w) for w, _ in tail):
            ctx.bad(cmd.line, f'{name}: operands after the verb must be literal')
        if isinstance(rest, set) and any(w not in rest for w in literals(tail)):
            ctx.bad(cmd.line, f'{name}: after the verb only ' + ', '.join(sorted(rest)))
    return run


def c_nft(ctx, cmd, name, args):
    _, ops = scan(ctx, cmd, name, args, Spec('-a -n -j -s -t', operands='literal'))
    words = literals(ops)
    if (not words or None in words or (words[0].split() or [''])[0] != 'list'
            or any(';' in w or '\n' in w for w in words)):
        ctx.bad(cmd.line, 'nft: only list')


def c_iptables(ctx, cmd, name, args):
    flags, _ = scan(ctx, cmd, name, args,
                    Spec('-S -L -n -v -x -w --line-numbers -t:', operands='literal', most=2))
    if not given(flags, '-S', '-L'):
        ctx.bad(cmd.line, f'{name}: only -S or -L')


def c_mdadm(ctx, cmd, name, args):
    flags, _ = scan(ctx, cmd, name, args,
                    Spec('--detail -D --examine -E --scan -s --brief -b --verbose -v',
                         operands='literal'))
    if not given(flags, '-D', '-E', '--detail', '--examine'):
        ctx.bad(cmd.line, 'mdadm: only --detail or --examine')


def c_dpkg(ctx, cmd, name, args):
    flags, _ = scan(ctx, cmd, name, args,
                    Spec('-S -l -L --verify --print-architecture'))
    if len(flags) != 1:
        ctx.bad(cmd.line, 'dpkg: exactly one of -S, -l, -L, --verify, --print-architecture')


def c_only(allowed):
    """Builds a check for a command that takes exactly one word from `allowed`."""
    def run(ctx, cmd, name, args):
        if len(args) != 1 or args[0].lit not in allowed:
            ctx.bad(cmd.line, f'{name}: only one of ' + ', '.join(allowed))
    return run


IP_FLAGS = {'-4', '-6', '-s', '-d', '-o', '-br', '-j', '-p'}
IP_OBJECTS = {'addr', 'address', 'a', 'link', 'l', 'route', 'r', 'rule', 'neigh', 'n',
              'netns'}
IP_VERBS = {'show', 'list', 'ls', 'lst', 'get'}


def c_ip(ctx, cmd, name, args):
    i = 0
    while i < len(args) and (args[i].lit or '').startswith('-'):
        if args[i].lit not in IP_FLAGS:
            ctx.bad(cmd.line, f'ip: option {args[i].lit} is not allowed')
        i += 1
    words = args[i:]
    if not words or words[0].lit not in IP_OBJECTS:
        ctx.bad(cmd.line, 'ip: only the objects ' + ', '.join(sorted(IP_OBJECTS)))
        return
    if len(words) > 1 and words[1].lit not in IP_VERBS:
        ctx.bad(cmd.line, 'ip: only show, list or get')
    if any(w.unq_exp or (dynamic(w) and w.first_dyn) for w in words[2:]):
        ctx.bad(cmd.line, 'ip: an expanded operand must be quoted after a literal')


OPENSSL_X509 = {'-noout': None, '-text': None, '-subject': None, '-issuer': None,
                '-dates': None, '-enddate': None, '-startdate': None, '-serial': None,
                '-fingerprint': None, '-sha256': None, '-hash': None, '-email': None,
                '-purpose': None, '-in': QVAL, '-inform': VAL, '-nameopt': VAL, '-ext': VAL,
                '-checkend': VAL}


def c_openssl(ctx, cmd, name, args):
    sub = args[0].lit if args else None
    if sub == 'version':
        if any(w.lit not in ('-a', '-v', '-b', '-o', '-f', '-p', '-d') for w in args[1:]):
            ctx.bad(cmd.line, 'openssl version: option not allowed')
        return
    if sub != 'x509':
        ctx.bad(cmd.line, 'openssl: only x509 and version')
        return
    i = 1
    while i < len(args):
        t = args[i].lit
        i += 1
        arity = OPENSSL_X509.get(t, MISSING)
        if arity is MISSING:
            ctx.bad(cmd.line, f'openssl x509: {show(args[i - 1])} is not allowed')
        elif arity is not None:
            if i >= len(args) or (dynamic(args[i]) and (arity != QVAL or args[i].unq_exp)):
                ctx.bad(cmd.line, f'openssl x509: {t} needs a literal value')
            i += 1


def c_ssh_keygen(ctx, cmd, name, args):
    flags, _ = scan(ctx, cmd, name, args, Spec('-l -f:q -E:sha256|md5', operands='none'))
    if not given(flags, '-l'):
        ctx.bad(cmd.line, 'ssh-keygen: only -l')


def c_sshd(ctx, cmd, name, args):
    if [w.lit for w in args] != ['-T']:
        ctx.bad(cmd.line, 'sshd: only -T')


def c_date(ctx, cmd, name, args):
    _, ops = scan(ctx, cmd, name, args, Spec('-u -R -d:q', operands='literal', most=1))
    if any(not (w.lit or '').startswith('+') for w, _ in ops):
        ctx.bad(cmd.line, 'date: an operand other than +FORMAT sets the clock')


def c_ps(ctx, cmd, name, args):
    bsd = {'aux', 'auxww', 'ax', 'axww'}
    _, ops = scan(ctx, cmd, name, args,
                  Spec('-e -f -w -H -A -o: -p: -u: --no-headers --sort:', operands='literal'))
    if any(w not in bsd for w in literals(ops)):
        ctx.bad(cmd.line, 'ps: only the BSD forms ' + ', '.join(sorted(bsd)))


CHECKS = {
    '.': c_dot, 'set': c_set, 'read': c_read, 'unset': c_unset, 'printf': c_printf,
    'sed': c_sed, 'awk': c_awk, 'find': c_find, 'perl': c_perl, 'systemctl': c_systemctl,
    'docker': c_docker, 'mysql': c_mysql, 'mysqladmin': c_mysql, 'nft': c_nft,
    'iptables': c_iptables, 'ip6tables': c_iptables, 'mdadm': c_mdadm, 'dpkg': c_dpkg,
    'nginx': c_only(('-V', '-v')), 'php': c_only(('-v', '-i', '-m')), 'ip': c_ip,
    'openssl': c_openssl, 'ssh-keygen': c_ssh_keygen, 'sshd': c_sshd, 'date': c_date,
    'ps': c_ps,
    'rabbitmqctl': c_verbs(Spec('-q', operands='literal'),
                           {'status', 'list_vhosts', 'list_users', 'version'}),
    'supervisorctl': c_verbs(Spec(operands='literal'), {'status', 'avail', 'version', 'pid'}),
    'timedatectl': c_verbs(Spec('--no-pager --all --value --property:', operands='literal'),
                           {'status', 'show'}, most=1),
    'ufw': c_verbs(Spec(operands='literal'), {'status'}, rest={'verbose', 'numbered'},
                   most=2),
}
