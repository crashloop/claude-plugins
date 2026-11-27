"""Per-command rules of the probe lint: option allow-lists, verbs and embedded program text.

Every allowed command has an explicit list of the exact options it may use (`SPECS`) or a
custom check (`CHECKS`). An option not on the list is refused, and so is any abbreviation of a
long option. A long option whose value is optional takes it only as `--name=VALUE`. Checks get
the command's argument words (`probelint.Word`) and report through `ctx.bad(line, message)`.
"""
import fnmatch
import itertools
import math
import re
from pathlib import Path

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
    follow `--`), `literal`, `disk` (literal, or a disk variable the parser saw guarded),
    `none` or `free`. `stop` ends option parsing at the first operand.
    """

    def __init__(self, flags='', operands='any', most=None, numeric=False, stop=False,
                 files=()):
        self.flags = parse_flags(flags)
        self.files = files  # options whose value is a file the command opens
        self.operands = operands
        self.most = most
        self.numeric = numeric
        self.stop = stop


def im_ref(w, name=None, quoted=True):
    """True when a word is exactly one bare `$IM_*` reference and nothing else.

    Only `$IM_X`, `${IM_X}`, `"$IM_X"` and `"${IM_X}"` count: a parameter operator inside
    the braces, or any other text in the word, makes it an ordinary expansion. `quoted`
    True requires the quoted forms, False the unquoted ones, None either.
    """
    if w.text != '\0' or len(w.vars) != 1 or w.plain_refs != [True]:
        return False
    var = w.vars[0]
    if not var.startswith('IM_') or (name is not None and var != name):
        return False
    return quoted is None or quoted != w.unq_exp


LINKS = ('root', 'cwd', 'fd')  # /proc links that lead out of /proc
SPECIAL = ('dev', 'proc', 'sys')
CONSUMED = ('kmsg', 'kcore', 'sysrq-trigger')  # /proc files a read consumes or floods
DISK = re.compile(
    r'/dev/((sd[a-z]+|hd[a-z]+|vd[a-z]+|xvd[a-z]+|md[0-9]+)(p?[0-9]+)?'
    r'|nvme[0-9]+(n[0-9]+(p[0-9]+)?)?'
    r'|(md|mapper|disk/by-(id|uuid|path))/(?!\.\.?$)[A-Za-z0-9._:-]+)')


DISK_LISTS = frozenset({'/proc/mdstat', '/proc/partitions'})  # files a disk read loop reads
ALNUM = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')
GLOB_CAP = 4096  # most names one disk pattern may stand for


def glob_sets(text):
    """The characters each position of a fixed-length glob may hold, or None.

    Only ASCII letters and digits, and bracket classes of them (ranges allowed), qualify.
    """
    sets, i = [], 0
    while i < len(text):
        c = text[i]
        if c in ALNUM:
            sets.append({c})
            i += 1
            continue
        end = text.find(']', i + 1)
        if c != '[' or end < 0:
            return None
        body, chars, k = text[i + 1:end], set(), 0
        while k < len(body):
            if k + 2 < len(body) and body[k + 1] == '-':
                lo, hi = body[k], body[k + 2]
                if lo not in ALNUM or hi not in ALNUM or hi < lo:
                    return None
                chars |= {chr(x) for x in range(ord(lo), ord(hi) + 1)}
                k += 3
            elif body[k] in ALNUM:
                chars.add(body[k])
                k += 1
            else:
                return None
        if not chars:
            return None
        sets.append(chars)
        i = end + 1
    return sets


def disk_pattern(w):
    """True when a case pattern is a bare glob and every name it matches is a disk name."""
    sets = glob_sets(w.text) if w.bare() else None
    if not sets or math.prod(len(s) for s in sets) > GLOB_CAP:
        return False
    return all(DISK.fullmatch('/dev/' + ''.join(p)) for p in itertools.product(*sets))


def disk_var(w):
    """The variable of a word that is exactly `"/dev/$VAR"` or `"/dev/${VAR}"`, or None."""
    if (w.text == '/dev/\0' and len(w.vars) == 1 and w.plain_refs == [True]
            and not w.unq_exp):
        return w.vars[0]
    return None


def segments(text):
    """A path's segments with repeated slashes and `.` dropped."""
    return [p for p in text.split('/') if p not in ('', '.')]


def may(part, names, glob):
    """True when a path segment, read as a glob if `glob`, could be one of the names."""
    if not glob:
        return part in names
    return any(fnmatch.fnmatchcase(n, part.replace('[^', '[!')) for n in names)


def path_rule(text, glob=False, has_exp=False):
    """The one path rule: why a command may not open this path for reading, or None.

    The path must hold no expansion, resolve outside /dev (except /dev/null), pass through
    no /proc root, cwd or fd link, and name no consuming kernel file and no /proc environ
    file. Relative paths are
    read as if the working folder were /.
    """
    if has_exp:
        return 'a path must not hold an expansion (use find -print0 | xargs -0)'
    if text.startswith('~') or '{' in text:
        return 'a path must not start with ~ or hold { (the shell could expand it)'
    parts = segments(text)
    if '..' in parts:
        return 'a path must not hold a .. segment'
    if not parts:
        return None
    if may(parts[0], ('dev',), glob) and (glob or parts != ['dev', 'null']):
        return 'a path under /dev opens a device (only /dev/null is allowed)'
    if may(parts[0], ('proc',), glob):
        if any(may(p, LINKS, glob) for p in parts[2:-1]):
            return 'a path through a /proc root, cwd or fd link leaves /proc'
        if (len(parts) == 2 and may(parts[1], CONSUMED, glob)) or (
                len(parts) > 2 and may(parts[-1], ('mem',), glob)):
            return 'this kernel file must not be read'
        if len(parts) > 2 and may(parts[-1], ('environ',), glob):
            return "a /proc environ file holds a process's secrets"
    if (len(parts) > 2 and may(parts[0], ('sys',), glob) and may(parts[1], ('kernel',), glob)
            and may(parts[2], ('debug', 'tracing'), glob)):
        return 'this kernel file must not be read'
    return None


def path_problem(w):
    """Applies `path_rule` to a word; `"$IM_SIDECAR"` and find-fed xargs input pass."""
    if w.fed is not None:
        return None if w.fed else ('xargs input must come straight from a find that has '
                                   'a literal start outside /dev, /proc and /sys (-xdev '
                                   'for /) and ends in -type f -print0, read with xargs -0')
    if im_ref(w, 'IM_SIDECAR'):
        return None
    return path_rule(w.text, w.glob, w.has_exp)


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
            # A file option may take find-fed xargs input; path_problem checks the feed.
            fed = flag in spec.files and word is not None and word.fed is not None
            if word is not None and val is None and not fed and (
                    arity != QVAL or word.unq_exp):
                bad(f'the value of {flag} must be literal')
            elif isinstance(arity, frozenset) and val not in arity:
                bad(f'{flag} {val} is not allowed')
            elif flag in spec.files:
                problem = path_rule(val) if word is None else path_problem(word)
                if problem:
                    bad(f'{flag}: {problem}')
            flags.append((flag, val))
            break
    if spec.operands == 'none' and ops:
        bad('takes no operands')
    elif spec.most is not None and len(ops) > spec.most:
        bad(f'takes at most {spec.most} operand{"s" if spec.most > 1 else ""}')
    elif spec.operands == 'literal' and any(dynamic(w) for w, _ in ops):
        bad('operands must be literal')
    elif spec.operands == 'disk' and any(dynamic(w) and disk_var(w) not in cmd.disk_ok
                                         for w, _ in ops):
        bad('operands must be literal, or "/dev/$VAR" inside a case branch that names disks')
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
    'grep': Spec('-c -i -v -E -F -h -H -l -n -o -q -s -w -x -e:q -m: -A: -B: -C:'),
    'head': Spec('-n: -c:', numeric=True),
    'hostname': Spec('-f -s -d -i -I -A -a', operands='none'),
    'id': Spec('-u -g -G -n -r', most=1),
    'iptables-save': Spec('-t:', operands='none'),
    'last': Spec('-n: -F -w -x -i -f:q', numeric=True, files=('-f',)),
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
    # -n standby: skip a disk that sleeps rather than spin it up.
    'smartctl': Spec('-a -x -H -i -A -j -l:error|selftest -d: --scan -n:standby',
                     operands='disk'),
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
# Commands that open every operand as a file (grep: every operand after the pattern).
READS = {'cat', 'column', 'comm', 'cut', 'grep', 'head', 'readlink', 'sha256sum', 'sort',
         'stat', 'tail', 'uniq', 'wc', 'zcat'}


def unwrap(ctx, cmd, name, args):
    """Checks a wrapper's own options; returns the wrapped command words, or None."""
    if name == 'command':
        if args and args[0].lit == '-v':
            scan(ctx, cmd, name, args[1:], Spec(operands='literal'))
            return None  # a lookup runs nothing
        return list(args)
    flags, ops = scan(ctx, cmd, name, args, WRAPPERS[name])
    if name == 'xargs':  # every nested xargs needs -0
        cmd.xargs0 = cmd.xargs0 is not False and given(flags, '-0')
    return [w for w, _ in ops]


def check(ctx, cmd, name, args):
    """Applies the rules of one command, then the path rule to the files it opens.

    A custom check returns the words the command opens as files, or None.
    """
    if name in FREE:
        return
    if name in SPECS:
        flags, ops = scan(ctx, cmd, name, args, SPECS[name])
        extra = POST.get(name)
        if extra:
            extra(ctx, cmd, flags, ops)
        files = [w for w, _ in ops] if name in READS else []
        if name == 'grep' and not given(flags, '-e') and files and files[0].fed is None:
            files = files[1:]
    elif name in CHECKS:
        files = CHECKS[name](ctx, cmd, name, args) or []
    else:
        ctx.bad(cmd.line, f'{name}: no rule for this command')
        return
    for w in files:
        problem = path_problem(w)
        if problem:
            ctx.bad(cmd.line, f'{name}: {problem}')


def covered(name):
    """True when a command has a rule (an allow-list, a custom check or no options)."""
    return name in FREE or name in SPECS or name in CHECKS or name in WRAPPERS or (
        name == 'command')


# Post-scan checks for commands with an allow-list.

def disks(ctx, cmd, name, ops):
    """Refuses a device operand that is not a disk name: opening other devices can act.

    A guarded disk variable passes; the parser later checks how its loop was fed.
    """
    for w, _ in ops:
        var = disk_var(w)
        if var is not None and var in cmd.disk_ok:
            cmd.disk_used.append(var)
        elif not DISK.fullmatch(w.lit or ''):
            ctx.bad(cmd.line, f'{name}: {show(w)} is not a disk name such as /dev/sda, '
                    '/dev/nvme0n1, /dev/md0 or /dev/mapper/NAME')


def post_smartctl(ctx, cmd, flags, ops):
    if given(flags, '--scan') == bool(ops):
        ctx.bad(cmd.line, 'smartctl: needs one of a device or --scan')
    disks(ctx, cmd, 'smartctl', ops)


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
    """Problems in a sed script: the w, W, e, r and R commands and the s flags w and e."""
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
        if c in 'wWerR':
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
        elif c in 'aicbtTv:#dDgGhHlnNpPqQxz=FL':
            i = to_separator(i)
        else:
            return found + [f'sed: unknown command {c}']
    return found


AWK_WORDS = re.compile(
    r'\b(getline|system|close|fflush|ENVIRON|PROCINFO|ARGV|ARGC|SYMTAB)\b|@|/inet|`')
STATEMENTS = Path(__file__).parent / 'probes' / 'mysql-statements.txt'


def awk_program(text):
    """Problems in an awk program: `>`, `|` (not `||`) and words that reach outside awk.

    Comparisons are not told apart from redirects: probes write `b < a` for `a > b` and
    `/a/ || /b/` for `/a|b/`.
    """
    found = []
    if '>' in text or re.search(r'(?<!\|)\|(?!\|)', text):
        found.append('awk: > and | are not allowed anywhere in the program (use < and ||)')
    match = AWK_WORDS.search(text)
    if match:
        found.append(f'awk: {match[0]} is not allowed')
    return found


def read_statements(path=STATEMENTS):
    """Reads the allowed `mysql -e` statements: one per line, `#` comments, spaces collapsed."""
    lines = Path(path).read_text(encoding='utf-8').splitlines()
    return {' '.join(line.split()) for line in lines if line.strip()
            and not line.lstrip().startswith('#')}


def sql_statement(stmt, allowed):
    """Problems in a `mysql -e` statement: it must equal a listed statement exactly."""
    if stmt is None:
        return ['mysql: the statement must be literal']
    if ' '.join(stmt.split()) not in allowed:
        return [f'mysql: the statement is not listed in {STATEMENTS.name}']
    return []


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
            return None
        word = ops.pop(0)[0]
        scripts = [None if dynamic(word) else word.lit]
    for script in scripts:
        if script is None:
            ctx.bad(cmd.line, 'sed: the script must be literal')
        else:
            for msg in sed_script(script):
                ctx.bad(cmd.line, msg)
    return [w for w, _ in ops]


def c_awk(ctx, cmd, name, args):
    flags, ops = scan(ctx, cmd, name, args, Spec('-F: -v:q', operands='free', stop=True))
    if any(f == '-v' and (v is None or '/' in v) for f, v in flags):
        ctx.bad(cmd.line, 'awk: a -v value must be literal and must not hold /')
    if not ops:
        ctx.bad(cmd.line, 'awk: needs a program text')
        return None
    word = ops[0][0]
    if not word.sq_only:
        ctx.bad(cmd.line, 'awk: the program must be one single-quoted word')
    else:
        for msg in awk_program(word.lit):
            ctx.bad(cmd.line, msg)
    for w, _ in ops[1:]:
        prefix = re.split(r'[*?[]', w.text)[0] if w.glob else w.text
        if re.match(r'[A-Za-z_][A-Za-z0-9_]*=', w.text):
            ctx.bad(cmd.line, 'awk: name=value operands are not allowed')
        elif prefix.startswith('/inet') or (w.glob and '/inet'.startswith(prefix)):
            ctx.bad(cmd.line, 'awk: a file operand must not start with /inet')
    return [w for w, _ in ops[1:]]


FIND_TESTS = parse_flags(
    '-name:q -iname:q -path:q -ipath:q -type: -mtime: -mmin: -ctime: -cmin: -atime: -amin: '
    '-newer:q -size: -perm: -user: -group: -uid: -gid: -nouser -nogroup -maxdepth: '
    '-mindepth: -xdev -mount -prune -o -or -a -and -not ! ( ) -print -print0 -printf: -ls '
    '-regex:q -links: -empty -readable -writable -executable -samefile:q -inum: -lname:q')


def find_feeds(starts, expr):
    """True when a find prints only regular files under safe start paths, NUL-ended.

    `-type f` must sit in the last branch (after any `-o`), with one final `-print0`.
    `-L` and `-follow` are refused for every find.
    Option values in `expr` are 1-tuples, so a value never reads as a test or an action.
    """
    last = max((i for i, t in enumerate(expr) if t in ('-o', '-or')), default=-1)
    tail = expr[last + 1:]
    actions = [t for t in expr if t in ('-print', '-print0', '-printf', '-ls')]
    for w in starts:  # no walk of /dev, /proc or /sys; / only on one filesystem
        parts = segments(w.text)
        if w.has_exp or path_problem(w) or (parts and may(parts[0], SPECIAL, w.glob)) or (
                not parts and not {'-xdev', '-mount'} & set(expr)):
            return False
    return bool(starts
                and not {'(', ')', '!', '-not'} & set(expr)
                and actions == ['-print0'] and expr[-1] == '-print0'
                and ('-type', ('f',)) in zip(tail, tail[1:]))


def c_find(ctx, cmd, name, args):
    i, paths, starts, expr = 0, True, [], []
    while i < len(args):
        w = args[i]
        i += 1
        if im_ref(w, 'IM_PRUNE', quoted=False):
            paths = False
            expr.append('-o')  # the fragment ends in -o
            continue
        t = None if dynamic(w) else w.lit
        if paths and (t is None or not (t.startswith('-') or t in ('!', '(', ')'))):
            if not operand_ok(w, False):
                ctx.bad(cmd.line, 'find: an expanded path could become an expression')
            starts.append(w)
            continue
        paths = False
        expr.append(t)
        arity = FIND_TESTS.get(t, MISSING) if t is not None else MISSING
        if arity is MISSING:
            ctx.bad(cmd.line, f'find: {show(w)} is not allowed')
            continue
        if arity is not None:
            if i >= len(args) or (dynamic(args[i]) and (arity != QVAL or args[i].unq_exp)):
                ctx.bad(cmd.line, f'find: {t} needs a literal value')
            expr.append((args[i].lit if i < len(args) else None,))
            i += 1
    cmd.feeds = find_feeds(starts, expr)


def c_perl(ctx, cmd, name, args):
    first = args[0] if args else None
    if not (first and im_ref(first, 'IM_SIDECAR')):
        ctx.bad(cmd.line, 'perl: only perl "$IM_SIDECAR" (the probe\'s sidecar) is allowed')
        return None
    if not ctx.sidecar:
        ctx.bad(cmd.line, 'perl: the probe has no sidecar')
    for w in args[1:]:
        if w.has_exp and not im_ref(w):
            ctx.bad(cmd.line, 'perl: arguments must be literal or a quoted $IM_ variable')
        elif not w.has_exp and (w.glob or '|' in w.text or w.text != w.text.strip()
                                or w.text[:1] in ('<', '>', '+', '-')):
            ctx.bad(cmd.line, 'perl: an argument must not hold |, a glob or surrounding '
                    'spaces, nor start with <, >, + or -')
    return [w for w in args[1:] if not w.has_exp]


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
    'ps': Spec('-a -q -s --no-trunc --format:', operands='none'),  # -s: layer sizes
    'inspect': Spec('-f: --format: -s --type:'),
    'version': Spec('--format:', operands='none'),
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
        for msg in sql_statement(stmt, ctx.statements):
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
    flags, ops = scan(ctx, cmd, name, args,
                      Spec('--detail -D --examine -E --scan -s --brief -b --verbose -v',
                           operands='disk'))
    if not given(flags, '-D', '-E', '--detail', '--examine'):
        ctx.bad(cmd.line, 'mdadm: only --detail or --examine')
    disks(ctx, cmd, name, ops)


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
            elif t == '-in' and path_problem(args[i]):
                ctx.bad(cmd.line, f'openssl x509: -in: {path_problem(args[i])}')
            i += 1


def c_ssh_keygen(ctx, cmd, name, args):
    flags, _ = scan(ctx, cmd, name, args,
                    Spec('-l -f:q -E:sha256|md5', operands='none', files=('-f',)))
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
