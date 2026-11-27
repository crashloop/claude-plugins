"""Read-only lint for probe bodies: a static check of POSIX `sh` text.

The lint parses the body into simple commands and refuses anything that could write, delete,
control a service or fetch from the network. When it cannot tell what a word does (an
`eval`, a command name held in a variable, an option that comes from an expansion) it
reports a problem instead of passing.

CLI: `python3 -I probelint.py FILE_OR_FOLDER`; exit 1 and one line per problem.
"""
import re
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))  # python3 -I drops the script folder

import probecmds  # noqa: E402
from probecmds import has_flag, show  # noqa: E402

OPS = ('<<-', '&&', '||', ';;', '<<', '>>', '<&', '>&', '<>', '>|', '&', ';', '|', '(', ')',
       '<', '>')
REDIRECTS = {'<<-', '<<', '>>', '<&', '>&', '<>', '>|', '<', '>'}
SEPARATORS = {';', '&', '&&', '||'}
META = ' \t\n&;|()<>'
NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
ASSIGN = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*=')
OPENERS = {'if': 'if', 'while': 'loop', 'until': 'loop', '{': 'brace'}
CLOSERS = {'fi': 'if', 'done': 'loop', '}': 'brace', 'esac': 'case'}
RESERVED = {'if', 'then', 'else', 'elif', 'fi', 'do', 'done', 'case', 'esac', 'while',
            'until', 'for', '{', '}', '!'}
GRAMMAR = {'{', '}', '!'}  # always permitted: they run nothing
READERS = {'cat', 'zcat', 'grep', 'awk', 'sed', 'head', 'tail', 'perl', 'sort', 'wc'}
LOG = re.compile(r'/var/log\b|(^|/)logs?/|\.log(\b|$)|\.log\.')
WRAPPERS = set(probecmds.WRAPPERS) | {'command'}
VAR = re.compile(r'[a-z_][a-z0-9_]*')
ARITH = re.compile(r'[0-9\s+*/%()<>=!&|^~?:-]*')
BRACED = re.compile(r'#?([A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?$!-])(}|:[-=?+]|[-=?+]|##?|%%?)')
BARE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*}')
LOG_LIMIT = 256


class Word:
    """One shell word. `text` holds the value with each expansion replaced by NUL.

    `plain` counts the leading unquoted literal characters; `first_dyn` is true when the
    first character comes from an expansion or an unquoted glob.
    """

    def __init__(self, line):
        self.line = line
        self.text = ''
        self.plain = 0
        self.has_exp = False
        self.unq_exp = False
        self.glob = False
        self.first_dyn = False
        self.sq_only = False
        self.vars = []
        self.plain_refs = []  # True per expansion that is a bare $NAME or ${NAME}
        self.fed = None  # xargs input only: True when a find of regular files feeds it

    @property
    def lit(self):
        """The literal value, or None when the word holds an expansion."""
        return None if self.has_exp else self.text

    @property
    def dyn(self):
        """True when the word could become an option or several words at run time."""
        return self.first_dyn or self.unq_exp

    def bare(self):
        """True for an unquoted literal word such as a reserved word."""
        return not self.has_exp and self.plain == len(self.text)


def dynamic_word(line, fed):
    """A word standing for arguments supplied at run time, as `xargs` appends them."""
    word = Word(line)
    word.text, word.has_exp, word.unq_exp, word.first_dyn = '\0', True, True, True
    word.fed = fed
    return word


class Cmd:
    """A simple command: its words, redirects and the facts rule 5 needs."""

    def __init__(self, line):
        self.line = line
        self.words = []
        self.redirs = 0
        self.reads_log = False
        self.mentions_log = False
        self.xargs_reader = False
        self.aggregates = False
        self.name = None
        self.uniq_c = False
        self.assigns = []
        self.depth = 0  # compound commands open around it
        self.stdin = False  # has an input redirect
        self.merged = False  # has a >& duplication, such as 2>&1
        self.xargs0 = None  # under xargs: True when each one has -0
        self.feeds = False  # a find that prints only regular files, NUL-ended


class Context:
    """Shared state of one lint: allowed set, probe limits and the problems found."""

    def __init__(self, allowed, cost, limit, sidecar=False):
        self.allowed = allowed
        self.cost = cost
        self.limit = limit
        self.sidecar = sidecar
        self._statements = None
        self.problems = []
        self.log_vars = set()

    @property
    def statements(self):
        """The allowed `mysql -e` statements, read once."""
        if self._statements is None:
            self._statements = probecmds.read_statements()
        return self._statements

    def bad(self, line, msg):
        """Records one problem once."""
        if (line, msg) not in self.problems:
            self.problems.append((line, msg))

    @staticmethod
    def var_ok(name):
        """True for a variable a probe may set: lowercase, and not a proxy setting."""
        return bool(VAR.fullmatch(name)) and not name.endswith('_proxy')

    def is_log(self, word):
        """True when the word names a log path or a variable holding one."""
        return bool(LOG.search(word.text.replace('\0', ' '))) or any(
            'log' in v.lower() or v in self.log_vars for v in word.vars)


class Parser:
    """Tokenizer and parser over `src` from `pos`; `sub` parses the inside of `$(`."""

    def __init__(self, ctx, src, pos=0, line_base=1, sub=False):
        self.ctx = ctx
        self.s = src
        self.i = pos
        self.base = line_base
        self.sub = sub
        self.cmd = None
        self.pipe = []
        self.stack = []
        self.mode = 'start'

    def line(self, pos=None):
        """The body line of a position, counted from 1."""
        pos = self.i if pos is None else pos
        return self.base + self.s.count('\n', 0, pos)

    def bad(self, msg, line=None):
        """Records a problem at `line`, default the current position."""
        self.ctx.bad(self.line() if line is None else line, msg)

    # Tokenizer

    def token(self):
        """Returns (kind, value, line): kind is word, ionum, op, nl or eof."""
        s, n = self.s, len(self.s)
        while True:
            while self.i < n and s[self.i] in ' \t':
                self.i += 1
            if s.startswith('\\\n', self.i):
                self.i += 2
            elif self.i < n and s[self.i] == '#':
                end = s.find('\n', self.i)
                self.i = n if end < 0 else end
            else:
                break
        line = self.line()
        if self.i >= n:
            return 'eof', None, line
        c = s[self.i]
        if c == '\n':
            self.i += 1
            return 'nl', None, line
        if c in '&;|()<>':
            op = next(o for o in OPS if s.startswith(o, self.i))
            self.i += len(op)
            return 'op', op, line
        word = self.read_word(line)
        if word.bare() and word.text.isdigit() and self.i < n and s[self.i] in '<>':
            return 'ionum', word, line
        return 'word', word, line

    def read_word(self, line):
        """Reads one word, linting each command substitution inside it."""
        s, n, w = self.s, len(self.s), Word(line)
        buf, plain, quotes, other = [], True, 0, False
        while self.i < n and s[self.i] not in META:
            c = s[self.i]
            quotes += c == "'"
            other = other or c != "'"
            if c == '\\':
                if s.startswith('\\\n', self.i):
                    self.i += 2
                    continue
                buf.append(s[self.i + 1:self.i + 2] or '\\')
                self.i += 2
                plain = False
            elif c == "'":
                end = s.find("'", self.i + 1)
                if end < 0:
                    self.bad('unterminated single quote')
                    end = n
                buf.append(s[self.i + 1:end])
                self.i, plain = end + 1, False
            elif c == '"':
                self.i += 1
                self.read_dq(w, buf)
                plain = False
            elif c == '$' or c == '`':
                before = len(buf)
                self.read_dollar(w, buf, False) if c == '$' else self.read_bq(w, buf, False)
                if plain and buf[before:] == ['$']:
                    w.plain += 1
                else:
                    plain = False
            else:
                if c in '*?[':
                    w.glob = True
                    if not ''.join(buf):
                        w.first_dyn = True
                buf.append(c)
                self.i += 1
                if plain:
                    w.plain += 1
        w.text = ''.join(buf)
        w.sq_only = quotes == 1 and not other and not w.has_exp
        return w

    def expansion(self, w, buf, quoted, var=None, plain=False):
        if not ''.join(buf):
            w.first_dyn = True
        buf.append('\0')
        w.has_exp = True
        w.unq_exp = w.unq_exp or not quoted
        w.plain_refs.append(plain)
        if var:
            w.vars.append(var)

    def read_dq(self, w, buf):
        s, n = self.s, len(self.s)
        while self.i < n:
            c = s[self.i]
            if c == '"':
                self.i += 1
                return
            if c == '\\' and s[self.i + 1:self.i + 2] in ('$', '`', '"', '\\', '\n'):
                if s[self.i + 1] != '\n':
                    buf.append(s[self.i + 1])
                self.i += 2
            elif c == '$':
                self.read_dollar(w, buf, True)
            elif c == '`':
                self.read_bq(w, buf, True)
            else:
                buf.append(c)
                self.i += 1
        self.bad('unterminated double quote')

    def read_dollar(self, w, buf, quoted):
        s, n = self.s, len(self.s)
        j = self.i + 1
        nxt = s[j:j + 1]
        if s.startswith('((', j):
            depth, k = 0, j
            while k < n:
                depth += {'(': 1, ')': -1}.get(s[k], 0)
                if depth == 0:
                    break
                k += 1
            inner = s[j + 2:k - 1]
            if k >= n or s[k - 1] != ')' or not ARITH.fullmatch(inner):
                self.bad('arithmetic expansion may hold only numbers and operators')
            self.i = min(k + 1, n)
            self.expansion(w, buf, quoted)
        elif nxt == '(':
            sub = Parser(self.ctx, s, j + 1, self.base, sub=True)
            self.i = sub.parse()
            self.expansion(w, buf, quoted)
        elif nxt == '{':
            self.i = j + 1
            match = NAME.match(s, self.i)
            bare = BARE.match(s, self.i) is not None
            braced = BRACED.match(s, self.i)
            if not braced:
                self.bad('only POSIX parameter expansions are allowed')
            elif braced[2] in (':=', '=', ':?', '?') and not self.ctx.var_ok(braced[1]):
                self.bad(f'${{{braced[1]}{braced[2]}}} may only name a lowercase variable')
            self.read_braced(quoted)
            self.expansion(w, buf, quoted, match[0] if match else None, bare)
        elif nxt and (nxt.isalpha() or nxt == '_'):
            match = NAME.match(s, j)
            self.i = match.end()
            self.expansion(w, buf, quoted, match[0], True)
        elif nxt and nxt in '0123456789@*#?$!-':
            self.i = j + 1
            self.expansion(w, buf, quoted)
        elif nxt in ("'", '"') and not quoted:
            self.i = j  # bash $'..' and $"..": never literal
            self.expansion(w, buf, quoted)
        else:
            buf.append('$')
            self.i = j

    def read_braced(self, quoted):
        """Skips the body of a `${` expansion, linting any command substitution in it."""
        s, n, scratch = self.s, len(self.s), Word(self.line())
        while self.i < n:
            c = s[self.i]
            if c == '}':
                self.i += 1
                return
            if c == '\\':
                self.i += 2
            elif c == "'" and not quoted:
                end = s.find("'", self.i + 1)
                self.i = n if end < 0 else end + 1
            elif c == '"':
                self.i += 1
                self.read_dq(scratch, [])
            elif c == '$':
                self.read_dollar(scratch, [], quoted)
            elif c == '`':
                self.read_bq(scratch, [], quoted)
            else:
                self.i += 1
        self.bad('unterminated ${')

    def read_bq(self, w, buf, quoted):
        s, n = self.s, len(self.s)
        start, k, inner = self.i, self.i + 1, []
        while k < n and s[k] != '`':
            if s[k] == '\\' and k + 1 < n:
                keep = s[k + 1] in '$`\\' or (quoted and s[k + 1] == '"')
                inner.append(s[k + 1] if keep else s[k:k + 2])
                k += 2
            else:
                inner.append(s[k])
                k += 1
        if k >= n:
            self.bad('unterminated backquote')
        Parser(self.ctx, ''.join(inner), 0, self.line(start)).parse()
        self.i = min(k + 1, n)
        self.expansion(w, buf, quoted)

    # Parser

    def parse(self):
        """Parses to the end (or to the `)` closing a `$(`); returns the end position."""
        while True:
            kind, value, line = self.token()
            if kind == 'eof':
                self.end_pipeline()
                if self.sub:
                    self.bad('unterminated $(', line)
                for frame in self.stack:
                    self.bad(f'unclosed {frame}', line)
                return self.i
            if kind == 'ionum':
                continue
            if kind == 'word':
                self.on_word(value, line)
            elif kind == 'nl' or value in SEPARATORS:
                self.on_separator(kind, value, line)
            elif value in REDIRECTS:
                self.on_redirect(value, line)
            elif value == ')' and self.on_close(line):
                return self.i
            elif value != ')':
                self.on_op(value, line)

    def on_separator(self, kind, value, line):
        mode = self.mode
        if mode in ('pattern', 'case_in', 'for_do') and kind == 'nl':
            return
        if mode in ('for_in', 'for_words') and (kind == 'nl' or value == ';'):
            self.mode = 'for_do'
            return
        if mode not in ('start', 'args', 'after'):
            self.bad(f'unexpected {value or "newline"}', line)
        if value == '&':
            self.bad('background jobs are not allowed', line)
        self.end_pipeline()
        self.mode = 'start'

    def on_op(self, value, line):
        if value == '|':
            if self.mode == 'pattern_sep':
                self.mode = 'pattern_word'
                return
            self.end_command()
            self.mode = 'start'
        elif value == ';;':
            if not self.stack or self.stack[-1] != 'case':
                self.bad('unexpected ;;', line)
            self.end_pipeline()
            self.mode = 'pattern'
        elif value == '(':
            if self.mode == 'pattern':
                self.mode = 'pattern_word'
            elif self.mode == 'start' and not self.cmd:
                self.stack.append('paren')
            else:
                self.bad('function definitions are not allowed', line)
                self.end_command()
                self.mode = 'start'

    def on_close(self, line):
        """Handles `)`; returns True when it closes this `$(`."""
        if self.mode == 'pattern_sep':
            self.mode = 'start'
        elif self.stack and self.stack[-1] == 'paren':
            self.end_command()
            self.stack.pop()
            self.mode = 'after'
        elif self.sub and not self.stack:
            self.end_pipeline()
            return True
        else:
            self.bad('unexpected )', line)
            self.end_pipeline()
            self.mode = 'start'
        return False

    def on_redirect(self, op, line):
        kind, target, _ = self.token()
        if op in ('<<', '<<-'):
            self.bad('here-documents are not allowed', line)
            return
        if kind != 'word':
            self.bad(f'redirect {op} without a target', line)
            return
        if self.cmd is None:
            self.cmd = Cmd(line)
        self.cmd.redirs += 1
        lit = target.lit
        if op in ('>', '>>', '>|'):
            if lit != '/dev/null':
                self.bad(f'redirect to a file: {op}{show(target)}', line)
            return
        self.cmd.stdin = self.cmd.stdin or op != '>&'
        if op in ('>&', '<&'):
            self.cmd.merged = self.cmd.merged or lit != '-'
            if lit is None or not (lit.isdigit() or lit == '-'):
                self.bad(f'redirect {op} must name a file descriptor', line)
        elif op == '<>':
            self.bad('redirect <> opens a file for writing', line)
        else:
            problem = ('the target must be one literal word' if target.has_exp or target.glob
                       else probecmds.path_problem(target))
            if problem:
                self.bad(f'redirect < {show(target)}: {problem}', line)
            if self.ctx.is_log(target):
                self.cmd.reads_log = self.cmd.mentions_log = True

    def on_word(self, w, line):
        mode, text = self.mode, w.text
        if mode == 'for_name':
            if not (w.bare() and NAME.fullmatch(text)):
                self.bad('for needs a variable name', line)
            self.check_name(text, line)
            self.for_var, self.mode = text, 'for_in'
        elif mode == 'for_in':
            if w.bare() and text in ('in', 'do'):
                self.mode = 'for_words' if text == 'in' else 'start'
            else:
                self.bad('for: expected in or do', line)
        elif mode == 'for_words':
            if self.ctx.is_log(w):
                self.ctx.log_vars.add(self.for_var)
        elif mode == 'for_do':
            if not (w.bare() and text == 'do'):
                self.bad('for: expected do', line)
            self.mode = 'start'
        elif mode == 'case_word':
            self.mode = 'case_in'
        elif mode == 'case_in':
            if not (w.bare() and text == 'in'):
                self.bad('case: expected in', line)
            self.mode = 'pattern'
        elif mode in ('pattern', 'pattern_word'):
            if mode == 'pattern' and w.bare() and text == 'esac':
                self.close('esac', line)
            else:
                self.mode = 'pattern_sep'
        elif mode == 'pattern_sep':
            self.bad('case: expected | or )', line)
        elif mode == 'args':
            self.cmd.words.append(w)
        elif mode == 'after' and not (w.bare() and text in RESERVED - set(OPENERS) - {
                'for', 'case', '!'}):
            self.bad(f'unexpected word after a compound command: {show(w)}', line)
            self.mode = 'start'
            self.on_word(w, line)
        else:
            self.start_word(w, line)

    def start_word(self, w, line):
        text = w.text
        if w.bare() and text in RESERVED and not (self.cmd and self.cmd.words):
            if text not in GRAMMAR and text not in self.ctx.allowed:
                self.bad(f'command not allowed: {text}', line)
            self.reserved(text, line)
            return
        if self.cmd is None:
            self.cmd = Cmd(line)
        match = ASSIGN.match(text)
        if match and match.end() <= w.plain and not self.cmd.words:
            name = text[:match.end() - 1]
            self.cmd.assigns.append((name, text[match.end():] if w.lit is not None else None))
            if self.ctx.is_log(w):
                self.ctx.log_vars.add(name)
            return
        self.cmd.words.append(w)
        self.mode = 'args'

    def reserved(self, text, line):
        self.end_command()
        if text in OPENERS:
            self.stack.append(OPENERS[text])
        elif text in CLOSERS:
            self.close(text, line)
            return
        elif text == 'for':
            self.stack.append('loop')
            self.mode = 'for_name'
            return
        elif text == 'case':
            self.stack.append('case')
            self.mode = 'case_word'
            return
        elif text in ('then', 'else', 'elif') and (not self.stack or self.stack[-1] != 'if'):
            self.bad(f'unexpected {text}', line)
        elif text == 'do' and (not self.stack or self.stack[-1] != 'loop'):
            self.bad('unexpected do', line)
        self.mode = 'start'

    def close(self, text, line):
        if not self.stack or self.stack[-1] != CLOSERS[text]:
            self.bad(f'unexpected {text}', line)
        else:
            self.stack.pop()
        self.end_command()
        self.mode = 'after'

    def check_name(self, name, line):
        """Refuses a variable a probe may not set (see `Context.var_ok`)."""
        if not self.ctx.var_ok(name):
            self.bad(f'changing {name} is not allowed (only lowercase variables)', line)

    def end_command(self):
        cmd, self.cmd = self.cmd, None
        if cmd and cmd.words:
            first = cmd.words[0].lit
            for name, value in cmd.assigns:
                if not ((name == 'IFS' and first == 'read') or (name == 'LC_ALL' and value == 'C')
                        or (name == 'TZ' and value is not None)):
                    self.bad(f'prefix assignment {name} is not allowed', cmd.line)
        elif cmd:
            for name, _ in cmd.assigns:
                self.check_name(name, cmd.line)
        if cmd and (cmd.words or cmd.redirs):
            cmd.depth = len(self.stack)
            if cmd.words:
                self.check_words(cmd, cmd.words, False)
            self.pipe.append(cmd)

    def end_pipeline(self):
        """Ends the pipeline and applies rule 5 to it."""
        self.end_command()
        pipe, self.pipe = self.pipe, []
        reads = [i for i, c in enumerate(pipe) if c.reads_log or (
            c.xargs_reader and any(p.mentions_log for p in pipe[:i]))]
        if not reads:
            return
        first = reads[0]
        line = pipe[first].line
        if self.ctx.cost != 'heavy' and self.ctx.limit > LOG_LIMIT:
            self.ctx.bad(line, f'a log read needs limit at most {LOG_LIMIT}')
        rest = pipe[first:]
        sort_uniq = any(c.name == 'sort' and any(d.uniq_c for d in rest[k + 1:])
                        for k, c in enumerate(rest))
        if not (sort_uniq or any(c.aggregates for c in rest)):
            self.ctx.bad(line, 'a log read needs an aggregator in the same pipeline '
                         '(awk, sort | uniq -c, wc, grep -c, head, tail)')

    # Command rules

    def fed(self, cmd):
        """True when `xargs -0` reads straight from a find that prints only regular files."""
        prev = self.pipe[-1] if self.pipe else None
        return bool(prev and prev.feeds and not prev.merged and prev.depth == cmd.depth
                    and cmd.xargs0 and not cmd.stdin)

    def check_words(self, cmd, words, dyn_tail):
        """Applies rules 1, 3 and 4 to a command; `dyn_tail` adds xargs arguments."""
        head, args = words[0], list(words[1:])
        name = head.lit
        if name is None:
            self.ctx.bad(cmd.line, 'the command word must be a literal name, not an expansion')
            return
        if name in probecmds.REFUSED:
            self.ctx.bad(cmd.line, f'{name} is not allowed')
            return
        if name not in self.ctx.allowed:
            self.ctx.bad(cmd.line, f'command not allowed: {name}')
            return
        if any(self.ctx.is_log(w) for w in args):
            cmd.mentions_log = True
        if name in WRAPPERS:
            rest = probecmds.unwrap(self.ctx, cmd, name, args)
            if rest:
                self.check_words(cmd, rest, dyn_tail or name == 'xargs')
            return
        cmd.name = name
        if name in READERS:
            if any(self.ctx.is_log(w) for w in args):
                cmd.reads_log = True
            if dyn_tail:
                cmd.xargs_reader = True
        cmd.aggregates = name in ('awk', 'wc', 'head', 'tail') or (
            name == 'grep' and has_flag(args, 'c', '--count'))
        cmd.uniq_c = name == 'uniq' and has_flag(args, 'c', '--count')
        if dyn_tail:
            args.append(dynamic_word(cmd.line, self.fed(cmd)))
        probecmds.check(self.ctx, cmd, name, args)


def check(body, allowed, *, cost='light', limit=LOG_LIMIT, sidecar=False):
    """Lints a probe body.

    Args:
        body: POSIX `sh` text.
        allowed: Allowed command words.
        cost: The probe's cost; `heavy` probes may read logs with a larger limit.
        limit: The probe's output cap in KB.
        sidecar: True when the probe has a sidecar (the only program perl may run).

    Returns:
        (line, message) pairs, line counted from 1 at the body's first line.
    """
    ctx = Context(allowed, cost, limit, sidecar)
    Parser(ctx, body).parse()
    return sorted(ctx.problems, key=lambda p: p[0])


def lint(probe, allowed, sidecars=None):
    """Lints a probe, and checks its sidecar against the listed hashes.

    Args:
        probe: A `probes.Probe`.
        allowed: Allowed command words.
        sidecars: Listed sidecar hashes; None reads the shipped `probes/sidecars.sha256`.

    Returns:
        One `line N: message` per body problem, then one `sidecar: message`; empty when the
        probe is read-only.
    """
    import probes  # pylint: disable=import-outside-toplevel
    found = [f'line {line}: {msg}' for line, msg in
             check(probe.body, allowed, cost=probe.cost, limit=probe.limit,
                   sidecar=probe.sidecar is not None)]
    if probe.sidecar is not None:
        if sidecars is None:
            sidecars = probes.read_sidecars(probes.DEFAULT_SIDECARS)
        problem = probes.sidecar_error(probe.sidecar, sidecars)
        if problem:
            found.append(f'sidecar: {problem}')
    return found


def main(argv=None):
    """Command line entry point; returns the exit status."""
    import argparse  # pylint: disable=import-outside-toplevel
    import probes  # pylint: disable=import-outside-toplevel
    parser = argparse.ArgumentParser(prog='probelint.py')
    parser.add_argument('target', metavar='FILE_OR_FOLDER')
    parser.add_argument('--hashes', metavar='FILE',
                        help='for tests only: read sidecar hashes from FILE instead of the '
                             'shipped probes/sidecars.sha256')
    args = parser.parse_args(argv)
    target = Path(args.target)
    if target.is_dir():
        root, files = target, probes.probe_files(target)
    elif target.is_file():
        root, files = target.parent.parent, [target]
    else:
        print(f'error: {target}: no such file or folder')
        return 2
    try:
        own = root / 'allowed.txt'
        allowed = probes.read_allowed(probes.DEFAULT_ALLOWED)
        if own.is_file():
            allowed |= probes.read_allowed(own)  # a folder's list adds to the shipped one
        sidecars = probes.read_sidecars(args.hashes or probes.DEFAULT_SIDECARS)
        probes.load_files(files, allowed, sidecars)  # a folder's own hashes never count
    except probes.ProbeError as exc:
        print('\n'.join(exc.errors))
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
