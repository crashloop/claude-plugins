"""The secret mask: rule tables, the Perl filter that runs on the target, and a local runner.

The filter (`mask/mask.pl`) reads probe output on stdin and its rules from `IM_RULES`, one
rule per line as `kind<TAB>id<TAB>regex`. Each regex holds a named capture `s` around the
secret and no other capturing group. See `references/secret-mask.md` for adding a rule.
"""
import hashlib
import os
import re
import subprocess
from pathlib import Path

HERE = Path(__file__).parent
MASK_DIR = HERE / 'mask'
PARAMS = MASK_DIR / 'params.tsv'
TOKENS = MASK_DIR / 'tokens.tsv'
FILTER = MASK_DIR / 'mask.pl'
PARAM_COLUMNS = ('id', 'kind', 'regex', 'sample', 'expect')
TOKEN_COLUMNS = ('id', 'regex', 'sample', 'expect')
PARAM_KINDS = ('flag', 'pos', 'env', 'header', 'url', 'config', 'blank')
# State kinds: `block` opens a YAML block scalar, `pair` arms `value` rows for 3 lines.
STATE_KINDS = ('block', 'pair', 'value')
# The stdin rule's data: commands that read a password on stdin, and what surrounds them.
STDIN_KINDS = ('consumer', 'feeder', 'wrapper', 'carrier')
MODES = ('full', 'named')
MAX_BYTES = 100000
ID = re.compile(r'^[a-z0-9][a-z0-9-]*\Z')
TAG = re.compile(r'^S[0-9]+\Z')
NONCE = re.compile(r'^[0-9a-f]{16}\Z')
# One shell word: quoted with `s` inside the quotes, else bare (mixed quoting kept whole).
_QUOTE_END = r'''(?=[\s;&|<>()'"`]|$)'''
# Command substitution, balanced to three levels, else the rest of the line.
_SUBST = (r'\$\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)|`[^`]*`')
_PATH = r'''(?:(?:/|\./|~/)[\w.@%+:-]*(?:/[\w.@%+:-]*)+|[\w./~-]*\.(?:pem|key|crt|pub))'''
_BARE = (r'(?:' + _SUBST + r'''|(?!\$\()[^\s'"\\;&|<>()`\x00]|\\[\s\S]|'[^']*'|'''
         r'''"(?:[^"\\]|\\.)*")''')
MACROS = {
    '{V}': (r"""(?:'(?<s>[^']*)'""" + _QUOTE_END
            + r'''|"(?<s>(?:[^"\\]|\\.)*)"''' + _QUOTE_END
            + r'|(?<s>' + _BARE + r'+(?:\$\([^\n]*)?|\$\([^\n]*)'
            + r"""|'(?<s>[^']+)$|"(?<s>[^"]+)$)"""),
    # Rest of the logical line up to the next occurrence of the command (see expand).
    '{A}': r'(?:(?!{CMD})[\s\S])*?',
    # Words that make a variable or key name a secret holder.
    '{K}': (r'(?i:pass|pwd|pw|secret|token|key|credential|auth|salt|psk)'),
    # A pair label holding a credential word as a whole word: split on _ - . / and case.
    '{N}': (r'(?=[\w./-]*?(?:(?<![A-Za-z0-9])|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z]))'
            r'(?i:passwords?|passwd|passphrase|pass|pwd|pw|secrets?|tokens?|keys?|apikey'
            r'|credentials?|creds|auth|salt|psk)(?:(?![A-Za-z])|(?<=[a-z])(?=[A-Z])))'
            r'[\w./-]+'),
    # Not a path-like value nor a public key line: those stay, whatever the name.
    '{P}': (r'''(?!['"]?''' + _PATH + r'''['"]?(?:[\s;,})\]]|$))'''
            r'''(?!['"]?(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-\S+|sk-\S+)\s+(?:AAAA|SECRET:))'''),
}


def read_table(path, columns):
    """Read a tab-separated rule table.

    Args:
        path: The table file. Lines starting with `#` and blank lines are skipped.
        columns: The column names, in order.

    Returns:
        A list of dicts, one per row, keyed by column name.

    Raises:
        ValueError: A row has the wrong number of columns.
    """
    rows = []
    for n, line in enumerate(path.read_text(encoding='utf-8').split('\n'), 1):
        if not line.strip() or line.startswith('#'):
            continue
        cells = line.split('\t')
        if len(cells) != len(columns):
            raise ValueError(f'{path.name}:{n}: {len(cells)} columns, want {len(columns)}')
        rows.append(dict(zip(columns, cells)))
    return rows


def expand(regex):
    """Replace the macros `{V}`, `{A}`, `{K}` and `{P}` in a table regex.

    `{A}` stops before the next occurrence of the command: the regex text from its first
    `\\b` to its first `{A}`. That keeps a match inside one command and the scan linear.

    Raises:
        ValueError: `{A}` has no `\\b` before it.
    """
    if '{A}' in regex:
        start, end = regex.find('\\b'), regex.find('{A}')
        if not 0 <= start < end:
            raise ValueError('{A} needs a command starting with \\b before it')
        regex = regex.replace('{A}', MACROS['{A}'].replace('{CMD}', regex[start:end]))
    for name, body in MACROS.items():
        if name != '{A}':
            regex = regex.replace(name, body)
    return regex


def capture_groups(regex):
    """List the capturing groups of a regex in order, as `(offset, name)` pairs.

    `name` is `'s'` for `(?<s>` and None for a plain `(`.

    Raises:
        ValueError: The regex holds another named group.
    """
    groups, i, in_class = [], 0, False
    while i < len(regex):
        c = regex[i]
        if c == '\\':
            i += 2
            continue
        if in_class:
            if regex.startswith('[:', i):
                i = regex.index(':]', i + 2) + 2
                continue
            in_class = c != ']'
        elif c == '[':
            i += 2 if regex.startswith('[^', i) else 1
            i += 1 if regex.startswith(']', i) else 0
            in_class = True
            continue
        elif c == '(':
            rest = regex[i + 1:i + 5]
            if rest == '?<s>':
                groups.append((i, 's'))
            elif re.match(r"\?(?:P?<[A-Za-z]|')", rest):
                raise ValueError('only the named group s is allowed')
            elif not rest.startswith('?') and not rest.startswith('*'):
                groups.append((i, None))
        i += 1
    return groups


def _check(rid, kind, regex):
    if not ID.match(rid):
        raise ValueError(f'bad rule id {rid!r}')
    if kind not in PARAM_KINDS + STATE_KINDS + STDIN_KINDS + ('token',):
        raise ValueError(f'{rid}: unknown kind {kind!r}')
    if '\t' in regex or '\n' in regex:
        raise ValueError(f'{rid}: tab or newline in regex')
    groups = capture_groups(regex)
    if not groups or any(name != 's' for _, name in groups):
        raise ValueError(f'{rid}: the capture s must be the only capturing group')


def rules_text(params=None, tokens=None):
    """Compile both tables to the text the filter reads from `IM_RULES`.

    Args:
        params: Rows of `params.tsv`; None reads the file.
        tokens: Rows of `tokens.tsv`; None reads the file.

    Returns:
        One rule per line, `kind<TAB>id<TAB>regex`, params first, macros expanded.

    Raises:
        ValueError: A rule is malformed, or the text passes 100,000 bytes.
    """
    if params is None:
        params = read_table(PARAMS, PARAM_COLUMNS)
    if tokens is None:
        tokens = read_table(TOKENS, TOKEN_COLUMNS)
    lines = []
    for kind, row in [(r['kind'], r) for r in params] + [('token', r) for r in tokens]:
        regex = expand(row['regex'])
        _check(row['id'], kind, regex)
        lines.append(f"{kind}\t{row['id']}\t{regex}\n")
    text = ''.join(lines)
    if len(text.encode()) > MAX_BYTES:
        raise ValueError(f'rules are {len(text.encode())} bytes, limit {MAX_BYTES}')
    return text


def mask_source():
    """Return the filter program, checked against the 100,000 byte limit."""
    text = FILTER.read_text(encoding='utf-8')
    if len(text.encode()) > MAX_BYTES:
        raise ValueError(f'mask.pl is {len(text.encode())} bytes, limit {MAX_BYTES}')
    return text


def fingerprint(salt, secret):
    """Return the 12 hex digit fingerprint the filter prints after `SECRET:`.

    Args:
        salt: The per-run salt.
        secret: The secret text; bytes outside UTF-8 travel as surrogate escapes.
    """
    data = (salt + secret).encode('utf-8', 'surrogateescape')
    return hashlib.sha256(data).hexdigest()[:12]


def run_bytes(data, *, salt, mode='full', tag=None, nonce='0' * 16, rules=None, env=None,
              timeout=120):
    """Run the filter locally with `perl` on raw bytes; see `run_mask`.

    `timeout` is in seconds; the second check scales it with the input size.
    """
    if mode not in MODES:
        raise ValueError(f'unknown mode {mode!r}')
    if tag is not None and not TAG.match(tag):
        raise ValueError(f'bad tag {tag!r}')
    if not NONCE.match(nonce):
        raise ValueError(f'bad nonce {nonce!r}')
    raw_salt = salt.encode('utf-8', 'surrogateescape')
    if len(raw_salt) > 4096:
        raise ValueError('the salt must fit one pipe write (4096 bytes)')
    # The salt goes on a pipe, as on the target; it is never in the environment.
    read, write = os.pipe()
    try:
        try:
            os.write(write, raw_salt)
        finally:
            os.close(write)
        full_env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'IM_SALT_FD': str(read),
                    'IM_RULES': rules_text() if rules is None else rules, 'IM_NONCE': nonce,
                    'IM_TAG': tag or '', 'IM_MODE': mode, **(env or {})}
        proc = subprocess.run(['perl', '-e', mask_source()], input=data, env=full_env,
                              pass_fds=(read,), capture_output=True, timeout=timeout,
                              check=False)
    finally:
        os.close(read)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode('utf-8', 'replace').strip()[:300])
    return proc.stdout


def run_mask(text, *, salt, mode='full', tag=None, nonce='0' * 16, rules=None, env=None):
    """Mask text locally, exactly as the target does.

    Args:
        text: The probe output; undecodable bytes travel as surrogate escapes.
        salt: The per-run salt.
        mode: The start mode, `full` or `named`; `begin` markers switch it.
        tag: A stream tag such as `S0`; with it the output is in wire format.
        nonce: The run's 16 hex digit marker nonce.
        rules: Rule text to use instead of both tables.
        env: Extra environment for the filter, such as `IM_NO_DIGEST`.

    Returns:
        The masked text.

    Raises:
        RuntimeError: The filter refused its input or rules.
    """
    data = text.encode('utf-8', 'surrogateescape')
    out = run_bytes(data, salt=salt, mode=mode, tag=tag, nonce=nonce, rules=rules, env=env)
    return out.decode('utf-8', 'surrogateescape')
