"""The second secret check: runs on the workstation over the sections of a finished run.

Four checks, each independent of the target filter's result: (1) the mask, run again here,
changes nothing; (2) a short pattern list of this file, not the rule tables; (3) in `full`
sections, the random-token rule; (4) gitleaks or trufflehog, when installed, over a plain
copy in a temp folder that is removed. `scan_bundle` covers a bundle file as written, data
lines between sections included. A hit names a section and a line, never a value.
"""
import gzip
import json
import math
import re
import secrets
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from typing import NamedTuple

import bundle
import mask

SCANNERS = ('gitleaks', 'trufflehog')
# Timeouts grow with the input: base + per MB. Measured 2026-11-27 on synthetic filelist rows:
# mask re-run 137.3 s per 256 MB (full; named 122.3), trufflehog 3.90.8 1.5 s per 256 MB.
# Rates are twice the measured ones (trufflehog rounded up); gitleaks was not installed.
MASK_BASE_S, MASK_S_PER_MB = 120, 1.1
SCANNER_BASE_S, SCANNER_S_PER_MB = 600, 0.02


def mask_timeout(nbytes):
    """Seconds the mask re-run may take over `nbytes` of input."""
    return MASK_BASE_S + MASK_S_PER_MB * nbytes / (1024 * 1024)


def scanner_timeout(nbytes):
    """Seconds the external scanner may take over `nbytes` of input."""
    return SCANNER_BASE_S + SCANNER_S_PER_MB * nbytes / (1024 * 1024)

_PROT = rb'(?:SECRET:[0-9a-f]{12}(?![0-9A-Za-z_])|REDACTED(?![0-9A-Za-z_]))'
_SCHEME = rb'(?:basic|bearer|digest|token|negotiate|aws4-hmac-sha256)'
# Written here, apart from the mask tables, so one mistake cannot blind both checks.
PATTERNS = (
    ('private-key', re.compile(rb'-----BEGIN[ A-Z0-9_-]*PRIVATE KEY')),
    ('url-credential', re.compile(rb'[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]+:(?!' + _PROT
                                  + rb')[^\s/@]+@')),
    ('authorization', re.compile(
        rb'(?i)\bauthorization["\']?\s*[:=]\s*["\']?(?:' + _SCHEME + rb'\s+(?!' + _PROT
        + rb')[^\s"\']{4,}|(?!' + _PROT + rb')(?!' + _SCHEME + rb'\b)[^\s"\']{6,})')),
    ('assignment', re.compile(
        rb'(?i)[A-Za-z0-9_.-]*(?:pass|secret|token)[A-Za-z0-9_.-]*["\']?\s*(?:=|:)\s*["\']?'
        rb'(?!' + _PROT + rb')(?![/~.]/?)[^\s"\',;}]{6,}')),
    # A JSON argv pair, as docker inspect prints Args and Cmd: "--requirepass","value".
    # Also one command string: "redis-server --requirepass value".
    # A flag that names where the secret comes from (--password-stdin r.example) holds none.
    ('argument', re.compile(
        rb'(?i)(?:"--?[A-Za-z0-9_.-]*(?:pass|secret|token|(?<![a-z])key)[A-Za-z0-9_.-]*"\s*,\s*"'
        rb'|(?<![\w-])--[A-Za-z0-9_.-]*(?:pass|secret|token)[A-Za-z0-9_.-]*'
        rb'(?<!-stdin)(?<!_stdin)(?<!-fd)(?<!_fd)(?<!-file)(?<!_file)[ \t]+)'
        rb'(?!' + _PROT + rb')(?![/~.-])[^\s"\',;}]{6,}')),
    # A short password flag of a database client: -pVALUE, "-p","VALUE", -a VALUE.
    ('client-flag', re.compile(
        rb'(?:\b(?:mysql|mariadb)[\w-]*\b[^\n\]]{0,200}?[\s",]-p(?:"\s*,\s*"|(?=[^\s"]))'
        rb'|\bmongo[\w-]*\b[^\n\]]{0,200}?[\s",]-p(?:"\s*,\s*"|[ \t]+|(?=[^\s"]))'
        rb'|\bredis-cli\b[^\n\]]{0,200}?[\s",]-a(?:"\s*,\s*"|[ \t]+|(?=[^\s"])))'
        rb'(?!' + _PROT + rb')(?![/~.-])[^\s"\',\]]{4,}')),
    # The same flag with a quoted value: -p"x", -p'x', or -p\"x\" inside JSON. A JSON element
    # ("-p" ends with its quote) and a variable ($X) are not values.
    ('client-quoted', re.compile(
        rb'\b(?:mysql|mariadb)[\w-]*\b[^\n]{0,200}?(?<=[\s\'])-p'
        rb'(?:"(?!' + _PROT + rb'")(?!\$)[^"\n]++"|\'(?!' + _PROT + rb'\')(?!\$)[^\'\n]++\''
        rb'|\\"(?!' + _PROT + rb'\\")(?!\$)[^"\\\n]++\\")')),
    ('aws-key-id', re.compile(rb'(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}(?![A-Z0-9])')),
    ('jwt', re.compile(rb'\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}')),
)
# A password fed on stdin: a feeder's words piped into a command that reads one. Its own
# list of the mask's consumer rows; test_stdin_consumers_stay_in_step_with_the_mask_table.
_WORD = rb'["\']?+(?:[^\s|/]*+/)*+'
# Possessive: a wrapper's words are read one way only, so a long line cannot backtrack.
_WRAP = (rb'(?:(?:sudo|doas|env|nice|nohup|time|command|exec|stdbuf|timeout)'
         rb'(?:\s++-[ugCDhpRTn]\s++\S++|\s++-\S++|\s++\w+=\S++|\s++\d++)*+\s++)*+')
_CONSUMERS = tuple(re.compile(p) for p in (
    rb'\A\s*+' + _WRAP + _WORD
    + rb'(?:passwd|chpasswd|smbpasswd|ldappasswd|kpasswd|vncpasswd|mkpasswd|cryptsetup|kinit'
    rb'|su|mysql|mariadb|psql|sshpass)["\']?(?=[\s<>]|\Z)',
    rb'\A\s*+' + _WORD + rb'sudo\s[^|]*?(?<=\s)(?:-[A-Za-z]*S|--stdin)(?=[\s<>]|\Z)',
    rb'\A\s*+' + _WRAP + _WORD + rb'htpasswd\s[^|]*?(?<=\s)-[A-Za-z]*i(?=[\s<>]|\Z)',
    rb'\A\s*+' + _WRAP + _WORD + rb'vault\s++login\s[^|]*?(?<=\s)(?:\w+=)?-(?=[\s<>]|\Z)',
    rb'(?<=\s)(?:--?(?:pass(?:word|phrase)?-)?stdin|--pass(?:word|phrase)?-fd|--with-token'
    rb'|-(?:pass|passin|passout|kpass)\s++stdin)(?![\w-])'))
_FEEDER = re.compile(rb'(?:\A|[\s:;(`])' + _WORD + rb'(?:echo|printf|print|yes)(?=\s|\Z)(.*)')
_PIPELINES = re.compile(rb'\|\||&&|[;&]')


def _fed_secret(line):
    """True when a feeder's unmasked word is piped into a stdin password reader."""
    for pipeline in _PIPELINES.split(line):
        parts = pipeline.split(b'|')
        for k in range(1, len(parts)):
            if not any(c.search(parts[k]) for c in _CONSUMERS):
                continue
            for part in parts[:k]:
                fed = _FEEDER.search(part)
                if fed and any(w.strip(b'"\'') != b'REDACTED' for w in fed[1].split()):
                    return True
    return False


_SPLIT = re.compile(b'(' + _PROT + b')')
_MASKED = re.compile(_PROT)
_RUN = re.compile(rb'([.~]?)([A-Za-z0-9+/_=-]{24,})')
_HEX = re.compile(rb'(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])')


class Hit(NamedTuple):
    """One finding: the section (probe, target), its 1-based line and the rule. No value."""
    probe: str
    target: str
    line: int
    rule: str


def pattern_hits(text):
    """Applies the pattern list to a section's bytes.

    Returns:
        (rule, line) pairs, one per rule and line, lines numbered from 1.
    """
    found = []
    for num, line in enumerate(text.split(b'\n'), 1):
        # A fingerprint reads as REDACTED, so its own `SECRET:` is no assignment.
        line = _MASKED.sub(b'REDACTED', line)
        found.extend((rule, num) for rule, regex in PATTERNS if regex.search(line))
        if b'|' in line and _fed_secret(line):
            found.append(('stdin-feed', num))
    return found


def _entropy(word):
    counts = Counter(word)
    return -sum(n / len(word) * math.log2(n / len(word)) for n in counts.values())


def _tokenish(word):
    return (len(word) >= 24 and re.search(rb'[0-9]', word) is not None
            and re.search(rb'[A-Za-z]', word) is not None and _entropy(word) >= 4.0)


def _random_word(pre, word):
    # A path (holds / and no =, starts with / or follows . or ~) is tested per segment.
    if b'/' in word and b'=' not in word and (pre or word.startswith(b'/')):
        return any(_tokenish(part) for part in word.split(b'/'))
    return _tokenish(word)


def random_token_lines(text):
    """Lines (from 1) holding a random-looking token or a long hex run outside masked forms."""
    found = []
    for num, line in enumerate(text.split(b'\n'), 1):
        gaps = _SPLIT.split(line)[::2]
        if any(_random_word(m[1], m[2]) for gap in gaps for m in _RUN.finditer(gap)) or any(
                _HEX.search(gap) for gap in gaps):
            found.append(num)
    return found


def _mask_hits(sections):
    """Runs the mask once over all sections, each between its own markers (check 1).

    Returns:
        A dict from section index to its hit, at the first line the mask changes.
    """
    nonce = secrets.token_hex(8)
    begins, ends, parts = [], [], []
    for i, sec in enumerate(sections):
        begins.append(f'@@IM1 {nonce} begin scan.s{i} {sec.mask}'.encode())
        ends.append(f'@@IM1 {nonce} end scan.s{i} ok 0 0 -'.encode())
        parts.append(begins[-1] + b'\n' + sec.text + b'\n' + ends[-1] + b'\n')
    data = b''.join(parts)
    out = mask.run_bytes(data, salt=secrets.token_hex(32), nonce=nonce,
                         timeout=mask_timeout(len(data)))
    lines, at, hits = out.split(b'\n'), 0, {}
    for i, sec in enumerate(sections):
        try:
            start = lines.index(begins[i], at) + 1
            stop = lines.index(ends[i], start)
        except ValueError:
            hits[i] = Hit(sec.probe, sec.target, 1, 'mask')
            continue
        got, want = lines[start:stop], sec.text.split(b'\n')
        at = stop + 1
        if got != want:
            diff = next((n for n, (a, b) in enumerate(zip(got, want)) if a != b),
                        min(len(got), len(want)))
            hits[i] = Hit(sec.probe, sec.target, diff + 1, 'mask')
    return hits


def external_scanner():
    """The installed external scanner: `gitleaks`, else `trufflehog`, else None."""
    return next((name for name in SCANNERS if shutil.which(name)), None)


def _scanner_argv(name, folder, report):
    if name == 'gitleaks':
        return ['gitleaks', 'dir', '--no-banner', '--redact', '--exit-code', '0',
                '--report-format', 'json', '--report-path', str(report), str(folder)]
    # Never verify: verification sends the found value to its service.
    return ['trufflehog', 'filesystem', '--no-verification', '--no-update', '--json',
            '--no-color', str(folder)]


def _match_lines(data, found):
    """The lines (from 1) of `data` that hold the bytes `found`, in order."""
    lines, pos, line, at = [], data.find(found) if found else -1, 1, 0
    while pos >= 0:
        line += data.count(b'\n', at, pos)
        at = pos
        if not lines or lines[-1] != line:
            lines.append(line)
        pos = data.find(found, pos + 1)
    return lines


def _findings(name, proc, report, files):
    """(file name, line, rule, placed) per finding; a value is never kept in the result.

    trufflehog 3.90 numbers lines from the start of a chunk, not of the file, so a finding
    is placed on every line that holds its match (`placed` True); one not found keeps the
    reported line, which may be anywhere, so it is never excluded (`placed` False).
    """
    if name == 'gitleaks':
        rows = json.loads(report.read_text(encoding='utf-8') or '[]')
        return [(Path(r['File']).name, int(r['StartLine']), r['RuleID'], True) for r in rows]
    out = []
    for raw in proc.stdout.splitlines():
        if raw.strip():
            row = json.loads(raw)
            meta = row['SourceMetadata']['Data']['Filesystem']
            file_name = Path(meta['file']).name
            match = str(row.get('Raw') or '').encode('utf-8', 'surrogateescape')
            lines = _match_lines(files.get(file_name, b''), match)
            placed = bool(lines)
            version = (row.get('ExtraData') or {}).get('version')
            rule = row['DetectorName'] + (f'@{version}' if version else '')
            out.extend((file_name, line, rule, placed)
                       for line in lines or [int(meta.get('line', 0))])
    return out


# External rules not applied to some probes' sections, with the evidence. trufflehog's
# Gitlab rule pairs the word gitlab with any 20 to 22 character run: on 2026-11-27 all 8
# of its findings in a deep run were inside file names of filelist paths under a gitlab
# folder (dictionary words and a version), none a credential. Other rules still apply.
# Github version 1 (legacy 40-hex tokens) pairs `github` or `gh` with any 40-hex run, even
# across a newline: on 2026-11-28 all 215 findings of a deep run were sha256 tails in
# deep.web_hash or hex file names in deep.filelist (reproduced on made-up rows). Version 2
# (`ghp_` and the other prefixed tokens) still applies. A key may name `<rule>@<version>`.
NOT_APPLIED = {'trufflehog:Gitlab': frozenset({'deep.filelist'}),
               'trufflehog:Github@1': frozenset({'deep.web_hash', 'deep.filelist'})}


def _applies(hit, placed, versioned=None):
    """False for a hit placed by its match in a section its rule is not applied to."""
    keys = (hit.rule, versioned or hit.rule)
    return not placed or not any(hit.probe in NOT_APPLIED.get(k, ()) for k in keys)


def _external(name, files, *, workdir=None, run=subprocess.run):
    """Runs a scanner over plain copies of `files` (name to bytes) in a private temp folder.

    The folder is made under `workdir` (the run folder) when given, so a leftover after a
    kill stays beside the bundle it copies, and is removed afterwards.

    Returns:
        (file name, line, rule, placed) per finding, or None when the scanner could not run,
        failed or gave a report that does not parse.
    """
    root = Path(tempfile.mkdtemp(prefix='im-scan-', dir=workdir))
    try:
        folder, report = root / 'data', root / 'report.json'
        folder.mkdir(mode=0o700)
        for file_name, data in files.items():
            (folder / file_name).write_bytes(data)
        try:
            size = sum(len(data) for data in files.values())
            proc = run(_scanner_argv(name, folder, report), capture_output=True,
                       timeout=scanner_timeout(size), check=False)
            if proc.returncode != 0:
                return None
            return _findings(name, proc, report, files)
        except (subprocess.SubprocessError, ValueError, KeyError, TypeError, OSError):
            return None
    finally:
        shutil.rmtree(root, ignore_errors=True)


def external_hits(name, sections, *, run=subprocess.run, workdir=None):
    """Runs an external scanner over a plain copy of the sections, one file per section.

    A scanner that cannot run, fails, times out, or whose report does not parse counts as
    one hit: the check fails closed.

    Args:
        name: `gitleaks` or `trufflehog`.
        sections: The sections to scan.
        run: `subprocess.run` or a stand-in for tests.
        workdir: The folder that holds the temp copy; None uses the system temp folder.

    Returns:
        The hits, rule `<name>:<rule id>`.
    """
    found = _external(name, {f'{i}.txt': s.text for i, s in enumerate(sections)},
                      workdir=workdir, run=run)
    if found is None:
        return [Hit('-', '-', 0, f'{name}:failed')]
    hits = []
    for file_name, line, rule, placed in found:
        stem = file_name.removesuffix('.txt')
        sec = sections[int(stem)] if stem.isdigit() and int(stem) < len(sections) else None
        hit = Hit(sec.probe if sec else '-', sec.target if sec else '-', line,
                  f'{name}:{rule.partition("@")[0]}')
        if _applies(hit, placed, f'{name}:{rule}'):
            hits.append(hit)
    return hits


def _local_hits(sections):
    """Checks 1 to 3 over sections: (section index, hit) pairs in section order."""
    hits = []
    masked = _mask_hits(sections) if sections else {}
    for i, sec in enumerate(sections):
        if i in masked:
            hits.append((i, masked[i]))
        hits.extend((i, Hit(sec.probe, sec.target, n, rule))
                    for rule, n in pattern_hits(sec.text))
        if sec.mask == 'full':
            hits.extend((i, Hit(sec.probe, sec.target, n, 'random-token'))
                        for n in random_token_lines(sec.text))
    return hits


def scan_sections(sections, *, workdir=None):
    """Runs the four checks over sections of one host.

    Args:
        sections: `bundle.Section` values.
        workdir: The folder for the external scanner's temp copy; None uses the system's.

    Returns:
        The hits in section order, then the external scanner's; empty when clean.
    """
    sections = list(sections)
    if not sections:
        return []
    hits = [hit for _, hit in _local_hits(sections)]
    name = external_scanner()
    if name is not None:
        hits.extend(external_hits(name, sections, workdir=workdir))
    return hits


def _layout(lines, nonce):
    """Splits bundle lines (line 1 the header) as `bundle.read_bundle` does, keeping strays.

    Returns:
        (units, place): units are (section, bundle line or None); a data line outside any
        section is its own `full` unit with probe `-` and its bundle line. `place` maps each
        bundle line to the (probe, target, line) a hit there reports.
    """
    marker = bundle.marker_pattern(nonce)
    units, place, target, open_ = [], {1: ('-', '-', 1)}, '-', None

    def close():
        probe, where, mode, body = open_
        units.append((bundle.Section(probe, where, mode, 'ok', '-', None, None,
                                     b'\n'.join(body)), None))

    for num, line in enumerate(lines[1:], 2):
        match = marker.match(line)
        if match is None:
            if open_ is not None:
                open_[3].append(line)
                place[num] = (open_[0], open_[1], len(open_[3]))
            else:
                units.append((bundle.Section('-', target, 'full', 'ok', '-', None, None, line),
                              num))
                place[num] = ('-', target, num)
            continue
        if match['stream']:
            target = match['target'].decode()
        place[num] = ('-', target, num)
        if open_ is not None:
            close()
            open_ = None
            if match['end']:
                continue
        if match['begin']:
            open_ = (match['bid'].decode(), target, match['mask'].decode(), [])
    if open_ is not None:
        close()
    return units, place


def scan_bundle(path, *, workdir=None, run=subprocess.run):
    """Runs the four checks over a bundle file exactly as written.

    Checks 1 to 3 cover every section and every data line between sections; the external
    scanner reads the whole uncompressed bundle as one file. A hit inside a section names
    its probe, target and section line; any other names probe `-` and the bundle line.

    Args:
        path: A bundle written by `bundle.write_bundle`.
        workdir: The folder for the external scanner's temp copy (the run folder).
        run: `subprocess.run` or a stand-in for tests.

    Returns:
        The hits; empty when clean.

    Raises:
        bundle.BundleError: The first line is not `IM1 <nonce>`.
    """
    with gzip.open(path, 'rb') as src:
        data = src.read()
    lines = data.split(b'\n')
    match = bundle.HEADER.match(lines[0])
    if not match:
        raise bundle.BundleError(f'{path}: line 1: expected IM1 and a nonce')
    if lines[-1] == b'':
        lines.pop()
    units, place = _layout(lines, match[1].decode())
    hits = []
    for i, hit in _local_hits([sec for sec, _ in units]):
        stray = units[i][1]
        hits.append(hit if stray is None else hit._replace(line=stray))
    name = external_scanner()
    if name is not None:
        found = _external(name, {'bundle.txt': data}, workdir=workdir, run=run)
        if found is None:
            return hits + [Hit('-', '-', 0, f'{name}:failed')]
        for _, line, rule, placed in found:
            hit = Hit(*place.get(line, ('-', '-', line)), f'{name}:{rule}')
            if _applies(hit, placed):
                hits.append(hit)
    return hits
