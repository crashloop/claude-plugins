"""The stream bootstrap: one POSIX `sh` script per host, sent on stdin of `sh -s`.

It runs the probes of the host and of each running container, pipes every stream through
the secret mask (`mask/mask.pl`) on the host, and merges the streams into one tagged stream
(Stream protocol 1). It writes nothing on the target: no file, no temp file, no here-document.
Every embedded text is a single-quoted literal. `demux` splits the merged stream again.
"""
import re
import zlib

import mask
import target

NONCE = re.compile(r'^[0-9a-f]{16}\Z')
PROBE_ID = re.compile(r'^[a-z0-9_]+\.[a-z0-9_]+\Z')
COMMAND = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.+-]*\Z')
RECORD = re.compile(rb'(S(?:0|[1-9][0-9]*))([.+])\t')
HEADER = re.compile(rb'^IM1 (gzip|plain)(?: (root|sudo|none))?\Z')
SYSTEM_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
NO_TMP = '/nonexistent-infra-map'
SIDECAR_FD = '/dev/fd/3'
LEADING = ('<', '>', '+', '-')


class StreamError(Exception):
    """The merged stream is malformed. Messages never quote stream data."""


def shq(text):
    """Quotes a text as one single-quoted shell word.

    Each `<` is followed by an empty quoted pair, so the word never holds `<<` and a reader
    can check that a script has no here-document by searching for `<<`.

    Raises:
        ValueError: The text holds a NUL byte, which no shell word can carry.
    """
    if '\0' in text:
        raise ValueError('a shell word cannot hold a NUL byte')
    return "'" + text.replace("'", "'\\''").replace('<', "<''") + "'"


def prune_fragment(exclude):
    """The `find` fragment for excluded paths: `-path P -prune -o` per path."""
    return ' '.join(f'-path {p} -prune -o' for p in exclude)


def _check_values(exclude, db_files=''):
    """Asserts the `$IM_*` values hold nothing a probe could misread (see probelint).

    `$IM_PRUNE` is built from the same paths, which must also hold no blank or glob, since
    probes expand it unquoted.
    """
    for path in exclude:
        if not isinstance(path, str) or not target.is_exclude(path):
            raise ValueError(f'exclude: {path!r} is not a normalised absolute path')
        if re.search(r'[\s|*?\[\]\\]', path) or path.startswith(LEADING):
            raise ValueError(f'IM_PRUNE: {path!r} holds a blank, | or a glob')
    for name, value in (('IM_EXCLUDE', '\n'.join(exclude)), ('IM_SIDECAR', SIDECAR_FD),
                        ('IM_DB_FILES', db_files)):
        if '|' in value or any(line.startswith(LEADING) for line in value.split('\n')):
            raise ValueError(f'{name}: holds | or a line starting with <, >, + or -')


def _fill(template, values):
    """Replaces each `{name}` of a template in one pass, so no value is filled again."""
    return re.sub(r'\{([a-z_]+)\}', lambda m: values[m[1]], template)


def _blackout_test(blackout):
    """The body of `im_black`, true when the host clock is in a blackout range."""
    tests = []
    for item in blackout:
        if not isinstance(item, str) or not target.BLACKOUT.match(item):
            raise ValueError(f'blackout: {item!r} is not "HH:MM-HH:MM"')
        start, end = (int(t[:2]) * 60 + int(t[3:]) for t in item.split('-'))
        if start <= end:
            tests.append(f'[ "$im_m" -ge {start} ] && [ "$im_m" -le {end} ] && return 0')
        else:
            tests.append(f'{{ [ "$im_m" -ge {start} ] || [ "$im_m" -le {end} ]; }} && return 0')
    if not tests:
        return '    return 1'
    return '\n'.join(['    im_hm=$(date +%H%M)', '    im_h=${im_hm%??}', '    im_h=${im_h#0}',
                      '    im_mm=${im_hm#??}', '    im_mm=${im_mm#0}',
                      '    im_m=$((im_h * 60 + im_mm))']
                     + ['    ' + t for t in tests] + ['    return 1'])


def probe_script(probe, exclude, db_files=''):
    """The text one probe runs as `sh -c`: the run conditions, then the body.

    The values travel in the text, not the environment, because `sudo` resets the
    environment and closes fds above 2. The sidecar comes on stdin and moves to fd 3.
    A sidecar probe also gets `$IM_DB_FILES`, target.json's credential files (paths only).
    """
    cases = '|'.join(f'{shq(p)}|{shq(p + "/")}*' for p in exclude)
    skip = (f'im_skip() {{ case $1 in {cases}) return 0 ;; esac; return 1; }}' if exclude
            else 'im_skip() { return 1; }')
    lines = ['umask 077', 'cd / || exit 126', 'LC_ALL=C',
             f'TMPDIR={NO_TMP}', f'TMP={NO_TMP}', f'TEMP={NO_TMP}',
             'export LC_ALL TMPDIR TMP TEMP',
             f'IM_EXCLUDE={shq(chr(10).join(exclude))}',
             f'IM_PRUNE={shq(prune_fragment(exclude))}', 'export IM_EXCLUDE IM_PRUNE', skip]
    if probe.sidecar is not None:
        lines += [f'IM_SIDECAR={SIDECAR_FD}', f'IM_DB_FILES={shq(db_files)}',
                  'export IM_SIDECAR IM_DB_FILES', 'exec 3<&0']
    lines += ['exec </dev/null', probe.body]
    return '\n'.join(lines)


def _run_call(probe, exclude, db_files=''):
    if not PROBE_ID.match(probe.id) or probe.mask not in mask.MODES:
        raise ValueError(f'{probe.id!r}: bad probe id or mask')
    if probe.root not in ('yes', 'prefer', 'no') or not all(COMMAND.match(n)
                                                             for n in probe.needs):
        raise ValueError(f'{probe.id}: bad root or needs')
    sidecar = ''
    if probe.sidecar is not None:
        # The bytes load_probes hashed, decoded strictly: no second read, no newline change.
        if probe.sidecar_data is None:
            raise ValueError(f'{probe.id}: sidecar bytes were not loaded with their hash')
        try:
            sidecar = probe.sidecar_data.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise ValueError(f'{probe.id}: the sidecar is not UTF-8') from exc
    heavy = 1 if probe.cost == 'heavy' else 0
    return (f'im_run {probe.id} {probe.mask} {probe.root} {int(probe.timeout)} '
            f'{int(probe.limit) * 1024} {heavy} {shq(" ".join(probe.needs))} '
            f'{shq(probe_script(probe, exclude, db_files))} {shq(sidecar)}')


# Shell functions shared by the host and container scripts. im_run arguments: id, mask,
# root, timeout, limit in bytes, heavy (1 or 0), needs, script, sidecar text.
LIB = r'''
im_now() {
    im_t=$(date +%s%N 2>/dev/null)
    case $im_t in
        ''|*[!0-9]*) im_t=$(date +%s)000000000 ;;
    esac
}
im_end() {
    printf '\n@@IM1 %s end %s %s %s %s %s\n' "$im_n" "$1" "$2" "$3" "$4" "$5"
}
im_skipped() {
    printf '@@IM1 %s begin %s %s\n' "$im_n" "$1" "$2"
    im_end "$1" skipped 0 0 "$3"
}
im_cap() {
    head -c "$1"
    case $(head -c 1 | wc -c) in
        *1*) echo cut >&9; cat >/dev/null ;;
    esac
}
im_exec() {
    if [ -n "$im_sc" ]; then
        printf '%s' "$im_sc" | "$@" 8>&- 9>&-
    else
        "$@" </dev/null 8>&- 9>&-
    fi
}
im_tools() {
    im_tmo=
    if timeout -k 2 5 true >/dev/null 2>&1; then im_tmo=1; fi
    im_nic=
    if command -v nice >/dev/null 2>&1; then im_nic=1; fi
    im_ion=
    if command -v ionice >/dev/null 2>&1; then im_ion=1; fi
}
im_run() {
    printf '@@IM1 %s begin %s %s\n' "$im_n" "$1" "$2"
    for im_c in $7; do
        if ! command -v "$im_c" >/dev/null 2>&1; then
            im_end "$1" missing 127 0 -
            return 0
        fi
    done
    im_id=$1 im_to=$4 im_lim=$5 im_hv=$6 im_s=$8 im_sc=$9 im_su=
    case $3:$im_priv in
        yes:none) im_end "$1" skipped 0 0 priv; return 0 ;;
        yes:sudo|prefer:sudo) im_su=1 ;;
    esac
    set -- "$im_sh" -c "$im_s"
    if [ "$im_hv" = 1 ]; then
        if [ -n "$im_ion" ]; then set -- ionice -c 3 "$@"; fi
        if [ -n "$im_nic" ]; then set -- nice -n 19 "$@"; fi
    fi
    if [ -n "$im_tmo" ]; then set -- timeout -k 2 "$im_to" "$@"; fi
    if [ -n "$im_su" ]; then set -- sudo -n "$@"; fi
    im_now
    im_t0=$im_t
    { im_r=$( { { im_exec "$@" 2>&1; echo "$?" >&9; } | im_cap "$im_lim" >&8; } 9>&1 ); } 8>&1
    im_now
    im_rc=255 im_cut=-
    for im_x in $im_r; do
        case $im_x in
            cut) im_cut=cut ;;
            ''|*[!0-9]*) ;;
            *) im_rc=$im_x ;;
        esac
    done
    case $im_rc in
        0) im_st=ok ;;
        124|137) im_st=timeout ;;
        126|127) im_st=missing ;;
        *) im_st=error ;;
    esac
    im_end "$im_id" "$im_st" "$im_rc" $(( (im_t - im_t0) / 1000000 )) "$im_cut"
}
'''

PREFIX = re.compile(r'^/[A-Za-z0-9_./-]+\Z')


def env_setup(path_prefix=None):
    """The opening lines of both scripts: PATH, locale and umask.

    The standard folders come before the login's own PATH, so a writable folder early in
    that PATH cannot pick the `perl`, `timeout` or `head` that runs. `path_prefix` (tests
    only, for the fake target) goes before them.

    Raises:
        ValueError: `path_prefix` is not one plain absolute folder.
    """
    if path_prefix is not None and not PREFIX.match(path_prefix):
        raise ValueError('path_prefix: expected one absolute folder')
    folders = SYSTEM_PATH if path_prefix is None else f'{path_prefix}:{SYSTEM_PATH}'
    return f'''    PATH="{folders}:$PATH"
    LC_ALL=C
    export PATH LC_ALL
    umask 077'''

# The host side: privilege, tools, container list, batches of light streams, heavy probes.
HOST = r'''
im_docker() {
    if [ "$im_priv" = sudo ]; then sudo -n docker "$@"; else docker "$@"; fi
}
# The salt reaches perl on fd 4 from a pipe (printf is a builtin): never in env or argv.
im_mask() {
    { printf '%s' "$im_salt" | {
        IM_SALT_FD=4 IM_RULES=$im_rules IM_NONCE=$im_n IM_TAG=$1 IM_MODE=full \
            perl -e "$im_mp" 4<&0 0<&5 5<&-
    }; } 5<&0
}
im_stream() {
    if [ -z "$2" ]; then
        { printf '@@IM1 %s stream %s host\n' "$im_n" "$1"; im_host_light; } | im_mask "$1"
        return 0
    fi
    {
        printf '@@IM1 %s stream %s container:%s\n' "$im_n" "$1" "$2"
        if [ "$im_has_c" = 1 ]; then
            printf '%s' "$im_cs" | im_docker exec -i -u 0 "$2" sh -s light 2>/dev/null
        fi
    } | im_mask "$1"
}
im_cheavy() {
    if im_black; then
        im_skipped "$3" "$4" blackout
    else
        printf '%s' "$im_cs" | im_docker exec -i -u 0 "$2" sh -s heavy "$3" 2>/dev/null
    fi | im_mask "$1"
}
im_all() {
    im_stream S0 '' &
    im_j=1 im_k=0
    for im_c in $im_names; do
        im_k=$((im_k + 1))
        if [ "$im_j" -ge "$im_max" ]; then
            wait
            im_j=0
        fi
        im_stream "S$im_k" "$im_c" &
        im_j=$((im_j + 1))
    done
    wait
    im_host_heavy
    im_k=0
    for im_c in $im_names; do
        im_k=$((im_k + 1))
        im_cont_heavy "S$im_k" "$im_c"
    done
    printf 'S0.\t@@IM1 %s done S0\n' "$im_n"
    im_k=0
    for im_c in $im_names; do
        im_k=$((im_k + 1))
        printf 'S%s.\t@@IM1 %s done S%s\n' "$im_k" "$im_n" "$im_k"
    done
}
im_containers() {
    im_names=
    command -v docker >/dev/null 2>&1 || return 0
    # Running only: a restarting or paused container fails every exec. docker.containers
    # still lists it with its state.
    for im_c in $(im_docker ps --filter status=running --format '{{.Names}}' 2>/dev/null); do
        case $im_c in
            [A-Za-z0-9]*) ;;
            *) continue ;;
        esac
        case $im_c in
            *[!A-Za-z0-9_.-]*) ;;
            *) im_names="$im_names $im_c" ;;
        esac
    done
}
'''

MAIN = r'''
im_main() {
{env}
    im_n={nonce}
    im_max={max_streams}
    if ! command -v perl >/dev/null 2>&1; then
        echo 'infra-map: perl is missing on the host; nothing was collected' >&2
        exit 3
    fi
    im_salt=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
    case $im_salt in
        {salt_glob}) ;;
        *) echo 'infra-map: no salt from /dev/urandom; nothing was collected' >&2; exit 3 ;;
    esac
    if [ "$(id -u)" = 0 ]; then
        im_priv=root
    elif sudo -n true >/dev/null 2>&1; then
        im_priv=sudo
    else
        im_priv=none
    fi
    if command -v dash >/dev/null 2>&1; then im_sh=dash; else im_sh=sh; fi
    im_tools
    im_containers
    im_has_c={has_c}
    im_mp={mask}
    im_rules={rules}
    im_cs={cscript}
    if command -v pigz >/dev/null 2>&1; then
        im_gz=pigz
    elif command -v gzip >/dev/null 2>&1; then
        im_gz=gzip
    else
        im_gz=
    fi
    if [ -n "$im_gz" ]; then
        printf 'IM1 gzip %s\n' "$im_priv"
        im_all | "$im_gz" -c
    else
        printf 'IM1 plain %s\n' "$im_priv"
        im_all | cat
    fi
}
im_main </dev/null
exit 0
'''

CMAIN = r'''
im_cmain() {
{env}
    im_n={nonce}
    im_priv=root
    im_sh=sh
    im_tools
    case $1 in
        light)
{light}
            ;;
        heavy)
            case $2 in
{heavy}
            esac
            ;;
    esac
}
im_cmain "$@" </dev/null
exit 0
'''


def _indent(lines, depth, empty=':'):
    """Indented command lines; `empty` stands in for none (a `case` list takes '')."""
    return '\n'.join(' ' * depth + line for line in lines) if lines else ' ' * depth + empty


def _container_script(light, heavy, exclude, nonce, path_prefix=None, db_files=''):
    cases = [f'{p.id}) {_run_call(p, exclude, db_files)} ;;' for p in heavy]
    return LIB + _fill(CMAIN, {
        'env': env_setup(path_prefix), 'nonce': nonce,
        'light': _indent([_run_call(p, exclude, db_files) for p in light], 12),
        'heavy': _indent(cases, 16, empty='')})


def build_bootstrap(probes, *, nonce, exclude=(), blackout=(), max_streams=4,
                    path_prefix=None, db_files=''):
    """Builds the script for one host.

    Args:
        probes: The selected probes; scope decides where each runs, cost when.
        nonce: The run's 16 hex digit marker nonce.
        exclude: Normalised absolute paths no probe may read or walk.
        db_files: `target.db_files_text` of target.json's `db_credentials` (paths only).
        blackout: `HH:MM-HH:MM` ranges of the host clock in which heavy probes are skipped.
        max_streams: How many light streams run at once, the host stream included.
        path_prefix: Tests only: a folder put before the standard folders on PATH, so the
            fake target's commands win. The collector never sets it.

    Returns:
        The script text. It holds no `<<`, so no here-document.

    Raises:
        ValueError: A bad nonce, exclude path, blackout range, probe field, stream count or
            path prefix.
    """
    env = env_setup(path_prefix)
    if not isinstance(nonce, str) or not NONCE.match(nonce):
        raise ValueError('nonce: expected 16 hex digits')
    if not isinstance(max_streams, int) or isinstance(max_streams, bool) or max_streams < 1:
        raise ValueError('max_streams: expected a positive integer')
    exclude = list(exclude)
    _check_values(exclude, db_files)
    on_host = [p for p in probes if p.scope in ('host', 'both')]
    inside = [p for p in probes if p.scope in ('container', 'both')]
    if any(p.scope not in ('host', 'container', 'both') for p in probes):
        raise ValueError('probe scope: expected host, container or both')
    host_light = [_run_call(p, exclude, db_files) for p in on_host if p.cost == 'light']
    host_heavy = [f'if im_black; then im_skipped {p.id} {p.mask} blackout; '
                  f'else {_run_call(p, exclude, db_files)}; fi | im_mask S0'
                  for p in on_host if p.cost == 'heavy']
    cont_heavy = [f'im_cheavy "$1" "$2" {p.id} {p.mask}' for p in inside if p.cost == 'heavy']
    cscript = _container_script([p for p in inside if p.cost == 'light'],
                                [p for p in inside if p.cost == 'heavy'], exclude, nonce,
                                path_prefix, db_files)
    funcs = '\n'.join([
        'im_black() {', _blackout_test(blackout), '}',
        'im_host_light() {', _indent(host_light, 4), '}',
        'im_host_heavy() {', _indent(host_heavy, 4), '}',
        'im_cont_heavy() {', _indent(cont_heavy, 4), '}'])
    main = _fill(MAIN, {
        'env': env, 'nonce': nonce, 'max_streams': str(max_streams),
        'salt_glob': '?' * 64, 'has_c': '1' if inside else '0',
        'mask': shq(mask.mask_source()), 'rules': shq(mask.rules_text()),
        'cscript': shq(cscript)})
    return '\n'.join(['# infra-map bootstrap: read-only collection, Stream protocol 1.',
                      LIB, funcs, HOST, main])


def header(raw):
    """Reads the first line of a host's raw output: `IM1 gzip|plain [root|sudo|none]`.

    Returns:
        (compressed, privilege): privilege is None when the line does not name it.

    Raises:
        StreamError: The first line is missing or malformed.
    """
    head, newline, _ = raw.partition(b'\n')
    match = HEADER.match(head)
    if not newline or not match:
        raise StreamError('the first line is not IM1 gzip or IM1 plain')
    priv = match[2].decode() if match[2] else None
    return match[1] == b'gzip', priv


def records(raw):
    """Splits a host's raw output into wire records, after its `IM1` first line.

    Args:
        raw: The bytes the bootstrap printed. A cut gzip stream gives the records it holds.

    Returns:
        The records, without their newlines.

    Raises:
        StreamError: The first line is not `IM1 gzip` or `IM1 plain`, with an optional
            privilege word.
    """
    compressed, _ = header(raw)
    body = raw.partition(b'\n')[2]
    if compressed:
        inflate = zlib.decompressobj(31)
        try:
            body = inflate.decompress(body)
        except zlib.error as exc:
            raise StreamError('the gzip stream is corrupt') from exc
    lines = body.split(b'\n')
    if lines and lines[-1] == b'':
        lines.pop()
    return lines


def demux(lines):
    """Rejoins wire records into the lines of each stream tag.

    Args:
        lines: Records `<tag><c>\\t<data>`, with or without a trailing newline.

    Returns:
        A dict from tag (`S0`, `S1` and up) to its lines, in order of first appearance. A
        last line still in pieces when the records end is kept as it is.

    Raises:
        StreamError: A record has no known tag; the message gives its index only.
    """
    out, pending = {}, {}
    for index, line in enumerate(lines):
        if line.endswith(b'\n'):
            line = line[:-1]
        match = RECORD.match(line)
        if not match:
            raise StreamError(f'record {index} has no known tag')
        tag, data = match[1].decode(), line[match.end():]
        out.setdefault(tag, [])
        if match[2] == b'+':
            pending.setdefault(tag, []).append(data)
        else:
            out[tag].append(b''.join(pending.pop(tag, [])) + data)
    for tag, parts in pending.items():
        out[tag].append(b''.join(parts))
    return out
