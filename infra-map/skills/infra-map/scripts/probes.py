"""Probe files (`<pack>/<name>.sh`): header parser, registry and selection.

A probe file starts with `# key: value` header lines ended by a blank line; the rest is a
POSIX `sh` body. Every loaded body must pass the read-only lint of `probelint.py`.
"""
import dataclasses
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

import probelint

HERE = Path(__file__).parent
DEFAULT_ALLOWED = HERE / 'probes' / 'allowed.txt'
DEFAULT_SIDECARS = HERE / 'probes' / 'sidecars.sha256'
HASH_LINE = re.compile(r'^([0-9a-f]{64}) [ *](\S.*)\Z')
PART = r'[a-z0-9_]+'
ID = re.compile(rf'^{PART}\.{PART}\Z')
HEADER = re.compile(r'^# ([a-z_]+): ?(.*)\Z')
COMMAND = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.+-]*\Z')
ALLOWED_WORD = re.compile(r'^[A-Za-z0-9_.:\[+-]+\Z')
SIDECAR = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.-]*\Z')
CHOICES = {'scope': ('host', 'container', 'both'), 'root': ('yes', 'prefer', 'no'),
           'cost': ('light', 'heavy'), 'mask': ('full', 'named'), 'whole': ('yes', 'no')}
KEYS = ('id', 'about', 'scope', 'root', 'cost', 'timeout', 'mask', 'needs', 'limit',
        'sidecar', 'whole')
MAX_TIMEOUT = {'light': 30, 'heavy': 900}
DEFAULT_TIMEOUT = {'light': 10, 'heavy': 300}
DEFAULT_LIMIT = {'light': 256, 'heavy': 65536}
MAX_LIMIT = 1048576
WHOLE_MAX_LIMIT = 65536  # KB: a whole probe prints files in full, so its cap stays modest


class ProbeError(Exception):
    """Probes failed to load; `errors` holds one `path: message` per problem."""

    def __init__(self, errors):
        super().__init__('; '.join(errors))
        self.errors = list(errors)


@dataclass(frozen=True)
class Probe:
    """One probe: header values, the body text and the file it came from.

    `limit` is the output cap in KB; `sidecar` is an absolute Path or None. `sidecar_data`
    holds the sidecar bytes exactly as `load_probes` hashed them, so the bootstrap embeds
    what was checked. `whole` is true when the probe prints whole files, logs included,
    bounded only by its stated `limit` and `timeout`.
    """
    id: str
    about: str
    scope: str
    root: str
    cost: str
    timeout: int
    mask: str
    needs: tuple
    limit: int
    sidecar: Path | None
    body: str
    path: Path
    sidecar_data: bytes | None = None
    whole: bool = False


def read_allowed(path):
    """Reads an allowed-commands file: one command per line, optional `# reason`.

    Args:
        path: Path of `allowed.txt`.

    Returns:
        The set of allowed command words.

    Raises:
        ProbeError: A line holds more than one word or an unexpected character.
    """
    words, errors = set(), []
    for num, line in enumerate(Path(path).read_text(encoding='utf-8').splitlines(), 1):
        word = line.split('#', 1)[0].strip()
        if not word:
            continue
        if not ALLOWED_WORD.match(word):
            errors.append(f'{path}: line {num}: expected one command and an optional # reason')
        else:
            words.add(word)
    if errors:
        raise ProbeError(errors)
    return words


def read_sidecars(path):
    """Reads a `sidecars.sha256` file (`sha256sum` format, `#` comments allowed).

    Args:
        path: The file; each listed path is relative to the folder holding it.

    Returns:
        A dict from each sidecar's resolved path to its SHA-256 hex digest.

    Raises:
        ProbeError: A line is not `<64 hex digits>  <path>`.
    """
    path = Path(path)
    hashes, errors = {}, []
    for num, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        match = HASH_LINE.match(line)
        if not match:
            errors.append(f'{path}: line {num}: expected "<sha256>  <path>"')
        else:
            hashes[(path.parent / match[2]).resolve()] = match[1]
    if errors:
        raise ProbeError(errors)
    return hashes


def sidecar_error(sidecar, hashes, data=None):
    """The problem with a sidecar's listed hash, or None when it matches.

    `data` is the sidecar's bytes when the caller has read them; else they are read here.
    """
    want = hashes.get(sidecar.resolve())
    if want is None:
        return f'{sidecar}: sidecar is not listed in sidecars.sha256'
    if data is None:
        data = sidecar.read_bytes()
    if hashlib.sha256(data).hexdigest() != want:
        return f'{sidecar}: sidecar differs from its listed SHA-256'
    return None


def _number(text, low, high):
    return int(text) if re.match(r'^[0-9]{1,7}\Z', text) and low <= int(text) <= high else None


def _values(raw, path, errors):
    """Checks raw header values and fills defaults; returns the Probe fields or None."""
    def bad(key, msg):
        errors.append(f'{path}: {key}: {msg}')

    want = f'{path.parent.name}.{path.stem}'
    if not ID.match(want):
        bad('id', 'the path must be <pack>/<name>.sh with [a-z0-9_] names')
    elif 'id' not in raw:
        bad('id', 'required')
    elif not ID.match(raw['id']) or raw['id'] != want:
        bad('id', f'expected "{want}"')
    about = raw.get('about', '')
    if 'about' not in raw or not about.strip():
        bad('about', 'required')
    elif len(about) > 90:
        bad('about', 'at most 90 characters')
    if 'scope' not in raw:
        bad('scope', 'required')
    for key, options in CHOICES.items():
        if key in raw and raw[key] not in options:
            bad(key, 'expected ' + ', '.join(options))
    cost = raw.get('cost', 'light') if raw.get('cost') in CHOICES['cost'] else 'light'
    timeout = DEFAULT_TIMEOUT[cost]
    if 'timeout' in raw:
        timeout = _number(raw['timeout'], 1, MAX_TIMEOUT[cost])
        if timeout is None:
            bad('timeout', f'expected 1 to {MAX_TIMEOUT[cost]} seconds for a {cost} probe')
    limit = DEFAULT_LIMIT[cost]
    if 'limit' in raw:
        limit = _number(raw['limit'], 1, MAX_LIMIT)
        if limit is None:
            bad('limit', f'expected 1 to {MAX_LIMIT} KB')
    needs = tuple(raw.get('needs', '').split())
    if any(not COMMAND.match(n) for n in needs):
        bad('needs', 'expected command names separated by spaces')
    sidecar = None
    if 'sidecar' in raw:
        name = raw['sidecar']
        if not SIDECAR.match(name):
            bad('sidecar', 'expected a file name in the probe folder')
        elif (path.parent / name).is_symlink():
            bad('sidecar', f'"{name}" must be a file, not a symbolic link')
        elif not (path.parent / name).is_file():
            bad('sidecar', f'missing file "{name}"')
        else:
            sidecar = path.parent / name
    whole = raw.get('whole') == 'yes'
    if whole and 'limit' not in raw:
        bad('whole', 'needs a stated limit')
    elif whole and raw.get('mask', 'full') != 'full':
        bad('whole', 'needs mask full')
    elif whole and limit is not None and limit > WHOLE_MAX_LIMIT:
        bad('whole', f'limit at most {WHOLE_MAX_LIMIT} KB')
    return dict(id=raw.get('id'), about=about, scope=raw.get('scope'),
                root=raw.get('root', 'no'), cost=cost, timeout=timeout,
                mask=raw.get('mask', 'full'), needs=needs, limit=limit, sidecar=sidecar,
                whole=whole)


def parse_probe(path):
    """Reads one probe file and validates its header.

    Args:
        path: Path of `<pack>/<name>.sh`.

    Returns:
        A tuple (probe, body_offset): the Probe, and the file line just before the body.

    Raises:
        ProbeError: The file is unreadable or its header is invalid.
    """
    path = Path(path)
    try:
        lines = path.read_text(encoding='utf-8').split('\n')
    except (OSError, UnicodeDecodeError) as exc:
        raise ProbeError([f'{path}: {exc}']) from exc
    raw, errors = {}, []
    for num, line in enumerate(lines, 1):
        if line == '':
            break
        match = HEADER.match(line)
        if not match:
            errors.append(f'{path}: line {num}: expected "# key: value"')
        elif match[1] not in KEYS:
            errors.append(f'{path}: {match[1]}: unknown key')
        elif match[1] in raw:
            errors.append(f'{path}: {match[1]}: duplicate key')
        else:
            raw[match[1]] = match[2].strip()
    else:
        raise ProbeError(errors + [f'{path}: no body'])
    offset = num
    body = '\n'.join(lines[offset:])
    if not body.strip():
        errors.append(f'{path}: no body')
    fields = _values(raw, path, errors)
    if errors:
        raise ProbeError(errors)
    return Probe(**fields, body=body, path=path), offset


def _load(paths, allowed, sidecars):
    found, errors, seen = [], [], {}
    for path in paths:
        try:
            item, offset = parse_probe(path)
        except ProbeError as exc:
            errors.extend(exc.errors)
            continue
        if item.id in seen:
            errors.append(f'{path}: duplicate id "{item.id}"')
            continue
        seen[item.id] = path
        lint = probelint.check(item.body, allowed, cost=item.cost, limit=item.limit,
                               sidecar=item.sidecar is not None, whole=item.whole)
        errors.extend(f'{path}: line {line + offset}: {msg}' for line, msg in lint)
        if item.sidecar is not None:
            # One read: these bytes are hashed here and embedded by the bootstrap.
            data = item.sidecar.read_bytes()
            problem = sidecar_error(item.sidecar, sidecars, data)
            if problem:
                errors.append(problem)
            item = dataclasses.replace(item, sidecar_data=data)
        found.append(item)
    if errors:
        raise ProbeError(errors)
    return sorted(found, key=lambda p: p.id)


def probe_files(folder):
    """Lists the probe files of a probe folder (`<pack>/<name>.sh`), sorted."""
    return sorted(p for p in Path(folder).glob('*/*.sh') if p.is_file())


def load_probes(folders, allowed=None, sidecars=None):
    """Loads and lints every probe under the given folders.

    Args:
        folders: Probe folders, each holding `<pack>/<name>.sh` files.
        allowed: Allowed command words; None reads the shipped `probes/allowed.txt`.
            A folder's own `allowed.txt` is never used here.
        sidecars: Listed sidecar hashes (see `read_sidecars`); None reads the shipped
            `probes/sidecars.sha256`. A sidecar must be listed with its exact hash.

    Returns:
        The probes, sorted by id.

    Raises:
        ProbeError: A bad header, a duplicate id, an id that does not match its path, a
            missing sidecar, or a body that fails the lint; all problems are listed.
    """
    if allowed is None:
        allowed = read_allowed(DEFAULT_ALLOWED)
    if sidecars is None:
        sidecars = read_sidecars(DEFAULT_SIDECARS)
    return _load([p for folder in folders for p in probe_files(folder)], allowed, sidecars)


def load_files(paths, allowed, sidecars):
    """Loads and lints the given probe files; see `load_probes`."""
    return _load([Path(p) for p in paths], allowed, sidecars)


def select(probes, *, profile, only):
    """Picks the probes a run executes.

    Args:
        probes: Loaded probes.
        profile: `quick` keeps light probes, `deep` keeps all.
        only: A probe id to keep alone, or None. It must be in the profile.

    Returns:
        The selected probes, in input order.

    Raises:
        ValueError: The profile is unknown.
        ProbeError: `only` names no probe of the profile.
    """
    if profile not in ('quick', 'deep'):
        raise ValueError(f'unknown profile {profile!r}')
    kept = [p for p in probes if profile == 'deep' or p.cost == 'light']
    if only is None:
        return kept
    picked = [p for p in kept if p.id == only]
    if not picked:
        raise ProbeError([f'only: no probe "{only}" in the {profile} profile'])
    return picked
