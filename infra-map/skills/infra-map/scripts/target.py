"""Target file (`target.json`, schema 1) loader, validator and run folder.

CLI: `python3 -I target.py init FOLDER --id ID [--ssh ALIAS]` and `target.py check FILE`.
"""
import argparse
import ipaddress
import json
import math
import os
import re
import sys
from datetime import timezone
from pathlib import Path

SLUG = re.compile(r'^[a-z0-9][a-z0-9-]*\Z')
HOSTNAME = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
                      r'(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z')
ALIAS = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.@:-]*\Z')
BLACKOUT = re.compile(r'^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d\Z')
GITIGNORE_LINES = ('runs/', 'map-private.js', 'map-artifact.html', '*.quarantined')
TOP_KEYS = ('schema', 'id', 'hosts', 'domains', 'profile', 'exclude', 'heavy_blackout',
            'outside', 'lookups', 'supplied', 'packs', 'db_credentials')
# `db_credentials`: files the db sidecar reads for an engine, by parser name (probes/svc/db.pl).
DB_ENGINES = ('mysql', 'postgres', 'redis', 'rabbitmq')
DB_FORMATS = ('app-env', 'wp-config', 'drupal', 'joomla', 'phpmyadmin', 'php-config', 'compose',
              'rabbitmq-conf', 'my-cnf', 'symfony')
HOST_KEYS = ('id', 'ssh', 'local', 'names', 'addresses')
LOOKUP_FLAGS = ('osv', 'crtsh', 'whois', 'endoflife')


class TargetError(Exception):
    """A target file failed validation; `errors` holds one `path: message` per problem."""

    def __init__(self, errors):
        super().__init__('; '.join(errors))
        self.errors = list(errors)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _is_num(v):
    return _is_int(v) or (isinstance(v, float) and math.isfinite(v))


def _is_ip(v):
    try:
        ipaddress.ip_address(v)
    except (ValueError, TypeError):
        return False
    return isinstance(v, str)


# A normalised absolute path: no empty, `.` or `..` segment, no shell, glob or control
# character. The bootstrap embeds these in `$IM_PRUNE` and `$IM_EXCLUDE` (no `|` either).
EXCLUDE = re.compile(r'^(/[^/\s\x00-\x1f\x7f\'"$*?\[\]\\`|]+)+\Z')


def is_exclude(v):
    """True when `v` is a valid `exclude` entry: see `EXCLUDE`."""
    return (isinstance(v, str) and EXCLUDE.match(v) is not None
            and not any(part in ('.', '..') for part in v.split('/')))


def _check_list(value, path, check, errors, want):
    if not isinstance(value, list):
        errors.append(f'{path}: expected a list')
        return
    for i, item in enumerate(value):
        if not check(item):
            errors.append(f'{path}[{i}]: expected {want}')


def _unknown(obj, allowed, path, errors):
    for key in obj:
        if key not in allowed:
            errors.append(f'{path + "." if path else ""}{key}: unknown key')


def _host(host, path, seen, errors):
    if not isinstance(host, dict):
        errors.append(f'{path}: expected an object')
        return
    _unknown(host, HOST_KEYS, path, errors)
    hid = host.get('id')
    if not isinstance(hid, str) or not SLUG.match(hid):
        errors.append(f'{path}.id: expected a slug')
    elif hid in seen:
        errors.append(f'{path}.id: duplicate host id "{hid}"')
    else:
        seen.add(hid)
    if 'ssh' in host and 'local' in host:
        errors.append(f'{path}: ssh and local are mutually exclusive')
    if 'ssh' in host and not (isinstance(host['ssh'], str) and ALIAS.match(host['ssh'])):
        errors.append(f'{path}.ssh: expected an ssh alias')
    if 'local' in host and host['local'] is not True:
        errors.append(f'{path}.local: expected true')
    if 'names' in host:
        _check_list(host['names'], f'{path}.names',
                    lambda v: isinstance(v, str) and HOSTNAME.match(v), errors, 'a hostname')
    if 'addresses' in host:
        _check_list(host['addresses'], f'{path}.addresses', _is_ip, errors, 'an ip address')


def _outside(out, errors):
    if not isinstance(out, dict):
        errors.append('outside: expected an object')
        return
    _unknown(out, ('resolver', 'ports'), 'outside', errors)
    if 'resolver' in out and not _is_ip(out['resolver']):
        errors.append('outside.resolver: expected an ip address')
    if 'ports' in out:
        _check_list(out['ports'], 'outside.ports',
                    lambda v: _is_int(v) and 1 <= v <= 65535, errors, 'a port, 1 to 65535')


def _lookups(look, errors):
    if not isinstance(look, dict):
        errors.append('lookups: expected an object')
        return
    _unknown(look, LOOKUP_FLAGS + ('geoip_db',), 'lookups', errors)
    for key in LOOKUP_FLAGS:
        if key in look and not isinstance(look[key], bool):
            errors.append(f'lookups.{key}: expected a boolean')
    db = look.get('geoip_db')
    if 'geoip_db' in look and not (isinstance(db, str) and os.path.isabs(db)
                                   and os.path.isfile(db)):
        errors.append('lookups.geoip_db: expected an absolute path to a regular file')


def _supplied(items, errors):
    if not isinstance(items, list):
        errors.append('supplied: expected a list')
        return
    seen = set()
    for i, item in enumerate(items):
        path = f'supplied[{i}]'
        if not isinstance(item, dict):
            errors.append(f'{path}: expected an object')
            continue
        _unknown(item, ('id', 'file', 'statement', 'note'), path, errors)
        sid = item.get('id')
        if not isinstance(sid, str) or not SLUG.match(sid):
            errors.append(f'{path}.id: expected a slug')
        elif sid in seen:
            errors.append(f'{path}.id: duplicate id "{sid}"')
        else:
            seen.add(sid)
        for key in ('file', 'statement', 'note'):
            if key in item and not (isinstance(item[key], str) and item[key]):
                errors.append(f'{path}.{key}: expected a non-empty string')


def _db_credentials(items, errors):
    if not isinstance(items, list):
        errors.append('db_credentials: expected a list')
        return
    for i, item in enumerate(items):
        path = f'db_credentials[{i}]'
        if not isinstance(item, dict):
            errors.append(f'{path}: expected an object')
            continue
        _unknown(item, ('engine', 'file', 'format'), path, errors)
        if item.get('engine') not in DB_ENGINES:
            errors.append(f'{path}.engine: expected one of ' + ', '.join(DB_ENGINES))
        if not is_exclude(item.get('file')):
            errors.append(f'{path}.file: expected a normalised absolute path with no shell or '
                          'glob character')
        if item.get('format') not in DB_FORMATS:
            errors.append(f'{path}.format: expected one of ' + ', '.join(DB_FORMATS))


def db_files_text(items):
    """The sidecar's FILES argument: one `engine<TAB>format<TAB>file` line per entry.

    Args:
        items: A validated `db_credentials` list.
    """
    return '\n'.join(f'{i["engine"]}\t{i["format"]}\t{i["file"]}' for i in items)


def validate(doc):
    """Checks a parsed target file.

    Args:
        doc: The parsed JSON value.

    Returns:
        One `path: message` line per problem; empty when the document is valid.
    """
    if not isinstance(doc, dict):
        return ['(root): expected an object']
    errors = []
    _unknown(doc, TOP_KEYS, '', errors)
    if not (_is_int(doc.get('schema')) and doc['schema'] == 1):
        errors.append('schema: expected the integer 1')
    if not isinstance(doc.get('id'), str) or not SLUG.match(doc['id']):
        errors.append('id: expected a slug')
    hosts = doc.get('hosts')
    if not isinstance(hosts, list) or not hosts:
        errors.append('hosts: expected a non-empty list')
    else:
        seen = set()
        for i, host in enumerate(hosts):
            _host(host, f'hosts[{i}]', seen, errors)
    if 'domains' in doc:
        _check_list(doc['domains'], 'domains',
                    lambda v: isinstance(v, str) and HOSTNAME.match(v), errors, 'a domain')
    if 'profile' in doc and doc['profile'] not in ('quick', 'deep'):
        errors.append('profile: expected "quick" or "deep"')
    if 'exclude' in doc:
        _check_list(doc['exclude'], 'exclude', is_exclude, errors,
                    'a normalised absolute path with no shell or glob character')
    if 'heavy_blackout' in doc:
        _check_list(doc['heavy_blackout'], 'heavy_blackout',
                    lambda v: isinstance(v, str) and BLACKOUT.match(v), errors,
                    '"HH:MM-HH:MM"')
    if 'outside' in doc:
        _outside(doc['outside'], errors)
    if 'lookups' in doc:
        _lookups(doc['lookups'], errors)
    if 'supplied' in doc:
        _supplied(doc['supplied'], errors)
    if 'db_credentials' in doc:
        _db_credentials(doc['db_credentials'], errors)
    if 'packs' in doc:
        _check_list(doc['packs'], 'packs', lambda v: isinstance(v, str) and v, errors,
                    'a path')
    return errors


def _reject_constant(name):
    raise ValueError(f'non-finite number {name}')


def _unique_keys(pairs):
    doc = {}
    for key, value in pairs:
        if key in doc:
            raise ValueError(f'duplicate key "{key}"')
        doc[key] = value
    return doc


def load_target(path):
    """Reads and validates a target file.

    Args:
        path: Path of `target.json`.

    Returns:
        The parsed document.

    Raises:
        TargetError: The file is unreadable, not JSON, or invalid.
    """
    try:
        text = Path(path).read_text(encoding='utf-8')
        doc = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_unique_keys)
    except (OSError, ValueError) as exc:
        raise TargetError([f'(file): {exc}']) from exc
    errors = validate(doc)
    if errors:
        raise TargetError(errors)
    return doc


def _ensure_ignored(folder, lines):
    path = folder / '.gitignore'
    text = path.read_text(encoding='utf-8') if path.exists() else ''
    have = set(text.splitlines())
    missing = [line for line in lines if line not in have]
    if not missing:
        return
    if text and not text.endswith('\n'):
        text += '\n'
    path.write_text(text + ''.join(line + '\n' for line in missing), encoding='utf-8')


def init_target(folder, target_id, ssh):
    """Writes a minimal `target.json` and a `.gitignore`.

    Args:
        folder: Target folder, created when missing.
        target_id: Slug naming the target; also the id of its one host.
        ssh: SSH alias of the host, or None for a host probed from outside only.

    Returns:
        Path of the new `target.json`.

    Raises:
        ValueError: The id or alias is invalid.
        FileExistsError: `target.json` already exists; it is never overwritten.
    """
    host = {'id': target_id}
    if ssh is not None:
        host['ssh'] = ssh
    doc = {'schema': 1, 'id': target_id, 'hosts': [host]}
    errors = validate(doc)
    if errors:
        raise ValueError('; '.join(errors))
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / 'target.json'
    with open(path, 'x', encoding='utf-8') as out:
        out.write(json.dumps(doc, indent=2) + '\n')
    _ensure_ignored(folder, GITIGNORE_LINES)
    return path


def new_run(folder, now):
    """Creates `runs/<stamp>/bundle` and `net`, all mode 0700.

    Args:
        folder: Target folder.
        now: Timezone-aware time; the stamp is its UTC form.

    Returns:
        The run folder.

    Raises:
        ValueError: `now` is naive.
        FileExistsError: A run with the same stamp exists (same second).
    """
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError('now must be timezone-aware')
    stamp = now.astimezone(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    folder = Path(folder)
    _ensure_ignored(folder, ('runs/',))
    runs = folder / 'runs'
    runs.mkdir(mode=0o700, exist_ok=True)
    run = runs / stamp
    run.mkdir(mode=0o700)
    for path in (run, run / 'bundle', run / 'net'):
        path.mkdir(mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)  # mkdir mode is masked by umask
    return run


def main(argv=None):
    """Command line entry point; returns the exit status."""
    parser = argparse.ArgumentParser(prog='target.py')
    sub = parser.add_subparsers(dest='cmd', required=True)
    init = sub.add_parser('init')
    init.add_argument('folder')
    init.add_argument('--id', required=True)
    init.add_argument('--ssh')
    check = sub.add_parser('check')
    check.add_argument('file')
    args = parser.parse_args(argv)
    try:
        if args.cmd == 'init':
            print(init_target(Path(args.folder), args.id, args.ssh))
        else:
            load_target(Path(args.file))
    except TargetError as exc:
        print('\n'.join(exc.errors))
        return 1
    except (ValueError, FileExistsError) as exc:
        print(f'error: {exc}')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
