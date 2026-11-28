"""Shared test helpers for the infra-map scripts."""
import copy
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

import bundle

HERE = Path(__file__).parent
DEMO = HERE / 'fixtures' / 'demo' / 'map.json'
FAKEBIN = HERE / 'fixtures' / 'faketarget' / 'bin'
_SANDBOXES = []


@pytest.fixture(autouse=True)
def _remove_sandboxes():
    yield
    while _SANDBOXES:
        shutil.rmtree(_SANDBOXES.pop(), ignore_errors=True)


def fake_env(sandbox, *, priv='root', containers=(), no_shell=(), docker=True, stopped=()):
    """The environment of a fake target run: fake commands first, sandbox HOME and TMPDIR."""
    return {'PATH': f'{FAKEBIN}:/usr/bin:/bin', 'HOME': str(sandbox / 'home'),
            'TMPDIR': str(sandbox / 'tmp'), 'LANG': 'C', 'FAKE_PRIV': priv,
            'FAKE_CONTAINERS': ' '.join(containers), 'FAKE_NO_SHELL': ' '.join(no_shell),
            'FAKE_STOPPED': ' '.join(stopped), 'FAKE_DOCKER': '1' if docker else '0'}


def check_fake_path(bootstrap):
    """Refuses a bootstrap not built with the fake folder first on PATH.

    Without it the real `id`, `sudo` and `docker` of this workstation would run.
    """
    if f'PATH="{FAKEBIN}:' not in bootstrap:
        raise AssertionError('build the bootstrap with path_prefix=str(FAKEBIN)')


def new_sandbox():
    """An empty folder holding empty `home` and `tmp`, removed after the test."""
    sandbox = Path(tempfile.mkdtemp(prefix='im-fake-'))
    _SANDBOXES.append(sandbox)
    (sandbox / 'home').mkdir()
    (sandbox / 'tmp').mkdir()
    return sandbox


def run_fake(bootstrap, *, shell='dash', priv='root', containers=(), no_shell=(),
             docker=True, stopped=()):
    """Runs a bootstrap on stdin of `SHELL -s` against the fake target.

    Args:
        bootstrap: The script text.
        shell: The login shell that reads it.
        priv: `root`, `sudo` or `none`, as the fake `id` and `sudo` report it.
        containers: Names the fake `docker ps` lists.
        no_shell: Containers whose `docker exec` of `sh` fails with 126.
        docker: False makes the fake docker act as a missing command.
        stopped: Names a plain `docker ps` also lists (restarting, paused), not running.

    Returns:
        (stdout bytes, sandbox folder). The sandbox holds the run's HOME (`home`, also the
        working folder) and TMPDIR (`tmp`); it is removed after the test.
    """
    check_fake_path(bootstrap)
    sandbox = new_sandbox()
    env = fake_env(sandbox, priv=priv, containers=containers, no_shell=no_shell,
                   docker=docker, stopped=stopped)
    proc = subprocess.run([shell, '-s'], input=bootstrap.encode(), env=env,
                          cwd=sandbox / 'home', capture_output=True, timeout=240,
                          check=False)
    if proc.returncode != 0:
        raise AssertionError(f'bootstrap exited {proc.returncode}: '
                             f'{proc.stderr.decode(errors="replace")[:2000]}')
    return proc.stdout, sandbox


SECTIONS = HERE / 'fixtures' / 'sections'
_RC = {'ok': 0, 'skipped': 0, 'missing': 127, 'timeout': 124, 'error': 1}
NONCE = '0123456789abcdef'
STAMP = '20261127T100000Z'


def section(probe, text, *, target='host', status='ok', reason='-'):
    """A made-up section of one probe on one target.

    Args:
        probe: The probe id (`pack.name`).
        text: The probe's output; a str is encoded as utf-8.
        target: `host` or `container:<name>`.
        status: The end marker status; rc follows it (ok 0, timeout 124, missing 127).
        reason: The end marker reason (`-`, `priv`, `blackout`, `cut`).

    Returns:
        The `bundle.Section`.
    """
    data = text.encode('utf-8') if isinstance(text, str) else bytes(text)
    return bundle.Section(probe, target, 'full', status, reason, _RC[status], 0, data)


def fixture_text(name):
    """The text of `fixtures/sections/<name>.txt`."""
    return (SECTIONS / f'{name}.txt').read_text(encoding='utf-8')


def parse_sections(sections, *, host='web', identity=None):
    """Runs the registered parsers over in-memory sections of one host, strict.

    Args:
        sections: The host's sections, in any order (the driver orders them).
        host: The host id.
        identity: Name of a `base.identity` fixture parsed first on the host target, to
            set the clock.

    Returns:
        The `facts.FactSet`.
    """
    import facts
    sections = list(sections)
    if identity is not None:
        sections.insert(0, section('base.identity', fixture_text(identity)))
    return facts.parse_host(host, sections, strict=True)


def _streams(sections):
    """Stream lines of sections, one stream per target, in order of first appearance."""
    tags, streams = {}, {}
    for sec in sections:
        tag = tags.setdefault(sec.target, f'S{len(tags)}')
        lines = streams.setdefault(tag, [f'@@IM1 {NONCE} stream {tag} {sec.target}'.encode()])
        lines.append(f'@@IM1 {NONCE} begin {sec.probe} {sec.mask}'.encode())
        lines.extend(sec.text.split(b'\n') if sec.text else [])
        if sec.rc is not None:
            lines.append(f'@@IM1 {NONCE} end {sec.probe} {sec.status} {sec.rc} {sec.ms} '
                         f'{sec.reason}'.encode())
    for tag, lines in streams.items():
        lines.append(f'@@IM1 {NONCE} done {tag}'.encode())
    return streams


def make_run(tmp, sections, *, outside=None, supplied=(), target=None, expected=None,
             quarantined=False):
    """Writes a made-up target folder with one run, `tmp/runs/<STAMP>`.

    Args:
        tmp: The target folder; `target.json` is written there.
        sections: A list of sections of host `web`, or a dict from host id to sections. A
            section with rc None gets no end marker (a cut stream).
        outside: The `net/outside.json` document, or None for none.
        supplied: `target.json` supplied entries; a `content` key (bytes) is written to
            the entry's `file` and hashed into `run.json`.
        target: The `target.json` document; None lists each host of `sections` with ssh.
        expected: `{host: {target: [probe id]}}` added to `coverage.json` (missing sections
            become `error`); a host here and not in `sections` was not reached.
        quarantined: Write a `QUARANTINED` marker.

    Returns:
        The run folder.
    """
    tmp = Path(tmp)
    tmp.mkdir(parents=True, exist_ok=True)
    by_host = sections if isinstance(sections, dict) else {'web': list(sections)}
    expected = expected or {}
    items = [dict(item) for item in supplied]
    contents = {item['id']: item.pop('content') for item in items if 'content' in item}
    doc = copy.deepcopy(target) if target is not None else {
        'schema': 1, 'id': 'demo',
        'hosts': [{'id': h, 'ssh': h} for h in sorted(set(by_host) | set(expected))]}
    if items:
        doc['supplied'] = items
    (tmp / 'target.json').write_text(json.dumps(doc, indent=2), encoding='utf-8')
    run_supplied = []
    for item in items:
        if item['id'] in contents:
            data = contents[item['id']]
            path = tmp / item['file']
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            run_supplied.append({'id': item['id'], 'bytes': len(data),
                                 'sha256': hashlib.sha256(data).hexdigest()})
    run = tmp / 'runs' / STAMP
    (run / 'bundle').mkdir(parents=True)
    (run / 'net').mkdir()
    cover = {}
    for host, secs in by_host.items():
        bundle.write_bundle(run / 'bundle' / f'{host}.txt.gz', _streams(secs), NONCE)
        cover[host] = bundle.coverage(secs, expected.get(host, {}))['targets']
    for host, probes_ in expected.items():
        cover.setdefault(host, bundle.coverage([], probes_)['targets'])
    (run / 'coverage.json').write_text(json.dumps({'hosts': cover}), encoding='utf-8')
    hosts = [{'id': h['id'], 'reachable': h['id'] in by_host, 'elapsed_s': 1.0,
              'privilege': 'root' if h['id'] in by_host else None,
              'gzip': True if h['id'] in by_host else None}
             for h in doc['hosts'] if 'ssh' in h or 'local' in h]
    meta = {'schema': 1, 'stamp': STAMP, 'target': doc['id'], 'profile': 'quick',
            'only': None, 'hosts': hosts, 'elapsed_s': 2.0, 'rules': None, 'scanner': None,
            'supplied': run_supplied, 'quarantined': quarantined,
            'quarantine_reason': 'hits' if quarantined else None}
    (run / 'run.json').write_text(json.dumps(meta, indent=2), encoding='utf-8')
    if outside is not None:
        (run / 'net' / 'outside.json').write_text(json.dumps(outside), encoding='utf-8')
    if quarantined:
        (run / 'QUARANTINED').write_text('web: t.x host line 1 rule\n', encoding='utf-8')
    return run


def load_demo():
    return copy.deepcopy(json.loads(DEMO.read_text(encoding='utf-8')))


def tab_with(doc, section_type):
    for tab in doc['tabs']:
        if any(s['type'] == section_type for s in tab['sections']):
            return tab
    raise AssertionError(section_type)


def explorer(doc):
    for tab in doc['tabs']:
        for sec in tab['sections']:
            if sec['type'] == 'explorer':
                return sec
    raise AssertionError('no explorer')
