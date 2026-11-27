"""Shared test helpers for the infra-map scripts."""
import copy
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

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
