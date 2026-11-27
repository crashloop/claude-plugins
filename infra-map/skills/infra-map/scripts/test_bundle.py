"""Tests for the bundle: sections from streams, the gzip file and coverage."""
import gzip
import stat

import pytest

import bundle
import stream
from conftest import run_fake
from test_stream import NONCE, QUICK, SHELLS, build, collect, marker


def _streams():
    """Two hand-made streams: a host with three sections, a container cut mid-section."""
    return {
        'S0': [marker('stream', 'S0', 'host'),
               marker('begin', 't.ok', 'full'), b'one', b'two', b'',
               marker('end', 't.ok', 'ok', '0', '12', '-'),
               marker('begin', 't.bin', 'named'), b'\x00\xff', b'@@IM1 0000 done S0',
               marker('end', 't.bin', 'error', '3', '5', 'cut'),
               marker('begin', 't.root', 'full'), b'',
               marker('end', 't.root', 'skipped', '0', '0', 'priv'),
               marker('done', 'S0')],
        'S1': [marker('stream', 'S1', 'container:c1'),
               marker('begin', 't.ok', 'full'), b'partial'],
    }


def test_parse_streams_reads_sections():
    got = bundle.parse_streams(_streams(), NONCE)
    assert [(s.target, s.probe, s.mask, s.status, s.reason, s.rc, s.ms, s.text) for s in got] == [
        ('host', 't.ok', 'full', 'ok', '-', 0, 12, b'one\ntwo\n'),
        ('host', 't.bin', 'named', 'error', 'cut', 3, 5, b'\x00\xff\n@@IM1 0000 done S0'),
        ('host', 't.root', 'full', 'skipped', 'priv', 0, 0, b''),
        ('container:c1', 't.ok', 'full', 'error', '-', None, None, b'partial'),
    ]


def test_markers_of_another_nonce_are_data():
    got = bundle.parse_streams(_streams(), 'f' * 16)
    assert got == []


def test_a_new_begin_closes_an_unterminated_section():
    streams = {'S0': [marker('stream', 'S0', 'host'), marker('begin', 't.a', 'full'), b'x',
                      marker('begin', 't.b', 'full'), b'',
                      marker('end', 't.b', 'ok', '0', '1', '-'), marker('done', 'S0')]}
    got = bundle.parse_streams(streams, NONCE)
    assert [(s.probe, s.status, s.text) for s in got] == [('t.a', 'error', b'x'),
                                                          ('t.b', 'ok', b'')]


def test_bundle_round_trip(tmp_path):
    path = tmp_path / 'web.txt.gz'
    bundle.write_bundle(path, _streams(), NONCE)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    text = gzip.decompress(path.read_bytes())
    assert text.startswith(f'IM1 {NONCE}\n'.encode())
    assert b'S0.\t' not in text and b'\tone' not in text
    assert bundle.read_bundle(path) == bundle.parse_streams(_streams(), NONCE)


@pytest.mark.parametrize('shell', SHELLS)
def test_bundle_round_trip_of_a_real_run(shell, tmp_path):
    _, streams, _ = collect(QUICK, shell=shell, containers=['c1'])
    path = tmp_path / 'web.txt.gz'
    bundle.write_bundle(path, streams, NONCE)
    want = bundle.parse_streams(streams, NONCE)
    assert len(want) == 9
    assert bundle.read_bundle(path) == want


@pytest.mark.parametrize('shell', SHELLS)
def test_coverage_counts(shell):
    boot = build(QUICK, nonce=NONCE)
    raw, _ = run_fake(boot, shell=shell, priv='none', containers=['c1', 'c2'],
                      no_shell=['c2'])
    sections = bundle.parse_streams(stream.demux(stream.records(raw)), NONCE)
    host = sorted(p.id for p in QUICK if p.scope != 'container')
    inside = sorted(p.id for p in QUICK if p.scope != 'host')
    cov = bundle.coverage(sections, {'host': host, 'container:c1': inside,
                                     'container:c2': inside})
    assert cov['summary'] == {'ok': 5, 'skipped': 1, 'missing': 1, 'timeout': 1, 'error': 3}
    big = cov['targets']['host']['t.big']
    assert big == {'status': 'ok', 'reason': 'cut', 'rc': 0, 'ms': big['ms'], 'bytes': 65536}
    assert cov['targets']['host']['t.root']['reason'] == 'priv'
    assert cov['targets']['container:c2']['t.ok'] == {
        'status': 'error', 'reason': '-', 'rc': None, 'ms': None, 'bytes': 0}


def test_read_run_reads_each_host_bundle(tmp_path):
    (tmp_path / 'bundle').mkdir()
    bundle.write_bundle(tmp_path / 'bundle' / 'web.txt.gz', _streams(), NONCE)
    bundle.write_bundle(tmp_path / 'bundle' / 'db.txt.gz', {'S0': _streams()['S0']}, NONCE)
    got = bundle.read_run(tmp_path)
    assert sorted(got) == ['db', 'web']
    assert got['web'] == bundle.parse_streams(_streams(), NONCE)
    assert [s.probe for s in got['db']] == ['t.ok', 't.bin', 't.root']


def test_read_run_refuses_quarantined(tmp_path):
    (tmp_path / 'bundle').mkdir()
    bundle.write_bundle(tmp_path / 'bundle' / 'web.txt.gz', _streams(), NONCE)
    (tmp_path / 'QUARANTINED').write_text('web: t.ok host line 1 mask\n', encoding='utf-8')
    with pytest.raises(bundle.Quarantined):
        bundle.read_run(tmp_path)
    assert sorted(bundle.read_run(tmp_path, allow_quarantined=True)) == ['web']


def test_coverage_keeps_sections_it_did_not_expect():
    sections = bundle.parse_streams(_streams(), NONCE)
    cov = bundle.coverage(sections, {'host': ['t.ok']})
    assert sorted(cov['targets']['host']) == ['t.bin', 't.ok', 't.root']
    assert cov['summary'] == {'ok': 1, 'skipped': 1, 'missing': 0, 'timeout': 0, 'error': 2}
