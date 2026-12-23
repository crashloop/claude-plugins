"""Tests for the package parsers: installed packages and the apt history."""
import pytest

import facts
from conftest import fixture_text, parse_sections, section


def _facts(probe, name=None, **kw):
    return parse_sections([section(probe, fixture_text(name or probe), **kw)])


def test_dpkg_packages():
    fs = _facts('base.packages')
    pkgs = dict(fs.of_type('package'))
    assert pkgs['package:web/libssl3:amd64']['data'] == {
        'version': '3.0.11-1~deb12u2', 'source': 'openssl',
        'source_version': '3.0.11-1~deb12u2', 'status': 'ii', 'manager': 'dpkg'}
    assert pkgs['package:web/libssl3:amd64']['src'] == {
        'host': 'web', 'target': 'host', 'probes': ['base.packages']}
    foo = pkgs['package:web/libfoo1:amd64']['data']
    assert (foo['version'], foo['source'], foo['source_version']) == ('1.2-3+b1', 'foo', '1.2-3')
    assert pkgs['package:web/oldtool']['data']['status'] == 'rc'
    assert len(pkgs) == 5


def test_apk_packages():
    fs = _facts('base.packages', 'base.packages.apk', target='container:app')
    pkgs = dict(fs.of_type('package'))
    assert pkgs['package:web/app/libcrypto3']['data'] == {
        'version': '3.1.4-r5', 'source': 'openssl', 'source_version': '3.1.4-r5',
        'status': 'ii', 'manager': 'apk'}
    assert sorted(pkgs) == ['package:web/app/busybox', 'package:web/app/libcrypto3',
                            'package:web/app/musl']


def test_package_row_without_five_fields_is_an_error():
    with pytest.raises(facts.ParseError) as err:
        parse_sections([section('base.packages', '## dpkg\nadduser\t3.134\n')])
    assert err.value.line == 2


def test_masked_package_row_is_skipped_with_a_note():
    fs = _facts('base.packages', 'base.packages.masked')
    assert sorted(fid for fid, _ in fs.of_type('package')) == [
        'package:web/adduser', 'package:web/nginx-core']
    notes = fs.get('coverage:web/base.packages')['data']['notes']
    assert notes == ['dpkg: masked rows skipped: 1']


def test_pkg_history_counts_actions_per_event():
    fs = _facts('base.pkg_history')
    data = fs.get('pkg_history:web')['data']
    assert data['files'] == ['/var/log/apt/history.log.1.gz', '/var/log/apt/history.log']
    first, second, third, fourth = data['events']
    assert first == {
        'start': '2026-10-01T06:25:13', 'end': '2026-10-01T06:25:20',
        'command': 'apt-get -y upgrade', 'requested_by': 'deploy (1000)', 'install': 0,
        'upgrade': 2, 'remove': 0, 'purge': 0, 'downgrade': 0, 'reinstall': 0, 'error': False}
    assert (second['install'], second['upgrade'], second['requested_by']) == (2, 0, None)
    assert (third['purge'], third['remove'], third['error']) == (1, 1, True)
    assert fourth['end'] is None
    assert fourth['command'] == 'apt-get install -y jq'
    assert len(data['events']) == 4
