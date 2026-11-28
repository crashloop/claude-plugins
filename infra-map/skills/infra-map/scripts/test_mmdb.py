"""Tests for mmdb.py, using tiny databases built by a test-side writer."""
import ipaddress
import os
import struct

import pytest

import mmdb

MARKER = b'\xab\xcd\xefMaxMind.com'


class U16(int):
    """An int encoded as uint16."""


class U64(int):
    """An int encoded as uint64."""


class U128(int):
    """An int encoded as uint128."""


class I32(int):
    """An int encoded as int32."""


class F32(float):
    """A float encoded as a 4-byte float."""


class Pointer(int):
    """A pointer to an offset in the data section."""


def _ctrl(kind, size):
    if size < 29:
        head, extra = size, b''
    elif size < 285:
        head, extra = 29, bytes([size - 29])
    elif size < 65821:
        head, extra = 30, (size - 285).to_bytes(2, 'big')
    else:
        head, extra = 31, (size - 65821).to_bytes(3, 'big')
    if kind <= 7:
        return bytes([(kind << 5) | head]) + extra
    return bytes([head, kind - 7]) + extra


def _uint(kind, value):
    raw = value.to_bytes((value.bit_length() + 7) // 8, 'big') if value else b''
    return _ctrl(kind, len(raw)) + raw


def _pointer(offset):
    if offset < 2048:
        return bytes([0x20 | (offset >> 8), offset & 0xff])
    if offset < 526336:
        value = offset - 2048
        return bytes([0x28 | (value >> 16)]) + (value & 0xffff).to_bytes(2, 'big')
    if offset < 134744064:
        value = offset - 526336
        return bytes([0x30 | (value >> 24)]) + (value & 0xffffff).to_bytes(3, 'big')
    return bytes([0x38]) + offset.to_bytes(4, 'big')


def encode(value):
    """Encode one value in MaxMind DB data-section form."""
    if isinstance(value, Pointer):
        return _pointer(int(value))
    if isinstance(value, bool):
        return _ctrl(14, int(value))
    if isinstance(value, str):
        raw = value.encode()
        return _ctrl(2, len(raw)) + raw
    if isinstance(value, bytes):
        return _ctrl(4, len(value)) + value
    if isinstance(value, F32):
        return _ctrl(15, 4) + struct.pack('>f', value)
    if isinstance(value, float):
        return _ctrl(3, 8) + struct.pack('>d', value)
    if isinstance(value, I32):
        return _ctrl(8, 4) + struct.pack('>i', value)
    if isinstance(value, U16):
        return _uint(5, value)
    if isinstance(value, U64):
        return _uint(9, value)
    if isinstance(value, U128):
        return _uint(10, value)
    if isinstance(value, int):
        return _uint(6, value)
    if isinstance(value, dict):
        out = _ctrl(7, len(value))
        for key, item in value.items():
            out += encode(key) + encode(item)
        return out
    if isinstance(value, list):
        return _ctrl(11, len(value)) + b''.join(encode(item) for item in value)
    raise TypeError(type(value).__name__)


def _record_bytes(left, right, size):
    if size == 24:
        return left.to_bytes(3, 'big') + right.to_bytes(3, 'big')
    if size == 28:
        mid = ((left >> 24) << 4) | (right >> 24)
        return (left & 0xffffff).to_bytes(3, 'big') + bytes([mid]) + \
            (right & 0xffffff).to_bytes(3, 'big')
    return left.to_bytes(4, 'big') + right.to_bytes(4, 'big')


def build_db(networks, *, record_size=24, ip_version=6, prefix=b'', database_type='Test'):
    """Build a database; `networks` is [(cidr, value)], `prefix` raw data placed first.

    IPv4 networks in an IPv6 tree sit under 96 zero bits. Pointers in values are offsets
    into the data section, so they can reference `prefix`.
    """
    nodes = [[None, None]]
    data = bytearray(prefix)
    for cidr, value in networks:
        net = ipaddress.ip_network(cidr)
        bits, length = int(net.network_address), net.prefixlen
        if net.version == 4 and ip_version == 6:
            length += 96
        width = 32 if net.version == 4 and ip_version == 4 else 128
        node = 0
        for depth in range(length):
            bit = (bits >> (width - 1 - depth)) & 1
            if depth == length - 1:
                nodes[node][bit] = ('data', len(data))
            else:
                child = nodes[node][bit]
                if child is None or isinstance(child, tuple):  # push a wider network down
                    nodes.append([child, child])
                    nodes[node][bit] = len(nodes) - 1
                node = nodes[node][bit]
        data += encode(value)
    count = len(nodes)

    def record(child):
        if child is None:
            return count
        if isinstance(child, tuple):
            return count + 16 + child[1]
        return child

    tree = b''.join(_record_bytes(record(l), record(r), record_size) for l, r in nodes)
    meta = {'node_count': count, 'record_size': U16(record_size),
            'ip_version': U16(ip_version), 'binary_format_major_version': U16(2),
            'binary_format_minor_version': U16(0), 'build_epoch': U64(1700000000),
            'database_type': database_type, 'languages': ['en'],
            'description': {'en': 'made-up test database'}}
    return tree + bytes(16) + bytes(data) + MARKER + encode(meta)


@pytest.fixture
def write(tmp_path):
    def _write(blob):
        path = tmp_path / 'test.mmdb'
        path.write_bytes(blob)
        return path
    return _write


@pytest.mark.parametrize('record_size', [24, 28, 32])
def test_lookup_ipv4_and_ipv6_in_an_ipv6_tree(write, record_size):
    blob = build_db([('192.0.2.0/24', {'country': 'AA'}),
                     ('2001:db8::/32', {'country': 'BB'}),
                     ('2001:db8:1::/48', {'country': 'CC'})], record_size=record_size)
    with mmdb.Reader(write(blob)) as reader:
        assert reader.metadata['record_size'] == record_size
        assert reader.metadata['database_type'] == 'Test'
        assert reader.get('192.0.2.77') == {'country': 'AA'}
        assert reader.get('2001:db8:2::1') == {'country': 'BB'}
        assert reader.get('2001:db8:1::9') == {'country': 'CC'}
        assert reader.get('198.51.100.1') is None


@pytest.mark.parametrize('record_size', [24, 28, 32])
def test_lookup_in_an_ipv4_only_tree(write, record_size):
    blob = build_db([('203.0.113.0/25', {'city': 'low'}),
                     ('203.0.113.128/25', {'city': 'high'})],
                    record_size=record_size, ip_version=4)
    with mmdb.Reader(write(blob)) as reader:
        assert reader.metadata['ip_version'] == 4
        assert reader.get('203.0.113.5') == {'city': 'low'}
        assert reader.get('203.0.113.200') == {'city': 'high'}
        with pytest.raises(ValueError):
            reader.get('2001:db8::1')
        with pytest.raises(ValueError):
            reader.get('not an address')


def test_pointers_and_nested_maps_decode(write):
    shared = encode({'names': {'en': 'Example', 'de': 'Beispiel'}, 'geoname_id': 42})
    padding = encode('x' * 2100)  # pushes the second shared value past a 2048 offset
    far = len(shared) + len(padding)
    tail = encode(['a', U16(7)])
    value = {'city': Pointer(0), 'list': Pointer(far), 'nested': {'deep': {'n': I32(-5)}},
             'flag': True, 'off': False, 'big': U64(2 ** 63 + 1), 'huge': U128(2 ** 100),
             'pi': 3.25, 'half': F32(0.5), 'raw': b'\x00\x01', 'small': I32(3),
             'zero': 0, 'long': 'y' * 300, 'longer': 'z' * 70000}
    blob = build_db([('198.51.100.0/24', value)], prefix=shared + padding + tail)
    with mmdb.Reader(write(blob)) as reader:
        got = reader.get('198.51.100.9')
    assert got == {'city': {'names': {'en': 'Example', 'de': 'Beispiel'}, 'geoname_id': 42},
                   'list': ['a', 7], 'nested': {'deep': {'n': -5}}, 'flag': True,
                   'off': False, 'big': 2 ** 63 + 1, 'huge': 2 ** 100, 'pi': 3.25,
                   'half': 0.5, 'raw': b'\x00\x01', 'small': 3, 'zero': 0,
                   'long': 'y' * 300, 'longer': 'z' * 70000}


def test_address_outside_every_network_is_none(write):
    blob = build_db([('192.0.2.0/24', {'a': 1})])
    with mmdb.Reader(write(blob)) as reader:
        assert reader.get('2001:db8::1') is None
        assert reader.get('203.0.113.1') is None
        assert reader.get('::') is None


def test_truncated_file_raises_mmdb_error(write):
    blob = build_db([('192.0.2.0/24', {'name': 'value'})])
    with pytest.raises(mmdb.MMDBError):
        mmdb.Reader(write(b''))
    with pytest.raises(mmdb.MMDBError):
        mmdb.Reader(write(blob.replace(MARKER, b'x' * len(MARKER))))
    with pytest.raises(mmdb.MMDBError):
        mmdb.Reader(write(blob[:-3]))  # metadata cut
    with pytest.raises(mmdb.MMDBError):
        mmdb.Reader(write(blob[blob.index(MARKER) - 20:]))  # tree cut
    data_end = blob.index(MARKER)
    with mmdb.Reader(write(blob[:data_end - 3] + blob[data_end:])) as reader:
        with pytest.raises(mmdb.MMDBError):
            reader.get('192.0.2.1')  # record data cut


def test_pointer_loop_raises_mmdb_error(write):
    loop = encode({'self': Pointer(0)})
    blob = build_db([('192.0.2.0/24', Pointer(0))], prefix=loop)
    with mmdb.Reader(write(blob)) as reader:
        with pytest.raises(mmdb.MMDBError):
            reader.get('192.0.2.1')


@pytest.mark.skipif(not os.environ.get('INFRA_MAP_GEOIP_DB'),
                    reason='INFRA_MAP_GEOIP_DB not set')
def test_real_database_when_supplied():
    with mmdb.Reader(os.environ['INFRA_MAP_GEOIP_DB']) as reader:
        assert reader.metadata['database_type'].endswith('City')
        assert reader.get('2001:db8::1') is None
        assert 'country' in reader.get('8.8.8.8')
