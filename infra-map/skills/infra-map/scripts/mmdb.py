"""A standard-library reader for MaxMind DB files (format 2), for offline GeoIP.

Usage: `with Reader(path) as reader: reader.get('192.0.2.1')`. Errors carry fixed text only.
Format: https://maxmind.github.io/MaxMind-DB/
"""
import ipaddress
import mmap
import struct

METADATA_MARKER = b'\xab\xcd\xefMaxMind.com'
METADATA_WINDOW = 128 * 1024
MAX_DEPTH = 64  # nesting cap; stops pointer loops


class MMDBError(Exception):
    """A malformed or truncated MaxMind DB file."""


class _Decoder:
    """Decodes data-section values from `buf`; pointers are relative to `base`."""

    def __init__(self, buf, base, end):
        self.buf, self.base, self.end = buf, base, end

    def _take(self, offset, size):
        if offset < 0 or offset + size > self.end:
            raise MMDBError('data truncated')
        return self.buf[offset:offset + size], offset + size

    def _uint(self, offset, size):
        raw, offset = self._take(offset, size)
        return int.from_bytes(raw, 'big'), offset

    def decode(self, offset, depth=0):
        """Return (value, next offset) for the value at absolute `offset`."""
        if depth > MAX_DEPTH:
            raise MMDBError('data nested too deep')
        ctrl, offset = self._uint(offset, 1)
        kind = ctrl >> 5
        if kind == 1:
            target, offset = self._pointer(ctrl, offset)
            return self.decode(target, depth + 1)[0], offset
        if kind == 0:
            extended, offset = self._uint(offset, 1)
            kind = 7 + extended
        size = ctrl & 0x1f
        if size >= 29:
            width = size - 28
            extra, offset = self._uint(offset, width)
            size = (29, 285, 65821)[width - 1] + extra
        return self._value(kind, size, offset, depth)

    def _pointer(self, ctrl, offset):
        width = ((ctrl >> 3) & 0x3) + 1
        low, offset = self._uint(offset, width)
        if width == 4:
            return self.base + low, offset
        value = ((ctrl & 0x7) << (8 * width)) | low
        return self.base + value + (0, 2048, 526336)[width - 1], offset

    def _value(self, kind, size, offset, depth):
        if kind == 2:
            raw, offset = self._take(offset, size)
            try:
                return raw.decode('utf-8'), offset
            except UnicodeDecodeError:
                raise MMDBError('bad utf-8 string') from None
        if kind in (3, 15):
            if size != (8 if kind == 3 else 4):
                raise MMDBError('bad float size')
            raw, offset = self._take(offset, size)
            return struct.unpack('>d' if kind == 3 else '>f', raw)[0], offset
        if kind == 4:
            raw, offset = self._take(offset, size)
            return bytes(raw), offset
        if kind in (5, 6, 8, 9, 10):
            if size > {5: 2, 6: 4, 8: 4, 9: 8, 10: 16}[kind]:
                raise MMDBError('bad integer size')
            value, offset = self._uint(offset, size)
            if kind == 8 and value >= 2 ** 31:
                value -= 2 ** 32
            return value, offset
        if kind == 7:
            result = {}
            for _ in range(size):
                key, offset = self.decode(offset, depth + 1)
                if not isinstance(key, str):
                    raise MMDBError('map key is not a string')
                result[key], offset = self.decode(offset, depth + 1)
            return result, offset
        if kind == 11:
            items = []
            for _ in range(size):
                item, offset = self.decode(offset, depth + 1)
                items.append(item)
            return items, offset
        if kind == 14:
            if size > 1:
                raise MMDBError('bad boolean')
            return bool(size), offset
        raise MMDBError('unknown data type')


class Reader:
    """Read-only access to one MaxMind DB file.

    Args:
        path: the `.mmdb` file.

    Raises:
        MMDBError: the file is malformed or truncated.
        OSError: the file cannot be opened.
    """

    def __init__(self, path):
        with open(path, 'rb') as handle:
            try:
                self._buf = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
            except ValueError:
                raise MMDBError('empty file') from None
        try:
            self._open()
        except BaseException:
            self.close()
            raise

    def _open(self):
        size = len(self._buf)
        mark = self._buf.rfind(METADATA_MARKER, max(0, size - METADATA_WINDOW))
        if mark < 0:
            raise MMDBError('metadata marker missing')
        start = mark + len(METADATA_MARKER)
        meta, _ = _Decoder(self._buf, start, size).decode(start)
        if not isinstance(meta, dict):
            raise MMDBError('metadata is not a map')
        self.metadata = meta
        if meta.get('binary_format_major_version') != 2:
            raise MMDBError('unsupported format version')
        self._nodes = meta.get('node_count')
        self._record = meta.get('record_size')
        self._version = meta.get('ip_version')
        if not isinstance(self._nodes, int) or self._nodes < 1:
            raise MMDBError('bad node count')
        if self._record not in (24, 28, 32) or self._version not in (4, 6):
            raise MMDBError('bad record size or ip version')
        self._node_bytes = self._record // 4
        tree_end = self._nodes * self._node_bytes
        if tree_end + 16 > mark:
            raise MMDBError('search tree truncated')
        if self._buf[tree_end:tree_end + 16] != bytes(16):
            raise MMDBError('data section separator missing')
        self._data = _Decoder(self._buf, tree_end + 16, mark)
        self._ipv4_start = self._walk_zeros(96) if self._version == 6 else 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        """Release the file mapping."""
        if getattr(self, '_buf', None) is not None:
            self._buf.close()
            self._buf = None

    def _read_node(self, node, bit):
        if node >= self._nodes:
            raise MMDBError('bad node index')
        start = node * self._node_bytes
        raw = self._buf[start:start + self._node_bytes]
        if self._record == 24:
            return int.from_bytes(raw[3:6] if bit else raw[0:3], 'big')
        if self._record == 28:
            if bit:
                return ((raw[3] & 0x0f) << 24) | int.from_bytes(raw[4:7], 'big')
            return ((raw[3] >> 4) << 24) | int.from_bytes(raw[0:3], 'big')
        return int.from_bytes(raw[4:8] if bit else raw[0:4], 'big')

    def _walk_zeros(self, count):
        node = 0
        for _ in range(count):
            if node >= self._nodes:
                break
            node = self._read_node(node, 0)
        return node

    def get(self, address):
        """Return the record for `address`, or None when no network holds it.

        Args:
            address: an IPv4 or IPv6 address as text.

        Raises:
            ValueError: not an address, or an IPv6 address in an IPv4-only database.
            MMDBError: the file is malformed or truncated.
        """
        if self._buf is None:
            raise ValueError('reader is closed')
        ip = ipaddress.ip_address(address)
        if ip.version == 6 and self._version == 4:
            raise ValueError('IPv6 address in an IPv4-only database')
        bits, width = int(ip), ip.max_prefixlen
        node = self._ipv4_start if ip.version == 4 else 0
        for depth in range(width):
            if node >= self._nodes:
                break
            node = self._read_node(node, (bits >> (width - 1 - depth)) & 1)
        if node == self._nodes:
            return None
        if node < self._nodes:
            raise MMDBError('search tree has no leaf')
        offset = self._data.base + node - self._nodes - 16
        if offset < self._data.base:
            raise MMDBError('bad data pointer')
        return self._data.decode(offset)[0]
