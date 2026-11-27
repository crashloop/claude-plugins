"""Host bundles: probe sections from demuxed streams, the gzip bundle file and coverage.

A bundle (`bundle/<host id>.txt.gz`) holds `IM1 <nonce>` on its first line, then each
stream's lines in tag order, marker lines kept and mux tags removed. It is secret: errors
here name a line number, never a value.
"""
import gzip
import os
import re
from dataclasses import dataclass
from pathlib import Path

STATUSES = ('ok', 'skipped', 'missing', 'timeout', 'error')
HEADER = re.compile(rb'^IM1 ([0-9a-f]{16})\Z')
TAG = re.compile(r'^S(?:0|[1-9][0-9]*)\Z')


class BundleError(Exception):
    """A bundle file is malformed."""


class Quarantined(Exception):
    """The run holds a `QUARANTINED` marker: its second check found a secret."""


@dataclass(frozen=True)
class Section:
    """One probe's result on one target.

    `rc` and `ms` are None when the section has no `end` marker. `text` is the probe's
    output exactly as it left the mask.
    """
    probe: str
    target: str
    mask: str
    status: str
    reason: str
    rc: int | None
    ms: int | None
    text: bytes


def _marker(nonce):
    ident = rb'[a-z0-9_]+\.[a-z0-9_]+'
    return re.compile(
        rb'^@@IM1 ' + re.escape(nonce.encode()) + rb' (?:'
        rb'(?P<stream>stream) S[0-9]+ (?P<target>host|container:[A-Za-z0-9][\w.-]*)'
        rb'|(?P<begin>begin) (?P<bid>' + ident + rb') (?P<mask>full|named)'
        rb'|(?P<end>end) (?P<eid>' + ident + rb') (?P<status>[a-z]+) (?P<rc>[0-9]+)'
        rb' (?P<ms>[0-9]+) (?P<reason>[a-z-]+)'
        rb'|(?P<done>done) S[0-9]+)\Z')


def marker_pattern(nonce):
    """The compiled marker line pattern of a nonce; groups as `_parse` reads them."""
    return _marker(nonce)


def _parse(lines, nonce):
    """Sections of consecutive stream lines; a `stream` marker names the target."""
    marker = _marker(nonce)
    sections, target, open_ = [], 'unknown', None

    def close(end=None):
        pid, mode, body = open_
        if end is None or end['eid'].decode() != pid:
            sections.append(Section(pid, target, mode, 'error', '-', None, None,
                                    b'\n'.join(body)))
        else:
            status = end['status'].decode()
            sections.append(Section(pid, target, mode,
                                    status if status in STATUSES else 'error',
                                    end['reason'].decode(), int(end['rc']), int(end['ms']),
                                    b'\n'.join(body)))

    for line in lines:
        match = marker.match(line)
        if match is None:
            if open_ is not None:
                open_[2].append(line)
            continue
        if match['end'] and open_ is not None:
            close(match)
            open_ = None
            continue
        if open_ is not None:
            close()
            open_ = None
        if match['stream']:
            target = match['target'].decode()
        elif match['begin']:
            open_ = (match['bid'].decode(), match['mask'].decode(), [])
    if open_ is not None:
        close()
    return sections


def _tags(streams):
    for tag in streams:
        if not TAG.match(tag):
            raise ValueError(f'bad stream tag {tag!r}')
    return sorted(streams, key=lambda t: int(t[1:]))


def parse_streams(streams, nonce):
    """Reads the probe sections of a host's streams.

    The bytes of a section are its lines between `begin` and `end` joined by newlines; the
    bootstrap adds one newline before each `end`, so this is the output exactly. A section
    cut by a new marker or the end of its stream is `error` with no rc.

    Args:
        streams: `demux` output, tag to lines.
        nonce: The run's marker nonce; marker lines with another nonce are data.

    Returns:
        The sections, stream by stream in tag order.
    """
    sections = []
    for tag in _tags(streams):
        sections.extend(_parse(streams[tag], nonce))
    return sections


def write_bundle(path, streams, nonce):
    """Writes a host's streams as a gzip bundle, mode 0600.

    Args:
        path: The bundle file; replaced when it exists.
        streams: `demux` output, tag to lines.
        nonce: The run's marker nonce, stored on the first line.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, 'wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw,
                                                   mtime=0) as out:
        out.write(b'IM1 ' + nonce.encode() + b'\n')
        for tag in _tags(streams):
            for line in streams[tag]:
                out.write(line + b'\n')


def read_bundle(path):
    """Reads the sections of a bundle written by `write_bundle`.

    Raises:
        BundleError: The first line is not `IM1 <nonce>`.
    """
    with gzip.open(path, 'rb') as src:
        lines = src.read().split(b'\n')
    match = HEADER.match(lines[0])
    if not match:
        raise BundleError(f'{path}: line 1: expected IM1 and a nonce')
    if lines[-1] == b'':
        lines.pop()
    return _parse(lines[1:], match[1].decode())


def read_run(run_dir, *, allow_quarantined=False):
    """Reads every host bundle of a run folder.

    Args:
        run_dir: The run folder, holding `bundle/<host id>.txt.gz`.
        allow_quarantined: Read a quarantined run too (to inspect the hits, never to report).

    Returns:
        A dict from host id to its sections, in host id order.

    Raises:
        Quarantined: The run holds a `QUARANTINED` file and `allow_quarantined` is False.
    """
    run_dir = Path(run_dir)
    if (run_dir / 'QUARANTINED').exists() and not allow_quarantined:
        raise Quarantined(f'{run_dir}: quarantined, the second check found a secret')
    return {path.name[:-len('.txt.gz')]: read_bundle(path)
            for path in sorted((run_dir / 'bundle').glob('*.txt.gz'))}


def coverage(sections, expected):
    """Tallies the result of every probe on every target.

    Args:
        sections: Parsed sections.
        expected: Target (`host`, `container:<name>`) to the probe ids that should run there.
            An id with no section is `error`, reason `-`. Sections not expected are kept.

    Returns:
        `{targets: {target: {probe: {status, reason, rc, ms, bytes}}}, summary: {status: n}}`.
    """
    targets = {}
    for name, ids in expected.items():
        targets[name] = {pid: {'status': 'error', 'reason': '-', 'rc': None, 'ms': None,
                               'bytes': 0} for pid in ids}
    for sec in sections:
        targets.setdefault(sec.target, {})[sec.probe] = {
            'status': sec.status, 'reason': sec.reason, 'rc': sec.rc, 'ms': sec.ms,
            'bytes': len(sec.text)}
    summary = dict.fromkeys(STATUSES, 0)
    for probes in targets.values():
        for result in probes.values():
            summary[result['status']] += 1
    return {'targets': targets, 'summary': summary}
