"""Package parsers: installed dpkg or apk packages and the apt history."""
import re

from facts import ParseError, parts
from parsers import parser

MANAGERS = ('dpkg', 'apk')
FILE = 'file '
# apt history: `Key: value`; the action lists hold `name (versions)` entries.
FIELD = re.compile(r'^([A-Z][A-Za-z-]*): ?(.*)$')
ENTRY = re.compile(r'[^\s,()]+ \([^)]*\)')
MASKED = re.compile(r'SECRET:[0-9a-f]{12}')  # the secret mask's token for a value
ACTIONS = ('install', 'upgrade', 'remove', 'purge', 'downgrade', 'reinstall')


@parser('base.packages')
def packages(section, ctx):
    """`package:S/<name>` {version, source, source_version, status, manager}."""
    for part in parts(section.text):
        if part.title not in MANAGERS:
            continue
        masked = 0
        for i, line in enumerate(part.lines):
            if not line.strip():
                continue
            fields = line.split('\t')
            if len(fields) != 5 and MASKED.search(line):
                masked += 1  # the mask took the tabs with a value: the row cannot be read
                continue
            if len(fields) != 5 or not fields[0]:
                raise ParseError(part.line + 1 + i, 'package row without five fields')
            name, version, source, source_version, status = fields
            ctx.add('package', (name,), {
                'version': version, 'source': source or name,
                'source_version': source_version or version, 'status': status.strip(),
                'manager': part.title})
        if masked:
            ctx.note(f'{part.title}: masked rows skipped: {masked}')


def _iso(stamp):
    """`2026-10-01  06:25:13` as `2026-10-01T06:25:13`."""
    day, _, time = stamp.strip().partition(' ')
    return f'{day}T{time.strip()}'


def _event(start):
    event = {'start': _iso(start), 'end': None, 'command': None, 'requested_by': None}
    event.update({action: 0 for action in ACTIONS})
    event['error'] = False
    return event


@parser('base.pkg_history')
def pkg_history(section, ctx):
    """`pkg_history:S` {files, events}, one event per `Start-Date`.

    An event holds start, end, command, requested_by, a count per action and error.
    """
    files, events, event = [], [], None
    for part in parts(section.text):
        if part.title.startswith(FILE) and part.title[len(FILE):].strip():
            files.append(part.title[len(FILE):].strip())
        for line in part.lines:
            m = FIELD.match(line)
            if m is None:
                continue
            key, value = m[1].lower(), m[2]
            if key == 'start-date':
                event = _event(value)
                events.append(event)
            elif event is None:
                continue
            elif key == 'end-date':
                event['end'] = _iso(value)
                event = None
            elif key == 'commandline':
                event['command'] = value
            elif key == 'requested-by':
                event['requested_by'] = value
            elif key in ACTIONS:
                event[key] = len(ENTRY.findall(value))
            elif key == 'error':
                event['error'] = True
    ctx.add('pkg_history', (), {'files': files, 'events': events})
