"""Writes the synthetic demo map.json next to this file, deterministically.

Run as `python3 -I make_demo.py`. Every name is invented (example.org); no real data.
"""
import json
from pathlib import Path

HERE = Path(__file__).parent
SECRET_CELL = 'demo-secret-cell-7f3a'
ROW_COUNT = 1500
TEAMS = 12


def make_rows(count=ROW_COUNT):
    """Builds the people rows: name, email, team, expires, note.

    Args:
        count: Number of rows to generate.

    Returns:
        A list of rows; every 11th email, 7th date and 5th note is blank or odd on purpose.
    """
    rows = []
    for i in range(count):
        email = '' if i % 11 == 0 else f'user{i:04d}@example.org'
        if i % 7 == 0:
            expires = ''
        elif i % 13 == 0:
            expires = 'not a date'
        else:
            expires = f'{2025 + i % 3}-{1 + i % 12:02d}-{1 + i % 28:02d}'
        note = i if i % 5 == 0 else ('' if i % 3 == 0 else f'note {i}')
        rows.append([f'Person {i:04d}', email, f'team-{i % TEAMS:02d}', expires, note])
    rows[0][4] = SECRET_CELL
    return rows


def make_nodes():
    """Builds two regions, one group and six nodes of every other kind."""
    return [
        {'id': 'r-main', 'kind': 'region', 'x': 20, 'y': 20, 'w': 640, 'h': 560,
         'label': 'Main region', 'sub': 'eu-example-1'},
        {'id': 'r-ext', 'kind': 'region', 'x': 680, 'y': 20, 'w': 300, 'h': 560,
         'label': 'Outside', 'sub': 'internet and partners'},
        {'id': 'g-app', 'kind': 'group', 'x': 40, 'y': 80, 'w': 400, 'h': 200,
         'label': 'Application tier', 'sub': 'two hosts'},
        {'id': 'users', 'kind': 'actor', 'x': 700, 'y': 60, 'w': 140, 'h': 60,
         't': 'Staff users', 's': ['browsers']},
        {'id': 'web', 'kind': 'service', 'x': 60, 'y': 120, 'w': 150, 'h': 70,
         't': 'Web portal', 's': ['portal.example.org', 'nginx'],
         'facts': ['Serves **HTTPS** only', 'Config in `/etc/nginx`'],
         'src': 'Inventory sheet, `web.csv`',
         'table': {'title': 'Open ports', 'head': ['Port', 'Use'],
                   'rows': [['443', 'HTTPS'], ['22', 'SSH']], 'note': 'Scanned **2026-01-10**'},
         'link': {'tab': 'risks', 'label': 'See risks'}},
        {'id': 'db', 'kind': 'service', 'x': 240, 'y': 120, 'w': 150, 'h': 70,
         't': 'Database', 's': ['db.example.org']},
        {'id': 'old-ftp', 'kind': 'dead', 'x': 60, 'y': 340, 'w': 150, 'h': 70,
         't': 'Old FTP host', 's': ['retired']},
        {'id': 'share', 'kind': 'risk', 'x': 240, 'y': 340, 'w': 150, 'h': 70,
         't': 'Open file share', 's': ['guest access']},
        {'id': 'backup', 'kind': 'offsite', 'x': 700, 'y': 400, 'w': 140, 'h': 70,
         't': 'Offsite backup', 's': ['backup.example.org']},
    ]


def make_edges():
    """Builds the three edges that the flows reuse."""
    return [
        {'a': 'users', 'b': 'web', 'sa': 'l', 'sb': 't', 'via': [[450, 80], [135, 80]],
         'lb': 'HTTPS', 'lp': [300, 72]},
        {'a': 'web', 'b': 'db', 'sa': 'r', 'sb': 'l'},
        {'a': 'db', 'b': 'backup', 'sa': 'r', 'sb': 'l', 'via': [[600, 155], [600, 435]]},
    ]


def make_flows(edges):
    """Builds two flows over the edges, each step carrying a `tx` caption."""
    return [
        {'id': 'login', 'name': 'Staff login', 'color': 'f1',
         'desc': 'A **user** signs in to the portal.',
         'steps': [dict(edges[0], tx='The browser opens the portal'),
                   dict(edges[1], tx='The portal checks the account')]},
        {'id': 'backup', 'name': 'Nightly backup', 'color': 'f2',
         'desc': 'The database copies itself offsite.',
         'steps': [dict(edges[2], tx='A `dump` is pushed offsite')]},
    ]


def make_findings():
    """Builds four findings, one per severity from Critical to Low."""
    rows = [('f1', 'Critical', 'Urgent', 'Open file share', ['share']),
            ('f2', 'High', 'P0', 'Retired host still online', ['old-ftp']),
            ('f3', 'Medium', 'P1', 'Backups never restored', ['backup', 'db']),
            ('f4', 'Low', 'P2', 'Banner shows the version', ['web'])]
    return [{'id': i, 'sev': sev, 'p': p, 't': t, 'n': n,
             'fix': f'Fix **{t.lower()}** and recheck.', 'src': 'Scan, `2026-01-10`'}
            for i, sev, p, t, n in rows]


def make_tour():
    """Builds three tour steps using every optional key at least once."""
    return [
        {'t': 'The whole map', 'x': 'Two regions and one group.', 'view': [0, 0, 1000, 600]},
        {'t': 'The portal', 'x': 'The web **portal** is the entry.', 'view': [20, 80, 440, 240],
         'hl': ['web', 'db'], 'flow': 'login'},
        {'t': 'The weak spot', 'x': 'An open share.', 'view': [40, 300, 400, 140],
         'hl': ['share'], 'tab': 'risks', 'prio': 'Urgent'},
    ]


def make_explorer():
    """Builds the sensitive explorer: a 1,500 row view and a groupOf view."""
    return {
        'id': 'people', 'title': 'Accounts', 'sensitive': True,
        'search': 'Search name, email or team', 'missing': 'The private data file is missing.',
        'note': 'Rows stay out of the page unless embedding is requested.',
        'status': {'key': 'expires', 'rule': 'expiry', 'soonDays': 30, 'label': 'Expiry',
                   'names': {'ok': 'Valid', 'soon': 'Expiring', 'expired': 'Expired'},
                   'legend': {'expired': 'Date has passed', 'soon': 'Within 30 days'}},
        'filters': [{'label': 'Has email', 'filled': 'email'}],
        'tiles': [
            {'label': 'Source', 'value': 'demo'},
            {'label': 'Accounts', 'view': 'people', 'count': 'rows'},
            {'label': 'Expired', 'view': 'people', 'count': 'status', 'is': 'expired',
             'tone': 'expired'},
            {'label': 'Teams', 'view': 'people', 'count': 'distinct', 'key': 'team'},
            {'label': 'With email', 'view': 'people', 'count': 'filled', 'key': 'email'},
        ],
        'views': [
            {'id': 'people', 'label': 'People', 'countBy': 'team', 'max': 200,
             'columns': [{'key': 'name', 'label': 'Name'},
                         {'key': 'email', 'label': 'Email', 'mono': True, 'mark': 'filled'},
                         {'key': 'team', 'label': 'Team'},
                         {'key': 'expires', 'label': 'Expires', 'mono': True},
                         {'key': 'note', 'label': 'Note'}],
             'rows': make_rows()},
            {'id': 'groups', 'label': 'Teams', 'groupOf': 'people', 'by': 'team',
             'sort': {'key': 'rows', 'dir': -1},
             'columns': [{'key': 'team', 'label': 'Team', 'agg': 'key'},
                         {'key': 'rows', 'label': 'People', 'agg': 'rows'},
                         {'key': 'email', 'label': 'With email', 'agg': 'filled',
                          'of': 'email'},
                         {'key': 'expired', 'label': 'Expired', 'agg': 'status',
                          'of': 'expires', 'is': 'expired'}]},
        ],
    }


def make_tabs():
    """Builds five tabs that together use every section type."""
    return [
        {'id': 'map', 'title': 'Map', 'mode': 'topology', 'sections': [
            {'type': 'heading', 'text': 'Overview', 'level': 2},
            {'type': 'text', 'text': 'A **synthetic** estate for tests.'},
            {'type': 'text', 'text': 'Values are invented.', 'dim': True},
            {'type': 'list', 'items': ['Two regions', 'One `group`']},
            {'type': 'legend', 'items': [
                {'label': 'Service', 'swatch': 'box'}, {'label': 'Retired', 'swatch': 'dead'},
                {'label': 'Actor', 'swatch': 'actor'}, {'label': 'Offsite', 'swatch': 'offsite'},
                {'label': 'Risk', 'swatch': 'risk'}, {'label': 'Flow one', 'color': 'f1'}]},
            {'type': 'note', 'text': 'Click a node for its facts.'}]},
        {'id': 'flows', 'title': 'Flows', 'mode': 'flows', 'sections': [
            {'type': 'flows', 'title': 'Flows', 'intro': 'Pick a flow to **trace** it.'}]},
        {'id': 'risks', 'title': 'Risks', 'mode': 'risks', 'width': 1100, 'sections': [
            {'type': 'tiles', 'items': [
                {'value': '4', 'label': 'Findings'}, {'value': '1', 'label': 'Open', 'tone': 'ok'},
                {'value': '2', 'label': 'Soon', 'tone': 'soon'},
                {'value': '1', 'label': 'Late', 'tone': 'expired'}]},
            {'type': 'findings', 'title': 'Findings', 'intro': 'Ranked by severity.',
             'note': 'Sources are listed per finding.'}]},
        {'id': 'charts', 'title': 'Charts', 'sections': [
            {'type': 'heading', 'text': 'Usage', 'level': 3},
            {'type': 'columns', 'title': 'Logins per day', 'aria': 'Logins per day',
             'series': [{'label': 'Logins', 'color': 'f1'}], 'max': 50, 'height': 150,
             'valueLabels': True, 'tickEvery': 1, 'pad': [14, 28],
             'data': [{'x': day, 'values': [v], 'tip': f'{day}: {v} logins',
                       **({'muted': True} if day in ('Sat', 'Sun') else {})}
                      for day, v in zip(('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'),
                                        (30, 42, 38, 0, 25, 4, 2))]},
            {'type': 'columns', 'title': 'Traffic by hour', 'aria': 'Traffic by hour',
             'series': [{'label': 'Sync', 'color': 'f3'}, {'label': 'Web', 'color': 'f1'}],
             'legend': True, 'max': 100, 'height': 120, 'tickEvery': 3, 'gap': 3,
             'data': [{'x': f'{h:02}', 'values': [(h * 7) % 60, 10 + h]} for h in range(24)]},
            {'type': 'bars', 'title': 'Hosts by region', 'aria': 'Hosts by region',
             'color': 'f3', 'max': 10,
             'data': [{'label': 'Main', 'value': 7}, {'label': 'East', 'value': 5},
                      {'label': 'West', 'value': 2}, {'label': 'Lab', 'value': 0},
                      {'label': 'Outside', 'value': 3, 'color': 'low'}]},
            {'type': 'stackbar', 'title': 'Severity mix', 'aria': 'Severity mix',
             'parts': [{'label': 'Critical', 'value': 1, 'color': 'crit'},
                       {'label': 'High', 'value': 1, 'color': 'high'},
                       {'label': 'Other', 'value': 2, 'color': 'med'}]},
            {'type': 'meters', 'items': [
                {'label': 'Patched', 'percent': 80, 'color': 'ok', 'note': 'Of **all** hosts'}]}]},
        {'id': 'people', 'title': 'People', 'sections': [make_explorer_section()]},
    ]


def make_explorer_section():
    """Returns the explorer as a tab section."""
    return dict(make_explorer(), type='explorer')


def build():
    """Builds the whole demo document as a dict."""
    edges = make_edges()
    return {
        'schema': 1,
        'meta': {'id': 'demo', 'title': 'Demo estate', 'subtitle': 'Synthetic data only',
                 'mapLabel': 'Demo map', 'generated': '2026-01-15',
                 'sources': ['Invented for tests']},
        'map': {'viewBox': [0, 0, 1000, 600], 'nodes': make_nodes(), 'edges': edges,
                'flows': make_flows(edges), 'findings': make_findings(), 'tour': make_tour()},
        'tabs': make_tabs(),
    }


if __name__ == '__main__':
    out = HERE / 'map.json'
    out.write_text(json.dumps(build(), indent=1, ensure_ascii=False) + '\n', encoding='utf-8')
    print(f'wrote {out}')
