"""Lookups: public data about what a run found, added to its facts document.

`osv` adds `vuln:` facts per source package, `endoflife` adds `support:` facts per OS,
kernel and runtime, `crtsh` adds `ct_name:` facts per name in certificate transparency,
`whois` adds `whois:` facts per address and domain, `geoip` adds `geo:` facts from a local
database. Raw answers are cached in `RUN_DIR/lookups/<name>.json` (secret, mode 0600) and
reused unless `refresh`. Only package names, versions, ecosystems, vulnerability ids,
product names, the target's domains and addresses leave the workstation. Errors record an
exception class or fixed text, never a value.
"""
import ipaddress
import json
import re
import subprocess
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))  # python3 -I drops the script folder

import facts  # noqa: E402
import mmdb  # noqa: E402

AGENT = 'infra-map-lookup/1'
TIMEOUT = 30
TRIES = 2
OSV_BATCH = 'https://api.osv.dev/v1/querybatch'
OSV_VULN = 'https://api.osv.dev/v1/vulns/'
OSV_BATCH_SIZE = 1000
OSV_WORKERS = 16
EOL_PRODUCT = 'https://endoflife.date/api/v1/products/'
UNSUPPORTED = 'unsupported ecosystem'
UBUNTU_LTS = re.compile(r'^(\d\d)\.04\Z')
# endoflife product <- regular expression on the whole source package name.
PRODUCTS = (
    ('nginx', r'nginx'), ('php', r'php\d+(\.\d+)?'), ('mysql', r'mysql-\d+\.\d+'),
    ('mariadb', r'mariadb(-\d+\.\d+)?'), ('postgresql', r'postgresql-\d+'), ('redis', r'redis'),
    ('rabbitmq', r'rabbitmq-server'), ('openssl', r'openssl(\d+(\.\d+)?)?'),
    ('openvpn', r'openvpn'), ('nodejs', r'nodejs'), ('python', r'python\d\.\d+'),
    ('caddy', r'caddy'), ('phpmyadmin', r'phpmyadmin'),
)
OS_PRODUCTS = ('ubuntu', 'debian', 'alpine')
# Service fact type -> product, used for a scope where no package matched that product.
SERVICES = {'nginx': 'nginx', 'php': 'php', 'mysql': 'mysql', 'rabbitmq': 'rabbitmq'}
UPSTREAM = re.compile(r'\d+(\.\d+)*')
CRTSH = 'https://crt.sh/?q=%25.{}&output=json'
CRTSH_TIMEOUT = 60  # crt.sh timed out at 30 s during planning
CRTSH_WAIT = 10
WHOIS_TIMEOUT = 20
WHOIS_WORKERS = 4
NO_WHOIS = 'no whois fields'
# whois field <- answer keys (lowercase); the first key the answer holds wins.
WHOIS_FIELDS = (
    ('netname', ('netname',)), ('org', ('org-name', 'orgname', 'organization', 'descr')),
    ('country', ('country',)), ('cidr', ('cidr', 'inetnum', 'netrange')),
    ('asn', ('origin', 'originas')), ('registrar', ('registrar',)),
    ('expires', ('registry expiry date', 'expire date', 'expiration date', 'paid-till')),
)
NAMESERVER_KEYS = ('name server', 'nameserver', 'nameservers')


class LookupFailed(Exception):
    """An answer had a status other than 2xx."""


def https_fetch(url, *, data=None, timeout):
    """Fetches a URL; POSTs `data` as JSON when given.

    Args:
        url: The https URL.
        data: The request body, or None for a GET.
        timeout: Seconds.

    Returns:
        The answer body.

    Raises:
        LookupFailed: A status other than 2xx.
        OSError: The request failed (urllib raises `HTTPError` for 4xx and 5xx).
    """
    headers = {'User-Agent': AGENT}
    if data is not None:
        headers['Content-Type'] = 'application/json'
    request = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as answer:
        if not 200 <= answer.status < 300:
            raise LookupFailed(f'status {answer.status}')
        return answer.read()


@dataclass
class Job:
    """What one lookup gets: the document, the target and the injected I/O."""
    doc: dict
    target: dict
    fetch: object
    run: object
    fs: facts.FactSet
    requests: int = 0  # requests sent
    answered: int = 0  # requests answered
    lock: threading.Lock = field(default_factory=threading.Lock)
    sleep: object = time.sleep

    def get(self, url, data=None, *, timeout=TIMEOUT, wait=0):
        """Fetches JSON with `TRIES` tries `wait` s apart, counting each; raises the last error."""
        for attempt in range(TRIES):
            if attempt and wait:
                self.sleep(wait)
            with self.lock:
                self.requests += 1
            try:
                answer = json.loads(self.fetch(url, data=data, timeout=timeout))
            except (OSError, ValueError, LookupFailed):
                if attempt + 1 == TRIES:
                    raise
                continue
            with self.lock:
                self.answered += 1
            return answer

    def add(self, ftype, scope, key, data, name):
        """Adds a lookup fact; src names the scope's host and target (none for scope None)."""
        if scope is None:
            return self.fs.add(ftype, None, key, data, {'lookup': name})
        host, _, container = scope.partition('/')
        src = {'host': host, 'target': f'container:{container}' if container else 'host',
               'lookup': name}
        return self.fs.add(ftype, scope, key, data, src)


@dataclass(frozen=True)
class Lookup:
    """A registered lookup: `fn(job, answers) -> (answers, error)` and its switch."""
    fn: object
    enabled: object


REGISTRY = {}


def _flag(name):
    return lambda target: (target.get('lookups') or {}).get(name) is True


def lookup(name, enabled=None):
    """Registers a lookup under a name of `facts.LOOKUPS`, run in registration order.

    Args:
        name: The lookup name; its cache is `lookups/<name>.json`.
        enabled: `fn(target) -> bool`; default: `target.lookups.<name>` is true.

    The decorated `fn(job, answers)` gets the cached raw answers (`{}` on refresh) and
    returns `(answers, error)`: the answers to cache and an error string or None.
    """
    if name not in facts.LOOKUPS or name in REGISTRY:
        raise ValueError(f'lookup: bad or duplicate name {name}')

    def wrap(fn):
        REGISTRY[name] = Lookup(fn, enabled or _flag(name))
        return fn
    return wrap


def _iso(when):
    return when.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _load(path):
    try:
        cache = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    return cache if isinstance(cache, dict) and isinstance(cache.get('answers'), dict) else None


def run_lookups(doc, target, run_dir, *, refresh=False, fetch=https_fetch, run=subprocess.run,
                now=None, sleep=time.sleep):
    """Runs each enabled lookup, adding its facts and its `lookups` entry to `doc`.

    Args:
        doc: The facts document of `facts.parse_run`; changed in place.
        target: The loaded `target.json`.
        run_dir: The run folder; answers are cached in its `lookups/`.
        refresh: Ignore cached answers.
        fetch: `fetch(url, *, data=None, timeout) -> bytes`, raising on failure.
        run: `subprocess.run`, for lookups that call a program.
        now: The fetch time (aware datetime); default: now.
        sleep: `time.sleep`, for the pause between tries.
    """
    stamp = _iso(now or datetime.now(timezone.utc))
    fs = facts.FactSet()
    fs.facts, fs.errors = doc['facts'], doc['errors']
    for name, item in REGISTRY.items():
        if not item.enabled(target):
            continue
        path = Path(run_dir) / 'lookups' / f'{name}.json'
        cache = None if refresh else _load(path)
        old = cache['answers'] if cache else {}
        job = Job(doc, target, fetch, run, fs, sleep=sleep)
        try:
            answers, error = item.fn(job, old)
        except Exception as exc:  # recorded by class only: its text may hold a value
            answers, error = old, type(exc).__name__
        fresh = job.answered > 0
        if fresh:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            text = json.dumps({'fetched': stamp, 'answers': answers}, sort_keys=True)
            facts._write_private(path, text + '\n')  # noqa: SLF001
        status = 'error' if error else ('cached' if cache and not job.requests else 'ok')
        doc['lookups'][name] = {
            'status': status, 'error': error, 'queries': job.requests,
            'fetched': stamp if fresh else (cache or {}).get('fetched')}


def _scope_of_fact(fact):
    src = fact['src']
    return facts.scope_of(src['host'], src.get('target', 'host'))


def _scope_own(doc, scope):
    """The `host:` or `container:` fact data of a scope, or {}."""
    host, _, container = scope.partition('/')
    fid = facts.fact_id('container', host, container) if container else facts.fact_id(
        'host', host)
    return (doc['facts'].get(fid) or {}).get('data') or {}


def _sources(doc):
    """`{scope: {source: [source versions, highest first]}}` of the installed packages.

    A dpkg status whose second letter is `n` or `c` (not installed, config files only) is
    left out.
    """
    out = {}
    for fact in doc['facts'].values():
        data = fact['data']
        if fact['type'] != 'package' or (data.get('status') or 'ii')[1:2] in ('n', 'c'):
            continue
        have = out.setdefault(_scope_of_fact(fact), {}).setdefault(data['source'], [])
        if data['source_version'] not in have:
            have.append(data['source_version'])
    for sources in out.values():
        for versions in sources.values():
            versions.sort(key=lambda v: (_ver_key(v), v), reverse=True)
    return out


def ecosystems(os_data):
    """The OSV ecosystems of an os-release `{id, version_id}`; [] when unsupported.

    An Ubuntu LTS (`NN.04`, even `NN`) also queries `Ubuntu:Pro:<v>:LTS`, where ESM fixes live.
    """
    os_id, version = (os_data or {}).get('id'), (os_data or {}).get('version_id')
    if not version:
        return []
    if os_id == 'ubuntu':
        lts = UBUNTU_LTS.match(version)
        if lts and int(lts[1]) % 2 == 0:
            return [f'Ubuntu:{version}:LTS', f'Ubuntu:Pro:{version}:LTS']
        return [f'Ubuntu:{version}']
    if os_id == 'debian':
        return [f'Debian:{version.split(".")[0]}']
    if os_id == 'alpine':
        return [f'Alpine:v{".".join(version.split(".")[:2])}']
    return []


def _key(eco, name, version):
    return f'{eco}\t{name}\t{version}'


def _querybatch(job, keys, ids):
    """Fills `ids[key]` for each key, following page tokens; raises on a failed request."""
    pending = [(key, None) for key in keys]
    while pending:
        later = []
        for start in range(0, len(pending), OSV_BATCH_SIZE):
            chunk = pending[start:start + OSV_BATCH_SIZE]
            queries = []
            for key, token in chunk:
                eco, name, version = key.split('\t')
                query = {'package': {'name': name, 'ecosystem': eco}, 'version': version}
                if token:
                    query['page_token'] = token
                queries.append(query)
            body = json.dumps({'queries': queries}).encode()
            results = job.get(OSV_BATCH, body).get('results') or []
            if len(results) != len(chunk):
                raise LookupFailed('querybatch result count')
            for (key, _), result in zip(chunk, results):
                found = ids.setdefault(key, [])
                found.extend(v['id'] for v in result.get('vulns') or [] if v['id'] not in found)
                if result.get('next_page_token'):
                    later.append((key, result['next_page_token']))
        pending = later


def _fixed(record, eco, name):
    for entry in record.get('affected') or []:
        pkg = entry.get('package') or {}
        if pkg.get('ecosystem') == eco and pkg.get('name') == name:
            for rng in entry.get('ranges') or []:
                for event in rng.get('events') or []:
                    if event.get('fixed'):
                        return event['fixed']
    return None


def _priority(record, ecos, name):
    mine = [e for e in record.get('affected') or []
            if (e.get('package') or {}).get('ecosystem') in ecos
            and (e.get('package') or {}).get('name') == name]
    for field in ('ubuntu_priority', 'urgency'):
        for entry in mine:
            value = (entry.get('ecosystem_specific') or {}).get(field)
            if value:
                return value
    return (record.get('database_specific') or {}).get('severity')


def _vuln_data(record, name, version, found):
    plain = next((e for e in found if not e.startswith('Ubuntu:Pro:')), None)
    pro = next((e for e in found if e.startswith('Ubuntu:Pro:')), None)
    return {
        'package': name, 'version': version, 'id': record.get('id'),
        'aliases': list(record.get('aliases') or []), 'summary': record.get('summary'),
        'severity': [{'type': s.get('type'), 'score': s.get('score')}
                     for s in record.get('severity') or []],
        'priority': _priority(record, found, name),
        'fixed': _fixed(record, plain, name) if plain else None,
        'fixed_pro': _fixed(record, pro, name) if pro else None,
        'published': record.get('published'), 'ecosystems': found}


@lookup('osv')
def osv(job, answers):
    """OSV: one query per (ecosystem, source package, version); `vuln:S/<source>/<id>`."""
    plan, unsupported = {}, []
    for scope, sources in sorted(_sources(job.doc).items()):
        ecos = ecosystems(_scope_own(job.doc, scope).get('os'))
        if not ecos:
            unsupported.append(scope)
            continue
        plan[scope] = (ecos, sources)
    for scope in unsupported:
        cover = job.doc['facts'].get(facts.fact_id('coverage', scope, 'base.packages'))
        if cover is not None:
            cover['data'].setdefault('notes', []).append(UNSUPPORTED)
    if unsupported and not plan:
        return answers, UNSUPPORTED
    ids = {k: list(v) for k, v in (answers.get('queries') or {}).items()}
    records = dict(answers.get('vulns') or {})
    keys = sorted({_key(eco, name, version) for ecos, sources in plan.values()
                   for name, versions in sources.items() for version in versions
                   for eco in ecos})
    try:
        _querybatch(job, [k for k in keys if k not in ids], ids)
        wanted = sorted({i for k in keys for i in ids[k]} - set(records))
        with ThreadPoolExecutor(OSV_WORKERS) as pool:
            for vid, record in zip(wanted, pool.map(lambda v: job.get(OSV_VULN + v), wanted)):
                records[vid] = record
    except Exception as exc:  # partial answers stay cached; no vuln facts from them
        return {'queries': ids, 'vulns': records}, type(exc).__name__
    for scope, (ecos, sources) in sorted(plan.items()):
        for name, versions in sorted(sources.items()):
            done = set()  # an id found for two versions keeps the highest one
            for version in versions:
                found = {}
                for eco in ecos:
                    for vid in ids[_key(eco, name, version)]:
                        found.setdefault(vid, []).append(eco)
                for vid, where in sorted(found.items()):
                    if vid not in done:
                        done.add(vid)
                        job.add('vuln', scope, (name, vid),
                                _vuln_data(records[vid], name, version, where), 'osv')
    return {'queries': ids, 'vulns': records}, None


def upstream(version):
    """The upstream version: epoch, Debian revision and `+`/`~` suffixes dropped.

    Returns:
        The leading dotted numbers (`1:1.1.1f-1ubuntu2` -> `1.1.1`), or '' when none.
    """
    text = version.split(':', 1)[1] if re.match(r'^\d+:', version) else version
    text = text.split('-', 1)[0] if '-' in text else text
    text = re.split(r'[+~]', text, maxsplit=1)[0]
    match = UPSTREAM.match(text)
    return match[0] if match else ''


def cycle(version, cycles):
    """The longest cycle name whose dotted parts prefix the upstream version, or None.

    This takes `8.0` for `8.0.19`, `1.1.1` for openssl `1.1.1`, and `18` for nodejs `18.19.1`.
    """
    parts = version.split('.') if version else []
    best = None
    for name in cycles:
        want = str(name).split('.')
        if parts[:len(want)] == want and (best is None or len(want) > len(best.split('.'))):
            best = str(name)
    return best


def _ver_key(version):
    return tuple(int(p) for p in upstream(version).split('.') if p)


def _products(doc):
    """`{scope: {product: version}}` of OS, kernel, packages, docker and services."""
    out = {}
    for scope, sources in _sources(doc).items():
        for product, pattern in PRODUCTS:
            versions = [v for s, vs in sources.items() if re.fullmatch(pattern, s) for v in vs]
            if versions:
                out.setdefault(scope, {})[product] = max(versions, key=_ver_key)
    for fid, fact in sorted(doc['facts'].items()):
        ftype, data = fact['type'], fact['data']
        if ftype in ('host', 'container'):
            scope = fid.split(':', 1)[1]  # the scope chars are kept as is in an id
            os_data = data.get('os') or {}
            if os_data.get('id') in OS_PRODUCTS and os_data.get('version_id'):
                out.setdefault(scope, {})[os_data['id']] = os_data['version_id']
            release = (data.get('kernel') or {}).get('release')
            if ftype == 'host' and release:
                out.setdefault(scope, {})['linux'] = release
        elif ftype == 'docker' and data.get('server'):
            out.setdefault(fid.split(':', 1)[1], {})['docker-engine'] = data['server']
        elif ftype in SERVICES and data.get('version'):
            product = SERVICES[ftype]
            if ftype == 'mysql' and 'mariadb' in data['version'].lower():
                product = 'mariadb'
            out.setdefault(_scope_of_fact(fact), {}).setdefault(product, data['version'])
    return out


def _support(product, version, answer):
    releases = {str(r.get('name')): r for r in (answer.get('result') or {}).get('releases') or []}
    name = cycle(upstream(version), releases)
    rel = releases.get(name) or {}
    return {'product': product, 'version': version, 'cycle': name, 'lts': rel.get('isLts'),
            'eol': rel.get('isEol'), 'eol_from': rel.get('eolFrom'),
            'eoas_from': rel.get('eoasFrom'), 'eoes_from': rel.get('eoesFrom'),
            'latest': (rel.get('latest') or {}).get('name'),
            'reason': None if name else 'no cycle'}


@lookup('endoflife')
def endoflife(job, answers):
    """endoflife.date: one request per product; `support:S/<product>` per scope."""
    answers, error = dict(answers), None
    wanted = _products(job.doc)
    for product in sorted({p for products in wanted.values() for p in products}):
        if product not in answers:
            try:
                answers[product] = job.get(f'{EOL_PRODUCT}{product}/')
            except Exception as exc:  # the other products still get facts
                error = error or type(exc).__name__
    for scope, products in sorted(wanted.items()):
        for product, version in sorted(products.items()):
            if product in answers:
                job.add('support', scope, (product,),
                        _support(product, version, answers[product]), 'endoflife')
    return answers, error


def _ip(text):
    """The canonical text of an IP address, or None when `text` is not one."""
    try:
        return str(ipaddress.ip_address(str(text).strip()))
    except ValueError:
        return None


def _addresses(job):
    """The target's addresses: listed under a host, or resolved for an allowed name."""
    found = [a for h in job.target.get('hosts') or [] for a in h.get('addresses') or []]
    for fact in job.doc['facts'].values():
        if fact['type'] == 'hostname' and fact['data'].get('allowed'):
            found.extend(fact['data'].get('addresses') or [])
    return {ip for ip in map(_ip, found) if ip}


def _domains(job):
    return sorted({str(d).lower().rstrip('.') for d in job.target.get('domains') or []})


def _ct_names(domains, answers, listed):
    """`{name: data}` of the names under `domains` in crt.sh answers."""
    seen = {}
    for domain in domains:
        for entry in answers.get(domain) or []:
            for raw in str(entry.get('name_value') or '').split('\n'):
                name = raw.strip().lower().rstrip('.')
                wildcard = name.startswith('*.')
                name = name[2:] if wildcard else name
                if not (name == domain or name.endswith('.' + domain)):
                    continue
                rec = seen.setdefault(name, {'wildcard': False, 'first': [], 'last': [],
                                             'ids': set()})
                rec['wildcard'] = rec['wildcard'] or wildcard
                rec['ids'].add(entry.get('id'))
                for key, value in (('first', 'not_before'), ('last', 'not_after')):
                    if entry.get(value):
                        rec[key].append(entry[value])
    return {name: {'wildcard': rec['wildcard'], 'first_seen': min(rec['first'], default=None),
                   'last_seen': max(rec['last'], default=None),
                   'certificates': len(rec['ids']), 'in_target': name in listed}
            for name, rec in seen.items()}


@lookup('crtsh')
def crtsh(job, answers):
    """crt.sh: one request per `domains` entry; `ct_name:<name>`. Names are never contacted."""
    answers, error = dict(answers), None
    domains = _domains(job)
    for domain in domains:
        if domain not in answers:
            try:
                answer = job.get(CRTSH.format(domain), timeout=CRTSH_TIMEOUT, wait=CRTSH_WAIT)
                if not isinstance(answer, list):
                    raise LookupFailed('crt.sh answer')
                answers[domain] = answer
            except Exception as exc:  # the other domains still get facts
                error = error or type(exc).__name__
    listed = {str(n).lower().rstrip('.') for h in job.target.get('hosts') or []
              for n in h.get('names') or []}
    for name, data in sorted(_ct_names(domains, answers, listed).items()):
        job.add('ct_name', None, (name,), data, 'crtsh')
    return answers, error


def whois_fields(text):
    """The `whois:` fields of a whois answer, or None when it holds none of their keys.

    Keys are case-insensitive; `%` and `#` lines are comments. A key line with an empty
    value takes the indented lines below it (`Sub: value` gives `value`) as its values.

    Args:
        text: The whois answer.

    Returns:
        `{netname, org, country, cidr, asn, registrar, expires, nameservers}` or None.
    """
    values, block = {}, None
    for line in text.splitlines():
        if not line.strip():
            block = None
            continue
        if line.lstrip()[:1] in ('%', '#'):
            continue
        indented = line[:1] in (' ', '\t')
        key, sep, value = line.strip().partition(':')
        key, value = key.strip().lower(), value.strip()
        if indented and block:
            sub = value if sep else line.strip()
            if sub:
                values.setdefault(block, []).append(sub)
        if sep and value:
            values.setdefault(key, []).append(value)
        if not indented:
            block = key if not value else None
    if not any(k in values for _, keys in WHOIS_FIELDS for k in keys) and not any(
            k in values for k in NAMESERVER_KEYS):
        return None
    out = {}
    for name, keys in WHOIS_FIELDS:
        out[name] = next((values[k][0] for k in keys if k in values), None)
    servers = [v.lower() for k in NAMESERVER_KEYS for v in values.get(k, [])]
    out['nameservers'] = list(dict.fromkeys(servers))
    return out


@lookup('whois')
def whois(job, answers):
    """whois: one query per target address and `domains` entry, 4 at once; `whois:<query>`."""
    answers, errors = dict(answers), []
    kinds = {a: 'address' for a in _addresses(job)}
    kinds.update({d: 'domain' for d in _domains(job)})

    def ask(query):
        with job.lock:
            job.requests += 1
        try:
            done = job.run(['whois', query], capture_output=True, timeout=WHOIS_TIMEOUT,
                           check=False)  # whois exits non-zero on some valid answers
        except Exception as exc:  # recorded by class only
            return query, None, type(exc).__name__
        text = (done.stdout or b'').decode('utf-8', errors='replace')
        if whois_fields(text) is None:  # a rate limit or refusal: retried next run
            return query, None, NO_WHOIS
        with job.lock:
            job.answered += 1
        return query, text, None

    wanted = sorted(q for q in kinds if q not in answers)
    with ThreadPoolExecutor(WHOIS_WORKERS) as pool:
        for query, text, error in pool.map(ask, wanted):
            if error:
                errors.append(error)
            else:
                answers[query] = text
    for query in sorted(kinds):
        if query in answers:
            data = whois_fields(answers[query])
            if data is not None:
                job.add('whois', None, (query,), {'kind': kinds[query], **data}, 'whois')
    return answers, errors[0] if errors else None


def _geo_wanted(job):
    found = set(_addresses(job))
    for fact in job.doc['facts'].values():
        if fact['type'] == 'login':
            ip = _ip(fact['data'].get('source'))
            if ip:
                found.add(ip)
    return found


@lookup('geoip', enabled=lambda t: bool((t.get('lookups') or {}).get('geoip_db')))
def geoip(job, answers):
    """GeoIP from `lookups.geoip_db`, no network: `geo:<address>` per target and login address."""
    with mmdb.Reader(job.target['lookups']['geoip_db']) as reader:
        for address in sorted(_geo_wanted(job)):
            try:
                record = reader.get(address)
            except ValueError:  # IPv6 in an IPv4 database
                continue
            if not isinstance(record, dict):
                continue
            subdivisions = record.get('subdivisions') or [{}]
            job.add('geo', None, (address,), {
                'country': (record.get('country') or {}).get('iso_code'),
                'subdivision': (subdivisions[0].get('names') or {}).get('en'),
                'city': ((record.get('city') or {}).get('names') or {}).get('en')}, 'geoip')
    return answers, None
