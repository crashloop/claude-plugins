"""Outside parser: `net/outside.json` to hostname, dns, certificate, http and port facts.

It registers no probe: the driver calls `parse` through `parsers.parse_outside`. Every fact
has `src: {outside: true}`; notes hold part names, counts and error classes, never a value.
"""
import outside as probes

SRC = {'outside': True}


def parse(outside, target, facts):
    """Adds the outside facts of a run and its `coverage:outside/outside` fact.

    Args:
        outside: The parsed `net/outside.json`.
        target: The parsed `target.json`; gives the rule that allowed each name.
        facts: The run's `facts.FactSet`.
    """
    names = outside.get('names') or {}
    cut = {}
    for name, entry in names.items():
        _name(name, entry, target, facts)
        timeout = entry.get('timeout') or []
        if timeout:
            label = ', '.join(timeout)
            cut[label] = cut.get(label, 0) + 1
    notes = []
    for item in outside.get('not_probed') or []:
        if not item.get('name'):  # an empty name cannot be a fact id
            notes.append('an empty not-probed name was dropped')
        elif item['name'] not in names:
            facts.add('hostname', None, (item['name'],), {
                'zone': None, 'addresses': [], 'allowed': None,
                'not_probed': item.get('reason'), 'skipped': [], 'timeout': []}, SRC)
    notes[:0] = [f'timeout: {label}: {n} name{"s" * (n > 1)}' for label, n in cut.items()]
    if outside.get('error'):
        notes.append(f'outside probes failed: {outside["error"]}')
    _inside(outside.get('inside_ports') or {}, facts)
    if outside.get('inside_ports_error'):
        notes.append(f'inside ports failed: {outside["inside_ports_error"]}')
    facts.add('coverage', 'outside', ('outside',), {
        'status': 'error' if outside.get('error') else 'ok', 'reason': '-', 'rc': None,
        'ms': None, 'bytes': None, 'parsed': 'ok', 'partial': bool(cut), 'notes': notes}, SRC)


def _name(name, entry, target, facts):
    dns = entry.get('dns') or {}
    addresses = set()
    for rtype, rec in (dns.get('records') or {}).items():
        values = sorted(_values(rec.get('resolver'), rtype) | _values(rec.get('nameserver'),
                                                                     rtype))
        if rtype in ('A', 'AAAA'):
            addresses.update(values)
        facts.add('dns', None, (name, rtype), {
            'values': values, 'resolver': rec.get('resolver'),
            'nameserver': rec.get('nameserver'), 'agree': rec.get('agree')}, SRC)
    addresses = sorted(addresses)
    data = {'zone': dns.get('zone'), 'addresses': addresses,
            'allowed': probes._rule(name, target, lambda _: addresses), 'not_probed': None,
            'skipped': list(entry.get('skipped') or []),
            'timeout': list(entry.get('timeout') or [])}
    if 'error' in entry:
        data['error'] = entry['error']
    facts.add('hostname', None, (name,), data, SRC)
    for address, cert in (entry.get('tls') or {}).items():
        if 'error' not in cert:
            cert = {**cert, 'key_mode': None, 'key_owner': None}
        facts.add('certificate', None, (name, address), cert, SRC)
    for address, schemes in (entry.get('http') or {}).items():
        for scheme, answer in schemes.items():
            facts.add('http', None, (name, address, scheme), answer, SRC)
    for address, ports in (entry.get('ports') or {}).items():
        for port, state in ports.items():
            facts.merge('port', None, (address, 'tcp', port),
                        {**_state(state), 'source': 'listed'}, SRC)


def _state(state):
    return {'error': state.get('error')} if isinstance(state, dict) else {'state': state}


def _inside(ports, facts):
    """`port` facts of the inside-found ports; each appears once, never as a listed port."""
    for address, states in ports.items():
        for key, state in states.items():
            proto, _, port = key.partition('/')
            facts.add('port', None, (address, proto, port), {**_state(state),
                                                              'source': 'inside'}, SRC)


def _values(answers, rtype):
    """The data field of each answer line of one type; an error or null side gives none."""
    if not isinstance(answers, list):
        return set()
    return {data for _, kind, data in map(probes._split, answers) if kind == rtype}
