"""Parser registry: one function per probe id, turning a section into facts.

A parser module in this package registers its functions with `@parser('<probe id>')`;
`load_all` imports every module. A parser is `fn(section, ctx) -> None` and adds facts
through `ctx` (see `facts.Ctx`); it raises `facts.ParseError` with fixed text, never a value.
"""
import importlib
import pkgutil

PARSERS = {}


def parser(*probe_ids):
    """Registers the decorated function as the parser of each probe id.

    Args:
        *probe_ids: Probe ids (`pack.name`); at least one.

    Returns:
        The decorator; it returns the function unchanged.

    Raises:
        ValueError: No id, or an id already has a parser.
    """
    if not probe_ids:
        raise ValueError('parser: at least one probe id')

    def wrap(fn):
        for pid in probe_ids:
            if pid in PARSERS:
                raise ValueError(f'parser: {pid} already has a parser')
        for pid in probe_ids:
            PARSERS[pid] = fn
        return fn
    return wrap


def load_all():
    """Imports every parser module of this package once.

    Returns:
        `PARSERS`, probe id to parser.
    """
    for info in pkgutil.iter_modules(__path__):
        importlib.import_module(f'{__name__}.{info.name}')
    return PARSERS


def parse_outside(outside, target, facts):
    """Turns `net/outside.json` into facts; the driver calls it after all hosts.

    Args:
        outside: The parsed `net/outside.json`.
        target: The parsed `target.json`.
        facts: The run's `facts.FactSet`.
    """
    from parsers import outside as outside_parser  # registers no probe; imported on use
    outside_parser.parse(outside, target, facts)
