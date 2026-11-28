"""A reader of nginx configuration text into a tree of directives.

It reads one file's text as `svc.nginx` prints it; `include` stays a directive, since the
included files arrive as their own parts. Errors are `facts.ParseError` with fixed text.
"""
from dataclasses import dataclass, field

from facts import ParseError

SPECIAL = ';{}'


@dataclass
class Block:
    """One directive; `children` holds a block's directives, `[]` for a simple one.

    `line` is the 1-based line of the directive name within the text given to `parse`;
    `block` is true for a directive with braces (`server {`, not upstream `server x;`).
    """
    name: str
    args: list[str]
    children: list['Block'] = field(default_factory=list)
    file: str = ''
    line: int = 0
    block: bool = False


def _quoted(text, i, line):
    """Reads a quoted string from its opening quote; returns (value, next index, line)."""
    quote, out, i = text[i], [], i + 1
    start = line
    while i < len(text):
        ch = text[i]
        if ch == '\\' and i + 1 < len(text):
            nxt = text[i + 1]
            out.append(nxt if nxt in (quote, '\\') else ch + nxt)
            line += nxt == '\n'
            i += 2
            continue
        if ch == quote:
            return ''.join(out), i + 1, line
        line += ch == '\n'
        out.append(ch)
        i += 1
    raise ParseError(start, 'nginx config: quote not closed')


def _word(text, i):
    """Reads an unquoted word; `${name}` and a backslash pair stay inside it."""
    start = i
    while i < len(text):
        ch = text[i]
        if ch.isspace() or ch in SPECIAL:
            break
        if ch == '\\' and i + 1 < len(text) and text[i + 1] != '\n':
            i += 2
        elif ch == '$' and text.startswith('{', i + 1):
            end = text.find('}', i + 2)
            i = len(text) if end < 0 else end + 1
        else:
            i += 1
    return text[start:i], i


def tokens(text):
    """The tokens of a text: `(kind, value, line)`, kind `word` or one of `; { }`.

    Raises:
        ParseError: A quote is not closed.
    """
    out, i, line = [], 0, 1
    while i < len(text):
        ch = text[i]
        if ch == '\n':
            line += 1
            i += 1
        elif ch.isspace():
            i += 1
        elif ch == '#':
            end = text.find('\n', i)
            i = len(text) if end < 0 else end
        elif ch in SPECIAL:
            out.append((ch, ch, line))
            i += 1
        elif ch in '"\'':
            start = line
            value, i, line = _quoted(text, i, line)
            out.append(('word', value, start))
        else:
            value, i = _word(text, i)
            out.append(('word', value, line))
    return out


def parse(text, file):
    """Parses one file's configuration text.

    Args:
        text: The text; lines count from 1.
        file: The file path, copied into each `Block.file`.

    Returns:
        The top-level directives, in order.

    Raises:
        ParseError: Unbalanced braces, a directive without `;`, or an open quote.
    """
    top, stack, pending = [], [], None
    for kind, value, line in tokens(text):
        here = stack[-1].children if stack else top
        if kind == 'word':
            if pending is None:
                pending = Block(value, [], [], file, line)
            else:
                pending.args.append(value)
        elif kind == ';':
            if pending is None:
                raise ParseError(line, 'nginx config: unexpected ;')
            here.append(pending)
            pending = None
        elif kind == '{':
            if pending is None:
                raise ParseError(line, 'nginx config: unexpected {')
            pending.block = True
            here.append(pending)
            stack.append(pending)
            pending = None
        else:
            if pending is not None:
                raise ParseError(pending.line, 'nginx config: directive not ended')
            if not stack:
                raise ParseError(line, 'nginx config: unexpected }')
            stack.pop()
    if pending is not None:
        raise ParseError(pending.line, 'nginx config: directive not ended')
    if stack:
        raise ParseError(stack[-1].line, 'nginx config: block not closed')
    return top


def walk(blocks):
    """Every block of a tree, depth first, parents before children."""
    for block in blocks:
        yield block
        yield from walk(block.children)
