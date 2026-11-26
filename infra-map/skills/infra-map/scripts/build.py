"""Build one HTML page from a map.json: python3 -I build.py MAP_JSON [-o OUT] [--artifact]."""
import argparse
import copy
import hashlib
import html
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))  # python3 -I drops the script folder

import mapschema  # noqa: E402
TEMPLATE_DIR = HERE / 'template'
# page.html holds these markers inside its <style> and <script> elements
INLINE = (('/*PAGE_CSS*/', 'page.css'), ('/*PAGE_JS*/', 'page.js'),
          ('/*SECTIONS_JS*/', 'sections.js'), ('/*EXPLORER_JS*/', 'explorer.js'))
WRAPPER = ['<!doctype html>\n', '<html lang="en">\n', '<head>\n', '<meta charset="utf-8">\n',
           '<meta name="viewport" content="width=device-width, initial-scale=1">\n',
           '</head>\n', '<body>\n', '</body>\n', '</html>\n']
PRIVATE_FILE = 'map-private.js'


def _canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def build_id(doc):
    """Returns the first 12 hex digits of the SHA-256 of the canonical JSON of `doc`."""
    return hashlib.sha256(_canonical(doc).encode('utf-8')).hexdigest()[:12]


def _inline_json(value):
    """Serializes `value` so it cannot close or confuse an enclosing script element."""
    text = json.dumps(value, separators=(',', ':'), ensure_ascii=False)
    return text.replace('</', '<\\/').replace('<!--', '\\u003c!--')


def _split_private(doc):
    """Returns (page doc with sensitive rows removed, {key: rows})."""
    page, private = copy.deepcopy(doc), {}
    for tab in page['tabs']:
        for sec in tab['sections']:
            if sec['type'] != 'explorer' or not sec.get('sensitive'):
                continue
            for view in sec['views']:
                if isinstance(view.get('rows'), list):
                    key = f"{sec['id']}/{view['id']}"
                    private[key] = view['rows']
                    view['rows'], view['private'] = None, key
    return page, private


def _assemble_template():
    """Returns page.html with page.css and page.js inlined at their markers."""
    text = (TEMPLATE_DIR / 'page.html').read_text(encoding='utf-8')
    for marker, name in INLINE:
        part = (TEMPLATE_DIR / name).read_text(encoding='utf-8')
        if text.count(marker) != 1:
            raise ValueError(f'template must hold {marker} exactly once')
        if re.search(r'</(script|style)|<!--', part, re.I):
            raise ValueError(f'{name} must not hold </script, </style or <!--')
        text = text.replace(marker, part)
    return text


def _read_template(page_text):
    for marker in ('<!--MAP_DATA-->', '<!--MAP_PRIVATE-->', '<title></title>'):
        if page_text.count(marker) != 1:
            raise ValueError(f'template must hold {marker} exactly once')
    return page_text


def build(doc, out, *, embed_private=False, artifact=False):
    """Validates `doc` and writes the page to `out`.

    Args:
        doc: The parsed map.json document.
        out: Output HTML path.
        embed_private: Put sensitive rows inside the page instead of map-private.js.
        artifact: Strip the html wrapper tags; implies embed_private.

    Returns:
        The files written.

    Raises:
        ValueError: If the document is invalid; nothing is written.
    """
    errors = mapschema.validate(doc)
    if errors:
        raise ValueError('invalid map.json:\n' + '\n'.join(errors))
    out = Path(out)
    embed_private = embed_private or artifact
    bid = build_id(doc)
    page_doc, private = _split_private(doc)
    page_doc['build'] = bid
    payload = {'build': bid, 'rows': private}
    text = _read_template(_assemble_template())
    text = text.replace('<title></title>',
                        '<title>' + html.escape(doc['meta']['title'], quote=False) + '</title>')
    data = '<script type="application/json" id="map-data">' + _inline_json(page_doc)
    files, private_js = [out], None
    if not private:
        slot = ''
    elif embed_private:
        slot = '<script>window.INFRA_MAP_PRIVATE=' + _inline_json(payload) + ';</script>'
    else:
        slot = f'<script src="{PRIVATE_FILE}"></script>'
        private_js = out.parent / PRIVATE_FILE
        files.append(private_js)
    text = text.replace('<!--MAP_DATA-->', data + '</script>')
    text = text.replace('<!--MAP_PRIVATE-->', slot)
    if artifact:
        for tag in WRAPPER:
            text = text.replace(tag, '')
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding='utf-8')
    if private_js:
        private_js.write_text('window.INFRA_MAP_PRIVATE=' + _inline_json(payload) + ';\n',
                              encoding='utf-8')
    return files


def main(argv):
    parser = argparse.ArgumentParser(description='Build an infra-map page from map.json.')
    parser.add_argument('map_json', type=Path)
    parser.add_argument('-o', '--out', type=Path)
    parser.add_argument('--embed-private', action='store_true')
    parser.add_argument('--artifact', action='store_true')
    args = parser.parse_args(argv)
    out = args.out or args.map_json.with_name('map.html')
    try:
        doc = json.loads(args.map_json.read_text(encoding='utf-8'))
        files = build(doc, out, embed_private=args.embed_private, artifact=args.artifact)
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    for path in files:
        print(f'wrote {path}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
