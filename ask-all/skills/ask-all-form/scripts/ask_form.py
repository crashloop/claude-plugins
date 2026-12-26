#!/usr/bin/env python3
"""Serve a one-shot browser form for a question spec and print the answers as JSON.

Usage:
    ask_form.py spec.json [--timeout 600] [--no-browser]

Spec (same shape as the ask-all plugin tool):
    {"title": "...", "questions": [
      {"id": "tracker", "label": "Issue tracker?", "type": "single",
       "options": [{"label": "GitHub", "description": "native blocking, gh CLI",
                    "detail": "longer text, opened on demand"}, "Linear"],
       "recommended": "GitHub", "hint": "..."},
      {"id": "org", "label": "GitHub org", "type": "text",
       "showWhen": {"id": "tracker", "eq": "GitHub"}},
      {"id": "types", "label": "Ticket types", "type": "multi", "options": ["a", "b"]}
    ]}
Answers: {"tracker": "GitHub", "org": "3Craft", "types": ["a"]} on stdout.
"""
import argparse
import html
import json
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

STYLE = """<style>
:root{color-scheme:light dark;--bg:light-dark(#f5f6f8,#15171b);--card:light-dark(#fff,#1e2126);
--text:light-dark(#1b1d21,#eceef1);--muted:light-dark(#50555e,#b1b7c1);
--line:light-dark(#d5d9e0,#383d46);--edge:light-dark(#767b85,#8a909b);
--accent:light-dark(#1d56c9,#8ab4ff);--on-accent:light-dark(#fff,#10131a);
--tint:light-dark(#eaf1ff,#24304a);accent-color:var(--accent);scroll-padding-block:1rem 6rem}
*{box-sizing:border-box}[hidden]{display:none!important}
body{margin:0;background:var(--bg);color:var(--text);
font:1.0625rem/1.55 system-ui,sans-serif;overflow-wrap:anywhere}
main{max-width:76rem;margin:auto;padding:clamp(1.25rem,3vw,2.5rem) clamp(1rem,4vw,2.5rem) 0}
h1{font-size:clamp(1.5rem,1.2rem + 1.2vw,2.125rem);line-height:1.2;margin:0 0 1.5rem;
text-wrap:balance}
fieldset{min-width:0;margin:0 0 1.25rem;padding:clamp(1rem,2.5vw,1.75rem);background:var(--card);
border:1px solid var(--line);border-radius:.75rem}
/* float turns the legend into an ordinary box, so it can sit in the grid */
legend{float:left;width:100%;padding:0 0 .5rem;font-size:1.1875rem;font-weight:650;line-height:1.35}
.about{clear:both;padding-bottom:.625rem}.about:empty{display:none}
.hint,.desc,details div{max-width:65ch;text-wrap:pretty}.hint,.desc{color:var(--muted)}
.fields{clear:both;display:grid;gap:.5rem;align-content:start}
.opt{border:1px solid var(--line);border-radius:.5rem}
.opt:hover{border-color:var(--edge)}
.opt:has(:checked){border-color:var(--accent);background:var(--tint)}
label{display:grid;grid-template-columns:1.25rem 1fr;gap:.75rem;padding:.75rem 1rem;cursor:pointer}
label input{width:1.25rem;height:1.25rem;margin:.2rem 0 0}
.name{font-weight:600}.desc{display:block}
.badge{display:inline-block;margin-left:.5rem;padding:0 .5rem;border:1px solid var(--accent);
border-radius:1rem;color:var(--accent);font-size:.8125rem;font-weight:600}
summary{width:fit-content;padding:.375rem 0;color:var(--accent);cursor:pointer}
details div{white-space:pre-wrap;padding-bottom:.5rem}
.opt details{padding:0 1rem .375rem 3rem}.opt label:has(+details){padding-bottom:.25rem}
input[type=text]{width:100%;min-height:3rem;padding:.5rem .75rem;font:inherit;color:inherit;
background:var(--bg);border:1px solid var(--edge);border-radius:.5rem}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
footer{position:sticky;bottom:0;padding:.875rem 0;background:var(--bg);
border-top:1px solid var(--line)}
button{min-height:3rem;padding:.5rem 1.5rem;font:inherit;font-weight:600;cursor:pointer;
color:var(--on-accent);background:var(--accent);border:1px solid transparent;border-radius:.5rem}
@media (min-width:56rem){
fieldset{display:grid;grid-template:auto 1fr/minmax(0,1fr) minmax(0,2fr);column-gap:2.5rem}
legend,.about{grid-column:1}.fields{grid-area:1/2/span 2}}
@media (max-width:30rem){button{width:100%}}
</style>"""
SCRIPT = """<script>
function sync(){document.querySelectorAll('[data-show-id]').forEach(f=>{
 const el=document.querySelector(`[name="${f.dataset.showId}"]:checked`);
 f.hidden=!(el&&el.value===f.dataset.showEq);});}
document.addEventListener('change',sync);sync();
</script>"""


def _page(title, body):
    """Wrap body HTML in the shared document shell; title must already be escaped."""
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<meta name="color-scheme" content="light dark">'
            f"<title>{title}</title>{STYLE}</head><body><main>{body}</main></body></html>")


RECEIVED = _page("Answers received", "<h1>Answers received</h1><p>You can close this tab.</p>")


def _detail(item):
    """Return the expandable detail of a question or option, or "" when it has none."""
    text = item.get("detail")
    if not isinstance(text, str) or not text.strip():
        return ""
    text = text.strip()
    return f"<details><summary>more</summary><div>{html.escape(text)}</div></details>"


def _field(q, key):
    e = html.escape
    qid, kind = e(q["id"]), q["type"]
    if kind == "text":
        described = f' aria-describedby="{key}-hint"' if q.get("hint") else ""
        return f'<input type="text" name="{qid}" aria-labelledby="{key}-label"{described}>'
    box = "radio" if kind == "single" else "checkbox"
    rows = []
    for opt in q.get("options", []):
        opt = {"label": opt} if isinstance(opt, str) else opt
        label, text = e(opt["label"]), opt.get("description")
        rec = opt["label"] == q.get("recommended")
        badge = ' <span class="badge">recommended</span>' if rec else ""
        desc = f' <span class="desc">{e(text)}</span>' if text else ""
        rows.append(
            f'<div class="opt"><label><input type="{box}" name="{qid}" value="{label}"'
            f'{" checked" if rec else ""}>'
            f'<span><span class="name">{label}</span>{badge}{desc}</span></label>'
            f"{_detail(opt)}</div>"
        )
    return "\n".join(rows)


def render(spec):
    """Return the form page for a spec."""
    e = html.escape
    parts = []
    for i, q in enumerate(spec["questions"]):
        key, show = f"q{i}", q.get("showWhen")
        attrs = f' data-testid="question-{e(q["id"])}"'
        if show:
            attrs += f' data-show-id="{e(show["id"])}" data-show-eq="{e(show["eq"])}"'
        hint = ""
        if q.get("hint"):
            hint = f'<div class="hint" id="{key}-hint">{e(q["hint"])}</div>'
            if q["type"] != "text":
                attrs += f' aria-describedby="{key}-hint"'
        parts.append(f'<fieldset{attrs}><legend id="{key}-label">{e(q["label"])}</legend>'
                     f'<div class="about">{hint}{_detail(q)}</div>'
                     f'<div class="fields">{_field(q, key)}</div></fieldset>')
    title = e(spec.get("title", "Questions"))
    submit = '<footer><button data-testid="submit">Submit answers</button></footer>'
    return _page(title, f'<h1>{title}</h1><form method="post">{"".join(parts)}{submit}</form>'
                        f"{SCRIPT}")


def parse_answers(spec, body):
    """Map a urlencoded POST body to {id: answer}; hidden or empty fields are omitted."""
    form = parse_qs(body, keep_blank_values=False)
    answers = {}
    for q in spec["questions"]:
        vals = form.get(q["id"])
        show = q.get("showWhen")
        if not vals or (show and answers.get(show["id"]) != show["eq"]):
            continue
        answers[q["id"]] = vals if q["type"] == "multi" else vals[0]
    return answers


def serve(spec, timeout, open_browser):
    """Serve the form until one submission or the timeout; return the answers or None."""
    page = render(spec).encode()
    done = threading.Event()
    result = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):  # quiet
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(page)

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            result.update(parse_answers(spec, body))
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(RECEIVED.encode())
            done.set()

    server = HTTPServer(("127.0.0.1", 0), Handler)
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"Form: {url}", file=sys.stderr)
    if open_browser:
        webbrowser.open(url)
    submitted = done.wait(timeout)
    server.shutdown()
    return result if submitted else None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("spec", help="path to the spec JSON, or - for stdin")
    ap.add_argument("--timeout", type=int, default=600, help="seconds to wait (default 600)")
    ap.add_argument("--no-browser", action="store_true", help="print the URL only")
    args = ap.parse_args()
    spec = json.load(sys.stdin if args.spec == "-" else open(args.spec))
    answers = serve(spec, args.timeout, not args.no_browser)
    if answers is None:
        print(json.dumps({"error": "timeout", "message": "no submission received"}))
        sys.exit(2)
    print(json.dumps(answers, ensure_ascii=False))


if __name__ == "__main__":
    main()
