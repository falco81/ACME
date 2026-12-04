#!/usr/bin/env python3
"""Two galleries of tools/ui_gallery.py side by side: one HTML page, before on the left, after
on the right, a row for every page photographed in both.

    python3 tools/ui_gallery_diff.py BEFORE AFTER OUT.html

Pages in only one of the two are listed at the top. The pictures are linked, not copied:
keep both folders where they are while the page is looked at.
"""
import argparse
import html
import os
import sys


def shots(root: str) -> set:
    """Every picture of a gallery, as `<theme>-<width>/<page>.png`."""
    found = set()
    for top, _dirs, files in os.walk(root):
        for f in files:
            if f.endswith('.png'):
                found.add(os.path.relpath(os.path.join(top, f), root))
    return found


def page(before: str, after: str, out: str) -> str:
    """The comparison page's HTML."""
    b, a = shots(before), shots(after)
    both = sorted(b & a)
    rel = lambda root, name: html.escape(os.path.relpath(os.path.join(root, name), os.path.dirname(out)))
    rows = ''.join(
        '<section><h2>%s</h2><div class="pair"><a href="%s"><img loading="lazy" src="%s"></a>'
        '<a href="%s"><img loading="lazy" src="%s"></a></div></section>\n'
        % (html.escape(n), rel(before, n), rel(before, n), rel(after, n), rel(after, n))
        for n in both)
    lonely = ''.join('<li>%s only: %s</li>' % (side, html.escape(n))
                     for side, names in (('before', b - a), ('after', a - b)) for n in sorted(names))
    return ('<!doctype html><meta charset="utf-8"><title>Before / after</title>'
            '<style>body{font:13px system-ui,sans-serif;margin:16px;background:#888}'
            'h2{font-size:13px;margin:24px 0 6px}.pair{display:grid;grid-template-columns:1fr 1fr;gap:8px;'
            'align-items:start}img{width:100%%;display:block}</style>'
            '<h1>%d pages: before | after</h1><ul>%s</ul>%s' % (len(both), lonely, rows))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('before')
    ap.add_argument('after')
    ap.add_argument('out')
    a = ap.parse_args()
    out = os.path.abspath(a.out)
    with open(out, 'w', encoding='utf-8') as f:
        f.write(page(os.path.abspath(a.before), os.path.abspath(a.after), out))
    print(out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
