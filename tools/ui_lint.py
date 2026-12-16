#!/usr/bin/env python3
"""The pages' stylesheets held to the theme: no colour, type size or radius of their own.

    python3 tools/ui_lint.py            every finding, file:line; exit 1 when there is one
    python3 tools/ui_lint.py --summary  how many of each kind, per file

The Spectro look (web/assets/looks/spectro/, docs/ui.md): its theme.css says the colours, the type
scale and the radii;
every other Spectro stylesheet names them through its variables. What this reports:

  colour   a hex, rgb()/rgba() or hsl()/hsla() literal - use a token, or color-mix() of one
  size     a font size off the scale 10 12 13 16 19 22 27 32 (40 48 for a figure on its own)
  radius   a radius other than 0, 4, 6, 12 px, a pill (999px) or a percentage
  case     text-transform: uppercase - labels are in sentence case, as they are written

Not looked at: @media print (paper is white whatever the theme), what stands between
`/* ui-lint: off - why */` and `/* ui-lint: on */` (a mock-up of something else's look: a phone,
the mailed report, Jira's blues), a line that says `ui-lint: keep` (a QR code's white), and
mask images (their black is an alpha mask, not a colour).
"""
import argparse
import collections
import os
import re
import sys
from typing import Iterator, NamedTuple

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(os.path.dirname(HERE), 'web', 'assets', 'looks', 'spectro')
THEME = 'theme.css'

FONT_SIZES = {10, 12, 13, 16, 19, 22, 27, 32, 40, 48}
RADII = {0, 4, 6, 12, 999}

COLOUR = re.compile(r'#[0-9a-fA-F]{3,8}\b|\b(?:rgba?|hsla?)\(\s*\d')
FONT_SIZE = re.compile(r'font-size\s*:\s*([\d.]+)px')
FONT_SHORT = re.compile(r'\bfont\s*:\s*(?:italic\s+)?(?:\d{3}\s+)?([\d.]+)px')
UPPER = re.compile(r'text-transform\s*:\s*uppercase')
RADIUS = re.compile(r'border(?:-(?:top|bottom)-(?:left|right))?-radius\s*:\s*([^;}!]+)')
SKIP_START = re.compile(r'@media\s+print[^{]*\{|/\*\s*ui-lint:\s*off\b')
SKIP_END = re.compile(r'/\*\s*ui-lint:\s*on\s*\*/')


class Finding(NamedTuple):
    path: str
    line: int
    kind: str
    text: str


def skipped_spans(text: str) -> list:
    """(start, end) offsets of the parts not looked at: print blocks and ui-lint off regions."""
    spans, i = [], 0
    while True:
        m = SKIP_START.search(text, i)
        if not m:
            return spans
        if m.group(0).startswith('/*'):
            end = SKIP_END.search(text, m.end())
            j = end.end() if end else len(text)
        else:
            depth, j = 1, m.end()
            while depth and j < len(text):
                depth += {'{': 1, '}': -1}.get(text[j], 0)
                j += 1
        spans.append((m.start(), j))
        i = j


def strip_comments(line: str) -> str:
    """The line without its /* comments */ (a comment may name a colour it explains)."""
    return re.sub(r'/\*.*?\*/', '', line)


def bad_radius(value: str) -> bool:
    """A radius value with a px length off the scale."""
    return any(float(px) not in RADII for px in re.findall(r'(\d+(?:\.\d+)?)px', value))


def check_line(path: str, no: int, line: str) -> Iterator[Finding]:
    """What one line of a stylesheet says against the theme."""
    if 'ui-lint: keep' in line:
        return
    code = re.sub(r'(?:-webkit-)?mask(?:-image)?\s*:[^;}]*', '', strip_comments(line))
    for m in COLOUR.finditer(code):
        yield Finding(path, no, 'colour', m.group(0))
    for rx in (FONT_SIZE, FONT_SHORT):
        for m in rx.finditer(code):
            if float(m.group(1)) not in FONT_SIZES:
                yield Finding(path, no, 'size', m.group(0).strip())
    for m in UPPER.finditer(code):
        yield Finding(path, no, 'case', m.group(0))
    for m in RADIUS.finditer(code):
        if bad_radius(m.group(1)):
            yield Finding(path, no, 'radius', m.group(0).strip())


def check_file(path: str) -> Iterator[Finding]:
    """Every finding in one stylesheet, the skipped parts left out."""
    with open(path, encoding='utf-8') as f:
        text = f.read()
    spans = skipped_spans(text)
    offset = 0
    for no, line in enumerate(text.split('\n'), 1):
        start, offset = offset, offset + len(line) + 1
        if any(a <= start < b for a, b in spans):
            continue
        yield from check_line(os.path.relpath(path, os.path.dirname(ASSETS)), no, line)


def stylesheets(root: str) -> list:
    """The stylesheets held to the theme: all of web/assets/ but theme.css itself."""
    return sorted(os.path.join(root, f) for f in os.listdir(root)
                  if f.endswith('.css') and f != THEME)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--summary', action='store_true', help='counts per file and kind only')
    a = ap.parse_args()
    found = [f for path in stylesheets(ASSETS) for f in check_file(path)]
    if a.summary:
        per = collections.Counter((f.path, f.kind) for f in found)
        for (path, kind), n in sorted(per.items()):
            print('%-28s %-7s %d' % (path, kind, n))
    else:
        for f in found:
            print('%s:%d: %s %s' % (f.path, f.line, f.kind, f.text))
    print('%d finding(s)' % len(found), file=sys.stderr)
    return 1 if found else 0


if __name__ == '__main__':
    sys.exit(main())
