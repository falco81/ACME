#!/usr/bin/env python3
"""Keep the Spectro look's stylesheets in step with the classic ones (1.0.195).

The Spectro look (web/assets/looks/spectro/) is a copy of every stylesheet of web/assets/ with the
spectro-ui fork's changes on it: its tokens (theme.css), faces, flat surfaces, radii and type
scale. A rule changed or added in a classic stylesheet must reach its Spectro copy too; this
carries it over with a three-way merge:

    base    tools/looks/spectro/base/X.css   the classic X.css as it was at the last sync
    ours    web/assets/looks/spectro/X.css   the Spectro copy
    theirs  web/assets/X.css                 the classic X.css now

    python3 tools/look_sync.py           merge what changed; base := classic; exit 1 on a conflict
    python3 tools/look_sync.py --check   exit 1 when a classic stylesheet changed since the last sync

A new classic stylesheet gets a Spectro copy as it is (to be brought onto the tokens by hand:
tools/ui_lint.py says where). A conflict is left in the copy between <<<<<<< and >>>>>>> marks,
to be settled by hand, and its base is not moved.
"""
import argparse
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLASSIC = os.path.join(ROOT, 'web', 'assets')
LOOK = os.path.join(CLASSIC, 'looks', 'spectro')
BASE = os.path.join(ROOT, 'tools', 'looks', 'spectro', 'base')
OWN = ('theme.css',)          # the Spectro look's own, with no classic counterpart


def classic_sheets():
    return sorted(f for f in os.listdir(CLASSIC) if f.endswith('.css'))


def read(path):
    try:
        with open(path, 'rb') as f:
            return f.read()
    except OSError:
        return None


def out_of_step():
    """The classic stylesheets that changed since the last sync (or have no copy yet)."""
    return [f for f in classic_sheets()
            if read(os.path.join(CLASSIC, f)) != read(os.path.join(BASE, f))
            or read(os.path.join(LOOK, f)) is None]


def sync():
    os.makedirs(BASE, exist_ok=True)
    bad = []
    for f in out_of_step():
        classic, copy, base = (os.path.join(d, f) for d in (CLASSIC, LOOK, BASE))
        if read(copy) is None:
            shutil.copyfile(classic, copy)
            print('%s: new - copied as it is; bring it onto the tokens (tools/ui_lint.py)' % f)
        elif read(base) is None:
            print('%s: no base to merge from - left as it is; settle it by hand' % f)
            bad.append(f)
            continue
        else:
            r = subprocess.run(['git', 'merge-file', '-L', 'spectro', '-L', 'base', '-L', 'classic',
                                copy, base, classic], cwd=ROOT)
            if r.returncode:
                print('%s: %d conflict(s) left in %s - settle them by hand, then run this again'
                      % (f, r.returncode, os.path.relpath(copy, ROOT)))
                bad.append(f)
                continue
            print('%s: merged' % f)
        shutil.copyfile(classic, base)
    gone = [f for f in os.listdir(LOOK) if f.endswith('.css') and f not in OWN
            and not os.path.isfile(os.path.join(CLASSIC, f))]
    for f in gone:
        print('%s: no classic stylesheet of that name any more - its Spectro copy is left' % f)
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--check', action='store_true', help='only say whether a sync is needed')
    a = ap.parse_args()
    if a.check:
        late = out_of_step()
        for f in late:
            print('%s changed since the Spectro look was last synced - run tools/look_sync.py' % f)
        return 1 if late else 0
    return sync()


if __name__ == '__main__':
    sys.exit(main())
