#!/usr/bin/env python3
"""Make Home Assistant's app repository of acme's agent (1.0.222, docs/agent-homeassistant.md).

    python3 tools/ha_addon.py build OUT [--version X.Y.Z]   deploy/ha-addon/ made into OUT for
                                                             the release: its version and the
                                                             SHA-256 of release/acme-agent-X.Y.Z.tar.gz
    python3 tools/ha_addon.py check                          the templates whole (the tests)

OUT is what the branch ha-addon of acme's repository holds - Home Assistant's app store reads it
from https://github.com/falco81/ACME#ha-addon (a branch of its own: the store clones the
repository, and main holds every release of acme).
"""
import hashlib
import os
import re
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, 'deploy', 'ha-addon')
TEXT = ('repository.yaml', 'acme_agent/config.yaml', 'acme_agent/build.yaml',
        'acme_agent/Dockerfile', 'acme_agent/DOCS.md', 'acme_agent/README.md')
BINARY = ('acme_agent/icon.png', 'acme_agent/logo.png')


def version():
    sys.path.insert(0, ROOT)
    import acmelib
    return acmelib.__version__


def build(out, ver=None):
    ver = ver or version()
    pkg = os.path.join(ROOT, 'release', 'acme-agent-%s.tar.gz' % ver)
    if not os.path.isfile(pkg):
        raise SystemExit('ha_addon: %s is not there - build the release first' % pkg)
    with open(pkg, 'rb') as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    for rel in TEXT:
        with open(os.path.join(SRC, rel), encoding='utf-8') as f:
            text = f.read().replace('{VERSION}', ver).replace('{SHA256}', sha)
        if re.search(r'\{[A-Z0-9]+\}', text):
            raise SystemExit('ha_addon: %s holds a placeholder left' % rel)
        dest = os.path.join(out, rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, 'w', encoding='utf-8') as f:
            f.write(text)
    for rel in BINARY:
        shutil.copyfile(os.path.join(SRC, rel), os.path.join(out, rel))
    with open(os.path.join(out, 'acme_agent', 'CHANGELOG.md'), 'w') as f:
        f.write('# %s\n\nThe agent of acme %s - what changed is in acme\'s CHANGELOG.md.\n'
                % (ver, ver))
    with open(os.path.join(out, 'README.md'), 'w') as f:
        f.write('# acme - apps for Home Assistant\n\nacme agent %s. Add this repository to Home '
                'Assistant: `https://github.com/falco81/ACME#ha-addon` (Settings → Apps → '
                'Install app → ⋮ → Repositories).\n' % ver)
    return ver, sha


def check():
    problems = []
    for rel in TEXT + BINARY:
        if not os.path.isfile(os.path.join(SRC, rel)):
            problems.append('%s is missing' % rel)
    cfg = open(os.path.join(SRC, 'acme_agent', 'config.yaml')).read()
    for key in ('slug: acme_agent', 'host_network: true', 'hassio_api: true', 'ingress: true',
                'ingress_port: 8099', 'panel_admin: true', 'type: ssl',
                'type: homeassistant_config', 'version: "{VERSION}"'):
        if key not in cfg:
            problems.append('config.yaml lacks %s' % key)
    dock = open(os.path.join(SRC, 'acme_agent', 'Dockerfile')).read()
    for key in ('sha256sum -c', 'ACME_AGENT_HA=1', '"ha", "run"', 'adduser'):
        if key not in dock:
            problems.append('Dockerfile lacks %s' % key)
    return problems


def main(argv):
    if argv[:1] == ['build'] and len(argv) >= 2:
        ver = argv[argv.index('--version') + 1] if '--version' in argv else None
        v, sha = build(argv[1], ver)
        print('ha_addon: acme agent %s (package %s…) made in %s' % (v, sha[:16], argv[1]))
        return 0
    if argv[:1] == ['check']:
        p = check()
        for x in p:
            print('ha_addon: ' + x)
        return 1 if p else 0
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
