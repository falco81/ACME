#!/usr/bin/env python3
"""Make the Synology DSM package of acme's agent (1.0.281, docs/agent-synology.md).

    python3 tools/syno_spk.py build OUT.spk [--version X.Y.Z] [--agent acme-agent-X.Y.Z.tar.gz]
    python3 tools/syno_spk.py check                    the templates whole (the tests)

The .spk is what DSM's Package Center installs (Manual Install): a tar of INFO, package.tgz,
scripts/, conf/ and the icons. package.tgz holds the agent's package as it is - the signed
acme-agent-X.Y.Z.tar.gz unpacked into lib/ (MANIFEST, MANIFEST.sig, the release keys: an update
from acme is checked as on any server) - with the window's files (ui/) and acme-env.sh.
DSM 7 only: the package runs as its own account (conf/privilege), never as root.
"""
import gzip
import hashlib
import io
import os
import re
import sys
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, 'deploy', 'synology')
PKG = 'acmeagent'
SCRIPTS = ('start-stop-status', 'preinst', 'postinst', 'preuninst', 'postuninst', 'preupgrade',
           'postupgrade')
UI = ('config', 'acmeagent.js', 'index.cgi') + tuple('images/icon_%d.png' % s for s in (16, 24, 32, 48, 64, 72,
                                                                         128, 256))
INFO = '''package="{pkg}"
version="{ver}-0001"
os_min_ver="7.0-40000"
displayname="Acme Agent"
description="The agent of acme on this NAS: certificates from acme imported into DSM and given to its services - only what its own policy allows. acme holds none of DSM's credentials."
description_csy="Agent acme na tomto NAS: certifikáty z acme naimportované do DSM a přidělené jeho službám - jen to, co povoluje jeho vlastní politika. acme nemá žádné přihlašovací údaje DSM."
maintainer="acme"
maintainer_url="https://github.com/falco81/ACME"
support_url="https://github.com/falco81/ACME"
arch="noarch"
dsmuidir="ui"
dsmappname="SYNO.SDS._ThirdParty.App.{pkg}"
thirdparty="yes"
startable="yes"
ctl_stop="yes"
silent_install="no"
silent_upgrade="yes"
checksum="{md5}"
'''


def version():
    sys.path.insert(0, ROOT)
    import acmelib
    return acmelib.__version__


def _ti(name, size, mode, epoch, kind=tarfile.REGTYPE):
    x = tarfile.TarInfo(name)
    x.size, x.mode, x.type, x.mtime = size, mode, kind, epoch
    x.uid = x.gid = 0
    x.uname = x.gname = 'root'
    return x


def _read(rel):
    with open(os.path.join(SRC, rel), 'rb') as f:
        return f.read()


def package_tgz(agent_tgz, epoch):
    """package.tgz: lib/ (the agent's signed package unpacked), ui/, acme-env.sh."""
    blobs = []
    with tarfile.open(agent_tgz, 'r:gz') as t:
        for m in t.getmembers():
            if not m.isfile():
                continue
            parts = m.name.split('/', 1)
            if len(parts) != 2 or '..' in parts[1].split('/'):
                continue
            data = t.extractfile(m).read()
            blobs.append(('lib/' + parts[1], data, 0o755 if parts[1] == 'acme_agent.py' else 0o644))
    if not any(n == 'lib/acme_agent_syno.py' for n, _d, _m in blobs):
        raise SystemExit('syno_spk: %s has no acme_agent_syno.py' % agent_tgz)
    for rel in UI:
        blobs.append(('ui/' + rel, _read('ui/' + rel), 0o755 if rel.endswith('.cgi') else 0o644))
    blobs.append(('acme-env.sh', _read('acme-env.sh'), 0o644))
    # 1.0.281: the passive port named to DSM (Control Panel -> Security -> Firewall lists the
    # application "acme agent"; DSM opens nothing by itself)
    blobs.append(('port_conf/acmeagent.sc', _read('port_conf/acmeagent.sc'), 0o644))
    dirs = sorted({'/'.join(n.split('/')[:k]) for n, _d, _m in blobs
                   for k in range(1, len(n.split('/')))})
    raw = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=epoch, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode='w', format=tarfile.USTAR_FORMAT) as tar:
            for d in dirs:
                tar.addfile(_ti(d, 0, 0o755, epoch, tarfile.DIRTYPE))
            for n, data, mode in sorted(blobs):
                tar.addfile(_ti(n, len(data), mode, epoch), io.BytesIO(data))
    return raw.getvalue()


def build(out, ver=None, agent=None, epoch=None):
    ver = ver or version()
    agent = agent or os.path.join(ROOT, 'release', 'acme-agent-%s.tar.gz' % ver)
    if not os.path.isfile(agent):
        raise SystemExit('syno_spk: %s is not there - build the release first' % agent)
    if not epoch:
        # the time inside the agent's package (the release's): the same .spk wherever it is
        # made - acme's pages and the release's copy have one SHA-256
        with tarfile.open(agent, 'r:gz') as t:
            epoch = max((m.mtime for m in t.getmembers()), default=0) or os.path.getmtime(agent)
    epoch = int(epoch)
    pkg = package_tgz(agent, epoch)
    info = INFO.format(pkg=PKG, ver=ver, md5=hashlib.md5(pkg).hexdigest()).encode('utf-8')
    blobs = [('INFO', info, 0o644), ('package.tgz', pkg, 0o644)]
    for s in SCRIPTS:
        blobs.append(('scripts/' + s, _read('scripts/' + s), 0o755))
    blobs.append(('conf/privilege', _read('conf/privilege'), 0o644))
    blobs.append(('conf/resource', _read('conf/resource'), 0o644))
    blobs.append(('PACKAGE_ICON.PNG', _read('PACKAGE_ICON.PNG'), 0o644))
    blobs.append(('PACKAGE_ICON_256.PNG', _read('PACKAGE_ICON_256.PNG'), 0o644))
    part = out + '.part'
    with open(part, 'wb') as f:
        with tarfile.open(fileobj=f, mode='w', format=tarfile.USTAR_FORMAT) as tar:
            for d in ('scripts', 'conf'):
                tar.addfile(_ti(d, 0, 0o755, epoch, tarfile.DIRTYPE))
            for n, data, mode in blobs:
                tar.addfile(_ti(n, len(data), mode, epoch), io.BytesIO(data))
    os.replace(part, out)
    return out


def check():
    """The templates whole: every file there, the scripts start as shell, the window's config
    JSON with its icon and URL."""
    import json
    bad = []
    for rel in ['scripts/' + s for s in SCRIPTS] + ['ui/' + u for u in UI] + [
            'conf/privilege', 'conf/resource', 'port_conf/acmeagent.sc', 'acme-env.sh', 'PACKAGE_ICON.PNG', 'PACKAGE_ICON_256.PNG']:
        if not os.path.isfile(os.path.join(SRC, rel)):
            bad.append('%s is missing' % rel)
    for s in SCRIPTS + ('../ui/index.cgi',):
        p = os.path.join(SRC, 'scripts', s)
        if os.path.isfile(p) and not _read(os.path.relpath(p, SRC)).startswith(b'#!/bin/sh'):
            bad.append('%s does not start with #!/bin/sh' % s)
    try:
        # 1.0.283: a DSM 7 window application (its JS defines the window, the page in it):
        # an entry of type url/legacy opens in a browser tab of its own
        cfg = json.loads(_read('ui/config'))
        app = cfg['acmeagent.js']['SYNO.SDS.AcmeAgent.Application']
        js = _read('ui/acmeagent.js').decode('utf-8')
        if app.get('type') != 'app' or app.get('allUsers') or \
                app.get('appWindow') not in cfg['acmeagent.js'] or \
                'webman/3rdparty/%s/index.cgi' % PKG not in js or \
                'Ext.define("%s"' % app['appWindow'] not in js:
            bad.append('ui/config: not a DSM window of the package\'s page')
    except (ValueError, KeyError, OSError) as e:
        bad.append('ui/config: %s' % e)
    if json.loads(_read('conf/privilege')).get('defaults', {}).get('run-as') != 'package':
        bad.append('conf/privilege: not run-as package')
    if not re.search(rb'PKG=%s\b' % PKG.encode(), _read('acme-env.sh')):
        bad.append('acme-env.sh: another package name')
    return bad


def main(argv):
    if argv[:1] == ['check']:
        bad = check()
        for b in bad:
            print(b)
        return 1 if bad else 0
    if argv[:1] == ['build'] and len(argv) >= 2:
        ver = argv[argv.index('--version') + 1] if '--version' in argv else None
        agent = argv[argv.index('--agent') + 1] if '--agent' in argv else None
        print(build(argv[1], ver, agent))
        return 0
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
