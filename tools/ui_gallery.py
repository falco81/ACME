#!/usr/bin/env python3
"""A picture of every page: the administration's tabs and Settings' panes, at a desktop and a
phone width, in each colour scheme - for looking at a change of the pages' look before and after.

    python3 tools/ui_gallery.py OUTDIR
    python3 tools/ui_gallery.py OUTDIR --widths 1400,390 --themes dark,light --only certs,settings

A real daemon in a folder of its own (test/test_certs_core.py's way: no root, no network, unusual
ports), some certificates, jobs and events made up for it, the pages served by `php -S` and
photographed by Chromium (tools/ui_gallery_page.js, Playwright for node). Nothing is installed
or left behind: the folder is removed at the end unless --keep.

Needs php, node and Playwright for node (NODE_PATH may point at it; ACME_CHROME at a Chromium
of its own). Compare two galleries with tools/ui_gallery_diff.py.
"""
import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, 'test'))

import test_certs_core as TCC        # noqa: E402  (the fake target, free_port)

PASSWORD = 'Gallery-Password-4711!'


class Daemon:
    """acme --daemon in a folder of its own, with an administrator `tester`."""

    def __init__(self, tmp: str) -> None:
        self.tmp = tmp
        for d in ('state', 'run', 'log', 'plugins/targets', 'out'):
            os.makedirs(os.path.join(tmp, d), exist_ok=True)
        with open(os.path.join(tmp, 'plugins/targets/fake_target.py'), 'w') as f:
            f.write(TCC.FAKE_TARGET)
        self.port = TCC.free_port()
        conf = {'api_port': self.port, 'radius_bind': '127.0.0.1',
                'radius_auth_port': TCC.free_port(), 'radius_acct_port': TCC.free_port(),
                'ssh_gate_port': TCC.free_port(), 'node_name': 'acme01', 'upgrade_check': 0,
                'site_name': 'acme'}
        conf_path = os.path.join(tmp, 'config.json')
        with open(conf_path, 'w') as f:
            json.dump(conf, f)
        self.env = dict(os.environ, ACME_CONFIG=conf_path,
                        ACME_STATE=os.path.join(tmp, 'state'), ACME_RUN=os.path.join(tmp, 'run'),
                        ACME_LOGDIR=os.path.join(tmp, 'log'),
                        ACME_PLUGINS=os.path.join(tmp, 'plugins'),
                        ACME_STAY_ROOT='1', NO_COLOR='1', PYTHONDONTWRITEBYTECODE='1')
        self.proc = None
        self.token = ''
        self.session = ''

    def py(self, code: str) -> object:
        """Run Python against the daemon's database (`st` the store); the last line printed is
        JSON and comes back."""
        head = ('import sys, json, time; sys.path.insert(0, %r); import acme; '
                'from acmelib import engine as E; acme.load_config(); '
                'st = acme.Storage(acme.open_db()); E.HA_STORE["store"] = st; '
                'E.load_config(saved=st.settings_saved())\n' % ROOT)
        got = subprocess.run([sys.executable, '-c', head + code], env=self.env,
                             capture_output=True, text=True, timeout=180)
        if got.returncode != 0:
            raise RuntimeError('python against the daemon failed: %s' % got.stderr[-3000:])
        return json.loads(got.stdout.strip().splitlines()[-1])

    def start(self) -> None:
        """Make the account, start the daemon, wait for it and sign in."""
        self.py('st.add_account("tester", "fulladmin", %r); print(json.dumps(True))' % PASSWORD)
        self.proc = subprocess.Popen([sys.executable, os.path.join(ROOT, 'acme.py'), '--daemon'],
                                     env=self.env, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, cwd=self.tmp)
        wait_for('http://127.0.0.1:%d/api/health' % self.port, 60, self.proc)
        with open(os.path.join(self.tmp, 'run', 'api-token')) as f:
            self.token = f.read().strip()
        self.session = self.call('POST', '/api/auth/login',
                                 {'name': 'tester', 'password': PASSWORD})['token']

    def call(self, method: str, path: str, body: object = None) -> dict:
        """One request to the daemon's API; refused or failed raises."""
        req = urllib.request.Request('http://127.0.0.1:%d%s' % (self.port, path),
                                     data=json.dumps(body).encode() if body is not None else None,
                                     method=method)
        req.add_header('X-Acme-Token', self.token)
        req.add_header('Content-Type', 'application/json')
        if self.session:
            req.add_header('X-Acme-Session', self.session)
        with urllib.request.urlopen(req, timeout=120) as r:
            got = json.loads(r.read().decode())
        if isinstance(got, dict) and got.get('ok') is False:
            raise RuntimeError('%s %s: %s' % (method, path, got))
        return got

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(20)
            except subprocess.TimeoutExpired:
                self.proc.kill()


SEED = r'''
now = time.time()
D = 86400
rows = [('vpn', 3, 'failed', 'Webteam', ['vpn.example.test']),
        ('idrac-r740-02', 5, 'due', '', ['idrac-r740-02.mgmt.example.test']),
        ('portal', 9, 'renewing', 'Webteam', ['portal.example.test', 'www.example.test']),
        ('apps-wildcard', 12, 'ok', '', ['*.apps.example.test']),
        ('fw-edge01', 13, 'ok', '', ['fw-edge01.example.test']),
        ('mail', 27, 'ok', 'Webteam', ['mail.example.test', 'smtp.example.test']),
        ('intranet', 45, 'ok', '', ['intranet.corp.test']),
        ('shop', 70, 'ok', 'Webteam', ['shop.example.test']),
        ('api', 120, 'ok', '', ['api.example.test']),
        ('legacy', -5, 'expired', '', ['old.example.test'])]
for i in range(14):
    rows.append(('node%02d' % i, 30 + i * 17, 'ok', '' if i % 3 else 'Webteam',
                 ['node%02d.corp.test' % i]))
ids = {}
for n, d, state, o, names in rows:
    ids[n] = st.db.insert('certs', {'name': n, 'names': json.dumps(names), 'issuer': 'own',
        'state': state, 'not_before': now - 60 * D, 'not_after': now + d * D,
        'auto_renew': 0 if n == 'idrac-r740-02' else 1, 'cert_pem': 'kept', 'renew_days': 14,
        'enabled': 1, 'owner': o, 'created_by': 'tester', 'key_type': 'ec-256',
        'serial': '5DD2%06X' % (abs(hash(n)) % 0xFFFFFF)})
for n in ('intranet', 'mail', 'apps-wildcard'):
    st.db.insert('cert_deploys', {'cert_id': ids[n], 'target': 'fake1', 'enabled': 1,
                                  'state': 'ok', 'last_ok': now - 3600})
st.db.insert('cert_deploys', {'cert_id': ids['fw-edge01'], 'target': 'fake1', 'enabled': 1,
    'state': 'failed', 'last_error': 'HTTP 401 from the REST API', 'fails': 2})
jobs = [(60, 'renew', 'portal', '', 'running', None, 'waiting for the DNS-01 record to be seen'),
        (5400, 'deploy', 'fw-edge01', 'fake1', 'done', 0, 'HTTP 401 from the REST API'),
        (9800, 'deploy', 'mail', 'fake1', 'done', 1, 'written, the service reloaded'),
        (30500, 'renew', 'vpn', '', 'done', 0, 'the TXT record was not seen by 2 of 4 servers'),
        (58000, 'test', 'intranet', 'fake1', 'done', 1, 'HTTPS 443: the new certificate is served'),
        (72000, 'issue', 'shop', '', 'done', 1, 'issued by own')]
for ago, kind, cert, target, state, ok, said in jobs:
    st.db.insert('cert_jobs', {'ts': now - ago, 'kind': kind, 'cert_id': ids[cert],
        'target': target, 'node': 'acme01', 'state': state, 'ok': ok,
        'finished': None if state == 'running' else now - ago + 9, 'took_ms': 2300 + ago % 9000,
        'by_who': 'acme', 'said': said, 'steps': json.dumps([])})
print(json.dumps(True))
'''


def seed(d: Daemon) -> None:
    """Certificates in every state, a team, a target, jobs - what the pages show."""
    d.call('POST', '/api/cas/create', {'name': 'Corp Root', 'subject': {'CN': 'Corp Root CA'},
                                       'key_type': 'ec-256', 'days': 3650})
    d.call('POST', '/api/sources/save', {'name': 'own', 'kind': 'internal_ca',
                                         'config': {'ca': 'Corp Root', 'days': 90}})
    d.call('POST', '/api/teams/save', {'name': 'Webteam', 'members': []})
    d.call('POST', '/api/targets/save', {'name': 'fake1', 'kind': 'fake',
                                         'config': {'dir': os.path.join(d.tmp, 'out')}})
    d.py(SEED)


def wait_for(url: str, secs: float, proc: subprocess.Popen = None) -> None:
    """Until the URL answers (any HTTP status counts); a process that stops first raises."""
    end = time.time() + secs
    while time.time() < end:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError('stopped before %s answered' % url)
        try:
            urllib.request.urlopen(url, timeout=3)
            return
        except urllib.error.HTTPError:
            return
        except OSError:
            time.sleep(0.3)
    raise RuntimeError('%s did not answer within %d s' % (url, secs))


def serve_pages(d: Daemon) -> tuple:
    """A copy of web/ told where the test daemon's token is, served by `php -S`."""
    web = os.path.join(d.tmp, 'web')
    shutil.copytree(os.path.join(ROOT, 'web'), web)
    api_php = os.path.join(web, 'acme-api.php')
    with open(api_php, encoding='utf-8') as f:
        text = f.read()
    with open(api_php, 'w', encoding='utf-8') as f:
        f.write(text.replace('/run/acme/', os.path.join(d.tmp, 'run') + '/'))
    port = TCC.free_port()
    php = subprocess.Popen(['php', '-S', '127.0.0.1:%d' % port], cwd=web,
                           env=dict(os.environ, PHP_CLI_SERVER_WORKERS='4'),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_for('http://127.0.0.1:%d/admin/index.php' % port, 20, php)
    return php, 'http://127.0.0.1:%d' % port


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('outdir')
    ap.add_argument('--widths', default='1400,390')
    ap.add_argument('--themes', default='dark,light')
    ap.add_argument('--only', default='', help='tabs or panes to photograph, by name')
    ap.add_argument('--keep', action='store_true', help='leave the folder (and say where)')
    a = ap.parse_args()
    for tool in ('php', 'node'):
        if not shutil.which(tool):
            print('%s is not here' % tool, file=sys.stderr)
            return 2
    os.makedirs(a.outdir, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix='acme-gallery-')
    d = Daemon(tmp)
    php = None
    try:
        d.start()
        seed(d)
        php, base = serve_pages(d)
        drv = subprocess.run(['node', os.path.join(HERE, 'ui_gallery_page.js'), base, PASSWORD,
                              os.path.abspath(a.outdir), a.widths, a.themes, a.only],
                             cwd=ROOT, timeout=3600)
        return drv.returncode
    finally:
        if php is not None:
            php.terminate()
            php.wait(10)
        d.stop()
        if a.keep:
            print('kept: %s' % tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
