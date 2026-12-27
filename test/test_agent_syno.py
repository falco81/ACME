#!/usr/bin/env python3
"""acme-agent as a Synology DSM package (1.0.281, docs/agent-synology.md) - against a DSM in
memory (the same as the agentless target's tests): one account for both sides, the unit dsm
(the files the deployment wrote imported into DSM, replaced in place, services given, put back
when the import fails), the discovery of DSM's certificates, the NAS's facts, the window in DSM
(its CGI: an administrator only, commands pasted and sent, the DSM account kept on the NAS),
and the .spk."""
import base64
import http.server
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)
AGENT = os.path.join(ROOT, 'deploy', 'agent', 'acme_agent.py')
TMP = tempfile.mkdtemp(prefix='acme-syno-')
from test_target_synology import Dsm, svc  # noqa: E402


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


FAKE = {'d': Dsm()}


class DsmH(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0)
        u = urllib.parse.urlsplit(self.path)
        call = {'method': 'POST', 'url': self.path, 'body': self.rfile.read(n),
                'headers': {k: v for k, v in self.headers.items()}, 'path': u.path,
                'query': urllib.parse.parse_qs(u.query)}
        try:
            st, body = FAKE['d'].route(call)
        except OSError:
            self.close_connection = True
            return
        data = json.dumps(body).encode() if not isinstance(body, (bytes, str)) else \
            (body.encode() if isinstance(body, str) else body)
        self.send_response(st)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


PORT = free_port()
_srv = http.server.ThreadingHTTPServer(('127.0.0.1', PORT), DsmH)
threading.Thread(target=_srv.serve_forever, daemon=True).start()

VAR = os.path.join(TMP, 'var')
SYS = os.path.join(TMP, 'sys')
os.makedirs(os.path.join(SYS, 'etc.defaults'))
os.makedirs(os.path.join(SYS, 'proc', 'sys', 'kernel'))
with open(os.path.join(SYS, 'etc.defaults', 'VERSION'), 'w') as f:
    f.write('majorversion="7"\nminorversion="2"\nproductversion="7.2.2"\nbuildnumber="72806"\n'
            'smallfixnumber="3"\n')
with open(os.path.join(SYS, 'proc', 'sys', 'kernel', 'syno_hw_version'), 'w') as f:
    f.write('DS920+\n')
AUTH = os.path.join(TMP, 'authenticate.cgi')
with open(AUTH, 'w') as f:
    f.write('#!/bin/sh\n[ -n "$HTTP_COOKIE" ] || exit 1\necho "${HTTP_COOKIE#id=}"\n')
os.chmod(AUTH, 0o755)
ENV = {'ACME_AGENT_SYNO': '1', 'ACME_SYNO_VAR': VAR, 'ACME_SYNO_DSM': 'http://127.0.0.1:%d' % PORT,
       'ACME_SYNO_SYS': SYS, 'ACME_SYNO_WAIT': '0', 'ACME_SYNO_AUTH': AUTH,
       'ACME_SYNO_ADMINS': 'boss', 'ACME_AGENT_ETC': os.path.join(VAR, 'etc'),
       'ACME_AGENT_STATE': os.path.join(VAR, 'net'),
       'ACME_AGENT_ROOT_STATE': os.path.join(VAR, 'root'),
       'ACME_AGENT_RUN': os.path.join(VAR, 'run'), 'ACME_AGENT_NO_SYSTEMD': '1'}
os.environ.update(ENV)
spec = importlib.util.spec_from_file_location('acme_agent_syno_test', AGENT)
AG = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AG)
SY = AG.SYNO
CERTS = os.path.join(VAR, 'certs')
ME = SY.account()


def tearDownModule():
    _srv.shutdown()
    shutil.rmtree(TMP, ignore_errors=True)


def pem_pair(name='www.example.test'):
    d = tempfile.mkdtemp(dir=TMP)
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                    'ec_paramgen_curve:P-256', '-nodes', '-days', '30', '-subj', '/CN=' + name,
                    '-keyout', os.path.join(d, 'k'), '-out', os.path.join(d, 'c')],
                   check=True, capture_output=True)
    with open(os.path.join(d, 'c')) as f, open(os.path.join(d, 'k')) as g:
        return f.read(), g.read()


def policy(lines):
    AG.cmd_init()
    AG._write(AG.POLICY, AG.POLICY_HEAD + '\n'.join(lines) + '\n', 0o644)


def set_account(**kw):
    os.makedirs(AG.STATE, exist_ok=True)
    acct = {'user': 'acme', 'password': 'pw'}
    acct.update(kw)
    AG._write(os.path.join(AG.STATE, 'dsm.json'), json.dumps(acct), 0o600)


def job(cert, key, name='acme-www.example.test', services='', mode='keep'):
    b = lambda s: base64.b64encode(s.encode()).decode()     # noqa: E731
    return {'files': [{'path': os.path.join(CERTS, 'www.crt'), 'mode': 0o600, 'owner': ME,
                       'format': 'cert-pem', 'data': b(cert)},
                      {'path': os.path.join(CERTS, 'www.key'), 'mode': 0o600, 'owner': ME,
                       'format': 'key-pem', 'data': b(key)}],
            'stale': [], 'script': None, 'pre': [], 'test': [], 'post': [],
            'reload': [{'unit': 'dsm', 'verb': 'import'}], 'skip_same': True,
            'env': {'ACME_DSM_NAME': name, 'ACME_DSM_SERVICES': services, 'ACME_DSM_MODE': mode}}


RECOMMENDED = None


class Hook(unittest.TestCase):
    def test_platform_and_one_account(self):
        self.assertEqual(AG.PLATFORM, 'synology')
        self.assertTrue(AG.SOLO)
        self.assertEqual(AG.agent_ids(), (os.getuid(), os.getgid()))
        self.assertEqual(AG.norm_unit('dsm'), 'dsm')
        self.assertEqual(AG.norm_unit('DSM.service'), 'dsm')
        self.assertRaises(AG.Refused, AG.norm_unit, 'nginx')

    def test_policy_lines_as_anywhere(self):
        pol = AG.parse_policy('allow unit dsm import\nallow file %s owner=%s mode=0600\n'
                              'allow discover\nallow self-update' % (CERTS, ME))
        self.assertEqual(pol['problems'], [])
        self.assertEqual(pol['units'], {'dsm': ['import']})
        bad = AG.parse_policy('allow unit dsm restart')
        self.assertTrue(bad['problems'])
        # the recommended lines read back without a problem
        self.assertEqual(AG.parse_policy('\n'.join(SY.recommended()))['problems'], [])

    def test_owner_only_its_own(self):
        self.assertEqual(AG.owner_ids(ME.split(':')[0], 'whatever'), (os.getuid(), os.getgid()))
        self.assertRaises(AG.Refused, AG.owner_ids, 'nobody' if os.getuid() else 'daemon', 'x')

    def test_command_line_dsm_import(self):
        self.assertEqual(SY.syno_op({'argv': ['dsm', 'import']}), {'unit': 'dsm',
                                                                   'verb': 'import'})
        self.assertEqual(AG.op_words({'unit': 'dsm', 'verb': 'import'}), 'dsm import')

    def test_facts(self):
        f = AG.system_info(True)[0]
        self.assertEqual(f['platform'], 'synology')
        self.assertEqual(f['os'], 'Synology DSM 7.2.2-72806 Update 3 (DS920+)')
        self.assertEqual(f['model'], 'DS920+')


class Deploy(unittest.TestCase):
    def setUp(self):
        FAKE['d'] = Dsm()
        FAKE['d'].certs[0]['services'].append(svc('FTPS', 'ftpd', 'ftpd'))
        FAKE['d'].certs[0]['services'] = [svc('DSM Desktop Service'),
                                          svc('FTPS', 'ftpd', 'ftpd')]
        policy(['allow file %s owner=%s mode=0600' % (CERTS, ME), 'allow unit dsm import'])
        set_account()
        self.root = AG.Root()

    def run_job(self, args):
        return AG.Deploy(self.root, args, {'id': 'j'}).run()

    def test_imported_then_replaced_in_place(self):
        c, k = pem_pair()
        got = self.run_job(job(c, k, services='FTPS'))
        self.assertTrue(got['ok'], got)
        d = FAKE['d']
        new = [x for x in d.certs if x['desc'] == 'acme-www.example.test']
        self.assertEqual(len(new), 1)
        self.assertEqual([s['display_name'] for s in new[0]['services']], ['FTPS'])
        words = ' '.join(w for _lv, w in got['steps'])
        self.assertIn('dsm import - imported "acme-www.example.test", FTPS uses it', words)
        imp = [x for x in d.log if x[0] == 'SYNO.Core.Certificate' and x[1] == 'import'][-1]
        self.assertIn('BEGIN CERTIFICATE', imp[3]['cert'])
        self.assertIn('PRIVATE KEY', imp[3]['key'])
        # a renewal: the same one replaced (its id kept), FTPS stays with it
        c2, k2 = pem_pair()
        got = self.run_job(job(c2, k2))
        self.assertTrue(got['ok'], got)
        again = [x for x in d.certs if x['desc'] == 'acme-www.example.test']
        self.assertEqual(len(again), 1)
        self.assertEqual(again[0]['id'], new[0]['id'])
        self.assertEqual([s['display_name'] for s in again[0]['services']], ['FTPS'])
        imp = [x for x in d.log if x[0] == 'SYNO.Core.Certificate' and x[1] == 'import'][-1]
        self.assertEqual(imp[3]['id'], new[0]['id'])

    def test_written_through_the_package_folder_link(self):
        """1.0.293: /var/packages/acmeagent/var is a link to /volumeN/@appdata/acmeagent and
        the policy holds the real folder: the deployment names the link, the agent writes the
        real folder (never walking the link) and imports."""
        real = os.path.join(TMP, 'volume1-appdata')
        os.makedirs(os.path.join(real, 'certs'), exist_ok=True)
        link = os.path.join(TMP, 'pkg-var-link')
        if not os.path.islink(link):
            os.symlink(real, link)
        policy(['allow file %s owner=%s mode=0600' % (os.path.join(real, 'certs'), ME),
                'allow unit dsm import'])
        c, k = pem_pair()
        j = job(c, k)
        # sealed as acme seals it: for the path it names (through the link) - 1.0.295
        import secrets as _sec
        from acmelib.certs import agents as ACMEG
        priv = _sec.token_bytes(32)
        AG._write(os.path.join(AG.ROOT_STATE, 'enc.key'), priv.hex(), 0o600)
        pub = base64.b64encode(AG.x25519_public(priv)).decode()
        aid = AG.Root().conf().get('agent_id') or ''
        for f in j['files']:
            f['path'] = f['path'].replace(CERTS, os.path.join(link, 'certs'))
            f['sealed'] = ACMEG.seal(pub, aid, 'file ' + f['path'],
                                     base64.b64decode(f.pop('data')))
        was = SY.CERTS
        SY.CERTS = os.path.join(link, 'certs')          # as on the NAS: the package's link
        try:
            got = self.run_job(j)
        finally:
            SY.CERTS = was
        self.assertTrue(got['ok'], got)
        self.assertTrue(os.path.isfile(os.path.join(real, 'certs', 'www.crt')))
        self.assertTrue([x for x in FAKE['d'].certs if x['desc'] == 'acme-www.example.test'])
        # another folder behind a link is still refused
        other = os.path.join(TMP, 'elsewhere')
        os.makedirs(other, exist_ok=True)
        j = job(c, k)
        for f in j['files']:
            f['path'] = os.path.join(other, os.path.basename(f['path']))
        with self.assertRaises(AG.Refused):
            self.run_job(j)

    def test_the_same_files_nothing_run(self):
        c, k = pem_pair()
        self.assertTrue(self.run_job(job(c, k))['ok'])
        n = len(FAKE['d'].log)
        got = self.run_job(job(c, k))
        self.assertTrue(got.get('unchanged'), got)
        self.assertEqual(len(FAKE['d'].log), n)

    def test_import_failing_puts_the_files_back(self):
        c, k = pem_pair()
        self.assertTrue(self.run_job(job(c, k))['ok'])
        c2, k2 = pem_pair()
        got = self.run_job(job(c2, k2, services='No Such Service'))
        self.assertFalse(got['ok'])
        self.assertIn('no service called No Such Service', got['said'])
        with open(os.path.join(CERTS, 'www.crt')) as f:
            self.assertEqual(f.read(), c)               # the previous file is back

    def test_no_account(self):
        os.unlink(os.path.join(AG.STATE, 'dsm.json'))
        c, k = pem_pair()
        got = self.run_job(job(c, k))
        self.assertFalse(got['ok'])
        self.assertIn('no DSM account is set up', got['said'])

    def test_not_allowed_without_the_line(self):
        policy(['allow file %s owner=%s mode=0600' % (CERTS, ME)])
        c, k = pem_pair()
        with self.assertRaises(AG.Refused) as e:
            self.run_job(job(c, k))
        self.assertIn('acme-agent allow unit dsm import', [n['allow'] for n in e.exception.needs])

    def test_a_new_one_each_time(self):
        c, k = pem_pair()
        got = self.run_job(job(c, k, name='acme-www-20270101', services='FTPS', mode='new'))
        self.assertTrue(got['ok'], got)
        c2, k2 = pem_pair()
        args = job(c2, k2, name='acme-www-20270301', mode='new')
        args['env']['ACME_DSM_PREFIX'] = 'acme-www-'
        args['env']['ACME_DSM_KEEP'] = '0'
        got = self.run_job(args)
        self.assertTrue(got['ok'], got)
        d = FAKE['d']
        descs = [x['desc'] for x in d.certs]
        self.assertIn('acme-www-20270301', descs)
        self.assertNotIn('acme-www-20270101', descs)       # its services followed, then removed
        new = next(x for x in d.certs if x['desc'] == 'acme-www-20270301')
        self.assertEqual([s['display_name'] for s in new['services']], ['FTPS'])


class Discovery(unittest.TestCase):
    def test_dsm_certificates(self):
        FAKE['d'] = Dsm()
        set_account()
        got = AG.discover_linux(AG.parse_policy('allow discover'), ['dsm'])
        cards = [f for f in got['found'] if f['kind'] == 'dsm']
        self.assertEqual(len(cards), 2)
        self.assertEqual(cards[0]['dsm_desc'], 'synology default')
        self.assertEqual(cards[0]['listen'], ['DSM Desktop Service', 'FTPS'])
        self.assertTrue(cards[0]['dsm_default'])
        self.assertEqual(cards[0]['unit'], 'dsm')
        self.assertEqual(cards[0]['reload'], 'dsm import')
        self.assertEqual(got['suite']['name'], 'Synology DSM')

    def test_without_account_said(self):
        try:
            os.unlink(os.path.join(AG.STATE, 'dsm.json'))
        except FileNotFoundError:
            pass
        got = AG.discover_linux(AG.parse_policy('allow discover'), ['dsm'])
        self.assertIn('no DSM account', got['skipped'][0]['why'])


def cgi(method='GET', action='', body=None, user='boss', header=True):
    env = dict(os.environ, REQUEST_METHOD=method,
               QUERY_STRING='a=%s' % action if action else '')
    if user:
        env['HTTP_COOKIE'] = 'id=' + user
    data = json.dumps(body or {}).encode() if body is not None else b''
    if body is not None:
        env.update(CONTENT_LENGTH=str(len(data)), CONTENT_TYPE='application/json')
        if header:
            env['HTTP_X_ACME'] = '1'
    p = subprocess.run([sys.executable, '-I', AGENT, 'syno', 'cgi'], input=data, env=env,
                       capture_output=True, timeout=120)
    head, _, rest = p.stdout.partition(b'\r\n\r\n')
    st = int(head.split(b'\r\n')[0].split()[1])
    return st, head.decode(), rest


class Window(unittest.TestCase):
    def setUp(self):
        FAKE['d'] = Dsm()
        policy([])

    def test_page_and_state(self):
        st, head, body = cgi()
        self.assertEqual(st, 200)
        self.assertIn('text/html', head)
        self.assertIn(b'acme agent', body)
        st, _h, body = cgi(action='state')
        self.assertEqual(st, 200)
        s = json.loads(body)
        self.assertEqual(s['dsm']['model'], 'DS920+')
        self.assertIn('allow unit dsm import', s['recommended'])

    def test_only_an_administrator(self):
        self.assertEqual(cgi(action='state', user='guest')[0], 403)
        self.assertEqual(cgi(action='state', user=None)[0], 403)

    def test_commands_pasted_and_sent(self):
        st, _h, _b = cgi('POST', 'commands', {'text': 'sudo acme-agent allow unit dsm import'},
                         header=False)
        self.assertEqual(st, 400)                     # not a request of the window's page
        st, _h, body = cgi('POST', 'commands', {'text': 'sudo acme-agent allow unit dsm import\n'
                                                        'acme-agent allow self-update\n'
                                                        'acme-agent allow unit nginx restart'})
        r = json.loads(body)
        self.assertEqual([x['ok'] for x in r['results']], [True, True, False])
        with open(AG.POLICY) as f:
            text = f.read()
        self.assertIn('allow unit dsm import', text)
        self.assertIn('allow self-update', text)

    def test_audit_chain_and_audit_on_both_taken(self):
        # 1.0.288: "The lines for this NAS" gave "acme-agent audit chain" - refused by the window
        st, _h, body = cgi('POST', 'commands', {'text': 'acme-agent audit chain'})
        r = json.loads(body)
        self.assertTrue(r['results'][0]['ok'], body)
        with open(AG.POLICY) as f:
            self.assertIn('audit chain', f.read())
        st, _h, body = cgi('POST', 'commands', {'text': 'acme-agent audit on'})
        self.assertTrue(json.loads(body)['results'][0]['ok'], body)

    def test_policy_apply_block_as_acme_gives_it(self):
        block = ("sudo acme-agent policy apply - <<'EOF'\nallow unit dsm import\nallow discover\n"
                 "EOF\n")
        st, _h, body = cgi('POST', 'commands', {'text': block})
        self.assertTrue(json.loads(body)['ok'], body)
        with open(AG.POLICY) as f:
            self.assertIn('allow discover', f.read())

    def test_account_kept_with_its_device_token(self):
        FAKE['d'].otp_needed = True
        st, _h, body = cgi('POST', 'account', {'user': 'acme', 'password': 'pw'})
        self.assertFalse(json.loads(body)['ok'])
        self.assertIn('2-step verification', json.loads(body)['error'])
        st, _h, body = cgi('POST', 'account', {'user': 'acme', 'password': 'pw',
                                               'otp': '123456'})
        r = json.loads(body)
        self.assertTrue(r['ok'], r)
        with open(os.path.join(AG.STATE, 'dsm.json')) as f:
            kept = json.load(f)
        self.assertEqual(kept['device_id'], 'dev-1')
        self.assertNotIn('otp', kept)
        self.assertEqual(os.stat(os.path.join(AG.STATE, 'dsm.json')).st_mode & 0o777, 0o600)
        st, _h, body = cgi(action='state')
        self.assertNotIn('pw', json.dumps(json.loads(body)['dsm_account']))
        st, _h, body = cgi(action='certs')
        self.assertEqual(len(json.loads(body)['certs']), 2)


class Spk(unittest.TestCase):
    def test_templates_and_package(self):
        spec2 = importlib.util.spec_from_file_location('syno_spk', os.path.join(
            ROOT, 'tools', 'syno_spk.py'))
        m = importlib.util.module_from_spec(spec2)
        spec2.loader.exec_module(m)
        self.assertEqual(m.check(), [])
        agent = os.path.join(TMP, 'agent.tar.gz')
        AG.build_package(agent, '1.0.281')
        out = m.build(os.path.join(TMP, 'a.spk'), '1.0.281', agent, epoch=1700000000)
        import io
        import tarfile
        with tarfile.open(out) as t:
            names = t.getnames()
            info = t.extractfile('INFO').read().decode()
            pkg = t.extractfile('package.tgz').read()
        for n in ('INFO', 'package.tgz', 'scripts/start-stop-status', 'conf/privilege',
                  'PACKAGE_ICON.PNG', 'PACKAGE_ICON_256.PNG'):
            self.assertIn(n, names)
        self.assertIn('package="acmeagent"', info)
        self.assertIn('version="1.0.281-0001"', info)
        with tarfile.open(fileobj=io.BytesIO(pkg), mode='r:gz') as t:
            inner = t.getnames()
        for n in ('lib/acme_agent.py', 'lib/acme_agent_syno.py', 'lib/acme_agent_syno_panel.html',
                  'lib/MANIFEST', 'lib/release', 'ui/index.cgi', 'ui/config', 'acme-env.sh'):
            self.assertIn(n, inner)
        # the same build twice: the same bytes
        out2 = m.build(os.path.join(TMP, 'b.spk'), '1.0.281', agent, epoch=1700000000)
        with open(out, 'rb') as f, open(out2, 'rb') as g:
            self.assertEqual(f.read(), g.read())



class LibKept(unittest.TestCase):
    def test_update_kept_newer_copied(self):
        img = os.path.join(TMP, 'img')
        os.makedirs(img, exist_ok=True)
        for n, t in (('acme_agent.py', '#1'), ('release', '1.0.300\n')):
            with open(os.path.join(img, n), 'w') as f:
                f.write(t)
        old = SY.__file__
        try:
            SY.__file__ = os.path.join(img, 'acme_agent_syno.py')
            lib = SY._lib_ready()
            self.assertEqual(lib, os.path.join(VAR, 'lib'))
            with open(os.path.join(lib, 'release')) as f:
                self.assertEqual(f.read().strip(), '1.0.300')
            # an update from acme (newer) is kept; an older package does not overwrite it
            with open(os.path.join(lib, 'release'), 'w') as f:
                f.write('1.0.400\n')
            SY._lib_ready()
            with open(os.path.join(lib, 'release')) as f:
                self.assertEqual(f.read().strip(), '1.0.400')
        finally:
            SY.__file__ = old
            shutil.rmtree(os.path.join(VAR, 'lib'), ignore_errors=True)


class WindowInDsm(unittest.TestCase):
    """1.0.282: DSM opens it as its own window (appWindow), and a refusal says why."""

    def test_config_opens_a_window(self):
        with open(os.path.join(ROOT, 'deploy', 'synology', 'ui', 'config')) as f:
            cfg = json.load(f)['acmeagent.js']
        app = cfg['SYNO.SDS.AcmeAgent.Application']
        self.assertEqual(app['type'], 'app')
        self.assertFalse(app['allUsers'])
        self.assertEqual(cfg[app['appWindow']]['type'], 'lib')
        with open(os.path.join(ROOT, 'deploy', 'synology', 'ui', 'acmeagent.js')) as f:
            js = f.read()
        self.assertIn('extend: "SYNO.SDS.AppWindow"', js)
        self.assertIn('webman/3rdparty/acmeagent/index.cgi', js)

    def test_refusal_says_why(self):
        env = dict(os.environ)
        try:
            os.environ.pop('HTTP_COOKIE', None)
            os.environ['QUERY_STRING'] = 'a=state'
            self.assertIsNone(SY.signed_in_admin())
            self.assertIn('SynoToken', SY.WHY)
            os.environ['HTTP_COOKIE'] = 'id=nobody'
            os.environ['QUERY_STRING'] = 'a=state&SynoToken=x'
            self.assertIsNone(SY.signed_in_admin())
            self.assertEqual(SY.WHY, 'nobody is not in the group administrators')
            os.environ['HTTP_COOKIE'] = 'id=boss'
            self.assertEqual(SY.signed_in_admin(), 'boss')
        finally:
            os.environ.clear()
            os.environ.update(env)


class UpdateFromAcme(unittest.TestCase):
    """acme's push (op update): the signed package checked, written to VAR/lib, both sides and
    the package's own process started again in it."""

    def test_signed_update_lands_in_var_lib(self):
        import base64, subprocess
        from unittest import mock
        d = os.path.join(TMP, 'upd')
        os.makedirs(os.path.join(d, 'keys'), exist_ok=True)
        k = os.path.join(d, 'r.key')
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'ed25519', '-out', k], check=True,
                       capture_output=True)
        subprocess.run(['openssl', 'pkey', '-in', k, '-pubout', '-out',
                        os.path.join(d, 'keys', 'acme-release-t.pub')], check=True,
                       capture_output=True)
        with open(os.path.join(d, 'keys', 'acme-release-t.pub')) as fh:
            der = base64.b64decode(''.join(fh.read().split('-----')[2].split()))
        dest = os.path.join(d, 'agent.tar.gz')
        AG.build_package(dest, '99.0.0', key=k, keys_dir=os.path.join(d, 'keys'))
        with open(dest, 'rb') as fh:
            raw = fh.read()
        lib = os.path.join(VAR, 'lib')
        os.makedirs(lib, exist_ok=True)
        T = AG
        with mock.patch.object(T, 'release_keys', return_value={'acme-release-t': der[12:]}), \
                mock.patch.object(T, 'lib_dir', return_value=lib), \
                mock.patch.object(T, 'policy_load',
                                  return_value=({'self_update': True}, '', 0)):
            top, files = T.read_package(raw)
            self.assertEqual(T.verify_package(top, dict(files))[0], '99.0.0')
            for n in ('acme_agent_syno.py', 'acme_agent_syno_panel.html'):
                self.assertIn(n, files)
            T.install_files(lib, files, T.AGENT_FILES + ('release',))
        self.assertEqual(SY._lib_version(lib), '99.0.0')
        self.assertTrue(os.path.isfile(os.path.join(lib, 'acme_agent_syno.py')))
        shutil.rmtree(lib, ignore_errors=True)

    def test_spk_names_the_passive_port(self):
        import importlib.util as iu, tarfile, io
        sp = iu.spec_from_file_location('syno_spk_t', os.path.join(ROOT, 'tools', 'syno_spk.py'))
        m = iu.module_from_spec(sp)
        sp.loader.exec_module(m)
        agent = os.path.join(TMP, 'agent2.tar.gz')
        AG.build_package(agent, '1.0.281')
        out = m.build(os.path.join(TMP, 't.spk'), '1.0.281', agent, epoch=1700000000)
        with tarfile.open(out) as t:
            names = t.getnames()
            self.assertIn('conf/resource', names)
            res = json.loads(t.extractfile('conf/resource').read())
            self.assertEqual(res['port-config']['protocol-file'], 'port_conf/acmeagent.sc')
            inner = tarfile.open(fileobj=io.BytesIO(t.extractfile('package.tgz').read()))
            sc = inner.extractfile('port_conf/acmeagent.sc').read().decode()
            self.assertIn('dst.ports="8446/tcp"', sc)


class Server(unittest.TestCase):
    """acme's side: the kind agent_synology, its checks, its discovery cards, its package."""

    @classmethod
    def setUpClass(cls):
        import acme  # noqa: F401
        from acmelib.certs import agents, agent_discover
        cls.G, cls.D = agents, agent_discover

    def test_checks_are_the_nas_agents(self):
        m = self.G.agent_mod_for('synology')
        self.assertEqual(m.PLATFORM, 'synology')
        part = {'files': [], 'stale': [], 'pre': [], 'test': [], 'post': [], 'script': None,
                'reload': [{'unit': 'dsm', 'verb': 'import', 'syno': True}]}
        with self.assertRaises(m.Refused) as e:
            m.plan_check(m.parse_policy(''), part)
        self.assertEqual([n['allow'] for n in e.exception.needs],
                         ['acme-agent allow unit dsm import'])
        m.plan_check(m.parse_policy('allow unit dsm import'), part)
        self.assertEqual(self.G.enroll_kind_of('synology'), 'agent_synology')
        self.assertEqual(self.G.enroll_kind_of('synology', ['agent']), 'agent')
        self.assertEqual(self.G.enroll_kind_of('linux'), 'agent')

    def test_target_plan(self):
        sys.path.insert(0, HERE)
        import test_targets as T
        T.setUpModule()
        try:
            class Ctx(T.FakeCtx):
                def agent_seal(self, label, data):
                    return 'SEALED'

                def agent_info(self, target=None):
                    return {'system': {'account': 'acmeagent:users'}}
            t = T.make('agent_synology', {}, Ctx([]))
            b = T.FakeBundle()
            for opts, env in (({}, {'ACME_DSM_NAME': 'acme-www.example.test', 'ACME_DSM_MODE':
                                    'keep', 'ACME_DSM_SERVICES': ''}),
                              ({'desc': 'NAS', 'bind': 'FTPS'}, {'ACME_DSM_NAME': 'NAS',
                                                                  'ACME_DSM_SERVICES': 'FTPS'}),
                              ({'cert_mode': 'new'}, {'ACME_DSM_MODE': 'new',
                                                      'ACME_DSM_SERVICES': 'System default',
                                                      'ACME_DSM_PREFIX':
                                                      'acme-www.example.test-'})):
                o = t._syno_options(b, opts)
                r = t.resolved(b, o)
                a = t.plan(b, opts, r, [b'x' for _ in r['files']])
                self.assertEqual(a['reload'], [{'unit': 'dsm', 'verb': 'import', 'syno': True}])
                self.assertEqual({f['owner'] for f in a['files']}, {'acmeagent:users'})
                self.assertTrue(all(f['path'].startswith(
                    '/var/packages/acmeagent/var/certs/') for f in a['files']))
                self.assertEqual(sorted(f['format'] for f in a['files']),
                                 ['cert-pem', 'chain-pem', 'key-pem'])
                for k, v in env.items():
                    self.assertEqual(a['env'][k], v, k)
            from acmelib.plugins.targets import agent as AT
            self.assertEqual(AT.op_words({'unit': 'dsm', 'verb': 'import', 'syno': True}),
                             'dsm import')
            self.assertEqual(AT._allow_of({'unit': 'dsm', 'verb': 'import', 'syno': True}),
                             'acme-agent allow unit dsm import')
            # the agentless target's defaults are kept: one certificate, its name automatic
            f = {x['key']: x for x in t.deploy_fields}
            self.assertEqual(f['cert_mode']['default'], 'keep')
            self.assertEqual(f['desc']['empty_label'], 'automatic: acme-<certificate name>')
        finally:
            T.tearDownModule()

    def test_discovery_cards(self):
        FAKE['d'] = Dsm()
        set_account()
        raw = AG.discover_linux(AG.parse_policy('allow discover'), ['dsm'])
        raw = dict(raw, platform='synology', kinds=['dsm'])
        got = self.D.clean(raw)
        self.assertEqual(got['platform'], 'synology')
        c = next(f for f in got['found'] if f['kind'] == 'dsm')
        self.assertEqual(c['dsm_desc'], 'synology default')
        self.assertEqual(c['account'], ME)
        self.assertEqual(self.D.prefill(c, 'synology'),
                         {'cert_mode': 'keep', 'desc': 'synology default', 'bind': '',
                          'default': False})
        allows = [i['allow'] for i in self.D.items(c, 'synology')]
        self.assertEqual(allows, ['acme-agent allow file /var/packages/acmeagent/var/certs '
                                  '--owner %s --mode 0600' % ME,
                                  'acme-agent allow unit dsm import'])
        self.assertEqual(self.D.known_kinds('synology'), ('dsm', 'files'))
        self.assertEqual(got['suite']['name'], 'Synology DSM')

    def test_package(self):
        got, why = self.G.package_synology()
        self.assertIsNone(why)
        self.assertTrue(got['name'].endswith('-synology.spk'))
        import tarfile
        with tarfile.open(got['path']) as t:
            self.assertIn('package.tgz', t.getnames())


class CatalogueRefresh(unittest.TestCase):
    """1.0.299: after acme updated the agent, Package Center asked to read its catalogues
    again - once a version, only when DSM's package is older, never an error."""
    class PkgDsm(Dsm):
        def route(self, call):
            body = (call['body'] or b'').decode()
            if 'SYNO.Core.Package.Server' in body:
                p = {k: v[0] for k, v in urllib.parse.parse_qs(body).items()}
                self.log.append((p.get('api'), p.get('method'), call['path'], p, {}))
                return self.ok({'packages': []})
            return Dsm.route(self, call)

    def setUp(self):
        FAKE['d'] = self.PkgDsm()
        set_account()
        self.info = os.path.join(os.path.dirname(os.path.normpath(VAR)), 'INFO')
        for p in (os.path.join(VAR, 'catalogue-refreshed'),):
            if os.path.exists(p):
                os.unlink(p)

    def tearDown(self):
        if os.path.exists(self.info):
            os.unlink(self.info)

    def calls(self):
        return [x for x in FAKE['d'].log if x[0] == 'SYNO.Core.Package.Server']

    def test_once_when_the_package_is_older(self):
        with open(self.info, 'w') as f:
            f.write('package="acmeagent"\nversion="0.0.1-0001"\n')
        said = SY.refresh_catalogue()
        self.assertIn('read its catalogues again', said)
        c = self.calls()
        self.assertEqual(len(c), 1)
        self.assertEqual((c[0][1], c[0][3].get('blforcereload'), c[0][3].get('blloadothers')),
                         ('list', 'true', 'true'))
        self.assertEqual(SY.refresh_catalogue(), '')          # once a version
        self.assertEqual(len(self.calls()), 1)

    def test_not_when_the_same_or_no_account(self):
        with open(self.info, 'w') as f:
            f.write('version="%s-0001"\n' % AG.VERSION)
        self.assertEqual(SY.refresh_catalogue(), '')
        with open(self.info, 'w') as f:
            f.write('version="0.0.1-0001"\n')
        os.unlink(os.path.join(AG.STATE, 'dsm.json'))
        self.assertEqual(SY.refresh_catalogue(), '')
        self.assertEqual(self.calls(), [])

    def test_dsm_refusing_is_words_not_an_error(self):
        with open(self.info, 'w') as f:
            f.write('version="0.0.1-0001"\n')
        set_account(password='wrong')
        said = SY.refresh_catalogue()
        self.assertIn('not refreshed', said)
        self.assertFalse(os.path.exists(os.path.join(VAR, 'catalogue-refreshed')))


class AllowFileWords(unittest.TestCase):
    """1.0.283: owner=/mode= as the policy writes them were dropped (root:root 0644 allowed)."""

    def test_owner_and_mode_words(self):
        import importlib.util
        sp = importlib.util.spec_from_file_location('acme_agent_words', os.path.join(
            ROOT, 'deploy', 'agent', 'acme_agent.py'))
        AG = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(AG)
        d = tempfile.mkdtemp()
        try:
            got = AG.policy_words(['file', d, 'owner=acmeagent:acmeagent', 'mode=0600'])
            self.assertIn('owner=acmeagent:acmeagent mode=0600', got)
            got = AG.policy_words(['file', d, '--owner', 'a:b', '--mode', '0640'])
            self.assertIn('owner=a:b mode=0640', got)
            with self.assertRaises(SystemExit):
                AG.policy_words(['file', d, 'mode=9999'])
        finally:
            os.rmdir(d)

if __name__ == '__main__':
    unittest.main()
