#!/usr/bin/env python3
"""acme-agent in Home Assistant's app (1.0.222, docs/agent-homeassistant.md) - against a fake of
the Supervisor's API: its units (core, addon:SLUG), configuration.yaml's http: block edited and
put back, HTTPS switched on (Home Assistant itself, the NGINX proxy app) and rolled back when Home
Assistant does not answer on https, the discovery, the panel's API, the redirect of port 80."""
import http.server
import importlib.util
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
AGENT = os.path.join(ROOT, 'deploy', 'agent', 'acme_agent.py')
TMP = tempfile.mkdtemp(prefix='acme-ha-')


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Sup(object):
    """The Supervisor's API as far as the agent uses it."""
    def __init__(self):
        self.reset()

    def reset(self):
        self.calls = []
        self.check_ok = True
        self.core = {'version': '2026.12.2', 'port': 8123, 'ssl': False}
        self.addons = {}
        self.api_up = True
        self.on_restart = None
        self.busy = False
        self.refuse_restart = False
        self.nginx_fails = False

    def _ngx_on(self):
        return (self.addons.get('core_nginx_proxy') or {}).get('state') == 'started'

    def answer(self, method, path, body):
        self.calls.append((method, path, body))
        if path == '/info':
            return {'homeassistant': '2026.12.2', 'supervisor': '2026.12.4', 'hassos': '18.4',
                    'machine': 'generic-x86-64'}
        if path == '/os/info':
            return {'version': '18.4'}
        if path == '/core/info':
            return dict(self.core)
        if path == '/core/check':
            if not self.check_ok:
                return 400, {'result': 'error', 'message': 'Invalid config for http'}
            return {}
        if path == '/jobs/info':
            return {'jobs': [{'name': 'home_assistant_core_stop', 'done': False,
                              'child_jobs': []}] if self.busy else []}
        if path == '/core/start' and self.refuse_restart:
            return 400, {'result': 'error',
                         'message': 'Another job is running for job group home_assistant_core'}
        if path == '/core/restart' and (self.busy or self.refuse_restart):
            return 400, {'result': 'error',
                         'message': 'Another job is running for job group home_assistant_core'}
        if path == '/core/stop' and self.busy:
            return 400, {'result': 'error',
                         'message': 'Another job is running for job group home_assistant_core'}
        if path in ('/core/stop', '/core/start'):
            self.core['running'] = path == '/core/start'
            # 1.0.250: as on a real machine - Home Assistant's https on 443 fails while the
            # NGINX app holds it ("address in use"): it does not answer as set up
            self.core['http_failed'] = path == '/core/start' and bool(self.core.get('ssl')) \
                and self._ngx_on()
            return {}
        if path == '/core/restart':
            if self.on_restart:
                self.on_restart()
            return {}
        if path == '/core/options':
            self.core.update(body or {})
            return {}
        if path == '/core/api/':
            # as on a real Supervisor for an app without homeassistant_api (1.0.247): refused
            # whether Home Assistant runs or not - nothing may depend on it
            return 401, {'result': 'error', 'message': 'Unauthorized'}
        if path.startswith('/store/addons/') and path.endswith('/install'):
            slug = path.split('/')[3]
            self.addons[slug] = {'state': 'stopped', 'options': {}, 'network': {'443/tcp': 443}}
            return {}
        if path.startswith('/addons/'):
            parts = path.split('/')
            slug, what = parts[2], parts[3]
            a = self.addons.get(slug)
            if a is None:
                return 400, {'result': 'error', 'message': 'App is not installed'}
            if what == 'info':
                return dict(a)
            if what in ('restart', 'start'):
                # 1.0.250: 443 and 80 held by Home Assistant's own https and this app's redirect
                if self.nginx_fails or (self.core.get('ssl') and self.core.get('running', True)):
                    return 400, {'result': 'error', 'message': 'Cannot start app %s because '
                                 'port 80 is already in use' % slug}
                a['state'] = 'started'
                return {}
            if what == 'stop':
                a['state'] = 'stopped'
                return {}
            if what == 'options':
                a['options'] = dict((body or {}).get('options') or a['options'])
                if 'boot' in (body or {}):
                    a['boot'] = body['boot']
                if (body or {}).get('network'):
                    a['network'] = dict(body['network'])
                return {}
        return 404, {'result': 'error', 'message': 'no such call'}


SUP = Sup()


class SupH(http.server.BaseHTTPRequestHandler):
    def _go(self, method):
        if self.headers.get('Authorization') != 'Bearer tok':
            self.send_response(401)
            self.end_headers()
            return
        n = int(self.headers.get('Content-Length') or 0)
        body = json.loads(self.rfile.read(n) or b'null') if n else None
        got = SUP.answer(method, self.path, body)
        code = 200
        if isinstance(got, tuple):
            code, got = got
        if isinstance(got, str):
            data = got.encode()
        elif isinstance(got, dict) and got.get('result') == 'error':
            data = json.dumps(got).encode()
        else:
            data = json.dumps({'result': 'ok', 'data': got}).encode()
        self.send_response(code)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._go('GET')

    def do_POST(self):
        self._go('POST')

    def log_message(self, *a):
        pass


SUP_PORT = free_port()
HTTPS_PORT = free_port()
HA_PORT = free_port()                   # Home Assistant's own http (core_answer)
REDIR_PORT = free_port()
srv = http.server.ThreadingHTTPServer(('127.0.0.1', SUP_PORT), SupH)
threading.Thread(target=srv.serve_forever, daemon=True).start()


class HaHttp(http.server.BaseHTTPRequestHandler):
    """Home Assistant's own http (core_answer asks it): answers while the fake core runs."""
    def do_GET(self):
        if not (SUP.api_up and SUP.core.get('running', True)) or SUP.core.get('http_failed'):
            self.close_connection = True
            return                                      # no answer: Home Assistant is down
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'{}')

    def log_message(self, *a):
        pass


_ha = http.server.ThreadingHTTPServer(('127.0.0.1', HA_PORT), HaHttp)
threading.Thread(target=_ha.serve_forever, daemon=True).start()

ENV = {'ACME_AGENT_HA': '1', 'ACME_HA_SUPERVISOR': 'http://127.0.0.1:%d' % SUP_PORT,
       'SUPERVISOR_TOKEN': 'tok', 'ACME_HA_CONFIG': os.path.join(TMP, 'config'),
       'ACME_HA_SSL': os.path.join(TMP, 'ssl'), 'ACME_HA_DATA': os.path.join(TMP, 'data'),
       'ACME_AGENT_ETC': os.path.join(TMP, 'etc'), 'ACME_AGENT_STATE': os.path.join(TMP, 'net'),
       'ACME_AGENT_ROOT_STATE': os.path.join(TMP, 'root'), 'ACME_AGENT_RUN': os.path.join(TMP, 'run'),
       'ACME_HA_HOST': '127.0.0.1', 'ACME_HA_HTTPS_PORT': str(HTTPS_PORT), 'ACME_HA_PROBE_PORT': str(HA_PORT),
       'ACME_HA_REDIRECT_PORT': str(REDIR_PORT), 'ACME_HA_CORE_WAIT': '4', 'ACME_HA_ANSWER_WAIT': '3', 'ACME_HA_SETTLE_S': '0',
       'ACME_AGENT_NO_SYSTEMD': '1'}
os.environ.update(ENV)
for d in ('config', 'ssl', 'data', 'etc', 'net', 'root', 'run'):
    os.makedirs(os.path.join(TMP, d), exist_ok=True)
spec = importlib.util.spec_from_file_location('acme_agent_ha_test', AGENT)
AG = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AG)
HA = AG.HA


def make_cert(name='ha.example.test'):
    ssl_dir = os.path.join(TMP, 'ssl')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                    'ec_paramgen_curve:P-256', '-nodes', '-days', '30', '-subj', '/CN=' + name,
                    '-addext', 'subjectAltName=DNS:' + name, '-keyout',
                    os.path.join(ssl_dir, 'privkey.pem'), '-out',
                    os.path.join(ssl_dir, 'fullchain.pem')], check=True, capture_output=True)


class Https(object):
    """A TLS server on the test's https port: Home Assistant answering (or not)."""
    def __init__(self):
        self.srv = None

    def up(self):
        if self.srv:
            return
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(TMP, 'ssl', 'fullchain.pem'),
                            os.path.join(TMP, 'ssl', 'privkey.pem'))

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'ok')

            def log_message(self, *a):
                pass
        s = http.server.ThreadingHTTPServer(('127.0.0.1', HTTPS_PORT), H)
        s.socket = ctx.wrap_socket(s.socket, server_side=True)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.srv = s

    def down(self):
        if self.srv:
            self.srv.shutdown()
            self.srv.server_close()
            self.srv = None


HTTPS = Https()


def write_cfg(text):
    with open(os.path.join(TMP, 'config', 'configuration.yaml'), 'w') as f:
        f.write(text)


def read_cfg():
    with open(os.path.join(TMP, 'config', 'configuration.yaml')) as f:
        return f.read()


BASE = """default_config:

frontend:
  themes: !include_dir_merge_named themes

automation: !include automations.yaml
"""


class Units(unittest.TestCase):
    def setUp(self):
        SUP.reset()

    def test_names(self):
        self.assertEqual(AG.norm_unit('core'), 'core')
        self.assertEqual(AG.norm_unit('homeassistant'), 'core')
        self.assertEqual(AG.norm_unit('app:core_nginx_proxy'), 'addon:core_nginx_proxy')
        for bad in ('nginx', 'addon:../x', 'addon:', 'addon:A B'):
            self.assertRaises(AG.Refused, AG.norm_unit, bad)

    def test_policy_lines(self):
        pol = AG.parse_policy('allow unit core restart\nallow unit addon:core_nginx_proxy '
                              'restart')
        self.assertEqual(pol['problems'], [])
        self.assertEqual(pol['units'], {'core': ['restart'],
                                        'addon:core_nginx_proxy': ['restart']})

    def test_core_restart_checked_first(self):
        rc, said = HA.unit_restart('core', 'restart')
        self.assertEqual(rc, 0, said)
        self.assertEqual([c[1] for c in SUP.calls if c[0] == 'POST'],
                         ['/core/check', '/core/restart'])
        SUP.reset()
        SUP.check_ok = False
        rc, said = HA.unit_restart('core', 'restart')
        self.assertEqual(rc, 1)
        self.assertIn('does not pass its check', said)
        self.assertNotIn('/core/restart', [c[1] for c in SUP.calls])

    def test_app_restart(self):
        SUP.addons[HA.NGINX] = {'state': 'stopped', 'options': {}, 'network': {}}
        rc, said = HA.unit_restart('addon:' + HA.NGINX, 'restart')
        self.assertEqual((rc, said), (0, 'is started'))
        rc, said = HA.unit_restart('addon:nothere', 'restart')
        self.assertEqual(rc, 1)
        self.assertIn('not installed', said)

    def test_ssl_restarts_what_serves(self):
        # 1.0.225: unit ssl - only what reads /ssl now; a stopped proxy is never started by it
        write_cfg(BASE)
        SUP.addons[HA.NGINX] = {'state': 'stopped', 'options': {}, 'network': {}}
        self.assertEqual(AG.norm_unit('ssl'), 'ssl')
        rc, said = HA.unit_restart('ssl', 'restart')
        self.assertEqual(rc, 0, said)
        self.assertIn('nothing serves /ssl', said)
        self.assertEqual([c for c in SUP.calls if c[0] == 'POST'], [])
        self.assertEqual(SUP.addons[HA.NGINX]['state'], 'stopped')
        SUP.addons[HA.NGINX]['state'] = 'started'
        rc, said = HA.unit_restart('ssl', 'restart')
        self.assertEqual(rc, 0, said)
        posts = [c[1] for c in SUP.calls if c[0] == 'POST']
        self.assertIn('/addons/%s/restart' % HA.NGINX, posts)
        self.assertNotIn('/core/restart', posts)
        SUP.reset()
        SUP.addons[HA.NGINX] = {'state': 'stopped', 'options': {}, 'network': {}}
        write_cfg(BASE + '\nhttp:\n  ssl_certificate: /ssl/fullchain.pem\n'
                  '  ssl_key: /ssl/privkey.pem\n')
        try:
            rc, said = HA.unit_restart('ssl', 'restart')
            self.assertEqual(rc, 0, said)
            posts = [c[1] for c in SUP.calls if c[0] == 'POST']
            self.assertEqual(posts, ['/core/check', '/core/restart'])
            self.assertTrue(said.startswith('Home Assistant'), said)
        finally:
            write_cfg(BASE)
        pol = AG.parse_policy('allow unit ssl restart')
        self.assertEqual(pol['problems'], [])
        self.assertEqual(AG.cmd_check(pol, {'argv': ['ha', 'ssl', 'restart']}, []),
                         {'unit': 'ssl', 'verb': 'restart'})

    def test_ha_command_lines(self):
        pol = AG.parse_policy('allow unit core restart\nallow unit addon:core_nginx_proxy restart')
        needs = []
        self.assertEqual(AG.cmd_check(pol, {'argv': ['ha', 'core', 'restart']}, needs),
                         {'unit': 'core', 'verb': 'restart'})
        self.assertEqual(AG.cmd_check(pol, {'argv': ['ha', 'apps', 'restart',
                                                     'core_nginx_proxy']}, needs),
                         {'unit': 'addon:core_nginx_proxy', 'verb': 'restart'})
        self.assertEqual(needs, [])
        AG.cmd_check(pol, {'argv': ['ha', 'apps', 'reload', 'other']}, needs)
        self.assertEqual(needs[0]['allow'], 'acme-agent allow unit addon:other reload')
        self.assertEqual(AG.cmd_check(pol, {'argv': ['ha', 'info']}, []), {'argv': ['ha', 'info']})

    def test_words(self):
        self.assertEqual(AG.op_words({'unit': 'addon:core_nginx_proxy', 'verb': 'restart', 'ha': True}),
                         'ha apps restart core_nginx_proxy')
        self.assertEqual(AG.op_words({'argv': ['true']}), 'true')

    def test_hello_says_home_assistant(self):
        self.assertEqual(AG.PLATFORM, 'homeassistant')
        self.assertEqual(AG._os_name(), 'Home Assistant OS 18.4 (Core 2026.12.2)')

    def test_no_token_on_the_network_side(self):
        old = os.environ.pop('SUPERVISOR_TOKEN')
        try:
            self.assertRaises(HA.SupervisorError, HA.sv, 'GET', '/info')
        finally:
            os.environ['SUPERVISOR_TOKEN'] = old


class Yaml(unittest.TestCase):
    def test_none_appended(self):
        write_cfg(BASE)
        e = HA.http_edit(os.path.join(TMP, 'config'), {'server_port': '443',
                                                       'trusted_proxies': ['172.30.33.0/24']})
        self.assertTrue(e['after'].startswith(BASE.rstrip('\n')))
        self.assertIn('\nhttp:\n  # acme-agent: ', e['after'])
        self.assertIn('  server_port: 443\n  trusted_proxies:\n    - 172.30.33.0/24\n',
                      e['after'])
        self.assertEqual(e['removed'], [])

    def test_block_others_kept(self):
        write_cfg('http:\n  ip_ban_enabled: true\n  trusted_proxies:\n    - 10.0.0.1\n'
                  '  login_attempts_threshold: 5\n\nautomation: !include automations.yaml\n')
        e = HA.http_edit(os.path.join(TMP, 'config'), {'use_x_forwarded_for': True,
                                                       'trusted_proxies': ['172.30.33.0/24']})
        self.assertEqual(e['removed'], ['  trusted_proxies:', '    - 10.0.0.1'])
        self.assertIn('  ip_ban_enabled: true\n  login_attempts_threshold: 5\n', e['after'])
        self.assertIn('  use_x_forwarded_for: true\n', e['after'])
        self.assertNotIn('10.0.0.1', e['after'])
        self.assertTrue(e['after'].rstrip().endswith('automation: !include automations.yaml'))
        self.assertEqual(HA.removed_values(e['removed']), {'trusted_proxies': ['10.0.0.1']})

    def test_lists_at_the_keys_indent(self):
        write_cfg('http:\n  trusted_proxies:\n  - 10.0.0.1\n  - 10.0.0.2\n  cors_allowed_origins:'
                  '\n  - https://x.example.test\n')
        e = HA.http_edit(os.path.join(TMP, 'config'), {})
        self.assertIn('cors_allowed_origins:\n  - https://x.example.test', e['after'])
        self.assertNotIn('10.0.0', e['after'])

    def test_include(self):
        write_cfg(BASE + 'http: !include http.yaml\n')
        with open(os.path.join(TMP, 'config', 'http.yaml'), 'w') as f:
            f.write('server_port: 8123\nip_ban_enabled: true\n')
        e = HA.http_edit(os.path.join(TMP, 'config'), {'server_port': '443'})
        self.assertTrue(e['file'].endswith('http.yaml'))
        self.assertIn('ip_ban_enabled: true\n', e['after'])
        self.assertIn('server_port: 443', e['after'])
        self.assertNotIn('8123', e['after'])
        os.unlink(os.path.join(TMP, 'config', 'http.yaml'))

    def test_inline_refused(self):
        write_cfg('http: {server_port: 8123}\n')
        self.assertRaises(AG.Refused, HA.http_edit, os.path.join(TMP, 'config'), {})

    def test_values(self):
        write_cfg('http:\n  server_port: 443  # here\n  ssl_certificate: /ssl/fullchain.pem\n')
        v = HA.http_values(os.path.join(TMP, 'config'))
        self.assertEqual(v['server_port'], '443')
        self.assertEqual(v['ssl_certificate'], '/ssl/fullchain.pem')


class Switch(unittest.TestCase):
    def setUp(self):
        SUP.reset()
        make_cert()
        write_cfg(BASE + '\nhttp:\n  ip_ban_enabled: true\n')
        for f in ('ha-https.json',):
            try:
                os.unlink(os.path.join(TMP, 'data', f))
            except FileNotFoundError:
                pass
        HTTPS.down()

    def tearDown(self):
        HTTPS.down()

    def test_native_and_back(self):
        SUP.on_restart = HTTPS.up
        job = HA.https_switch('native', '', sync=True)
        self.assertEqual(job['state'], 'done', job['steps'])
        cfg = read_cfg()
        self.assertIn('server_port: %d' % HTTPS_PORT, cfg)
        self.assertIn('ssl_certificate: %s' % os.path.join(TMP, 'ssl', 'fullchain.pem'), cfg)
        self.assertIn('ip_ban_enabled: true', cfg)
        self.assertEqual(SUP.core['ssl'], True)
        st = json.load(open(os.path.join(TMP, 'data', 'ha-https.json')))
        self.assertTrue(st['redirect'])
        self.assertEqual(st['switched']['domain'], 'ha.example.test')
        self.assertEqual(HA.https_state()['mode'], 'native')
        # backed up before the change
        self.assertTrue(os.listdir(os.path.join(TMP, 'data', 'backup')))
        SUP.on_restart = None
        job = HA.https_switch('http', sync=True)
        self.assertEqual(job['state'], 'done', job['steps'])
        cfg = read_cfg()
        self.assertNotIn('server_port', cfg)
        self.assertNotIn('ssl_certificate', cfg)
        self.assertIn('ip_ban_enabled: true', cfg)
        self.assertEqual(SUP.core['ssl'], False)
        self.assertFalse(json.load(open(os.path.join(TMP, 'data', 'ha-https.json')))['redirect'])

    def test_no_answer_rolled_back(self):
        before = read_cfg()
        job = HA.https_switch('native', 'ha.example.test', sync=True)   # nothing answers 443
        self.assertEqual(job['state'], 'rolled-back', job['steps'])
        self.assertEqual(read_cfg(), before)
        self.assertEqual(SUP.core.get('ssl'), False)
        self.assertEqual(HA.https_state()['mode'], 'http')

    def test_proxy_not_left_running(self):
        # 1.0.231: a switch to the proxy that does not go through stops the app it started
        SUP.addons[HA.NGINX] = {'state': 'stopped', 'options': {}, 'network': {}}
        before = read_cfg()
        job = HA.https_switch('nginx', 'ha.example.test', sync=True)   # nothing answers 443
        self.assertEqual(job['state'], 'rolled-back', job['steps'])
        self.assertEqual(read_cfg(), before)
        self.assertEqual(SUP.addons[HA.NGINX]['state'], 'stopped')

    def test_proxy_left_running_repaired(self):
        # a switch before 1.0.231 left the app running and Home Assistant without the setting
        SUP.addons[HA.NGINX] = {'state': 'started', 'options': {}, 'network': {}}
        st = os.path.join(TMP, 'data', 'ha-https.json')
        if os.path.exists(st):
            os.remove(st)
        self.assertIn('set up for the NGINX proxy', HA.proxy_repair(restart=False))
        cfg = read_cfg()
        self.assertIn('use_x_forwarded_for: true', cfg)
        self.assertIn('    - 172.30.32.0/23', cfg)
        self.assertEqual(HA.https_state()['mode'], 'nginx')
        self.assertEqual(HA.proxy_repair(restart=False), 'nothing to repair')
        # a proxy setting of the user's own: left alone
        HA.https_switch('http', sync=True)
        write_cfg('http:\n  use_x_forwarded_for: false\n')
        SUP.addons[HA.NGINX]['state'] = 'started'
        self.assertEqual(HA.proxy_repair(restart=False), 'not switched to the proxy')
        self.assertIn('use_x_forwarded_for: false', read_cfg())

    def test_store_http_setup(self):
        # 1.0.234: Home Assistant 2026.8+ keeps the http setup in .storage/http (YAML read once)
        stdir = os.path.join(TMP, 'config', '.storage')
        os.makedirs(stdir, exist_ok=True)
        path = os.path.join(stdir, 'http')
        d = {'version': 3, 'minor_version': 2, 'key': 'http',
             'data': {'stable': {'use_x_frame_options': True, 'ip_ban_enabled': True,
                                 'server_port': 8123, 'error': None},
                      'pending': None, 'yaml_migration_done': True}}
        with open(path, 'w') as f:
            json.dump(d, f)
        try:
            st = os.path.join(TMP, 'data', 'ha-https.json')
            if os.path.exists(st):
                os.remove(st)
            yaml_before = read_cfg()
            SUP.addons[HA.NGINX] = {'state': 'started', 'options': {}, 'network': {}}
            SUP.calls = []
            got = HA.proxy_repair()
            self.assertIn('set up for the NGINX proxy', got)
            posts = [c[1] for c in SUP.calls if c[0] == 'POST']
            # 1.0.243: stopped, written, started - each asked and not blocked on
            self.assertEqual(posts[:2], ['/core/stop', '/core/start'])
            self.assertNotIn('/core/check', posts)
            stb = json.load(open(path))['data']['stable']
            self.assertIs(stb['use_x_forwarded_for'], True)
            self.assertEqual(stb['trusted_proxies'], HA.TRUSTED_PROXIES)
            self.assertIs(stb['use_x_frame_options'], True)          # the rest left as it was
            self.assertEqual(read_cfg(), yaml_before)                  # YAML not touched
            s2 = HA.https_state()
            self.assertEqual(s2['mode'], 'nginx')
            self.assertTrue(s2['config'].endswith('.storage/http'))
            # 1.0.244: a switch to nginx put back while nginx is in place - shown done
            stf = HA.state_file()
            d0 = json.load(open(stf))
            d0['job'] = {'id': 'z', 'mode': 'nginx', 'state': 'rolled-back', 'steps': []}
            with open(stf, 'w') as f:
                json.dump(d0, f)
            self.assertEqual(HA.https_state()['job']['state'], 'done')
            self.assertEqual(HA.proxy_repair(), 'nothing to repair')
            # back to http: the setting as it was before
            job = HA.https_switch('http', sync=True)
            self.assertTrue(any('waiting until Home Assistant has stopped' in x['words']
                                for x in job['steps']), job['steps'])
            self.assertEqual(job['state'], 'done', job['steps'])
            stb = json.load(open(path))['data']['stable']
            self.assertNotIn('use_x_forwarded_for', stb)
            self.assertNotIn('trusted_proxies', stb)
            self.assertEqual(stb['server_port'], 8123)
            self.assertEqual(read_cfg(), yaml_before)
            # 1.0.247: the NGINX app stopped and left off at the next boot
            self.assertEqual(SUP.addons[HA.NGINX].get('boot'), 'manual')
            self.assertEqual(SUP.addons[HA.NGINX]['state'], 'stopped')
            # 1.0.236: a switch to the proxy keeps server_port, never writes server_host
            os.remove(os.path.join(TMP, 'data', 'ha-https.json'))
            ans, HA._answers = HA._answers, lambda mode, domain: True
            try:
                job = HA.https_switch('nginx', 'ha.example.test', close=True, sync=True)
            finally:
                HA._answers = ans
            self.assertEqual(job['state'], 'done', job['steps'])
            stb = json.load(open(path))['data']['stable']
            self.assertNotIn('server_host', stb)
            self.assertEqual(stb['server_port'], 8123)
            self.assertIs(stb['use_x_forwarded_for'], True)
            self.assertTrue(any('8123 stays open' in x['words'] for x in job['steps']))
        finally:
            os.remove(path)

    def test_job_cut_short_not_running(self):
        # 1.0.235: a switch cut short by an update is not "switching..." for ever
        st = os.path.join(TMP, 'data', 'ha-https.json')
        d = json.load(open(st)) if os.path.exists(st) else {}
        d['job'] = {'id': 'x', 'mode': 'nginx', 'state': 'running', 'steps': []}
        with open(st, 'w') as f:
            json.dump(d, f)
        self.assertEqual(HA.https_state()['job']['state'], 'interrupted')
        self.assertEqual(json.load(open(st))['job']['state'], 'interrupted')
        # 1.0.242: cut short, but what it switched to is in place - done
        now = HA.https_state()['mode']
        d = json.load(open(st))
        d['job'] = {'id': 'y', 'mode': now if now != 'http' else 'nginx', 'state': 'running',
                    'steps': []}
        if now == 'http':
            return
        with open(st, 'w') as f:
            json.dump(d, f)
        job = HA.https_state()['job']
        self.assertEqual(job['state'], 'done')
        self.assertIn('in place all the same', job['steps'][-1]['words'])

    def test_yaml_block_taken_out_on_store(self):
        # 1.0.237: its own http: block in configuration.yaml unread on HA 2026.8+ - taken out
        stdir = os.path.join(TMP, 'config', '.storage')
        os.makedirs(stdir, exist_ok=True)
        path = os.path.join(stdir, 'http')
        with open(path, 'w') as f:
            json.dump({'version': 3, 'key': 'http', 'data': {
                'stable': {'server_port': 8123, 'use_x_forwarded_for': True,
                           'trusted_proxies': ['172.30.32.0/23']},
                'pending': None, 'yaml_migration_done': True}}, f)
        head = 'default_config:\n\nautomation: !include automations.yaml\n'
        try:
            write_cfg(head + '\nhttp:\n  # acme-agent: 2026-12-21 22:45\n  use_x_forwarded_for: '
                      'true\n  trusted_proxies:\n    - 172.30.32.0/23\n    - ::1\n')
            HA.proxy_repair()
            self.assertEqual(read_cfg(), head)
            # a block with a line of the user's own: left alone
            mine = head + '\nhttp:\n  # acme-agent: 2026-12-21 22:45\n  use_x_forwarded_for: ' \
                'true\n  cors_allowed_origins: https://x.example.test\n'
            write_cfg(mine)
            HA.proxy_repair()
            self.assertEqual(read_cfg(), mine)
        finally:
            os.remove(path)

    def test_store_server_port_kept(self):
        # 1.0.238: server_port is never taken out of .storage/http, put back when missing
        stdir = os.path.join(TMP, 'config', '.storage')
        os.makedirs(stdir, exist_ok=True)
        path = os.path.join(stdir, 'http')
        d = {'version': 3, 'key': 'http', 'data': {
            'stable': {'ip_ban_enabled': True}, 'pending': None, 'yaml_migration_done': True}}
        self.assertEqual(json.loads(HA.store_text(d, {}))['data']['stable']['server_port'], 8123)
        got = json.loads(HA.store_text(dict(d, data=dict(d['data'], stable={
            'server_port': 8123, 'use_x_forwarded_for': True})), {'server_host': ['1.2.3.4']}))
        self.assertEqual(got['data']['stable'], {'server_port': 8123})
        with open(path, 'w') as f:
            json.dump(d, f)
        try:
            SUP.addons[HA.NGINX] = {'state': 'stopped', 'options': {}, 'network': {}}
            HA.proxy_repair()
            self.assertEqual(json.load(open(path))['data']['stable']['server_port'], 8123)
        finally:
            os.remove(path)

    def test_store_busy_nothing_written(self):
        # 1.0.239: Home Assistant cannot be stopped (a job of the Supervisor) - nothing written
        stdir = os.path.join(TMP, 'config', '.storage')
        os.makedirs(stdir, exist_ok=True)
        path = os.path.join(stdir, 'http')
        d = {'version': 3, 'key': 'http', 'data': {'stable': {'server_port': 8123},
                                                   'pending': None, 'yaml_migration_done': True}}
        with open(path, 'w') as f:
            json.dump(d, f)
        try:
            before = open(path).read()
            SUP.busy = True
            job = HA.https_switch('nginx', 'ha.example.test', sync=True)
            self.assertEqual(job['state'], 'failed', job['steps'])
            self.assertTrue(any('could not be stopped' in x['words'] for x in job['steps']))
            self.assertEqual(open(path).read(), before)
        finally:
            SUP.busy = False
            os.remove(path)

    def test_store_restart_refused_put_back(self):
        # 1.0.240: the restart refused after the file was written - the file put back
        stdir = os.path.join(TMP, 'config', '.storage')
        os.makedirs(stdir, exist_ok=True)
        path = os.path.join(stdir, 'http')
        with open(path, 'w') as f:
            json.dump({'version': 3, 'key': 'http', 'data': {
                'stable': {'server_port': 8123}, 'pending': None,
                'yaml_migration_done': True}}, f)
        try:
            before = open(path).read()
            SUP.refuse_restart = True
            with self.assertRaises(HA.Busy):
                HA.store_write(path, HA.store_text(json.loads(before),
                                                   {'use_x_forwarded_for': True}))
            self.assertEqual(open(path).read(), before)
        finally:
            SUP.refuse_restart = False
            os.remove(path)

    def test_debug_dump(self):
        # 1.0.246: acme-agent debug in the terminal - read only, no token
        rc, words = HA.run_cli(['acme-agent', 'debug'])
        self.assertEqual(rc, 0, words)
        for part in ('== the switch', '== where the switch thread is now ==', '== the Supervisor ==',
                     'core: version', '== https answers =='):
            self.assertIn(part, words)
        self.assertNotIn(os.environ.get('SUPERVISOR_TOKEN') or 'x' * 40, words)

    def test_store_own_proxies_kept(self):
        # 1.0.247: back to http keeps proxies the user trusts besides the NGINX app's
        stdir = os.path.join(TMP, 'config', '.storage')
        os.makedirs(stdir, exist_ok=True)
        path = os.path.join(stdir, 'http')
        with open(path, 'w') as f:
            json.dump({'version': 3, 'key': 'http', 'data': {'stable': {
                'server_port': 8123, 'use_x_forwarded_for': True,
                'trusted_proxies': list(HA.TRUSTED_PROXIES) + ['10.0.0.5']},
                'pending': None, 'yaml_migration_done': True}}, f)
        stf = os.path.join(TMP, 'data', 'ha-https.json')
        d = json.load(open(stf)) if os.path.exists(stf) else {}
        d['switched'] = {'mode': 'nginx', 'before': {}, 'store': True}
        d.pop('job', None)
        with open(stf, 'w') as f:
            json.dump(d, f)
        try:
            SUP.addons[HA.NGINX] = {'state': 'started', 'options': {}, 'network': {}}
            job = HA.https_switch('http', sync=True)
            self.assertEqual(job['state'], 'done', job['steps'])
            stb = json.load(open(path))['data']['stable']
            self.assertEqual(stb['trusted_proxies'], ['10.0.0.5'])
            self.assertIs(stb['use_x_forwarded_for'], True)
            self.assertEqual(stb['server_port'], 8123)
            # 1.0.248: and to the proxy again - the NGINX app's and the user's own
            ans, HA._answers = HA._answers, lambda mode, domain: True
            try:
                job = HA.https_switch('nginx', 'ha.example.test', sync=True)
            finally:
                HA._answers = ans
            self.assertEqual(job['state'], 'done', job['steps'])
            stb = json.load(open(path))['data']['stable']
            self.assertEqual(stb['trusted_proxies'], list(HA.TRUSTED_PROXIES) + ['10.0.0.5'])
            self.assertIs(stb['use_x_forwarded_for'], True)
        finally:
            os.remove(path)
            os.remove(stf)

    def test_store_native_and_back(self):
        # 1.0.249: Home Assistant itself on 443 and back - server_port 8123 again (http, nginx)
        stdir = os.path.join(TMP, 'config', '.storage')
        os.makedirs(stdir, exist_ok=True)
        path = os.path.join(stdir, 'http')
        with open(path, 'w') as f:
            json.dump({'version': 3, 'key': 'http', 'data': {'stable': {'ip_ban_enabled': True},
                       'pending': None, 'yaml_migration_done': True}}, f)
        stf = os.path.join(TMP, 'data', 'ha-https.json')
        if os.path.exists(stf):
            os.remove(stf)
        ans, HA._answers = HA._answers, lambda mode, domain: True
        try:
            job = HA.https_switch('native', 'ha.example.test', sync=True)
            self.assertEqual(job['state'], 'done', job['steps'])
            stb = json.load(open(path))['data']['stable']
            self.assertEqual(stb['server_port'], HA.HTTPS_PORT)
            self.assertTrue(stb['ssl_certificate'].endswith('fullchain.pem'))
            self.assertIs(SUP.core['ssl'], True)
            job = HA.https_switch('http', sync=True)
            self.assertEqual(job['state'], 'done', job['steps'])
            stb = json.load(open(path))['data']['stable']
            self.assertEqual(stb['server_port'], 8123)
            self.assertNotIn('ssl_certificate', stb)
            self.assertIs(SUP.core['ssl'], False)
            job = HA.https_switch('native', 'ha.example.test', sync=True)
            self.assertEqual(job['state'], 'done', job['steps'])
            SUP.addons[HA.NGINX] = {'state': 'stopped', 'options': {}, 'network': {}}
            job = HA.https_switch('nginx', 'ha.example.test', sync=True)
            self.assertEqual(job['state'], 'done', job['steps'])
            stb = json.load(open(path))['data']['stable']
            self.assertEqual(stb['server_port'], 8123)
            self.assertNotIn('ssl_certificate', stb)
            self.assertIs(stb['use_x_forwarded_for'], True)
        finally:
            HA._answers = ans
            os.remove(path)
            if os.path.exists(stf):
                os.remove(stf)

    def _store(self, extra=None):
        stdir = os.path.join(TMP, 'config', '.storage')
        os.makedirs(stdir, exist_ok=True)
        path = os.path.join(stdir, 'http')
        stb = {'ip_ban_enabled': True}
        stb.update(extra or {})
        with open(path, 'w') as f:
            json.dump({'version': 3, 'key': 'http', 'data': {'stable': stb, 'pending': None,
                       'yaml_migration_done': True}}, f)
        stf = os.path.join(TMP, 'data', 'ha-https.json')
        if os.path.exists(stf):
            os.remove(stf)
        self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
        self.addCleanup(lambda: os.path.exists(stf) and os.remove(stf))
        ans, HA._answers = HA._answers, lambda mode, domain: True
        self.addCleanup(setattr, HA, '_answers', ans)
        return path

    def test_store_nginx_native_order(self):
        # 1.0.250: nginx -> native stops the NGINX app before Home Assistant starts on 443;
        # native -> nginx starts it after Home Assistant left 443 (both failed in 1.0.249)
        path = self._store()
        job = HA.https_switch('nginx', 'ha.example.test', sync=True)
        self.assertEqual(job['state'], 'done', job['steps'])
        self.assertEqual(SUP.addons[HA.NGINX]['state'], 'started')
        SUP.calls = []
        job = HA.https_switch('native', 'ha.example.test', sync=True)
        self.assertEqual(job['state'], 'done', job['steps'])
        posts = [c[1] for c in SUP.calls if c[0] == 'POST']
        stop = posts.index('/addons/%s/stop' % HA.NGINX)
        self.assertLess(stop, posts.index('/core/start'))
        self.assertEqual(SUP.addons[HA.NGINX]['state'], 'stopped')
        self.assertEqual(SUP.addons[HA.NGINX]['boot'], 'manual')
        self.assertEqual(json.load(open(path))['data']['stable']['server_port'], HA.HTTPS_PORT)
        SUP.calls = []
        job = HA.https_switch('nginx', 'ha.example.test', sync=True)
        self.assertEqual(job['state'], 'done', job['steps'])
        posts = [c[1] for c in SUP.calls if c[0] == 'POST']
        self.assertLess(posts.index('/core/start'), posts.index('/addons/%s/start' % HA.NGINX))
        self.assertEqual(SUP.addons[HA.NGINX]['state'], 'started')
        self.assertEqual(SUP.addons[HA.NGINX]['boot'], 'auto')
        stb = json.load(open(path))['data']['stable']
        self.assertEqual(stb['server_port'], 8123)
        self.assertNotIn('ssl_certificate', stb)

    def test_store_nginx_again_no_restart(self):
        # 1.0.250: on the proxy again (another name) - Home Assistant is not restarted
        self._store()
        job = HA.https_switch('nginx', 'ha.example.test', sync=True)
        self.assertEqual(job['state'], 'done', job['steps'])
        SUP.calls = []
        job = HA.https_switch('nginx', 'ha.example.test', sync=True)
        self.assertEqual(job['state'], 'done', job['steps'])
        posts = [c[1] for c in SUP.calls if c[0] == 'POST']
        self.assertNotIn('/core/stop', posts)
        self.assertNotIn('/core/start', posts)
        self.assertIn('/addons/%s/restart' % HA.NGINX, posts)
        self.assertIn('is not restarted', ' '.join(st['words'] for st in job['steps']))

    def test_store_nginx_to_http_stops_proxy_first(self):
        # 1.0.251: nginx -> http stops the NGINX app before Home Assistant starts without it
        self._store()
        job = HA.https_switch('nginx', 'ha.example.test', sync=True)
        self.assertEqual(job['state'], 'done', job['steps'])
        SUP.calls = []
        job = HA.https_switch('http', sync=True)
        self.assertEqual(job['state'], 'done', job['steps'])
        posts = [c[1] for c in SUP.calls if c[0] == 'POST']
        self.assertLess(posts.index('/addons/%s/stop' % HA.NGINX), posts.index('/core/start'))
        self.assertEqual(SUP.addons[HA.NGINX]['boot'], 'manual')

    def test_answers_ends_on_failed_proxy(self):
        # 1.0.251: an NGINX app that failed after its start ends the wait at once
        SUP.addons[HA.NGINX] = {'state': 'error', 'boot': 'auto', 'options': {}, 'network': {}}
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
        s.close()
        env = {'ACME_HA_HOST': '127.0.0.1', 'ACME_HA_ANSWER_WAIT': '120',
               'ACME_HA_NGINX_GRACE': '0'}
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        port_was, HA.HTTPS_PORT = HA.HTTPS_PORT, port
        try:
            t0 = time.time()
            self.assertFalse(HA._answers('nginx', 'ha.example.test'))
            self.assertLess(time.time() - t0, 30)
            self.assertIn('state error', HA._ANS['why'])
        finally:
            HA.HTTPS_PORT = port_was
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_store_native_put_back_nginx_again(self):
        # 1.0.250: nginx -> native put back: the NGINX app stopped first runs again as before
        self._store()
        job = HA.https_switch('nginx', 'ha.example.test', sync=True)
        self.assertEqual(job['state'], 'done', job['steps'])
        HA._answers = lambda mode, domain: False
        os.environ['ACME_HA_ANSWER_WAIT'] = '1'
        self.addCleanup(os.environ.pop, 'ACME_HA_ANSWER_WAIT', None)
        job = HA.https_switch('native', 'ha.example.test', sync=True)
        self.assertEqual(job['state'], 'rolled-back', job['steps'])
        self.assertEqual(SUP.addons[HA.NGINX]['state'], 'started')
        self.assertEqual(SUP.addons[HA.NGINX]['boot'], 'auto')
        self.assertIs(SUP.core['ssl'], False)

    def test_store_nginx_start_failed_boot_manual(self):
        # 1.0.250: a refused start of the NGINX app is put back - and left off at start
        path = self._store()
        SUP.nginx_fails = True
        job = HA.https_switch('nginx', 'ha.example.test', sync=True)
        self.assertEqual(job['state'], 'rolled-back', job['steps'])
        self.assertIn('did not start', ' '.join(s['words'] for s in job['steps']))
        self.assertEqual(SUP.addons[HA.NGINX].get('boot'), 'manual')
        self.assertNotIn('use_x_forwarded_for', json.load(open(path))['data']['stable'])

    def test_store_http_turns_boot_auto_off(self):
        # 1.0.250: an NGINX app left on boot auto (not running) is set to manual on a switch
        self._store()
        SUP.addons[HA.NGINX] = {'state': 'stopped', 'boot': 'auto', 'options': {}, 'network': {}}
        job = HA.https_switch('native', 'ha.example.test', sync=True)
        self.assertEqual(job['state'], 'done', job['steps'])
        self.assertEqual(SUP.addons[HA.NGINX]['boot'], 'manual')

    def test_domain_not_in_certificate_refused(self):
        # 1.0.250: a name the certificate does not hold is refused before anything changes
        self._store()
        with self.assertRaises(AG.Refused) as e:
            HA.https_switch('nginx', 'other.example.net', sync=True)
        self.assertIn('not for other.example.net', str(e.exception))
        self.assertEqual([c for c in SUP.calls if c[0] == 'POST'], [])
        self.assertTrue(HA._cert_holds(['ha.example.test'], 'HA.example.test.'))
        self.assertTrue(HA._cert_holds(['*.example.test'], 'ha.example.test'))
        self.assertFalse(HA._cert_holds(['*.example.test'], 'a.b.example.test'))
        self.assertFalse(HA._cert_holds(['*.example.test'], 'example.test'))
        self.assertEqual(HA._store_expect(json.dumps({'data': {'stable': {}}})), (8123, False))
        self.assertEqual(HA._store_expect(json.dumps({'data': {'stable': {
            'server_port': 443, 'ssl_certificate': '/ssl/fullchain.pem'}}})), (443, True))
        self.assertIsNone(HA._store_expect('{'))

    def test_check_refused_put_back(self):
        before = read_cfg()
        SUP.check_ok = False
        job = HA.https_switch('native', '', sync=True)
        self.assertEqual(job['state'], 'failed')
        self.assertEqual(read_cfg(), before)
        self.assertNotIn('/core/restart', [c[1] for c in SUP.calls])

    def test_nginx_installed_and_set(self):
        SUP.on_restart = HTTPS.up
        job = HA.https_switch('nginx', 'ha.example.test', sync=True)
        self.assertEqual(job['state'], 'done', job['steps'])
        a = SUP.addons[HA.NGINX]
        self.assertEqual(a['state'], 'started')
        self.assertEqual(a['options']['domain'], 'ha.example.test')
        self.assertEqual((a['options']['certfile'], a['options']['keyfile']),
                         ('fullchain.pem', 'privkey.pem'))
        self.assertEqual(a['network'], {'443/tcp': HTTPS_PORT, '80/tcp': REDIR_PORT})
        cfg = read_cfg()
        self.assertIn('use_x_forwarded_for: true', cfg)
        # 1.0.229: the proxy runs in the host's network - its real addresses trusted
        self.assertIn('trusted_proxies:\n    - 172.30.32.0/23\n    - 127.0.0.1\n    - ::1', cfg)
        self.assertIn('server_host:\n    - 172.30.32.1', cfg)
        self.assertEqual(HA.https_state()['mode'], 'nginx')
        self.assertEqual(HA.proxy_repair(restart=False), 'nothing to repair')
        # a switch made before 1.0.229 (only 172.30.33.0/24) is repaired
        write_cfg(cfg.replace('    - 172.30.32.0/23\n    - 127.0.0.1\n    - ::1',
                              '    - 172.30.33.0/24'))
        self.assertIn('repaired', HA.proxy_repair(restart=False))
        self.assertIn('    - 172.30.33.0/24\n    - 172.30.32.0/23\n    - 127.0.0.1', read_cfg())
        self.assertIn('server_host:\n    - 172.30.32.1', read_cfg())
        self.assertTrue(HA.https_state()['closed_8123'])
        # back: the app installed by the switch stopped again
        job = HA.https_switch('http', sync=True)
        self.assertEqual(job['state'], 'done', job['steps'])
        self.assertEqual(SUP.addons[HA.NGINX]['state'], 'stopped')
        self.assertNotIn('server_host', read_cfg())

    def test_without_a_certificate_refused(self):
        os.unlink(os.path.join(TMP, 'ssl', 'privkey.pem'))
        self.assertRaises(AG.Refused, HA.https_switch, 'native', 'ha.example.test')

    def test_a_key_that_does_not_fit(self):
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt',
                        'ec_paramgen_curve:P-256', '-out', os.path.join(TMP, 'ssl', 'privkey.pem')],
                       check=True, capture_output=True)
        with self.assertRaises(AG.Refused) as cm:
            HA.https_switch('native', 'ha.example.test')
        self.assertIn('is not the key of the certificate', str(cm.exception))


class Discovery(unittest.TestCase):
    def setUp(self):
        SUP.reset()
        make_cert()

    def test_http_and_the_proxy(self):
        write_cfg(BASE)
        SUP.addons[HA.NGINX] = {'state': 'started', 'options': {
            'domain': 'ha.example.test', 'certfile': 'fullchain.pem', 'keyfile': 'privkey.pem'},
            'network': {'443/tcp': 443, '80/tcp': 80}}
        pol = AG.parse_policy('allow discover')
        out = AG.discover_run(pol, ['homeassistant', 'nginxproxy'])
        self.assertEqual(out['platform'], 'homeassistant')
        found = {f['kind']: f for f in out['found']}
        h = found['homeassistant']
        self.assertEqual((h['unit'], h['port'], h['reload'], h['preset']),
                         ('core', 8123, 'ha ssl restart', 'ha-ssl'))
        self.assertEqual(h['listen'], ['8123 http'])
        self.assertEqual([f['path'] for f in h['files']],
                         [os.path.join(TMP, 'ssl', 'fullchain.pem'),
                          os.path.join(TMP, 'ssl', 'privkey.pem')])
        n = found['nginxproxy']
        self.assertEqual((n['unit'], n['port'], n['reload'], n['names']),
                         ('addon:core_nginx_proxy', 443, 'ha ssl restart',
                          ['ha.example.test']))
        self.assertEqual(n['cert']['subject'], 'CN=ha.example.test')
        self.assertEqual(out['suite']['name'], 'Home Assistant')

    def test_native(self):
        write_cfg(BASE + 'http:\n  server_port: 443\n  ssl_certificate: /ssl/fullchain.pem\n'
                         '  ssl_key: /ssl/privkey.pem\n')
        out = AG.discover_run(AG.parse_policy('allow discover'), ['homeassistant'])
        h = out['found'][0]
        self.assertEqual((h['port'], h['listen']), (443, ['443 https']))
        self.assertEqual(h['files'][0]['path'], '/ssl/fullchain.pem')


class Panel(unittest.TestCase):
    def test_pasted_commands(self):
        got = HA.policy_text_of('sudo acme-agent allow unit core restart\n'
                                'acme-agent allow discover\n# a note\n')
        self.assertEqual(got, 'allow unit core restart\nallow discover\n# a note\n')

    def test_pasted_commands_that_take_away(self):
        got = HA.policy_text_of('allow discover\naudit chain\nallow unit core restart\n'
                                'sudo acme-agent deny unit core restart\n'
                                'sudo acme-agent audit off\nsudo acme-agent audit on\n'
                                'acme-agent require key any\n')
        self.assertEqual(got, 'allow discover\naudit chain\n')

    def test_block_and_file_flags(self):
        # 1.0.224: acme's "one block to paste" and its allow file … --owner … --mode … form
        got = HA.policy_text_of("allow probe local\n"
                                "sudo acme-agent policy apply - <<'EOF'\n"
                                "allow discover\nallow unit core restart\nEOF\n"
                                "sudo acme-agent allow file /ssl --owner root:root --mode 0600\n")
        self.assertNotIn('allow probe local', got)
        self.assertIn('allow discover', got)
        self.assertIn('allow unit core restart', got)
        self.assertIn('allow file /ssl owner=root:root mode=0600', got)
        self.assertNotIn('EOF', got)

    def test_commands_run(self):
        if os.geteuid() != 0:
            self.skipTest('the policy is root\'s')
        pol = os.path.join(AG.ETC, 'policy')
        before = open(pol).read() if os.path.exists(pol) else None
        try:
            code, j = HA.panel_api('POST', '/api/commands', {'text': (
                'sudo acme-agent audit on\nsudo acme-agent allow unit core restart\n'
                '# a note\nrm -rf /tmp/x\nacme-agent audit show\nacme-agent allow "x')})
            self.assertEqual(code, 200)
            self.assertEqual([r['ok'] for r in j['results']], [True, True, False, False, False])
            text = open(pol).read()
            self.assertIn('audit chain', text)
            self.assertIn('allow unit core restart', text)
            code, j = HA.panel_api('POST', '/api/commands', {
                'text': 'acme-agent deny unit core restart\nacme-agent audit off'})
            self.assertTrue(j['ok'], j)
            text = open(pol).read()
            self.assertNotIn('audit chain', text)
            self.assertNotIn('allow unit core restart', text)
            code, j = HA.panel_api('POST', '/api/commands', {'text': (
                "sudo acme-agent policy apply - <<'EOF'\nallow discover\naudit chain\nEOF\n"
                'sudo acme-agent allow file /ssl --owner root:root --mode 0600')})
            self.assertTrue(j['ok'], j)
            self.assertEqual(len(j['results']), 2)
            text = open(pol).read()
            self.assertIn('allow discover', text)
            self.assertIn('audit chain', text)
            self.assertIn('/ssl', text)
            code, j = HA.panel_api('POST', '/api/commands', {'text': (
                "acme-agent policy apply - <<'EOF'\nallow nonsense here\nEOF")})
            self.assertFalse(j['ok'], j)
            self.assertIn('allow discover', open(pol).read())       # left as it was
            code, j = HA.panel_api('POST', '/api/commands', {'text': 'allow discover\n' * 61})
            self.assertEqual(code, 400)
        finally:
            if before is None:
                if os.path.exists(pol):
                    os.unlink(pol)
            else:
                with open(pol, 'w') as f:
                    f.write(before)

    def test_state_and_check(self):
        write_cfg(BASE)
        make_cert()
        code, st = HA.panel_api('GET', '/api/state', {})
        self.assertEqual(code, 200)
        self.assertEqual(st['https']['mode'], 'http')
        self.assertEqual(st['cert']['sans'], ['ha.example.test'])
        self.assertIn('allow unit core restart', st['recommended'])
        code, j = HA.panel_api('POST', '/api/policy/check', {
            'text': 'acme-agent allow unit core restart\nallow unit nginx restart\n'})
        self.assertEqual([e['line'] for e in j['errors']], [2])
        code, j = HA.panel_api('POST', '/api/join', {'code': 'not a code; rm -rf /'})
        self.assertEqual(code, 400)

    def test_recommended_lines_read(self):
        os.makedirs(os.path.join(TMP, 'ssl'), exist_ok=True)
        pol = AG.parse_policy('\n'.join(HA.RECOMMENDED))
        self.assertEqual(pol['problems'], [])


class Redirect(unittest.TestCase):
    def test_redirect(self):
        with open(os.path.join(TMP, 'data', 'ha-https.json'), 'w') as f:
            json.dump({'redirect': True, 'switched': {'domain': 'ha.example.test'}}, f)
        env = dict(os.environ)
        p = subprocess.Popen([sys.executable, '-I', AGENT, 'ha', 'redirect'], env=env)
        try:
            got = None
            for _i in range(50):
                try:
                    s = socket.create_connection(('127.0.0.1', REDIR_PORT), timeout=2)
                    s.sendall(b'GET /lovelace/0?x=1 HTTP/1.1\r\nHost: ha.example.test\r\n\r\n')
                    got = s.recv(4096).decode()
                    s.close()
                    break
                except OSError:
                    time.sleep(0.2)
            self.assertIsNotNone(got)
            self.assertIn('301', got.split('\r\n')[0])
            self.assertIn('Location: https://ha.example.test:%d/lovelace/0?x=1' % HTTPS_PORT, got)
        finally:
            p.terminate()
            p.wait(10)


RUN_USER = 'acmehat'


@unittest.skipUnless(os.geteuid() == 0 and shutil.which('useradd'), 'needs root and useradd')
class Run(unittest.TestCase):
    """`acme-agent ha run` as the app's one process: both sides (the network side as the agent's
    account, without the Supervisor's token), the panel (only from the Supervisor's address),
    both sides started again on SIGUSR1 (an update, a join), everything ended on SIGTERM."""

    @classmethod
    def setUpClass(cls):
        import pwd
        try:
            pwd.getpwnam(RUN_USER)
            cls.made = False
        except KeyError:
            subprocess.run(['useradd', '--system', '--no-create-home', '--shell', '/usr/sbin/nologin',
                            RUN_USER], check=True, capture_output=True)
            cls.made = True

    @classmethod
    def tearDownClass(cls):
        if cls.made:
            subprocess.run(['userdel', RUN_USER], capture_output=True)

    def test_run(self):
        d = tempfile.mkdtemp(prefix='acme-harun-')
        os.chmod(d, 0o755)
        panel = free_port()
        env = dict(os.environ, ACME_AGENT_USER=RUN_USER, ACME_HA_DATA=d + '/data',
                   ACME_AGENT_ETC=d + '/data/etc', ACME_AGENT_STATE=d + '/data/net',
                   ACME_AGENT_ROOT_STATE=d + '/data/root', ACME_AGENT_RUN=d + '/run',
                   ACME_HA_PANEL_PORT=str(panel), ACME_HA_PANEL_FROM='127.0.0.1',
                   ACME_HA_PANEL_BIND='127.0.0.1')
        os.makedirs(d + '/data')
        p = subprocess.Popen([sys.executable, '-I', AGENT, 'ha', 'run'], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            def get(path, hdr=None, body=None):
                import urllib.request
                req = urllib.request.Request('http://127.0.0.1:%d%s' % (panel, path), data=body,
                                             headers=hdr or {})
                try:
                    with urllib.request.urlopen(req, timeout=5) as r:
                        return r.status, r.read()
                except urllib.error.HTTPError as e:
                    return e.code, e.read()
            code = None
            for _i in range(100):
                try:
                    code, page = get('/')
                    break
                except OSError:
                    time.sleep(0.2)
            self.assertEqual(code, 200)
            self.assertIn(b'acme agent', page)
            code, st = get('/api/state')
            st = json.loads(st)
            self.assertEqual(st['agent']['joined'], False)
            # the program runs from /data/lib (an update kept across the app's restarts)
            self.assertTrue(os.path.isfile(d + '/data/lib/acme_agent_ha.py'))
            # a POST without the panel's header refused
            code, _b = get('/api/policy/check', {'Content-Type': 'application/json'}, b'{}')
            self.assertEqual(code, 403)
            code, j = get('/api/policy/apply', {'Content-Type': 'application/json',
                                                'X-Requested-With': 'acme-agent'},
                          json.dumps({'text': 'acme-agent allow unit core restart\n'}).encode())
            self.assertTrue(json.loads(j)['written'], j)
            with open(d + '/data/etc/policy') as f:
                self.assertIn('allow unit core restart', f.read())
            # the network side: the agent's account, no Supervisor token
            import pwd
            uid = pwd.getpwnam(RUN_USER).pw_uid

            def kids():
                out = {}
                for pid in os.listdir('/proc'):
                    if not pid.isdigit():
                        continue
                    try:
                        with open('/proc/%s/cmdline' % pid, 'rb') as f:
                            cmd = [x for x in f.read().split(b'\0') if x]
                        with open('/proc/%s/status' % pid) as f:
                            ppid = int([x for x in f.read().splitlines()
                                        if x.startswith('PPid:')][0].split()[1])
                    except (OSError, IndexError, ValueError):
                        continue
                    if ppid == p.pid and cmd:
                        out[cmd[-1].decode()] = int(pid)
                return out
            for _i in range(50):
                k = kids()
                if 'serve' in k and 'root' in k:
                    break
                time.sleep(0.2)
            self.assertIn('serve', k)
            self.assertEqual(os.stat('/proc/%d' % k['serve']).st_uid, uid)
            with open('/proc/%d/environ' % k['serve'], 'rb') as f:
                self.assertNotIn(b'SUPERVISOR_TOKEN', f.read())
            # SIGUSR1: both sides started again
            import signal
            os.kill(p.pid, signal.SIGUSR1)
            for _i in range(100):
                k2 = kids()
                if k2.get('serve') and k2['serve'] != k['serve'] and k2.get('root') and \
                        k2['root'] != k['root']:
                    break
                time.sleep(0.2)
            self.assertNotEqual(k2.get('serve'), k['serve'])
            self.assertNotEqual(k2.get('root'), k['root'])
        finally:
            p.terminate()
            out = p.communicate(timeout=30)[0].decode('utf-8', 'replace')
            shutil.rmtree(d, ignore_errors=True)
        self.assertEqual(p.returncode, 0, out)
        self.assertIn('running in Home Assistant', out)


class Shipped(unittest.TestCase):
    def test_package_and_hash(self):
        self.assertIn('acme_agent_ha.py', AG.AGENT_FILES)
        self.assertIn('acme_agent_ha_panel.html', AG.PKG_MORE)
        sys.path.insert(0, ROOT)
        from acmelib.certs import agents as G
        codes = G.shipped_codes()
        # an agent before 1.0.222 updated itself without Home Assistant's two files
        import hashlib
        h = hashlib.sha256()
        for n in AG.AGENT_FILES:
            if n.startswith('acme_agent_ha'):
                h.update(b'\0' * 32)
            else:
                with open(os.path.join(ROOT, 'deploy', 'agent', n), 'rb') as f:
                    h.update(hashlib.sha256(f.read()).digest())
        self.assertIn(h.hexdigest(), codes)


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)
    srv.shutdown()



class Addon(unittest.TestCase):
    """1.0.222: the app's repository made from deploy/ha-addon for a release."""
    def test_check_and_build(self):
        import importlib.util as iu
        import glob
        import tempfile
        import yaml
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sp = iu.spec_from_file_location('ha_addon', os.path.join(root, 'tools', 'ha_addon.py'))
        T = iu.module_from_spec(sp)
        sp.loader.exec_module(T)
        self.assertEqual(T.check(), [])
        pkgs = sorted(glob.glob(os.path.join(root, 'release', 'acme-agent-*.tar.gz')))
        if not pkgs:
            self.skipTest('no release package')
        ver = re.search(r'acme-agent-([0-9.]+)\.tar\.gz$', pkgs[-1]).group(1)
        with tempfile.TemporaryDirectory() as out:
            v, sha = T.build(out, ver)
            cfg = yaml.safe_load(open(os.path.join(out, 'acme_agent', 'config.yaml')))
            self.assertEqual((v, cfg['version'], cfg['slug']), (ver, ver, 'acme_agent'))
            self.assertTrue(cfg['ingress'] and cfg['hassio_api'] and cfg['host_network'])
            self.assertIn('ssl', [m.get('type') if isinstance(m, dict) else str(m).split(':')[0]
                                  for m in cfg['map']])
            b = yaml.safe_load(open(os.path.join(out, 'acme_agent', 'build.yaml')))
            self.assertEqual(b['args']['AGENT_SHA256'], sha)
            self.assertEqual(len(sha), 64)
            df = open(os.path.join(out, 'acme_agent', 'Dockerfile')).read()
            self.assertIn('sha256sum -c', df)
            self.assertNotIn('{', open(os.path.join(out, 'acme_agent', 'config.yaml')).read()
                             .replace('{}', ''))
            self.assertTrue(os.path.isfile(os.path.join(out, 'repository.yaml')))
            self.assertTrue(os.path.isfile(os.path.join(out, 'acme_agent', 'icon.png')))


class Kind(unittest.TestCase):
    """1.0.222: Home Assistant's agent - a target kind of its own in acme."""
    def test_kind(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if root not in sys.path:
            sys.path.insert(0, root)
        import acme  # noqa: F401
        from acmelib.certs import agents as G
        from acmelib.plugins import base
        base.REGISTRY.reload()
        c = base.REGISTRY.get('target', 'agent_homeassistant')
        self.assertEqual(c.title, 'Home Assistant with acme-agent')
        p = [f for f in c.deploy_fields if f['key'] == 'preset'][0]
        self.assertEqual(p['default'], 'ha-ssl')
        self.assertEqual([o[0] for o in p['options']], ['ha-ssl', 'homeassistant', 'ha-nginx',
                                                        'custom'])
        self.assertIn('agent_homeassistant', G.AGENT_KINDS)
        self.assertEqual(G.enroll_kind_of('homeassistant'), 'agent_homeassistant')
        self.assertEqual(G.enroll_kind_of('linux'), 'agent')
        self.assertEqual(G.enroll_kind_of('windows'), 'agent_windows')
        # a team that takes Linux agents only: its Home Assistant as before 1.0.222
        self.assertEqual(G.enroll_kind_of('homeassistant', ['agent']), 'agent')
        self.assertEqual(G.enroll_kind_of('homeassistant', ['agent_homeassistant']),
                         'agent_homeassistant')
        self.assertEqual(G.enroll_kind({'target_kinds': ['agent_homeassistant']}),
                         'agent_homeassistant')


    def test_lines_acme_shows(self):
        # 1.0.224: core / addon:SLUG as they are (no .service), ha … commands as units
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if root not in sys.path:
            sys.path.insert(0, root)
        import acme  # noqa: F401
        from acmelib.plugins.targets import agent as AT
        from acmelib.plugins.targets import agent_homeassistant as AH
        from acmelib.certs import agent_policy as P
        self.assertEqual(AH.ha_cmd_ops('ha core restart'), [{'unit': 'core', 'verb': 'restart', 'ha': True}])
        got = AH.ha_cmd_ops('ha apps restart core_nginx_proxy')
        self.assertIn('addon:core_nginx_proxy', repr(got))
        self.assertTrue(AT.ha_unit('core'))
        self.assertTrue(AT.ha_unit('addon:core_nginx_proxy'))
        self.assertFalse(AT.ha_unit('nginx'))
        t = {x['key']: x for x in P.templates()}
        self.assertIn('homeassistant', t)
        self.assertIn('ha-nginx', t)
        self.assertNotIn('.service', repr(t['homeassistant']['units']))
        self.assertIn('core', t['homeassistant']['units'])
        self.assertIn('addon:core_nginx_proxy', t['ha-nginx']['units'])

    def test_discovery_one_line_a_folder(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if root not in sys.path:
            sys.path.insert(0, root)
        import acme  # noqa: F401
        from acmelib.certs import agent_discover as AD
        f = {'kind': 'homeassistant', 'preset': 'homeassistant', 'reload': 'ha core restart',
             'files': [{'path': '/ssl/fullchain.pem', 'format': 'fullchain-pem'},
                       {'path': '/ssl/privkey.pem', 'format': 'key-pem'}]}
        got = [i['allow'] for i in AD.items(f, 'linux')]
        self.assertEqual(len(got), len(set(got)), got)
        self.assertEqual(len([g for g in got if 'allow file /ssl ' in g]), 1, got)
        self.assertIn('acme-agent allow unit core restart', got)


    def test_one_card_for_ssl(self):
        # 1.0.225: Home Assistant and its proxy app on the same /ssl files - one card, one
        # deployment that restarts what serves them now
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if root not in sys.path:
            sys.path.insert(0, root)
        import acme  # noqa: F401
        from acmelib.certs import agent_discover as AD
        files = [{'path': '/ssl/fullchain.pem', 'format': 'fullchain-pem', 'role': 'cert'},
                 {'path': '/ssl/privkey.pem', 'format': 'key-pem', 'role': 'key'}]
        h = {'kind': 'homeassistant', 'preset': 'homeassistant', 'reload': 'ha core restart',
             'files': [dict(x) for x in files], 'listen': ['8123 http'], 'title': 'Home Assistant'}
        p = {'kind': 'nginxproxy', 'preset': 'ha-nginx', 'reload': 'ha apps restart core_nginx_proxy',
             'files': [dict(x) for x in files], 'listen': ['443 https'], 'state': 'stopped',
             'unit': 'addon:core_nginx_proxy'}
        for f in (h, p):
            f['prefill'] = AD.prefill(f, 'linux')
            f['items'] = AD.items(f, 'linux')
        got = AD._ha_one([h, p], 'linux')
        self.assertEqual(len(got), 1)
        c = got[0]
        self.assertTrue(c['one_place'])
        self.assertEqual(c['prefill']['preset'], 'ha-ssl')
        self.assertEqual(c['prefill']['reload_cmd'], ['ha ssl restart'])
        allow = [i['allow'] for i in c['items']]
        self.assertIn('acme-agent allow unit ssl restart', allow)
        self.assertEqual(len([a for a in allow if 'allow file /ssl ' in a]), 1, allow)
        self.assertEqual([s['now'] for s in c['together']], ['idle', 'idle'])
        # Home Assistant's own https from other files: two cards as before
        h2 = dict(h, files=[{'path': '/ssl/ha.pem', 'format': 'fullchain-pem', 'role': 'cert'}])
        self.assertEqual(len(AD._ha_one([h2, p], 'linux')), 2)


class Terminal(unittest.TestCase):
    """1.0.223: acme-agent in Home Assistant's terminal - /config/acme-agent asks the app."""
    def test_terminal(self):
        if os.geteuid() != 0:
            self.skipTest('the policy is root\'s')
        write_cfg(BASE)
        port = free_port()
        env = dict(os.environ, ACME_HA_PANEL_PORT=str(port), ACME_HA_PANEL_FROM='127.0.0.2',
                   ACME_HA_PANEL_BIND='127.0.0.1', ACME_HA_CLI_URL='http://127.0.0.1:%d' % port)
        pol = os.path.join(AG.ETC, 'policy')
        before = open(pol).read() if os.path.exists(pol) else None
        p = subprocess.Popen([sys.executable, '-I', AGENT, 'ha', 'panel'], env=env)
        cfg = os.path.join(TMP, 'config')
        try:
            for _i in range(100):
                if os.path.exists(os.path.join(cfg, 'acme-agent')):
                    try:
                        socket.create_connection(('127.0.0.1', port), 1).close()
                        break
                    except OSError:
                        pass
                time.sleep(0.1)
            conf = os.path.join(cfg, '.acme-agent')
            self.assertEqual(os.stat(conf).st_mode & 0o777, 0o600)
            self.assertIn('ACME_AGENT_TOKEN=', open(conf).read())
            sh = os.path.join(cfg, 'acme-agent')

            def run(*args):
                got = subprocess.run(['sh', sh] + list(args), capture_output=True, text=True,
                                     timeout=60)
                return got.returncode, got.stdout + got.stderr
            rc, out = run('audit', 'on')
            self.assertEqual(rc, 0, out)
            self.assertIn('audit chain', open(pol).read())
            rc, out = run('sudo', 'acme-agent', 'allow', 'unit', 'core', 'restart')
            self.assertEqual(rc, 0, out)
            rc, out = run('policy', 'show')
            self.assertEqual(rc, 0, out)
            self.assertIn('allow unit core restart', out)
            got = subprocess.run(['sh', sh, 'policy', 'apply', '-'], capture_output=True, text=True,
                                 timeout=60, input='allow discover\nallow unit core restart\n'
                                 'audit chain\n')
            self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
            self.assertIn('allow discover', open(pol).read())
            rc, out = run('join', 'ACAG1.x')
            self.assertEqual(rc, 2)
            self.assertIn('panel', out)
            rc, out = run()
            self.assertEqual(rc, 0)
            self.assertIn('audit on', out)
            # another token, or from elsewhere: refused
            with open(conf) as f:
                good = f.read()
            with open(conf, 'w') as f:
                f.write(good.replace('ACME_AGENT_TOKEN=', 'ACME_AGENT_TOKEN=x'))
            rc, out = run('audit', 'off')
            self.assertEqual(rc, 1)
            self.assertIn('refused', out)
            self.assertIn('audit chain', open(pol).read())
            self.assertTrue(HA.cli_from_ok('172.30.33.5'))
            self.assertFalse(HA.cli_from_ok('192.168.1.5'))
        finally:
            p.terminate()
            p.wait(10)
            if before is None:
                if os.path.exists(pol):
                    os.unlink(pol)
            else:
                with open(pol, 'w') as f:
                    f.write(before)


class DeployLines(unittest.TestCase):
    """1.0.227: a deployment of ha ssl restart is shown and asked for as Home Assistant takes
    it - never systemctl restart ssl or allow unit ssl.service."""

    def test_words_and_needs(self):
        sys.path.insert(0, ROOT)
        from acmelib.plugins.targets import agent as AG
        from acmelib.plugins.targets import agent_homeassistant as AH
        from acmelib.certs import agents
        op = AH.ha_cmd_ops('ha ssl restart')[0]
        self.assertEqual(AG.op_words(op), 'ha ssl restart')
        self.assertEqual(AG.op_words(AH.ha_cmd_ops('ha core restart')[0]), 'ha core restart')
        # a Linux unit named core stays a systemd unit
        self.assertEqual(AG.op_words({'unit': 'core', 'verb': 'restart'}), 'systemctl restart core')
        m = agents.agent_mod()
        part = {'files': [], 'stale': [], 'pre': [], 'test': [], 'reload': [op], 'post': [],
                'script': None}
        try:
            m.plan_check(m.parse_policy(''), part)
            self.fail('allowed without a line')
        except m.Refused as e:
            needs = [AG.ha_need(n) for n in e.needs]
        self.assertEqual(needs[0]['allow'], 'acme-agent allow unit ssl restart')
        # the policy the agent in Home Assistant reports: units without .service
        pol = AG.ha_policy({'units': {'ssl': ['restart']}, 'files': [], 'tests': []})
        full = dict(m.parse_policy(''))
        full['units'] = pol['units']
        m.plan_check(full, part)            # passes

    def test_panel_takes_a_linux_line(self):
        self.assertEqual(HA.norm_unit('ssl.service'), 'ssl')
        self.assertEqual(HA.norm_unit('core.service'), 'core')

if __name__ == '__main__':
    unittest.main()
