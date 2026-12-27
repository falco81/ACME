#!/usr/bin/env python3
"""The MikroTik target (1.0.257): one name kept across renewals, the API (api-ssl / api) as a
way in, the files written through REST / the API, "Find on the router".

    python3 test/test_target_mikrotik_keep.py

Against a small RouterOS kept in memory: its certificates, the uses of them (IP services,
hotspot profiles, the SSTP server) kept by the certificate's id as RouterOS does, so a
renamed certificate shows under its new name wherever it is used. Spoken to through REST
(FakeCtx), the API (a socket pair, the RouterOS API's sentences) and the CLI over SSH.
"""
import hashlib
import json
import os
import re
import socket
import sys
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import test_targets as T  # noqa: E402
from test_targets import FakeBundle, FakeCtx, FakeSsh, make  # noqa: E402
from acmelib.plugins.issuers import mikrotik_ca as MT  # noqa: E402
from acmelib.plugins.targets import _common as C  # noqa: E402
from acmelib.plugins.base import PluginError  # noqa: E402


def setUpModule():
    T.setUpModule()


def tearDownModule():
    T.tearDownModule()


def fp_pem(pem):
    return hashlib.sha256(C.pem_to_der(pem)).hexdigest()


class Router(object):
    """RouterOS in memory: uses point at a certificate's id."""

    def __init__(self):
        self.certs, self.files, self.n = [], {}, 0
        self.services = [{'.id': '*A', 'name': 'www-ssl', 'cert': None},
                         {'.id': '*B', 'name': 'api-ssl', 'cert': None},
                         {'.id': '*C', 'name': 'ssh', 'cert': None}]
        self.hotspot = [{'.id': '*H', 'name': 'hsprof1', 'cert': None}]
        self.sstp = {'cert': None}
        self.locked = set()             # ids something acme does not know holds
        self.version = '7.24.8'         # no reverse-proxy among the services either way
        self.log = []

    def nid(self):
        self.n += 1
        return '*%X' % (0x10 + self.n)

    def by_name(self, name):
        return next((c for c in self.certs if c['name'] == name), None)

    def by_id(self, i):
        return next((c for c in self.certs if c['.id'] == i), None)

    def name_of(self, i):
        c = self.by_id(i)
        return c['name'] if c else 'none'

    def add_cert(self, name, pem, key=True):
        c = {'.id': self.nid(), 'name': name, 'fingerprint': fp_pem(pem),
             'private-key': 'true' if key else 'false', 'common-name': 'www.example.test',
             'subject-alt-name': 'DNS:www.example.test,DNS:example.test',
             'invalid-after': '2027-01-30 00:00:00'}
        self.certs.append(c)
        return c

    # -- the records, as REST shows them -------------------------------------------------
    def view(self, path):
        if path == '/system/resource':
            return {'version': self.version, 'board-name': 'hEX'}
        if path == '/certificate':
            return [dict(c) for c in self.certs]
        if path == '/ip/service':
            # RouterOS 7.2x: a dynamic row of each open connection, named as the service
            return [{'.id': s['.id'], 'name': s['name'], 'certificate': self.name_of(s['cert'])}
                    for s in self.services] + [
                {'.id': '*D1', 'name': 'api-ssl', 'dynamic': 'true', 'connection': 'true',
                 'remote': '192.0.2.10:52340', 'certificate': ''}]
        if path == '/ip/hotspot/profile':
            return [{'.id': h['.id'], 'name': h['name'],
                     'ssl-certificate': self.name_of(h['cert'])} for h in self.hotspot]
        if path == '/interface/sstp-server/server':
            return {'certificate': self.name_of(self.sstp['cert']), 'enabled': 'true'}
        if path == '/file':
            return [{'.id': '*F' + n, 'name': n, 'contents': d} for n, d in self.files.items()]
        raise KeyError('no such command')

    def do(self, method, path, body=None):
        """-> data; KeyError: 404, ValueError: 400."""
        self.log.append((method, path, body))
        body = body or {}
        path, _q, query = path.partition('?')
        if method == 'GET':
            got = self.view(path)
            if query.startswith('name='):
                got = [r for r in got if r.get('name') == query[5:]]
            return got
        if method in ('PUT', 'POST') and path in ('/file', '/file/add'):
            self.files[body['name']] = body['contents']
            return {}
        if method == 'POST' and path == '/certificate/import':
            fn = body['file-name']
            data = self.files.get(fn)
            if data is None:
                raise ValueError('no such file')
            if 'PRIVATE KEY' in data:
                leaf = [c for c in self.certs if c['private-key'] == 'false' and
                        not c.get('ca')]
                if not leaf:
                    raise ValueError('no certificate for the key')
                leaf[-1]['private-key'] = 'true'
            else:
                want = body.get('name')
                name = want if want and not self.by_name(want) and '-ca' not in fn \
                    else fn + '_0'
                c = self.add_cert(name, data, key=False)
                if '-ca' in fn or data.count('BEGIN CERTIFICATE') and self.is_ca(data):
                    c['ca'] = True
            return [{'certificates-imported': '1'}]
        if method == 'PATCH':
            base, _s, iid = path.rpartition('/')
            if base == '/certificate':
                self.by_id(iid)['name'] = body['name']
                return {}
            if iid == '*D1':
                raise ValueError('failure: this is configured elsewhere')
            rec = next(r for r in (self.services if base == '/ip/service' else self.hotspot)
                       if r['.id'] == iid)
            target = self.by_name(list(body.values())[0])
            if target is None:
                raise ValueError('no such certificate')
            rec['cert'] = target['.id']
            return {}
        if method == 'POST' and path == '/interface/sstp-server/server/set':
            self.sstp['cert'] = self.by_name(body['certificate'])['.id']
            return {}
        if method == 'DELETE':
            base, _s, iid = path.rpartition('/')
            if base == '/certificate':
                if iid in self.locked or any(
                        s['cert'] == iid for s in self.services + self.hotspot):
                    raise ValueError('failure: certificate is in use')
                self.certs = [c for c in self.certs if c['.id'] != iid]
                return {}
            if base == '/file':
                self.files.pop(iid[2:], None)
                return {}
        raise KeyError('no such command')

    @staticmethod
    def is_ca(pem):
        return 'ca.crt' in pem          # never: the chain's files are named -caN

    # -- REST through FakeCtx ------------------------------------------------------------
    def routes(self):
        def h(call):
            try:
                body = json.loads(call['body']) if call.get('body') else None
                got = self.do(call['method'], call['path'][len('/rest'):] +
                              ('?' + '&'.join('%s=%s' % (k, v[0]) for k, v in
                                              call['query'].items()) if call.get('query')
                               else ''), body)
                return 200, got
            except KeyError as e:
                return 404, {'error': 404, 'message': 'Not Found', 'detail': str(e)}
            except ValueError as e:
                return 400, {'error': 400, 'message': 'Bad Request', 'detail': str(e)}
        return [(m, r'/rest/', h) for m in ('GET', 'PUT', 'POST', 'PATCH', 'DELETE')]

    # -- the API, its sentences turned into the same calls ---------------------------------
    def api_serve(self, sock):
        api = MT.RosApi(sock)
        try:
            while True:
                try:
                    sen = api.sentence()
                except (ConnectionError, OSError):
                    return
                cmd, attrs, q = sen[0], {}, {}
                for w in sen[1:]:
                    k, _s, v = w[1:].partition('=')
                    (attrs if w[0] == '=' else q)[k] = v
                self.log.append(('api', cmd, dict(attrs)))
                if cmd == '/login':
                    api.send(['!done'])
                    continue
                base, _s, verb = cmd.rpartition('/')
                try:
                    if verb == 'print':
                        got = self.do('GET', base + ('?name=' + q['name'] if 'name' in q
                                                     else ''))
                        for r in (got if isinstance(got, list) else [got]):
                            if attrs.get('.proplist'):
                                r = {k: v for k, v in r.items()
                                     if k in attrs['.proplist'].split(',')}
                            api.send(['!re'] + ['=%s=%s' % kv for kv in r.items()])
                    elif verb == 'add':
                        self.do('PUT', base, attrs)
                    elif verb == 'set' and '.id' in attrs:
                        i = attrs.pop('.id')
                        self.do('PATCH', '%s/%s' % (base, i), attrs)
                    elif verb == 'set':
                        self.do('POST', cmd, attrs)
                    elif verb == 'remove':
                        self.do('DELETE', '%s/%s' % (base, attrs['.id']))
                    else:
                        self.do('POST', cmd, attrs)
                    api.send(['!done'])
                except (KeyError, ValueError, StopIteration, AttributeError) as e:
                    api.send(['!trap', '=message=%s' % (e or 'failure')])
                    api.send(['!done'])
        finally:
            sock.close()

    # -- the CLI over SSH ----------------------------------------------------------------
    def ssh(self):
        r = self

        class Ssh(FakeSsh):
            def put(self, data, path, mode=0o600, owner=None, via='shell'):
                FakeSsh.put(self, data, path, mode, owner, via)
                r.files[path] = data.decode() if isinstance(data, bytes) else data

        def q(v):
            return v.strip('"')

        def terse(c, i):
            out = []
            for n, c_ in enumerate(r.certs):
                out.append('%2d %s name="%s" common-name="%s" fingerprint="%s" '
                           'invalid-after="%s"' % (n, 'K' if c_['private-key'] == 'true'
                                                   else '', c_['name'], c_['common-name'],
                                                   c_['fingerprint'], c_['invalid-after']))
            return 0, '\n'.join(out) + '\n', ''

        def svc_terse(c, i):
            return 0, '\n'.join('%2d    name=%s certificate=%s' % (n, s['name'],
                                                               r.name_of(s['cert']))
                                for n, s in enumerate(r.services)) + '\n', ''

        def imp(c, i):
            r.do('POST', '/certificate/import', {'file-name': q(re.search(
                r'file-name=("[^"]*")', c).group(1))})
            return 0, 'certificates-imported: 1', ''

        def setname(c, i):
            m = re.match(r'/certificate set \[find where name=("[^"]*")\] name=("[^"]*")', c)
            r.by_name(q(m.group(1)))['name'] = q(m.group(2))
            return 0, '', ''

        def repoint(c, i):
            m = re.match(r'(/ip service|/ip hotspot profile|/ip ipsec identity) set '
                         r'\[find where ([\w-]+)=("[^"]*")\] [\w-]+=("[^"]*")', c)
            rows = {'/ip service': r.services, '/ip hotspot profile': r.hotspot}.get(
                m.group(1), [])
            old, new = r.by_name(q(m.group(3))), r.by_name(q(m.group(4)))
            for row in rows:
                if old and row['cert'] == old['.id']:
                    row['cert'] = new['.id']
            return 0, '', ''

        def bind(c, i):
            m = re.match(r'/ip service set \[find where name=("[^"]*")\] certificate=("[^"]*")',
                         c)
            next(s for s in r.services if s['name'] == q(m.group(1)))['cert'] = \
                r.by_name(q(m.group(2)))['.id']
            return 0, '', ''

        def bind_hs(c, i):
            m = re.match(r'/ip hotspot profile set \[find(?: where name=("[^"]*"))?\] '
                         r'ssl-certificate=("[^"]*")$', c)
            for h in r.hotspot:
                if m.group(1) is None or h['name'] == q(m.group(1)):
                    h['cert'] = r.by_name(q(m.group(2)))['.id']
            return 0, '', ''

        def svc_len(c, i):
            m = re.search(r'name=("[^"]*")', c)
            return 0, '%d\n' % len([x for x in r.services if x['name'] == q(m.group(1))]), ''

        def ver(c, i):
            return 0, '%s\n' % r.version, ''

        def hs_len(c, i):
            m = re.search(r'name=("[^"]*")', c)
            return 0, '%d\n' % len([h for h in r.hotspot
                                     if not m or h['name'] == q(m.group(1))]), ''

        def rm(c, i):
            name = q(re.search(r'name=("[^"]*")', c).group(1))
            try:
                r.do('DELETE', '/certificate/%s' % r.by_name(name)['.id'])
            except ValueError as e:
                return 0, str(e), ''
            return 0, '', ''
        return Ssh([
            (r'^/certificate print detail terse', terse),
            (r'^/ip service print detail terse', svc_terse),
            (r'^/certificate import', imp),
            (r'^/certificate set \[find where name=', setname),
            (r'^/ip service set \[find where name=', bind),
            (r'^:put \[:len \[/ip hotspot profile find', hs_len),
            (r'^:put \[:len \[/ip service find', svc_len),
            (r'^:put \[/system resource get version\]', ver),
            (r'^/ip hotspot profile set \[find(?: where name="[^"]*")?\] ssl-certificate=', bind_hs),
            (r'^/ip (service|hotspot profile|ipsec identity) set \[find where', repoint),
            (r'^/certificate remove', rm),
        ])


class Rest(unittest.TestCase):
    mode = 'rest'

    def setUp(self):
        self.r = Router()
        self.ssh = self.r.ssh()
        self.ctx = FakeCtx(self.r.routes(), ssh=self.ssh)

    def opener(self, addr, timeout=None):
        c, srv = socket.socketpair()
        threading.Thread(target=self.r.api_serve, args=(srv,), daemon=True).start()
        return c

    def target(self, **cfg):
        c = {'host': 'rtr.example.test', 'user': 'acme', 'password': 'pw', 'mode': self.mode,
             'api_tls': False}
        c.update(cfg)
        t = make('mikrotik', c, self.ctx)
        t.api_opener = self.opener              # the router's API: a socket pair
        return t

    def test_first_then_renewal_keeps_the_name(self):
        t = self.target()
        a = FakeBundle('a')
        t.deploy(a, {'cert_mode': 'keep', 'services': 'www-ssl'})
        stable = 'acme-www.example.test'
        c = self.r.by_name(stable)
        self.assertTrue(c and c['private-key'] == 'true')
        self.assertEqual(c['fingerprint'], a.fingerprint)
        self.assertEqual(self.r.name_of(self.r.services[0]['cert']), stable)
        self.assertEqual(self.r.files, {})                          # no file left
        # bound by hand to the hotspot and the SSTP server meanwhile
        self.r.hotspot[0]['cert'] = c['.id']
        self.r.sstp['cert'] = c['.id']
        b = FakeBundle('b')
        self.ctx.steps = []
        said = t.deploy(b, {'cert_mode': 'keep', 'services': 'www-ssl'})
        new = self.r.by_name(stable)
        self.assertEqual(new['fingerprint'], b.fingerprint)
        self.assertNotEqual(new['.id'], c['.id'])
        for use in (self.r.services[0]['cert'], self.r.hotspot[0]['cert'],
                    self.r.sstp['cert']):
            self.assertEqual(use, new['.id'])
        self.assertIsNone(self.r.by_id(c['.id']))                    # the old one removed
        self.assertEqual([x['name'] for x in self.r.certs if x['private-key'] == 'true'],
                         [stable])
        self.assertIn('%s replaced' % stable, said)
        self.assertIn('hsprof1', said)
        # the same once more: nothing done
        n = len(self.r.log)
        again = t.deploy(b, {'cert_mode': 'keep', 'services': 'www-ssl'})
        self.assertTrue('already' in again or 'as %s' % stable in again, again)
        self.assertFalse([x for x in self.r.log[n:] if x[0] not in ('GET', 'api')])

    def test_a_name_typed_and_a_use_acme_does_not_know(self):
        t = self.target()
        a = FakeBundle('a')
        self.r.files['seed.crt'] = a.cert_pem
        old = self.r.add_cert('router-https', a.cert_pem)
        self.r.locked.add(old['.id'])
        self.r.services[1]['cert'] = old['.id']                     # api-ssl, by hand
        t.deploy(FakeBundle('b'), {'cert_mode': 'keep', 'cert_name': 'router-https',
                                   'services': ''})
        new = self.r.by_name('router-https')
        self.assertEqual(self.r.services[1]['cert'], new['.id'])     # moved
        kept = [x for x in self.r.certs if x['name'].startswith('router-https-old-')]
        self.assertEqual(len(kept), 1)                               # held: kept, said
        self.assertTrue(any(lv == 'warn' and 'stays as router-https-old-' in w
                            for lv, w in self.ctx.steps))

    def test_default_binds_nothing_keeps_what_was_bound(self):
        t = self.target()
        t.deploy(FakeBundle('a'), {'cert_mode': 'keep', 'bind': ''})
        stable = 'acme-www.example.test'
        c = self.r.by_name(stable)
        self.assertTrue(all(s['cert'] is None for s in self.r.services))   # none touched
        self.r.services[2]['cert'] = None
        self.r.services[0]['cert'] = c['.id']                             # bound by hand
        t.deploy(FakeBundle('b'), {'cert_mode': 'keep', 'bind': ''})
        new = self.r.by_name(stable)
        self.assertEqual(self.r.services[0]['cert'], new['.id'])
        self.assertIsNone(self.r.services[1]['cert'])                     # api-ssl untouched

    def test_hotspot(self):
        """1.0.264: 'hotspot' binds every hotspot server profile, 'hotspot:<profile>' one."""
        self.r.hotspot.append({'.id': '*H2', 'name': 'guests', 'cert': None})
        t = self.target()
        t.deploy(FakeBundle('a'), {'cert_mode': 'keep', 'bind': 'hotspot:guests'})
        c = self.r.by_name('acme-www.example.test')
        self.assertIsNone(self.r.hotspot[0]['cert'])
        self.assertEqual(self.r.hotspot[1]['cert'], c['.id'])
        t.deploy(FakeBundle('b'), {'cert_mode': 'keep', 'bind': 'hotspot'})
        c = self.r.by_name('acme-www.example.test')
        self.assertEqual([h['cert'] for h in self.r.hotspot], [c['.id'], c['.id']])
        with self.assertRaises(PluginError) as e:
            t.deploy(FakeBundle('a'), {'cert_mode': 'keep', 'bind': 'hotspot:nope'})
        self.assertIn('nope', str(e.exception))

    def test_reverse_proxy_on_an_older_routeros(self):
        """1.0.279: RouterOS 7.20.8 has no reverse-proxy (7.22+) - left out with a word, the
        rest bound; a service the router does not have otherwise still fails."""
        self.r.version = '7.20.8 (stable)'
        t = self.target()
        t.deploy(FakeBundle('a'), {'cert_mode': 'keep', 'bind': 'api-ssl\nreverse-proxy'})
        c = self.r.by_name('acme-www.example.test')
        self.assertEqual(self.r.services[1]['cert'], c['.id'])
        warn = [w for lv, w in self.ctx.steps if lv == 'warn' and 'reverse-proxy' in w]
        self.assertEqual(warn, ['reverse-proxy left out: RouterOS 7.20.8 has no such service '
                                '(it is there from 7.22)'])
        self.assertFalse([w for lv, w in self.ctx.steps if w.startswith('reverse-proxy uses')])
        del self.r.services[0]
        with self.assertRaises(PluginError) as e:
            t.deploy(FakeBundle('b'), {'cert_mode': 'keep', 'bind': 'www-ssl'})
        self.assertIn('there is no service www-ssl', str(e.exception))

    def test_bad_name(self):
        with self.assertRaises(PluginError) as e:
            self.target().deploy(FakeBundle('a'), {'cert_mode': 'keep',
                                                   'cert_name': 'a "b"', 'services': ''})
        self.assertIn('letters, digits', str(e.exception))

    def test_find_on_the_router(self):
        a = FakeBundle('a')
        c = self.r.add_cert('router-https', a.cert_pem)
        self.r.add_cert('tmpl', a.cert_pem, key=False)
        self.r.services[0]['cert'] = c['.id']
        t = self.target()
        t.hint_names = ['www.example.test']
        got = t.catalog('router_certs')
        self.assertEqual([o[0] for o in got['options']], ['router-https'])
        self.assertIn('used by www-ssl', got['options'][0][1])
        self.assertEqual(got['pick'], 'router-https')
        # 1.0.292: chosen, "Also bind it to" shows what is bound to it now
        self.assertEqual(got['sets']['router-https'], {'bind': 'www-ssl'})

    def test_new_each_time_is_as_before(self):
        # a deployment saved without the choice: a new one each time, as before
        t = self.target()
        t.deploy(FakeBundle('a'), {'services': 'www-ssl', 'keep': 0})
        names = [x['name'] for x in self.r.certs]
        self.assertTrue(names and names[0].startswith('acme-www.example.test-'))
        # switched to one name: the dated one goes once the kept name serves
        t.deploy(FakeBundle('b'), {'cert_mode': 'keep', 'services': 'www-ssl'})
        self.assertEqual([x['name'] for x in self.r.certs if not x.get('ca')],
                         ['acme-www.example.test'])


class Api(Rest):
    """The API instead of REST; the files written through it - no SSH, no certificate."""
    mode = 'api'

    def target(self, **cfg):
        cfg.setdefault('files', 'api')
        return Rest.target(self, **cfg)

    def test_no_ssh_no_rest(self):
        t = self.target()
        t.deploy(FakeBundle('a'), {'cert_mode': 'keep', 'services': 'api-ssl'})
        self.assertEqual(self.ssh.conns, [])
        self.assertEqual([c for c in self.ctx.calls if '/rest/' in c.get('path', '')], [])
        adds = [x[2]['name'] for x in self.r.log if x[0] == 'api' and x[1] == '/file/add']
        self.assertEqual(adds, ['acme-www.example.test-new.crt',
                                'acme-www.example.test-new-ca1.crt',
                                'acme-www.example.test-new.key'])
        self.assertEqual(self.r.files, {})
        logins = lambda: len([x for x in self.r.log if x[:2] == ('api', '/login')])  # noqa: E731
        self.assertEqual(logins(), 1)                   # one session for the whole deployment
        self.assertIn('(API)', t.test())
        self.assertEqual(logins(), 2)
        # the chain's CA: named by its CN, not <name>-new; one copy after a renewal
        cas = [x['name'] for x in self.r.certs if x.get('ca')]
        self.assertEqual(cas, ['acme-ca-www.example.test'])
        t.deploy(FakeBundle('b'), {'cert_mode': 'keep', 'services': 'api-ssl'})
        self.assertEqual([x['name'] for x in self.r.certs if x.get('ca')],
                         ['acme-ca-www.example.test'])
        self.assertFalse([x for x in self.r.certs if x['name'].endswith('-new')])


class Ssh(Rest):
    mode = 'ssh'

    def test_find_on_the_router(self):
        a = FakeBundle('a')
        c = self.r.add_cert('router-https', a.cert_pem)
        self.r.services[0]['cert'] = c['.id']
        got = self.target().catalog('router_certs')
        self.assertEqual([o[0] for o in got['options']], ['router-https'])
        self.assertIn('used by www-ssl', got['options'][0][1])
        self.assertEqual(got['sets']['router-https'], {'bind': 'www-ssl'})

    def test_first_then_renewal_keeps_the_name(self):
        t = self.target()
        t.deploy(FakeBundle('a'), {'cert_mode': 'keep', 'services': 'www-ssl'})
        stable = 'acme-www.example.test'
        c = self.r.by_name(stable)
        self.r.hotspot[0]['cert'] = c['.id']
        b = FakeBundle('b')
        t.deploy(b, {'cert_mode': 'keep', 'services': 'www-ssl'})
        new = self.r.by_name(stable)
        self.assertEqual(new['fingerprint'], b.fingerprint)
        self.assertEqual(self.r.services[0]['cert'], new['.id'])
        self.assertEqual(self.r.hotspot[0]['cert'], new['.id'])
        self.assertIsNone(self.r.by_id(c['.id']))

    def test_new_each_time_is_as_before(self):
        pass                                # test_targets.MikroTikTest.test_ssh_v6

    def test_a_name_typed_and_a_use_acme_does_not_know(self):
        a = FakeBundle('a')
        old = self.r.add_cert('router-https', a.cert_pem)
        self.r.locked.add(old['.id'])
        self.target().deploy(FakeBundle('b'), {'cert_mode': 'keep',
                                               'cert_name': 'router-https', 'services': ''})
        self.assertTrue(any(x['name'].startswith('router-https-old-') for x in self.r.certs))
        self.assertTrue(any(lv == 'warn' for lv, w in self.ctx.steps))


class Served(unittest.TestCase):
    def test_places(self):
        mk = lambda **c: make('mikrotik', dict({'host': 'rtr.example.test', 'user': 'u'}, **c),
                              FakeCtx())
        self.assertEqual(mk().served_places({'services': 'www-ssl\napi-ssl'}),
                         [('rtr.example.test', 443), ('rtr.example.test', 8729, '', 'mikrotik-api-ssl')])
        self.assertEqual(mk(port=8443).served_places({'services': 'www-ssl'}),
                         [('rtr.example.test', 8443)])
        self.assertEqual(mk(mode='api', api_port=9729).served_places({'services': 'api-ssl'}),
                         [('rtr.example.test', 9729, '', 'mikrotik-api-ssl')])
        self.assertEqual(mk().served_places({'services': 'ovpn', 'cert_mode': 'keep'}), [])
        self.assertEqual(mk().served_places({'services': 'www-ssl\nsstp'}),
                         [('rtr.example.test', 443)])

    def test_the_check_kind(self):
        from acmelib.plugins.base import Registry
        cls = Registry(extra_dirs=[]).reload().get('check', 'mikrotik-api-ssl')
        self.assertEqual(cls.default_port, 8729)


class Describe(unittest.TestCase):
    def test_fields_and_czech(self):
        cls = make('mikrotik', {'host': 'x', 'user': 'u'}, FakeCtx()).__class__
        d = cls.describe()
        f = {x['key']: x for x in d['fields'] + d.get('deploy_fields', [])}
        self.assertEqual(f['cert_mode']['default'], 'keep')          # new deployments
        self.assertEqual(f['cert_name']['type'], 'catalog')
        self.assertEqual(f['files']['default'], 'ssh')
        self.assertEqual(f['mode']['default'], 'rest')
        cs = json.load(open(os.path.join(os.path.dirname(HERE), 'web/lang/cs.json')))
        known = {v['source'] for v in cs['strings'].values() if v.get('text')}
        words = []
        for x in f.values():
            words += [x.get('label'), x.get('help'), x.get('load_label')] + \
                [o[1] for o in x.get('options') or []]
        self.assertEqual([w for w in words if w and w not in known], [])


if __name__ == '__main__':
    unittest.main()
