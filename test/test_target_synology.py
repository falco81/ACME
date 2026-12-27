# -*- coding: utf-8 -*-
"""The Synology DSM target (1.0.280) against a DSM in memory: the sign-in path asked of
SYNO.API.Info, 2-step verification (a TOTP secret; a one-time code and then the device
token), the import replacing by description or by a picked id, a cut connection after the
import (DSM restarts its web server), services kept and moved (Service set; one that has it
already not sent), the error numbers in words, and what was before working as before."""
import json
import os
import re
import sys
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_targets as T  # noqa: E402
from test_targets import make  # noqa: E402
from acmelib.plugins.base import PluginError  # noqa: E402
from acmelib.plugins.targets import synology as S  # noqa: E402

FakeBundle, FakeCtx = T.FakeBundle, T.FakeCtx
SECRET = 'JBSWY3DPEHPK3PXP'
HERE = os.path.dirname(os.path.abspath(__file__))


def setUpModule():
    T.setUpModule()


def tearDownModule():
    T.tearDownModule()


def svc(name, subscriber='system', service='default', setable=True):
    return {'display_name': name, 'subscriber': subscriber, 'service': service,
            'isPkg': False, 'multiple_cert': True, 'owner': 'root', 'user_setable': setable}


class Dsm(object):
    def __init__(self):
        self.certs = [
            {'id': 'Def01', 'desc': 'synology default', 'is_default': True,
             'subject': {'common_name': 'synology'}, 'valid_till': 'Jan 1 2030',
             'services': [svc('DSM Desktop Service'), svc('FTPS', 'ftpd', 'ftpd')]},
            {'id': 'Old02', 'desc': 'old one', 'is_default': False,
             'subject': {'common_name': 'old.example.test'}, 'valid_till': 'Jan 1 2027',
             'services': [svc('WebDAV Server', 'webdav', 'webdav')]},
        ]
        self.otp_needed = False
        self.devices = set()
        self.cut_import = False
        self.cut_list = 0
        self.n = 0
        self.log = []
        self.max_auth = 7

    def ok(self, data=None):
        return 200, {'success': True, 'data': data or {}}

    def err(self, code):
        return 200, {'success': False, 'error': {'code': code}}

    def route(self, call):
        q = {k: v[0] for k, v in call['query'].items()}
        body = call['body'] or b''
        if 'multipart' in call['headers'].get('Content-Type', ''):
            p = self.multipart(body, call['headers']['Content-Type'])
        else:
            p = {k: v[0] for k, v in urllib.parse.parse_qs(body.decode()).items()}
            p.update(q)
        q.update(p) if 'api' not in q else None
        api, method = (q.get('api') or p.get('api')), (q.get('method') or p.get('method'))
        self.log.append((api, method, call['path'], dict(p), dict(call['headers'])))
        if api == 'SYNO.API.Info':
            return self.ok({'SYNO.API.Auth': {'path': 'auth.cgi', 'minVersion': 1,
                                              'maxVersion': self.max_auth}})
        if api == 'SYNO.API.Auth' and method == 'login':
            if p.get('passwd') != 'pw':
                return self.err(400)
            if self.otp_needed:
                if p.get('device_id') in self.devices:
                    pass
                elif p.get('otp_code') == S.totp(SECRET) or p.get('otp_code') == '123456':
                    if p.get('enable_device_token') == 'yes':
                        self.devices.add('dev-1')
                        return self.ok({'sid': 'SID', 'synotoken': 'TOK', 'device_id': 'dev-1'})
                elif p.get('otp_code'):
                    return self.err(404)
                else:
                    return self.err(403)
            return self.ok({'sid': 'SID', 'synotoken': 'TOK'})
        if api == 'SYNO.API.Auth':
            return self.ok()
        if p.get('_sid', q.get('_sid')) != 'SID':
            return self.err(119)
        if api == 'SYNO.Core.Certificate.CRT' and method == 'list':
            if self.cut_list:
                self.cut_list -= 1
                raise OSError('connection reset')
            return self.ok({'certificates': json.loads(json.dumps(self.certs))})
        if api == 'SYNO.Core.Certificate' and method == 'import':
            cid = p.get('id') or ''
            if cid:
                c = next(c for c in self.certs if c['id'] == cid)
                c['valid_till'] = 'Feb 1 2027'
                c['desc'] = p.get('desc') or c['desc']
            else:
                self.n += 1
                cid = 'New%02d' % self.n
                self.certs.append({'id': cid, 'desc': p.get('desc'), 'is_default': False,
                                   'subject': {'common_name': 'www.example.test'},
                                   'valid_till': 'Feb 1 2027', 'services': []})
            if p.get('as_default') == 'true':
                for c in self.certs:
                    c['is_default'] = c['id'] == cid
            if self.cut_import:
                self.cut_import = False
                self.cut_list = 2
                raise OSError('connection reset by peer')
            return self.ok({'id': cid})
        if api == 'SYNO.Core.Certificate.CRT' and method == 'delete':
            ids = json.loads(p['ids'])
            self.certs = [c for c in self.certs if c['id'] not in ids]
            return self.ok()
        if api == 'SYNO.Core.Certificate.Service' and method == 'set':
            for st in json.loads(p['settings']):
                old = next(c for c in self.certs if c['id'] == st['old_id'])
                new = next(c for c in self.certs if c['id'] == st['id'])
                k = (st['service']['subscriber'], st['service']['service'])
                old['services'] = [s for s in old['services']
                                   if (s['subscriber'], s['service']) != k]
                new['services'].append(st['service'])
            return self.ok()
        return self.err(103)

    @staticmethod
    def multipart(body, ctype):
        b = ctype.split('boundary=')[1].encode()
        out = {}
        for part in body.split(b'--' + b)[1:-1]:
            head, _, val = part.partition(b'\r\n\r\n')
            name = re.search(rb'name="([^"]+)"', head).group(1).decode()
            out[name] = val[:-2].decode('utf-8', 'replace')
        return out


class SynologyTest(unittest.TestCase):
    def setUp(self):
        self.d = Dsm()

        def ans(call):
            try:
                return self.d.route(call)
            except OSError:
                raise
        self.ctx = FakeCtx([('POST', r'/webapi/', ans)])
        S.time.sleep = lambda s: None

    def target(self, **cfg):
        c = {'host': 'nas.example.test', 'user': 'acme', 'password': 'pw'}
        c.update(cfg)
        return make('synology', c, self.ctx)

    def calls(self, api):
        return [x for x in self.d.log if x[0] == api]

    def test_first_import_then_replace_in_place(self):
        t = self.target()
        got = t.deploy(FakeBundle('a'), {})
        self.assertEqual(got, 'imported "acme www.example.test"')
        new = [c for c in self.d.certs if c['desc'] == 'acme www.example.test']
        self.assertEqual(len(new), 1)
        login = self.calls('SYNO.API.Auth')[0]
        self.assertEqual((login[2], login[3]['version']), ('/webapi/auth.cgi', '7'))
        imp = self.calls('SYNO.Core.Certificate')[0]
        self.assertEqual(imp[4].get('X-SYNO-TOKEN'), 'TOK')
        self.assertIn('inter_cert', imp[3])
        self.assertEqual(imp[3]['id'], '')
        # the same certificate again: nothing sent
        n = len(self.calls('SYNO.Core.Certificate'))
        self.assertIn('unchanged', t.deploy(FakeBundle('a'), {}))
        self.assertEqual(len(self.calls('SYNO.Core.Certificate')), n)
        # a renewal: the same id replaced
        self.assertEqual(t.deploy(FakeBundle('b'), {}), 'replaced "acme www.example.test"')
        self.assertEqual(self.calls('SYNO.Core.Certificate')[-1][3]['id'], new[0]['id'])
        self.assertEqual(len([c for c in self.d.certs if c['desc'] == 'acme www.example.test']),
                         1)
        q = [x for x in self.ctx.calls if 'method=import' in x['url']][-1]
        self.assertEqual(q['query'].get('SynoToken'), ['TOK'])

    def test_a_default_stays_default_and_services_stay(self):
        t = self.target()
        got = t.deploy(FakeBundle('a'), {'cert_mode': 'keep', 'desc': 'synology default'})
        self.assertEqual(got, 'replaced "synology default" (default)')
        c = self.d.certs[0]
        self.assertTrue(c['is_default'])
        self.assertEqual([s['display_name'] for s in c['services']],
                         ['DSM Desktop Service', 'FTPS'])

    def test_picked_one_gone(self):
        with self.assertRaises(PluginError) as e:
            self.target().deploy(FakeBundle('a'), {'cert_mode': 'keep', 'desc': 'Gone9',
                                                   'bind': 'Nope'})
        self.assertIn('no service called Nope', str(e.exception))
        self.assertTrue([c for c in self.d.certs if c['desc'] == 'Gone9'])   # typed: made

    def test_cut_connection_after_import_is_checked(self):
        self.d.cut_import = True
        got = self.target().deploy(FakeBundle('a'), {'services': 'DSM Desktop Service'})
        self.assertIn('imported "acme www.example.test"', got)
        self.assertIn('DSM Desktop Service', got)
        self.assertTrue([w for lv, w in self.ctx.steps if 'connection was cut' in w])

    def test_services_moved(self):
        t = self.target()
        got = t.deploy(FakeBundle('a'), {'services': 'DSM Desktop Service\nWebDAV Server'})
        self.assertEqual(got, 'imported "acme www.example.test", DSM Desktop Service, '
                              'WebDAV Server')
        new = [c for c in self.d.certs if c['desc'] == 'acme www.example.test'][0]
        self.assertEqual(sorted(s['display_name'] for s in new['services']),
                         ['DSM Desktop Service', 'WebDAV Server'])
        self.assertEqual([s['display_name'] for s in self.d.certs[0]['services']], ['FTPS'])
        # again, the same certificate: those it has are not sent; FTPS asked is moved
        n = len(self.calls('SYNO.Core.Certificate.Service'))
        self.assertIn('unchanged', t.deploy(FakeBundle('a'), {
            'services': 'DSM Desktop Service\nWebDAV Server'}))
        self.assertEqual(len(self.calls('SYNO.Core.Certificate.Service')), n)
        got = t.deploy(FakeBundle('a'), {'services': '*'})
        self.assertEqual(got, 'replaced "acme www.example.test", FTPS')    # options changed
        sent = json.loads(self.calls('SYNO.Core.Certificate.Service')[-1][3]['settings'])
        self.assertEqual([x['service']['display_name'] for x in sent], ['FTPS'])
        with self.assertRaises(PluginError) as e:
            t.deploy(FakeBundle('b'), {'services': 'Nope Server'})
        self.assertIn('no service called Nope Server', str(e.exception))

    def test_not_setable_left(self):
        self.d.certs[1]['services'].append(svc('Fixed', 'fixed', 'fixed', setable=False))
        self.target().deploy(FakeBundle('a'), {'services': 'Fixed\nWebDAV Server'})
        self.assertTrue([w for lv, w in self.ctx.steps
                         if lv == 'warn' and 'Fixed: DSM does not let it change' in w])

    def test_two_step_with_a_secret(self):
        self.d.otp_needed = True
        with self.assertRaises(PluginError) as e:
            self.target().test()
        self.assertIn('2-step verification', str(e.exception))
        self.assertIn('signed in', self.target(totp_secret=SECRET).test())

    def test_two_step_one_time_code_then_device_token(self):
        self.d.otp_needed = True
        self.assertIn('signed in', self.target(otp='123456').test())
        self.assertEqual(self.ctx.kv[S.SynologyTarget._device_key(self.target())]['id'],
                         'dev-1')
        # later: the code is old, the device token signs in
        self.assertIn('signed in', self.target(otp='').test())
        last = self.calls('SYNO.API.Auth')[-2]
        self.assertEqual((last[3].get('device_id'), last[3].get('device_name')),
                         ('dev-1', 'acme'))
        self.assertNotIn('otp_code', last[3])

    def test_errors_in_words(self):
        with self.assertRaises(PluginError) as e:
            self.target(password='bad').test()
        self.assertIn('wrong account or password', str(e.exception))
        self.assertFalse(e.exception.retry)

    def test_a_web_page_instead_of_the_api(self):
        """1.0.281: the name of a reverse proxy rule (DSM's "not found" page): said plainly,
        without the page's HTML, and not tried again by itself."""
        self.d.route = lambda call: (404, '<!DOCTYPE html><html><head><style>body{font-family:'
                                          'Arial}</style></head><body>&copy; 2026 Synology Inc.'
                                          '</body></html>')
        with self.assertRaises(PluginError) as e:
            self.target(port=443).test()
        w = str(e.exception)
        self.assertIn('nas.example.test:443 answers with a web page, not DSM\'s API', w)
        self.assertIn('HTTPS 5001', w)
        self.assertNotIn('font-family', w)
        self.assertFalse(e.exception.retry)

    def test_catalog(self):
        got = self.target().catalog('nas_certs')['options']
        self.assertEqual([o[0] for o in got], ['synology default', 'old one'])
        self.assertIn('the default, used by DSM Desktop Service, FTPS', got[0][1])
        # 1.0.292: chosen, the form shows what uses it now and whether it is the default
        sets = self.target().catalog('nas_certs')['sets']
        self.assertEqual(sets['synology default'], {'bind': 'DSM Desktop Service\nFTPS',
                                                    'default': True})
        self.assertEqual(sets['old one']['default'], False)

    def test_old_dsm_without_info(self):
        """No SYNO.API.Info answer: entry.cgi version 6, as before 1.0.280."""
        orig = self.d.route

        def no_info(call):
            if 'query.cgi' in call['url']:
                return 404, b'not found'
            return orig(call)
        self.d.route = no_info
        self.assertIn('signed in', self.target().test())
        login = self.calls('SYNO.API.Auth')[0]
        self.assertEqual((login[2], login[3]['version']), ('/webapi/entry.cgi', '6'))

    def test_keep_is_the_default_and_names_itself(self):
        t = self.target()
        d = {f['key']: f for f in S.SynologyTarget.describe()['deploy_fields']}
        self.assertEqual(d['cert_mode']['default'], 'keep')
        opts = {'cert_mode': 'keep', 'desc': '', 'bind': ''}
        self.assertEqual(t.deploy(FakeBundle('a'), opts), 'imported "acme-www.example.test"')
        c = [x for x in self.d.certs if x['desc'] == 'acme-www.example.test'][0]
        c['services'].append(svc('VPN Server', 'vpn', 'vpn'))           # bound by hand
        self.assertEqual(t.deploy(FakeBundle('b'), opts), 'replaced "acme-www.example.test"')
        c = [x for x in self.d.certs if x['desc'] == 'acme-www.example.test']
        self.assertEqual(len(c), 1)
        self.assertEqual([s['display_name'] for s in c[0]['services']], ['VPN Server'])
        self.assertFalse(self.calls('SYNO.Core.Certificate.Service'))

    def test_a_new_one_each_time(self):
        t = self.target()
        opts = {'cert_mode': 'new', 'services': 'System default', 'keep': 0}   # DSM 7.2 name
        got = t.deploy(FakeBundle('a'), opts)
        self.assertRegex(got, r'^imported "acme-www\.example\.test-\d{8}-[0-9a-f]+" \(default\)'
                         r'|^imported "acme-www\.example\.test-\d{8}-[0-9a-f]+", DSM Desktop '
                         r'Service$')
        first = [c for c in self.d.certs if c['desc'].startswith('acme-www.example.test-')]
        self.assertEqual(len(first), 1)
        first[0]['services'].append(svc('VPN Server', 'vpn', 'vpn'))     # follows next time
        got = t.deploy(FakeBundle('b'), opts)
        mine = [c for c in self.d.certs if c['desc'].startswith('acme-www.example.test-')]
        self.assertEqual(len(mine), 1, got)                   # the old one removed (keep 0)
        self.assertNotEqual(mine[0]['id'], first[0]['id'])
        self.assertEqual(sorted(s['display_name'] for s in mine[0]['services']),
                         ['DSM Desktop Service', 'VPN Server'])
        self.assertIn('removed 1 older', got)

    def test_discovery(self):
        orig = self.d.route

        def info(call):
            if b'SYNO.DSM.Info' in (call['body'] or b''):
                return 200, {'success': True, 'data': {'model': 'DS920+',
                                                       'version_string': 'DSM 7.2.2-72806'}}
            return orig(call)
        self.d.route = info
        self.assertTrue(S.SynologyTarget.describe().get('discover'))
        got = self.target().discover_setup()
        facts = dict(got['facts'])
        self.assertEqual(facts['Model'], 'DS920+')
        self.assertEqual(facts['Certificates on the NAS'], '2')
        self.assertEqual(facts['synology default'],
                         'synology, until Jan 1 2030, the default, used by DSM Desktop Service, '
                         'FTPS')

    def test_czech(self):
        d = S.SynologyTarget.describe()
        f = d['fields'] + d.get('deploy_fields', [])
        cs = json.load(open(os.path.join(os.path.dirname(HERE), 'web/lang/cs.json')))
        known = {v['source'] for v in cs['strings'].values() if v.get('text')}
        words = []
        for x in f:
            words += [x.get('label'), x.get('help'), x.get('load_label'), x.get('empty_label')] + \
                [o[1] for o in x.get('suggest') or []]
            if (x.get('placeholder') or '').startswith('empty'):
                words.append(x['placeholder'])
        self.assertEqual([w for w in words if w and w not in known], [])

if __name__ == '__main__':
    unittest.main()
