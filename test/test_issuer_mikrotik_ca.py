#!/usr/bin/env python3
"""The source mikrotik_ca (a CA kept on a MikroTik router), without a network.

    python3 test/test_issuer_mikrotik_ca.py

Against test/fake_routeros.py through its REST API and over SSH: Try, a certificate issued
(the router makes the key; certificate and key exported, read and deleted from the router;
the chain is the router's CA), the template removed when it fails, Keep off, key types, the
listing of what the CA signed and a fetch with the key, revoking (issued-revoke refused,
revoke taken), the errors in words; the describe, the docs and the Czech words.
"""
import json
import os
import socket
import ssl
import sys
import threading
import unittest

from cryptography.hazmat.primitives import serialization  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import test_targets as T  # noqa: E402
from test_targets import FakeCtx, read  # noqa: E402
from fake_routeros import FakeRouterOS  # noqa: E402
from acmelib.certs import pki  # noqa: E402
from acmelib.plugins.base import CertRequest, PluginError, Registry  # noqa: E402
from acmelib.plugins.issuers import mikrotik_ca as MT  # noqa: E402


def setUpModule():
    T.setUpModule()


def tearDownModule():
    T.tearDownModule()


class Ctx(FakeCtx):
    def __init__(self, router):
        FakeCtx.__init__(self, [('GET|PUT|POST|DELETE', r'', None)])
        self.router = router

    def http(self, method, url, body=None, headers=None, timeout=30, verify=True, ca_pem=None,
             client_cert=None, proxy=True):
        self.calls.append({'method': method, 'url': url, 'verify': verify})
        assert url.startswith('https://router.example.test/rest/') or \
            url.startswith('http://crl.example.test/crl/'), url
        return self.router.rest(method, url, body, headers)

    def ssh(self, conn):
        return self.router.ssh(conn)


def source(router, mode='rest', **cfg):
    c = {'host': 'router.example.test', 'mode': mode, 'user': 'acme', 'password': 'secret',
         'ca': 'myCA'}
    c.update(cfg)
    ctx = Ctx(router)
    if mode == 'api':                       # MT.OPEN is the module's the tests patch
        return MT.MikroTikCaIssuer(c, ctx), ctx
    reg = Registry(extra_dirs=[]).reload()
    return reg.get('issuer', 'mikrotik_ca')(c, ctx), ctx


def request(names=('www.example.test', 'example.test', '192.0.2.10'), key_type='ec-256', **kw):
    key = pki.make_key(key_type)
    csr = pki.make_csr(key, list(names))
    csr_pem = csr[0] if isinstance(csr, (tuple, list)) else csr
    return CertRequest(names=list(names), sans=list(names), key_type=key_type, key_pem=key,
                       csr_pem=csr_pem, subject={'CN': names[0], 'O': 'Example'}, **kw)


class Both(object):
    mode = 'rest'

    def setUp(self):
        self.r = FakeRouterOS()

    def src(self, **cfg):
        return source(self.r, self.mode, **cfg)

    def test_try(self):
        s, ctx = self.src()
        said = s.test()
        self.assertIn('RouterOS 7.16.1', said)
        self.assertIn('the CA myCA (Test Router CA) can sign', said)

    def test_issue_router_makes_the_key(self):
        s, ctx = self.src()
        req = request()
        got = s.issue(req)
        info = pki.cert_info(got.cert_pem)
        self.assertEqual(info['cn'], 'www.example.test')
        self.assertEqual(sorted(info['names']), ['192.0.2.10', 'example.test', 'www.example.test'])
        self.assertTrue(got.key_pem and 'ENCRYPTED' not in got.key_pem)
        self.assertTrue(pki.key_matches(got.cert_pem, got.key_pem))
        self.assertFalse(pki.key_matches(got.cert_pem, req.key_pem))     # not acme's key
        self.assertEqual(len(got.chain_pems), 1)
        self.assertIn('Test Router CA', pki.cert_info(got.chain_pems[0])['subject_dn'])
        self.assertEqual(self.r.files, {})                              # read and deleted
        mine = [c for c in self.r.certs if c['name'].startswith('acme-www.example.test-')]
        self.assertEqual(len(mine), 1)                                  # kept: can be revoked
        self.assertEqual(mine[0]['key-size'], 'prime256v1')
        self.assertEqual(mine[0]['organization'], 'Example')
        self.assertIn('tls-server', mine[0]['key-usage'])
        self.assertEqual(mine[0]['days-valid'], '365')
        # the passphrase is in no step
        self.assertNotIn('export-passphrase', json.dumps(ctx.steps))

    def known(self, ctx, *pems):
        # acme's own versions, as the store keeps them
        rows = [{'serial': pki.cert_info(p)['serial']} for p in pems]

        class Db(object):
            def rows(self, sql, args=()):
                return rows

        class Store(object):
            db = Db()
        ctx.store = Store()

    def signs(self):
        return len([c for c in self.r.calls if 'sign' in str(c[1])])

    def test_retry_fetches_what_was_signed(self):
        # 1.0.269: the key export refused (a policy missing): the signed one stays, and the
        # next try fetches it - not signed again
        s, ctx = self.src()
        self.known(ctx)
        self.r.export_refuse = 1
        with self.assertRaises(PluginError) as e:
            s.issue(request())
        self.assertIn('sensitive', str(e.exception))
        mine = [c for c in self.r.certs if c['name'].startswith('acme-www.example.test-')]
        self.assertEqual(len(mine), 1)
        self.assertTrue(any('stays on the router' in w for _l, w in ctx.steps))
        n = self.signs()
        got = s.issue(request())
        self.assertEqual(self.signs(), n)                       # not signed again
        self.assertTrue(any('fetched now, not signed again' in w for _l, w in ctx.steps))
        self.assertEqual(pki.cert_info(got.cert_pem)['serial'],
                         pki.cert_info(mine[0]['_cert'].public_bytes(
                             serialization.Encoding.PEM).decode())['serial'])
        self.assertTrue(pki.key_matches(got.cert_pem, got.key_pem))

    def test_renewal_with_the_copy_kept(self):
        # RouterOS signs no two certificates of one subject: the copy kept from the last time
        # (acme has it) is taken away, then a new one is signed
        s, ctx = self.src()
        self.known(ctx)
        first = s.issue(request())
        self.known(ctx, first.cert_pem)
        n = self.signs()
        second = s.issue(request(previous=first.cert_pem))
        self.assertGreater(self.signs(), n)
        self.assertNotEqual(pki.cert_info(first.cert_pem)['serial'],
                            pki.cert_info(second.cert_pem)['serial'])
        mine = [c for c in self.r.certs if c['name'].startswith('acme-www.example.test-')]
        self.assertEqual(len(mine), 1)
        self.assertTrue(any('signs no two certificates of one subject' in w
                            for _l, w in ctx.steps))
        # acme's copy of another certificate (known, no "previous"): not handed out again
        self.known(ctx, first.cert_pem, second.cert_pem)
        third = s.issue(request())
        self.assertNotEqual(pki.cert_info(third.cert_pem)['serial'],
                            pki.cert_info(second.cert_pem)['serial'])
        # one acme did not make: said, not removed
        for c in self.r.certs:
            if c['name'].startswith('acme-www.example.test-'):
                c['name'] = 'own-' + c['name']
        with self.assertRaises(PluginError) as e:
            s.issue(request())
        self.assertIn('acme did not make has the same subject', str(e.exception))
        self.assertTrue([c for c in self.r.certs if c['name'].startswith('own-')])

    def test_renewal_crl_in_use(self):
        # 1.0.270: RouterOS keeps an issued certificate while its CA has a CRL ("crl in use,
        # issued certificate can only be revoked") - the copy acme has is revoked as
        # superseded, then the new one is signed
        self.r.crl_in_use = True
        s, ctx = self.src()
        self.known(ctx)
        first = s.issue(request())
        self.known(ctx, first.cert_pem)
        second = s.issue(request(previous=first.cert_pem))
        self.assertNotEqual(pki.cert_info(first.cert_pem)['serial'],
                            pki.cert_info(second.cert_pem)['serial'])
        mine = sorted((c.get('revoked') == 'true') for c in self.r.certs
                      if c['name'].startswith('acme-www.example.test-'))
        self.assertEqual(mine, [False, True])           # the old one revoked, kept
        self.assertTrue(any('revoked on the router as superseded' in w for _l, w in ctx.steps))

    def test_key_types_days_eku_keep_off(self):
        s, ctx = self.src(keep=False, days=90)
        got = s.issue(request(('vpn.example.test',), 'rsa-2048',
                              profile={'eku': ['clientAuth']}))
        self.assertEqual(pki.key_info(got.key_pem)['key_type'], 'rsa-2048')
        self.assertFalse([c for c in self.r.certs if c['name'].startswith('acme-')])
        self.assertTrue(any('removed from the router' in w for _l, w in ctx.steps))
        days = (pki.cert_info(got.cert_pem)['not_after'] -
                pki.cert_info(got.cert_pem)['not_before']) / 86400
        self.assertLess(days, 91)
        with self.assertRaises(PluginError) as e:
            s.issue(request(('x.example.test',), 'rsa-3072'))
        self.assertIn('not rsa-3072', str(e.exception))

    def test_ca_errors(self):
        for cfg, words in (({'ca': 'nope'}, 'has no certificate called nope'),
                           ({'ca': ''}, 'not named')):
            s, ctx = self.src(**cfg)
            with self.assertRaises(PluginError) as e:
                s.issue(request())
            self.assertIn(words, str(e.exception))
        self.r.find('myCA')['private-key'] = 'false'
        s, ctx = self.src()
        with self.assertRaises(PluginError) as e:
            s.test()
        self.assertIn('no private key of the CA', str(e.exception))

    def test_list_and_fetch_with_key(self):
        self.r.outside('vpn1', 'vpn1.example.test', ['vpn1.example.test'])
        self.r.outside('printer', 'printer.example.test', ['printer.example.test'],
                       with_key=False)
        self.r.outside('webfig', 'router', ['router'], by_ca=False)       # not the CA's
        s, ctx = self.src()
        items = {x['ref']: x for x in s.list_existing()}
        self.assertEqual(sorted(items), ['printer', 'vpn1'])
        self.assertEqual(items['vpn1']['names'], ['vpn1.example.test'])
        self.assertEqual(items['vpn1']['renewable'], 'issue')
        self.assertTrue(items['vpn1']['not_after'] > items['vpn1']['not_before'] > 0)
        self.assertEqual(items['vpn1']['serial'], self.r.find('vpn1')['serial-number'].lower())
        self.assertIn('with its private key', items['vpn1']['note'])
        self.assertIn('no private key', items['printer']['status'])
        got = s.fetch_existing('vpn1')
        self.assertTrue(got['cert_pem'].startswith('-----BEGIN CERTIFICATE-----'))
        self.assertTrue(got['chain_pems'][0].startswith('-----BEGIN CERTIFICATE-----'))
        self.assertTrue(pki.key_matches(got['cert_pem'], got['key_pem']))
        self.assertEqual(len(got['chain_pems']), 1)
        got = s.fetch_existing('printer')
        self.assertNotIn('key_pem', got)
        self.assertEqual(self.r.files, {})
        with self.assertRaises(PluginError):
            s.fetch_existing('gone')

    def test_revoke(self):
        s, ctx = self.src()
        got = s.issue(request(('rev.example.test',)))
        self.assertIn('revoked on the router', s.revoke(got.cert_pem))
        mine = [c for c in self.r.certs if c['name'].startswith('acme-rev.')][0]
        self.assertEqual(mine.get('revoked'), 'true')
        self.assertIn('already', s.revoke(got.cert_pem))
        other = FakeRouterOS()
        o = other.outside('x', 'x.example.test', ['x.example.test'])
        from cryptography.hazmat.primitives import serialization
        pem = o['_cert'].public_bytes(serialization.Encoding.PEM).decode()
        with self.assertRaises(PluginError) as e:
            s.revoke(pem)
        self.assertIn('does not hold the certificate', str(e.exception))


class MakeCa(object):
    """The CAs found on the router, one made there by the wizard, its CRL (1.0.254)."""

    def test_list_the_cas(self):
        keyless = self.r.add({'name': 'oldCA', 'common-name': 'Old', 'key-usage':
                              'key-cert-sign,crl-sign', 'key-size': 'prime256v1'})
        self.r.sign_self('oldCA')
        keyless.pop('_key')
        keyless['private-key'] = 'false'
        self.r.outside('vpn1', 'vpn1.example.test', ['vpn1.example.test'])   # not a CA
        s, ctx = self.src(ca='')
        got = s.catalog('ca')
        self.assertEqual([o[0] for o in got['options']], ['myCA'])
        self.assertIn('Test Router CA', got['options'][0][1])
        self.assertIn('no CRL', got['options'][0][1])
        self.assertEqual(got['pick'], 'myCA')
        self.assertIn('without their key (cannot sign): oldCA', got['said'])
        self.r.certs = [c for c in self.r.certs if c['name'] != 'myCA']
        got = s.catalog('ca')
        self.assertEqual(got['options'], [])
        self.assertIn('Make a CA on the router', got['said'])

    def test_make_a_ca_with_crl_then_issue_and_revoke(self):
        s, ctx = self.src(ca='')
        got = s.catalog_make('ca', {'name': 'acme-CA', 'cn': 'Example Router CA', 'key':
                                    'secp384r1', 'days': '3650', 'o': 'Example', 'c': 'cz',
                                    'crl_host': 'crl.example.test'})
        self.assertEqual(got['value'], 'acme-CA')
        self.assertIn('its CRL at crl.example.test', got['said'])
        ca = self.r.find('acme-CA')
        self.assertEqual(ca['ca-crl-host'], 'crl.example.test')
        self.assertEqual(ca['key-usage'], 'key-cert-sign,crl-sign')
        self.assertEqual(ca['country'], 'CZ')
        self.assertTrue(ca['_cert'].extensions.get_extension_for_class(
            __import__('cryptography.x509', fromlist=['x']).BasicConstraints).value.ca)
        opts = dict(s.catalog('ca')['options'])
        self.assertIn('CRL crl.example.test', opts['acme-CA'])
        # the source with the new CA: before it signs, Try it says where the CRL will be
        s, ctx = self.src(ca='acme-CA')
        self.assertIn('its address shows in the first certificate it signs', s.test())
        got = s.issue(request(('crl.example.test',)))
        self.assertEqual(pki.cert_info(got.cert_pem)['crl'],
                         ['http://crl.example.test/crl/%s.crl' % ca['serial-number']])
        self.assertIn('Example Router CA', pki.cert_info(got.chain_pems[0])['subject_dn'])
        said = s.test()
        self.assertIn('its CRL http://crl.example.test/crl/', said)
        self.assertIn(': 0 revoked, next by', said)
        s.revoke(got.cert_pem)
        self.assertIn(': 1 revoked', s.test())
        # asked again the same (the first call cut while the router signed, 1.0.265): taken
        again = s.catalog_make('ca', {'name': 'acme-CA', 'cn': 'Example Router CA'})
        self.assertEqual(again['value'], 'acme-CA')
        self.assertIn('on the router already - taken', again['said'])
        # once more with another CN: the name is taken
        with self.assertRaises(PluginError) as e:
            s.catalog_make('ca', {'name': 'acme-CA', 'cn': 'X'})
        self.assertIn('already', str(e.exception))
        for bad, words in (({'name': 'a b', 'cn': 'X'}, 'letters, digits'),
                           ({'name': 'x', 'cn': ''}, 'common name'),
                           ({'name': 'x', 'cn': 'X', 'c': 'CZE'}, 'two letters'),
                           ({'name': 'x', 'cn': 'X', 'key': '3072'}, 'no such key'),
                           ({'name': 'x', 'cn': 'X', 'crl_host': 'a b'}, 'name or an IP')):
            with self.assertRaises(PluginError) as e:
                s.catalog_make('ca', bad)
            self.assertIn(words, str(e.exception))

    def test_crl_not_served(self):
        s, ctx = self.src(ca='')
        s.catalog_make('ca', {'name': 'c2', 'cn': 'C2', 'crl_host': 'crl.example.test'})
        s, ctx = self.src(ca='c2')
        s.issue(request(('a.example.test',)))
        real = self.r.http_crl
        self.r.http_crl = lambda url: (404, {}, b'no')
        try:
            self.assertIn('answered HTTP 404 (the router\'s www service on?)', s.test())
        finally:
            self.r.http_crl = real

    def test_no_crl(self):
        s, ctx = self.src(ca='')
        got = s.catalog_make('ca', {'name': 'c3', 'cn': 'C3'})
        self.assertIn('no CRL', got['said'])
        s, ctx = self.src(ca='c3')
        self.assertIn('it publishes no CRL (no ca-crl-host)', s.test())


class RestTest(Both, MakeCa, unittest.TestCase):
    mode = 'rest'

    def test_refused_says_www_ssl(self):
        def refused(*a, **k):
            raise PluginError('router.example.test could not be reached: [Errno 111] '
                              'Connection refused')
        self.r.rest = refused
        s, ctx = self.src()
        with self.assertRaises(PluginError) as e:
            s.test()
        self.assertIn('Connection refused - REST is the www-ssl service', str(e.exception))
        self.assertIn('not api/api-ssl (8728/8729); or choose SSH', str(e.exception))

    def test_handshake_says_no_certificate(self):
        def bad(*a, **k):
            raise PluginError('router.example.test could not be reached: [SSL: '
                              'SSLV3_ALERT_HANDSHAKE_FAILURE] ssl/tls alert handshake failure')
        self.r.rest = bad
        s, ctx = self.src()
        with self.assertRaises(PluginError) as e:
            s.test()
        self.assertIn("www-ssl has no certificate", str(e.exception))

    def test_wrong_password(self):
        s, ctx = self.src(password='bad')
        with self.assertRaises(PluginError) as e:
            s.test()
        self.assertIn('401', str(e.exception))

    def test_verify_tls_and_no_ssh(self):
        s, ctx = self.src(verify_tls=False)
        s.issue(request())
        self.assertTrue(all(c['verify'] is False for c in ctx.calls))
        self.assertFalse([c for c in self.r.calls if c[0].startswith('ssh')])

    def test_slow_sign_waited(self):
        self.r.sign_slow = True
        s, ctx = self.src()
        got = s.issue(request())
        self.assertTrue(pki.key_matches(got.cert_pem, got.key_pem))
        self.assertTrue(any('waiting for it' in w for _l, w in ctx.steps))

    def test_no_contents_says_ssh(self):
        self.r.rest_contents = False
        s, ctx = self.src()
        with self.assertRaises(PluginError) as e:
            s.issue(request())
        self.assertIn('choose SSH', str(e.exception))
        # signed, not fetched: kept for the next try (1.0.269) - signed once
        self.assertEqual(len([c for c in self.r.certs if c['name'].startswith('acme-')]), 1)
        self.assertEqual(self.r.files, {})


class ApiBase(object):
    """The API (1.0.256): the fake router's api service over a socket pair."""
    tls = False

    def setUp(self):
        super().setUp()
        self.opened = []
        self.was = MT.OPEN

        def opener(addr, timeout=None):
            self.opened.append(addr)
            if getattr(self, 'refuse', False):
                raise ConnectionRefusedError(111, 'Connection refused')
            c, srv = socket.socketpair()

            def serve():
                sock = srv
                if self.tls:
                    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    if getattr(self, 'cert_files', None):        # api-ssl with a certificate
                        sctx.load_cert_chain(*self.cert_files)
                        sctx.set_ciphers('DEFAULT:!aNULL')
                    else:
                        sctx.set_ciphers('aNULL:@SECLEVEL=0')    # api-ssl, no certificate
                        sctx.maximum_version = ssl.TLSVersion.TLSv1_2
                    try:
                        sock = sctx.wrap_socket(srv, server_side=True)
                    except (ssl.SSLError, OSError):
                        srv.close()
                        return
                self.r.api_serve(sock)
            threading.Thread(target=serve, daemon=True).start()
            return c
        MT.OPEN = opener

    def tearDown(self):
        MT.OPEN = self.was
        super().tearDown() if hasattr(super(), 'tearDown') else None

    def api_cmds(self):
        return [c[1] for c in self.r.calls if c[0] == 'api']


class ApiTest(ApiBase, Both, MakeCa, unittest.TestCase):
    mode = 'api'

    def src(self, **cfg):
        cfg.setdefault('api_tls', False)
        return source(self.r, self.mode, **cfg)

    def test_api_only(self):
        s, ctx = self.src()
        got = s.issue(request())
        self.assertTrue(pki.key_matches(got.cert_pem, got.key_pem))
        self.assertEqual([c for c in ctx.calls if '/rest/' in c['url']], [])   # no REST
        self.assertEqual(self.opened[0], ('router.example.test', 8728))
        cmds = self.api_cmds()
        for c in ('/login', '/certificate/add', '/certificate/sign',
                  '/certificate/export-certificate', '/file/print', '/file/remove'):
            self.assertIn(c, cmds)
        # a name is never sent where the router wants its id
        sign = [c for c in self.r.calls if c[0] == 'api' and c[1] == '/certificate/sign'][0]
        self.assertTrue(sign[2]['.id'].startswith('*'))
        self.assertFalse(any('export-passphrase' in str(st) for st in ctx.steps))

    def test_wrong_password(self):
        s, ctx = self.src(password='nope')
        with self.assertRaises(PluginError) as e:
            s.test()
        self.assertIn('refused the sign-in of acme: invalid user name or password', str(e.exception))

    def test_refused(self):
        self.refuse = True
        s, ctx = self.src(api_port=9999)
        with self.assertRaises(PluginError) as e:
            s.test()
        self.assertIn('router.example.test:9999 could not be reached', str(e.exception))
        self.assertIn('the api service of the router', str(e.exception))

    def test_no_contents_says_ssh(self):
        self.r.rest_contents = False
        s, ctx = self.src()
        with self.assertRaises(PluginError) as e:
            s.issue(request())
        self.assertIn('over the API', str(e.exception))


class ApiSslTest(ApiBase, unittest.TestCase):
    """api-ssl with no certificate on the router: anonymous TLS, only with the check off."""
    tls = True
    mode = 'api'

    def setUp(self):
        self.r = FakeRouterOS()
        super().setUp()

    def test_anonymous_api_ssl(self):
        s, ctx = source(self.r, 'api', verify_tls=False)
        self.assertIn('the CA myCA (Test Router CA) can sign', s.test())
        self.assertEqual(self.opened[0], ('router.example.test', 8729))
        got = s.issue(request())
        self.assertTrue(pki.key_matches(got.cert_pem, got.key_pem))

    def test_checked_is_refused_with_hint(self):
        s, ctx = source(self.r, 'api')
        with self.assertRaises(PluginError) as e:
            s.test()
        self.assertIn('TLS refused', str(e.exception))
        self.assertIn('turn off "Check the device\'s certificate"', str(e.exception))


class ApiSslCertTest(ApiBase, unittest.TestCase):
    """api-ssl with a certificate bound (1.0.260): plain TLS, the check off."""
    tls = True
    mode = 'api'

    def setUp(self):
        import subprocess
        import tempfile
        self.r = FakeRouterOS()
        d = tempfile.mkdtemp()
        self.cert_files = (os.path.join(d, 'c.pem'), os.path.join(d, 'k.pem'))
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                        'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj',
                        '/CN=router.example.test', '-keyout', self.cert_files[1], '-out',
                        self.cert_files[0]], check=True, capture_output=True)
        super().setUp()

    def test_with_a_certificate(self):
        s, ctx = source(self.r, 'api', verify_tls=False)
        self.assertIn('can sign', s.test())


class SshTest(Both, MakeCa, unittest.TestCase):
    mode = 'ssh'

    def test_over_ssh_only(self):
        s, ctx = self.src(ssh_key='', ssh_port=2222)
        s.issue(request())
        self.assertEqual(ctx.calls, [])                                 # no HTTP at all
        conn = [c for c in self.r.calls if c[0] == 'ssh-conn'][0][1]
        self.assertEqual((conn['port'], conn['user'], conn['password']), (2222, 'acme', 'secret'))
        gets = [c[1] for c in self.r.calls if c[0] == 'ssh-get']
        self.assertTrue(gets and all(g.startswith('scp ') for g in gets))
        cmds = [c[1] for c in self.r.calls if c[0] == 'ssh']
        self.assertTrue(any(c.startswith('/certificate sign "acme-www.example.test-')
                            for c in cmds))

    def test_key_instead_of_password(self):
        s, ctx = self.src(ssh_key='-----BEGIN OPENSSH PRIVATE KEY-----\nx\n'
                                  '-----END OPENSSH PRIVATE KEY-----\n')
        s.test()
        conn = [c for c in self.r.calls if c[0] == 'ssh-conn'][0][1]
        self.assertIsNone(conn['password'])
        self.assertIn('OPENSSH', conn['key'])


class Describe(unittest.TestCase):
    def test_describe_docs_czech(self):
        reg = Registry(extra_dirs=[]).reload()
        self.assertEqual(reg.broken, [])
        d = reg.get('issuer', 'mikrotik_ca').describe()
        self.assertTrue(d['makes_key'] and d['lists_existing'])
        f = {x['key']: x for x in d['fields']}
        words = [d['title'], d['description']]
        self.assertEqual(f['ssh_key']['type'], 'sshkey')
        self.assertEqual(f['ca']['type'], 'catalog')
        self.assertTrue(d['discover'] and 'host' in d['discover']['keys'])
        words += [f['ca']['load_label'], f['ca']['create']['label'], f['ca']['create']['title'],
                  f['ca']['create']['intro'], f['ca']['create']['go']]
        for x in f['ca']['create']['fields']:
            words += [x['label'], x.get('help', '')] + [o[1] for o in x.get('options') or []]
        self.assertEqual(f['ssh_key']['howto'], 'mikrotik')
        self.assertEqual(f['password']['type'], 'secret')
        self.assertEqual(f['mode']['options'][0][0], 'rest')
        root = os.path.dirname(HERE)
        docs = read(os.path.join(root, 'docs', 'sources.md'))
        self.assertIn('mikrotik_ca', docs)
        cs = json.loads(read(os.path.join(root, 'web', 'lang', 'cs.json')))
        sources = {v['source'] for v in cs['strings'].values() if v.get('text')}
        for x in d['fields']:
            words += [x['label'], x.get('help', '')] + [o[1] for o in x.get('options') or []]
        self.assertEqual([w for w in words if w and w not in sources], [])
        for lang in ('', '.cs'):
            self.assertTrue(os.path.exists(os.path.join(
                root, 'acmelib', 'plugins', 'guides', 'issuers', 'mikrotik_ca%s.md' % lang)))


if __name__ == '__main__':
    unittest.main()
