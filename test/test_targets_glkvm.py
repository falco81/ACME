#!/usr/bin/env python3
"""GL.iNet KVM (target glkvm), without a network.

    python3 test/test_targets_glkvm.py

A fake KVM answers /api/system/ssl_cert and /api/upgrade/version as the user's documents of
firmware RM4PE 1.10.5 say (glkvm-rm4pe-api: the X-KVMD-* headers, the TOTP code after the
password, {"ok", "result"} answers, 400 with error_msg, 413 over 32 KiB) and serves, in the
TLS handshake acme makes, what it last saved - after its web server restarted.
"""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import test_targets as T  # noqa: E402
from test_targets import FakeBundle, FakeCtx, make, read  # noqa: E402
from acmelib.plugins.base import PluginError, Registry  # noqa: E402
from acmelib.plugins.targets import _common as C  # noqa: E402
from acmelib.plugins.targets import glkvm as G  # noqa: E402


def setUpModule():
    T.setUpModule()


def tearDownModule():
    T.tearDownModule()


SECRET = 'JBSWY3DPEHPK3PXP'


class FakeKvm(object):
    """The device: its saved certificate, what it serves, its API."""
    def __init__(self, serves='self-signed', password='heslo', totp=False, restarts=1,
                 starts=True, status=None, model='GL-RM4PE'):
        self.serves, self.password, self.totp = serves, password, totp
        self.restarts, self.starts, self.status, self.model = restarts, starts, status, model
        self.saved, self.pending, self.handshakes = None, 0, 0
        self.posts = []

    def fingerprint(self, host, port, sni=None, *a, **k):
        """served_fingerprint: the restart takes `restarts` handshakes; a web server that did
        not start answers none."""
        self.handshakes += 1
        if self.pending:
            self.pending -= 1
            if not self.pending and self.saved and self.starts:
                self.serves = self.saved
            raise OSError('connection refused (nginx restarting)')
        if self.saved and not self.starts:
            raise OSError('connection refused')
        if self.serves == 'self-signed':
            return 'ee' * 32
        return C.norm_fp(C.fp_of_pem(self.serves)) if hasattr(C, 'fp_of_pem') else \
            __import__('hashlib').sha256(C.pem_to_der(C.pem_blocks(self.serves)[0])).hexdigest()

    def ok_password(self, given):
        if not self.totp:
            return given == self.password
        return given == self.password + G.totp(SECRET)

    def __call__(self, call):
        h = call['headers']
        if h.get('X-KVMD-User') != 'admin' or not self.ok_password(h.get('X-KVMD-Passwd')):
            return 403, {'ok': False, 'result': {'error': 'ForbiddenError',
                                                 'error_msg': 'Forbidden'}}
        if call['url'].endswith('/api/upgrade/version'):
            return 200, {'ok': True, 'result': {'version': '1.10.5', 'model': self.model}}
        body = call['body'] or b''
        if len(body) > 32768:
            return 413, '<html>413 Request Entity Too Large</html>'
        if self.status:
            return self.status
        d = json.loads(body)
        self.posts.append(d)
        if not d.get('ssl_cert') and not d.get('ssl_key'):
            self.saved = None
            return 200, {'ok': True, 'result': {'success': True, 'message': 'default'}}
        self.saved, self.pending = d['ssl_cert'], self.restarts
        return 200, {'ok': True, 'result': {
            'message': 'SSL certificate and key saved successfully, Nginx will be restarted',
            'success': True}}


def kvm(dev, **cfg):
    ctx = FakeCtx([('POST', r'^https://kvm\.example\.test/api/system/ssl_cert$', dev),
                   ('GET', r'^https://kvm\.example\.test/api/upgrade/version$', dev)])
    c = {'host': 'kvm.example.test', 'password': 'heslo'}
    c.update(cfg)
    t = make('glkvm', c, ctx)
    t._sleep = lambda s: None
    return t, ctx


def module_of(t):
    """The globals of the module the registry loaded the target from (its own copy)."""
    return type(t).deploy.__globals__


class Served(object):
    """served_fingerprint of the module: the fake device's handshake."""
    def __init__(self, dev, t=None):
        self.dev, self.t = dev, t

    def __enter__(self):
        self.gs = [G.__dict__] + ([module_of(self.t)] if self.t is not None else [])
        self.old = [g['served_fingerprint'] for g in self.gs]
        for g in self.gs:
            g['served_fingerprint'] = self.dev.fingerprint

    def __exit__(self, *a):
        for g, o in zip(self.gs, self.old):
            g['served_fingerprint'] = o


class GlKvmTest(unittest.TestCase):
    def posts(self, ctx):
        return [c for c in ctx.calls if c['method'] == 'POST']

    def test_set_waits_then_same(self):
        dev = FakeKvm(restarts=3)
        t, ctx = kvm(dev)
        b = FakeBundle()
        with Served(dev, t):
            self.assertIn('set the HTTPS certificate', t.deploy(b, {}))
        sent = dev.posts[0]
        self.assertEqual(set(sent), {'ssl_cert', 'ssl_key'})
        blocks = C.pem_blocks(sent['ssl_cert'])
        self.assertEqual(len(blocks), 2)                               # leaf + intermediate
        self.assertEqual(blocks[0].strip(), b.cert_pem.strip())         # the leaf first
        self.assertEqual(sent['ssl_key'], b.key_pem)
        h = self.posts(ctx)[0]['headers']
        self.assertEqual((h['X-KVMD-User'], h['X-KVMD-Passwd']), ('admin', 'heslo'))
        said = ' '.join(w for _, w in ctx.steps)
        self.assertIn('restarts its web server', said)
        self.assertIn('serves the new certificate', said)
        # the same certificate served: nothing sent
        n = len(dev.posts)
        with Served(dev, t):
            self.assertTrue(t.deploy(b, {}).startswith('unchanged'))
        self.assertEqual(len(dev.posts), n)
        with Served(dev, t):
            t.deploy(b, {'force': True})
        self.assertEqual(len(dev.posts), n + 1)

    def test_root_left_out(self):
        dev = FakeKvm()
        t, ctx = kvm(dev)
        b = FakeBundle()
        b.root_pem = b.chain_pems[0]
        with Served(dev, t):
            t.deploy(b, {})
        self.assertEqual(len(C.pem_blocks(dev.posts[0]['ssl_cert'])), 1)

    def test_totp_after_the_password(self):
        dev = FakeKvm(totp=True)
        t, ctx = kvm(dev, totp_secret=SECRET)
        with Served(dev, t):
            self.assertIn('GL-RM4PE 1.10.5 at kvm.example.test', t.test())
            t.deploy(FakeBundle(), {})
        t2, _ = kvm(dev)                                # no secret: refused
        with self.assertRaises(PluginError) as e:
            t2.test()
        self.assertIn('refused the account', str(e.exception))
        self.assertFalse(e.exception.retry)
        self.assertNotIn('heslo', str(e.exception))

    def test_saved_but_not_served(self):
        dev = FakeKvm(starts=False)
        t, ctx = kvm(dev)
        with Served(dev, t):
            with self.assertRaises(PluginError) as e:
                t.deploy(FakeBundle(), {'wait_s': 0})
        self.assertIn('its HTTPS does not answer', str(e.exception))
        self.assertIn('S99kvmd-nginx', str(e.exception))
        self.assertFalse(e.exception.retry)

    def test_a_damaged_chain_is_not_sent(self):
        dev = FakeKvm()
        t, ctx = kvm(dev)
        b = FakeBundle()
        good = b.chain_pems[0]
        body = good.split('-----BEGIN CERTIFICATE-----')[1].split('-----END')[0]
        bad = good.replace(body, body[:60] + 'A' * 40 + body[100:])
        b.chain_pems = [bad]
        b.fullchain_pem = b.cert_pem.strip() + '\n' + bad
        with Served(dev, t):
            with self.assertRaises(PluginError) as e:
                t.deploy(b, {})
        self.assertIn('certificate 2 of the chain cannot be read', str(e.exception))
        self.assertEqual(dev.posts, [])

    def test_no_key_never_sends_empty(self):
        dev = FakeKvm()
        t, ctx = kvm(dev)
        b = FakeBundle()
        b.key_pem = ''
        with Served(dev, t):
            with self.assertRaises(PluginError) as e:
                t.deploy(b, {})
        self.assertIn('no private key', str(e.exception))
        self.assertEqual(dev.posts, [])

    def test_too_large_is_not_sent(self):
        dev = FakeKvm()
        t, ctx = kvm(dev)
        b = FakeBundle()
        b.key_pem = ('-----BEGIN PRIVATE KEY-----\n' + ('A' * 64 + '\n') * 520 +
                     '-----END PRIVATE KEY-----\n')        # as an RSA-16384 key would be
        with Served(dev, t):
            with self.assertRaises(PluginError) as e:
                t.deploy(b, {})
        self.assertIn('32 KiB', str(e.exception))
        self.assertEqual(self.posts(ctx), [])

    def test_errors_in_words(self):
        cases = [
            ((400, {'ok': False, 'result': {
                'error': 'BadRequestError',
                'error_msg': 'Certificate and key match validation failed: x'}}),
             'does not belong to the first certificate', False),
            ((400, {'ok': False, 'result': {'error': 'BadRequestError',
                                            'error_msg': 'Private key validation failed'}}),
             'with a password', False),
            ((404, 'Not Found'), '1.8.0 or later', False),
            ((409, {'ok': False, 'result': {'error': 'Busy'}}), 'busy', True),
            ((413, 'too large'), 'ECDSA P-256', False),
            ((429, {'ok': False, 'result': {'remaining_time': 300}}), 'locked', True),
            ((200, {'ok': True, 'result': {'success': False, 'message': 'disk full'}}),
             'disk full', False),
            ((502, 'bad gateway'), 'said 502', True),
        ]
        for status, words, retry in cases:
            dev = FakeKvm(status=status)
            t, ctx = kvm(dev)
            with Served(dev, t):
                with self.assertRaises(PluginError) as e:
                    t.deploy(FakeBundle(), {})
            self.assertIn(words, str(e.exception), words)
            self.assertEqual(bool(e.exception.retry), retry, words)

    def test_no_password(self):
        dev = FakeKvm()
        t, ctx = kvm(dev, password='')
        with self.assertRaises(PluginError) as e:
            t.test()
        self.assertIn('password is needed', str(e.exception))
        self.assertEqual(ctx.calls, [])

    def test_served_and_verify(self):
        t, ctx = kvm(FakeKvm(), port=8443)
        self.assertEqual(t.served_places({}), [('kvm.example.test', 8443)])
        g = [k for k in type(t).__mro__ if k.__name__ == 'HttpTarget'][0].verify.__globals__
        seen, old = [], g['check_served']
        g['check_served'] = lambda ctx, b, hp, *a, **k: seen.extend(hp)
        try:
            t.verify(FakeBundle(), {})
        finally:
            g['check_served'] = old
        self.assertEqual(seen, ['kvm.example.test:8443'])

    def test_plan_answers(self):
        """The plan's recording (runplan ANSWERS): the version, the certificate saved; the
        sandbox's handshake serves the earlier certificate before, the new one after."""
        from acmelib.certs import plansandbox as P, runplan as R
        b = FakeBundle()
        a = P.Answers(R.answers_of('glkvm', {'host': 'kvm.example.test'}, {}))
        a.bundle = b
        ctx = FakeCtx([(m, r'/api/', lambda c: a(c['method'], c['url'], c['body'])[::2])
                       for m in ('GET', 'POST')])
        t = make('glkvm', {'host': 'kvm.example.test', 'password': 'x'}, ctx)
        t._sleep = lambda s: None
        state = {'sent': False}
        g = module_of(t)
        old = g['served_fingerprint']
        g['served_fingerprint'] = lambda *x, **k: (b.fingerprint if state['sent'] else 'ee' * 32)
        real_call = t.call

        def call(method, path, body=None, what=None):
            r = real_call(method, path, body, what)
            if method == 'POST':
                state['sent'] = True
            return r
        t.call = call
        try:
            self.assertIn('GL-RM4PE 1.10.5', t.test())
            self.assertIn('set the HTTPS certificate', t.deploy(b, {}))
        finally:
            g['served_fingerprint'] = old
        self.assertEqual([w for lv, w in ctx.steps if lv == 'warn'], [])

    def test_describe_docs_guide(self):
        reg = Registry(extra_dirs=[]).reload()
        d = reg.get('target', 'glkvm').describe()
        self.assertEqual(d['doc'], 'targets.md')
        keys = {f['key']: f['type'] for f in d['fields']}
        self.assertEqual(keys['password'], 'secret')
        self.assertEqual(keys['totp_secret'], 'secret')
        root = os.path.dirname(HERE)
        self.assertIn('## `glkvm`', read(os.path.join(root, 'docs', 'targets.md')))
        for g in ('glkvm.md', 'glkvm.cs.md'):
            self.assertTrue(os.path.isfile(os.path.join(
                root, 'acmelib', 'plugins', 'guides', 'targets', g)), g)


if __name__ == '__main__':
    unittest.main()
