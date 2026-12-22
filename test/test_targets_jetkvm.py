#!/usr/bin/env python3
"""JetKVM (target jetkvm), without a network.

    python3 test/test_targets_jetkvm.py

A fake JetKVM answers /api/rpc as its source code does (api-docs/jetkvm: one JSON-RPC 2.0
call a request, a failed method in an HTTP 200 with "error", the token's errors as 401 / 403
with their codes). The tests assert the calls sent, the certificate and key sent, that the
same certificate sends nothing, and the errors in words.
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


def setUpModule():
    T.setUpModule()


def tearDownModule():
    T.tearDownModule()


class FakeKvm(object):
    """The device's state and its /api/rpc."""
    def __init__(self, mode='self-signed', cert='', role='admin', api=True, fail=None,
                 keep=True):
        self.mode, self.cert, self.key = mode, cert, ''
        self.role, self.api, self.fail, self.keep = role, api, fail, keep
        self.tokens = []

    def __call__(self, call):
        self.tokens.append(call['headers'].get('Authorization'))
        if not self.api:
            return 403, {'jsonrpc': '2.0', 'id': None, 'error': {
                'code': -32004, 'message': 'API access is disabled'}}
        if call['headers'].get('Authorization') != 'Bearer jk_test':
            return 401, {'jsonrpc': '2.0', 'id': None, 'error': {
                'code': -32001, 'message': 'Unauthorized'}}
        req = json.loads(call['body'])
        m = req.get('method')
        if m == 'getLocalVersion':
            return 200, {'jsonrpc': '2.0', 'id': 1, 'result': {
                'appVersion': '0.5.12', 'systemVersion': '0.2.7'}}
        if m in ('getTLSState', 'setTLSState') and self.role != 'admin':
            return 403, {'jsonrpc': '2.0', 'id': 1, 'error': {
                'code': -32002, 'message': 'Forbidden'}}
        if m == 'getTLSState':
            return 200, {'jsonrpc': '2.0', 'id': 1, 'result': {
                'mode': self.mode, 'certificate': self.cert, 'privateKey': ''}}
        if m == 'setTLSState':
            st = req['params']['state']
            if self.fail:
                return 200, {'jsonrpc': '2.0', 'id': 1, 'error': {
                    'code': -32603, 'message': 'Internal error', 'data': self.fail}}
            if self.keep:
                self.mode, self.cert, self.key = st['mode'], st['certificate'], st['privateKey']
            return 200, {'jsonrpc': '2.0', 'id': 1, 'result': None}
        return 200, {'jsonrpc': '2.0', 'id': 1, 'error': {
            'code': -32601, 'message': 'Method not found'}}


def kvm(dev, token='jk_test', **cfg):
    ctx = FakeCtx([('POST', r'^https://kvm\.example\.test/api/rpc$', dev)])
    c = {'host': 'kvm.example.test', 'token': token}
    c.update(cfg)
    return make('jetkvm', c, ctx), ctx


class JetKvmTest(unittest.TestCase):
    def methods(self, ctx):
        return [json.loads(c['body'])['method'] for c in ctx.calls]

    def test_set_then_same(self):
        dev = FakeKvm()
        t, ctx = kvm(dev)
        b = FakeBundle()
        self.assertIn('set the HTTPS certificate', t.deploy(b, {}))
        self.assertEqual(self.methods(ctx), ['getTLSState', 'setTLSState', 'getTLSState'])
        sent = json.loads(ctx.calls[1]['body'])
        self.assertEqual(sent['jsonrpc'], '2.0')
        st = sent['params']['state']
        self.assertEqual(st['mode'], 'custom')
        self.assertTrue(st['certificate'].startswith(b.cert_pem.strip()[:40]))
        self.assertEqual(len(C.pem_blocks(st['certificate'])), 2)      # leaf + intermediate
        self.assertEqual(st['privateKey'], b.key_pem)
        self.assertTrue(all(x == 'Bearer jk_test' for x in dev.tokens))
        self.assertIn('self-signed -> custom', ' '.join(w for _, w in ctx.steps))
        # the same certificate again: read only, nothing sent
        n = len(ctx.calls)
        self.assertTrue(t.deploy(b, {}).startswith('unchanged'))
        self.assertEqual(self.methods(ctx)[n:], ['getTLSState'])
        # forced: sent again
        t.deploy(b, {'force': True})
        self.assertIn('setTLSState', self.methods(ctx)[n + 1:])

    def test_root_left_out(self):
        dev = FakeKvm()
        t, ctx = kvm(dev)
        b = FakeBundle()
        b.root_pem = b.chain_pems[0]
        t.deploy(b, {})
        st = json.loads(ctx.calls[1]['body'])['params']['state']
        self.assertEqual(len(C.pem_blocks(st['certificate'])), 1)

    def test_bearer_prefix_in_field(self):
        t, ctx = kvm(FakeKvm(), token='Bearer jk_test')
        self.assertIn('HTTPS self-signed', t.test())

    def test_test_says_version_and_mode(self):
        b = FakeBundle()
        t, ctx = kvm(FakeKvm(mode='custom', cert=b.fullchain_pem))
        said = t.test()
        self.assertIn('JetKVM 0.5.12', said)
        self.assertIn('HTTPS custom - certificate %s' % b.fingerprint[:16], said)
        self.assertEqual(self.methods(ctx), ['getLocalVersion', 'getTLSState'])

    def test_errors_in_words(self):
        b = FakeBundle()
        cases = [
            (FakeKvm(), 'jk_wrong', 'not valid, revoked or expired', False),
            (FakeKvm(role='view'), 'jk_test', 'needs the Admin role', False),
            (FakeKvm(api=False), 'jk_test', 'API access is switched off', False),
            (FakeKvm(fail='failed to set TLS state: failed to parse certificate: x'), 'jk_test',
             'failed to parse certificate', True),
        ]
        for dev, tok, words, retry in cases:
            t, ctx = kvm(dev, token=tok)
            with self.assertRaises(PluginError) as e:
                t.deploy(b, {})
            self.assertIn(words, str(e.exception), words)
            self.assertEqual(bool(e.exception.retry), retry, words)
            self.assertNotIn('jk_test', str(e.exception))

    def test_not_kept_is_an_error(self):
        t, ctx = kvm(FakeKvm(keep=False))
        with self.assertRaises(PluginError) as e:
            t.deploy(FakeBundle(), {})
        self.assertIn('did not keep it', str(e.exception))

    def test_old_firmware_and_unknown_host(self):
        for st, words in ((404, '0.5.12 or later'), (421, 'Other names for this JetKVM')):
            ctx = FakeCtx([('POST', r'/api/rpc$', (st, 'nope'))])
            t = make('jetkvm', {'host': 'kvm.example.test', 'token': 'jk_test'}, ctx)
            with self.assertRaises(PluginError) as e:
                t.test()
            self.assertIn(words, str(e.exception))
            self.assertFalse(e.exception.retry)

    def test_no_token(self):
        t, ctx = kvm(FakeKvm(), token='')
        with self.assertRaises(PluginError) as e:
            t.deploy(FakeBundle(), {})
        self.assertIn('API token is needed', str(e.exception))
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
        """The plan's recording (runplan ANSWERS): an earlier certificate before, the new one
        after - the deployment goes through without a warning."""
        from acmelib.certs import plansandbox as P, runplan as R
        b = FakeBundle()
        a = P.Answers(R.answers_of('jetkvm', {'host': 'kvm.example.test'}, {}))
        a.bundle = b
        ctx = FakeCtx([('POST', r'/api/rpc$', lambda c: a(c['method'], c['url'],
                                                          c['body'])[::2])])
        t = make('jetkvm', {'host': 'kvm.example.test', 'token': 'jk_test'}, ctx)
        self.assertIn('JetKVM 0.5.12', t.test())
        self.assertIn('set the HTTPS certificate', t.deploy(b, {}))
        self.assertEqual([w for lv, w in ctx.steps if lv == 'warn'], [])

    def test_describe_docs_czech(self):
        reg = Registry(extra_dirs=[]).reload()
        d = reg.get('target', 'jetkvm').describe()
        self.assertEqual(d['doc'], 'targets.md')
        self.assertEqual([f for f in d['fields'] if f['key'] == 'token'][0]['type'], 'secret')
        root = os.path.dirname(HERE)
        docs = read(os.path.join(root, 'docs', 'targets.md'))
        self.assertIn('## `jetkvm`', docs)
        self.assertIn('| `jetkvm` |', docs)
        sec = docs.split('## `jetkvm`', 1)[1].split('\n## ', 1)[0]
        for w in ('Agents and API', 'Admin', 'Self-signed', 'Less certain', 'api-docs/'):
            self.assertIn(w, sec)
        cs = json.loads(read(os.path.join(root, 'web', 'lang', 'cs.json')))
        sources = {v['source'] for v in cs['strings'].values() if v.get('text')}
        words = [d['title'], d['description']]
        for f in d['fields'] + d['deploy_fields']:
            words += [f['label'], f.get('help', '')]
        self.assertEqual([w for w in words if w and w not in sources], [])


if __name__ == '__main__':
    unittest.main()
