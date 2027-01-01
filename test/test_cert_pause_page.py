"""Switched off for a while, on the page (1.0.308): the right button of a certificate, the
window with its chains, one chain switched off and the rest left on, the tag in the list, and
Switch on again - in English and Czech, against a real daemon (test/test_certs_core.py's) and
php -S, Chromium via test/cert_pause_page.js.

    python3 test/test_cert_pause_page.py
    PAUSE_SHOTS=/some/dir python3 test/test_cert_pause_page.py     # and screenshots there
"""
import json
import os
import shutil
import subprocess
import sys
import time
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)

import test_certs_core as TCC        # noqa: E402  (the daemon, its helpers)

SHOTS = os.environ.get('PAUSE_SHOTS', '')


class Page(unittest.TestCase):
    call = TCC.CertsCore.__dict__['call']
    login = TCC.CertsCore.__dict__['login']
    ok = TCC.CertsCore.__dict__['ok']

    @classmethod
    def setUpClass(cls):
        TCC.CertsCore.setUpClass.__func__(cls)
        cls.out = os.path.join(cls.tmp, 'out')
        os.makedirs(cls.out, exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        TCC.CertsCore.tearDownClass.__func__(cls)

    def cert(self, cid):
        return self.ok('GET', '/api/certs/pause', args={'id': cid})

    def test_page(self):
        node = shutil.which('node')
        if not node or not shutil.which('php'):
            self.skipTest('no node or php here')
        if subprocess.run([node, '-e', 'require("playwright")'], capture_output=True, cwd=ROOT).returncode:
            self.skipTest('no playwright for node here')
        self.ok('POST', '/api/sources/save', {'name': 'self', 'kind': 'selfsigned', 'config': {'days': 40}})
        for t in ('edge1', 'edge2'):
            self.ok('POST', '/api/targets/save', {'name': t, 'kind': 'fake', 'config': {'dir': self.out}})
        for t in ('tls-edge1', 'tls-edge2'):
            self.ok('POST', '/api/tests/save', {'name': t, 'kind': 'tls',
                                                'config': {'host': t + '.example.test', 'port': 443}})
        wild = self.ok('POST', '/api/certs/save', {'name': 'wild', 'names': ['*.example.test'], 'issuer': 'self',
                                                   'key_type': 'ec-256', 'auto_renew': True})['id']
        other = self.ok('POST', '/api/certs/save', {'name': 'other', 'names': ['other.example.test'],
                                                    'issuer': 'self', 'key_type': 'ec-256'})['id']
        self.ok('POST', '/api/deploys/save', {'cert_id': wild, 'target': 'edge1', 'options': {'file': 'w1.pem'}})
        self.ok('POST', '/api/deploys/save', {'cert_id': wild, 'target': 'edge2', 'options': {'file': 'w2.pem'}})
        self.ok('POST', '/api/deploys/save', {'cert_id': other, 'target': 'edge1', 'options': {'file': 'o.pem'}})
        self.ok('POST', '/api/checks/attach', {'cert_id': wild, 'tests': ['tls-edge1'], 'after_target': 'edge1'})
        self.ok('POST', '/api/checks/attach', {'cert_id': wild, 'tests': ['tls-edge2'], 'after_target': 'edge2'})
        v = self.cert(wild)
        self.assertEqual(sorted(ch['target']['name'] for ch in v['chains']), ['edge1', 'edge2'])

        web = os.path.join(self.tmp, 'web')
        shutil.copytree(os.path.join(ROOT, 'web'), web)
        api_php = os.path.join(web, 'acme-api.php')
        with open(api_php, encoding='utf-8') as f:
            text = f.read()
        with open(api_php, 'w', encoding='utf-8') as f:
            f.write(text.replace('/run/acme/', os.path.join(self.tmp, 'run') + '/'))
        port = TCC.free_port()
        self.assertNotIn(port, (8092, 8443, 5432, 5433))
        php = subprocess.Popen(['php', '-S', '127.0.0.1:%d' % port], cwd=web,
                               env=dict(os.environ, PHP_CLI_SERVER_WORKERS='4'),
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        runs = []
        try:
            end = time.time() + 20
            while time.time() < end:
                try:
                    urllib.request.urlopen('http://127.0.0.1:%d/admin/index.php' % port, timeout=5)
                    break
                except urllib.error.HTTPError:
                    break
                except OSError:
                    time.sleep(0.3)
            for lang in ('en', 'cs'):
                drv = subprocess.run([node, os.path.join(HERE, 'cert_pause_page.js'),
                                      'http://127.0.0.1:%d' % port, self.pw, lang, 'off'],
                                     capture_output=True, text=True, cwd=ROOT, timeout=600,
                                     env=dict(os.environ, PAUSE_SHOTS=SHOTS))
                self.assertEqual(drv.returncode, 0, drv.stderr[-2000:])
                got = json.loads([x for x in drv.stdout.splitlines() if x.startswith('{')][-1])
                self.assertNotIn('error', got, got.get('error'))
                # one chain off, the other on, the renewal on
                v = self.cert(wild)
                on = {ch['target']['name']: (ch['deploy']['on'], [t['on'] for t in ch['tests']]) for ch in v['chains']}
                self.assertEqual(on, {'edge1': (False, [False]), 'edge2': (True, [True])}, lang)
                self.assertTrue(v['cert']['renew'], lang)
                self.assertTrue(v['paused'], lang)
                self.assertTrue(all(ch['target']['on'] for ch in v['chains']), lang)   # no whole target
                # the other certificate on edge1 goes on
                self.assertTrue(self.cert(other)['chains'][0]['deploy']['on'], lang)
                drv2 = subprocess.run([node, os.path.join(HERE, 'cert_pause_page.js'),
                                       'http://127.0.0.1:%d' % port, self.pw, lang, 'on'],
                                      capture_output=True, text=True, cwd=ROOT, timeout=600,
                                      env=dict(os.environ, PAUSE_SHOTS=SHOTS))
                self.assertEqual(drv2.returncode, 0, drv2.stderr[-2000:])
                got2 = json.loads([x for x in drv2.stdout.splitlines() if x.startswith('{')][-1])
                self.assertNotIn('error', got2, got2.get('error'))
                v = self.cert(wild)
                self.assertTrue(all(ch['deploy']['on'] and all(t['on'] for t in ch['tests']) for ch in v['chains']), lang)
                self.assertFalse(v['paused'], lang)
                runs.append((lang, got, got2))
        finally:
            php.terminate()
            php.wait(10)
        for lang, got, got2 in runs:
            self.assertEqual(got['errors'] + got2['errors'], [], lang)
            self.assertEqual(got['chains'], 2, lang)
            self.assertFalse(got['tagged'], lang)           # one of two off: no tag under the name (1.0.312)
            self.assertTrue(got2['untagged'], lang)         # gone after Switch on again
            self.assertEqual(got['hscroll'], 0, lang)
            self.assertGreaterEqual(got['powerOff'], 2, lang)   # the deployment and its test
            self.assertFalse(got['oldButton'], lang)
            if lang == 'cs':
                self.assertEqual(got['english'], [], got['english'])


if __name__ == '__main__':
    unittest.main()
