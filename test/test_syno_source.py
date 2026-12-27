"""acme as a package source of Synology DSM's Package Center (1.0.283): the catalogue DSM reads
through /agent-dl/syno/KEY (web/agent-dl.php), the .spk and the icon by the same key, a wrong
or old key not answered."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import test_certs_core as TCC  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class SynoSource(unittest.TestCase):
    call = TCC.CertsCore.__dict__['call']
    login = TCC.CertsCore.__dict__['login']

    @classmethod
    def setUpClass(cls):
        TCC.CertsCore.setUpClass.__func__(cls)
        cls.admin = cls.login('tester')
        web = os.path.join(cls.tmp, 'web')
        shutil.copytree(os.path.join(ROOT, 'web'), web)
        ap = os.path.join(web, 'acme-api.php')
        t = open(ap).read()
        open(ap, 'w').write(t.replace('/run/acme/', os.path.join(cls.tmp, 'run') + '/'))
        open(os.path.join(web, 'router.php'), 'w').write(
            '<?php if (strpos($_SERVER["REQUEST_URI"], "/agent-dl/") === 0) '
            '{ require __DIR__ . "/agent-dl.php"; return true; } return false;')
        cls.wport = TCC.free_port()
        cls.php = subprocess.Popen(['php', '-S', '127.0.0.1:%d' % cls.wport, 'router.php'], cwd=web,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.5)

    @classmethod
    def tearDownClass(cls):
        cls.php.terminate()
        cls.php.wait(10)
        TCC.CertsCore.tearDownClass.__func__(cls)

    def get(self, path, method='GET', data=None):
        req = urllib.request.Request('http://127.0.0.1:%d%s' % (self.wport, path), data=data,
                                     method=method)
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def test_catalogue_spk_icon_and_keys(self):
        st, got = self.call('POST', '/api/agents/syno-source', {}, self.admin)
        self.assertEqual(st, 200, got)
        path = got['path']
        self.assertRegex(path, r'^/agent-dl/syno/[0-9a-f]{48}$')
        # the same address again (kept)
        self.assertEqual(self.call('POST', '/api/agents/syno-source', {}, self.admin)[1]['path'],
                         path)
        # DSM asks with POST (its arch, build, language ...)
        st, hd, body = self.get(path, 'POST', b'arch=geminilake&build=72806&language=enu')
        self.assertEqual(st, 200, body[:300])
        cat = json.loads(body)
        p = cat['packages'][0]
        import acmelib
        self.assertEqual(p['package'], 'acmeagent')
        self.assertEqual(p['version'], '%s-0001' % acmelib.__version__)
        self.assertTrue(p['qupgrade'])
        base = 'https://127.0.0.1:%d' % self.wport
        self.assertTrue(p['link'].startswith(base + path + '/acme-agent-'))
        st, hd, spk = self.get(p['link'][len(base):])
        self.assertEqual(st, 200)
        self.assertEqual(hashlib.md5(spk).hexdigest(), p['md5'])
        self.assertEqual(len(spk), p['size'])
        st, hd, png = self.get(p['thumbnail'][1][len(base):])
        self.assertEqual(st, 200)
        self.assertTrue(png.startswith(b'\x89PNG'))
        # 1.0.298: DSM kept an older catalogue - the version it was offered then, made here
        # before and still in acme's folder, is given as it was; one never made: 404
        folder = os.path.join(self.tmp, 'state', 'agent-package')
        old = 'acme-agent-0.0.1-synology.spk'
        with open(os.path.join(folder, old), 'wb') as f:
            f.write(b'older spk')
        st, hd, body = self.get(path + '/' + old)
        self.assertEqual((st, body), (200, b'older spk'))
        self.assertEqual(self.get(path + '/acme-agent-0.0.2-synology.spk')[0], 404)
        # a wrong key
        self.assertEqual(self.get('/agent-dl/syno/' + '0' * 48)[0], 404)
        # signed in only for the address
        self.assertNotEqual(self.call('POST', '/api/agents/syno-source', {})[0], 200)
        # a new address: the old one no longer answers
        st, got = self.call('POST', '/api/agents/syno-source', {'renew': True}, self.admin)
        self.assertNotEqual(got['path'], path)
        self.assertEqual(self.get(path)[0], 404)
        self.assertEqual(self.get(got['path'])[0], 200)


if __name__ == '__main__':
    unittest.main()
