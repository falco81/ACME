"""The agent's package downloaded straight on the server (1.0.200): a link of acme's own, signed
and good for an hour (POST /api/agents/package-link, GET /api/agents/package-file, served by
/agent-dl/ through web/agent-dl.php), and the release's file on GitHub."""
import base64
import hashlib
import os
import re
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix='acme-fetchlink-')
os.chmod(TMP, 0o755)
with open(os.path.join(TMP, 'config.json'), 'w') as f:
    f.write('{"node_name": "n1", "upgrade_check": 0}')
os.environ.update(ACME_CONFIG=os.path.join(TMP, 'config.json'), ACME_STATE=TMP, ACME_RUN=TMP,
                  ACME_LOGDIR=TMP, ACME_PLUGINS=os.path.join(TMP, 'plugins'))
sys.path.insert(0, os.path.join(HERE, '..'))
try:
    import tmpclean  # noqa: F401
except ImportError:
    from test import tmpclean  # noqa: F401


def rd(*p):
    with open(os.path.join(HERE, '..', *p)) as f:
        return f.read()


class Link(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import acme  # noqa: F401
        import acmelib.engine as E
        from acmelib.certs import store as S, agents as G, api_agents as AA
        cls.E, cls.G, cls.AA = E, G, AA
        cls.store = E.Storage(E.open_db())
        E.sealing_key(make=True)
        S.registry()

    def call(self, method, path, role='certadmin', body=None, args=None, public=False):
        st = self.store

        class H(object):
            store = st

            def me(self, level='readonly'):
                return {'role': role, 'name': 'w-' + role}

            def body(self):
                return dict(body or {})

            def arg(self, k, default=None):
                return (args or {}).get(k, default)
        return self.E.ROUTES[(method, path)](H())

    def link(self):
        return self.call('POST', '/api/agents/package-link', body={'platform': 'linux'})

    def test_made_and_taken(self):
        got = self.link()
        pkg = self.G.package(build=True)
        self.assertEqual((got['name'], got['sha256']), (pkg['name'], pkg['sha256']))
        m = re.match(r'^/agent-dl/(acme-agent-[\d.]+\.tar\.gz)\?t=(\d+\.[0-9a-f]{40})$', got['path'])
        self.assertTrue(m, got['path'])
        self.assertLessEqual(got['expires'] - time.time(), 3601)
        f = self.call('GET', '/api/agents/package-file', args={'name': m.group(1), 't': m.group(2)})
        data = base64.b64decode(f['data_b64'])
        self.assertEqual(hashlib.sha256(data).hexdigest(), pkg['sha256'])
        # a source tree's package is not on GitHub
        if not pkg['signed']:
            self.assertEqual(got['github'], '')

    def test_refused(self):
        got = self.link()
        name, t = got['path'].split('/agent-dl/')[1].split('?t=')
        exp, mac = t.split('.')
        for bad in ({'name': name, 't': exp + '.' + '0' * 40},                 # another signature
                    {'name': name, 't': str(int(exp) + 5) + '.' + mac},         # a longer time
                    {'name': 'acme-agent-0.0.1.tar.gz', 't': t},                # another file
                    {'name': '../../etc/passwd', 't': t}, {'name': name, 't': ''}):
            with self.assertRaises(self.E.ApiError) as e:
                self.call('GET', '/api/agents/package-file', args=bad)
            self.assertIn(e.exception.status, (403, 404), bad)
        # run out
        old = int(time.time()) - 10
        t2 = '%d.%s' % (old, self.AA._dl_mac(self.store, name, old))
        with self.assertRaises(self.E.ApiError) as e:
            self.call('GET', '/api/agents/package-file', args={'name': name, 't': t2})
        self.assertEqual(e.exception.status, 403)
        self.assertIn('run out', str(e.exception))

    def test_only_an_administrator_makes_one(self):
        with self.assertRaises(self.E.ApiError) as e:
            self.call('POST', '/api/agents/package-link', role='readonly')
        self.assertEqual(e.exception.status, 403)

    def test_github(self):
        E, AA = self.E, self.AA
        was = E.CONFIG.get('upgrade_url')
        try:
            E.CONFIG['upgrade_url'] = 'https://github.com/example/acme/tree/main/release'
            self.assertEqual(AA._dl_github('acme-agent-1.2.3.tar.gz'),
                             'https://raw.githubusercontent.com/example/acme/main/release/acme-agent-1.2.3.tar.gz')
            E.CONFIG['upgrade_url'] = 'https://updates.example.test/acme/'
            self.assertEqual(AA._dl_github('acme-agent-1.2.3.tar.gz'), '')
        finally:
            E.CONFIG['upgrade_url'] = was

    def test_nginx_and_php(self):
        conf = rd('deploy', 'nginx-acme.conf')
        blk = re.search(r'location \^~ /agent-dl/ \{(.*?)\n    \}', conf, re.S).group(1)
        for want in ('agent-dl.php', 'access_log off', 'error_log /dev/null', 'limit_req'):
            self.assertIn(want, blk)
        inst = rd('install.sh')
        self.assertIn("'location ^~ /agent-dl/' not in text", inst)
        php = rd('web', 'agent-dl.php')
        self.assertIn('/api/agents/package-file', php)

    def test_lines(self):
        js = rd('web', 'assets', 'agents.js')
        self.assertIn("sha256sum -c -", js)
        self.assertIn("Get-FileHash", js)
        self.assertGreaterEqual(js.count('fetchStrip('), 5)     # the function and four places


if __name__ == '__main__':
    unittest.main()
