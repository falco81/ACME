"""1.0.206: the isemon pane in a real browser - its Switch off and clean up
button opens the list, the second click switches isemon off and the bar goes.
(1.0.205 called arr() the page never had: the pane threw and the button did
nothing.)"""
import json, os, shutil, subprocess, sys, time, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_certs_core as TCC


@unittest.skipUnless(shutil.which('php') and shutil.which('node'), 'needs php and node')
class IsemonOffPage(unittest.TestCase):
    py = TCC.CertsCore.__dict__['py']; call = TCC.CertsCore.__dict__['call']
    login = TCC.CertsCore.__dict__['login']; ok = TCC.CertsCore.__dict__['ok']

    @classmethod
    def setUpClass(cls):
        TCC.CertsCore.setUpClass.__func__(cls)

    @classmethod
    def tearDownClass(cls):
        TCC.CertsCore.tearDownClass.__func__(cls)

    def test_switch_off_from_the_page(self):
        st, _ = self.call('POST', '/api/settings', {'settings': {
            'isemon': 1, 'isemon_targets': 'isemon.example.test:514/tcp'}}, self.admin)
        self.assertEqual(st, 200)
        web = os.path.join(self.tmp, 'web'); shutil.copytree(os.path.join(HERE, '..', 'web'), web)
        ap = os.path.join(web, 'acme-api.php'); t = open(ap).read()
        open(ap, 'w').write(t.replace('/run/acme/', os.path.join(self.tmp, 'run') + '/'))
        port = TCC.free_port()
        php = subprocess.Popen(['php', '-S', '127.0.0.1:%d' % port], cwd=web,
                               env=dict(os.environ, PHP_CLI_SERVER_WORKERS='4'),
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(1.5)
            r = subprocess.run(['node', os.path.join(HERE, 'isemon_off_page.js'),
                                'http://127.0.0.1:%d' % port, self.pw],
                               capture_output=True, text=True, timeout=300)
        finally:
            php.terminate(); php.wait(10)
        got = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(got['errs'], [])
        self.assertEqual(got['before'], 1)
        self.assertGreaterEqual(got['listed'], 3)
        self.assertEqual(got['after'], 0)
        st, d = self.call('GET', '/api/isemon', None, self.admin)
        self.assertFalse(d.get('on'))


if __name__ == '__main__':
    unittest.main()
