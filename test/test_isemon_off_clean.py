"""Settings → isemon → "Switch off and clean up" (1.0.205): sending off on every node, what acme
kept for isemon taken away; each node takes its own certificate files away when it reads the
settings again; what a node sends is said at once in its row (the other node's page)."""
import json
import os
import sys
import tempfile
import unittest
try:
    import tmpclean  # noqa: F401,E402
except ImportError:
    from test import tmpclean  # noqa: F401,E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix='acme-isemon-off-')
with open(os.path.join(TMP, 'config.json'), 'w') as f:
    f.write('{}')
os.environ.update(ACME_CONFIG=os.path.join(TMP, 'config.json'), ACME_STATE=TMP,
                  ACME_RUN=TMP, ACME_LOGDIR=TMP)
sys.path.insert(0, ROOT)
import acme as E  # noqa: E402

STORE = E.Storage(E.open_db())
E.HA_STORE['store'] = STORE
E.sealing_key(make=True)


class FakeShipper(object):
    def state(self):
        return {'on': bool(E.CONFIG.get('isemon')), 'targets': []}


class FakeDaemon(object):
    def __init__(self):
        self.store = STORE
        self.saved = None
        self.shipper = FakeShipper()
        self.siem = None
        self.why = []

    def save_settings(self, keys, by=''):
        self.saved = dict(keys)
        E.CONFIG.update(keys)

    def changed(self, what=''):
        self.why.append(what)


class OffClean(unittest.TestCase):
    def setUp(self):
        E.CONFIG.update(isemon=1, isemon_targets='isemon.example.test:6514/tls', isemon_mtls=1,
                        isemon_ca='-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----',
                        isemon_events=1)
        me = E.node_name()
        STORE.set_meta('isemon:client:' + me, json.dumps({'end': 1, 'cert': 'c', 'key': 'k'}))
        STORE.set_meta('isemon:client:other', json.dumps({'end': 1}))
        STORE.set_meta('isemon:server', json.dumps({'names': ['isemon.example.test'], 'end': 1}))
        for p in (E.ISEMON_CLIENT_CRT, E.ISEMON_CLIENT_KEY):
            p.write_text('x')

    def test_everything_goes(self):
        d = FakeDaemon()
        gone = E.isemon_off_clean(d, 'tester')
        self.assertEqual(d.saved['isemon'], 0)
        self.assertEqual(d.saved['isemon_targets'], '')
        self.assertEqual(d.saved['isemon_ca'], '')
        self.assertEqual(d.saved['isemon_mtls'], 0)
        self.assertEqual(d.saved['isemon_events'], E.DEFAULTS['isemon_events'])
        self.assertNotIn('ship_files', d.saved)          # acme's own log files stay
        self.assertNotIn('isemon_hostname', d.saved)     # each node's name stays
        self.assertEqual(STORE.db.rows("SELECT k FROM meta WHERE k LIKE ?", ('isemon:%',)), [])
        self.assertFalse(E.ISEMON_CLIENT_CRT.exists() or E.ISEMON_CLIENT_KEY.exists())
        self.assertEqual(len(gone), 2)
        self.assertTrue(d.why)

    def test_tidy_keeps_files_while_in_use(self):
        # mutual TLS on: the files stay; its record there: they stay too
        self.assertFalse(E.isemon_client_tidy(STORE))
        E.CONFIG.update(isemon_mtls=0)
        self.assertFalse(E.isemon_client_tidy(STORE))
        self.assertTrue(E.ISEMON_CLIENT_CRT.exists())
        STORE.db.run('DELETE FROM meta WHERE k = ?', ('isemon:client:' + E.node_name(),))
        self.assertTrue(E.isemon_client_tidy(STORE))
        self.assertFalse(E.ISEMON_CLIENT_CRT.exists())

    def test_said_at_once(self):
        k = 'host:health:' + E.node_name()
        STORE.set_meta(k, json.dumps({'at': 5, 'isemon': {'on': True}, 'disks': [1]}))
        E.CONFIG.update(isemon=0)
        E.sending_said_now(FakeDaemon())
        row = json.loads(STORE.get_meta(k))
        self.assertEqual(row['isemon'], {'on': False, 'targets': []})
        self.assertEqual(row['disks'], [1])
        self.assertEqual(row['at'], 5)


if __name__ == '__main__':
    unittest.main()
