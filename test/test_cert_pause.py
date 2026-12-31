#!/usr/bin/env python3
"""Switched off for a while (1.0.308, acmelib/certs/pause.py).

    python3 test/test_cert_pause.py

A certificate's chains (a deployment and the tests run after it), switched off here or with the
whole target; the renewal by itself; what one switch-off turned off remembered and switched on
again - and nothing else; a wildcard with several targets switched off in part.
"""
import os
import sys
import tempfile
try:
    import tmpclean  # noqa: F401,E402
except ImportError:
    from test import tmpclean  # noqa: F401,E402
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix='acme-pause-')
with open(os.path.join(TMP, 'config.json'), 'w') as f:
    f.write('{}')
os.environ.update(ACME_CONFIG=os.path.join(TMP, 'config.json'), ACME_STATE=TMP,
                  ACME_RUN=TMP, ACME_LOGDIR=TMP)
sys.path.insert(0, ROOT)
import acme as E  # noqa: E402
from acmelib.certs import api as A  # noqa: E402
from acmelib.certs import pause as P  # noqa: E402

STORE = E.Storage(E.open_db())
E.HA_STORE['store'] = STORE
E.sealing_key(make=True)


def target(name):
    STORE.db.insert('cert_targets', {'name': name, 'kind': 'ssh', 'config': '{}', 'enabled': 1})


def deploy(cid, tgt):
    return STORE.db.insert('cert_deploys', {'cert_id': cid, 'target': tgt, 'options': '{}',
                                            'enabled': 1, 'position': 0})


def check(cid, test, after):
    return STORE.db.insert('cert_checks', {'cert_id': cid, 'test': test, 'enabled': 1,
                                           'position': 0, 'after_target': after})


class PauseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        A.family_save(STORE, 'issuer', {'name': 'Own SS', 'kind': 'selfsigned', 'config': {}},
                      'tester')
        for t in ('kvm', 'web1', 'web2'):
            target(t)
        cls.one = A.cert_save(STORE, {'name': 'kvm.example.test', 'names': ['kvm.example.test'],
                                      'issuer': 'Own SS', 'auto_renew': True}, 'tester')
        cls.d_kvm = deploy(cls.one, 'kvm')
        cls.c_kvm = check(cls.one, 'https-kvm', 'kvm')
        cls.wild = A.cert_save(STORE, {'name': 'wild.example.test', 'names': ['*.example.test'],
                                       'issuer': 'Own SS', 'auto_renew': True}, 'tester')
        cls.d_w1 = deploy(cls.wild, 'web1')
        cls.d_w2 = deploy(cls.wild, 'web2')
        cls.d_wk = deploy(cls.wild, 'kvm')            # kvm serves two certificates
        cls.c_w1 = check(cls.wild, 'https-web1', 'web1')
        cls.c_w2 = check(cls.wild, 'https-web2', 'web2#%d' % cls.d_w2)
        cls.c_any = check(cls.wild, 'expiry', '')

    def test_chains(self):
        v = P.view(STORE, self.wild, True)
        by = {c['deploy']['target']: c for c in v['chains']}
        self.assertEqual([t['test'] for t in by['web1']['tests']], ['https-web1'])
        self.assertEqual([t['test'] for t in by['web2']['tests']], ['https-web2'])
        self.assertEqual(by['kvm']['tests'], [])
        self.assertEqual(by['kvm']['target']['others'], 1)
        self.assertEqual([(t['test'], t['after']) for t in v['loose']], [('expiry', 'every')])

    def test_one_chain_off_and_on_again(self):
        """The wildcard: web2 off, the rest and the renewal as they are."""
        got = P.apply(STORE, self.wild, {'deploys': {str(self.d_w2): False},
                                         'checks': {str(self.c_w2): False}}, 'tester')
        self.assertEqual(len(got['off']), 2)
        en = lambda t, i: STORE.db.value('SELECT enabled FROM %s WHERE id = ?' % t, (i,))
        self.assertEqual((en('cert_deploys', self.d_w2), en('cert_checks', self.c_w2)), (0, 0))
        self.assertEqual((en('cert_deploys', self.d_w1), en('cert_checks', self.c_w1)), (1, 1))
        self.assertTrue(STORE.db.value('SELECT auto_renew FROM certs WHERE id = ?', (self.wild,)))
        self.assertIn(self.wild, P.paused_ids(STORE))
        # someone switches web1's test off by hand since: not switched on by "on again"
        STORE.db.run('UPDATE cert_checks SET enabled = 0 WHERE id = ?', (self.c_w1,))
        P.resume(STORE, self.wild, 'tester')
        self.assertEqual((en('cert_deploys', self.d_w2), en('cert_checks', self.c_w2)), (1, 1))
        self.assertEqual(en('cert_checks', self.c_w1), 0)
        self.assertNotIn(self.wild, P.paused_ids(STORE))
        STORE.db.run('UPDATE cert_checks SET enabled = 1 WHERE id = ?', (self.c_w1,))

    def test_everything_with_the_whole_target(self):
        got = P.apply(STORE, self.one, {'deploys': {str(self.d_kvm): False},
                                        'checks': {str(self.c_kvm): False},
                                        'targets': {'kvm': False}, 'renew': False}, 'admin',
                      full=True)
        self.assertEqual(len(got['off']), 4)
        self.assertEqual(STORE.db.value("SELECT enabled FROM cert_targets WHERE name = 'kvm'"), 0)
        self.assertFalse(STORE.db.value('SELECT auto_renew FROM certs WHERE id = ?', (self.one,)))
        mem = P.remembered(STORE, self.one)
        self.assertTrue(mem['renew'])
        self.assertEqual(mem['targets'], ['kvm'])
        with self.assertRaises(PermissionError):           # a whole target: a full administrator
            P.resume(STORE, self.one, 'certadmin', full=False)
        P.resume(STORE, self.one, 'admin', full=True)
        self.assertEqual(STORE.db.value("SELECT enabled FROM cert_targets WHERE name = 'kvm'"), 1)
        self.assertTrue(STORE.db.value('SELECT auto_renew FROM certs WHERE id = ?', (self.one,)))
        self.assertIsNone(P.remembered(STORE, self.one))

    def test_whole_target_refused_to_a_certificate_administrator(self):
        with self.assertRaises(PermissionError):
            P.apply(STORE, self.one, {'targets': {'kvm': False}}, 'certadmin', full=False)
        self.assertEqual(STORE.db.value("SELECT enabled FROM cert_targets WHERE name = 'kvm'"), 1)

    def test_switched_on_by_hand_is_forgotten(self):
        P.apply(STORE, self.wild, {'deploys': {str(self.d_w1): False}}, 'tester')
        P.apply(STORE, self.wild, {'deploys': {str(self.d_w1): True}}, 'tester')
        self.assertIsNone(P.remembered(STORE, self.wild))
        with self.assertRaises(ValueError):
            P.resume(STORE, self.wild, 'tester')

    def test_events(self):
        P.apply(STORE, self.wild, {'checks': {str(self.c_any): False}}, 'tester')
        P.resume(STORE, self.wild, 'tester')
        said = ' '.join(str(dict(e)) for e in STORE.db.rows('SELECT * FROM events'))
        self.assertIn('switched off by tester', said)
        self.assertIn('switched on again by tester', said)



class OneSwitchTest(unittest.TestCase):
    """1.0.309: a test's switch in Tests and on its certificate is one switch."""
    @classmethod
    def setUpClass(cls):
        from acmelib.certs import checks as C
        cls.C = C
        A.family_save(STORE, 'issuer', {'name': 'Own SS2', 'kind': 'selfsigned', 'config': {}}, 'tester')
        for n in ('solo', 'both'):
            A.family_save(STORE, 'check', {'name': 'os-' + n, 'kind': 'tls',
                                           'config': {'host': n + '.example.test', 'port': 443}}, 'tester')
        cls.a = A.cert_save(STORE, {'name': 'os-a.example.test', 'names': ['os-a.example.test'],
                                    'issuer': 'Own SS2'}, 'tester')
        cls.b = A.cert_save(STORE, {'name': 'os-b.example.test', 'names': ['os-b.example.test'],
                                    'issuer': 'Own SS2'}, 'tester')
        cls.solo = check(cls.a, 'os-solo', '')
        cls.both_a = check(cls.a, 'os-both', '')
        cls.both_b = check(cls.b, 'os-both', '')

    def on_(self, name):
        return bool(STORE.db.row('SELECT enabled FROM cert_tests WHERE name = ?', (name,))['enabled'])

    def here(self, ident):
        return bool(STORE.db.row('SELECT enabled FROM cert_checks WHERE id = ?', (ident,))['enabled'])

    def test_attached_once_follows_both_ways(self):
        self.C.switch(STORE, self.solo, False, 'tester')
        self.assertFalse(self.on_('os-solo'))             # the test itself follows
        self.C.switch(STORE, self.solo, True, 'tester')
        self.assertTrue(self.on_('os-solo'))
        tid = STORE.db.row('SELECT id FROM cert_tests WHERE name = ?', ('os-solo',))['id']
        A.family_save(STORE, 'check', {'id': tid, 'name': 'os-solo', 'kind': 'tls', 'enabled': False}, 'tester')
        self.assertFalse(self.here(self.solo))                # the certificate's follows the test
        A.family_save(STORE, 'check', {'id': tid, 'name': 'os-solo', 'kind': 'tls', 'enabled': True}, 'tester')
        self.assertTrue(self.here(self.solo))
        self.assertEqual(self.C.row_public(STORE, STORE.db.row('SELECT * FROM cert_checks WHERE id = ?',
                                                               (self.solo,)))['test_shared'], 0)

    def test_attached_to_several(self):
        self.C.switch(STORE, self.both_a, False, 'tester')
        self.assertTrue(self.on_('os-both'))              # others go on: only "off here"
        self.assertTrue(self.here(self.both_b))
        tid = STORE.db.row('SELECT id FROM cert_tests WHERE name = ?', ('os-both',))['id']
        A.family_save(STORE, 'check', {'id': tid, 'name': 'os-both', 'kind': 'tls', 'enabled': False}, 'tester')
        self.assertFalse(self.here(self.both_a) or self.here(self.both_b))
        A.family_save(STORE, 'check', {'id': tid, 'name': 'os-both', 'kind': 'tls', 'enabled': True}, 'tester')
        self.assertTrue(self.here(self.both_a) and self.here(self.both_b))
        # its other settings saved, the switch left alone: nothing follows
        self.C.switch(STORE, self.both_a, False, 'tester')
        A.family_save(STORE, 'check', {'id': tid, 'name': 'os-both', 'kind': 'tls', 'enabled': True,
                                       'note': 'n'}, 'tester')
        self.assertFalse(self.here(self.both_a))


class HandOnTest(unittest.TestCase):
    """1.0.310: what is switched on again by hand is no longer "switched off"."""
    def test_forgotten_when_on_by_hand(self):
        target('hand1')
        A.family_save(STORE, 'issuer', {'name': 'Own SS3', 'kind': 'selfsigned', 'config': {}}, 'tester')
        cid = A.cert_save(STORE, {'name': 'hand.example.test', 'names': ['hand.example.test'],
                                  'issuer': 'Own SS3'}, 'tester')
        dep = deploy(cid, 'hand1')
        P.apply(STORE, cid, {'deploys': {str(dep): False}}, 'tester', True)
        self.assertIn(cid, P.paused_ids(STORE, tidy=True))
        STORE.db.run('UPDATE cert_deploys SET enabled = 1 WHERE id = ?', (dep,))   # its power button
        self.assertFalse(P.still_off(STORE, cid))
        self.assertNotIn(cid, P.paused_ids(STORE, tidy=True))

if __name__ == '__main__':
    unittest.main()
