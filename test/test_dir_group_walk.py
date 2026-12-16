#!/usr/bin/env python3
"""
The groups of a sign-in, walked up from the account one level at a time (1.0.196,
Directory._groups_walk) against the one search of the whole domain with the in-chain rule it
replaces (Directory._groups_in_chain): the same groups in every case - direct, nested several
levels deep and across OUs, a loop of groups, names with brackets, commas, stars, backslashes
and accents, letters in another case, nobody's groups, a great many groups - and the old search
taken when the walk cannot finish (too deep, too many). Against test/mockldap.py.
"""
import copy
import os
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import mockldap  # noqa: E402
from acmelib import engine as E  # noqa: E402

BASE = 'DC=corpnet,DC=loc'
G = 'OU=Groups,' + BASE


def gdn(cn, ou=G):
    return 'CN=%s,%s' % (cn, ou)


class Walk(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.people_was = copy.deepcopy(mockldap.PEOPLE)
        cls.groups_was = copy.deepcopy(mockldap.GROUPS)
        cls.port, cls.stop = mockldap.serve(0)

    @classmethod
    def tearDownClass(cls):
        cls.stop.set()
        mockldap.PEOPLE.clear()
        mockldap.PEOPLE.update(cls.people_was)
        mockldap.GROUPS.clear()
        mockldap.GROUPS.update(cls.groups_was)

    def setUp(self):
        mockldap.GROUPS.clear()
        mockldap.GROUPS.update(copy.deepcopy(self.groups_was))

    def ad(self):
        return E.Directory({'name': 'corp', 'hosts': '127.0.0.1', 'port': self.port, 'tls': 'none',
                            'verify': 0, 'base': BASE, 'bind_dn': 'CN=isemon,OU=Service,' + BASE,
                            'bind_pw': 'the-service-password', 'enabled': 1})

    def group(self, cn, members, ou=G):
        dn = gdn(cn, ou)
        mockldap.GROUPS[dn] = {'cn': [cn], 'objectClass': ['top', 'group'], 'member': list(members)}
        return dn

    def both(self, dn):
        ad = self.ad()
        walk = ad.asked(lambda link: ad._groups_walk(link, dn))
        chain = ad.asked(lambda link: ad._groups_in_chain(link, dn))
        norm = lambda rows: sorted((E.dn_norm(r['dn']), (r['attrs'].get('cn') or [''])[0])
                                   for r in rows)
        return norm(walk), norm(chain)

    def same(self, dn):
        walk, chain = self.both(dn)
        self.assertEqual(walk, chain, dn)
        return walk

    def test_every_person_of_the_fake_directory(self):
        for dn in mockldap.PEOPLE:
            self.same(dn)

    def test_nested_deep_across_ous_and_a_loop(self):
        who = 'CN=Jan Novak,OU=People,' + BASE
        a = self.group('L1', [who])
        b = self.group('L2', [a], ou='OU=Elsewhere,' + BASE)
        c = self.group('L3', [b])
        d = self.group('L4', [c], ou='OU=Deep,OU=Elsewhere,' + BASE)
        e = self.group('L5', [d])
        # a loop: L5 in L1 as well
        mockldap.GROUPS[a]['member'].append(e)
        got = self.same(who)
        names = {cn for _, cn in got}
        self.assertTrue({'L1', 'L2', 'L3', 'L4', 'L5', 'ISE Admins'} <= names, names)

    def test_odd_names(self):
        who = 'CN=Jan Novak,OU=People,' + BASE
        odd = self.group('Admins (EU) *x*', [who])
        self.group('Řízení\\, správa', [odd])
        self.group('VPN (Praha)', [gdn('Řízení\\, správa')])
        got = self.same(who)
        self.assertIn('VPN (Praha)', {cn for _, cn in got})

    def test_case_of_the_member_values(self):
        who = 'CN=Jan Novak,OU=People,' + BASE
        self.group('Lower', [who.lower()])
        self.same(who)

    def test_nobody_and_many(self):
        self.same('CN=Nobody Here,OU=People,' + BASE)
        who = 'CN=Eva Dvorak,OU=People,' + BASE
        last = who
        for n in range(30):                     # a chain 30 deep
            last = self.group('Chain %02d' % n, [last])
        for n in range(300):                    # and 300 beside each other
            self.group('Wide %03d' % n, [who])
        mockldap.make_groups(400)               # and 400 she is not in
        got = self.same(who)
        self.assertGreaterEqual(len(got), 330)

    def test_too_deep_or_too_many_falls_back_to_the_old_search(self):
        who = 'CN=Eva Dvorak,OU=People,' + BASE
        last = who
        for n in range(8):
            last = self.group('Deep %02d' % n, [last])
        ad = self.ad()
        ad.WALK_DEPTH_MOST = 3
        ad.cache.clear()
        entry = {'dn': who}
        got = ad.groups_of(entry, True)
        _, chain = self.both(who)
        self.assertEqual(sorted((E.dn_norm(d), c) for d, c in got), chain)
        ad2 = self.ad()
        ad2.WALK_GROUPS_MOST = 2
        got2 = ad2.groups_of(entry, True)
        self.assertEqual(sorted((E.dn_norm(d), c) for d, c in got2), chain)

    def test_groups_of_uses_the_walk_and_caches(self):
        who = 'CN=Jan Novak,OU=People,' + BASE
        ad = self.ad()
        mockldap.ASKED.clear()
        one = ad.groups_of({'dn': who}, True)
        asked = list(mockldap.ASKED)
        self.assertTrue(asked)
        mockldap.ASKED.clear()
        self.assertEqual(ad.groups_of({'dn': who}, True), one)
        self.assertEqual(mockldap.ASKED, [], 'the second time from the cache')

    def test_the_cache_is_trimmed_not_emptied(self):
        ad = self.ad()
        ad.CACHE_MOST = 100
        for n in range(150):
            with ad.lock:
                ad.cache[('x', n)] = (time.time() + n, n)
                ad._cache_trim()
        self.assertLessEqual(len(ad.cache), 101)
        self.assertGreater(len(ad.cache), 50)
        self.assertIn(('x', 149), ad.cache, 'the newest stays')
        self.assertNotIn(('x', 0), ad.cache, 'the oldest goes')


if __name__ == '__main__':
    unittest.main(verbosity=2)
