#!/usr/bin/env python3
"""Tuning the database server on every node of a cluster (1.0.301).

Each node has a PostgreSQL of its own and ALTER SYSTEM is not replicated: each node works out
the settings for its own machine and puts them in itself, asked through the database. A restart
takes the node out of service first (maintenance, the VIP address moved), one node at a time.

Here on one store with the cluster's helpers replaced: the asks and their sealed password taken
out once answered, the order and the chain of the restarts, a restart refused while the other
node is not in service, the VIP address that does not move, replication not back.
"""
import json
import os
import sys
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
try:
    import tmpclean  # noqa: F401,E402
except ImportError:
    from test import tmpclean  # noqa: F401,E402
import acme  # noqa: E402,F401
import acmelib.engine as E  # noqa: E402


class FakeDaemon(object):
    def __init__(self, store):
        self.store = store


class Cluster(unittest.TestCase):
    def setUp(self):
        self.st = E.Storage(E.open_db())
        self.st.db.run("DELETE FROM meta WHERE k LIKE 'tune:%' OR k LIKE 'maint:%'")
        E.TUNE_WORK['busy'] = False
        self.me = E.node_name()
        self.p = []
        for name, value in (('tune_cluster', lambda: True),
                            ('host_nodes', lambda store: [self.me, 'n2']),
                            ('host_alive', lambda store: {self.me: True, 'n2': True}),
                            ('ha_repl_state', lambda store: {'healthy': True}),
                            ('sums_other_work', lambda store: ''),
                            ('vip_conf', lambda store: {'on': True, 'address': '192.0.2.10'})):
            m = mock.patch.object(E, name, value)
            m.start()
            self.p.append(m)
        self.vip = {'here': True}
        m = mock.patch.object(E, 'vip_here', lambda a: self.vip['here'])
        m.start()
        self.p.append(m)
        self.maint = []

        def mset(store, on, why='', by='', name=None):
            self.maint.append(bool(on))
            if on:
                self.vip['here'] = False          # the VIP address goes to the other node
            store.set_meta('maint:' + (name or self.me), json.dumps({'on': bool(on)}))
        m = mock.patch.object(E, 'maintenance_set', mset)
        m.start()
        self.p.append(m)
        m = mock.patch.object(E, 'tune_pending', lambda db: ['shared_buffers'])
        m.start()
        self.p.append(m)
        self.restarted = []
        m = mock.patch.object(E, 'tune_restart', lambda store, by: (
            self.restarted.append(by), {'message': 'postgresql started again'})[1])
        m.start()
        self.p.append(m)
        m = mock.patch.object(E, 'tune_publish', lambda store: E.tune_row_put(
            store, plan={'items': []}, read_at=time.time()))
        m.start()
        self.p.append(m)
        m = mock.patch.object(E.time, 'sleep', lambda s: None)
        m.start()
        self.p.append(m)

    def tearDown(self):
        for m in reversed(self.p):
            m.stop()

    def test_the_password_goes_sealed_and_is_taken_out_once_answered(self):
        a = E.tune_ask(self.st, 'n2', 'apply', 'boss', 'postgres', 'S3cret-pw')
        raw = self.st.get_meta(E.node_key('tune:want', 'n2'))
        self.assertNotIn('S3cret-pw', raw)
        self.assertEqual(E.unseal_secret(a['pw'], 'tune:' + a['id']), 'S3cret-pw')
        self.assertEqual([x['id'] for _k, x in E.tune_asks(self.st, 'n2')], [a['id']])
        # n2 answers in a row of its own
        self.st.set_meta('tune:node:n2', json.dumps({'took': [a['id']], 'state': 'applied'}))
        E.TUNE_WORK['published'] = time.monotonic()
        E.tune_tick(FakeDaemon(self.st))
        self.assertIsNone(self.st.get_meta(E.node_key('tune:want', 'n2')))
        self.assertEqual(E.tune_asks(self.st, 'n2'), [])

    def test_an_old_ask_is_dropped_with_its_password(self):
        a = E.tune_ask(self.st, 'n2', 'apply', 'boss', 'postgres', 'pw')
        k = E.node_key('tune:want', 'n2')
        old = json.loads(self.st.get_meta(k))
        old[0]['at'] = time.time() - E.TUNE_ASK_S - 5
        self.st.set_meta(k, json.dumps(old))
        E.TUNE_WORK['published'] = time.monotonic()
        E.tune_tick(FakeDaemon(self.st))
        self.assertIsNone(self.st.get_meta(k))
        self.assertTrue(a['id'])

    def test_a_restart_in_maintenance_then_the_next_node(self):
        a = E.tune_ask(self.st, self.me, 'restart', 'boss', chain=['n2'])
        E._tune_restart_job(FakeDaemon(self.st), a, 'boss')
        row = E.tune_row(self.st, self.me)
        self.assertEqual(row['state'], 'restarted', row)
        self.assertEqual(self.maint, [True, False])           # in, and back out
        self.assertEqual(len(self.restarted), 1)
        words = [s[1] for s in row['steps']]
        self.assertTrue(any('maintenance on' in w for w in words), words)
        self.assertTrue(any('both ways again' in w for w in words), words)
        self.assertIn('next: n2', words)
        nxt = [x for _k, x in E.tune_asks(self.st, 'n2')]
        self.assertEqual([(x['do'], x['next']) for x in nxt], [('restart', [])])

    def test_no_restart_when_the_vip_does_not_move(self):
        def stuck(store, on, why='', by='', name=None):
            self.maint.append(bool(on))
        import itertools
        clock = itertools.count(time.time(), 5.0)
        with mock.patch.object(E, 'maintenance_set', stuck), \
                mock.patch.object(E.time, 'time', lambda: next(clock)):
            a = E.tune_ask(self.st, self.me, 'restart', 'boss')
            E._tune_restart_job(FakeDaemon(self.st), a, 'boss')
        row = E.tune_row(self.st, self.me)
        self.assertEqual(row['state'], 'failed')
        self.assertIn('VIP address did not move', row['said'])
        self.assertEqual(self.restarted, [])
        self.assertEqual(self.maint, [True, False])           # put back in service

    def test_replication_not_back_keeps_it_in_maintenance(self):
        with mock.patch.object(E, 'ha_repl_state', lambda store: {'healthy': False}), \
                mock.patch.object(E.time, 'time', side_effect=[t * 100.0 for t in range(1, 400)]):
            a = {'id': 'x1', 'do': 'restart', 'by': 'boss', 'at': 0, 'from': self.me, 'next': ['n2']}
            E._tune_restart_job(FakeDaemon(self.st), a, 'boss')
        row = E.tune_row(self.st, self.me)
        self.assertEqual(row['state'], 'failed')
        self.assertIn('stays in maintenance', row['said'])
        self.assertEqual(self.maint, [True])                  # not put back on a broken link
        self.assertEqual(E.tune_asks(self.st, 'n2'), [])      # and the next node not asked

    def test_refused_while_the_other_node_is_not_in_service(self):
        self.st.set_meta('maint:n2', json.dumps({'on': True}))
        self.assertIn('no other node', E.tune_restart_why_not(self.st, self.me))
        self.st.set_meta('maint:n2', json.dumps({'on': False}))
        self.assertEqual(E.tune_restart_why_not(self.st, self.me), '')
        E.tune_ask(self.st, 'n2', 'restart', 'boss')
        self.assertIn('one node at a time', E.tune_restart_why_not(self.st, self.me))
        with mock.patch.object(E, 'ha_repl_state', lambda store: {'healthy': False}):
            self.st.db.run("DELETE FROM meta WHERE k LIKE 'tune:want:%'")
            self.assertIn('both ways', E.tune_restart_why_not(self.st, self.me))


    def test_one_job_from_start_to_end_then_the_next(self):
        """1.0.304: put in, out of service, VIP moved, restarted, replication back, in service."""
        applied = []
        with mock.patch.object(E, 'tune_apply', lambda st, typed, u, p, by: (
                applied.append((u, p)), {'done': ['work_mem'], 'later': ['shared_buffers'],
                                         'failed': []})[1]), \
                mock.patch.object(E, 'tune_why_not', lambda store, n, info=None: ''), \
                mock.patch.object(E, 'tune_nodes', lambda store: {'nodes': [
                    {'name': 'n2', 'changes': 2, 'plan': {'pending': []}}]}), \
                mock.patch.object(E, 'TUNE_DRAIN_S', 0), mock.patch.object(E, 'TUNE_NEXT_S', 0):
            pend = iter([['shared_buffers'], []])
            with mock.patch.object(E, 'tune_pending', lambda db: next(pend)):
                a = E.tune_ask(self.st, self.me, 'tune', 'boss', 'postgres', 'S3cret', chain=['n2'])
                self.assertNotIn('S3cret', self.st.get_meta(E.node_key('tune:want', self.me)))
                E._tune_full_job(FakeDaemon(self.st), a, 'boss')
        j = E.tune_row(self.st, self.me)['job']
        self.assertEqual(j['state'], 'done', j)
        self.assertEqual(j['marks'], list(E.TUNE_STEPS))
        self.assertTrue(j['restart'])
        self.assertTrue(j['chained'])
        self.assertEqual(applied, [('postgres', 'S3cret')])     # unsealed on this node
        self.assertEqual(self.maint, [True, False])
        self.assertEqual(len(self.restarted), 1)
        self.assertTrue(any('every setting is in effect' in x for x in j['lines']), j['lines'])
        nxt = [x for _k, x in E.tune_asks(self.st, 'n2')]
        self.assertEqual([(x['do'], x['next']) for x in nxt], [('tune', [])])
        self.assertEqual(E.unseal_secret(nxt[0]['pw'], 'tune:' + nxt[0]['id']), 'S3cret')

    def test_nothing_at_a_start_nothing_restarted(self):
        with mock.patch.object(E, 'tune_apply', lambda st, typed, u, p, by: {
                'done': ['work_mem'], 'later': [], 'failed': []}), \
                mock.patch.object(E, 'tune_pending', lambda db: []):
            a = E.tune_ask(self.st, self.me, 'tune', 'boss')
            E._tune_full_job(FakeDaemon(self.st), a, 'boss')
        j = E.tune_row(self.st, self.me)['job']
        self.assertEqual((j['state'], j['marks'], j['restart']), ('done', ['set', 'back'], False))
        self.assertEqual((self.maint, self.restarted), ([], []))

    def test_the_vip_that_does_not_move_restarts_nothing(self):
        import itertools
        clock = itertools.count(time.time(), 5.0)

        def stuck(store, on, why='', by='', name=None):
            self.maint.append(bool(on))
        with mock.patch.object(E, 'tune_apply', lambda st, typed, u, p, by: {
                'done': [], 'later': ['shared_buffers'], 'failed': []}), \
                mock.patch.object(E, 'tune_pending', lambda db: ['shared_buffers']), \
                mock.patch.object(E, 'maintenance_set', stuck), \
                mock.patch.object(E.time, 'time', lambda: next(clock)):
            a = E.tune_ask(self.st, self.me, 'tune', 'boss', chain=['n2'])
            E._tune_full_job(FakeDaemon(self.st), a, 'boss')
        j = E.tune_row(self.st, self.me)['job']
        self.assertEqual(j['state'], 'failed')
        self.assertIn('VIP address did not move', j['said'])
        self.assertEqual(j['marks'], ['set', 'maint'])
        self.assertEqual((self.restarted, self.maint), ([], [True, False]))
        self.assertEqual(E.tune_asks(self.st, 'n2'), [])        # the next one not asked

    def test_the_order_puts_the_vip_last(self):
        rows = [{'name': 'shared_buffers', 'change': True, 'restart': True}]
        plan = {'facts': {'ram': 2 << 30, 'cpus': 2, 'disk': 'ssd'}, 'version': 'PostgreSQL 16.4',
                'rows': rows, 'restart': {'may': True}}
        self.st.set_meta('tune:node:n2', json.dumps({'plan': plan, 'read_at': time.time(),
                                                     'vip': False}))
        self.vip['here'] = True
        with mock.patch.object(E, 'tune_plan_for', lambda store, typed, probe=True: plan):
            v = E.tune_nodes(self.st)
        self.assertEqual(v['order'], ['n2', self.me])
        by = {n['name']: n for n in v['nodes']}
        self.assertEqual((by[self.me]['vip'], by['n2']['changes'], by['n2']['restart']),
                         (True, 1, True))
        self.assertEqual(v['both_why_not'], '')
        self.assertEqual(by['n2']['plan']['pg'], 'PostgreSQL 16.4')
        # one being tuned: the other refused
        E.tune_ask(self.st, 'n2', 'tune', 'boss')
        with mock.patch.object(E, 'tune_plan_for', lambda store, typed, probe=True: plan):
            v = E.tune_nodes(self.st)
        self.assertEqual(v['jobs']['n2']['state'], 'asked')
        self.assertIn('one node at a time', v['both_why_not'])


    def test_a_plan_older_than_the_run_is_read_again(self):
        """1.0.305 (otp 1.0.378): after a run, nothing is offered until the node said anew."""
        rows = [{'name': 'shared_buffers', 'change': True, 'restart': True}]
        plan = {'facts': {'ram': 2 << 30, 'cpus': 2}, 'rows': rows, 'restart': {'may': True}}
        now = time.time()
        self.st.set_meta('tune:node:n2', json.dumps({
            'plan': plan, 'read_at': now - 30, 'job': {'id': 'j', 'state': 'done',
                                                       'ended': now - 10}}))
        with mock.patch.object(E, 'tune_plan_for', lambda store, typed, probe=True: {'rows': []}):
            v = E.tune_nodes(self.st)
            by = {n['name']: n for n in v['nodes']}
            self.assertTrue(by['n2']['stale'])
            self.assertEqual(v['order'], [])                  # nothing offered meanwhile
            self.st.set_meta('tune:node:n2', json.dumps({
                'plan': plan, 'read_at': now, 'job': {'id': 'j', 'state': 'done',
                                                      'ended': now - 10}}))
            v = E.tune_nodes(self.st)
        self.assertFalse({n['name']: n for n in v['nodes']}['n2']['stale'])
        self.assertEqual(v['order'], ['n2'])


    def test_read_again_asks_every_other_node_at_once(self):
        """1.0.306: Read again - each other node asked, shown as being read until it answers."""
        with mock.patch.object(E, 'tune_publish', lambda store: None), \
                mock.patch.object(E, 'tune_plan_for', lambda store, typed, probe=True: {'rows': []}):
            got = E.tune_read_all(self.st, 'admin')
            self.assertEqual(got['asked'], ['n2'])
            self.assertTrue(got['at'] > 0)
            ev = self.st.db.rows('SELECT * FROM events')
            self.assertTrue(any('to work out its database settings again' in str(dict(e))
                                for e in ev))
            v = E.tune_nodes(self.st)
            by = {n['name']: n for n in v['nodes']}
            self.assertTrue(by['n2']['reading'])
            self.assertFalse(by[E.node_name()]['reading'])
            a = [x for _k, x in E.tune_asks(self.st, 'n2')][0]
            row = json.loads(self.st.get_meta('tune:node:n2') or '{}')
            row['took'] = [a['id']]
            self.st.set_meta('tune:node:n2', json.dumps(row))
            v = E.tune_nodes(self.st)
        by = {n['name']: n for n in v['nodes']}
        self.assertFalse(by['n2']['reading'])
        self.assertIn('read_at', by['n2'])
        self.assertTrue(v['now'] > 0)


class WalFollows(unittest.TestCase):
    """1.0.305 (otp 1.0.378): wal_buffers of -1 follows shared_buffers - written with it."""

    class Db(object):
        def __init__(self, src):
            self.src = src

        def value(self, sql, *a):
            return self.src

    def rows(self, sb_want='348MB', sb_change=True):
        return [{'name': 'shared_buffers', 'want': sb_want, 'change': sb_change},
                {'name': 'wal_buffers', 'want': '16MB', 'now': '16MB', 'change': False}]

    def test_auto(self):
        self.assertEqual(E.tune_wal_auto('348MB'), '11136kB')
        self.assertEqual(E.tune_wal_auto('1GB'), '16384kB')
        self.assertEqual(E.tune_wal_auto('1MB'), '64kB')
        self.assertEqual(E.tune_wal_auto('x'), '')

    def test_written_with_shared_buffers(self):
        rows = self.rows()
        E.tune_wal_follows(self.Db('default'), rows)
        self.assertEqual((rows[1]['change'], rows[1].get('follows')), (True, 'shared_buffers'))

    def test_left_alone(self):
        for db, rows in ((self.Db('configuration file'), self.rows()),     # set by hand
                         (self.Db('default'), self.rows('1024MB')),        # 16MB either way
                         (self.Db('default'), self.rows(sb_change=False))):
            E.tune_wal_follows(db, rows)
            self.assertFalse(rows[1]['change'])
            self.assertNotIn('follows', rows[1])


class AfterReload(unittest.TestCase):
    """1.0.302: pg_reload_conf() only asks; what was put in is read back once it is in effect."""

    def test_waits_until_the_values_are_in_effect(self):
        st = E.Storage(E.open_db())
        rows = [{'name': 'work_mem', 'now': '4MB', 'want': '6MB', 'restart': False, 'change': True},
                {'name': 'wal_buffers', 'now': '4MB', 'want': '16MB', 'restart': True, 'change': True}]
        plan = {'engine': 'postgres', 'rows': rows}
        ran = []

        class Db(object):
            engine = 'postgres'

            def run(self, sql, *a):
                ran.append(sql)

            def close(self):
                pass
        reads = iter([{'work_mem': '4MB'}, {'work_mem': '4MB'}, {'work_mem': '6MB'}])
        seen = []

        def current(db, names):
            seen.append(list(names))
            return next(reads)
        with mock.patch.object(E, 'tune_plan_for', lambda store, typed, probe=True: dict(plan)), \
                mock.patch.object(E, 'tune_connect', lambda store, u, p: Db()), \
                mock.patch.object(E, 'tune_current', current), \
                mock.patch.object(E.time, 'sleep', lambda x: None):
            got = E.tune_apply(st, {}, 'postgres', 'pw', 'boss')
        self.assertEqual(got['done'], ['work_mem'])
        self.assertEqual(got['later'], ['wal_buffers'])
        self.assertIn('SELECT pg_reload_conf()', ran)
        self.assertEqual(len(seen), 3)                   # read until in effect
        self.assertEqual(seen[0], ['work_mem'])          # only what takes effect at once
        self.assertEqual(E.tune_said(got), 'put in: work_mem · at the next start: wal_buffers')


if __name__ == '__main__':
    unittest.main()
