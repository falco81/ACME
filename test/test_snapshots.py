#!/usr/bin/env python3
"""A node put back to an older copy of its disk - snapshots and disk backups (docs/snapshots.md).

    python3 test/test_snapshots.py

Two nodes in one process, each with a database of its own (SQLite); the replication of the
heartbeat rows is played by the test. Every case of otp 1.0.360's design: nothing said while all
is well, across restarts; a node put back to an older copy found by both nodes (its count down,
another branch of the chain, "behind", "found you"), held 35 s first, then said until rebuilt;
a rebuild (the pages' and the command line's) and a backup put back by acme itself never taken
for a snapshot; "It was not put back" begins both chains afresh; step aside only while the other
node answers; what the pages, the command line, /healthz and the alerts say; the card's API.
"""
import json
import os
import sys
import tempfile
try:
    import tmpclean  # noqa: F401,E402
except ImportError:
    from test import tmpclean  # noqa: F401,E402
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix='acme-snap-')
with open(os.path.join(TMP, 'config.json'), 'w') as f:
    f.write('{"node_name": "acme1", "upgrade_check": 0}')
os.environ.update(ACME_CONFIG=os.path.join(TMP, 'config.json'), ACME_STATE=TMP, ACME_RUN=TMP,
                  ACME_LOGDIR=TMP, ACME_PLUGINS=os.path.join(TMP, 'plugins'))
sys.path.insert(0, ROOT)

import acme  # noqa: E402,F401
from acmelib import engine as E  # noqa: E402

A = E.Storage(E.open_db())
B = E.Storage(E.open_db(dict(E.CONFIG, db_path=os.path.join(TMP, 'b.db'))))
E.HA_STORE['store'] = A
E.sealing_key(make=True)
STORES = {'acme1': A, 'acme2': B}
SNAPS = {}
T = [1_800_000_000.0]


def fresh_snap():
    return {'loaded': False, 'g': '', 's': 0, 'h': '', 'p': [], 'start_s': 0, 'seen': {},
            'peer_p': {}, 'fork': {}, 'pend': {}, 'said': {}, 'regen': None, 'epoch': None,
            'live': False, 'direct': {}, 'direct_at': 0.0, 'direct_busy': False, 'checked': {},
            'rx': {}}


def be(name):
    """This process is node `name` from now: its settings and its chain in memory."""
    cur = E.CONFIG.get('node_name')
    if cur in SNAPS:
        SNAPS[cur] = dict(E.SNAP)
    E.CONFIG['node_name'] = name
    E.SNAP.clear()
    E.SNAP.update(SNAPS.setdefault(name, fresh_snap()))
    E.HA_STORE['store'] = STORES[name]


def leave():
    SNAPS[E.CONFIG['node_name']] = dict(E.SNAP)


def reset():
    E.CONFIG.update(ha_mode='replicated', ha_peer='192.0.2.250', ha_slot=1, snap_mode='warn')
    for s in (A, B):
        s.db.run("DELETE FROM meta WHERE k LIKE 'node:%' OR k LIKE 'snap:%'")
        s.db.run("DELETE FROM events")
    SNAPS.clear()
    SNAPS['acme1'] = fresh_snap()
    SNAPS['acme2'] = fresh_snap()
    E.CONFIG['node_name'] = 'acme1'
    E.SNAP.clear()
    E.SNAP.update(fresh_snap())
    T[0] = 1_800_000_000.0


def beat(name):
    """One heartbeat of `name`: the link written, then what it finds judged."""
    be(name)
    store = STORES[name]
    row = {'at': T[0], 'address': '127.0.0.1', 'version': E.__version__}
    with E.SNAP_LOCK:
        E.snap_stamp(store, row)
        store.set_meta('node:' + name, json.dumps(row))
    E.snap_judge(store, E._snap_peer_rows(store), now=T[0])
    leave()


def replicate(src, dst):
    """The heartbeat row of src comes over to dst."""
    v = STORES[src].get_meta('node:' + src)
    if v is not None:
        STORES[dst].set_meta('node:' + src, v)


def tick(n=1, rep=True, only=None):
    for _ in range(n):
        T[0] += 15
        for name in ('acme1', 'acme2'):
            if only and name not in only:
                continue
            beat(name)
        if rep:
            replicate('acme1', 'acme2')
            replicate('acme2', 'acme1')


def said(name):
    return dict(SNAPS[name]['said'])


def disk_copy(store):
    return [dict(r) for r in store.db.rows("SELECT k, v FROM meta")]


def put_back(name, copy):
    """The node put back to a snapshot of its disk: its database as it was, its memory gone."""
    store = STORES[name]
    store.db.run('DELETE FROM meta')
    for r in copy:
        store.db.run('INSERT INTO meta (k, v) VALUES (?, ?)', (r['k'], r['v']))
    SNAPS[name] = fresh_snap()


class Chain(unittest.TestCase):
    def setUp(self):
        reset()

    def test_all_well_and_restarts(self):
        tick(30)
        self.assertEqual(said('acme1'), {})
        self.assertEqual(said('acme2'), {})
        s_before = SNAPS['acme1']['s']
        SNAPS['acme1'] = fresh_snap()            # the daemon restarted: s read back
        tick(10)
        self.assertEqual(SNAPS['acme1']['s'], s_before + 10)
        self.assertEqual(said('acme1'), {})
        self.assertEqual(said('acme2'), {})
        self.assertEqual(SNAPS['acme1']['g'], SNAPS['acme1']['g'])

    def test_rows_not_coming_over_are_not_a_snapshot(self):
        tick(10)
        tick(20, rep=False)                      # replication paused: nothing judged anew
        tick(5)
        self.assertEqual(said('acme1'), {})
        self.assertEqual(said('acme2'), {})

    def test_put_back_found_by_both_held_then_said(self):
        tick(20)
        snap = disk_copy(A)
        tick(30)                                  # 30 heartbeats gone with the snapshot
        put_back('acme1', snap)
        tick(3)
        self.assertEqual(said('acme2'), {}, 'held 35 s first')
        tick(2)
        got = said('acme2')
        self.assertIn('peer:acme1', got)
        self.assertEqual(got['peer:acme1']['to_s'], 50)
        tick(5)
        me = said('acme1')
        self.assertIn('self', me)
        self.assertEqual(me['self']['by'], 'acme2')
        self.assertGreaterEqual(me['self']['to_s'], 49)
        self.assertLessEqual(me['self']['from_s'], 21)
        self.assertGreaterEqual(E.snap_gone_s(me['self']), 29 * 15)
        # said until rebuilt - also once its count is far past what was seen
        tick(60)
        self.assertIn('self', said('acme1'))
        self.assertIn('peer:acme1', said('acme2'))
        ev = [r['words'] for r in B.db.rows("SELECT words FROM events WHERE kind = 'ha'")]
        self.assertTrue(any('acme1 went back to an older copy' in w for w in ev), ev)
        ev = [r['words'] for r in A.db.rows("SELECT words FROM events WHERE kind = 'ha'")]
        self.assertTrue(any('this node went back' in w for w in ev), ev)

    def test_found_by_reading_straight_when_its_rows_stop_coming_over(self):
        tick(20)
        snap = disk_copy(A)
        tick(20)
        put_back('acme1', snap)
        for _ in range(8):                        # what acme1 writes no longer comes over
            T[0] += 15
            beat('acme1')
            SNAPS['acme2']['direct'] = {'acme1': (json.loads(A.get_meta('node:acme1')), time.time())}
            beat('acme2')
            replicate('acme2', 'acme1')
        self.assertIn('peer:acme1', said('acme2'))
        self.assertIn('self', said('acme1'))

    def test_another_branch(self):
        tick(20)
        snap = disk_copy(A)
        tick(3)                                   # B saw acme1 at 23
        put_back('acme1', snap)                   # back to 20
        tick(8, rep=False, only=('acme1',))       # it counts past 23 before anything comes over
        tick(6)
        self.assertIn('peer:acme1', said('acme2'))
        tick(9)
        self.assertIn('self', said('acme1'))

    def test_rebuild_is_not_a_snapshot(self):
        tick(20)
        snap = disk_copy(A)
        tick(10)
        put_back('acme1', snap)
        tick(9)
        self.assertIn('self', said('acme1'))
        # Rebuilt from acme2 (the pages' job, or acme --ha-resync on the command line): its
        # database a copy of acme2's, then a new chain.
        put_back('acme1', disk_copy(B))
        be('acme1')
        E.snap_new_chain(E.snap_store_of(A.db))
        leave()
        tick(8)
        self.assertEqual(said('acme1'), {})
        self.assertEqual(said('acme2'), {})
        tick(10)
        self.assertEqual(said('acme1'), {})
        self.assertEqual(said('acme2'), {})

    def test_rebuild_while_the_daemon_runs(self):
        tick(10)
        g = SNAPS['acme1']['g']
        put_back('acme1', disk_copy(B))
        SNAPS['acme1'] = dict(SNAPS['acme1'], loaded=True, g=g, s=10, live=True)
        be('acme1')
        E.snap_new_chain(A)
        leave()
        tick(5)
        self.assertNotEqual(SNAPS['acme1']['g'], g)
        self.assertEqual(said('acme2'), {})

    def test_own_backup_put_back(self):
        tick(20)
        snap = disk_copy(A)
        tick(20)
        put_back('acme1', snap)
        be('acme1')
        E.snap_new_chain(A, everyone=True)        # what the restore does
        leave()
        tick(10)
        self.assertEqual(said('acme1'), {})
        self.assertEqual(said('acme2'), {})

    def test_it_was_not_put_back(self):
        tick(20)
        snap = disk_copy(A)
        tick(10)
        put_back('acme1', snap)
        tick(9)
        self.assertIn('self', said('acme1'))
        self.assertIn('peer:acme1', said('acme2'))
        far = E.ha_peer_db
        E.ha_peer_db = lambda: B.db.__class__('sqlite', path=os.path.join(TMP, 'b.db'))
        try:
            be('acme1')
            E.snap_set_aside(A, 'admin')
            leave()
        finally:
            E.ha_peer_db = far
        tick(6)
        self.assertEqual(said('acme1'), {})
        self.assertEqual(said('acme2'), {})

    def test_old_row_read_straight_with_a_clock_stepped_back(self):
        tick(10)
        old = json.loads(A.get_meta('node:acme1'))
        old['at'] = T[0] + 3600                   # written by a clock an hour ahead, then stepped back
        SNAPS['acme2']['direct'] = {'acme1': (old, time.time() - 30)}
        tick(10)
        self.assertEqual(said('acme2'), {})
        self.assertEqual(said('acme1'), {})

    def test_no_chain_not_judged(self):
        tick(5)
        B.set_meta('node:acme2', json.dumps({'at': T[0], 'version': '1.0.1'}))  # an older acme
        replicate('acme2', 'acme1')
        beat('acme1')
        self.assertEqual(said('acme1'), {})

    def test_one_node_runs_nothing(self):
        E.CONFIG['ha_peer'] = ''
        row = {}
        E.snap_stamp(A, row)
        self.assertNotIn('tl', row)
        self.assertEqual(E.snap_findings(A), {})


class Said(unittest.TestCase):
    def setUp(self):
        reset()
        tick(20)
        snap = disk_copy(A)
        tick(20)
        put_back('acme1', snap)
        tick(10)

    def test_everywhere(self):
        be('acme1')
        try:
            self.assertTrue(any('this node went back' in w for w in E.snap_problems(A)))
            st = E.Daemon(A, serve=False).status()
            blob = json.dumps(st)
            self.assertIn('went back to an older copy of its disk', blob)
            v = E.snap_view(A)
            self.assertTrue(v['self'])
            self.assertEqual(v['self']['by'], 'acme2')
            # the command line, from the row alone
            E.SNAP['live'] = False
            self.assertIn('self', E.snap_findings(A))
        finally:
            leave()

    def test_step_aside_only_while_the_other_answers(self):
        be('acme1')
        try:
            E.CONFIG['snap_mode'] = 'warn'
            self.assertFalse(E.snap_aside())
            E.CONFIG['snap_mode'] = 'step'
            E.SPLIT['peer_ok_at'] = 0
            E.SNAP['direct'] = {}
            self.assertFalse(E.snap_aside(), 'the other node silent: it goes on')
            E.SNAP['direct'] = {'acme2': ({}, time.time())}
            self.assertTrue(E.snap_aside())
            m = E.maintenance_now(A)
            self.assertTrue(m.get('on') and m.get('snap'), m)
        finally:
            E.CONFIG['snap_mode'] = 'warn'
            E.SNAP['direct'] = {}
            leave()

    def test_the_other_node_side(self):
        be('acme2')
        try:
            v = E.snap_view(B)
            self.assertIsNone(v['self'])
            self.assertEqual(v['peer']['node'], 'acme1')
            self.assertFalse(E.snap_aside())
        finally:
            leave()


class Api(unittest.TestCase):
    def test_mode_and_set_aside(self):
        reset()
        tick(3)
        be('acme1')
        d = E.Daemon(A, serve=False)
        try:
            who = 'admin'
            v = E.cli_api(d, who, 'GET', '/api/snap', None)
            self.assertTrue(v['active'])
            self.assertEqual([n['name'] for n in v['nodes']][:1], ['acme1'])
            try:
                E.cli_api(d, who, 'POST', '/api/snap', {'action': 'mode', 'mode': 'nope'})
                self.fail('a wrong mode taken')
            except SystemExit:
                pass
            got = E.cli_api(d, who, 'POST', '/api/snap', {'action': 'mode', 'mode': 'step'})
            self.assertEqual(got['view']['mode'], 'step')
            self.assertEqual(E.CONFIG.get('snap_mode'), 'step')
            got = E.cli_api(d, who, 'POST', '/api/snap', {'action': 'mode', 'mode': 'warn'})
            self.assertEqual(E.CONFIG.get('snap_mode'), 'warn')
            try:
                E.cli_api(d, who, 'POST', '/api/snap', {'action': 'set_aside'})
                self.fail('not asked twice')
            except SystemExit:
                pass
        finally:
            leave()


CHILD = r"""
import os, sys, time
sys.path.insert(0, sys.argv[1])
os.environ.update(ACME_CONFIG=sys.argv[2], ACME_STATE=sys.argv[3], ACME_RUN=sys.argv[3],
                  ACME_LOGDIR=sys.argv[3], ACME_PLUGINS=sys.argv[3])
import acme
from acmelib import engine as E
db = E.open_db(dict(E.CONFIG, db_path=sys.argv[4]))
st = E.Storage(db)
n = 0
while True:
    n += 1
    with db.transaction():
        st.set_meta('crash:%06d' % n, 'x' * 300)
        st.set_meta('crash:last', str(n))
    with open(sys.argv[5] + '.t', 'w') as f:
        f.write(str(n))
    os.replace(sys.argv[5] + '.t', sys.argv[5])
"""


class CrashConsistent(unittest.TestCase):
    """What a snapshot of the machine without an agent is: the disk as it was at one moment,
    the process stopped mid-write. The copy must open whole and hold every write finished
    before that moment, with no half of one."""

    def test_sqlite_copy_taken_mid_write(self):
        import shutil
        import signal
        import sqlite3
        import subprocess
        d = tempfile.mkdtemp(prefix='acme-crash-', dir=TMP)
        state = os.path.join(d, 'state')
        os.makedirs(state)
        dbp = os.path.join(state, 'acme.db')
        done = os.path.join(d, 'done')
        conf = os.path.join(d, 'config.json')
        with open(conf, 'w') as f:
            f.write('{"node_name": "crash", "upgrade_check": 0}')
        p = subprocess.Popen([sys.executable, '-c', CHILD, ROOT, conf, d, dbp, done])
        try:
            for _ in range(10):
                deadline = time.time() + 30
                while time.time() < deadline:
                    try:
                        if int(open(done).read() or 0) > 50:
                            break
                    except (OSError, ValueError):
                        pass
                    time.sleep(0.05)
                os.kill(p.pid, signal.SIGSTOP)     # the moment of the snapshot
                try:
                    seen = int(open(done).read() or 0)
                except (OSError, ValueError):
                    seen = 0
                snap = os.path.join(d, 'snap')
                shutil.rmtree(snap, ignore_errors=True)
                shutil.copytree(state, snap)
                os.kill(p.pid, signal.SIGCONT)
                time.sleep(0.2)                   # more writes after it
                c = sqlite3.connect(os.path.join(snap, 'acme.db'))
                try:
                    self.assertEqual(c.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
                    last = int(c.execute("SELECT v FROM meta WHERE k = 'crash:last'").fetchone()[0])
                    rows = c.execute("SELECT COUNT(*) FROM meta WHERE k LIKE 'crash:0%'").fetchone()[0]
                finally:
                    c.close()
                self.assertGreaterEqual(last, seen, 'a write finished before the moment is lost')
                self.assertLessEqual(last, seen + 1)
                self.assertEqual(rows, last, 'half of a transaction in the copy')
        finally:
            p.kill()
            p.wait()


if __name__ == '__main__':
    unittest.main()
