"""A replication that does not go (1.0.197), after OTP 1.0.370.

Without a cluster: the other node's subscription tried from the right side (a rebuild stopped on
"no pg_hba.conf entry for host <this node>"), the words that make a slot broken, why an upgrade
waits, pg_checksums found, the defaults, the events said once.

With a PostgreSQL of its own (initdb on a free port, never 5432/5433, only when PostgreSQL 16 is
installed): a logical slot read as the daemon reads it, then one record of its write-ahead log
zeroed after a clean shutdown - what the storage of a user's node did - and the slot found broken,
said once, and the data checksums read.
"""
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from acmelib import engine as E  # noqa: E402

PGBIN = '/usr/lib/postgresql/16/bin'
ENG = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'acmelib', 'engine')


class FakePg(types.ModuleType):
    err = None
    tried = []

    def connect(self, dsn):
        FakePg.tried.append(dsn)
        if FakePg.err:
            raise Exception(FakePg.err)
        return types.SimpleNamespace(close=lambda: None)


class Db:
    engine = 'postgres'

    def __init__(self):
        self.sql = []

    def run(self, s, a=()):
        self.sql.append(str(s))


class Subscribe(unittest.TestCase):
    HBA = ('FATAL: no pg_hba.conf entry for host "192.168.42.33", user "acme", database "acme", '
           'SSL encryption')

    def setUp(self):
        self.real = sys.modules.get('psycopg2')
        sys.modules['psycopg2'] = FakePg('psycopg2')
        FakePg.tried = []
        self.peer = E.ha_conninfo('192.168.42.33', 5432, 'acme', 'acme', 'pw-not-real')
        self.mine = E.ha_conninfo_self(5432, 'acme', 'acme', 'pw-not-real')

    def tearDown(self):
        FakePg.err = None
        if self.real is not None:
            sys.modules['psycopg2'] = self.real
        else:
            sys.modules.pop('psycopg2', None)

    def make(self, sub='acme_from_2', probe=True):
        db = Db()
        try:
            E.ha_subscribe(db, sub, self.peer, copy_data=False,
                           probe=self.mine if probe else None)
            return db, ''
        except ValueError as e:
            return db, str(e)

    def test_own_database_over_loopback(self):
        self.assertIn('host=127.0.0.1', self.mine)
        self.assertIn('port=5432', self.mine)

    def test_pg_hba_of_this_machine_to_itself_does_not_stop_the_rebuild(self):
        FakePg.err = self.HBA
        db, said = self.make()
        self.assertEqual(said, '')
        self.assertIn('host=127.0.0.1', FakePg.tried[0])
        self.assertTrue(any('CREATE SUBSCRIPTION acme_from_2' in s and '192.168.42.33' in s
                            for s in db.sql), db.sql)

    def test_wrong_password_still_refused_before_anything_is_sent(self):
        FakePg.err = 'FATAL: password authentication failed for user "acme"'
        db, said = self.make()
        self.assertIn('password authentication failed', said)
        self.assertNotIn('pw-not-real', said)
        self.assertFalse(any('CREATE SUBSCRIPTION' in s for s in db.sql))

    def test_database_not_there_refused(self):
        FakePg.err = 'FATAL: database "acme" does not exist'
        _db, said = self.make()
        self.assertIn('does not exist', said)

    def test_own_subscription_tried_from_here_as_before(self):
        FakePg.err = self.HBA
        _db, said = self.make('acme_from_1', probe=False)
        self.assertIn('pg_hba.conf', said)

    def test_rebuild_passes_the_probe(self):
        with open(os.path.join(ENG, '195_replicated_a_postgresql_on.py')) as f:
            src = f.read()
        self.assertTrue(re.search(r'ha_subscribe\(remote, mine_on_peer, .*?probe=ha_conninfo_self\(',
                                  src, re.S))


class Words(unittest.TestCase):
    USER_PUB = ('could not find record while sending logically-decoded data: invalid record length '
                'at 2/338B54F8: expected at least 24, got 0')

    def test_broken(self):
        for t in (self.USER_PUB, 'could not receive data from WAL stream: ERROR:  ' + self.USER_PUB,
                  'could not find record for logical decoding: invalid record length at 0/1BDD0F0: '
                  'expected at least 24, got 0',
                  'requested WAL segment 0000000100000002000000AB has already been removed',
                  'can no longer get changes from replication slot "acme_from_1"'):
            self.assertTrue(E.REPL_BROKEN_RE.search(t), t)

    def test_not_broken(self):
        for t in ('could not receive data from WAL stream: server closed the connection '
                  'unexpectedly',
                  'could not connect to the publisher: connection to server at "10.0.0.2", port '
                  '5432 failed: Connection refused',
                  'replication slot "acme_from_1" is active for PID 4242',
                  'duplicate key value violates unique constraint "meta_pkey"'):
            self.assertFalse(E.REPL_BROKEN_RE.search(t), t)

    def test_defaults(self):
        self.assertEqual(E.REPL_IDLE_GRACE_S, 180)
        self.assertEqual(E.REPL_PROBE_EVERY_S, 600)
        self.assertEqual(E.REPL_ERR_EVENT_EVERY_S, 1800)
        self.assertEqual(E.UPGRADE_STUCK_S, 120)
        self.assertEqual(E.REBUILD_ASK_S, 180)

    def test_command_line(self):
        with open(os.path.join(ENG, '465_colour_in_every_output.py')) as f:
            src = f.read()
        self.assertIn("'--pg-checksums'", src)
        self.assertIn("choices=('status', 'on')", src)


class Upgrade(unittest.TestCase):
    def setUp(self):
        self.saved = (E.ha_nodes, E.ha_repl_state, E.node_name, E.CONFIG.get('ha_mode'))
        E.CONFIG['ha_mode'] = 'replicated'
        E.node_name = lambda: 'acme1'

    def tearDown(self):
        E.ha_nodes, E.ha_repl_state, E.node_name, mode = self.saved
        E.CONFIG['ha_mode'] = mode

    def test_why(self):
        E.ha_nodes = lambda s: [{'name': 'acme1', 'me': True, 'alive': True},
                                {'name': 'acme2', 'alive': True}]
        E.ha_repl_state = lambda s: {'outgoing': [{'active': False, 'broken': {'why': 'x'}}]}
        w = E.upgrade_stuck_why(None, 'acme2')
        self.assertTrue('broken' in w and 'rebuild acme2' in w and 'stop the upgrade' in w, w)
        E.ha_repl_state = lambda s: {'outgoing': [{'active': False}]}
        self.assertIn('does not take what acme1 writes', E.upgrade_stuck_why(None, 'acme2'))
        E.ha_nodes = lambda s: [{'name': 'acme1', 'me': True, 'alive': True},
                                {'name': 'acme2', 'alive': False, 'age': 3700}]
        self.assertIn('has not been heard from', E.upgrade_stuck_why(None, 'acme2'))
        self.assertIn('waits for the other nodes', E.upgrade_stuck_why(None, 'acme1'))

    def test_pg_checksums_tool(self):
        real = E.pg_admin
        try:
            E.pg_admin = lambda sql, port=5432, db='postgres', secret=False: '160000'
            tool = E.pg_checksums_tool(5432)
            if os.path.exists(PGBIN + '/pg_checksums'):
                self.assertEqual(tool, PGBIN + '/pg_checksums')
            E.pg_admin = lambda sql, port=5432, db='postgres', secret=False: '990000'
            self.assertNotIn('/16/', E.pg_checksums_tool(5432))
        finally:
            E.pg_admin = real


# ---- a PostgreSQL of its own --------------------------------------------------------------------
def free_port():
    while True:
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            p = s.getsockname()[1]
        if p not in (5432, 5433, 8092, 8443):
            return p


class PgDb:
    """Enough of acme's database for the probe: `?` placeholders, rows as dicts."""
    engine = 'postgres'

    def __init__(self, port):
        import psycopg2
        self.c = psycopg2.connect(host='127.0.0.1', port=port, dbname='acme', user='postgres')
        self.c.autocommit = True

    def _q(self, sql, args):
        cur = self.c.cursor()
        if args:
            cur.execute(str(sql).replace('%', '%%').replace('?', '%s'), tuple(args))
        else:
            cur.execute(str(sql))
        return cur

    def rows(self, sql, args=()):
        cur = self._q(sql, args)
        if cur.description is None:
            return []
        names = [d[0] for d in cur.description]
        return [dict(zip(names, r)) for r in cur.fetchall()]

    def value(self, sql, args=()):
        cur = self._q(sql, args)
        r = cur.fetchone()
        return r[0] if r else None

    def run(self, sql, args=()):
        self._q(sql, args)

    def close(self):
        self.c.close()


class Store:
    def __init__(self, db):
        self.db = db
        self.events = []

    def add_event(self, kind, words, level='info', who=''):
        self.events.append((kind, words, level))


def as_pg(*cmd, **kw):
    return subprocess.run(['runuser', '-u', 'postgres', '--'] + list(cmd), capture_output=True,
                          text=True, **kw)


@unittest.skipUnless(os.path.exists(PGBIN + '/initdb') and os.geteuid() == 0
                     and shutil.which('runuser'), 'needs PostgreSQL 16 and root')
class RealSlot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix='acme-repl-')
        os.chmod(cls.dir, 0o755)
        cls.data = os.path.join(cls.dir, 'data')
        shutil.chown(cls.dir, 'postgres', 'postgres')
        r = as_pg(PGBIN + '/initdb', '-D', cls.data, '-A', 'trust', '-U', 'postgres',
                  '--data-checksums')
        assert r.returncode == 0, r.stderr
        cls.port = free_port()
        with open(os.path.join(cls.data, 'postgresql.conf'), 'a') as f:
            f.write("\nwal_level = logical\nport = %d\nlisten_addresses = '127.0.0.1'\n"
                    "unix_socket_directories = '%s'\nfsync = on\n" % (cls.port, cls.dir))
        cls.log = os.path.join(cls.dir, 'pg.log')
        cls.start()
        r = as_pg(PGBIN + '/createdb', '-h', '127.0.0.1', '-p', str(cls.port), 'acme')
        assert r.returncode == 0, r.stderr
        db = PgDb(cls.port)
        db.run('CREATE TABLE meta (k text PRIMARY KEY, v text)')
        db.run('CREATE TABLE events (id serial PRIMARY KEY, words text)')
        db.run('CREATE PUBLICATION acme_pub FOR ALL TABLES')
        db.run("SELECT pg_create_logical_replication_slot('acme_from_2', 'pgoutput')")
        db.close()

    @classmethod
    def start(cls):
        r = as_pg(PGBIN + '/pg_ctl', '-D', cls.data, '-l', cls.log, '-w', 'start')
        assert r.returncode == 0, r.stdout + r.stderr

    @classmethod
    def stop(cls):
        as_pg(PGBIN + '/pg_ctl', '-D', cls.data, '-m', 'fast', '-w', 'stop')

    @classmethod
    def tearDownClass(cls):
        cls.stop()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def setUp(self):
        self.saved = (E.ha_nodes, E.node_name, E.CONFIG.get('ha_mode'))
        E.CONFIG['ha_mode'] = 'replicated'
        E.node_name = lambda: 'acme2'
        E.ha_nodes = lambda s: [{'name': 'acme2', 'me': True, 'alive': True},
                                {'name': 'acme1', 'alive': True}]
        E.REPL_BROKEN.clear()
        E.REPL_IDLE.clear()
        E.REPL_PROBE.update(at={}, last=0.0)

    def tearDown(self):
        E.ha_nodes, E.node_name, mode = self.saved
        E.CONFIG['ha_mode'] = mode
        E.REPL_BROKEN.clear()

    def test_1_a_slot_read_well_is_not_broken(self):
        db = PgDb(self.port)
        try:
            for i in range(50):
                db.run('INSERT INTO events (words) VALUES (?)', ('row %d' % i,))
            st = Store(db)
            E.repl_slot_probe(st, force=True)
            self.assertEqual(E.REPL_BROKEN, {})
            self.assertEqual(st.events, [])
            sums = E.pg_checksums_state(st)
            self.assertTrue(sums['on'])
            self.assertEqual(sums['failures'], 0)
            # The slot was peeked, not moved on: what the other node has not taken is still there.
            self.assertEqual(int(db.value("SELECT count(*) FROM pg_logical_slot_peek_binary_changes("
                                          "'acme_from_2', NULL, NULL, 'proto_version', '1', "
                                          "'publication_names', 'acme_pub')") or 0) > 0, True)
        finally:
            db.close()

    def test_2_a_record_the_storage_lost_makes_it_broken(self):
        db = PgDb(self.port)
        slot = db.rows("SELECT restart_lsn::text AS r, confirmed_flush_lsn::text AS f FROM "
                       "pg_replication_slots WHERE slot_name = 'acme_from_2'")[0]
        for i in range(200):
            db.run('INSERT INTO meta (k, v) VALUES (?, ?)', ('k%d' % i, 'x' * 200))
        db.close()
        self.stop()
        ctl = as_pg(PGBIN + '/pg_controldata', self.data).stdout
        ckpt = re.search(r'Latest checkpoint location:\s+(\S+)', ctl).group(1)

        def lsn(s):
            hi, lo = s.split('/')
            return (int(hi, 16) << 32) | int(lo, 16)
        wal = os.path.join(self.data, 'pg_wal')
        dump = as_pg(PGBIN + '/pg_waldump', '-p', wal, '-s', slot['f'], '-e', ckpt).stdout
        target = None
        for line in dump.splitlines():
            m = re.search(r'lsn: (\S+), prev', line)
            t = re.search(r'len \(rec/tot\):\s+\d+/\s*(\d+)', line)
            if m and t and 'Heap' in line and lsn(m.group(1)) > lsn(slot['f']):
                at = lsn(m.group(1))
                if 40 < (at % 8192) and (at % 8192) + int(t.group(1)) < 8192:
                    target = at
                    break
        self.assertIsNotNone(target, dump[-400:])
        segsz = 16 << 20
        seg = target // segsz
        fname = '%s/%08X%08X%08X' % (wal, 1, seg // 256, seg % 256)
        with open(fname, 'r+b') as f:
            f.seek(target % segsz)
            f.write(b'\0' * 24)
        self.start()
        db = PgDb(self.port)
        try:
            st = Store(db)
            E.repl_slot_probe(st, force=True)
            self.assertIn('acme_from_2', E.REPL_BROKEN, 'not found broken')
            b = E.REPL_BROKEN['acme_from_2']
            self.assertTrue(E.REPL_BROKEN_RE.search(b['why']), b['why'])
            self.assertEqual((b['publisher'], b['subscriber']), ('acme2', 'acme1'))
            said = [e for e in st.events if 'is broken' in e[1]]
            self.assertEqual(len(said), 1, st.events)
            self.assertEqual(said[0][2], 'bad')
            self.assertIn('acme --ha-resync --yes', said[0][1])
            # Looked at again: still broken, said once.
            E.repl_slot_probe(st, force=True)
            self.assertEqual(len([e for e in st.events if 'is broken' in e[1]]), 1)
            # The state the pages and the alert read.
            known = E.repl_broken_known(st, far=False)
            self.assertIn('acme_from_2', known)
            # The slot made afresh (a rebuild): well again, said once.
            db.run("SELECT pg_drop_replication_slot('acme_from_2')")
            E.repl_slot_probe(st, force=True)
            self.assertEqual(E.REPL_BROKEN, {})
            self.assertEqual(len([e for e in st.events if 'goes again' in e[1]]), 1, st.events)
        finally:
            db.close()


if __name__ == '__main__':
    unittest.main(verbosity=1)
