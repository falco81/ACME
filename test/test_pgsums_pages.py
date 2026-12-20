#!/usr/bin/env python3
"""The data checksums switched on from the pages (1.0.198, as otp 1.0.371), and the PHP front.

    python3 test/test_pgsums_pages.py        (the last class as root, with PostgreSQL 16)

1.0.197 shipped the Data checksums card with a browser test that answered /api/dbsums itself, so
nobody saw that web/admin/index.php had no 'dbsums' in its lists: on a real server the PHP front
said "unknown endpoint" and the card stayed hidden.

* Front: every api('name') the admin pages call is in the PHP front's lists (a read as a read, a
  write as a write), and the real front - php -S over a copy of web/ - knows dbsums.
* Units: the steps the root helper reads out of the command's lines, the name of who asked kept
  for the events (its comma too) and a strange one refused.
* Real: one acme node on a PostgreSQL 16 of its own (initdb without checksums, its own port - the
  clusters on 5432/5433 are not touched), the root helper's part called as its path unit would,
  acme --pg-checksums on --yes run by it: asked through POST /api/dbsums, a second ask and an
  unknown node refused, the steps followed through GET /api/dbsums, PostgreSQL saying on at the
  end, the event naming who asked on the pages.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from test_ha import Node, wait_for, free_port  # noqa: E402
from test_external_db import PgServer, can_run, quietly, set_up_or_clean, PGBIN  # noqa: E402


def read(rel):
    with open(os.path.join(ROOT, rel), encoding='utf-8') as f:
        return f.read()


def php_lists():
    php = read('web/admin/index.php')
    reads = php[php.index('$reads = ['):php.index('$writes = [')]
    w0 = php.index('$writes = [')
    writes = php[w0:php.index('];', w0)]
    rk = set(re.findall(r"'([a-z0-9-]+)' => '/api/", reads))
    wk = set(re.findall(r"'([a-z0-9-]+)' => '/api/", writes))
    return php, rk, wk


class Front(unittest.TestCase):

    def test_every_call_of_the_admin_pages_is_let_through(self):
        php, rk, wk = php_lists()
        # handled before the lists, or relayed by the road of the certificate manager
        special = set(re.findall(r"\$what === '([a-z0-9-]+)'", php))
        relayed = re.search(r"preg_match\('#\^\(([a-z|]+)\)", php).group(1).split('|')
        missing = []
        for name in ('admin.js', 'core.js', 'cols.js', 'hload.js'):
            js = read('web/assets/' + name)
            for call, args in sorted(set(re.findall(r"\bapi\('([a-z0-9-]+)'(\s*,\s*[^)]+)?\)", js))):
                if call in special or call.split('-')[0] in relayed:
                    continue
                if (args and call not in wk | rk) or (not args and call not in rk):
                    missing.append('%s: %s (%s)' % (name, call, 'write' if args else 'read'))
        self.assertEqual(missing, [])
        self.assertIn('dbsums', rk)
        self.assertIn('dbsums', wk)

    def test_the_real_front_knows_dbsums(self):
        if not shutil.which('php'):
            self.skipTest('no php here')
        tmp = tempfile.mkdtemp(prefix='acme-front-')
        try:
            web = os.path.join(tmp, 'web')
            shutil.copytree(os.path.join(ROOT, 'web'), web)
            api_php = os.path.join(web, 'acme-api.php')
            with open(api_php, encoding='utf-8') as f:
                text = f.read()
            os.makedirs(os.path.join(tmp, 'run'))
            with open(api_php, 'w', encoding='utf-8') as f:
                f.write(text.replace('/run/acme/', os.path.join(tmp, 'run') + '/'))
            port = free_port()
            php = subprocess.Popen(['php', '-S', '127.0.0.1:%d' % port], cwd=web,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                def ask(what):
                    end = time.time() + 20
                    while True:
                        try:
                            r = urllib.request.urlopen(
                                'http://127.0.0.1:%d/admin/index.php?api=%s' % (port, what), timeout=10)
                            return r.status, r.read().decode('utf-8', 'replace')
                        except urllib.error.HTTPError as e:
                            return e.code, e.read().decode('utf-8', 'replace')
                        except OSError:
                            if time.time() > end:
                                raise
                            time.sleep(0.3)
                # no daemon behind it: a known road is relayed and fails there, an unknown one is
                # refused by the front itself
                code, body = ask('no-such-road')
                self.assertIn('unknown endpoint', body, (code, body))
                for what in ('dbsums', 'ha', 'dbtls', 'upgrade'):
                    code, body = ask(what)
                    self.assertNotIn('unknown endpoint', body, (what, code, body))
            finally:
                php.terminate()
                php.wait(10)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class Units(unittest.TestCase):

    def test_steps_from_the_lines(self):
        sys.path.insert(0, os.path.join(ROOT, 'deploy'))
        import acme_web as W                            # noqa: E402
        lines = {'n1: in maintenance': 'maint', '  PostgreSQL stopped (postgresql.service)': 'stopped',
                 '  every page written with its checksum (3 s)': 'written',
                 '  PostgreSQL started again': 'started',
                 '  the replication goes both ways again': 'repl',
                 '  the replication is not back yet - it catches up by itself': 'repl',
                 'n1: back in service': 'back'}
        for line, want in lines.items():
            got = [m for m, rx in W.PGSUMS_MARKS if re.search(rx, line)]
            self.assertEqual(got, [want], line)
        on = [m for m, rx in W.PGSUMS_MARKS if re.search(rx, 'the data checksums of n1 are on already')]
        self.assertEqual(on, [m for m, _ in W.PGSUMS_MARKS])
        self.assertEqual(re.sub(W.PGSUMS_BY_RE, '', 'tester (pages, on n1)'), 'tester (pages, on n1)')
        self.assertEqual(re.sub(W.PGSUMS_BY_RE, '', 'a;b`c$(d)'), 'abc(d)')
        self.assertIn((W.pgsums_part, 'the data checksums'), W._serve_parts())
        self.assertIn('PathExists=/var/lib/acme/web/pgsums.ask', read('deploy/acme-web.path'))

    def test_who_asked(self):
        code = ("import sys; sys.path.insert(0, %r); import acme; acme.CLI_STARTED_ROOT[0] = True; "
                "print(acme.cli_who())") % ROOT
        for asked, want in (('tester (pages, on n1)', 'tester (pages, on n1)'),
                            ('x; rm -rf /', 'command line'), ('', 'command line')):
            env = dict(os.environ, ACME_ASKED_BY=asked)
            env.pop('SUDO_USER', None)
            got = subprocess.run([sys.executable, '-c', code], env=env, capture_output=True,
                                 text=True, cwd=ROOT, timeout=120)
            self.assertEqual(got.stdout.strip().splitlines()[-1:], [want], got.stderr[-2000:])


FAKE_SYSTEMCTL = r'''#!/bin/sh
# systemctl as far as acme --pg-checksums asks it, for one PostgreSQL of a test's own
case "$1" in
  list-units) echo "postgresql-16.service loaded active running PostgreSQL" ;;
  is-active) exit 3 ;;
  stop) exec runuser -u postgres -- "%(bin)s/pg_ctl" -D "%(data)s" -w -m fast stop ;;
  start) exec runuser -u postgres -- "%(bin)s/pg_ctl" -D "%(data)s" -l "%(log)s" -w start ;;
  *) exit 0 ;;
esac
'''


@unittest.skipUnless(can_run(), 'needs root, PostgreSQL 16 (initdb), runuser and psql')
class Real(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        set_up_or_clean(cls, cls._set_up)

    @classmethod
    def _set_up(cls):
        cls.db = PgServer('sums')
        cls.db.sql("CREATE ROLE acme LOGIN PASSWORD 'Sums-Pw-4711'")
        cls.db.sql('CREATE DATABASE acme OWNER acme')
        assert cls.db.sql('SHOW data_checksums') == 'off'
        cls.n = Node('n1', db={'db_engine': 'postgres', 'db_host': '127.0.0.1',
                               'db_port': cls.db.port, 'db_name': 'acme', 'db_user': 'acme',
                               'db_password': 'Sums-Pw-4711'})
        os.makedirs(os.path.join(cls.n.tmp, 'state', 'web'), exist_ok=True)
        fake = os.path.join(cls.n.tmp, 'fakebin')
        os.makedirs(fake)
        with open(os.path.join(fake, 'systemctl'), 'w') as f:
            f.write(FAKE_SYSTEMCTL % {'bin': PGBIN, 'data': cls.db.data, 'log': cls.db.log})
        os.chmod(os.path.join(fake, 'systemctl'), 0o755)
        cls.cli = os.path.join(cls.n.tmp, 'acme-cli')
        with open(cls.cli, 'w') as f:
            f.write('#!/bin/sh\nPATH=%s:$PATH\nexport PATH\nexec %s %s "$@"\n' % (
                fake, sys.executable, os.path.join(ROOT, 'acme.py')))
        os.chmod(cls.cli, 0o755)
        cls.n.add_account()
        cls.n.add_account('reader', 'readonly')
        cls.n.start()
        cls.stop_helper = threading.Event()
        cls.helper = threading.Thread(target=cls.helper_loop, daemon=True)
        cls.helper.start()

    @classmethod
    def helper_env(cls):
        env = {k: v for k, v in cls.n.env.items() if k.startswith('ACME_') or k in ('PATH', 'HOME')}
        env.update(ACME_VIP_NO_SERVICES='1', ACME_PGSUMS_CLI=cls.cli,
                   ACME_PGSUMS_LOCK=os.path.join(cls.n.tmp, 'pgsums.lock'))
        return env

    @classmethod
    def helper_loop(cls):
        """acme-web.path: the helper's part run whenever pgsums.ask is there."""
        ask = os.path.join(cls.n.tmp, 'state', 'web', 'pgsums.ask')
        code = 'import sys; sys.path.insert(0, %r); import acme_web as W; W.pgsums_part()' % \
            os.path.join(ROOT, 'deploy')
        while not cls.stop_helper.wait(0.3):
            if os.path.exists(ask):
                subprocess.run([sys.executable, '-I', '-c', code], env=cls.helper_env(),
                               cwd=os.path.join(ROOT, 'deploy'), timeout=120)

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, 'stop_helper', None):
            cls.stop_helper.set()
        quietly(*[getattr(cls, x).cleanup for x in ('n', 'db') if getattr(cls, x, None)])

    def sums(self):
        return self.n.ok('GET', '/api/dbsums')

    def test_switched_on_from_the_pages(self):
        v = self.sums()
        me = v['checksums'][0]
        self.assertEqual((me['name'], me['on'], me['why_not']), ('n1', False, ''), v)
        self.assertFalse(v['cluster'])
        self.assertEqual(v['jobs'], {})
        # an unknown node, and a reader: refused
        st, got = self.n.call('POST', '/api/dbsums', {'action': 'on', 'node': 'nobody'})
        self.assertEqual(st, 409, got)
        self.assertIn('there is no node called nobody', json.dumps(got))
        st, _ = self.n.call('POST', '/api/dbsums', {'action': 'off'})
        self.assertEqual(st, 400)
        # asked
        got = self.n.ok('POST', '/api/dbsums', {'action': 'on', 'node': 'n1'})
        self.assertEqual(got['node'], 'n1')
        st, again = self.n.call('POST', '/api/dbsums', {'action': 'on', 'node': 'n1'})
        self.assertEqual(st, 409, again)
        self.assertIn('one node at a time', json.dumps(again))
        # followed: the daemon stops a moment with its PostgreSQL - an answer missed is no matter
        seen = set()

        def done():
            try:
                d = self.sums()
            except Exception:                           # noqa: BLE001
                return None
            j = (d.get('jobs') or {}).get('n1') or {}
            seen.add(j.get('state'))
            return d if j.get('state') in ('done', 'failed') else None
        d = wait_for(done, 240, 1, 'the checksums switched on')
        j = d['jobs']['n1']
        self.assertEqual(j['state'], 'done', json.dumps(j)[:3000] + self.n.out()[-3000:])
        self.assertEqual(j['marks'], ['maint', 'stopped', 'written', 'started', 'repl', 'back'])
        self.assertEqual(j['by'], 'tester (pages, on n1)')
        self.assertTrue(any('every page written with its checksum' in x for x in j['lines']), j)
        self.assertEqual(self.db.sql('SHOW data_checksums'), 'on')
        d = wait_for(lambda: (lambda x: x if x['checksums'][0].get('on') else None)(self.sums()),
                     30, 1, 'the card saying on')
        self.assertNotIn('why_not', d['checksums'][0])
        ev = json.dumps(self.n.ok('GET', '/api/events', args={'limit': 200}))
        self.assertIn('tester asked for the data checksums of n1 to be switched on', ev)
        self.assertIn('tester (pages, on n1) switched the data checksums of n1 on', ev)
        # back in service, and asked again: on already
        self.assertFalse(self.n.py('print(acme.maintenance_row(st).get("on"))').strip().endswith('True'))
        st, got = self.n.call('POST', '/api/dbsums', {'action': 'on', 'node': 'n1'})
        self.assertEqual(st, 409)
        self.assertIn('on already', json.dumps(got))


if __name__ == '__main__':
    unittest.main(verbosity=2)
