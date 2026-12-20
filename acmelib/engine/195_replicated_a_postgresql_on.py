# -*- coding: utf-8 -*-
from __future__ import annotations
# ---------------------------------------------------------------------------
# Replicated: a PostgreSQL on each node, each replicating to the other (1.0.14)
# ---------------------------------------------------------------------------
# Each node opens only its own PostgreSQL, on this machine, and goes on alone
# when the other is gone. The two replicate both ways with PostgreSQL's own
# logical replication: a publication of every table on each (inserts, updates
# and deletes - never TRUNCATE, so that a node being rebuilt cannot empty the
# other), and on each a subscription to the other with `origin = none`, so
# that what came from the other is not sent back to it. PostgreSQL 16 or
# later on both.
#
# Rows made on both at once never collide: the numbering of every table of
# SCHEMA - a module's appended ones too - goes up in twos, odd on node 1 and
# even on node 2 (ha_sequences, and ha_sequences_check every hour and at each
# start, which also puts a table new since in step). A row both nodes made
# under the same name (UNIQUE) is settled the same way on both by a trigger
# (Db._pg_same_rows); the publication is FOR ALL TABLES, and each node's
# subscription is refreshed when the other has a table it does not take yet.
#
# A node that was away comes back by itself: what it missed waited in its
# replication slot on the other (up to max_slot_wal_keep_size). A node that
# was lost - or reinstalled - is rebuilt from the living one: its tables
# emptied, every row copied over by the subscription, and the other node's
# subscription to it made afresh.

HA_PUB = 'acme_pub'
# Before 1.0.37 the program was called opt, and its replication objects so:
# a publication and subscriptions are renamed at the upgrade, a slot keeps
# its name until it is next made (a rebuild) - so both are looked for.
HA_PUB_OLD = 'opt_pub'
HA_SLOT_KEEP = '16GB'


def ha_sub_name(slot):
    """The subscription that brings node `slot`'s rows in (and its slot on
    node `slot`)."""
    return 'acme_from_%d' % int(slot)


def ha_sub_names(slot):
    return ['acme_from_%d' % int(slot), 'opt_from_%d' % int(slot)]


def ha_sub_here(db, slot):
    """The subscription for node `slot` as it is called in `db`."""
    for name in ha_sub_names(slot):
        if db.value(SUB_HERE_SQL, (name,)):
            return name
    return ha_sub_name(slot)


def pg_admin(sql, port=5432, db='postgres', secret=False):
    """A statement as the postgres account on this machine (root only). As
    pg_local_admin: the SQL on standard input, a `secret` one unlogged."""
    for runner in (['runuser', '-u', 'postgres', '--'], ['sudo', '-u', 'postgres']):
        if shutil.which(runner[0]):
            got = subprocess.run(runner + ['psql', '-XAtq', '-p', str(int(port)), '-d', db,
                                           '-v', 'ON_ERROR_STOP=1', '-f', '-'],
                                 capture_output=True, text=True, timeout=120,
                                 input=pg_script(sql, secret))
            if got.returncode == 0:
                return got.stdout.strip()
            raise ValueError(scrub_secret((got.stderr or got.stdout).strip()[:400])
                             or 'psql failed')
    raise ValueError('neither runuser nor sudo is on this machine')


def pg_local_running(port=5432):
    if db_agent_here():
        return db_agent_running()       # on a server of its own (1.0.113)
    try:
        return pg_admin('SELECT 1', port) == '1'
    except Exception:                                   # noqa: BLE001
        return False


def pg_install_local(major, say):
    """PostgreSQL `major` on this machine, installed, initialised and running."""
    if db_agent_here():
        # The agent first (1.0.113): away, it was said that PostgreSQL was not installed.
        try:
            db_agent_call('status', timeout=20)
        except ValueError as e:
            raise ValueError('%s - start it on the database server %s (systemctl start '
                             'acme-db-agent), then run this again' % (e, db_agent_db_host()))
        raise ValueError('PostgreSQL does not answer on the database server %s (its agent does): '
                         'install it there (install.sh --db-server postgres) and start it'
                         % db_agent_db_host())
    if shutil.which('dnf'):
        say('installing PostgreSQL %s (dnf)' % major)
        subprocess.run(['dnf', '-y', 'module', 'reset', 'postgresql'], capture_output=True)
        subprocess.run(['dnf', '-y', 'module', 'enable', 'postgresql:%s' % major],
                       capture_output=True)
        got = subprocess.run(['dnf', '-y', 'install', 'postgresql-server', 'postgresql',
                              'postgresql-contrib'], capture_output=True, text=True)
        if got.returncode != 0:
            raise ValueError('dnf could not install PostgreSQL %s: %s'
                             % (major, (got.stderr or got.stdout).strip()[-300:]))
        if not Path('/var/lib/pgsql/data/PG_VERSION').exists():
            subprocess.run(['postgresql-setup', '--initdb'], capture_output=True)
        subprocess.run(['systemctl', 'enable', '--now', 'postgresql'], capture_output=True)
    elif shutil.which('apt-get'):
        say('installing PostgreSQL %s (apt)' % major)
        got = subprocess.run(['apt-get', 'install', '-y', 'postgresql-%s' % major,
                              'postgresql-client-%s' % major], capture_output=True, text=True)
        if got.returncode != 0:
            got = subprocess.run(['apt-get', 'install', '-y', 'postgresql'],
                                 capture_output=True, text=True)
        if got.returncode != 0:
            raise ValueError('apt could not install PostgreSQL: %s'
                             % (got.stderr or got.stdout).strip()[-300:])
    else:
        raise ValueError('install PostgreSQL %s on this machine first' % major)
    for _ in range(30):
        if pg_local_running():
            return
        time.sleep(1)
    raise ValueError('PostgreSQL was installed but does not answer')


def pg_restart_local(port=5432):
    if db_agent_here():
        db_agent_restart()              # through the agent of its server (1.0.113)
        return
    unit = tune_restart_unit()
    if unit:
        subprocess.run(['systemctl', 'restart', unit], capture_output=True)
    elif shutil.which('pg_lsclusters'):
        for line in subprocess.run(['pg_lsclusters', '-h'], capture_output=True,
                                   text=True).stdout.splitlines():
            f = line.split()
            if len(f) >= 3 and f[2] == str(port):
                subprocess.run(['pg_ctlcluster', f[0], f[1], 'restart'], capture_output=True)
    else:
        raise ValueError('PostgreSQL could not be restarted: no service of it was found')
    for _ in range(60):
        if pg_local_running(port):
            return
        time.sleep(1)
    raise ValueError('PostgreSQL did not come back after its restart')


def pg_prepare_local(port, peer, name, user, password, say):
    """PostgreSQL on this machine ready to replicate with `peer`: logical
    WAL, listening on the network, the peer let in, the account able to
    replicate and to subscribe, the database there. True when it has to be
    restarted for it."""
    if db_agent_here():
        # The same on a server of its own, by its agent (1.0.113).
        return db_agent_prepare(peer, name, user, password, say)
    major = int(pg_admin('SHOW server_version_num', port)) // 10000
    if major < 16:
        raise ValueError('PostgreSQL %d is here; replicating both ways needs 16 or later '
                         '(dnf module enable postgresql:16, then upgrade it)' % major)
    restart = False
    for key, want in (('wal_level', 'logical'), ('listen_addresses', '*'),
                      ('max_slot_wal_keep_size', HA_SLOT_KEEP)):
        now = pg_admin('SHOW %s' % key, port)
        if key == 'max_slot_wal_keep_size' and now not in ('-1',) and now.upper() == want:
            continue
        if now != want:
            pg_admin("ALTER SYSTEM SET %s = '%s'" % (key, want), port)
            say('%s = %s (was %s)' % (key, want, now))
            if key != 'max_slot_wal_keep_size':
                restart = True
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,62}', user) or \
            not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,62}', name):
        raise ValueError('the database and its account are letters, digits and _')
    lit = "'%s'" % str(password).replace("'", "''")
    if pg_admin("SELECT 1 FROM pg_roles WHERE rolname = '%s'" % user, port) != '1':
        pg_admin('CREATE ROLE %s LOGIN PASSWORD %s' % (user, lit), port, secret=True)
        say('the account %s was made' % user)
    else:
        pg_admin('ALTER ROLE %s LOGIN PASSWORD %s' % (user, lit), port, secret=True)
    pg_admin('ALTER ROLE %s REPLICATION' % user, port)
    pg_admin('GRANT pg_create_subscription TO %s' % user, port)
    if pg_admin("SELECT 1 FROM pg_database WHERE datname = '%s'" % name, port) != '1':
        # UTF-8 whatever the cluster was made with: one made under LANG=C is
        # SQL_ASCII, and every name with an accent would come back unreadable.
        pg_admin("CREATE DATABASE %s OWNER %s ENCODING 'UTF8' TEMPLATE template0 "
                 "LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8'" % (name, user), port)
        say('the database %s was made' % name)
    pg_admin('GRANT CREATE ON DATABASE %s TO %s' % (name, user), port)
    hba = pg_admin('SHOW hba_file', port)
    text = Path(hba).read_text()
    added = []
    # This node's own address too: before the other node is told to take this
    # one's rows, its subscription's connection - to this address - is tried
    # from here, and without a line of its own PostgreSQL turned this machine
    # away from itself ("no pg_hba.conf entry for host <own address>").
    own = []
    for a in (CONFIG.get('ha_address'), node_address()):
        try:
            if a:
                own.append(str(plain_ip(str(a).split('/')[0], 'address')))
        except ValueError:
            pass
    for who in sorted(set(([peer] if peer else []) + ['127.0.0.1'] + own)):
        line = 'host    %s    %s    %s    scram-sha-256' % (name, user, peer_net(who))
        # Taken over TLS only already (1.0.104): no plain line put back in front.
        if line not in text and ('hostssl' + line[4:]) not in text:
            added.append(line)
    if added:
        # In front of whatever is there: pg_hba.conf is read top down, and a
        # "reject" or an "ident" line further up would win otherwise.
        Path(hba).write_text('# acme high availability (%s)\n%s\n%s'
                             % (datetime.now().strftime('%Y-%m-%d'), '\n'.join(added), text))
        say('%s: %s' % (hba, '; '.join(added)))
    pg_admin('SELECT pg_reload_conf()', port)
    return restart, major


def pg_publication(port, name):
    if db_agent_here():
        db_agent_publication(name)      # FOR ALL TABLES needs a superuser: the agent's (1.0.113)
        return
    if pg_admin("SELECT 1 FROM pg_publication WHERE pubname = '%s'" % HA_PUB_OLD, port, name) == '1':
        pg_admin('ALTER PUBLICATION %s RENAME TO %s' % (HA_PUB_OLD, HA_PUB), port, name)
    if pg_admin("SELECT 1 FROM pg_publication WHERE pubname = '%s'" % HA_PUB, port, name) != '1':
        pg_admin("CREATE PUBLICATION %s FOR ALL TABLES WITH (publish = 'insert, update, delete')"
                 % HA_PUB, port, name)


def ha_conninfo(host, port, name, user, password):
    def q(v):
        return "'%s'" % str(v).replace('\\', '\\\\').replace("'", "\\'")
    tls = ''
    mode, ca = ha_link_tls()
    if mode:
        # The other node's link encrypted as the database's own is (1.0.33),
        # or as its own setting says (1.0.104).
        tls = ' sslmode=%s' % q(mode)
        if ca:
            tls += ' sslrootcert=%s' % q(ca)
    return 'host=%s port=%d dbname=%s user=%s password=%s connect_timeout=10%s' % (
        q(host), int(port), q(name), q(user), q(password), tls)


def ha_conninfo_self(port, name, user, password):
    """This node's own database over 127.0.0.1 (1.0.197): what the other node's subscription to it
    is tried with from here - the account's password and the database, not the way to it. The
    other node's address was tried from this node itself, which pg_hba.conf rightly refuses, and
    the rebuild ended half done."""
    def q(v):
        return "'%s'" % str(v).replace('\\', '\\\\').replace("'", "\\'")
    return 'host=127.0.0.1 port=%d dbname=%s user=%s password=%s sslmode=prefer' % (
        int(port), q(name), q(user), q(password))


def ha_drop_sub(db, sub):
    """A subscription taken away without asking the other side for its slot
    (which may be gone with a lost node) - under its name now or before."""
    # By its start: sub[:9] was compared with the 10 letters of
    # 'acme_from_', so a subscription still under its old name (opt_from_N)
    # was never taken away with the new one.
    names = ha_sub_names(sub.rsplit('_', 1)[1]) if sub.startswith(('acme_from_', 'opt_from_')) \
        else [sub]
    for one in names:
        if db.value(SUB_HERE_SQL, (one,)):
            db.run('ALTER SUBSCRIPTION %s DISABLE' % one)
            db.run('ALTER SUBSCRIPTION %s SET (slot_name = NONE)' % one)
            db.run('DROP SUBSCRIPTION %s' % one)


def ha_drop_slot(db, slot_name):
    if slot_name.startswith(('acme_from_', 'opt_from_')):
        gone = False
        for one in ha_sub_names(slot_name.rsplit('_', 1)[1]):
            gone = _ha_drop_slot(db, one) or gone
        return gone
    return _ha_drop_slot(db, slot_name)


def _ha_drop_slot(db, slot_name):
    # This database's only (1.0.170): the catalog is the server's, and a slot
    # of the same name may be another database's - in use by it.
    got = db.row('SELECT active, active_pid FROM pg_replication_slots WHERE slot_name = ? '
                 'AND database = current_database()', (slot_name,))
    if not got:
        return False
    if got.get('active') and got.get('active_pid'):
        db.value('SELECT pg_terminate_backend(?)', (int(got['active_pid']),))
        time.sleep(1)
    db.value('SELECT pg_drop_replication_slot(?)', (slot_name,))
    return True


def ha_sequences(db, slot):
    """Every table numbered in twos: odd on node 1, even on node 2."""
    slot = int(slot)
    for table in TABLES:
        if table in ('meta', 'settings'):
            continue                    # keyed by name, not numbered
        seq = db.value("SELECT pg_get_serial_sequence(?, 'id')", (table,))
        if not seq:
            continue
        top = int(db.value('SELECT COALESCE(MAX(id), 0) FROM %s' % table) or 0)
        start = top + 1
        while start % 2 != slot % 2:
            start += 1
        db.run('ALTER SEQUENCE %s INCREMENT BY 2' % seq)
        # The next nextval() is `start`.
        db.value('SELECT setval(?, ?, false)', (seq, start))


def ha_sequences_check(db, slot):
    """Every hour, and once at start (1.0.59): a table whose next number is
    not above every row in it - rows put back on the other node, a database
    restored from an older snapshot - would hand out a number the other
    node already has, and replication stops on it. Moved past them, on this
    node's side of odd and even."""
    fixed = []
    for table in TABLES:
        if table in ('meta', 'settings'):
            continue
        seq = db.value("SELECT pg_get_serial_sequence(?, 'id')", (table,))
        if not seq:
            continue
        st = db.row('SELECT last_value, is_called FROM %s' % seq)
        inc = int(db.value('SELECT increment_by FROM pg_sequences WHERE '
                           "schemaname || '.' || sequencename = ? OR sequencename = ?",
                           (seq, seq.split('.')[-1])) or 1)
        nxt = int(st['last_value']) + (inc if st['is_called'] else 0)
        top = int(db.value('SELECT COALESCE(MAX(id), 0) FROM %s' % table) or 0)
        if nxt > top and inc == 2 and nxt % 2 == int(slot) % 2:
            continue
        if inc == 2 and nxt % 2 == int(slot) % 2:
            # (1.0.61) Only behind the other node's rows - the usual thing where one
            # node takes more of the traffic, and harmless: moved past them
            # quietly, so no number of its own can ever meet a row put back.
            start = top + 1 + ((int(slot) - top - 1) % 2)
            db.value('SELECT setval(?, ?, false)', (seq, start))
            continue
        start = top + 1
        while start % 2 != int(slot) % 2:
            start += 1
        db.run('ALTER SEQUENCE %s INCREMENT BY 2' % seq)
        db.value('SELECT setval(?, ?, false)', (seq, max(start, nxt if nxt % 2 == int(slot) % 2
                                                      else start)))
        fixed.append(table)
    if fixed:
        log('the numbering of %s was behind the rows in it, or on the other node\'s side: '
            'moved on' % ', '.join(fixed), 'warn')
    return fixed


def ha_wait_copied(db, sub, say, seconds=3600):
    t0 = time.time()
    while time.time() - t0 < seconds:
        left = db.rows("SELECT c.relname AS t, r.srsubstate AS s FROM pg_subscription_rel r "
                       "JOIN pg_subscription s ON s.oid = r.srsubid "
                       "JOIN pg_class c ON c.oid = r.srrelid WHERE s.subname = ? "
                       "AND s.subdbid = (SELECT oid FROM pg_database WHERE datname = "
                       "current_database()) AND r.srsubstate <> 'r'", (sub,))
        # this database's subscription (1.0.52), not another one's of the same name
        if not left and db.value('SELECT COUNT(*) FROM pg_subscription_rel r JOIN '
                                 'pg_subscription s ON s.oid = r.srsubid WHERE s.subname = ? '
                                 'AND s.subdbid = (SELECT oid FROM pg_database WHERE datname = '
                                 'current_database())', (sub,)):
            return True
        say('copying: %s still to come' % ', '.join(sorted(x['t'] for x in left)[:6]))
        time.sleep(2)
    raise ValueError('the copy from the other node did not finish in %d s' % seconds)


def ha_subscribe_trouble(e, whose, src=''):
    """Why a subscription's connection was refused, with what to do (1.0.210)."""
    t = scrub_secret(str(e).split('\n')[0][:300])
    m = re.search(r'no pg_hba\.conf entry for host "([^"]+)"', str(e))
    if m:
        t += (' - pg_hba.conf of %s has no line for %s: run the join again (acme --ha-join '
              'FILE as root - it adds the line and starts the copy afresh), or add  host %s %s '
              '%s/%d scram-sha-256  there and reload PostgreSQL' % (
                  whose, m.group(1), CONFIG.get('db_name') or 'acme', CONFIG.get('db_user')
                  or 'acme', m.group(1), 128 if ':' in m.group(1) else 32))
    elif 'connection refused' in t.lower():
        t += (' - PostgreSQL of %s does not listen on that address (listen_addresses: '
              'acme --ha-join / --ha-setup set it to *, then restart PostgreSQL)' % whose)
    elif any(w in t.lower() for w in ('no route to host', 'timeout', 'timed out',
                                      'network is unreachable')):
        here = fw_here_words(src) if src else ''
        t += (' - a firewall drops or rejects it: %s, or one in between%s' % (
            'the one on %s' % whose, (' (%s)' % here) if here else ''))
    return t


def ha_subscribe(db, sub, conninfo, copy_data, whose='the other node', src='', probe=None):
    """A subscription made on `db`. The statement carries the password of
    the account in its conninfo, so it is kept out of PostgreSQL's log for
    the session, and out of any error that comes back. `probe` (1.0.197): the
    connection tried first when the subscription is the other node's - made
    there, it connects from there, never from here."""
    # Tried from here first (1.0.44): the SETs below need a superuser, which
    # the acme account is not, so a CREATE SUBSCRIPTION that fails - the
    # other node unreachable, a wrong password - would be written to
    # PostgreSQL's log with the password in it. What fails here is never
    # sent.
    try:
        import psycopg2
        c = psycopg2.connect((probe or conninfo) + ' connect_timeout=10')
        c.close()
    except ImportError:
        pass
    except Exception as e:                              # noqa: BLE001
        # This node's own database tried for the other node's subscription (1.0.197): only the
        # account's password and the database count - how this machine reaches itself does not
        # say how the other one will; the CREATE below says that, as before.
        if not probe or re.search(r'password authentication failed|does not exist|'
                                  r'role .* is not permitted', str(e), re.I):
            raise ValueError('the database of %s cannot be reached from here, so the '
                             'subscription %s was not made: %s'
                             % ('this node' if probe else whose, sub,
                                ha_subscribe_trouble(e, 'this node' if probe else whose)))
    for quiet in ("SET log_statement = 'none'", "SET log_min_error_statement = 'panic'"):
        try:
            db.run(quiet)
        except Exception:                               # noqa: BLE001
            pass                                        # not a superuser: logged as usual
    try:
        db.run(RawSql("CREATE SUBSCRIPTION %s CONNECTION '%s' PUBLICATION %s WITH (copy_data = %s, "
                      "origin = none)" % (sub, conninfo.replace("'", "''"), HA_PUB,
                                          'true' if copy_data else 'false')))
    except Exception as e:                              # noqa: BLE001
        raise ValueError('the subscription %s could not be made: %s'
                         % (sub, ha_subscribe_trouble(e, whose, src)))
    finally:
        for back in ('RESET log_statement', 'RESET log_min_error_statement'):
            try:
                db.run(back)
            except Exception:                           # noqa: BLE001
                pass


HA_REBUILD_FAILED_WHY = ('a rebuild from the other node failed half way - its tables are '
                         'not whole: rebuild it again (Settings → High availability)')


def ha_rebuild(local, remote, *args):
    """Never two at once (1.0.59): both nodes rebuilding from each other
    emptied both. The same lock is taken in both databases - the other
    node's rebuild holds it in its own and in this one."""
    held = []
    try:
        for db in (local, remote):
            if not db.value('SELECT pg_try_advisory_lock(?)', (HA_REBUILD_LOCK,)):
                raise ValueError('a rebuild is running already (on this node or the other one)')
            held.append(db)
        # Never from a node whose own rebuild failed half way (1.0.52): its tables are part
        # empty - copied here, both nodes had lost their rows.
        try:
            rows = [r for r in remote.rows("SELECT k, v FROM meta WHERE k LIKE 'maint:%'")
                    if r['k'] != 'maint:' + node_name()]
        except Exception:                               # noqa: BLE001
            rows = []
        for r in rows:
            try:
                m = json.loads(r['v'] or '{}')
            except ValueError:
                continue
            if isinstance(m, dict) and m.get('on') and str(m.get('why') or '') == HA_REBUILD_FAILED_WHY:
                raise ValueError('the other node\'s own rebuild failed half way - its tables are '
                                 'not whole: it is rebuilt from this node first, never this one '
                                 'from it')
        got = _ha_rebuild(local, remote, *args)
        # A new chain of the heartbeats (1.0.185): what the copy holds of this node is not
        # judged against what the other saw of it before.
        try:
            snap_new_chain(snap_store_of(local))
        except Exception as e:                          # noqa: BLE001
            log('the chain of the heartbeats could not be begun afresh: %s' % e, 'warn')
        return got
    finally:
        for db in held:
            try:
                db.value('SELECT pg_advisory_unlock(?)', (HA_REBUILD_LOCK,))
            except Exception:                           # noqa: BLE001
                pass


def _ha_rebuild(local, remote, my_slot, peer_slot, my_host, my_port, peer_host, peer_port,
                name, user, password, say):
    """This node rebuilt from the other: both subscriptions made afresh, this
    node's tables emptied and every row copied over. What this node held is
    replaced by what the other holds."""
    mine_on_peer = ha_sub_name(my_slot)       # on the peer: brings my rows to it
    theirs_here = ha_sub_name(peer_slot)      # here: brings the peer's rows to me
    say('the other node stops taking rows from this one')
    ha_drop_sub(remote, mine_on_peer)
    ha_drop_slot(local, mine_on_peer)
    say('this node stops taking rows from the other')
    ha_drop_sub(local, theirs_here)
    ha_drop_slot(remote, theirs_here)
    say('this node\'s tables emptied')
    local.make_tables()
    # Nothing written here while the rows come over (1.0.44): the heartbeat
    # and the job's own progress wrote rows the copy then met again, and it
    # stopped on a duplicate key for good.
    HA_REBUILDER[0] = threading.get_ident()    # before the flag (1.0.59)
    HA_REBUILDING.set()
    done = False
    try:
        local.run('TRUNCATE %s RESTART IDENTITY' % ', '.join(TABLES))
        say('every row copied from the other node')
        ha_subscribe(local, theirs_here, ha_conninfo(peer_host, peer_port, name, user, password),
                     copy_data=True)
        ha_wait_copied(local, theirs_here, say)
        ha_sequences(local, my_slot)
        # The other node's subscription - and with it the point it starts
        # from - made before this node writes anything again (1.0.57): what
        # was written in between never went over.
        say('the other node takes this one\'s rows from now on')
        ha_subscribe(remote, mine_on_peer, ha_conninfo(my_host, my_port, name, user, password),
                     copy_data=False, whose='this node (%s, as the other node reaches it)'
                     % my_host, src=peer_host,
                     probe=ha_conninfo_self(my_port, name, user, password))
        done = True
    finally:
        # Odd or even again whatever happened (1.0.57): RESTART IDENTITY
        # left them at 1 with the other node's numbering.
        try:
            ha_sequences(local, my_slot)
        except Exception as e:                          # noqa: BLE001
            log('the numbering could not be set again: %s' % e, 'warn')
        HA_REBUILDER[0] = None
        HA_REBUILDING.clear()
        # Failed after its tables were emptied (1.0.94): the node stays out of
        # service, not back answering with empty tables and nothing
        # replicating - until a rebuild goes through.
        store = HA_STORE.get('store')
        if store is None:
            # On the command line (--ha-resync, --ha-join: 1.0.48) there is no daemon's store -
            # the mark was never written, and acme started again on emptied tables.
            try:
                store = Storage(local)
            except Exception:                           # noqa: BLE001
                store = None
        if store is not None:
            try:
                row = maintenance_row(store)
                if not done:
                    maintenance_set(store, True, HA_REBUILD_FAILED_WHY, 'the rebuild')
                elif row.get('on') and row.get('why') == HA_REBUILD_FAILED_WHY:
                    maintenance_set(store, False, '', 'the rebuild')
            except Exception as e:                      # noqa: BLE001
                log('maintenance after the rebuild could not be written: %s' % e, 'error')
    rows = sum(int(local.value('SELECT COUNT(*) FROM %s' % t) or 0) for t in TABLES)
    return {'rows': rows}


def ha_repl_state(store):
    """Both directions, as this node's PostgreSQL sees them."""
    db = store.db
    out = {'mode': CONFIG.get('ha_mode') or '', 'slot': CONFIG.get('ha_slot') or 0,
           'peer': CONFIG.get('ha_peer') or '', 'incoming': [], 'outgoing': []}
    if out['mode'] != 'replicated' or db.engine != 'postgres':
        return out
    try:
        for r in db.rows(
                'SELECT s.subname AS name, s.subenabled AS enabled, st.pid AS pid, '
                'EXTRACT(EPOCH FROM st.last_msg_receipt_time) AS last_msg, '
                'EXTRACT(EPOCH FROM st.latest_end_time) AS latest_end, '
                'COALESCE(ss.apply_error_count, 0) AS apply_errors, '
                'COALESCE(ss.sync_error_count, 0) AS sync_errors '
                'FROM pg_subscription s LEFT JOIN pg_stat_subscription st '
                'ON st.subid = s.oid AND st.relid IS NULL '
                'LEFT JOIN pg_stat_subscription_stats ss ON ss.subid = s.oid '
                # Only this database's (1.0.57): the catalog is the server's.
                'WHERE s.subdbid = (SELECT oid FROM pg_database WHERE datname = '
                'current_database())'):
            r['running'] = bool(r.get('pid'))
            out['incoming'].append(r)
        for r in db.rows(
                "SELECT slot_name AS name, active, wal_status, "
                "pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn) AS behind "
                "FROM pg_replication_slots WHERE slot_name LIKE 'acme!_from!_%' ESCAPE '!' "
                "AND database = current_database()"):
            r['behind'] = int(float(r.get('behind') or 0))
            out['outgoing'].append(r)
    except Exception as e:                              # noqa: BLE001
        out['trouble'] = str(e).split('\n')[0][:300]
    healthy = bool(out['incoming']) and all(x['enabled'] and x['running'] for x in
                                            out['incoming']) and bool(out['outgoing']) and \
        all(x['wal_status'] not in ('lost',) for x in out['outgoing']) and \
        all(x.get('active') for x in out['outgoing'])
    # ...and the other node taking our changes (1.0.79): its subscription stopped, the slot here
    # inactive and gigabytes behind, said "healthy" until the slot was lost - days later
    # What does not go said in words, how long a slot has not been taken, and a slot PostgreSQL
    # itself cannot read from said broken (1.0.197): a subscription that met a hole in the other
    # node's log ended at once and was tried again every 5 s - for a day, said by nothing.
    stalled = []
    try:
        out['peer_name'] = next((n['name'] for n in ha_nodes(store) if not n.get('me')), '') \
            or out['peer']
    except Exception:                                   # noqa: BLE001
        out['peer_name'] = out['peer']
    peer = out['peer_name'] or 'the other node'
    try:
        now_m = time.monotonic()
        broken = repl_broken_known(store)
        for x in out['outgoing']:
            nm = x.get('name') or ''
            if x.get('active'):
                REPL_IDLE.pop(nm, None)
            elif not out.get('trouble'):
                REPL_IDLE.setdefault(nm, now_m)
            x['idle_s'] = int(now_m - REPL_IDLE[nm]) if nm in REPL_IDLE else 0
            if broken.get(nm):
                x['broken'] = broken[nm]
                stalled.append({'dir': 'out', 'name': nm, 'broken': True,
                                'words': 'what this node writes cannot be read for %s: %s'
                                         % (peer, broken[nm].get('why') or '')})
            elif not x.get('active') and x['idle_s'] >= REPL_IDLE_GRACE_S:
                stalled.append({'dir': 'out', 'name': nm,
                                'words': '%s has not taken what this node writes for %s'
                                         % (peer, human_span(x['idle_s']))})
        for x in out['incoming']:
            nm = x.get('name') or ''
            if broken.get(nm):
                x['broken'] = broken[nm]
            if not (x.get('enabled') and x.get('running')):
                stalled.append({'dir': 'in', 'name': nm, 'broken': bool(broken.get(nm)),
                                'words': ('what %s writes does not come here: %s' % (
                                    peer, broken[nm].get('why') or '')) if broken.get(nm) else
                                ('what %s writes does not come here (%s)' % (
                                    peer, 'paused' if not x.get('enabled') else 'not running'))})
    except Exception:                                   # noqa: BLE001
        pass
    out['stalled'] = stalled
    out['broken'] = [x for x in stalled if x.get('broken')]
    out['healthy'] = healthy and not out['broken']
    out['lost'] = any(x.get('wal_status') == 'lost' for x in out['outgoing'])
    return out


# ---- a slot not taken, and one PostgreSQL cannot read from (1.0.197) -----------------------------
REPL_IDLE = {}                    # slot: when it was first seen not taken (monotonic), this process
REPL_IDLE_GRACE_S = int(os.environ.get('ACME_REPL_IDLE_GRACE_S') or 180)
REPL_PROBE_EVERY_S = int(os.environ.get('ACME_REPL_PROBE_EVERY_S') or 600)
REPL_PROBE = {'at': {}, 'last': 0.0}
REPL_BROKEN = {}                  # slot: {'slot', 'at', 'why', 'publisher', 'subscriber'} - found here
REPL_FAR = {'at': 0.0, 'rows': {}}
# What PostgreSQL says when the write-ahead log a slot stands in is gone or cannot be read: nothing
# but a rebuild of the node that takes from it ends it.
REPL_BROKEN_RE = re.compile(
    r'could not find record (?:while sending logically-decoded data|for logical decoding)|'
    r'invalid record length at|invalid magic number|incorrect resource manager data checksum|'
    r'invalid resource manager ID|record with incorrect prev-link|unexpected pageaddr|'
    r'contrecord is requested|requested WAL segment \S+ has already been removed|'
    r'could not read from (?:log segment|file)|'
    r'can no longer get changes from replication slot|cannot read from logical replication slot',
    re.I)


def _repl_health_rows(db):
    out = {}
    for r in db.rows("SELECT k, v FROM meta WHERE substr(k, 1, 12) = 'host:health:'"):
        try:
            row = json.loads(r.get('v') or '{}')
        except ValueError:
            continue
        if isinstance(row, dict):
            out[str(r['k'])[12:]] = row
    return out


def repl_far_look(store, force=False):
    """The other node's health rows read straight from its database (1.0.197): what it found broken
    is said in its own row, which comes here over the very replication that may not run. Looked at
    every 2 minutes at most, and only while a subscription here has not run for a while."""
    now = time.time()
    if not force and now - REPL_FAR['at'] < 120:
        return REPL_FAR['rows']
    REPL_FAR['at'] = now
    try:
        far = ha_peer_db()
        try:
            REPL_FAR['rows'] = {k: v for k, v in _repl_health_rows(far).items()
                                if k != node_name()}
        finally:
            try:
                far.close()
            except Exception:                           # noqa: BLE001
                pass
    except Exception:                                   # noqa: BLE001
        if now - REPL_FAR.get('ok', now) > 900:
            REPL_FAR['rows'] = {}
    else:
        REPL_FAR['ok'] = now
    return REPL_FAR['rows']


def repl_broken_known(store=None, far=None):
    """The broken slots known here: found by this node (its own slots), or said by the other node in
    its health row (1.0.197) - the subscription here takes from a slot there. That row is read from
    the other node's own database when it cannot come here (`far`: True looks now)."""
    out = {k: dict(v) for k, v in REPL_BROKEN.items()}
    if store is None:
        return out
    me = node_name()
    rows = {}
    try:
        rows.update({k: v for k, v in _repl_health_rows(store.db).items() if k != me})
    except Exception:                                   # noqa: BLE001
        pass
    try:
        if far or (far is None and REPL_IDLE_IN.get('since')
                   and time.monotonic() - REPL_IDLE_IN['since'] >= REPL_IDLE_GRACE_S):
            rows.update(repl_far_look(store, force=bool(far)))
    except Exception:                                   # noqa: BLE001
        pass
    for row in rows.values():
        b = row.get('repl_broken')
        if not isinstance(b, dict):
            continue
        for nm, v in b.items():
            if isinstance(v, dict) and nm not in out:
                out[nm] = dict(v)
    return out


REPL_IDLE_IN = {'since': 0.0}     # a subscription here first seen not running


def repl_slot_probe(store, force=False):
    """This node's slots looked at, every minute at most (the daemon's loop): one not taken for
    REPL_IDLE_GRACE_S, with the other node alive, has its changes read - peeked, so nothing is
    moved on - every REPL_PROBE_EVERY_S. PostgreSQL refusing it with one of REPL_BROKEN_RE makes it
    broken; read, or taken again, makes it well. Returns REPL_BROKEN."""
    if CONFIG.get('ha_mode') != 'replicated' or store.db.engine != 'postgres':
        return REPL_BROKEN
    now_m = time.monotonic()
    if not force and now_m - REPL_PROBE['last'] < 60:
        return REPL_BROKEN
    REPL_PROBE['last'] = now_m
    try:
        subs = store.db.rows(
            'SELECT s.subenabled AS enabled, st.pid AS pid FROM pg_subscription s '
            'LEFT JOIN pg_stat_subscription st ON st.subid = s.oid AND st.relid IS NULL '
            'WHERE s.subdbid = (SELECT oid FROM pg_database WHERE datname = current_database())')
        if subs and not all(r.get('pid') for r in subs):
            REPL_IDLE_IN['since'] = REPL_IDLE_IN['since'] or now_m
        else:
            REPL_IDLE_IN['since'] = 0.0
    except Exception:                                   # noqa: BLE001
        pass
    rows = store.db.rows("SELECT slot_name AS name, active, wal_status FROM pg_replication_slots "
                         "WHERE (slot_name LIKE 'acme!_from!_%' ESCAPE '!' OR slot_name LIKE "
                         "'opt!_from!_%' ESCAPE '!') AND database = current_database()")
    names = set()
    try:
        others = [n for n in ha_nodes(store) if not n.get('me')]
    except Exception:                                   # noqa: BLE001
        others = []
    alive = any(n.get('alive') for n in others)
    peer_name = (others[0].get('name') if others else '') or CONFIG.get('ha_peer') \
        or 'the other node'
    for r in rows:
        nm = r['name']
        names.add(nm)
        if r.get('active'):
            REPL_IDLE.pop(nm, None)
            if nm in REPL_BROKEN:
                repl_broken_clear(store, nm, 'taken again')
            continue
        REPL_IDLE.setdefault(nm, now_m)
        if not force and now_m - REPL_IDLE[nm] < REPL_IDLE_GRACE_S:
            continue
        if not force and now_m - REPL_PROBE['at'].get(nm, -1e12) < REPL_PROBE_EVERY_S:
            continue
        if not alive and not force:
            continue                    # nobody there to take it: not taken is no wonder
        REPL_PROBE['at'][nm] = now_m
        err = ''
        try:
            # Read through, from where the other stands up to 64 MB on: stopped at the first change
            # (upto_nchanges 1) it never reached the record the storage lost, and said all was well.
            store.db.value("SELECT count(*) FROM pg_logical_slot_peek_binary_changes(?, "
                           "(SELECT LEAST(pg_current_wal_lsn(), restart_lsn + 67108864) "
                           "FROM pg_replication_slots WHERE slot_name = ?), NULL, "
                           "'proto_version', '1', 'publication_names', ?)",
                           (nm, nm, HA_PUB if nm.startswith('acme_') else HA_PUB_OLD))
        except Exception as e:                          # noqa: BLE001
            err = ' '.join(str(e).split())[:400]
        if err and REPL_BROKEN_RE.search(err):
            repl_broken_set(store, nm, scrub_secret(err), peer_name)
        elif not err and nm in REPL_BROKEN:
            repl_broken_clear(store, nm, 'read again')
    for nm in [k for k in REPL_BROKEN if k not in names]:
        repl_broken_clear(store, nm, 'the slot is gone (made afresh)')
    return REPL_BROKEN


def repl_broken_set(store, slot, why, peer_name):
    first = slot not in REPL_BROKEN
    REPL_BROKEN[slot] = {'slot': slot, 'at': (REPL_BROKEN.get(slot) or {}).get('at') or time.time(),
                         'seen': time.time(), 'why': str(why)[:400], 'publisher': node_name(),
                         'subscriber': peer_name}
    if first:
        log('replication to %s is broken: %s' % (peer_name, why), 'error')
        try:
            store.add_event('ha', 'the replication from %s to %s is broken: PostgreSQL on %s cannot '
                                  'read its own log where %s stands (%s) - nothing comes over until '
                                  '%s is rebuilt from %s (Settings → High availability, or on %s: '
                                  'acme --ha-resync --yes)' % (
                                      node_name(), peer_name, node_name(), peer_name, why[:200],
                                      peer_name, node_name(), peer_name), 'bad')
        except Exception:                               # noqa: BLE001
            pass


def repl_broken_clear(store, slot, how):
    was = REPL_BROKEN.pop(slot, None)
    if was:
        log('replication to %s is well again (%s)' % (was.get('subscriber'), how), 'info')
        try:
            store.add_event('ha', 'the replication from %s to %s goes again (%s)' % (
                node_name(), was.get('subscriber') or '?', how), 'info')
        except Exception:                               # noqa: BLE001
            pass


def ha_refresh_sub(db, sub):
    """The list of tables `sub` takes read again (REFRESH PUBLICATION) - a table a later
    version added is taken from then on. Its rows already on the other node are copied over
    too where every table not taken yet is empty here (1.0.127): with copy_data = false, what
    the other node wrote there between the upgrades of the two nodes - a custom role made on
    the node upgraded first - was never on this one, and lost with a failover. A table that
    has rows here already gets nothing copied, as before: rows of this node's that went over
    would come back and collide."""
    taken = set(str(r['n']) for r in db.rows(
        'SELECT c.relname AS n FROM pg_subscription_rel r JOIN pg_subscription s ON '
        's.oid = r.srsubid JOIN pg_class c ON c.oid = r.srrelid WHERE s.subname = ? AND '
        's.subdbid = (SELECT oid FROM pg_database WHERE datname = current_database())', (sub,)))
    new = [t for t in db.tables() if t not in taken]
    copy = bool(new) and not any(db.value('SELECT 1 FROM %s LIMIT 1' % t) for t in new)
    db.run(RawSql('ALTER SUBSCRIPTION %s REFRESH PUBLICATION WITH (copy_data = %s)'
                  % (sub, 'true' if copy else 'false')))
    return copy


def ha_peer_columns():
    """Tables and columns of a later version - or of a module - made on the
    other node too: logical replication stops on a row of a table or with a
    column the other side does not have."""
    try:
        far = ha_peer_db()
    except Exception as e:                              # noqa: BLE001
        log('the other node\'s database could not be reached to add new columns: %s'
            % str(e).split('\n')[0][:200], 'warn')
        return
    try:
        types = TYPES[far.engine]
        have = set(far.tables())
        for name, ddl in SCHEMA:
            if name not in have:
                far.run(ddl.format(**types))
                log('the table %s made on the other node too' % name)
        far.add_missing_columns()
    except Exception as e:                              # noqa: BLE001
        log('new tables or columns could not be added on the other node: %s' % e, 'warn')
    finally:
        try:
            far.close()
        except Exception:                               # noqa: BLE001
            pass


# ---- used once, on either node (1.0.101) -------------------------------------
# A code's time step (an administrator's code from the app): each is written
# as a row of its own in used_once, by this node under its own number, and
# never changed - so replication, which writes whole rows, cannot write an
# older copy over it. And with two replicating databases, a node that takes
# one also looks in the other node's database for that node's row, after
# writing its own: of two nodes asked for the same code at the same moment,
# at least one sees the other's row - so it is never let in twice. (One may
# refuse it when both see each other; the next code then goes through.)
ONCE_PEER = {'pool': [], 'made': 0, 'down_until': 0.0, 'said': 0.0, 'fails': 0, 'gen': 0}
ONCE_PEER_LOCK = threading.Lock()
ONCE_PEER_MOST = 4               # connections to the other node's database, at most
# How long each kind is kept (a module may add a kind of its own).
ONCE_KEEP_S = {'step': 3 * 86400}


def once_node():
    return int(CONFIG.get('ha_slot') or 1) if CONFIG.get('ha_mode') == 'replicated' else 0


def once_key(kind, name, value):
    h = hashlib.sha256(('%s\n%s' % (norm_name(name), value)).encode('utf-8')).hexdigest()
    return '%s:%s' % (kind, h[:48])


def once_peer_forget():
    """The connections to the other node closed - its address or TLS changed."""
    with ONCE_PEER_LOCK:
        pool, ONCE_PEER['pool'] = ONCE_PEER['pool'], []
        ONCE_PEER['made'] = 0
        ONCE_PEER['gen'] += 1           # one out on a question now is not taken back (1.0.206)
        ONCE_PEER['down_until'] = 0.0
        ONCE_PEER['fails'] = 0
    for db in pool:
        try:
            db.close()
        except Exception:                               # noqa: BLE001
            pass


def _once_peer_has(k, me, store=None):
    """Whether the other node's database has the other node's row for `k`:
    True, False, or None when it cannot be asked just now. Asked on a
    connection of its own with a 2 s limit, and waited for 1.5 s at most
    (1.0.101; 1.0.186): a peer that drops packets without a word must not hold
    every sign-in that was let in. A few connections (1.0.186): with one, the
    sign-ins of a busy moment asked one after the other and timed out on each
    other - and the peer was taken for gone. Not asked again for 20 s, then
    longer each time it does not answer, up to 5 minutes."""
    # Asked whatever its heartbeat says (1.0.205): the heartbeat comes through
    # replication, and a replication stopped while the other node still lets
    # people in made it look gone - a code used there was let in here again. A
    # node really gone costs one sign-in 1.5 s now and then: not asked again
    # for 20 s, then longer each time, up to 5 minutes (down_until below).
    with ONCE_PEER_LOCK:
        if ONCE_PEER['down_until'] > time.monotonic():
            return None
        if ONCE_PEER['pool']:
            db = ONCE_PEER['pool'].pop()
        elif ONCE_PEER['made'] < ONCE_PEER_MOST:
            db = None
            ONCE_PEER['made'] += 1
        else:
            db = 'wait'
    if db == 'wait':
        # Every connection in use: one comes back within a moment.
        for _ in range(30):
            time.sleep(0.05)
            with ONCE_PEER_LOCK:
                if ONCE_PEER['pool']:
                    db = ONCE_PEER['pool'].pop()
                    break
        if db == 'wait':
            return None
    got = {'db': db}
    gen = ONCE_PEER['gen']

    def ask():
        try:
            if got['db'] is None:
                got['db'] = db_open(ha_peer_conf(timeout=2), statement_s=2)
            got['v'] = bool(got['db'].value('SELECT 1 FROM used_once WHERE k = ? AND node <> ?',
                                            (k, me)))
        except Exception as e:                          # noqa: BLE001
            got['e'] = e
    t = threading.Thread(target=ask, name='once-peer', daemon=True)
    t.start()
    t.join(1.5)
    if 'v' in got:
        with ONCE_PEER_LOCK:
            if gen == ONCE_PEER['gen']:
                ONCE_PEER['pool'].append(got['db'])
            else:
                # Made before the address or the TLS of the link changed (1.0.206):
                # closed, not kept for good in the new pool.
                try:
                    got['db'].close()
                except Exception:                       # noqa: BLE001
                    pass
            ONCE_PEER['fails'] = 0
        return got['v']
    e = got.get('e') or TimeoutError('no answer within 1.5 s')
    with ONCE_PEER_LOCK:
        ONCE_PEER['made'] = max(0, ONCE_PEER['made'] - 1)
        ONCE_PEER['fails'] += 1
        ONCE_PEER['down_until'] = time.monotonic() + min(300, 20 * 2 ** (ONCE_PEER['fails'] - 1))
        say = ONCE_PEER['said'] < time.time() - 300
        if say:
            ONCE_PEER['said'] = time.time()
    if got.get('db') is not None and not t.is_alive():
        try:
            got['db'].close()
        except Exception:                               # noqa: BLE001
            pass
    if say:
        log('the other node\'s database cannot be asked whether a code was used there '
            '(%s): codes are checked against this node\'s rows alone until it can'
            % str(e).split('\n')[0][:200], 'warn')
    return None


def once_take(store, kind, name, value):
    """True if this is the first use of it anywhere; False if it was used
    before, here or on the other node. A database error here raises: the
    request then goes unanswered, never let in."""
    k = once_key(kind, name, value)
    me = once_node()
    db = store.db
    if db.engine == 'mariadb':
        sql = 'INSERT IGNORE INTO used_once (k, node, ts) VALUES (?, ?, ?)'
    elif db.engine == 'sqlite':
        sql = 'INSERT OR IGNORE INTO used_once (k, node, ts) VALUES (?, ?, ?)'
    else:
        sql = 'INSERT INTO used_once (k, node, ts) VALUES (?, ?, ?) ON CONFLICT DO NOTHING'
    if not db.run(sql, (k, me, time.time())):
        return False                    # this node took it already
    if db.value('SELECT 1 FROM used_once WHERE k = ? AND node <> ?', (k, me)):
        return False                    # the other node took it, and it came over
    if me and CONFIG.get('ha_mode') == 'replicated' and CONFIG.get('ha_peer'):
        got = _once_peer_has(k, me, store)
        if got:
            return False                # the other node took it, not over yet
        if got is None:
            # Let in without the other node's word (it cannot be asked): written down for
            # the report of the time apart (1.0.14) - the same key on both nodes.
            split_took(store, kind, str(name).split(':', 1)[-1], k)
    return True


def once_tidy(store):
    """Rows no longer needed: a time step long past."""
    t = time.time()
    for kind, keep in ONCE_KEEP_S.items():
        store.db.run('DELETE FROM used_once WHERE substr(k, 1, ?) = ? AND ts < ?',
                     (len(kind) + 1, kind + ':', t - keep))
    # What was noted for a split report that never came (1.0.44): a code used while the other
    # node could not be asked is noted with no split at all, and only a report after a split
    # on the preferred node took the rows away - a row a code, for good. A week on, gone.
    try:
        if not split_apart():
            for r in store.db.rows("SELECT k, v FROM meta WHERE k LIKE 'split:took:%'"):
                try:
                    at = float((json.loads(r['v'] or '{}') or {}).get('at') or 0)
                except (ValueError, TypeError, AttributeError):
                    at = 0
                if t - at > 7 * 86400:
                    store.db.run('DELETE FROM meta WHERE k = ? AND v = ?', (r['k'], r['v']))
    except Exception:                                   # noqa: BLE001
        pass


def ha_peer_db():
    return db_open(ha_peer_conf())


def ha_control(store, act, by=''):
    """Replication worked by hand: paused, resumed, switched off, refreshed.
    `in` is what this node takes from the other (its own subscription);
    `out` is what the other takes from this one (the other's subscription,
    reached over its PostgreSQL). (1.0.14)"""
    if CONFIG.get('ha_mode') != 'replicated':
        raise ValueError('this node does not replicate')
    slot = int(CONFIG.get('ha_slot') or 1)
    peer_slot = 3 - slot
    here = store.db
    sub_in = ha_sub_here(here, peer_slot)
    said = []

    def on_peer(fn):
        try:
            far = ha_peer_db()
        except Exception as e:                          # noqa: BLE001
            raise ValueError('the other node\'s PostgreSQL cannot be reached: %s'
                             % str(e).split('\n')[0][:200])
        try:
            return fn(far)
        finally:
            far.close()

    def has(db, sub):
        return bool(db.value(SUB_HERE_SQL, (sub,)))

    if act in ('pause_in', 'pause'):
        if has(here, sub_in):
            here.run('ALTER SUBSCRIPTION %s DISABLE' % sub_in)
            said.append('this node takes nothing from the other for now')
    if act in ('pause_out', 'pause'):
        def p(far):
            sub_out = ha_sub_here(far, slot)
            if has(far, sub_out):
                far.run('ALTER SUBSCRIPTION %s DISABLE' % sub_out)
                said.append('the other node takes nothing from this one for now')
        on_peer(p)
    if act in ('resume_in', 'resume'):
        if has(here, sub_in):
            here.run('ALTER SUBSCRIPTION %s ENABLE' % sub_in)
            said.append('this node takes the other\'s rows again, from where it stopped')
    if act in ('resume_out', 'resume'):
        def r(far):
            sub_out = ha_sub_here(far, slot)
            if has(far, sub_out):
                far.run('ALTER SUBSCRIPTION %s ENABLE' % sub_out)
                said.append('the other node takes this one\'s rows again, from where it '
                            'stopped')
        on_peer(r)
    if act == 'refresh':
        if has(here, sub_in):
            ha_refresh_sub(here, sub_in)
        said.append('the list of tables taken from the other was read again')
    if act == 'stop':
        # Both directions taken away; both nodes go on alone, each with what
        # it has. Joining them again is a rebuild of one from the other.
        ha_drop_sub(here, sub_in)
        try:
            on_peer(lambda far: (ha_drop_sub(far, ha_sub_name(slot)), ha_drop_slot(far, sub_in)))
        except ValueError as e:
            said.append('the other node could not be reached (%s): take its subscription '
                        'away there with acme --ha-stop' % e)
        ha_drop_slot(here, ha_sub_name(slot))
        said.append('replication is off: each node goes on alone with what it has')
    if not said:
        raise ValueError('nothing to do: %s' % act)
    store.add_event('settings', '%s: replication - %s' % (by or 'command line', '; '.join(said)),
                    'warn', who=by or 'command line')
    return {'message': '; '.join(said)}


# ---- the other node rebuilt from this one's pages (1.0.197) ------------------------------------
REBUILD_ASK_S = 180


def _jobj(v):
    try:
        got = json.loads(v or '{}')
    except (TypeError, ValueError):
        return {}
    return got if isinstance(got, dict) else {}


def ha_rebuild_ask(store, by):
    """The other node asked to rebuild itself from this one: written straight into its database -
    the very replication that would bring it may be what does not go. It is taken there only when
    what comes into it does not go (ha_rebuild_serve)."""
    if CONFIG.get('ha_mode') != 'replicated':
        raise ValueError('this node does not replicate')
    others = [n for n in ha_nodes(store) if not n.get('me')]
    if not others:
        raise ValueError('there is no other node to rebuild')
    peer = others[0]['name']
    if not others[0].get('alive'):
        raise ValueError('%s has not been heard from - it cannot rebuild itself now; when it is '
                         'back, or on it: acme --ha-resync --yes' % peer)
    ident = '%d-%s' % (int(time.time()), secrets.token_hex(4))
    ask = {'by': str(by)[:100], 'from': node_name(), 'at': time.time(), 'ident': ident}
    far = ha_peer_db()
    try:
        far.upsert('meta', 'k', {'k': 'ha:rebuild:ask:%s:%s' % (peer, ident), 'v': json.dumps(ask)})
    finally:
        far.close()
    said = {'ident': ident, 'node': peer, 'state': 'asked', 'at': time.time(), 'by': by,
            'words': 'asked - %s takes it up within a few seconds' % peer}
    store.set_meta('ha:rebuild:said:' + ident, json.dumps(said))
    store.add_event('ha', '%s asked %s to rebuild itself from %s' % (by, peer, node_name()),
                    'warn', who=by)
    return said


def ha_rebuild_said(store):
    """The latest rebuild this node asked of the other, the last hour (for the pages)."""
    best = None
    try:
        for r in store.db.rows("SELECT k, v FROM meta WHERE substr(k, 1, 16) = 'ha:rebuild:said:'"):
            one = _jobj(r.get('v'))
            if time.time() - float(one.get('at') or 0) > 3600:
                continue
            if best is None or float(one.get('asked_at') or one.get('at') or 0) > \
                    float(best.get('asked_at') or best.get('at') or 0):
                best = one
    except Exception:                                   # noqa: BLE001
        return None
    return best


def _rebuild_tell(ident, said):
    """How the rebuild goes, written into the asking node's database (it is the other node)."""
    try:
        far = ha_peer_db()
    except Exception:                                   # noqa: BLE001
        return
    try:
        far.upsert('meta', 'k', {'k': 'ha:rebuild:said:' + ident,
                                 'v': json.dumps(said, default=str)})
    except Exception:                                   # noqa: BLE001
        pass
    finally:
        try:
            far.close()
        except Exception:                               # noqa: BLE001
            pass


def ha_rebuild_serve(daemon):
    """A rebuild the other node asked of this one: taken once, fresh, and only when what comes in
    here does not go - a node that takes the other's rows as it should is not emptied on a word
    from the other's database."""
    store = daemon.store
    me = node_name()
    lo = 'ha:rebuild:ask:%s:' % me
    rows = [r for r in store.db.rows('SELECT k, v FROM meta WHERE substr(k, 1, %d) = ?' % len(lo),
                                     (lo,)) if str(r['k']).startswith(lo)]
    for r in rows:
        store.db.run('DELETE FROM meta WHERE k = ?', (r['k'],))
        ask = _jobj(r.get('v'))
        ident = re.sub(r'[^0-9a-z-]', '', str(ask.get('ident') or r['k'].rsplit(':', 1)[1]))[:40]
        base = {'ident': ident, 'node': me, 'by': ask.get('by'),
                'asked_at': float(ask.get('at') or 0)}
        if time.time() - float(ask.get('at') or 0) > REBUILD_ASK_S:
            continue
        rep = ha_repl_state(store)
        inc = rep.get('incoming') or []
        flowing = inc and all(x.get('enabled') and x.get('running') and not x.get('broken')
                              for x in inc)
        if flowing:
            _rebuild_tell(ident, dict(base, state='refused', at=time.time(),
                                      words='%s takes the rows of %s as it should - not rebuilt '
                                            'on a word from there. If it is meant, rebuild it on '
                                            'its own pages.' % (me, ask.get('from') or
                                                                'the other node')))
            store.add_event('ha', 'a rebuild of %s asked by %s on %s was not done: what comes '
                                  'in from it goes as it should' % (me, ask.get('by'),
                                                                    ask.get('from')), 'warn')
            continue
        who = '%s on %s' % (ask.get('by') or '?', ask.get('from') or 'the other node')
        try:
            ha_resync_job(store, who)
        except ValueError as e:
            _rebuild_tell(ident, dict(base, state='failed', at=time.time(), words=str(e)[:300]))
            continue
        _rebuild_tell(ident, dict(base, state='running', at=time.time(), words='begun on %s' % me))

        def follow(ident=ident, base=base):
            last = None
            while True:
                time.sleep(2)
                j = dict(DB_JOB)
                said = dict(base, at=time.time(),
                            state='running' if j.get('running') else
                            ('failed' if j.get('error') else 'done'),
                            done=int(j.get('done') or 0), whole=int(j.get('whole') or 0),
                            words=str(j.get('error') or j.get('says') or '')[:300])
                if said != dict(last or {}, at=said['at']):
                    _rebuild_tell(ident, said)
                    last = said
                if not j.get('running'):
                    return
        threading.Thread(target=follow, name='rebuild-tell', daemon=True).start()


# ---- the data checksums of PostgreSQL (1.0.197) ------------------------------------------------
PG_SUMS = {'at': -1e12, 'v': None}


def pg_checksums_state(store):
    """Whether this node's PostgreSQL checks each page it reads against a checksum: a page the
    storage changed under it is said as an error instead of read as it is. Every 10 min at most."""
    if store.db.engine != 'postgres':
        return None
    if time.monotonic() - PG_SUMS['at'] < 600 and PG_SUMS['v']:
        return PG_SUMS['v']
    on = str(store.db.value('SHOW data_checksums') or '').strip().lower() == 'on'
    try:
        size = int(store.db.value('SELECT pg_database_size(current_database())') or 0)
    except Exception:                                   # noqa: BLE001
        size = 0
    try:
        fails = int(store.db.value('SELECT COALESCE(checksum_failures, 0) FROM pg_stat_database '
                                   'WHERE datname = current_database()') or 0)
    except Exception:                                   # noqa: BLE001
        fails = 0
    try:
        here = not db_agent_here()
    except Exception:                                   # noqa: BLE001
        here = True
    PG_SUMS.update(at=time.monotonic(), v={'on': on, 'size': size, 'failures': fails,
                                           'here': here, 'at': time.time()})
    return PG_SUMS['v']


def db_sums_view(store):
    """Each node's data checksums (1.0.197): this one's read now, the other's from its health row."""
    if store.db.engine != 'postgres':
        return None
    out = []
    try:
        mine = pg_checksums_state(store)
    except Exception as e:                              # noqa: BLE001
        mine = {'error': str(e).split('\n')[0][:200]}
    out.append(dict(mine or {}, name=node_name(), me=True))
    if CONFIG.get('ha_mode') == 'replicated':
        try:
            for k, row in sorted(_repl_health_rows(store.db).items()):
                if k == node_name():
                    continue
                got = row.get('pg_checksums')
                got = got if isinstance(got, dict) else None
                out.append(dict(got or {}, name=k, me=False, unknown=not got))
        except Exception:                               # noqa: BLE001
            pass
    return out


# ---- the data checksums switched on from the pages (1.0.198, as otp 1.0.371) -------------------
# Asked of a node in a row of the asking node's own ('sums:want:NODE@@ASKER', node_key), answered by
# the node in a row of its own ('sums:node:NODE'). The work is acme --pg-checksums on --yes, run as
# root by that node's root helper in a unit of its own - it stops acme and PostgreSQL there, so the
# daemon that asked for it may be gone a moment and picks it up again when it is back.
SUMS_ASK_S = 600
SUMS_MARKS = ('maint', 'stopped', 'written', 'started', 'repl', 'back')
SUMS = {'busy': False}


def _sums_f(v):
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def sums_row(store, name):
    got = _meta_json(store, 'sums:node:' + name)
    return got if isinstance(got, dict) else {}


def sums_put(store, row, **kw):
    row.update(kw, at=time.time())
    store.set_meta('sums:node:' + node_name(), json.dumps(row))
    return row


def sums_asks(store, name):
    """The asks for `name` not taken up by it yet, fresh."""
    row = sums_row(store, name)
    out = []
    for r in node_key_rows(store, 'sums:want', name):
        a = _jobj(r['v'])
        if a.get('id') and a['id'] not in (row.get('asked') or []) and \
                time.time() - _sums_f(a.get('at')) < SUMS_ASK_S:
            out.append(a)
    return out


def sums_busy(store):
    """The node whose checksums are being switched on now, or asked to be, or ''."""
    if store.db.engine != 'postgres':
        return ''
    for n in host_nodes(store):
        r = sums_row(store, n)
        if r.get('state') == 'running' and time.time() - _sums_f(r.get('at')) < 1800:
            return n
        if sums_asks(store, n):
            return n
    return ''


def sums_other_work(store):
    """Other work of the cluster that a node's PostgreSQL stopped a moment would cut, or ''."""
    try:
        plan = upgrade_plan(store)
        if plan and plan.get('state') == 'running':
            return 'acme is being upgraded'
    except Exception:                                   # noqa: BLE001
        pass
    try:
        if (osup_plan(store) or {}).get('state') == 'running':
            return 'the system is being updated'
    except Exception:                                   # noqa: BLE001
        pass
    try:
        if power_busy(store):
            return 'a restart or a power-off is under way'
    except Exception:                                   # noqa: BLE001
        pass
    if HA_REBUILDING.is_set() or (DB_JOB.get('running') and DB_JOB.get('what')):
        return '%s is going on' % (DB_JOB.get('what') or 'a rebuild of this node')
    return ''


def sums_why_not(store, name, view=None):
    """Why the checksums of `name` cannot be switched on from the pages now, or ''."""
    if store.db.engine != 'postgres':
        return 'the database is %s - data checksums are PostgreSQL\'s' % store.db.engine
    nodes = host_nodes(store)
    if name not in nodes:
        return 'there is no node called %s' % name
    view = view if view is not None else (db_sums_view(store) or [])
    me = next((v for v in view if v.get('name') == name), {})
    if me.get('on'):
        return 'they are on already'
    if me.get('unknown') or me.get('error'):
        return '%s has not said yet whether they are on - it does within a few minutes of ' \
               '1.0.198 there' % name
    if me.get('here') is False:
        return 'PostgreSQL of %s is on its database server - switch them on there' % name
    busy = sums_busy(store)
    if busy:
        return 'the checksums of %s are being switched on - one node at a time' % busy
    other = sums_other_work(store)
    if other:
        return '%s - wait for it to end' % other
    if len(nodes) > 1:
        alive = host_alive(store)
        if not alive.get(name):
            return '%s is not heard from' % name
        answering = [n for n in nodes if n != name and alive.get(n) and
                     not (maintenance_row(store, n) or {}).get('on')]
        if not answering:
            return 'no other node is in service to answer meanwhile'
        if CONFIG.get('ha_mode') == 'replicated':
            try:
                rep = ha_repl_state(store)
            except Exception:                           # noqa: BLE001
                rep = {}
            if rep.get('broken'):
                return 'the replication between the nodes is broken - rebuild first'
            if not rep.get('healthy'):
                return 'the replication between the nodes does not go both ways now'
    elif not WEB_DIR.is_dir():
        return 'the root helper of this node is not set up (acme-web.path)'
    return ''


def sums_ask(store, name, by):
    why = sums_why_not(store, name)
    if why:
        raise ValueError(why)
    a = {'id': secrets.token_hex(6), 'by': str(by)[:100], 'at': time.time(), 'from': node_name()}
    store.set_meta(node_key('sums:want', name), json.dumps(a))
    store.add_event('settings', '%s asked for the data checksums of %s to be switched on%s' % (
        by, name, '' if name == node_name() else ' (from %s)' % node_name()), 'warn', who=by)
    return a


def _sums_read():
    try:
        got = json.loads((WEB_DIR / 'pgsums.json').read_text())
        return got if isinstance(got, dict) else {}
    except (OSError, ValueError):
        return {}


def sums_tick(daemon):
    """Every few seconds: an ask for this node taken up; the work the helper does followed."""
    store = daemon.store
    if SUMS['busy'] or store.db.engine != 'postgres':
        return
    me = node_name()
    row = sums_row(store, me)
    if row.get('state') == 'running':
        got = _sums_read()
        if not row.get('job') or got.get('id') != row.get('job'):
            if time.time() - _sums_f(row.get('began')) > 900:
                sums_put(store, row, state='failed', ended=time.time(),
                         said='the root helper of %s said nothing about it - is acme-web.path '
                              'running?' % me)
            return
        marks = [m for m in SUMS_MARKS if m in (got.get('marks') or [])]
        upd = {'marks': marks, 'lines': [str(x)[:300] for x in (got.get('lines') or [])][-60:]}
        if got.get('state') in ('done', 'failed'):
            PG_SUMS['at'] = -1e12
            ALERT_WORK['at'] = -1e12                    # its health row says it now, not in a minute
            sums_put(store, row, state=got['state'], ended=_sums_f(got.get('ended')) or time.time(),
                     said=str(got.get('said') or '')[:400], **upd)
        elif upd['marks'] != row.get('marks') or upd['lines'] != row.get('lines') or \
                time.time() - _sums_f(row.get('at')) > 3:
            sums_put(store, row, **upd)
        return
    for a in sums_asks(store, me):
        SUMS['busy'] = True
        threading.Thread(target=_sums_go, args=(daemon, a), name='acme-sums', daemon=True).start()
        return


def _sums_go(daemon, a):
    store = daemon.store
    me = node_name()
    try:
        row = sums_row(store, me)
        asked = (list(row.get('asked') or []) + [a['id']])[-20:]
        by = '%s (pages, on %s)' % (a.get('by') or '?', a.get('from') or me)
        base = {'id': a['id'], 'by': by, 'who': a.get('by'), 'from': a.get('from'), 'asked': asked,
                'began': time.time(), 'marks': [], 'lines': [], 'said': ''}
        try:
            got = root_ask('pgsums.ask', 'pgsums.ans', {'do': 'run', 'by': by}, 60)
            sums_put(store, dict(base, state='running', job=str((got or {}).get('job') or '')))
        except (ValueError, OSError) as e:
            sums_put(store, dict(base, state='failed', ended=time.time(), said=str(e)[:400]))
            store.add_event('settings', 'the data checksums of %s could not be switched on: %s'
                            % (me, e), 'bad')
    except Exception as e:                              # noqa: BLE001
        log('the data checksums: %s' % e, 'warn')
    finally:
        SUMS['busy'] = False


def sums_jobs(store):
    """Each node's last switching on, for the pages: its row, or 'asked' while an ask waits."""
    out = {}
    for n in host_nodes(store):
        r = sums_row(store, n)
        if sums_asks(store, n):
            r = {'state': 'asked', 'at': time.time()}
        if r and time.time() - _sums_f(r.get('ended') or r.get('at')) < 86400:
            out[n] = {k: r.get(k) for k in ('state', 'by', 'from', 'began', 'ended', 'marks',
                                            'lines', 'said', 'at')}
    return out


def ha_resync_job(store, by):
    """This node rebuilt from the other, as a job the pages can follow."""
    if CONFIG.get('ha_mode') != 'replicated':
        raise ValueError('this node does not replicate')

    def work(progress):
        steps = []

        def say(t):
            steps.append(t)
            progress(len(steps), 8, t)
        progress(0, 8, 'making a copy of what is here first')
        copy = make_backup(store, 'before rebuilding from the other node, by %s' % by)
        remote = ha_peer_db()
        try:
            got = ha_rebuild(store.db, remote, int(CONFIG.get('ha_slot') or 2),
                             3 - int(CONFIG.get('ha_slot') or 2),
                             CONFIG.get('ha_address') or node_address(),
                             int(CONFIG.get('db_port') or 5432), CONFIG.get('ha_peer'),
                             int(CONFIG.get('ha_peer_port') or 5432), CONFIG.get('db_name'),
                             CONFIG.get('db_user'), CONFIG.get('db_password'), say)
        finally:
            remote.close()
        store._dirs = None
        # What this node had seen forgotten (1.0.234): the rows taken from the other node carry
        # its signatures, older than the ones seen here, and were refused as put back. Never
        # signed again here: that would make acme's word of whatever the other node's database
        # holds - rows somebody wrote there included.
        dbguard_forget_seen('%s rebuilt this node from the other' % by)
        store.set_meta('conf_serial', '%.6f:%s' % (time.time(), node_name()))
        store.add_event('settings', '%s rebuilt this node from the other: %d row(s); what it '
                        'held is in %s' % (by, got['rows'], copy.name), 'warn', who=by)
        progress(8, 8, 'done')
        return {'rows': got['rows'], 'copy': copy.name, 'where': CONFIG.get('ha_peer')}
    return db_job('rebuilding this node from the other', work)


def bytes_words(n):
    n = float(n or 0)
    for unit in ('B', 'kB', 'MB', 'GB', 'TB'):
        if n < 1024 or unit == 'TB':
            return ('%d %s' % (n, unit)) if unit == 'B' else ('%.1f %s' % (n, unit))
        n /= 1024.0


