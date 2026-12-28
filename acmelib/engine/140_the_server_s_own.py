# -*- coding: utf-8 -*-
from __future__ import annotations
# ---- the server's own settings, for its machine (isemon's DbTune, smaller) --
def tune_machine(c, typed):
    """What the database server's machine has: read here when it is this
    machine, typed on the page when it is not."""
    host = str(c.get('db_host') or '').lower()
    local = host in ('', 'localhost', '127.0.0.1', '::1') or host == socket.gethostname().lower()
    facts = {'local': local, 'ram_gb': None, 'cpus': None, 'disk': None, 'avail': None,
             'ram': None, 'virtual': None, 'rotational': None,
             'source': 'this machine' if local else ''}
    if not local and db_agent_here(c):
        # A server of its own, told by its agent (1.0.113).
        try:
            f = db_agent_call('status', timeout=20).get('facts') or {}
            facts.update(ram=f.get('ram'), avail=f.get('avail'), cpus=f.get('cpus'),
                         virtual=f.get('virtual'), source='the database server (acme-db-agent)')
            if facts['ram']:
                facts['ram_gb'] = round(facts['ram'] / 1073741824.0, 1)
        except ValueError:
            pass
    if local:
        try:
            with open('/proc/meminfo') as f:
                for line in f:
                    if line.startswith('MemTotal:'):
                        facts['ram'] = int(line.split()[1]) * 1024
                    elif line.startswith('MemAvailable:'):
                        facts['avail'] = int(line.split()[1]) * 1024
            if facts['ram']:
                facts['ram_gb'] = round(facts['ram'] / 1073741824.0, 1)
        except OSError:
            pass
        facts['cpus'] = os.cpu_count()
        try:
            with open('/proc/cpuinfo') as f:
                facts['virtual'] = ' hypervisor' in f.read()
        except OSError:
            pass
        try:
            rot = [open(p).read().strip() for p in
                   [str(x) for x in Path('/sys/block').glob('*/queue/rotational')]
                   if not re.search(r'/(loop|ram|zram|sr|dm-)\d', p)]
            if rot:
                facts['rotational'] = all(r == '1' for r in rot)
        except OSError:
            pass
    for k in ('ram_gb', 'cpus'):
        if typed.get(k) not in (None, ''):
            try:
                v = float(str(typed[k]).replace(',', '.')) if k == 'ram_gb' else int(typed[k])
            except ValueError:
                raise ValueError('the memory is a number of GB, the processors a whole number')
            if k == 'ram_gb' and facts['ram_gb'] and abs(v - facts['ram_gb']) > 0.05 * v:
                facts['source'] = 'typed' if not local else facts['source']
            if k == 'cpus' and v != facts['cpus'] and not local:
                facts['source'] = 'typed'
            facts[k] = v
            if k == 'ram_gb':
                facts['ram'] = int(v * 1073741824)
    return facts


def tune_commit_ms(db):
    """How long the server takes to make one small write safe: the middle of
    twenty, each its own transaction, less a round trip."""
    if db.engine == 'sqlite':
        return None
    took, trip = [], []
    # A row of this node's own (1.0.59): two nodes measuring at once wrote
    # the same key, and replication stopped on the duplicate.
    probe = 'tune_probe:' + node_name()
    try:
        # The row is there to be written (1.0.44): an UPDATE of nothing
        # commits nothing and every disk looked fast.
        db.run('DELETE FROM meta WHERE k = ?', (probe,))
        db.run('INSERT INTO meta (k, v) VALUES (?, ?)', (probe, '0'))
        for _ in range(5):
            t = time.perf_counter()
            db.value('SELECT 1')
            trip.append(time.perf_counter() - t)
        for i in range(20):
            t = time.perf_counter()
            db.run('UPDATE meta SET v = ? WHERE k = ?', (str(i), probe))
            took.append(time.perf_counter() - t)
        db.run('DELETE FROM meta WHERE k = ?', (probe,))
    except Exception:                                   # noqa: BLE001
        return None
    took.sort()
    trip.sort()
    return max(0.0, (took[len(took) // 2] - trip[len(trip) // 2]) * 1000.0)


def tune_disk_guess(facts, commit_ms):
    """As isemon's: what the disk says of itself first - except in a virtual
    machine, where a disk says it spins whatever it is on - then how long a
    small write takes to be made safe."""
    rot = facts.get('rotational')
    if rot is False:
        return 'ssd', 'the disk says it does not spin'
    if rot is True and not facts.get('virtual'):
        return 'hdd', 'the disk says it spins'
    if commit_ms is not None:
        if commit_ms < 2.5:
            return 'ssd', 'a write is made safe in %.1f ms, which is an SSD' % commit_ms
        if commit_ms > 6:
            return 'hdd', 'a write is made safe in %.1f ms, which is a disk that spins' % commit_ms
    return 'ssd', ('not known for certain - most servers are on SSDs now; choose the other if '
                   'this one is not')


def _mb(n):
    n = int(n)
    return '%dGB' % (n // 1024) if n >= 1024 and n % 1024 == 0 else '%dMB' % n


def tune_plan(engine, m):
    """name -> (value, why, needs_restart)"""
    ram = int((m.get('ram_gb') or 4) * 1024)
    cpus = max(1, int(m.get('cpus') or 2))
    ssd = (m.get('disk') or 'ssd') == 'ssd'
    # Shared with acme itself (and nginx, PHP) when it is this machine.
    share = 0.8 if m.get('local') else 1.0
    if engine == 'postgres':
        sb = max(128, min(int(ram * share / 4), 16384))
        return {
            'shared_buffers': (_mb(sb), 'a quarter of the memory: the server’s own cache', True),
            'effective_cache_size': (_mb(int(ram * share * 3 / 4)),
                                     'how much the planner may assume is cached', False),
            'maintenance_work_mem': (_mb(max(64, min(ram // 16, 2048))),
                                     'for VACUUM and building indexes', False),
            'work_mem': (_mb(max(4, min(ram // 256, 64))), 'for each sort and hash', False),
            'wal_buffers': ('16MB', 'the write-ahead log’s buffer', True),
            'max_wal_size': ('4GB' if ssd else '2GB', 'fewer checkpoints under load', False),
            'min_wal_size': ('1GB', 'kept between checkpoints', False),
            'checkpoint_completion_target': ('0.9', 'checkpoints spread out', False),
            'random_page_cost': ('1.1' if ssd else '4', 'an SSD reads anywhere as fast', False),
            'effective_io_concurrency': ('200' if ssd else '2', 'reads the disk takes at once', False),
            'max_worker_processes': (str(max(8, cpus)), 'one per processor', True),
            'max_parallel_workers': (str(cpus), 'parallel queries over every processor', False),
            'max_parallel_workers_per_gather': (str(max(1, min(4, cpus // 2))),
                                                'per query', False),
        }
    pool = max(128, int(ram * share * (0.5 if m.get('local') else 0.7)) // 128 * 128)
    return {
        'innodb_buffer_pool_size': (str(pool * 1048576), 'the server’s own cache: %s'
                                    % _mb(pool), False),
        'innodb_log_file_size': (str(min(pool // 4, 2048) * 1048576),
                                 'a log large enough for a busy hour', True),
        'innodb_flush_method': ('O_DIRECT', 'no second copy in the system’s cache', True),
        'innodb_io_capacity': ('2000' if ssd else '200', 'what the disk takes per second', False),
        'innodb_io_capacity_max': ('4000' if ssd else '400', '...at most', False),
        'innodb_flush_neighbors': ('0' if ssd else '1', 'an SSD has no neighbours', False),
        'tmp_table_size': (str(64 * 1048576), 'in-memory temporary tables', False),
        'max_heap_table_size': (str(64 * 1048576), '...the same', False),
        'table_open_cache': ('2000', 'tables kept open', False),
    }


def tune_current(db, names):
    out = {}
    for n in names:
        try:
            if db.engine == 'postgres':
                out[n] = str(db.value('SHOW %s' % n))
            else:
                r = db.row("SHOW GLOBAL VARIABLES LIKE ?", (n,))
                out[n] = str(list(r.values())[1]) if r else ''
        except Exception:
            out[n] = ''
    return out


def tune_same(engine, a, b):
    def norm(v):
        v = str(v).strip()
        m = re.match(r'^(\d+(?:\.\d+)?)\s*(kB|MB|GB|TB)?\Z', v, re.I)
        if not m:
            return v.lower()
        mult = {'kb': 1, 'mb': 1024, 'gb': 1048576, 'tb': 1073741824}.get(
            (m.group(2) or '').lower(), None)
        return float(m.group(1)) * mult if mult else float(m.group(1))
    try:
        x, y = norm(a), norm(b)
        if isinstance(x, float) and isinstance(y, float) and max(x, y) >= 1024:
            # Memory: within a tenth is the same - what is free moves from one
            # look to the next, and a setting is not changed for that.
            return abs(x - y) <= 0.1 * max(x, y)
        return x == y
    except Exception:
        return str(a) == str(b)


def tune_connect(store, admin_user, admin_password):
    """The server, as an administrator when one is given, else as ourselves."""
    c = {k: CONFIG.get(k) for k in DB_KEYS}
    if admin_user:
        c['db_user'], c['db_password'] = admin_user, admin_password
        if c['db_engine'] == 'postgres':
            pass
    return db_open(c) if admin_user else store.db


def tune_last(store):
    try:
        return json.loads(store.get_meta('tune_last:' + node_name()) or 'null')
    except ValueError:
        return None


def tune_pending(db):
    if db.engine != 'postgres':
        return []
    try:
        return [r['name'] for r in db.rows('SELECT name FROM pg_settings WHERE pending_restart')]
    except Exception:                                   # noqa: BLE001
        return []


def tune_plan_for(store, typed, probe=True):
    db = store.db
    if db.engine == 'sqlite':
        raise ValueError('the file on this machine has no server to tune: this program sets '
                         'it up itself')
    c = {k: CONFIG.get(k) for k in DB_KEYS}
    typed = typed or {}
    m = tune_machine(c, typed)
    commit_ms = tune_commit_ms(db) if probe else None
    disk, why = tune_disk_guess(m, commit_ms)
    if typed.get('disk') in ('ssd', 'hdd') and typed['disk'] != disk:
        disk, why = typed['disk'], 'chosen'
    m['disk'], m['why'], m['commit_ms'] = disk, why, commit_ms
    out = {'engine': db.engine, 'words': ENGINE_WORDS.get(db.engine), 'where': db.where(),
           'version': str(db.version() or '').split(' on ')[0].split(',')[0],
           'size': int(db.size() or 0), 'machine': m, 'facts': m,
           'restart': tune_restart_ready(store), 'last': tune_last(store), 'rows': [],
           'items': []}
    try:
        if db.engine == 'postgres':
            out['connections'] = int(db.value('SHOW max_connections') or 0)
        else:
            r = db.row("SHOW GLOBAL VARIABLES LIKE 'max_connections'")
            out['connections'] = int(list(r.values())[1]) if r else 0
    except Exception:                                   # noqa: BLE001
        pass
    if not m.get('ram_gb') or not m.get('cpus'):
        out['need_facts'] = True
        return out
    plan = tune_plan(db.engine, m)
    now = tune_current(db, plan.keys())
    pending = set(tune_pending(db))
    last = out['last'] or {}
    mine = last.get('engine') == db.engine and not last.get('undone') \
        and last.get('where') == db.where()
    put = (last.get('set') or {}) if mine else {}
    rows = []
    for n, (v, why_, rs) in plan.items():
        same = tune_same(db.engine, now.get(n, ''), v)
        row = {'name': n, 'now': now.get(n, ''), 'want': v, 'why': why_, 'restart': rs,
               'takes': 'at the next start' if rs else 'at once', 'same': same,
               'change': not same, 'pending': n in pending}
        if n in pending and n in put and tune_same(db.engine, put[n], v):
            row.update(change=False, waiting=True)
        rows.append(row)
    if db.engine == 'postgres':
        tune_wal_follows(db, rows)
    out['rows'] = out['items'] = rows
    if db.engine == 'mariadb':
        out['snippet'] = out['cnf'] = (
            '# Written by acme %s for this machine, as zz-acme-tuning.cnf in /etc/my.cnf.d/\n'
            '# (or /etc/mysql/mariadb.conf.d/) so that the settings outlast a restart.\n'
            '[mariadb]\n' % __version__) + ''.join('%s = %s\n' % (r['name'], r['want'])
                                                    for r in rows)
    return out


def tune_wal_auto(shared):
    """What PostgreSQL makes of wal_buffers = -1 for this shared_buffers: a 32nd, 64kB to 16MB."""
    m = re.match(r'^(\d+(?:\.\d+)?)\s*(kB|MB|GB|TB)\Z', str(shared).strip(), re.I)
    if not m:
        return ''
    kb = float(m.group(1)) * {'kb': 1, 'mb': 1024, 'gb': 1048576,
                              'tb': 1073741824}[m.group(2).lower()]
    return '%dkB' % int(min(max(kb / 32, 64), 16384))


def tune_wal_follows(db, rows):
    """wal_buffers written with a changed shared_buffers when PostgreSQL works it out itself
    (1.0.305, as otp 1.0.378): else the restart for shared_buffers changed wal_buffers too, and
    a second run was needed. Set by hand (in a configuration file) it stays as it is."""
    by = {r['name']: r for r in rows}
    sb, wb = by.get('shared_buffers'), by.get('wal_buffers')
    if not sb or not wb or wb.get('change') or wb.get('waiting'):
        return
    if not (sb.get('change') or sb.get('waiting')):
        return
    try:
        src = str(db.value("SELECT source FROM pg_settings WHERE name = 'wal_buffers'") or '')
    except Exception:                                   # noqa: BLE001
        return
    if src == 'configuration file':
        return
    after = tune_wal_auto(sb.get('want'))
    if after and not tune_same('postgres', after, wb.get('want')):
        wb.update(change=True, same=False, follows='shared_buffers')


def tune_stamp(store):
    """What says the plan of this node may have changed: when its PostgreSQL started, and the
    last tuning written down (1.0.305)."""
    try:
        started = str(store.db.value('SELECT pg_postmaster_start_time()') or '')
    except Exception:                                   # noqa: BLE001
        started = ''
    return '%s|%s' % (started, store.get_meta('tune_last:' + node_name()) or '')


def tune_apply(store, typed, admin_user, admin_password, by):
    plan = tune_plan_for(store, typed, probe=False)
    if plan.get('need_facts'):
        raise ValueError('say what the machine has first: its memory and its processors')
    db = tune_connect(store, admin_user, admin_password)
    done, later, failed = [], [], []
    before = json.loads(store.get_meta('tune_before:' + node_name()) or '{}')
    try:
        for r in plan['rows']:
            if not r['change']:
                continue
            before.setdefault(r['name'], r['now'])
            try:
                if plan['engine'] == 'postgres':
                    db.run("ALTER SYSTEM SET %s = '%s'" % (r['name'], r['want'].replace("'", '')))
                    (later if r['restart'] else done).append(r['name'])
                else:
                    if r['restart']:
                        later.append(r['name'])
                        continue
                    db.run('SET GLOBAL %s = %s' % (r['name'], r['want'] if r['want'].isdigit()
                                                  else "'%s'" % r['want']))
                    done.append(r['name'])
            except Exception as e:
                failed.append('%s: %s' % (r['name'], str(e).split('\n')[0][:160]))
        if plan['engine'] == 'postgres' and (done or later):
            db.run('SELECT pg_reload_conf()')
    finally:
        if db is not store.db:
            db.close()
    if plan['engine'] == 'postgres' and done:
        # 1.0.302: pg_reload_conf() only asks - the server reads its files again a moment
        # later. Read back at once, a setting put in looked unchanged, and the node
        # published a plan that still wanted it.
        want = {r['name']: r['want'] for r in plan['rows'] if r['name'] in done}
        end = time.monotonic() + 5
        while time.monotonic() < end:
            now = tune_current(store.db, want.keys())
            if all(tune_same('postgres', now.get(n, ''), v) for n, v in want.items()):
                break
            time.sleep(0.25)
    store.set_meta('tune_before:' + node_name(), json.dumps(before))
    if done or later:
        store.set_meta('tune_last:' + node_name(), json.dumps({
            'engine': plan['engine'], 'where': store.db.where(), 'at': time.time(), 'by': by,
            'set': {r['name']: r['want'] for r in plan['rows'] if r['name'] in done + later},
            'undone': 0}))
    store.add_event('settings', 'the database server was tuned for its machine by %s: %s'
                    % (by, ', '.join(done + later) or 'nothing'), 'warn', who=by)
    plan2 = tune_plan_for(store, typed, probe=False)
    plan2.update({'done': done, 'later': later, 'failed': failed})
    return plan2


TUNE_RESTART_MARK = CONFIG_FILE.parent / 'may-restart-database'


def tune_restart_unit():
    """The postgresql service on this machine, as systemd knows it, or ''."""
    try:
        said = subprocess.run(['systemctl', 'list-units', '--type=service', '--all', '--plain',
                               '--no-legend', '--no-pager', 'postgresql*'],
                              capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ''
    found = []
    for line in said.stdout.splitlines():
        f = line.split()
        if len(f) >= 3 and f[2] == 'active' and \
                re.match(r'^postgresql(-\d+)?(@[\w.-]+)?\.service\Z', f[0]):
            found.append(f[0])
    return found[0] if len(found) == 1 else ''


def tune_restart_ready(store):
    db = store.db
    if db.engine != 'postgres':
        return {'may': False, 'unit': ''}
    if db_agent_here():
        return {'may': True, 'unit': 'acme-db-agent', 'why': ''}      # through it (1.0.113)
    host = str(CONFIG.get('db_host') or '').lower()
    if host not in ('', 'localhost', '127.0.0.1', '::1', socket.gethostname().lower()):
        return {'may': False, 'unit': 'postgresql',
                'why': 'PostgreSQL runs on another machine, which this program cannot restart'}
    unit = tune_restart_unit()
    if not unit:
        return {'may': False, 'unit': 'postgresql',
                'why': 'no single running postgresql service was found on this machine'}
    if not TUNE_RESTART_MARK.exists():
        return {'may': False, 'unit': unit,
                'why': 'install.sh has not let this program restart it (run install.sh --upgrade '
                       'without --no-db-restart)'}
    return {'may': True, 'unit': unit, 'why': ''}


def tune_restart(store, by):
    """PostgreSQL on this machine started again, for the settings that take
    only at a start - through systemd, where install.sh let this account do
    that - and waited for."""
    db = store.db
    if db_agent_here() and db.engine == 'postgres':
        # On a server of its own: its agent starts it again and waits for it (1.0.113).
        waiting = tune_pending(db)
        if not waiting:
            raise ValueError('nothing waits for a restart')
        said = db_agent_restart().get('said') or 'started again'
        store.add_event('settings', '%s restarted the database server through its agent for '
                        'the settings waiting for it: %s' % (by, ', '.join(waiting)), 'warn', who=by)
        left = tune_pending(db)
        return {'unit': 'acme-db-agent', 'waiting': waiting, 'still': left,
                'message': '%s%s' % (said, '; still waiting: ' + ', '.join(left) if left else
                                     ': every setting is in effect')}
    ready = tune_restart_ready(store)
    if db.engine != 'postgres' or not ready['unit']:
        raise ValueError('no database server is running as a service on this machine')
    unit = ready['unit']
    if not TUNE_RESTART_MARK.exists():
        raise ValueError('this program may not restart %s: run  systemctl restart %s  as root'
                         % (unit, unit))
    waiting = tune_pending(db)
    if not waiting:
        raise ValueError('nothing waits for a restart')
    try:
        if str(db.value('SHOW huge_pages')).lower() == 'on':
            raise ValueError('huge_pages is on, and a start needs enough of them for the new '
                             'shared_buffers: check vm.nr_hugepages, then run  systemctl '
                             'restart %s  as root' % unit)
    except ValueError:
        raise
    except Exception:                                   # noqa: BLE001
        pass
    if 'shared_buffers' in waiting:
        try:
            want = int(db.value("SELECT pg_size_bytes(setting) FROM pg_file_settings WHERE "
                                "name = 'shared_buffers' AND applied = false ORDER BY seqno "
                                "DESC LIMIT 1") or 0)
        except Exception:                               # noqa: BLE001
            want = 0
        try:
            want = want or 0
            running = int(db.value("SELECT setting::bigint * 8192 FROM pg_settings WHERE "
                                   "name = 'shared_buffers'") or 0)
            avail = tune_machine({}, {}).get('avail') or 0
        except Exception:                               # noqa: BLE001
            running = avail = 0
        if want and avail and want - running > avail - 512 * 1048576:
            raise ValueError('the machine has %d MB free now, too little for shared_buffers of '
                             '%d MB - restarted now, PostgreSQL might not start. Free some '
                             'memory, or put back as it was' % (avail // 1048576,
                                                                 want // 1048576))
    began = time.time()
    try:
        said = subprocess.run(['systemctl', '--no-ask-password', '--no-block', 'restart', unit],
                              capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as e:
        raise ValueError('systemctl: %s' % str(e)[:160])
    if said.returncode != 0:
        raise ValueError('%s was not restarted: %s - run  systemctl restart %s  as root'
                         % (unit, (said.stderr or said.stdout).strip()[:160], unit))
    store.add_event('settings', '%s restarted %s for the settings waiting for it: %s'
                    % (by, unit, ', '.join(waiting)), 'warn', who=by)
    time.sleep(2)
    back = False
    while time.time() < began + 62:
        try:
            state = subprocess.run(['systemctl', 'is-failed', unit], capture_output=True,
                                   text=True, timeout=5).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            state = ''
        if state == 'failed':
            raise ValueError('%s did not start again - see  journalctl -u %s ; if it does not '
                             'start: as root, take the shared_buffers line out of '
                             'postgresql.auto.conf and run  systemctl start %s'
                             % (unit, unit, unit))
        try:
            started = float(db.value('SELECT extract(epoch from pg_postmaster_start_time())'))
            if started >= began - 1:
                back = True
                break
        except Exception:                               # noqa: BLE001
            pass
        time.sleep(1)
    if not back:
        raise ValueError('%s was asked to restart and has not answered yet - look again in a '
                         'minute' % unit)
    left = tune_pending(db)
    return {'unit': unit, 'waiting': waiting, 'still': left,
            'message': '%s started again%s' % (unit, '; still waiting: ' + ', '.join(left)
                                                if left else ': every setting is in effect')}


def tune_undo(store, admin_user, admin_password, by):
    before = json.loads(store.get_meta('tune_before:' + node_name()) or '{}')
    if not before:
        raise ValueError('nothing was changed here, so there is nothing to put back')
    db = tune_connect(store, admin_user, admin_password)
    done, failed = [], []
    try:
        for n, v in before.items():
            try:
                if store.db.engine == 'postgres':
                    db.run('ALTER SYSTEM RESET %s' % n)
                else:
                    db.run('SET GLOBAL %s = %s' % (n, v if str(v).isdigit() else "'%s'" % v))
                done.append(n)
            except Exception as e:
                failed.append('%s: %s' % (n, str(e).split('\n')[0][:160]))
        if store.db.engine == 'postgres':
            db.run('SELECT pg_reload_conf()')
    finally:
        if db is not store.db:
            db.close()
    store.set_meta('tune_before:' + node_name(), '')
    last = tune_last(store) or {}
    if last:
        last.update(undone=time.time(), undone_by=by)
        store.set_meta('tune_last:' + node_name(), json.dumps(last))
    store.add_event('settings', 'the database server’s settings were put back by %s: %s'
                    % (by, ', '.join(done)), 'warn', who=by)
    return {'done': done, 'failed': failed}


# ---- tuning on every node of a cluster (1.0.301) ------------------------------------------
# Each node has a PostgreSQL of its own; ALTER SYSTEM is that server's own setting and is not
# replicated. So each node works out the settings for its own machine and puts them in itself.
# Asked of a node in a row of the asking node's own ('tune:want:NODE@@ASKER', node_key), a list
# of asks {id, do: read | apply | restart, by, from, at, user, pw (sealed), next}; answered by
# the node in a row of its own ('tune:node:NODE': its plan, its last work, the asks it took).
# The password of an administrator typed on the pages goes sealed with the cluster's key and is
# taken out by the node that wrote it as soon as the ask is answered, or after TUNE_ASK_S.
# A restart in a cluster: maintenance on, the VIP address gone to the other node, PostgreSQL
# restarted, replication both ways again, maintenance off - then the next node, never two at once.
TUNE_ASK_S = 600
TUNE_PUBLISH_S = 600
TUNE_WORK = {'busy': False, 'published': 0.0}


def tune_cluster():
    return CONFIG.get('ha_mode') == 'replicated'


def tune_row(store, name):
    got = _meta_json(store, 'tune:node:' + name)
    return got if isinstance(got, dict) else {}


def tune_row_put(store, **kw):
    row = tune_row(store, node_name())
    row.update(kw, at=time.time())
    store.set_meta('tune:node:' + node_name(), json.dumps(row, default=str))
    return row


def tune_publish(store):
    """This node's plan for its own machine, for the pages of every node."""
    try:
        plan = tune_plan_for(store, {}, probe=False)
        keep = {k: plan.get(k) for k in ('engine', 'words', 'where', 'version', 'size', 'facts',
                                         'restart', 'last', 'rows', 'need_facts', 'connections')}
        keep['items'] = keep.get('rows') or []
    except Exception as e:                              # noqa: BLE001
        keep = {'error': str(e).split('\n')[0][:300]}
    TUNE_WORK['published'] = time.monotonic()
    try:
        TUNE_WORK['stamp'] = tune_stamp(store)
    except Exception:                                   # noqa: BLE001
        pass
    try:
        v = vip_conf(store)
        vip = bool(v.get('on') and vip_here(v.get('address')))
    except Exception:                                   # noqa: BLE001
        vip = False
    return tune_row_put(store, plan=keep, read_at=time.time(), vip=vip)


def tune_asks(store, name, mine_only=False):
    """The asks for `name` not taken up by it yet, fresh: [(row key, ask)]."""
    took = set(tune_row(store, name).get('took') or [])
    out = []
    for r in node_key_rows(store, 'tune:want', name):
        if mine_only and not str(r['k']).endswith(NODE_KEY_SEP + node_name()[:63]):
            continue
        try:
            asks = json.loads(r['v'] or '[]')
        except ValueError:
            continue
        for a in asks if isinstance(asks, list) else [asks]:
            if isinstance(a, dict) and a.get('id') and a['id'] not in took and \
                    time.time() - float(a.get('at') or 0) < TUNE_ASK_S:
                out.append((r['k'], a))
    return out


def tune_busy(store):
    """The node whose PostgreSQL is being restarted for its tuning, or asked to be, or ''."""
    for n in host_nodes(store):
        r = tune_row(store, n)
        if r.get('state') == 'restarting' and time.time() - float(r.get('at') or 0) < 900:
            return n
        j = r.get('job') if isinstance(r.get('job'), dict) else {}
        if j.get('state') == 'running' and time.time() - float(r.get('at') or 0) < 900:
            return n
        if any(a.get('do') in ('restart', 'tune') for _k, a in tune_asks(store, n)):
            return n
    return ''


def tune_restart_why_not(store, name):
    """Why PostgreSQL of `name` may not be restarted for its tuning now, or ''."""
    nodes = host_nodes(store)
    if name not in nodes:
        return 'there is no node called %s' % name
    busy = tune_busy(store)
    if busy:
        return 'PostgreSQL of %s is being restarted - one node at a time' % busy
    try:
        other = sums_other_work(store)
    except Exception:                                   # noqa: BLE001
        other = ''
    if other:
        return '%s - wait for it to end' % other
    alive = host_alive(store)
    if not alive.get(name):
        return '%s is not heard from' % name
    answering = [n for n in nodes if n != name and alive.get(n) and
                 not (maintenance_row(store, n) or {}).get('on')]
    if not answering:
        return 'no other node is in service to answer meanwhile'
    try:
        rep = ha_repl_state(store)
    except Exception:                                   # noqa: BLE001
        rep = {}
    if rep.get('broken'):
        return 'the replication between the nodes is broken - rebuild first'
    if not rep.get('healthy'):
        return 'the replication between the nodes does not go both ways now'
    return ''


def tune_ask(store, name, do, by, user='', password='', chain=None):
    """An ask of `do` written for the node `name` (this one too: its tick takes it)."""
    a = {'id': secrets.token_hex(6), 'do': do, 'by': str(by)[:100], 'at': time.time(),
         'from': node_name(), 'next': [str(x) for x in (chain or [])][:4]}
    if do in ('apply', 'tune') and user:
        a['user'] = str(user)[:100]
        a['pw'] = seal_secret(password or '', 'tune:' + a['id'])
    k = node_key('tune:want', name)
    try:
        had = json.loads(store.get_meta(k) or '[]')
    except ValueError:
        had = []
    had = [x for x in (had if isinstance(had, list) else [had])
           if isinstance(x, dict) and time.time() - float(x.get('at') or 0) < TUNE_ASK_S]
    had.append(a)
    store.set_meta(k, json.dumps(had[-10:]))
    if do != 'read':
        store.add_event('settings', '%s asked %s of the database server of %s%s' % (
            by, {'apply': 'the tuning for its machine', 'restart': 'a restart (maintenance, '
                 'the VIP address moved)', 'tune': 'the tuning for its machine (out of '
                 'service, the VIP address moved, where it restarts)'}[do], name,
            '' if name == node_name() else ' (from %s)' % node_name()), 'warn', who=by)
    return a


def tune_cluster_view(store, typed=None, mine=None):
    """Every node's plan and work, for the pages; this node's read now (or `mine`, read)."""
    out = []
    for n in host_nodes(store):
        r = tune_row(store, n)
        me = n == node_name()
        if me:
            plan = None
            if mine is not None:
                plan = {k: v for k, v in mine.items() if k not in ('nodes', 'me')}
            if plan is None:
                try:
                    plan = tune_plan_for(store, typed or {}, probe=False)
                except ValueError as e:
                    plan = {'error': str(e)}
        else:
            plan = r.get('plan') or {}
        asks = [a for _k, a in tune_asks(store, n)]
        out.append({'name': n, 'me': me, 'plan': plan, 'read_at': r.get('read_at'),
                    'state': r.get('state') or '', 'said': r.get('said') or '',
                    'steps': r.get('steps') or [], 'done': r.get('done') or {},
                    'ended': r.get('ended'), 'began': r.get('began'),
                    'asked': [a.get('do') for a in asks],
                    'maint': bool((maintenance_row(store, n) or {}).get('on'))})
    return out


def tune_tick(daemon):
    """Every few seconds, in a cluster: this node's plan published now and then; an ask for this
    node taken up; this node's own asks taken out once answered or old."""
    store = daemon.store
    if not tune_cluster() or TUNE_WORK['busy']:
        return
    me = node_name()
    # this node's asks for others: out once answered (the sealed password with them) or old
    for n in host_nodes(store):
        k = node_key('tune:want', n)
        v = store.get_meta(k)
        if not v:
            continue
        try:
            had = json.loads(v)
        except ValueError:
            had = []
        took = set(tune_row(store, n).get('took') or [])
        keep = [x for x in (had if isinstance(had, list) else [had]) if isinstance(x, dict) and
                x.get('id') not in took and time.time() - float(x.get('at') or 0) < TUNE_ASK_S]
        if len(keep) != len(had if isinstance(had, list) else [had]):
            if keep:
                store.set_meta(k, json.dumps(keep))
            else:
                store.db.run('DELETE FROM meta WHERE k = ?', (k,))
    if store.db.engine != 'postgres':
        return
    # 1.0.305: published again at once when PostgreSQL started again or was tuned
    if time.monotonic() - TUNE_WORK['published'] > TUNE_PUBLISH_S or \
            tune_stamp(store) != TUNE_WORK.get('stamp'):
        tune_publish(store)
    asks = tune_asks(store, me)
    if asks:
        TUNE_WORK['busy'] = True
        threading.Thread(target=_tune_go, args=(daemon, asks[0][1]), name='acme-tune',
                         daemon=True).start()


def _tune_took(store, a, **kw):
    row = tune_row(store, node_name())
    took = (list(row.get('took') or []) + [a['id']])[-30:]
    return tune_row_put(store, took=took, **kw)


def tune_said(got):
    return 'put in: %s%s%s' % (', '.join(got.get('done') or []) or 'nothing at once',
                               ' · at the next start: ' + ', '.join(got['later'])
                               if got.get('later') else '',
                               ' · refused: ' + '; '.join(got['failed'])
                               if got.get('failed') else '')


def _tune_go(daemon, a):
    store = daemon.store
    me = node_name()
    by = '%s (pages, on %s)' % (a.get('by') or '?', a.get('from') or me)
    try:
        if a.get('do') == 'read':
            _tune_took(store, a)
            tune_publish(store)
        elif a.get('do') == 'apply':
            pw = ''
            if a.get('pw'):
                try:
                    pw = unseal_secret(a['pw'], 'tune:' + a['id'])
                except Exception:                       # noqa: BLE001
                    pw = ''
            _tune_took(store, a, state='applying', began=time.time(), said='', steps=[])
            try:
                got = tune_apply(store, {}, a.get('user') or '', pw, by)
                _tune_took(store, a, state='applied', ended=time.time(), done={
                    'done': got.get('done') or [], 'later': got.get('later') or [],
                    'failed': got.get('failed') or []},
                    said=tune_said(got))
            except Exception as e:                      # noqa: BLE001
                _tune_took(store, a, state='failed', ended=time.time(),
                           said=str(e).split('\n')[0][:400])
            tune_publish(store)
        elif a.get('do') == 'restart':
            _tune_restart_job(daemon, a, by)
        elif a.get('do') == 'tune':
            _tune_full_job(daemon, a, by)
    except Exception as e:                              # noqa: BLE001
        log('the tuning of the database server: %s' % e, 'warn')
    finally:
        TUNE_WORK['busy'] = False


def _tune_restart_job(daemon, a, by):
    """PostgreSQL of this node restarted for its tuning, out of service meanwhile."""
    store = daemon.store
    me = node_name()
    steps = []

    def step(t):
        steps.append([time.time(), t])
        tune_row_put(store, steps=steps[-20:])
    _tune_took(store, a, state='restarting', began=time.time(), said='', steps=[])
    put_maint = False
    try:
        waiting = tune_pending(store.db)
        if not waiting:
            raise ValueError('nothing waits for a restart here')
        if not (maintenance_row(store) or {}).get('on'):
            maintenance_set(store, True, 'PostgreSQL restarted for its tuning, asked by %s'
                            % (a.get('by') or '?'), by)
            put_maint = True
        step('maintenance on - the VIP address goes to the other node')
        v = vip_conf(store)
        end = time.time() + 90
        while v.get('on') and vip_here(v.get('address')) and time.time() < end:
            time.sleep(1)
        if v.get('on') and vip_here(v.get('address')):
            raise ValueError('the VIP address did not move to the other node in 90 s - not '
                             'restarted')
        if v.get('on'):
            step('the VIP address is on the other node')
        step('restarting PostgreSQL (%s)' % ', '.join(waiting))
        got = tune_restart(store, by)
        step(got.get('message') or 'started again')
        end = time.time() + 300
        healthy = False
        while time.time() < end:
            try:
                if ha_repl_state(store).get('healthy'):
                    healthy = True
                    break
            except Exception:                           # noqa: BLE001
                pass
            time.sleep(3)
        if not healthy:
            raise ValueError('PostgreSQL is back, but the replication does not go both ways yet '
                             'after 5 minutes - this node stays in maintenance; look at High '
                             'availability')
        step('the replication goes both ways again')
        if put_maint:
            maintenance_set(store, False, '', by)
            put_maint = False
            step('back in service')
        _tune_took(store, a, state='restarted', ended=time.time(),
                   said=got.get('message') or 'started again', steps=steps[-20:])
        tune_publish(store)
        for i, n in enumerate(a.get('next') or []):
            if n in host_nodes(store) and n != me:
                tune_ask(store, n, 'restart', a.get('by') or by, chain=(a.get('next') or [])[i + 1:])
                step('next: %s' % n)
                break
    except Exception as e:                              # noqa: BLE001
        said = str(e).split('\n')[0][:400]
        if put_maint and 'stays in maintenance' not in said:
            try:
                maintenance_set(store, False, '', by)
            except Exception:                           # noqa: BLE001
                pass
        _tune_took(store, a, state='failed', ended=time.time(), said=said, steps=steps[-20:])
        store.add_event('settings', 'PostgreSQL of %s was not restarted for its tuning: %s'
                        % (me, said), 'bad')
        try:
            tune_publish(store)
        except Exception:                               # noqa: BLE001
            pass


# ---- one node tuned from start to end, then the next (1.0.304, as otp 1.0.377) --------------
# The steps the pages show: the settings put in; where a setting takes only at a start: out of
# service, the VIP address moved, PostgreSQL restarted, the replication both ways again, back
# in service. The next node is asked by this one once it has been back for TUNE_NEXT_S.
TUNE_STEPS = ('set', 'maint', 'vip', 'restarted', 'repl', 'back')
TUNE_NEXT_S = 20
TUNE_VIP_S = 60
TUNE_DRAIN_S = 10
TUNE_STALE_S = 1800


def tune_short_version(v):
    return re.sub(r'\s*\(.*\)\s*$', '', str(v or '')).split(' on ')[0].split(',')[0]


def tune_node_plan(plan, vip=False):
    """A node's plan, in the few words the pages need."""
    plan = plan or {}
    f = plan.get('facts') or {}
    rows = plan.get('rows') or plan.get('items') or []
    return {'ram': f.get('ram'), 'cpus': f.get('cpus'), 'disk': f.get('disk'),
            'pg': tune_short_version(plan.get('version')), 'rows': rows,
            'pending': [r['name'] for r in rows if r.get('pending') or r.get('waiting')],
            'error': plan.get('error') or '', 'need_facts': bool(plan.get('need_facts')),
            'may_restart': (plan.get('restart') or {}).get('may'),
            'restart_why': (plan.get('restart') or {}).get('why') or ''}


def tune_why_not(store, name, info=None):
    """Why `name` may not be tuned from the pages now, or ''."""
    info = info or {}
    if name not in host_nodes(store):
        return 'there is no node called %s' % name
    if info.get('unknown'):
        return '%s has not said its plan yet - it says within a few minutes once it runs ' \
               'this version' % name
    p = info.get('plan') or {}
    if p.get('error'):
        return p['error']
    if p.get('need_facts'):
        return 'what the machine of %s has could not be read on it' % name
    if not info.get('changes') and not p.get('pending'):
        return 'nothing to change on %s' % name
    busy = tune_busy(store)
    if busy:
        return '%s is being tuned - one node at a time' % busy
    try:
        other = sums_other_work(store)
    except Exception:                                   # noqa: BLE001
        other = ''
    if other:
        return '%s - wait for it to end' % other
    if not host_alive(store).get(name):
        return '%s is not heard from' % name
    if info.get('restart'):
        if p.get('may_restart') is False:
            return 'acme cannot restart PostgreSQL on %s: %s' % (name, p.get('restart_why') or '?')
        why = tune_restart_why_not(store, name)
        if why:
            return why
    return ''


def tune_nodes(store):
    """Every node for the pages: its machine, its plan, its job, the order and why not."""
    me = node_name()
    nodes = []
    for n in host_nodes(store):
        r = tune_row(store, n)
        if n == me:
            try:
                plan = tune_plan_for(store, {}, probe=False)
            except ValueError as e:
                plan = {'error': str(e)}
            try:
                v = vip_conf(store)
                vip = bool(v.get('on') and vip_here(v.get('address')))
            except Exception:                           # noqa: BLE001
                vip = False
            unknown = False
        else:
            plan = r.get('plan') or {}
            vip = bool(r.get('vip'))
            unknown = not r.get('read_at') or time.time() - float(r.get('read_at') or 0) > \
                TUNE_STALE_S
        p = tune_node_plan(plan)
        ch = [x for x in p['rows'] if x.get('change')]
        j = r.get('job') if isinstance(r.get('job'), dict) else {}
        # 1.0.305: a plan older than the end of the node's run is read again before anything
        # is offered (for ten minutes after it at most)
        ended = float(j.get('ended') or 0)
        stale = n != me and j.get('state') in ('done', 'failed') and ended > 0 and \
            float(r.get('read_at') or 0) < ended and time.time() - ended < 600
        info = {'name': n, 'me': n == me, 'vip': vip, 'unknown': unknown, 'plan': p,
                'changes': len(ch),
                'restart': any(x.get('restart') for x in ch) or bool(p['pending']),
                'alive': bool(host_alive(store).get(n)),
                # 1.0.307: when its settings were worked out (this node: now)
                'read_at': time.time() if n == me else float(r.get('read_at') or 0),
                'maint': bool((maintenance_row(store, n) or {}).get('on')), 'stale': stale,
                # 1.0.306: asked to read its plan again (Read again), not answered yet
                'reading': n != me and any(
                    a.get('do') == 'read' and time.time() - float(a.get('at') or 0) < TUNE_READ_S
                    for _k, a in tune_asks(store, n))}
        if j and (j.get('state') == 'running' or
                  time.time() - float(j.get('ended') or j.get('at') or 0) < 3600):
            info['job'] = j
        asked = [a for _k, a in tune_asks(store, n) if a.get('do') == 'tune']
        if asked and not (j and j.get('id') == asked[-1]['id']):
            info['job'] = {'id': asked[-1]['id'], 'state': 'asked', 'at': asked[-1].get('at'),
                           'by': asked[-1].get('by'), 'then': asked[-1].get('next') or []}
        nodes.append(info)
    order = [x['name'] for x in sorted(
        [x for x in nodes if (x['changes'] or x['plan']['pending']) and not x['unknown']
         and not x['stale'] and not x['reading']],
        key=lambda x: (x['vip'], x['me']))]
    for x in nodes:
        x['why_not'] = tune_why_not(store, x['name'], x) if x['name'] in order else ''
    jobs = {x['name']: x['job'] for x in nodes if x.get('job')}
    first = [x for x in nodes if order and x['name'] == order[0]]
    return {'cluster': True, 'me': me, 'nodes': nodes, 'order': order, 'jobs': jobs,
            'now': time.time(),
            'both_why_not': first[0]['why_not'] if first else ''}


TUNE_READ_S = 45


def tune_read_all(store, by):
    """Read again (1.0.306): this node's plan worked out now, every other node asked to work its
    own out anew - all at once; the window shows each as being read until it has answered."""
    at = time.time()
    try:
        tune_publish(store)
    except Exception:                                   # noqa: BLE001
        pass
    asked = []
    for n in host_nodes(store):
        if n != node_name():
            tune_ask(store, n, 'read', by)
            asked.append(n)
    store.add_event('settings', 'every node asked by %s to work out its database settings again'
                    % by, 'info', who=by)
    return {'asked': asked, 'at': at}


def tune_go(store, node, by, user='', password=''):
    """Put it in on `node` ('*': every node with something to change, in its order)."""
    v = tune_nodes(store)
    order = v['order'] if node == '*' else [node]
    if not order:
        raise ValueError('nothing to change on any node')
    info = [x for x in v['nodes'] if x['name'] == order[0]]
    why = tune_why_not(store, order[0], info[0] if info else None)
    if why:
        raise ValueError(why)
    a = tune_ask(store, order[0], 'tune', by, user, password, chain=order[1:])
    return {'asked': a['id'], 'order': order,
            'message': 'asked of %s%s' % (order[0], (' - then ' + ', '.join(order[1:]))
                                          if order[1:] else '')}


def _tune_full_job(daemon, a, by):
    """This node's settings put in, and where one takes only at a start: out of service, the VIP
    address gone, PostgreSQL restarted, the replication both ways again, back in service. Then
    the next node of the chain, once this one has been back in service a while."""
    store = daemon.store
    me = node_name()
    job = {'id': a['id'], 'state': 'running', 'by': by, 'at': time.time(),
           'began': time.time(), 'marks': [], 'lines': [], 'then': list(a.get('next') or []),
           'chained': False, 'chain_said': '', 'restart': None, 'said': ''}

    def put(**kw):
        job.update(kw)
        job['lines'] = job['lines'][-40:]
        tune_row_put(store, job=dict(job))

    def mark(k, line=''):
        if k and k not in job['marks']:
            job['marks'].append(k)
        if line:
            job['lines'].append(line)
        put()
    _tune_took(store, a, job=dict(job), state='', said='', steps=[])
    put_maint = False
    restarted = False
    try:
        pw = ''
        if a.get('pw'):
            try:
                pw = unseal_secret(a['pw'], 'tune:' + a['id'])
            except Exception:                           # noqa: BLE001
                pw = ''
        got = tune_apply(store, {}, a.get('user') or '', pw, by)
        names = (got.get('done') or []) + (got.get('later') or [])
        mark('set', '[ ok ] the settings put in on %s: %s' % (me, ', '.join(names))
             if names else '[ ok ] nothing to change on %s' % me)
        if got.get('failed'):
            job['lines'].append('[warn] refused: ' + '; '.join(got['failed']))
            raise ValueError('the server refused: %s' % '; '.join(got['failed']))
        waiting = tune_pending(store.db)
        put(restart=bool(waiting))
        if not waiting:
            mark('back', '[ ok ] every setting took at once')
        else:
            why = tune_restart_why_not(store, me) if tune_cluster() else ''
            # this very job counts as busy: not a reason
            if why and 'is being restarted' not in why:
                raise ValueError(why)
            if not (maintenance_row(store) or {}).get('on'):
                maintenance_set(store, True, 'PostgreSQL restarted for its tuning, asked by %s'
                                % (a.get('by') or '?'), by)
                put_maint = True
            mark('maint', '[ ok ] %s: in maintenance' % me)
            v = vip_conf(store)
            t0 = time.time()
            end = t0 + TUNE_VIP_S
            while v.get('on') and vip_here(v.get('address')) and time.time() < end:
                time.sleep(1)
            if v.get('on') and vip_here(v.get('address')):
                raise ValueError('the VIP address did not move to the other node in %d s - '
                                 'nothing was restarted; the settings wait for the next start'
                                 % TUNE_VIP_S)
            mark('vip', '  the VIP address %s moved to the other node (%d s)'
                 % (v.get('address'), time.time() - t0) if v.get('on')
                 else '  no VIP address is set up')
            time.sleep(TUNE_DRAIN_S)
            t0 = time.time()
            r = tune_restart(store, by)
            restarted = True
            mark('restarted', '  PostgreSQL restarted (%d s)' % (time.time() - t0))
            left = tune_pending(store.db)
            job['lines'].append('[ ok ] every setting is in effect' if not left else
                                '[warn] still waiting for a start: ' + ', '.join(left))
            put(said=r.get('message') or '')
            end = time.time() + 300
            healthy = False
            while time.time() < end:
                try:
                    if ha_repl_state(store).get('healthy'):
                        healthy = True
                        break
                except Exception:                       # noqa: BLE001
                    pass
                time.sleep(3)
            if not healthy:
                raise ValueError('PostgreSQL is back, but the replication does not go both '
                                 'ways yet after 5 minutes - this node stays in maintenance; '
                                 'look at High availability')
            mark('repl', '[ ok ] the replication goes both ways again')
            if put_maint:
                maintenance_set(store, False, '', by)
                put_maint = False
            mark('back', '[ ok ] %s is back in service' % me)
        put(state='done', ended=time.time())
        store.add_event('settings', 'the database server of %s was tuned for its machine '
                        '(asked by %s)%s' % (me, a.get('by') or '?', ' - PostgreSQL restarted '
                                             'out of service' if job['restart'] else ''), 'info')
        tune_publish(store)
        nxt = [n for n in (a.get('next') or []) if n in host_nodes(store) and n != me]
        if nxt:
            time.sleep(TUNE_NEXT_S)
            v = tune_nodes(store)
            info = [x for x in v['nodes'] if x['name'] == nxt[0]]
            info = info[0] if info else None
            if info and not info['changes'] and not info['plan']['pending']:
                nxt = nxt[1:]
                info = None
            if nxt:
                why = tune_why_not(store, nxt[0], info)
                if why:
                    put(chain_said=why)
                    store.add_event('settings', '%s was not asked to tune its database server: %s'
                                    % (nxt[0], why), 'warn')
                else:
                    tune_ask(store, nxt[0], 'tune', a.get('by') or by, a.get('user') or '', pw,
                             chain=nxt[1:])
                    put(chained=True)
    except Exception as e:                              # noqa: BLE001
        said = str(e).split('\n')[0][:400]
        if put_maint and 'stays in maintenance' not in said:
            try:
                maintenance_set(store, False, '', by)
            except Exception:                           # noqa: BLE001
                pass
        job['lines'].append('[fail] ' + said)
        put(state='failed', ended=time.time(), said=said, restarted=restarted)
        store.add_event('settings', 'the database server of %s was not tuned: %s' % (me, said),
                        'bad')
        try:
            tune_publish(store)
        except Exception:                               # noqa: BLE001
            pass


# Where each secret is sent (1.0.207): a change of any of these, the secret kept as
# its dots, is refused - it would go to the new place unseen.
SECRET_GOES_TO = {
    'smtp_password': ('smtp_host', 'smtp_port', 'smtp_security', 'smtp_verify', 'smtp_user'),
    'proxy_password': ('proxy_url', 'proxy_user'),
    'sms_tel_password': ('sms_tel_host', 'sms_tel_https', 'sms_tel_verify', 'sms_tel_user'),
    'sms_token': ('sms_url', 'sms_mode'),
    'acme_dns_key': ('acme_dns_url', 'acme_dns_user'),
    'acme_dns_tsig_secret': ('acme_dns_server', 'acme_dns_tsig_name'),
}

