# -*- coding: utf-8 -*-
from __future__ import annotations
# ---- a node put back to an older copy of its disk (1.0.185) ---------------------------------
# A node of a replicating cluster put back to a snapshot of its virtual machine (VMware,
# Hyper-V, Veeam without an agent) or to a disk backup comes back behind what the other node
# already took from it: what it wrote after the snapshot is gone from it but is on the other
# node, the replication goes on from the wrong place, and the two databases drift apart with no
# error anywhere. The same as otp 1.0.360 does it, in acme's terms (docs/snapshots.md):
#
#   each heartbeat carries a link of a chain: tl = {g, s, h, p}
#     g  the chain - new after a rebuild from the other node, after a backup put back by acme
#        itself, and when both chains are started afresh ("It was not put back")
#     s  the heartbeat's number - read back from this node's own row after a restart
#     h  sha256(the h before + 16 random bytes)[:12] - a node put back draws other bytes
#     p  the last 40 [s, h]
#   seen = {peer: {g, s, h}}  the furthest link of the other node this node has seen
#   fork = {peer: {g, at, from_s, to_s}}  what this node found of the other: read there, it is
#                                          how a node put back learns it (a "found you")
#
# Judged only from rows really received, only within one chain and only forwards: the other
# node's count down, or another link under a number seen (another branch); and of itself: the
# other node has seen this one further than it is ("behind"), or found it ("found you"). Held
# 35 s before it is said, then said until the node is rebuilt. The other node's row is read
# also straight from its database once a minute - a node put back gets no rows over the
# replication it broke.
SNAP_LOCK = threading.RLock()
SNAP = {'loaded': False, 'g': '', 's': 0, 'h': '', 'p': [], 'start_s': 0, 'seen': {}, 'peer_p': {},
        'fork': {}, 'pend': {}, 'said': {}, 'regen': None, 'epoch': None, 'live': False,
        'direct': {}, 'direct_at': 0.0, 'direct_busy': False, 'checked': {}, 'rx': {}}
SNAP_KEEP = 40
SNAP_HOLD_S = 35.0
SNAP_DIRECT_S = 60.0
SNAP_FRESH_S = 150.0
SNAP_MODES = ('warn', 'step')


def snap_active():
    return split_active()


def snap_mode():
    m = str(CONFIG.get('snap_mode') or 'warn')
    return m if m in SNAP_MODES else 'warn'


def _snap_link(prev):
    return hashlib.sha256((str(prev) + os.urandom(16).hex()).encode()).hexdigest()[:12]


def _snap_new(regen=None):
    SNAP.update(g=secrets.token_hex(4), s=0, h='', p=[], start_s=0, seen={}, peer_p={}, fork={},
                pend={}, said={}, checked={})


def _snap_load(store):
    if SNAP['loaded']:
        return
    try:
        row = json.loads(store.get_meta('node:' + node_name()) or '{}')
    except (ValueError, TypeError):
        row = {}
    tl = row.get('tl') if isinstance(row, dict) else None
    if isinstance(tl, dict) and tl.get('g'):
        p = [x for x in tl.get('p') or [] if isinstance(x, list) and len(x) == 2]
        SNAP.update(g=str(tl['g']), s=int(tl.get('s') or 0), h=str(tl.get('h') or ''),
                    p=p[-SNAP_KEEP:])
        SNAP['start_s'] = SNAP['s']
        for k in ('seen', 'fork'):
            if isinstance(row.get(k), dict):
                SNAP[k] = {str(n): v for n, v in row[k].items() if isinstance(v, dict)}
        said = (row.get('snap') or {}) if isinstance(row.get('snap'), dict) else {}
        SNAP['said'] = {k: v for k, v in said.items() if isinstance(v, dict)}
    else:
        _snap_new()
    SNAP['regen'] = store.get_meta('snap:regen:' + node_name()) or ''
    SNAP['epoch'] = store.get_meta('snap:epoch') or ''
    SNAP['loaded'] = True


def snap_stamp(store, beat):
    """The next link into this heartbeat - called with SNAP_LOCK held around the write."""
    if not snap_active():
        return
    _snap_load(store)
    try:
        regen = store.get_meta('snap:regen:' + node_name()) or ''
        epoch = store.get_meta('snap:epoch') or ''
    except Exception:                                   # noqa: BLE001
        regen, epoch = SNAP['regen'], SNAP['epoch']
    if regen != SNAP['regen'] or epoch != SNAP['epoch']:
        # rebuilt from the other node, a backup put back, both chains started afresh
        _snap_new()
        SNAP['regen'], SNAP['epoch'] = regen, epoch
    SNAP['s'] += 1
    SNAP['h'] = _snap_link(SNAP['h'])
    SNAP['p'] = (SNAP['p'] + [[SNAP['s'], SNAP['h']]])[-SNAP_KEEP:]
    SNAP['live'] = True
    beat['tl'] = {'g': SNAP['g'], 's': SNAP['s'], 'h': SNAP['h'], 'p': SNAP['p']}
    beat['seen'] = dict(SNAP['seen'])
    beat['fork'] = dict(SNAP['fork'])
    beat['snap'] = dict(SNAP['said'])


class _SnapStore(object):
    """A database seen as a store, only for its meta rows (signed as Storage signs them)."""
    def __init__(self, db):
        self.db = db

    get_meta = Storage.get_meta
    set_meta = Storage.set_meta


def snap_store_of(db):
    return _SnapStore(db)


def snap_new_chain(store, everyone=False, why=''):
    """After a rebuild of this node or a backup put back: the chain stripped from the rows in
    this database, and a new one begun (this process, or the daemon at its next heartbeat).
    One server, or two nodes on one database: nothing of this runs, nothing is written."""
    if not snap_active():
        return
    try:
        keys = [r['k'] for r in store.db.rows("SELECT k FROM meta WHERE k LIKE 'node:%'")]
    except Exception:                                   # noqa: BLE001
        keys = []
    for k in keys:
        if not everyone and k != 'node:' + node_name():
            continue
        try:
            row = json.loads(store.get_meta(k) or '{}')
        except (ValueError, TypeError):
            continue
        if isinstance(row, dict) and any(x in row for x in ('tl', 'seen', 'fork', 'snap')):
            for x in ('tl', 'seen', 'fork', 'snap'):
                row.pop(x, None)
            try:
                store.set_meta(k, json.dumps(row))
            except Exception:                           # noqa: BLE001
                pass
    try:
        store.set_meta('snap:regen:' + node_name(), secrets.token_hex(6))
    except Exception:                                   # noqa: BLE001
        pass
    # the daemon begins a new chain at its next heartbeat: it reads snap:regen changed


def _snap_peer_rows(store):
    """The other node's row: of what came over and what was read straight, the one that reached
    this node last - by this node's clock, never by the other's (a clock stepped back there would
    make an old row look new)."""
    out = {}
    me = node_name()
    try:
        rows = store.db.rows("SELECT k, v FROM meta WHERE k LIKE 'node:%'")
    except Exception:                                   # noqa: BLE001
        rows = []
    now = time.time()
    rx = SNAP.setdefault('rx', {})
    for r in rows:
        n = r['k'][5:]
        if n == me:
            continue
        try:
            b = json.loads(r['v'] or '{}')
        except ValueError:
            continue
        if not isinstance(b, dict):
            continue
        tl = b.get('tl') if isinstance(b.get('tl'), dict) else {}
        sig = '%s:%s:%s' % (tl.get('g'), tl.get('s'), tl.get('h'))
        if (rx.get(n) or (None,))[0] != sig:
            rx[n] = (sig, now)
        out[n] = (b, rx[n][1])
    for n, (b, at) in list(SNAP['direct'].items()):
        if now - at > SNAP_FRESH_S or not isinstance(b, dict):
            continue
        if n not in out or at > out[n][1]:
            out[n] = (b, at)
    return {n: b for n, (b, _at) in out.items()}


def _snap_direct(store):
    if SNAP['direct_busy'] or time.time() - SNAP['direct_at'] < SNAP_DIRECT_S:
        return
    SNAP['direct_busy'] = True
    SNAP['direct_at'] = time.time()

    def run():
        far = None
        try:
            far = ha_peer_db()
            rows = far.rows("SELECT k, v FROM meta WHERE k LIKE 'node:%'")
            now = time.time()
            for r in rows:
                n = r['k'][5:]
                if n == node_name():
                    continue
                try:
                    b = json.loads(r['v'] or '{}')
                except ValueError:
                    continue
                SNAP['direct'][n] = (b, now)
        except Exception:                               # noqa: BLE001
            pass
        finally:
            if far is not None:
                try:
                    far.close()
                except Exception:                       # noqa: BLE001
                    pass
            SNAP['direct_busy'] = False
    threading.Thread(target=run, name='snap-direct', daemon=True).start()


def _snap_tl(b):
    tl = b.get('tl') if isinstance(b, dict) else None
    if not isinstance(tl, dict) or not tl.get('g'):
        return None
    try:
        p = {int(x[0]): str(x[1]) for x in tl.get('p') or [] if isinstance(x, list) and len(x) == 2}
        return {'g': str(tl['g']), 's': int(tl.get('s') or 0), 'h': str(tl.get('h') or ''), 'p': p}
    except (TypeError, ValueError):
        return None


def snap_judge(store, peers, now=None):
    """What this node finds of the other one and of itself. Returns the findings said now."""
    now = now or time.time()
    me = node_name()
    found = {}
    for n, b in peers.items():
        tl = _snap_tl(b)
        if tl is None:
            continue
        SNAP['checked'][n] = now
        seen = SNAP['seen'].get(n)
        if not seen or seen.get('g') != tl['g']:
            # a new chain there: rebuilt or started afresh - judged from now on
            SNAP['seen'][n] = {'g': tl['g'], 's': tl['s'], 'h': tl['h']}
            SNAP['peer_p'][n] = tl['p']
            SNAP['fork'].pop(n, None)
            SNAP['said'].pop('peer:' + n, None)
            SNAP['pend'].pop('peer:' + n, None)
        else:
            ss, sh = int(seen.get('s') or 0), str(seen.get('h') or '')
            bad = None
            if tl['s'] < ss:
                bad = (tl['s'], ss)
            elif ss in tl['p'] and tl['p'][ss] != sh:
                old = SNAP['peer_p'].get(n) or {}
                diff = [s for s in sorted(old) if s in tl['p'] and old[s] != tl['p'][s]]
                bad = ((diff[0] - 1) if diff else min(tl['p']) - 1, ss)
            elif tl['s'] == ss and tl['h'] != sh:
                bad = (ss - 1, ss)
            if bad:
                found['peer:' + n] = {'node': n, 'g': tl['g'], 'from_s': max(0, bad[0]),
                                      'to_s': bad[1], 'now_s': tl['s'], 'how': 'chain'}
            elif 'peer:' + n not in SNAP['said'] and 'peer:' + n not in SNAP['pend']:
                SNAP['seen'][n] = {'g': tl['g'], 's': tl['s'], 'h': tl['h']}
                SNAP['peer_p'][n] = tl['p']
        # of itself
        their = (b.get('seen') or {}).get(me) if isinstance(b.get('seen'), dict) else None
        fork = (b.get('fork') or {}).get(me) if isinstance(b.get('fork'), dict) else None
        if isinstance(fork, dict) and fork.get('g') == SNAP['g']:
            found['self'] = {'node': me, 'by': n, 'g': SNAP['g'],
                             'from_s': int(fork.get('from_s') or 0),
                             'to_s': int(fork.get('to_s') or 0), 'how': 'found'}
        elif isinstance(their, dict) and their.get('g') == SNAP['g']:
            ts, th = int(their.get('s') or 0), str(their.get('h') or '')
            mine = dict((int(x[0]), x[1]) for x in SNAP['p'])
            if ts > SNAP['s'] or (ts in mine and mine[ts] != th):
                found['self'] = {'node': me, 'by': n, 'g': SNAP['g'],
                                 'from_s': min(SNAP['start_s'], SNAP['s']), 'to_s': ts,
                                 'how': 'behind'}
    # held, then said - said until rebuilt
    for k, f in found.items():
        if k in SNAP['said']:
            continue
        first = SNAP['pend'].setdefault(k, dict(f, since=now))
        if now - first['since'] >= SNAP_HOLD_S:
            f = dict(first, at=now)
            f.pop('since', None)
            SNAP['said'][k] = f
            SNAP['pend'].pop(k, None)
            if k.startswith('peer:'):
                SNAP['fork'][f['node']] = {'g': f['g'], 'at': now, 'from_s': f['from_s'],
                                           'to_s': f['to_s']}
            try:
                store.add_event('ha', snap_words(f), 'error')
                log(snap_words(f), 'error')
            except Exception:                           # noqa: BLE001
                pass
    for k in list(SNAP['pend']):
        if k not in found:
            SNAP['pend'].pop(k, None)
    return dict(SNAP['said'])


def snap_gone_s(f):
    return max(0, int(f.get('to_s') or 0) - int(f.get('from_s') or 0)) * HEARTBEAT_S


def snap_words(f):
    mins = max(1, int(round(snap_gone_s(f) / 60.0)))
    if f.get('node') == node_name() or f.get('how') in ('found', 'behind'):
        return ('this node went back to an older copy of its disk (a snapshot or a disk backup '
                'put back): %s had already taken heartbeat %d from it, it remembers only %d - at '
                'least %d min gone: rebuild it from %s (Settings → High availability, or acme '
                '--ha-resync --yes)' % (f.get('by') or 'the other node', f.get('to_s') or 0,
                                         f.get('from_s') or 0, mins, f.get('by') or 'the other node'))
    return ('%s went back to an older copy of its disk (a snapshot or a disk backup put back): its '
            'heartbeat came back as %d after %d had been seen here - rebuild it from this node '
            '(on %s: acme --ha-resync --yes)' % (f['node'], f.get('now_s') or f.get('from_s') or 0,
                                                f.get('to_s') or 0, f['node']))


def snap_tick(daemon):
    if not snap_active() or HA_REBUILDING.is_set():
        return
    store = daemon.store
    _snap_direct(store)
    with SNAP_LOCK:
        if not SNAP['loaded']:
            return
        snap_judge(store, _snap_peer_rows(store))


def snap_findings(store=None):
    """What is said now: from this process when it writes the heartbeats, else from this
    node's own row (the command line)."""
    if not snap_active():
        return {}
    if SNAP['live']:
        return dict(SNAP['said'])
    store = store or HA_STORE.get('store')
    try:
        row = json.loads(store.get_meta('node:' + node_name()) or '{}')
    except Exception:                                   # noqa: BLE001
        return {}
    got = row.get('snap') if isinstance(row, dict) else None
    return {k: v for k, v in (got or {}).items() if isinstance(v, dict)}


def snap_problems(store=None):
    return [snap_words(f) for _k, f in sorted(snap_findings(store).items())]


def snap_peer_answers():
    now = time.time()
    if any(now - at < SNAP_FRESH_S for _b, at in SNAP['direct'].values()):
        return True
    try:
        return SPLIT.get('peer_ok_at') and now - float(SPLIT['peer_ok_at']) < SNAP_FRESH_S
    except Exception:                                   # noqa: BLE001
        return False


def snap_aside():
    """Out of service until rebuilt (snap_mode=step) - only while the other node answers."""
    if not snap_active() or snap_mode() != 'step' or not SNAP['live']:
        return False
    return 'self' in SNAP['said'] and bool(snap_peer_answers())


def snap_set_aside(store, by):
    """It was not put back: both chains begun afresh, on both nodes."""
    tok = '%d-%s' % (time.time(), secrets.token_hex(4))
    store.set_meta('snap:epoch', tok)
    try:
        far = ha_peer_db()
        try:
            if far.value("SELECT v FROM meta WHERE k = 'snap:epoch'") is None:
                far.run("INSERT INTO meta (k, v) VALUES ('snap:epoch', ?)", (tok,))
            else:
                far.run("UPDATE meta SET v = ? WHERE k = 'snap:epoch'", (tok,))
        finally:
            far.close()
    except Exception:                                   # noqa: BLE001
        pass
    with SNAP_LOCK:                 # the new chain at the next heartbeat (snap:epoch changed)
        SNAP['said'] = {}
        SNAP['pend'] = {}
    store.add_event('ha', '%s said no node was put back to an older copy of its disk: both '
                          'chains begun afresh' % by, 'warn', who=by)


def snap_view(store):
    nodes = ha_nodes(store)
    me = node_name()
    said = snap_findings(store)
    peers = _snap_peer_rows(store) if snap_active() else {}
    out = []
    for n in nodes:
        tl = _snap_tl(n) if n['me'] else _snap_tl(peers.get(n['name']) or n)
        if n['me'] and SNAP['live']:
            s = SNAP['s']
        else:
            s = tl['s'] if tl else None
        out.append({'name': n['name'], 'me': n['me'], 'alive': n.get('alive'), 's': s,
                    'chain': bool(tl), 'checked': bool(SNAP['checked'].get(n['name']))
                    if not n['me'] else bool(tl)})
    self_f = said.get('self')
    peer_f = next((v for k, v in sorted(said.items()) if k.startswith('peer:')), None)
    return {'active': snap_active(), 'me': me, 'mode': snap_mode(), 'nodes': out,
            'self': dict(self_f, gone_s=snap_gone_s(self_f)) if self_f else None,
            'peer': dict(peer_f, gone_s=snap_gone_s(peer_f)) if peer_f else None,
            'aside': snap_aside(), 'answers': bool(snap_peer_answers()), 'now': time.time()}
