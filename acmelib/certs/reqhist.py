# -*- coding: utf-8 -*-
"""
What is left of a certificate once deleted (1.0.170) - for the portal's History of requests:
who asked for it, its team, its names, what became of it, and its latest jobs with their log
(a revocation, the deletion itself), kept after the certificate, its jobs and its portal record
went (api.cert_drop takes them all).

    meta reqhist:<cert id>  {id, name, owner, names, state, source, at, asked_by, profile, note,
                             askers, not_after, deleted_at, deleted_by, jobs: [{..., steps}]}

Kept KEEP_DAYS, MOST at most (the oldest go first). Never a key, a certificate or a secret: the
steps of a job as the portal shows them (no debug lines).
"""
from __future__ import annotations

import json
import time

from acmelib.certs import store as S

PREFIX = 'reqhist:'
KEEP_DAYS = 400
MOST = 3000
JOBS = 10
STEPS = 200


def _steps(raw):
    got = S.jload(raw, []) if not isinstance(raw, list) else raw
    out = [st for st in (got or []) if not (
        isinstance(st, (list, tuple)) and len(st) > 1 and st[1] == 'debug')]
    return out[-STEPS:]


def _jobs(store, cid):
    return [{'id': j['id'], 'ts': j['ts'], 'kind': j['kind'], 'state': j['state'],
             'ok': bool(j['ok']), 'finished': j.get('finished'),
             'said': str(j.get('said') or '')[:300], 'steps': _steps(j.get('steps'))}
            for j in store.db.rows('SELECT id, ts, kind, state, ok, finished, said, steps '
                                   'FROM cert_jobs WHERE cert_id = ? ORDER BY ts DESC, id DESC '
                                   'LIMIT ?', (cid, JOBS))]


def keep(store, row, by):
    """Before the certificate goes: what the history shows of it, kept."""
    from acmelib.certs import portal as P
    cid = int(row['id'])
    meta = P.asker(store, cid)
    rec = {'id': cid, 'name': row.get('name') or '', 'owner': row.get('owner') or '',
           'names': S.jload(row.get('names'), []) or [], 'state': row.get('state') or '',
           'source': row.get('source') or '', 'at': meta.get('at') or row.get('created'),
           'asked_by': meta.get('who') or row.get('created_by') or '',
           'profile': meta.get('profile') or '', 'note': meta.get('note') or '',
           'waited': bool(meta.get('waits')), 'askers': sorted(P.askers_of(store, cid))[:20],
           'not_after': row.get('not_after'), 'deleted_at': time.time(),
           'deleted_by': str(by or '')[:200], 'jobs': _jobs(store, cid)}
    store.set_meta(PREFIX + str(cid), json.dumps(rec, sort_keys=True))
    _prune(store)


def _prune(store):
    rows = store.db.rows("SELECT k, v FROM meta WHERE k LIKE 'reqhist:%'")
    if len(rows) <= MOST and not any(_old(r['v']) for r in rows):
        return
    recs = []
    for r in rows:
        rec = S.jload(r['v'], None)
        at = float((rec or {}).get('deleted_at') or 0) if isinstance(rec, dict) else 0
        recs.append((at, r['k']))
    recs.sort(reverse=True)
    for i, (at, k) in enumerate(recs):
        if i >= MOST or time.time() - at > KEEP_DAYS * 86400:
            store.db.run('DELETE FROM meta WHERE k = ?', (k,))


def _old(raw):
    rec = S.jload(raw, None)
    return isinstance(rec, dict) and time.time() - float(rec.get('deleted_at') or 0) > \
        KEEP_DAYS * 86400


def gone(store):
    """Every deleted certificate kept, its jobs still at work when it went brought up to date
    (a revocation that deletes it at its end)."""
    out = []
    for r in store.db.rows("SELECT k, v FROM meta WHERE k LIKE 'reqhist:%'"):
        rec = S.jload(r['v'], None)
        if not isinstance(rec, dict) or _old(r['v']):
            continue
        for j in rec.get('jobs') or []:
            if j.get('state') in ('queued', 'running'):
                now = store.db.row('SELECT state, ok, finished, said, steps FROM cert_jobs '
                                   'WHERE id = ?', (j['id'],))
                if now:
                    j.update({'state': now['state'], 'ok': bool(now['ok']),
                              'finished': now.get('finished'),
                              'said': str(now.get('said') or '')[:300],
                              'steps': _steps(now.get('steps'))})
        out.append(rec)
    return out
