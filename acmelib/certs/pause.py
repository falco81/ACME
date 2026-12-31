"""Switched off for a while (1.0.308): a certificate's deployments and the tests that run after
them, and its renewal by itself, switched off in one go - and back on in one click.

Each deployment of the certificate is a chain: the deployment, and the tests attached to the
certificate that run after a deployment on its target. A chain is switched off here (the
deployment and its tests, for this certificate only - other certificates on the same target go on
as before) or, by a full administrator, with the whole target (the machine is off: no certificate
is put there). Tests that run after every deployment, or after none, are listed apart.

What one switch-off turned off is remembered (meta certs:paused:<id>): "Switch on again" turns on
that and nothing else - not what was off before it, not what someone switched off by hand since.

    GET  /api/certs/pause?id=          the chains, what is off, what was switched off for a while
    POST /api/certs/pause  {id, renew, deploys: {id: on}, checks: {id: on},
                            targets: {name: on}}           what is wanted; the rest as it is
    POST /api/certs/resume {id}        everything the switch-off turned off, on again
"""
from __future__ import annotations

import json
import time

from acmelib import engine as E
from acmelib.certs import api as A
from acmelib.certs import checks as C
from acmelib.certs import store as S
from acmelib.certs import teams as T

KEY = 'certs:paused:%d'


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        raise ValueError('id: a number')


def remembered(store, cert_id):
    try:
        v = json.loads(store.get_meta(KEY % int(cert_id)) or 'null')
    except ValueError:
        v = None
    return v if isinstance(v, dict) else None


def _remember(store, cert_id, mem):
    if mem and (mem.get('deploys') or mem.get('checks') or mem.get('targets') or mem.get('renew')):
        store.set_meta(KEY % int(cert_id), json.dumps(mem))
    else:
        store.db.run('DELETE FROM meta WHERE k = ?', (KEY % int(cert_id),))


def _on(v):
    return v is None or int(v) != 0


def view(store, cert_id, full=False):
    """The chains of a certificate: each deployment with the tests that run after it."""
    cert = S.cert_need(store, cert_id)
    deps = store.db.rows('SELECT id, target, enabled, options FROM cert_deploys WHERE cert_id = ? '
                         'ORDER BY position, id', (cert['id'],))
    tgts = {}
    for d in deps:
        if d['target'] not in tgts:
            t = store.db.row('SELECT name, kind, enabled FROM cert_targets WHERE name = ?',
                             (d['target'],)) or {}
            n = int(store.db.value('SELECT COUNT(DISTINCT cert_id) FROM cert_deploys WHERE '
                                   'target = ? AND cert_id <> ?', (d['target'], cert['id']),
                                   0) or 0)
            tgts[d['target']] = {'name': d['target'], 'kind': t.get('kind') or '',
                                 'on': _on(t.get('enabled')), 'others': n}
    checks = store.db.rows('SELECT id, test, enabled, after_target FROM cert_checks WHERE '
                           'cert_id = ? ORDER BY position, id', (cert['id'],))
    tests_on = {}
    for c in checks:
        if c['test'] not in tests_on:
            r = S.plugin_row(store, 'check', c['test'])
            tests_on[c['test']] = bool(r) and _on(r.get('enabled'))
    chains, loose, placed = [], [], set()
    for d in deps:
        mine = []
        for c in checks:
            have = C.after_list(c.get('after_target'))
            if any(C.after_target_of(x) == d['target'] and
                   C.after_deploy_of(x) in (None, int(d['id'])) for x in have):
                mine.append(c)
                placed.add(c['id'])
        chains.append({'deploy': {'id': d['id'], 'target': d['target'], 'on': _on(d['enabled']),
                                  'options': S.jload(d.get('options'), {}) or {}},
                       'target': tgts[d['target']],
                       'tests': [_test(c, tests_on) for c in mine]})
    for c in checks:
        if c['id'] not in placed:
            have = C.after_list(c.get('after_target'))
            t = _test(c, tests_on)
            t['after'] = 'none' if C.AFTER_NONE in have else ('every' if not have else 'gone')
            loose.append(t)
    return {'cert': {'id': cert['id'], 'name': cert['name'], 'renew': bool(cert.get('auto_renew')),
                     'may_renew': bool(cert.get('issuer'))},
            'chains': chains, 'loose': loose, 'paused': still_off(store, cert['id']),
            'whole_target': bool(full)}


def _test(c, tests_on):
    return {'id': c['id'], 'test': c['test'], 'on': _on(c.get('enabled')),
            'test_on': tests_on.get(c['test'], True)}


def apply(store, cert_id, want, by, full=False):
    """What is wanted switched; what this turns off remembered, what it turns on forgotten."""
    v = view(store, cert_id, full)
    cert = v['cert']
    mem = v['paused'] or {'at': time.time(), 'by': str(by)[:100], 'deploys': [], 'checks': [],
                          'targets': [], 'renew': False}
    for k in ('deploys', 'checks', 'targets'):
        mem[k] = list(mem.get(k) or [])
    said_off, said_on = [], []
    t = time.time()
    deps = {int(c['deploy']['id']): c for c in v['chains']}
    for k, on in (want.get('deploys') or {}).items():
        c = deps.get(_int(k))
        if not c or c['deploy']['on'] == bool(on):
            continue
        store.db.run('UPDATE cert_deploys SET enabled = ? WHERE id = ?', (1 if on else 0, _int(k)))
        _note(mem['deploys'], _int(k), on)
        (said_on if on else said_off).append('the deployment to %s' % c['deploy']['target'])
    tests = {}
    for c in v['chains']:
        for x in c['tests']:
            tests[int(x['id'])] = x
    for x in v['loose']:
        tests[int(x['id'])] = x
    for k, on in (want.get('checks') or {}).items():
        x = tests.get(_int(k))
        if not x or x['on'] == bool(on):
            continue
        C.switch(store, _int(k), bool(on), by)
        _note(mem['checks'], _int(k), on)
        (said_on if on else said_off).append('the test %s' % x['test'])
    tg = {c['target']['name']: c['target'] for c in v['chains']}
    for name, on in (want.get('targets') or {}).items():
        x = tg.get(str(name))
        if not x or x['on'] == bool(on):
            continue
        if not full:
            raise PermissionError('only a full administrator switches a whole target - '
                                  'switch it off for this certificate only')
        store.db.run('UPDATE cert_targets SET enabled = ?, updated = ? WHERE name = ?',
                     (1 if on else 0, t, x['name']))
        _note(mem['targets'], x['name'], on)
        (said_on if on else said_off).append('the target %s (for every certificate)' % x['name'])
    if 'renew' in want and want['renew'] is not None and bool(want['renew']) != cert['renew']:
        A.cert_auto(store, cert['id'], bool(want['renew']), by)
        mem['renew'] = not bool(want['renew'])
        (said_on if want['renew'] else said_off).append('the renewal by itself')
    _remember(store, cert['id'], mem)
    if said_off:
        store.add_event('certificates', '%s: switched off by %s - %s' % (
            cert['name'], by, ', '.join(said_off)), who=by)
    if said_on:
        store.add_event('certificates', '%s: switched on again by %s - %s' % (
            cert['name'], by, ', '.join(said_on)), who=by)
        A._wake()
    return {'off': said_off, 'on': said_on, 'view': view(store, cert['id'], full)}


def _note(lst, key, on):
    if on:
        while key in lst:
            lst.remove(key)
    elif key not in lst:
        lst.append(key)


def resume(store, cert_id, by, full=False):
    """Everything the switch-off turned off, on again - and nothing else."""
    mem = remembered(store, cert_id) or {}
    if not mem:
        raise ValueError('nothing of this certificate is switched off')
    want = {'deploys': {str(i): True for i in mem.get('deploys') or []},
            'checks': {str(i): True for i in mem.get('checks') or []},
            'targets': {str(n): True for n in mem.get('targets') or []},
            'renew': True if mem.get('renew') else None}
    if want['targets'] and not full:
        raise PermissionError('a whole target was switched off - only a full administrator '
                              'switches it on again')
    got = apply(store, cert_id, want, by, full)
    store.db.run('DELETE FROM meta WHERE k = ?', (KEY % int(cert_id),))
    got['view'] = view(store, cert_id, full)
    return got


def still_off(store, cert_id):
    """What is remembered as switched off and is still off (1.0.310): one switched on again by
    hand (its power button, Targets, Tests, the renewal switch) is forgotten - the certificate is
    not "switched off" when all of it is on."""
    mem = remembered(store, cert_id)
    if not mem:
        return None
    left = {'deploys': [], 'checks': [], 'targets': [], 'renew': False}
    for k in mem.get('deploys') or []:
        r = store.db.row('SELECT enabled FROM cert_deploys WHERE id = ? AND cert_id = ?', (_int(k), int(cert_id)))
        if r and r.get('enabled') == 0:
            left['deploys'].append(k)
    for k in mem.get('checks') or []:
        r = store.db.row('SELECT k.enabled, t.enabled AS te FROM cert_checks k LEFT JOIN cert_tests t '
                         'ON t.name = k.test WHERE k.id = ? AND k.cert_id = ?', (_int(k), int(cert_id)))
        if r and (r.get('enabled') == 0 or r.get('te') == 0):
            left['checks'].append(k)
    for k in mem.get('targets') or []:
        r = store.db.row('SELECT enabled FROM cert_targets WHERE name = ?', (str(k),))
        if r and r.get('enabled') == 0:
            left['targets'].append(k)
    if mem.get('renew'):
        r = store.db.row('SELECT auto_renew FROM certs WHERE id = ?', (int(cert_id),))
        left['renew'] = bool(r) and not r.get('auto_renew')
    keep = dict(mem)
    keep.update(left)
    if keep != mem:
        _remember(store, cert_id, keep)
    return remembered(store, cert_id)


def paused_ids(store, tidy=False):
    """The certificates with something switched off for a while - one statement for a list
    (tidy: those still off, 1.0.310)."""
    ids = S.meta_ids(store, KEY)
    if tidy:
        ids = set(i for i in ids if still_off(store, i))
    return ids


def _need(h, s, cert_id):
    if not (T.unscoped(s, 'view') and T.unscoped(s, 'manage')):
        T.need_cert(h.store, s, cert_id, 'manage', 'switch on or off')


@A.api('GET', '/api/certs/pause', 'certadmin')
def _view(h, s):
    ident = _int(h.arg('id').strip())
    _need(h, s, ident)
    return view(h.store, ident, A.may(s, 'fulladmin'))


@A.api('POST', '/api/certs/pause', 'certadmin')
def _apply(h, s):
    b = h.body()
    ident = _int(b.get('id'))
    _need(h, s, ident)
    for k in ('deploys', 'checks', 'targets'):
        if b.get(k) is not None and not isinstance(b.get(k), dict):
            raise ValueError('%s: {id: on}' % k)
    try:
        return apply(h.store, ident, b, A.who(s), A.may(s, 'fulladmin'))
    except PermissionError as e:
        raise E.ApiError(403, str(e))


@A.api('POST', '/api/certs/resume', 'certadmin')
def _resume(h, s):
    ident = _int(h.body().get('id'))
    _need(h, s, ident)
    try:
        return resume(h.store, ident, A.who(s), A.may(s, 'fulladmin'))
    except PermissionError as e:
        raise E.ApiError(403, str(e))
