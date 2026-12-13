# -*- coding: utf-8 -*-
from __future__ import annotations
# ---- the card of a node put back (1.0.185): Settings -> High availability -> Snapshots and disk
# backups. GET /api/snap (the view), POST /api/snap with action mode (warn or step) or set_aside
# (it was not put back: both chains begun afresh - asked twice on the card). docs/snapshots.md.
@route('GET', '/api/snap')
def _snap_get(h):
    h.me()
    return snap_view(h.store)


@route('POST', '/api/snap')
def _snap_post(h):
    s = h.me('fulladmin')
    b = h.body()
    act = str(b.get('action') or '')
    if act == 'mode':
        mode = str(b.get('mode') or '')
        if mode not in SNAP_MODES:
            raise ApiError(400, 'the mode is warn or step')
        many = len(ha_nodes(h.store)) > 1
        h.d.save_settings({'snap_mode': mode}, by=s['name'], node='*' if many else None)
        h.store.add_event('settings', '%s chose what a node does when it finds it went back to an '
                                      'older copy of its disk: %s' % (s['name'], mode), 'warn',
                          who=s['name'])
        return {'message': 'kept - each node follows it within seconds', 'view': snap_view(h.store)}
    if act == 'set_aside':
        if b.get('sure') is not True:
            raise ApiError(400, 'asked twice: send sure=true')
        if not snap_active():
            raise ApiError(409, 'this node does not replicate with another one')
        snap_set_aside(h.store, s['name'])
        return {'message': 'both chains begun afresh', 'view': snap_view(h.store)}
    raise ApiError(400, 'mode or set_aside')
