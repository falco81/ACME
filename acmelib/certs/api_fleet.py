# -*- coding: utf-8 -*-
"""
The routes of the agents' fleet (1.0.138, docs/agent-fleet.md) - imported at the end of api.py.
The pages ask them as fleet, fleet/templates, fleet/act ... (admin/index.php relays /api/fleet/*).

    GET  /api/fleet                         the fleet: every agent (health, version, groups,
                                            template, drift), the groups, the templates, the
                                            versions, the rollout, how many certificates found
                                            are not managed
    GET  /api/fleet/templates[?platform=]   the templates with their builder state (the policy
                                            builder prefills from them)
    GET  /api/fleet/template?ref=           one template with its policy text
    GET  /api/fleet/builder?platform=       the policy builder with no agent (a new template)
    POST /api/fleet/template_save {ref?, title, note, platform, text, design_state}
                                                                             full administrator
    POST /api/fleet/template_delete {ref}                                    full administrator
    POST /api/fleet/group_save {id?, name, color, note, members, template, canary,
                               settings: {audit, anomaly, rotate, rotate_days, health} - what
                               the group sets for its agents' "Watching this agent" (1.0.193);
                               a key left out or null is each agent's own choice, kept as it was}
                                                                             full administrator
    POST /api/fleet/group_delete {id}                                        full administrator
    POST /api/fleet/assign {ids, template}  the template these agents follow  full administrator
    GET  /api/fleet/drift?ids=1,2           each agent's template against its policy
    GET  /api/fleet/group_common?id=        1.0.210: what every member of a group allows alike
    POST /api/fleet/group_template {id, title?}   the group's template made of it  full admin
    GET  /api/fleet/template_check?ref=     a group's template against its members now
    POST /api/fleet/template_update {ref, drop}   check and update (drop: take out what is
                                            not on every member any more)            full admin
    GET  /api/fleet/addon?id=               an agent's add-on against its policy
    POST /api/fleet/addon_save {id, text}   the add-on as written ('' none)          full admin
    POST /api/fleet/addon_update {id, drop} check and update of the add-on           full admin
    GET  /api/fleet/watch?ids=1,2           1.0.213: each agent's anomalies and audit chain
    POST /api/fleet/watch_check {ids}       the same, weighed again first
    POST /api/fleet/watch_ack {ids, what: anomaly | audit | both}   looked at  full administrator
    POST /api/fleet/act {action: ask | update, ids}   a job: asked now (a certificate
                                            administrator) or updated (a full administrator)
    GET  /api/fleet/rollout_plan[?canary=]  who the canary ring would be, who the rest, who not
    POST /api/fleet/rollout {canary, wait, healthy}   an update in rings     full administrator
    POST /api/fleet/rollout_step {do: continue | stop | forget}             full administrator
    GET  /api/fleet/unmanaged               the certificates discovery found that acme does
                                            not manage, by risk
    POST /api/fleet/takeover_preview {target, service, name?, names?, issuer?}
    POST /api/fleet/takeover {..., confirm, issue_now, auto_renew}       certificate administrator

Every route needs a session that sees every certificate (a full administrator, or an
administrator not limited to teams): the fleet is the whole of the agents.
"""
from __future__ import annotations

from acmelib import engine as E
from acmelib.certs import api as A
from acmelib.certs import fleet as FL


def _whole(s, right='view'):
    from acmelib.certs import teams
    if not teams.unscoped(s, right):
        raise E.ApiError(403, 'the agents\' fleet is for whoever sees every certificate')
    return s


@A.api('GET', '/api/fleet')
def _fleet(h, s):
    _whole(s)
    return FL.view(h.store)


@A.api('GET', '/api/fleet/templates')
def _templates(h, s):
    _whole(s)
    return {'templates': FL.templates(h.store, h.arg('platform') or None)}


@A.api('GET', '/api/fleet/template')
def _template(h, s):
    _whole(s)
    t = FL.template_get(h.store, h.arg('ref'))
    if not t:
        raise LookupError('there is no such template')
    return {'template': t}


@A.api('GET', '/api/fleet/builder')
def _blank_builder(h, s):
    _whole(s)
    from acmelib.certs import agent_policy as P
    return P.builder_blank(h.store, 'windows' if h.arg('platform') == 'windows' else 'linux')


@A.api('POST', '/api/fleet/template_save', 'fulladmin')
def _template_save(h, s):
    return {'template': FL.template_save(h.store, h.body(), A.who(s))}


@A.api('POST', '/api/fleet/template_delete', 'fulladmin')
def _template_delete(h, s):
    FL.template_delete(h.store, A._text(h.body(), 'ref', 80), A.who(s))
    return {'deleted': True}


@A.api('POST', '/api/fleet/group_save', 'fulladmin')
def _group_save(h, s):
    return {'group': FL.group_save(h.store, h.body(), A.who(s))}


@A.api('POST', '/api/fleet/group_delete', 'fulladmin')
def _group_delete(h, s):
    FL.group_delete(h.store, A._text(h.body(), 'id', 40), A.who(s))
    return {'deleted': True}


@A.api('POST', '/api/fleet/assign', 'fulladmin')
def _assign(h, s):
    b = h.body()
    return {'done': FL.assign(h.store, b.get('ids'), A._text(b, 'template', 80), A.who(s))}


# 1.0.210: a group's template made from its members, checked and brought up to date; each
# agent's add-on (the lines only it needs)
@A.api('GET', '/api/fleet/group_common')
def _group_common(h, s):
    _whole(s)
    c = FL.group_common(h.store, h.arg('id'))
    c.pop('_mem', None)
    return {'common': c}


@A.api('POST', '/api/fleet/group_template', 'fulladmin')
def _group_template(h, s):
    b = h.body()
    return FL.group_template(h.store, A._text(b, 'id', 40), A.who(s), A._text(b, 'title', 80))


@A.api('GET', '/api/fleet/template_check')
def _template_check(h, s):
    _whole(s)
    return {'check': FL.template_check(h.store, h.arg('ref'))}


@A.api('POST', '/api/fleet/template_update', 'fulladmin')
def _template_update(h, s):
    b = h.body()
    return {'check': FL.template_update(h.store, A._text(b, 'ref', 80), A.who(s),
                                        bool(b.get('drop')))}


@A.api('GET', '/api/fleet/addon')
def _addon(h, s):
    _whole(s)
    return {'check': FL.addon_check(h.store, h.arg('id'))}


@A.api('GET', '/api/fleet/policy_of')
def _policy_of(h, s):
    _whole(s)
    try:
        return {'policy': FL.policy_of(h.store, h.arg('id'))}
    except ValueError as e:
        raise E.ApiError(404, str(e))


@A.api('POST', '/api/fleet/addon_save', 'fulladmin')
def _addon_save(h, s):
    b = h.body()
    FL.addon_save(h.store, b.get('id'), b.get('text'), A.who(s))
    return {'check': FL.addon_check(h.store, b.get('id'))}


@A.api('POST', '/api/fleet/addon_update', 'fulladmin')
def _addon_update(h, s):
    b = h.body()
    return {'check': FL.addon_update(h.store, b.get('id'), A.who(s), bool(b.get('drop')))}


@A.api('GET', '/api/fleet/watch')
def _watch(h, s):
    _whole(s)
    ids = [x for x in str(h.arg('ids') or h.arg('id') or '').split(',') if x.strip()]
    return {'rows': FL.watch_many(h.store, ids)}


@A.api('POST', '/api/fleet/watch_check', 'certadmin')
def _watch_check(h, s):
    _whole(s)
    return {'rows': FL.watch_many(h.store, h.body().get('ids'), check=True)}


@A.api('POST', '/api/fleet/watch_ack', 'fulladmin')
def _watch_ack(h, s):
    b = h.body()
    return FL.watch_ack(h.store, b.get('ids'), A._text(b, 'what', 10), A.who(s))


@A.api('GET', '/api/fleet/drift')
def _drift(h, s):
    _whole(s)
    ids = [x for x in str(h.arg('ids') or h.arg('id') or '').split(',') if x.strip()]
    return {'rows': FL.drift_many(h.store, ids)}


@A.api('POST', '/api/fleet/act', 'certadmin')
def _act(h, s):
    _whole(s, 'manage')
    b = h.body()
    action = A._text(b, 'action', 20)
    if action == 'update' and not A.may(s, 'fulladmin'):
        raise E.ApiError(403, A.ROLE_WORDS['fulladmin'])
    return FL.act(h.store, action, b.get('ids'), A.who(s))


@A.api('GET', '/api/fleet/rollout_plan')
def _rollout_plan(h, s):
    _whole(s)
    return FL.rollout_plan(h.store, h.arg('canary') or '')


@A.api('POST', '/api/fleet/rollout', 'fulladmin')
def _rollout(h, s):
    return {'rollout': FL.rollout_start(h.store, h.body(), A.who(s))}


@A.api('POST', '/api/fleet/rollout_step', 'fulladmin')
def _rollout_step(h, s):
    return {'rollout': FL.rollout_step(h.store, A._text(h.body(), 'do', 20), A.who(s))}


@A.api('GET', '/api/fleet/unmanaged')
def _unmanaged(h, s):
    _whole(s)
    return {'rows': FL.unmanaged(h.store)}


@A.api('POST', '/api/fleet/takeover_preview', 'certadmin')
def _takeover_preview(h, s):
    _whole(s, 'manage')
    return {'preview': FL.takeover_preview(h.store, h.body())}


@A.api('POST', '/api/fleet/takeover', 'certadmin')
def _takeover(h, s):
    _whole(s, 'manage')
    return FL.takeover(h.store, h.body(), A.who(s), full=A.may(s, 'fulladmin'), s=s)
