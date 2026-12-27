# -*- coding: utf-8 -*-
"""
The scheduler: certificates renewed and deployed by themselves.

One node works at a time. A lease in meta ('certs:leader' = {node, until,
vip}) says which: renewed every 30 s, it runs out after 90 s.

* One database (alone, or two nodes on one - ha_mode "shared"): the database
  is the judge. The lease is taken and kept with a conditional write (INSERT
  of a key not there, UPDATE ... WHERE v = what was read), so of two nodes
  asking at the same moment one wins. The node that holds the VIP address
  takes it over from one that does not; any node takes it once it ran out.
* Two databases (ha_mode "replicated"): each has a copy of the row, and a
  copy can be late - or not come at all while the replication is paused or
  broken - so the row cannot be the judge: both nodes would see a lease that
  ran out and both would lead. Who leads is decided by a rule both nodes
  reach alone: the node holding the VIP address; else the first by name of
  the nodes alive (engine ha_lead: heartbeats, and a node that sorts first
  and looks stale here asked in its own database). Only that node writes the
  lease, which then only says who it is. A node that should lead waits while
  the row names another node and has not run out (that one lets it go at its
  next look - 30 s - and the row's removal comes over); one that should not
  lets its lease go. Both lead only when neither can reach the other's
  database at all (a network cut between them) - see docs/high-availability.md.

A node trusts its own lead for LEASE_S - LEASE_EVERY seconds after it last
got it: one that cannot reach its database stops before another may start.

Every certs_check_min minutes the leader looks for what is due:

    auto_renew, and not_after - renew_days * 86400 <= now
    or inside the window the issuer suggests (ACME ARI, issuer.renewal_window):
        a moment chosen at random inside it, kept in certs.ari
    or never issued yet (state new)
    or failed, and past its wait (5 min doubled each time, certs_retry_max_h at most)

and for each starts a job: a new key (unless reuse_key), the CSR, the issuer
asked (each name proved by its challenge: challenge_map by the exact name,
then '*.parent', then the longest suffix; else the certificate's own
challenge), the certificate kept as the new current version, then every
enabled deployment run. A deployment that failed is tried again after its
own wait. Failures are events (and so syslog / SIEM / isemon), mails to
certs_notify_mail and SMS to certs_notify_sms, and alerts.

The DNS server of acme (dnsserver.DnsServer) runs on every node where
dns_server is on, started again when one of the dns_* settings changes.
"""
from __future__ import annotations

import ipaddress
import json
import os
import random
import re
import threading
import time
import traceback

from acmelib import engine as E
from acmelib.plugins import base
from acmelib.certs import compat
from acmelib.certs import store as S
from acmelib.certs import jobs, deployer, readiness, runtime

LEASE_KEY = 'certs:leader'
LEASE_S = 90
LEASE_EVERY = 30
ARI_EVERY = 6 * 3600
DNS_KEYS = ('dns_server', 'dns_listen', 'dns_port', 'dns_zone', 'dns_ns_names',
            'dns_ns_addresses', 'dns_soa_mail', 'dns_ttl', 'dns_static', 'dns_rate', 'dns_cache', 'dns_expose')
RENEWER = [None]


# ---------------------------------------------------------------------------
# Who leads
# ---------------------------------------------------------------------------
def vip_mine(store):
    """Does this node hold the cluster's VIP address now (False with none)."""
    try:
        if not E.CONFIG.get('ha_mode'):
            return False
        v = E.vip_conf(store)
        return bool(v.get('on')) and bool(E.vip_here(v.get('address')))
    except Exception:                                   # noqa: BLE001
        return False


def lease_read(store):
    got = S.jload(store.get_meta(LEASE_KEY), None)
    return got if isinstance(got, dict) else None


def replicated():
    return E.CONFIG.get('ha_mode') == 'replicated'


def vip_elsewhere(store):
    """Another node, alive, says it holds the VIP address."""
    try:
        if not E.CONFIG.get('ha_mode') or not E.vip_conf(store).get('on'):
            return False
        return any(n.get('alive') and not n.get('me') and (n.get('web') or {}).get('vip_here')
                   for n in E.ha_nodes(store))
    except Exception:                                   # noqa: BLE001
        return False


def vip_far(store):
    """Another node holds the VIP by its own database's word (1.0.44), though its heartbeat
    looks stale here - one way of the replication stopped, the network fine: this node led
    by name, the VIP's holder led too, and both renewed and deployed."""
    try:
        if not E.vip_conf(store).get('on'):
            return False
        for n in E.ha_nodes(store):
            if not n.get('me') and not n.get('alive') and E._alive_far(n['name']) and \
                    E.peer_vip_there(n['name']):
                return True
    except Exception:                                   # noqa: BLE001
        return False
    return False


def lease_swap(store, was_raw, new_raw):
    """The lease row from what was read to the new one, in one conditional
    statement: True when this write is the one that went in."""
    if was_raw is None:
        try:
            store.db.run('INSERT INTO meta (k, v) VALUES (?, ?)', (LEASE_KEY, new_raw))
            return True
        except Exception:                               # noqa: BLE001
            return False                                # another node made it first
    return bool(store.db.run('UPDATE meta SET v = ? WHERE k = ? AND v = ?',
                             (new_raw, LEASE_KEY, was_raw)))


def lease_tick(store):
    """Take or keep the lease where this node should. True: this node leads."""
    me = E.node_name()
    t = time.time()
    if E.no_lead_now(store):
        # The nodes cannot reach each other and this one stepped aside, or is not the
        # preferred one with split_renew on (1.0.14, docs/split-brain.md): it leads not.
        lease_drop(store)
        return False
    raw = store.get_meta(LEASE_KEY)
    cur = S.jload(raw, None)
    if not isinstance(cur, dict):
        cur = None
    vip = vip_mine(store)
    # Another node's lease in this node's time (clock_beat, 1.0.21): as written otherwise.
    live = bool(cur) and E.clock_their_time(store, cur.get('node'),
                                            float(cur.get('until') or 0)) >= t
    if replicated():
        want = vip or (not vip_elsewhere(store) and not vip_far(store) and
                       bool(E.ha_lead(store)))
        if not want:
            if cur and cur.get('node') == me:
                lease_drop(store)
            return False
        if live and cur.get('node') != me and not (vip and not cur.get('vip')):
            return False                # the other lets it go at its next look
        store.set_meta(LEASE_KEY, json.dumps({'node': me, 'until': t + LEASE_S, 'vip': vip,
                                              'at': t}))
        won = True
    else:
        take = not live or cur.get('node') == me or (vip and not cur.get('vip'))
        if not take:
            return False
        won = lease_swap(store, raw, json.dumps({'node': me, 'until': t + LEASE_S, 'vip': vip,
                                                 'at': t}))
        if not won:
            return False                # another node wrote it first
    if not cur or cur.get('node') != me or not live:
        store.add_event('certificates', '%s now renews and deploys the certificates%s' % (
            me, ' (it holds the VIP address)' if vip else ''))
    return won


def leader(store):
    """{'node', 'until', 'vip', 'me'} - who leads now, or None."""
    cur = lease_read(store)
    if not cur or E.clock_their_time(store, cur.get('node'),
                                     float(cur.get('until') or 0)) < time.time():
        return None
    cur['me'] = cur.get('node') == E.node_name()
    return cur


def lease_drop(store):
    """This node's lease let go (only if it is still this node's)."""
    raw = store.get_meta(LEASE_KEY)
    cur = S.jload(raw, None)
    if isinstance(cur, dict) and cur.get('node') == E.node_name():
        store.db.run('DELETE FROM meta WHERE k = ? AND v = ?', (LEASE_KEY, raw))


# ---------------------------------------------------------------------------
# What is due
# ---------------------------------------------------------------------------
def renew_days(row):
    return int(row.get('renew_days') or E.CONFIG.get('certs_renew_days') or 30)


def renew_window(row, na, nb=None):
    """How long before its end a certificate is renewed (1.0.44): its renew days - but no
    more than a third of its whole life. A 6-day certificate (Let's Encrypt's shortlived,
    an own CA's few days) was due the moment it was issued, and issued again every scan
    until the CA's limits refused it."""
    days = renew_days(row) * 86400
    try:
        life = float(na or 0) - float(nb or 0)
    except (TypeError, ValueError):
        life = 0
    if nb and life > 0:
        return min(days, life / 3.0)
    return days


def due_why(row, t=None, dual=True):
    """Why the certificate is due now, or '' when it is not - the main one, or
    (a dual certificate, `dual`: its source gives a twin) its twin."""
    return main_due(row, t) or (alt_due(row, t) if dual else '')


def alt_due(row, t=None):
    """Why the twin of a dual certificate is due on its own, or '': not issued
    yet, failed and past its wait, near its end, inside its ARI window."""
    t = t or time.time()
    if not row.get('key_type_alt') or not row.get('cert_pem') or row.get('csr_from'):
        return ''
    if not row.get('auto_renew') or row.get('enabled') == 0 or not row.get('issuer'):
        return ''
    # Every state the main one passes over too (1.0.45): a certificate waiting for approval,
    # declined, being deleted, held - its twin was renewed and deployed all the same.
    if row.get('state') in ('renewing', 'pending', 'revoked', 'disabled', 'new',
                            'pending-approval', 'declined', 'deleting', 'revoke-failed', 'held'):
        return ''
    what = 'the twin (%s)' % row['key_type_alt']
    if row.get('alt_state') == 'revoked':
        # revoked with the main one, the main one issued again since (1.0.48): a new twin is due
        return '%s was revoked' % what if float(row.get('alt_next_try') or 0) <= t else ''
    if row.get('alt_state') == 'failed':
        return '%s failed last time; the wait is over' % what \
            if float(row.get('alt_next_try') or 0) <= t else ''
    if not row.get('alt_cert_pem'):
        return '%s has not been issued yet' % what
    na = float(row.get('alt_not_after') or 0)
    if na - renew_window(row, na, row.get('alt_not_before')) <= t:
        return '%s ends in %s' % (what, E.human_span(max(0, na - t))) if na > t else \
            '%s has expired' % what
    ari = S.jload(row.get('alt_ari'), {}) or {}
    if ari.get('at') and float(ari['at']) <= t:
        return '%s is inside the renewal window its CA suggests (ARI)' % what
    return ''


def main_due(row, t=None):
    """Why the (main) certificate is due now, or '' when it is not."""
    t = t or time.time()
    if not row.get('auto_renew') or row.get('enabled') == 0 or not row.get('issuer'):
        return ''
    # A request of the portal not approved (1.0.19) is never issued by itself.
    # Being revoked to be deleted, or its revocation failed (1.0.23): asked to go away.
    if row.get('state') in ('renewing', 'pending', 'revoked', 'disabled', 'pending-approval',
                            'declined', 'deleting', 'revoke-failed', 'held'):
        return ''                       # held: added only, issued when asked (1.0.26)
    if row.get('state') == 'failed':
        return 'it failed last time; the wait is over' \
            if float(row.get('next_try') or 0) <= t else ''
    if not row.get('cert_pem'):
        return 'it has not been issued yet'
    if row.get('state') == 'due':
        # made due for a new issue: where its key is made changed (Key made by the device),
        # or its device lost the key its certificate was made for (devicekey.deploy_failed)
        return 'it is due for a new issue'
    na = float(row.get('not_after') or 0)
    if na - renew_window(row, na, row.get('not_before')) <= t:
        return 'it ends in %s' % E.human_span(max(0, na - t)) if na > t else 'it has expired'
    ari = S.jload(row.get('ari'), {}) or {}
    if ari.get('at') and float(ari['at']) <= t:
        return 'inside the renewal window its CA suggests (ARI)'
    return ''


# What the look reads of every certificate (hunt w6): not the certificates, chains and keys
# themselves - whether there is one is all it asks of them (main_due, alt_due), and a row it acts
# on is read whole again. Every PEM of 20000 certificates was 150 MB every five minutes.
_SCAN_BLOBS = ('cert_pem', 'chain_pem', 'key_sealed', 'alt_cert_pem', 'alt_chain_pem',
               'alt_key_sealed', 'csr_pending', 'csr_given')
_SCAN_COLS = []


def _scan_cols():
    if not _SCAN_COLS:
        from acmelib.certs import schema
        cols = re.findall(r'(\w+) \{', dict(schema.SCHEMA)['certs'])
        _SCAN_COLS.append(', '.join(
            [c for c in cols if c not in _SCAN_BLOBS] +
            ["CASE WHEN COALESCE(%s, '') = '' THEN NULL ELSE 'x' END AS %s" % (c, c)
             for c in _SCAN_BLOBS]))
    return _SCAN_COLS[0]


def _ari_stale(row, variant=''):
    """Whether ari_refresh would ask the issuer's renewal window of this row now."""
    ari = S.jload(row.get('alt_ari' if variant == 'alt' else 'ari'), {}) or {}
    try:
        return time.time() - float(ari.get('checked') or 0) >= ARI_EVERY
    except (TypeError, ValueError, AttributeError):
        return True


def ari_refresh(store, row, variant=''):
    """The renewal window the issuer suggests, asked at most every 6 hours - for
    the main certificate, or (`variant` 'alt') for the twin of a dual one."""
    # The row as it is now, and written only while it holds the certificate asked about (hunt
    # w1): read at the start of the look, a renewal that ended meanwhile had the window of the
    # one before written over its own - the new one renewed again at the old one's moment.
    row = S.cert_get(store, row['id']) or row
    pcol = 'alt_cert_pem' if variant == 'alt' else 'cert_pem'
    col, pem = ('alt_ari', row.get('alt_cert_pem')) if variant == 'alt' else \
        ('ari', row.get('cert_pem'))
    ari = S.jload(row.get(col), {}) or {}
    if time.time() - float(ari.get('checked') or 0) < ARI_EVERY or not pem:
        return

    def keep(value):
        store.db.run('UPDATE certs SET %s = ? WHERE id = ? AND %s = ?' % (col, pcol),
                     (json.dumps(value), row['id'], pem))
    irow = S.plugin_row(store, 'issuer', row.get('issuer'))
    if not irow:
        return
    ctx = runtime.RunContext(store, None, scope='issuer:%s' % irow['name'])
    try:
        win = S.plugin_instance(store, 'issuer', irow, ctx,
                                S.cert_over(row, 'issuer')).renewal_window(pem)
    except Exception as e:                              # noqa: BLE001
        ari['checked'] = time.time()
        ari['error'] = str(e)[:300]
        keep(ari)
        return
    ari['checked'] = time.time()
    ari.pop('error', None)
    if win and len(win) == 2 and win[0] and win[1]:
        start, end = float(win[0]), float(win[1])
        if (ari.get('start'), ari.get('end')) != (start, end) or not ari.get('at'):
            # A moment at random inside the window (RFC 9773 4.2); past its end, now.
            at = random.uniform(start, max(start, end)) if end > time.time() else time.time()
            ari.update(start=start, end=end, at=at)
    else:
        for k in ('start', 'end', 'at'):
            ari.pop(k, None)
    keep(ari)


# ---------------------------------------------------------------------------
# Renewing one
# ---------------------------------------------------------------------------
def _challenges(store, job, cert, names, contexts):
    """{name: Challenge instance} for every name, each challenge made once."""
    made, out = {}, {}
    for n in names:
        which = S.challenge_for(cert, n)
        if not which:
            raise base.PluginError('there is no way of proving %s: give the certificate a '
                                   'challenge (or one for that name)' % n, retry=False)
        if which not in made:
            crow = S.plugin_row(store, 'challenge', which)
            if not crow:
                raise base.PluginError('there is no challenge %s (for %s)' % (which, n),
                                       retry=False)
            if not crow.get('enabled', 1):
                raise base.PluginError('the challenge %s is switched off' % which,
                                       retry=False)
            cctx = runtime.RunContext(store, job, scope='challenge:%s' % crow['name'])
            contexts.append(cctx)
            made[which] = S.plugin_instance(store, 'challenge', crow, cctx,
                                            S.cert_over(cert, 'challenge', crow['name']))
        out[n] = made[which]
        jobs.step_in(job, '%s is proved by %s' % (n, which), scope='challenge:%s' % which)
    return out


def _revoked_keys(store, cert_id):
    """The public keys (pub_sha256) of the certificate's revoked versions (1.0.101): a request
    held at the source with one of them is never finished (CertRequest.no_held_key)."""
    out = set()
    try:
        from acmelib.certs import pki as _pki
        for v in store.db.rows('SELECT cert_pem FROM cert_versions WHERE cert_id = ? AND '
                               'revoked IS NOT NULL AND revoked <> 0 ORDER BY version DESC '
                               'LIMIT 20', (cert_id,)):
            try:
                out.add(_pki.cert_info(v['cert_pem'])['pub_sha256'])
            except Exception:                           # noqa: BLE001
                continue
    except Exception:                                   # noqa: BLE001
        pass
    try:
        # ...and those written in meta (1.0.102): after a configuration's import it has no
        # versions, and a key revoked there was taken for good again
        out |= S.revoked_keys_meta(store, cert_id)
    except Exception:                                   # noqa: BLE001
        pass
    return sorted(out)


# '<kind>-pending:<hash of the CA>:<the certificate>[:...]' (_source_common.pending_slot), and
# SSLmarket's and SSLS.cz's own '<kind>-pending:<the certificate>:<key family>' (1.0.101: missed).
HELD_RE = re.compile(r'-pending:(?:[0-9a-f]{12}:)?(\d+)(?::|$)')


def drop_held(store, job, cert, ctx, issuer):
    """The requests the source holds for this certificate with a key revoked dropped (1.0.101:
    revoked, the order held at the CA - with the key revoked - was finished by the next renewal),
    their DCV records taken away. One held for another key (a new one, asked since) stays: only
    acme's record of it would go, the order staying open at the CA - and the next renewal paid a
    second one. One whose key cannot be told goes. -> how many."""
    from acmelib.plugins.issuers import _source_common as sc
    from acmelib.plugins.issuers.acme import _unseal
    refused = {str(k).upper() for k in _revoked_keys(store, cert['id'])}
    n, contexts = 0, []
    try:
        held = ctx.kv_keys('')
    except Exception:                                   # noqa: BLE001
        return 0
    for key, v in sorted(held.items()):
        m = HELD_RE.search(str(key))
        if not m or int(m.group(1)) != int(cert['id']):
            continue
        if isinstance(v, str):
            v = sc.parse_json(v)
        v = v if isinstance(v, dict) else {}
        try:
            kp = _unseal(ctx, v['key'], key) if v.get('key') else None
        except Exception:                               # noqa: BLE001
            kp = None
        pub = sc._held_pub({'key_pem': kp, 'csr_pem': v.get('csr_pem')})
        if pub is not None and str(pub).upper() not in refused:
            job.step('the request %s held at the source is for another key (not revoked) - kept'
                     % (v.get('id') or v.get('order_id') or v.get('cert_id') or key))
            continue
        names = list(v.get('names') or S.jload(cert.get('names'), []) or [])
        challenges = {}
        if v.get('dcv'):
            try:
                challenges = _challenges(store, job, cert, names, contexts)
            except Exception as e:                      # noqa: BLE001
                job.step('the validation of the request held could not be made ready: %s' % e,
                         'warn')
        req = base.CertRequest(names=names, challenges=challenges, cert_id=cert['id'])
        try:
            sc._drop_held(ctx, key, req, v, issuer)
            hook = getattr(issuer, 'held_dropped', None)
            if callable(hook):
                hook(v)                 # its own list of those waiting (SSLmarket, SSLS.cz)
        except Exception as e:                          # noqa: BLE001
            job.step('the request held could not be dropped: %s' % e, 'warn')
            continue
        n += 1
        job.step('the request %s held at the source (with the key revoked) dropped'
                 % (v.get('id') or v.get('order_id') or v.get('cert_id') or key), 'ok')
    for c in contexts:
        try:
            c.tidy()
        except Exception:                               # noqa: BLE001
            pass
    return n


def _name_typed(pki, t, v):
    """(type, value) of a name as a certificate or a request has it, compared alike: DNS
    lowercase without the last dot (IDN as xn--), an e-mail address and a UPN lowercase whole
    (AD CS gives them as the directory spells them), an IP address written one way."""
    v = str(v or '').strip()
    if t == 'DNS':
        try:
            return 'DNS', pki._idna(v)
        except Exception:                               # noqa: BLE001
            return 'DNS', v.rstrip('.').lower()
    if t == 'IP':
        try:
            return 'IP', str(ipaddress.ip_address(v.strip('[]')))
        except ValueError:
            return 'IP', v.lower()
    if t in ('email', 'UPN'):
        local, _, dom = v.rpartition('@')
        return t, ('%s@%s' % (local, dom.rstrip('.')) if local else v).lower()
    return t, v


SAN_KINDS = ('DNS', 'IP', 'email', 'URI', 'UPN')


def _www_twin(t, v, asked):
    """Whether (t, v) is a name a commercial CA adds by itself: the www. twin of a DNS name
    asked for (www.x for x, x for www.x), or x to a certificate for *.x."""
    if t != 'DNS':
        return False
    twin = v[4:] if v.startswith('www.') else 'www.' + v
    return ('DNS', twin) in asked or ('DNS', '*.' + v) in asked


def issued_names_refused(pki, cert_pem, sans):
    """Words why the names of an issued certificate are not the ones asked for (1.0.102) -
    None where they are. A name asked for and missing (a DNS name or an IP address), or a name
    no one asked for (but the www. twin of one a commercial CA adds), refuses it: what the CA
    put in would have been deployed for names nobody proved or wanted."""
    asked = set()
    for n in sans or []:
        try:
            t, v = pki.classify_name(n)
        except Exception:                               # noqa: BLE001
            continue
        asked.add(_name_typed(pki, t, v))
    if not asked:
        return None
    info = pki.cert_info(cert_pem)
    got = {_name_typed(pki, t, v) for t, v in (info.get('san') or []) if t in SAN_KINDS}
    if not got:
        return ('the certificate has no subjectAltName (only the subject %s) - clients take its '
                'names from there alone' % (info.get('subject_dn') or '-'))
    missing = sorted(v for t, v in asked - got if t in ('DNS', 'IP'))
    extra = sorted(v for t, v in got - asked if not _www_twin(t, v, asked))
    if missing or extra:
        # whole sentences, each one translated as it is (not pieces joined)
        if missing and extra:
            return 'its names are not the ones asked for: %s missing, %s not asked for' % (
                ', '.join(missing), ', '.join(extra))
        if missing:
            return 'its names are not the ones asked for: %s missing' % ', '.join(missing)
        return 'its names are not the ones asked for: %s not asked for' % ', '.join(extra)
    return None


def _issued_checked(pki, job, irow, cert_pem, given_chain, chain, sans, what=''):
    """What an issuer gave back, checked before it is kept (1.0.102): its names are the ones
    asked for, and it is signed by the certificate above it in the chain it came with. Refused
    in words (not tried again by itself: the same CA gives the same)."""
    why = issued_names_refused(pki, cert_pem, sans)
    if why:
        raise base.PluginError('the certificate %s gave is refused - %s' % (irow['name'], why),
                               retry=False)
    info = pki.cert_info(cert_pem)
    if info.get('self_signed'):
        return
    if not chain:
        if given_chain:
            raise base.PluginError('the certificate %s gave is refused - none of the %d '
                                   'certificate(s) of the chain it came with issued it'
                                   % (irow['name'], len(given_chain)), retry=False)
        job.step('%s%s gave no chain: whose signature the certificate bears could not be '
                 'checked' % (what, irow['name']), 'warn')
        return
    ok, said = pki.signed_by(cert_pem, chain[0])
    if not ok:
        raise base.PluginError('the certificate %s gave is refused - it does not verify against '
                               'the chain it came with (%s): not signed by %s'
                               % (irow['name'], said, pki.cert_info(chain[0])['subject_dn']),
                               retry=False)


# An issued certificate the database would not take (hunt w8): SQLite locked, PostgreSQL
# restarted, MariaDB gone a minute - save_version raised and the certificate the CA had just
# made (a paid one, or one of Let's Encrypt's few a week) was thrown away; the next try
# ordered it again. Now the save is tried again for half a minute, and then the certificate
# (its key sealed) is kept in a file of its own: the next try saves that one, the CA not
# asked again.
SAVE_WAITS = (1, 2, 4, 8, 15)


def _unsaved_path(cert_id, variant):
    return os.path.join(str(E.STATE_DIR), 'certs-unsaved', '%d-%s.json' % (
        int(cert_id), 'alt' if variant == 'alt' else 'main'))


def _unsaved_bind(cert_id, variant):
    return 'certs:unsaved:%d:%s' % (int(cert_id), 'alt' if variant == 'alt' else 'main')


def _unsaved_ident(cert):
    """Which certificate a kept file is of: its number, name and making (a number used again by
    another one later never takes it)."""
    return '%s|%s|%s' % (cert.get('id'), cert.get('name'), cert.get('created'))


def _unsaved_keep(cert, variant, pem, chain, key):
    """The certificate written whole (a file of its own, renamed into place) - its path."""
    cert_id = int(cert['id'])
    path = _unsaved_path(cert_id, variant)
    os.makedirs(os.path.dirname(path), 0o700, exist_ok=True)
    data = json.dumps({'cert_pem': pem, 'chain': list(chain or []), 'at': time.time(),
                       'of': _unsaved_ident(cert),
                       'key': E.seal_secret(key, _unsaved_bind(cert_id, variant)) if key else ''})
    part = path + '.part'
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(part, path)
    except BaseException:
        try:
            os.unlink(part)
        except OSError:
            pass
        raise
    return path


def _unsaved_drop(cert_id, variant):
    try:
        os.unlink(_unsaved_path(cert_id, variant))
    except OSError:
        pass


def _unsaved_take(store, job, cert, sans, key_type, given_csr, what=''):
    """(cert_pem, chain, key, info, {}) kept by a try whose save failed - when it is still
    good for this certificate as it is asked now - else None (a file no longer fitting is
    removed)."""
    variant = 'alt' if what else 'main'
    path = _unsaved_path(cert['id'], variant)
    if not os.path.exists(path):
        return None
    why = ''
    try:
        from acmelib.certs import pki
        with open(path) as f:
            got = json.load(f)
        pem = str(got.get('cert_pem') or '')
        chain = [str(p) for p in got.get('chain') or []]
        key = E.unseal_secret(got['key'], _unsaved_bind(cert['id'], variant)) \
            if got.get('key') else None
        info = pki.cert_info(pem)
        fp = S.info_of(pem).get('sha256') or ''
        if got.get('of') != _unsaved_ident(cert):
            why = 'it is of another certificate'
        elif fp and store.db.value('SELECT COUNT(*) FROM cert_versions WHERE cert_id = ? AND '
                                 'fingerprint = ?', (cert['id'], fp), 0):
            why = 'saved already'
        elif float(info.get('not_after') or 0) < time.time() + 86400:
            why = 'it runs out'
        elif issued_names_refused(pki, pem, sans):
            why = 'its names are not the ones asked for now'
        elif given_csr:
            if key or info.get('pub_sha256') != pki.csr_info(given_csr, msext_ok=True).get(
                    'sha256'):
                why = 'not for the key of the CSR'
        elif not key or pki.key_matches(pem, key) is False or \
                pki.key_info(key)['key_type'] != key_type or \
                str(info.get('pub_sha256') or '').upper() in \
                {str(k).upper() for k in _revoked_keys(store, cert['id'])}:
            why = 'its key is not the one asked for now'
    except Exception as e:                              # noqa: BLE001
        why = 'it does not read (%s)' % e
    if why:
        job.step('%sthe certificate kept when the database did not take it is not used - %s'
                 % (what, why), 'warn')
        _unsaved_drop(cert['id'], variant)
        return None
    job.step('%sthe certificate issued at the last try, which the database did not take then, '
             'is saved now - the CA is not asked again' % what, 'ok')
    return pem, chain, (None if given_csr else key), S.info_of(pem), {}


def _saved(store, job, cert, variant, save, pem, chain, key):
    """save() - tried again while the database is in trouble; at last the certificate kept in
    a file for the next try. The version saved."""
    waits = list(SAVE_WAITS)
    tried = False
    while True:
        try:
            if tried:
                # its answer lost, the save may have been done all the same: not twice
                fp = S.info_of(pem).get('sha256') or ''
                done = store.db.value('SELECT version FROM cert_versions WHERE cert_id = ? AND '
                                      'fingerprint = ? AND variant = ?',
                                      (cert['id'], fp, 'alt' if variant == 'alt' else ''),
                                      None) if fp else None
                if done is not None:
                    _unsaved_drop(cert['id'], variant)
                    return int(done)
            tried = True
            version = save()
        except Exception as e:
            if not E.db_trouble(e):
                raise
            if waits:
                wait = waits.pop(0)
                job.step('the database did not take the new certificate (%s) - tried again in '
                         '%d s' % (str(e)[:200], wait), 'warn')
                time.sleep(wait)
                continue
            try:
                path = _unsaved_keep(cert, variant, pem, chain, key)
                job.step('the database did not take the new certificate: it is kept in %s and '
                         'saved at the next try, the CA not asked again' % path, 'bad')
            except Exception as e2:                     # noqa: BLE001
                job.step('the new certificate could not be kept in a file either: %s' % e2,
                         'bad')
            raise
        _unsaved_drop(cert['id'], variant)
        return version


def _issue_one(store, job, cert, irow, issuer, names, profile, challenges, key_type,
               kept_key, previous, what='', ref=None):
    """One certificate of `key_type` from the issuer: a key (or `kept_key`), a CSR,
    issue(), the chain put in order, the key checked. -> (cert_pem, chain, key, info,
    issued_info). `ref`: the source's own id of the certificate (imported from it) -
    its order is the one reissued."""
    pki = S.pki()
    given = str(cert.get('csr_given') or '').strip()
    device = str(cert.get('csr_from') or '').strip()
    subject = profile.get('subject') or {}
    # Every subjectAltName: the names (proved) and the e-mail and URI ones of the profile;
    # the common name its own where the profile says one (compat.py: where allowed).
    sans = S.sans_of(names, profile)
    if given or not device:
        # issued at the last try, the database not taking it then (hunt w8)
        taken = _unsaved_take(store, job, cert, sans, key_type, given, what)
        if taken:
            return taken
    if not given:
        # 1.0.177: a common name the source refuses for sure (an AD CS CA's own name) said
        # before a key is made - on a device it stayed there at every try
        check = getattr(issuer, 'subject_refused', None)
        if callable(check):
            check(str(subject.get('CN') or cert.get('cn') or names[0]))
    if device and not given:
        # The key made by the device (certs.csr_from, devicekey.py): a fresh CSR from the
        # target's device at every issue - then used as one sent in; the key never here.
        from acmelib.certs import devicekey
        subject = dict(subject)
        subject.setdefault('CN', cert.get('cn') or names[0])
        ci = devicekey.csr_for(store, job, cert, names, sans, subject, key_type, profile,
                               needs_challenge=bool(getattr(issuer, 'needs_challenge', False)),
                               what=what)
        given = ci['pem']
        key_pem = ''
        csr_pem, csr_der = ci['pem'], ci['der']
        profile = dict(profile, csr_given=True, device_key=device)
    elif given:
        # A CSR sent in (a request profile, 1.0.17): its key stays with whoever made it -
        # the same CSR at every renewal; the subject the profile says, the names checked.
        key_pem = ''
        job.step('%sthe CSR sent in is used - its own key, which acme does not hold' % what)
        # msExtReq taken (1.0.102: refused when a CSR comes in, never in one kept from before)
        ci = pki.csr_info(given, msext_ok=True)
        csr_pem, csr_der = ci['pem'], ci['der']
        subject = dict(subject)
        subject.setdefault('CN', cert.get('cn') or names[0])
        profile = dict(profile, csr_given=True)
    else:
        key_pem = kept_key
        if key_pem:
            job.step('%sthe key it has is kept (reuse_key)' % what)
        else:
            key_pem = pki.make_key(key_type)
            job.step('%sa new %s key made' % (what, key_type))
        job.check()
        csr = pki.make_csr(key_pem, sans, subject=subject or None,
                           must_staple=bool(profile.get('must_staple')), eku=profile.get('eku'))
        csr_pem, csr_der = (csr if isinstance(csr, (tuple, list)) else (csr, b''))
    req = base.CertRequest(names=names, sans=sans, key_type=key_type, key_pem=key_pem,
                           csr_pem=csr_pem,
                           csr_der=csr_der, subject=subject, days=profile.get('days'),
                           profile=profile, challenges=challenges,
                           previous=previous or None, cert_id=cert['id'], ref=ref or None,
                           no_held_key=_revoked_keys(store, cert['id']))
    if ref:
        job.step('%sthe source\'s own certificate %s is renewed (imported from %s)'
                 % (what, ref, irow['name']))
    job.check()
    try:
        issued = issuer.issue(req)
    except base.PluginError as e:
        # 1.0.175: the CA refused the request for good (not held, not to try again as it is):
        # the CSR the device made is not used again - the next try asks the device for a new
        # one (a CA that refused its subject refused it again at every try, 0x80094001)
        if device and profile.get('device_key') and not getattr(e, 'retry', True):
            try:
                store.db.update('certs', cert['id'], {'csr_pending': None})
                job.step('%sthe CA refused this request: the next try asks the device of %s for '
                         'a new key and CSR' % (what, device), 'warn')
            except Exception:                           # noqa: BLE001
                pass
        raise
    # no stop asked between the CA's answer and the version saved (1.0.51): stopped there, the
    # certificate issued was thrown away
    if not issued or not getattr(issued, 'cert_pem', None):
        raise base.PluginError('%s gave no certificate' % irow['name'])
    key_out = None if given else (issued.key_pem or key_pem)
    chain = list(issued.chain_pems or [])
    try:
        ordered = pki.order_chain(issued.cert_pem, chain)
        if isinstance(ordered, (list, tuple)) and ordered:
            chain = [p for p in ordered if p.strip() != issued.cert_pem.strip()]
        elif hasattr(pki, 'complete_chain') and not pki.cert_info(issued.cert_pem).get(
                'self_signed'):
            # none of the chain the CA gave issued the certificate (1.0.199): its issuer
            # fetched from the address the certificate names, the rest built on it
            got, notes = pki.complete_chain(issued.cert_pem, chain)
            for n in notes:
                job.step('%sthe chain %s gave does not fit the certificate - %s'
                         % (what, irow['name'], n), 'warn' if not got else 'info')
            if got:
                chain = [p for p in got if p.strip() != issued.cert_pem.strip()]
    except Exception as e:                              # noqa: BLE001
        job.step('the chain could not be put in order: %s' % e, 'warn')
    _issued_checked(pki, job, irow, issued.cert_pem, list(issued.chain_pems or []), chain, sans,
                    what)
    if given:
        if pki.cert_info(issued.cert_pem).get('pub_sha256') != ci.get('sha256'):
            raise base.PluginError('the certificate %s gave is not for the key of the CSR %s'
                                   % (irow['name'], 'the device of %s made' % device
                                      if device else 'sent in'))
        return issued.cert_pem, chain, None, S.info_of(issued.cert_pem), dict(issued.info or {})
    try:
        if pki.key_matches(issued.cert_pem, key_out) is False:
            raise base.PluginError('the certificate %s gave does not belong to the key'
                                   % irow['name'])
    except base.PluginError:
        raise
    except Exception as e:                              # noqa: BLE001
        job.step('whether the key fits could not be checked: %s' % e, 'warn')
    info = S.info_of(issued.cert_pem)
    return issued.cert_pem, chain, key_out, info, dict(issued.info or {})


def _ari_of(info, issued_info):
    ari = {}
    if issued_info.get('ari_id') or info.get('ari_id'):
        ari['id'] = issued_info.get('ari_id') or info.get('ari_id')
    return ari


def _until(info):
    return time.strftime('%Y-%m-%d', time.gmtime(info['not_after'])) \
        if info.get('not_after') else '?'


def _twin(store, job, cert, irow, issuer, names, profile, challenges, by):
    """The twin of a dual certificate issued and kept. (version, until)."""
    alt_type = cert['key_type_alt']
    kept = S.cert_key(cert, 'alt') if cert.get('reuse_key') and cert.get('alt_key_sealed') \
        else None
    # Revoked, the twin's key is not used again (1.0.88: tried again alone after the twin of
    # "Revoke and issue a new one" failed, the main one had a new key and the twin took its
    # compromised one back)
    if kept and (str(cert.get('alt_state') or '') in ('revoked', 'revoke-failed') or
                 store.db.value("SELECT revoked FROM cert_versions WHERE cert_id = ? AND "
                                "version = ? AND variant = 'alt'",
                                (cert['id'], cert.get('alt_version') or 0), None)):
        job.step('the twin: a new key - the one before was revoked')
        kept = None
    job.step('the twin: the same names with a %s key%s' % (
        alt_type, ' - the names proved for the first one are used again'
        if issuer.needs_challenge else ''))
    pem, chain, key, info, iinfo = _issue_one(
        store, job, cert, irow, issuer, names, profile, challenges, alt_type, kept,
        cert.get('alt_cert_pem'), 'the twin: ')     # ARI 'replaces': its own one only
    version = _saved(store, job, cert, 'alt', lambda: S.save_alt(
        store, cert['id'], pem, chain, key, 'renewal' if cert.get('alt_cert_pem') else 'issue',
        by, info=info, extra={'alt_ari': json.dumps(_ari_of(info, iinfo))}), pem, chain, key)
    until = _until(info)
    job.step('the twin issued: version %d, %s, serial %s, valid until %s' % (
        version, alt_type, info.get('serial') or '?', until), 'ok')
    store.add_event('certificates', '%s: its twin (%s) %s (version %d, until %s)' % (
        cert['name'], alt_type, 'renewed' if cert.get('alt_cert_pem') else 'issued', version,
        until))
    return version, until


def _twin_failed(store, job, cert, e):
    """The twin did not come: the main one counts all the same. Words said."""
    why = str(e) if isinstance(e, base.PluginError) else '%s: %s' % (type(e).__name__, e)
    wait = S.alt_failed(store, cert['id'], why, getattr(e, 'retry_after', 0))
    try:
        e._alt_counted = True           # counted here: not again where the job fails (1.0.96)
    except Exception:                                   # noqa: BLE001
        pass
    words = 'the twin (%s) failed: %s - tried again in %s' % (cert.get('key_type_alt'), why,
                                                              E.human_span(wait))
    job.step(words, 'bad')
    store.add_event('certificates', '%s: %s' % (cert['name'], words), 'bad')
    notify(store, 'renew-alt:%s' % cert['id'], 'The twin of %s failed' % cert['name'], why)
    return words


def renew_cert(store, job, cert_id, force=False, by='', only=None):
    """Issue or renew one certificate, then deploy it. (ok, words).

    A dual certificate (key_type_alt, from a source that gives a twin) is issued
    twice in the one job: the main key type, then the twin - two keys, two CSRs,
    two orders; for ACME the second order finds the names proved already, so no
    challenge is put in place twice, and they are all cleaned up once. When the
    twin fails, the main one counts (kept, deployed) and the twin is tried again
    after its own wait. `only` 'alt': the twin alone (it was due, the main one not)."""
    cert = S.cert_need(store, cert_id)
    if not cert.get('issuer'):
        raise base.PluginError('%s has no issuer: it was imported, or is answered by a CSR - '
                               'nothing to renew it with' % cert['name'], retry=False)
    if cert.get('enabled') == 0:
        # Switched off (1.0.79): refused here, whatever asks - revoke with a new one at once and
        # the command line issued and deployed it, and left it "ok", switched off
        raise base.PluginError('%s is switched off: switch it on to renew it' % cert['name'],
                               retry=False)
    held = E.split_issue_refused()
    if held:
        # Not on both halves of a split cluster (1.0.14): two versions, a paid one twice.
        raise base.PluginError(held)
    if only == 'alt' and not cert.get('cert_pem'):
        only = None
    if only == 'alt' and cert.get('csr_from'):
        # its key made by a device: one key, no twin (devicekey.save_problem) - the device is
        # never asked for a second key, which would replace the one it holds
        return True, 'its key is made by the device of %s: it has no twin' % cert['csr_from']
    contexts = []
    # Never past the approval (1.0.45), whoever asks - the command line issued them too; nor
    # one whose request needed an approval it never had (1.0.106: a CSR given out or a
    # certificate imported took it out of the wait, and this issued it).
    was = cert.get('state')
    unapproved = S.unapproved_why(store, cert)
    if unapproved:
        raise base.PluginError(unapproved, retry=False)
    if only != 'alt' and cert.get('cert_pem'):
        # its request profile ends (1.0.138, docs/request-profiles.md): its successor's now
        from acmelib.certs import reqprofiles_more as _rpm
        cert = _rpm.migrate_on_renew(store, job, cert) or cert
    try:
        # Its version revoked (1.0.51): a renewal after a revoke that failed once is 'failed',
        # not 'revoked' any more - the key it holds is the revoked one all the same.
        key_out = bool(store.db.value('SELECT revoked FROM cert_versions WHERE cert_id = ? AND '
                                      'version = ?', (cert['id'], cert.get('version') or 0)))
        if key_out and cert.get('csr_given') and cert.get('cert_pem'):
            # a new CSR sent since (a new key): the revoked one's key is not this one
            from acmelib.certs import pki as _pk
            key_out = _pk.csr_info(cert['csr_given'], strict=False).get('pub_sha256') == \
                _pk.cert_info(cert['cert_pem']).get('pub_sha256')
    except Exception:                                   # noqa: BLE001
        key_out = False
    if not key_out and cert.get('cert_pem'):
        # its key written as revoked (1.0.102): a certificate put in from a configuration's
        # file has no versions - the UPDATE of its version at the revoke changed nothing
        try:
            from acmelib.certs import pki as _pk
            mine = str(_pk.cert_info(cert['cert_pem']).get('pub_sha256') or '').upper()
            key_out = bool(mine) and mine in S.revoked_keys_meta(store, cert['id'])
            if key_out and cert.get('csr_given'):
                key_out = str(_pk.csr_info(cert['csr_given'], strict=False).get(
                    'pub_sha256') or '').upper() == mine
        except Exception:                               # noqa: BLE001
            pass
    if (was == 'revoked' or key_out) and cert.get('csr_given'):
        # Its key is the CSR's, and acme cannot make another: a new CSR is needed.
        raise base.PluginError('%s was revoked and is issued for a CSR sent in: send a new CSR '
                               '(a new key) - the same one is not used again' % cert['name'],
                               retry=False)
    if was == 'revoked' or key_out:
        # The one revoked may have gone because its key got out: never that key again.
        cert = dict(cert, reuse_key=0)
        job.step('it was revoked: a new key, whatever "keep the key" says')
    if only != 'alt':
        store.db.update('certs', cert['id'], {'state': 'renewing', 'state_at': time.time(),
                                              'last_try': time.time()})
    try:
        irow = S.plugin_row(store, 'issuer', cert['issuer'])
        if not irow:
            raise base.PluginError('there is no issuer %s' % cert['issuer'], retry=False)
        if not irow.get('enabled', 1):
            raise base.PluginError('the issuer %s is switched off' % irow['name'], retry=False)
        names = S.jload(cert.get('names'), []) or []
        if not names:
            raise base.PluginError('%s has no names' % cert['name'], retry=False)
        ctx = runtime.RunContext(store, job, scope='issuer:%s' % irow['name'])
        contexts.append(ctx)
        issuer = S.plugin_instance(store, 'issuer', irow, ctx, S.cert_over(cert, 'issuer'))
        if S.cert_over(cert, 'issuer'):
            job.step('its own settings of %s: %s' % (irow['name'], ', '.join(
                '%s=%s' % (k, v) for k, v in sorted(S.cert_over(cert, 'issuer').items()))))
        twin = bool(cert.get('key_type_alt')) and not cert.get('csr_given') and \
            not cert.get('csr_from')
        if twin and not issuer.can_dual():
            job.step('%s gives no twin (a second certificate with a %s key)%s - only the %s one '
                     'is issued' % (irow['name'], cert['key_type_alt'],
                                    ' unless "%s" is on' % issuer.dual_field
                                    if issuer.dual_field else '',
                                    cert.get('key_type') or 'ec-256'), 'warn')
            twin = False
            if only == 'alt':
                return True, 'the source gives no twin'
        job.step('%s %s for %s from %s (%s)%s' % (
            'renewing' if cert.get('cert_pem') else 'issuing',
            'the twin of %s' % cert['name'] if only == 'alt' else cert['name'],
            ', '.join(names), irow['name'], irow['kind'],
            ' - dual: %s and %s' % (cert.get('key_type') or 'ec-256', cert['key_type_alt'])
            if twin else ''))
        if any(n.startswith('*.') for n in names) and not issuer.wildcards:
            raise base.PluginError('%s gives no wildcard certificates' % irow['name'], retry=False)
        if not issuer.ip_names and any(':' in n or n.replace('.', '').isdigit() for n in names):
            raise base.PluginError('%s gives no certificates for IP addresses' % irow['name'],
                                   retry=False)
        # What does not fit (acmelib/certs/compat.py) fails here in its words - the CA is
        # not asked to refuse it (the twin of a source without one is only said, above).
        probs = [p for p in compat.check_cert(store, cert) if p['key'] != 'twin']
        if probs:
            raise base.PluginError('it does not fit together: %s' % compat.words(probs),
                                   retry=False)
        # The first certificate, or after a failed validation: what the validation
        # needs is checked first, and the CA is not asked while something is missing
        # (Let's Encrypt counts failed validations) - certs_precheck.
        if issuer.needs_challenge and only != 'alt' and readiness.precheck_due(store, cert):
            readiness.precheck(store, job, cert, names)
        profile = S.jload(cert.get('profile'), {}) or {}
        challenges = _challenges(store, job, cert, names, contexts) \
            if issuer.needs_challenge else {}
        if only == 'alt':
            try:
                version, until = _twin(store, job, cert, irow, issuer, names, profile,
                                       challenges, by)
            except jobs.JobStopped:
                raise
            except Exception as e:
                if getattr(job, 'cancelled', None) and job.cancelled():
                    raise jobs.JobStopped(str(e) or 'stopped') from e   # a stop (1.0.88)
                cert = S.cert_need(store, cert_id)
                _twin_failed(store, job, cert, e)
                raise
            job.version = version
            E.split_note(store, 'renew', cert['name'], 'renew:%s' % cert['id'])
            store.db.update('cert_issuers', irow['id'], {'last_ok': time.time(),
                                                         'last_error': ''})
            for c in contexts:
                c.tidy()
            contexts = []
            ok, said = deployer.run_deploys(store, job, cert['id'])
            if not ok:
                notify(store, 'deploy:%s' % cert['id'], 'Deploying %s failed' % cert['name'],
                       said)
            return ok, 'the twin: version %d, valid until %s; %s' % (version, until, said)
        key_type = cert.get('key_type') or 'ec-256'
        kept = S.cert_key(cert) if cert.get('reuse_key') and cert.get('key_sealed') and \
            not cert.get('csr_from') else None
        if kept:
            # The key kept only while it is of the key type asked (1.0.48): changed to rsa-2048,
            # the certificate came out ec-256 again - past a request profile's key types too.
            try:
                from acmelib.certs import pki as _pki
                if _pki.key_info(kept)['key_type'] != key_type:
                    job.step('a new key: the one kept is %s, %s is asked for'
                             % (_pki.key_info(kept)['key_type'], key_type))
                    kept = None
                elif str(_pki.key_info(kept)['pub_sha256']).upper() in \
                        {str(k).upper() for k in _revoked_keys(store, cert['id'])}:
                    # a key once revoked never kept (1.0.102)
                    job.step('a new key: the one kept was revoked')
                    kept = None
            except Exception:                           # noqa: BLE001
                kept = None
        pem, chain, key_out, info, iinfo = _issue_one(
            store, job, cert, irow, issuer, names, profile, challenges, key_type, kept,
            cert.get('cert_pem'), ref=cert.get('issuer_ref'))
        extra = {'ari': json.dumps(_ari_of(info, iinfo)), 'csr_pending': None}
        if cert.get('issuer_ref') and iinfo.get('ref') and \
                str(iinfo['ref']) != str(cert['issuer_ref']):
            # The source used another order (a new one, paid): that one is renewed next.
            extra['issuer_ref'] = str(iinfo['ref'])[:190]
            job.step('the source\'s certificate is %s from now on' % extra['issuer_ref'])
        if info.get('cn'):
            extra['cn'] = str(info['cn'])[:190]
        version = _saved(store, job, cert, 'main', lambda: S.save_version(
            store, cert['id'], pem, chain, key_out, 'renewal' if cert.get('cert_pem') else 'issue',
            by, info=info, extra=extra), pem, chain, key_out)
        if str(cert.get('csr_from') or '').strip() and \
                not str(cert.get('csr_given') or '').strip():
            # for the CSR its device made (_issue_one): recorded on the version (1.0.96)
            from acmelib.certs import devicekey
            devicekey.made_by_device(store, cert['id'], version, cert['csr_from'])
        job.version = version
        auto_was = store.get_meta(S.CERT_META['revauto'] % int(cert['id']))
        if auto_was is not None:
            # issued again after a revoke (1.0.102): renewed by itself again if it was before -
            # "Renew now" after a revoke left it "by hand" for good
            store.db.update('certs', cert['id'], {'auto_renew': 1 if auto_was == '1' else 0})
            store.db.run('DELETE FROM meta WHERE k = ?',
                         (S.CERT_META['revauto'] % int(cert['id']),))
        store.db.update('cert_issuers', irow['id'], {'last_ok': time.time(), 'last_error': ''})
        readiness.mark(store, cert['id'], False)
        until = _until(info)
        job.step('issued: version %d, serial %s, valid until %s' % (
            version, info.get('serial') or '?', until), 'ok')
        store.add_event('certificates', '%s %s (version %d, until %s)' % (
            cert['name'], 'renewed' if cert.get('cert_pem') else 'issued', version, until))
        if not cert.get('cert_pem') and store.get_meta('certs:portal:%d' % int(cert['id'])):
            try:                                    # the first one of a portal's request
                from acmelib.certs import portal as _portal
                _portal.tell(store, cert['id'], 'issued')
            except Exception as e:                  # noqa: BLE001
                job.step('the person who asked could not be told: %s' % e, 'warn')
        E.split_note(store, 'renew', cert['name'], 'renew:%s' % cert['id'])
        twin_said = ''
        if twin:
            try:
                # The row read again - with this renewal's own reuse_key (1.0.45): revoked, the
                # main one took a new key and the twin its compromised one again.
                v2, _u2 = _twin(store, job, dict(S.cert_need(store, cert_id),
                                                 reuse_key=cert.get('reuse_key')),
                                irow, issuer, names,
                                profile, challenges, by)
                job.version = v2
            except jobs.JobStopped:
                raise
            except Exception as e:                      # noqa: BLE001
                if getattr(job, 'cancelled', None) and job.cancelled():
                    raise jobs.JobStopped(str(e) or 'stopped') from e   # a stop (1.0.88)
                twin_said = _twin_failed(store, job, S.cert_need(store, cert_id), e)
        for c in contexts:
            c.tidy()
        contexts = []
        ok, said = deployer.run_deploys(store, job, cert['id'])
        words = 'version %d, valid until %s; %s' % (version, until, said)
        if not ok:
            notify(store, 'deploy:%s' % cert['id'], 'Deploying %s failed' % cert['name'], said)
        if twin_said:
            return False, words + '; ' + twin_said
        return ok, words
    except Exception as e0:
        # A stop said by a module as an error ("stopped", "the job was stopped", 1.0.88): a
        # stop, not a failure - no fail counted, no backoff, no "Renewing failed" notice on every
        # restart that cut a renewal short
        stopped = isinstance(e0, jobs.JobStopped) or bool(getattr(job, 'cancelled', None) and
                                                          job.cancelled())
        if not stopped:
            return _renew_failed(store, job, cert_id, only, e0)
        if only != 'alt':
            now = S.cert_get(store, cert['id']) or {}
            if str(now.get('version') or '') != str(cert.get('version') or '') and now.get('cert_pem'):
                # Stopped after the new version was saved (1.0.48) - in the twin, the
                # deployments, a restart: it is that version's, not the old state's. "failed"
                # over a new version had it ordered again; "new" left its deployments undone.
                if now.get('state') in ('renewing', 'deploying', None, ''):
                    store.db.update('certs', cert['id'], {'state': 'ok', 'state_at': time.time()})
            else:
                store.db.update('certs', cert['id'], {
                    'state': was if was != 'renewing' else 'failed', 'state_at': time.time()})
        if isinstance(e0, jobs.JobStopped):
            raise
        raise jobs.JobStopped(str(e0) or 'stopped') from e0
    finally:
        for c in contexts:
            c.tidy()


def _renew_failed(store, job, cert_id, only, e):
    """A renewal that failed: counted, waited for, said. Raises e again."""
    if True:
        cert = S.cert_need(store, cert_id)
        if cert.get('state') == 'renewing':
            why = str(e) if isinstance(e, base.PluginError) else '%s: %s' % (type(e).__name__, e)
            fails = int(cert.get('fails') or 0) + 1
            wait = S.backoff(fails)
            try:
                # as long as the CA says (1.0.51): a rate limit for a week was asked every
                # few hours, each time refused
                wait = max(wait, min(float(getattr(e, 'retry_after', 0) or 0), 30 * 86400))
            except (TypeError, ValueError):
                pass
            store.db.update('certs', cert['id'], {
                'state': 'failed', 'state_at': time.time(), 'fails': fails,
                'last_error': why[:2000], 'next_try': time.time() + wait})
            job.step('tried again in %s' % E.human_span(wait), 'warn')
            # an issue, not a renewal, for one never issued (1.0.96: "renewing x failed" for a
            # certificate the job issued for the first time)
            first = not cert.get('cert_pem') and not cert.get('not_after')
            store.add_event('certificates', '%s %s failed: %s' % (
                'issuing' if first else 'renewing', cert['name'], why), 'bad')
            readiness.mark(store, cert['id'], readiness.failed_on_validation(e))
            try:
                irow = S.plugin_row(store, 'issuer', cert['issuer'])
                if irow and not isinstance(e, readiness.NotReady):
                    store.db.update('cert_issuers', irow['id'], {'last_error': why[:2000]})
            except Exception:                           # noqa: BLE001
                pass
            notify(store, 'renew:%s' % cert['id'], 'Renewing %s failed' % cert['name'], why)
        elif only == 'alt' and not getattr(e, '_alt_counted', False):
            # failed before the twin was asked for (its source switched off...): counted, and
            # waited for (1.0.96: one failed already was started again every few minutes)
            S.alt_failed(store, cert['id'], str(e), getattr(e, 'retry_after', 0))
        raise e


def renew_job(cert_id, force=False, by='', only=None):
    def fn(job):
        return renew_cert(job.store, job, cert_id, force, by, only)
    return fn


def revoke_cert(store, job, cert_id, reason='unspecified', by=''):
    cert = S.cert_need(store, cert_id)
    if not cert.get('cert_pem'):
        raise base.PluginError('%s has no certificate to revoke' % cert['name'], retry=False)
    irow = S.plugin_row(store, 'issuer', cert.get('issuer')) if cert.get('issuer') else None
    if not irow:
        raise base.PluginError('%s has no issuer acme speaks to: revoke it where it was issued, '
                               'then delete it here' % cert['name'], retry=False)
    held = E.split_issue_refused()
    if held:
        raise base.PluginError(held, retry=False)
    ctx = runtime.RunContext(store, job, scope='issuer:%s' % irow['name'])
    issuer = S.plugin_instance(store, 'issuer', irow, ctx, S.cert_over(cert, 'issuer'))
    job.step('revoking %s (serial %s) at %s, reason %s' % (cert['name'], cert.get('serial'),
                                                          irow['name'], reason))
    def _revoke(pem, key):
        # Revoked already (1.0.51): an answer lost on the way, or the twin's revoke tried again
        # after it failed - taken for done, so what follows (the twin, the state) is done too.
        try:
            return issuer.revoke(pem, reason, key)
        except base.PluginError as e:
            if getattr(e, 'acme_type', '') == 'alreadyRevoked' or 'alreadyRevoked' in str(e):
                job.step('the CA had revoked it already', 'ok')
                return 'revoked already'
            raise
    said = _revoke(cert['cert_pem'], S.cert_key(cert))
    twin_ok = True
    if cert.get('alt_cert_pem') and cert.get('alt_state') == 'revoked':
        pass                            # revoked with the version before: not asked again
    elif cert.get('alt_cert_pem'):
        # The twin of a dual certificate: the same names, revoked with it.
        job.step('revoking its twin (%s, serial %s) too' % (cert.get('key_type_alt') or '?',
                                                           cert.get('alt_serial')))
        try:
            _revoke(cert['alt_cert_pem'], S.cert_key(cert, 'alt'))
            store.db.run('UPDATE cert_versions SET revoked = ? WHERE cert_id = ? AND version = ?',
                         (time.time(), cert['id'], cert.get('alt_version') or 0))
        except base.PluginError as e:
            twin_ok = False
            job.step('the twin was not revoked: %s' % e, 'warn')
    # A key compromised (1.0.48): every version still valid with the same key is revoked too -
    # with "keep the key", the one before (a month left) went on with the key given away.
    if reason == 'keyCompromise':
        try:
            from acmelib.certs import pki as _pki
            mine = _pki.cert_info(cert['cert_pem']).get('pub_sha256')
            # ...and the twin's versions with the twin's key (1.0.80): only the main key's
            # were looked for - an older RSA twin with the same key stayed valid at the CA
            twin = _pki.cert_info(cert['alt_cert_pem']).get('pub_sha256') \
                if cert.get('alt_cert_pem') else None
            for v in store.db.rows('SELECT version, cert_pem, not_after FROM cert_versions WHERE '
                                   'cert_id = ? AND (revoked IS NULL OR revoked = 0) AND version <> ?',
                                   (cert['id'], cert.get('version') or 0)):
                if float(v.get('not_after') or 0) <= time.time() or not v.get('cert_pem'):
                    continue
                if v.get('version') == cert.get('alt_version'):
                    continue
                pub = _pki.cert_info(v['cert_pem']).get('pub_sha256')
                if pub == mine:
                    vkey = S.cert_key(cert)
                elif twin and pub == twin:
                    vkey = S.cert_key(cert, 'alt')
                else:
                    continue
                try:
                    _revoke(v['cert_pem'], vkey)
                    store.db.run('UPDATE cert_versions SET revoked = ? WHERE cert_id = ? AND '
                                 'version = ?', (time.time(), cert['id'], v['version']))
                    job.step('version %s, with the same key, revoked too' % v['version'], 'ok')
                except base.PluginError as e:
                    job.step('version %s, with the same key, was not revoked: %s'
                             % (v['version'], e), 'warn')
        except Exception as e:                          # noqa: BLE001
            job.step('the versions before with the same key could not be looked at: %s' % e, 'warn')
    t = time.time()
    revoked = {'state': 'revoked', 'state_at': t, 'auto_renew': 0, 'updated': t,
               'updated_by': str(by)[:190]}
    if store.get_meta(S.CERT_META['revauto'] % int(cert['id'])) is None:
        # renewed by itself or not, as it was: put back when a new one is issued (1.0.102)
        store.set_meta(S.CERT_META['revauto'] % int(cert['id']),
                       '1' if cert.get('auto_renew') else '0')
    if cert.get('alt_cert_pem'):
        # the twin too (1.0.45): it was shown as good - as revoked only when it was (1.0.48)
        revoked['alt_state'] = 'revoked' if twin_ok else 'revoke-failed'
    store.db.update('certs', cert['id'], revoked)
    store.db.run('UPDATE cert_versions SET revoked = ? WHERE cert_id = ? AND version = ?',
                 (t, cert['id'], cert.get('version') or 0))
    # ...and its keys and fingerprints written where they go with it (1.0.102): a certificate
    # put in from a configuration's file has no versions - the UPDATE above changed nothing,
    # and "keep the key" issued the key revoked again
    try:
        from acmelib.certs import pki as _pki
        pubs = [_pki.cert_info(cert['cert_pem']).get('pub_sha256')]
        fps = [cert.get('fingerprint')]
        if cert.get('alt_cert_pem') and twin_ok:
            pubs.append(_pki.cert_info(cert['alt_cert_pem']).get('pub_sha256'))
            fps.append(cert.get('alt_fingerprint'))
        S.revoked_keys_add(store, cert['id'], pubs, fps)
    except Exception as e:                              # noqa: BLE001
        job.step('the key revoked could not be written down: %s' % e, 'warn')
    # A request held at the source has the key revoked (1.0.101): dropped here, never finished.
    drop_held(store, job, cert, ctx, issuer)
    store.add_event('certificates', '%s revoked (%s) by %s' % (cert['name'], reason, by or '?'),
                    'warn')
    E.split_note(store, 'revoke', cert['name'], 'revoke:%s' % cert['id'])
    job.step('revoked', 'ok')
    if not twin_ok:
        return False, '%s; its twin was not revoked - revoke it again' % (said or 'revoked')
    return True, str(said or 'revoked')


# ---------------------------------------------------------------------------
# Telling people
# ---------------------------------------------------------------------------
NOTIFY_EVERY = 6 * 3600


NOTIFY_TEXTS = True


def notify(store, key, subject, words, force=False):
    """A mail to certs_notify_mail and an SMS to certs_notify_sms, in the words
    of Settings -> Message texts (acmelib.certs.notices) - each key at most
    every 6 hours. Never raises."""
    from acmelib.certs import notices
    return notices.notify(store, key, subject, words, force=force)


def parked_ids(store):
    """1.0.300: certificates put aside - renewed by hand only, and every deployment of theirs
    (switched on) is on a target switched off: their end is no alert, no warning, no mail. One
    of their targets on again (or a deployment to a target that is on, or renewing by itself
    switched on) and they are said as before. A certificate deployed nowhere is not one."""
    try:
        return set(int(r['id']) for r in store.db.rows(
            "SELECT c.id FROM certs c WHERE COALESCE(c.auto_renew, 0) = 0 AND "
            "EXISTS (SELECT 1 FROM cert_deploys d WHERE d.cert_id = c.id AND "
            "COALESCE(d.enabled, 1) <> 0) AND "
            "NOT EXISTS (SELECT 1 FROM cert_deploys d LEFT JOIN cert_targets t ON "
            "t.name = d.target WHERE d.cert_id = c.id AND COALESCE(d.enabled, 1) <> 0 AND "
            "COALESCE(t.enabled, 1) <> 0)"))
    except Exception:                                   # noqa: BLE001
        return set()


# ---------------------------------------------------------------------------
# One look at everything (the leader, every certs_check_min minutes)
# ---------------------------------------------------------------------------
def tidy(store):
    t = time.time()
    parked = parked_ids(store)
    # Run out: said once.
    for r in store.db.rows("SELECT id, name, not_after FROM certs WHERE not_after < ? AND "
                           "state IN ('ok', 'due')", (t,)):
        store.db.update('certs', r['id'], {'state': 'expired', 'state_at': t})
        if int(r['id']) in parked:
            store.add_event('certificates', '%s has expired (put aside: renewed by hand, its '
                            'targets switched off)' % r['name'])
            continue
        store.add_event('certificates', '%s has expired' % r['name'], 'bad')
        notify(store, 'expired:%s' % r['id'], '%s has expired' % r['name'],
               'It ended %s.' % time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(r['not_after'])))
    # Running out, and nothing will renew it (or renewing it fails).
    days = int(E.CONFIG.get('certs_notify_days') or 14)
    if days:
        today = time.strftime('%Y-%m-%d')
        for r in store.db.rows("SELECT id, name, not_after, auto_renew, state FROM certs WHERE "
                               "not_after > ? AND not_after < ? AND state NOT IN "
                               "('revoked', 'disabled')", (t, t + days * 86400)):
            if r['auto_renew'] and r['state'] != 'failed':
                continue
            if int(r['id']) in parked and r['state'] != 'failed':
                continue
            mk = 'certs:warned:%s' % r['id']
            if store.get_meta(mk) == today:
                continue
            store.set_meta(mk, today)
            left = E.human_span(float(r['not_after']) - t)
            store.add_event('certificates', '%s ends in %s%s' % (
                r['name'], left, '' if r['auto_renew'] else ' and is not renewed by itself'),
                'warn')
            notify(store, 'expiring:%s' % r['id'], '%s ends in %s' % (r['name'], left),
                   'Renew it, or switch on renewing it by itself.')
    store.db.run('DELETE FROM dns_records WHERE expires IS NOT NULL AND expires < ?', (t,))
    jobs.prune(store)


def orphans(store, t=None):
    """Certificates left "renewing" with no job that runs them (1.0.44): the node that ran
    it died and never came back under its name, so its recover() never ran - and a
    certificate renewing is never due again; it ran out without a word. Failed (tried again
    after the usual wait) when no job of it is queued or running, or the node of the one
    there is not alive and it began more than two hours ago."""
    from acmelib.certs import jobs
    t = t or time.time()
    # this node's own left by a command line that is gone (1.0.102): a killed `acme --renew`
    n = len(jobs.reap_cli(store))
    for c in store.db.rows("SELECT id, name, state FROM certs WHERE state IN ('renewing', 'deleting')"):
        live = store.db.rows("SELECT id, node, ts FROM cert_jobs WHERE cert_id = ? AND "
                             "state IN ('queued', 'running')", (c['id'],))
        if c['id'] in jobs.BUSY_CERTS:                  # this process runs it
            continue
        recent = store.db.value("SELECT COUNT(*) FROM cert_jobs WHERE cert_id = ? AND ts > ?",
                                (c['id'], t - 600), 0)
        gone = [j for j in live if float(j.get('ts') or 0) < t - 7200 and
                j['node'] != E.node_name() and not jobs._node_alive(store, j['node'])]
        if (not live and not int(recent or 0)) or (live and len(gone) == len(live)):
            for j in gone:
                store.db.update('cert_jobs', j['id'], {'state': 'failed', 'ok': 0,
                                                       'finished': t,
                                                       'said': 'its node is gone'})
            store.db.run("UPDATE certs SET state = 'failed', last_error = ?, next_try = ? "
                         "WHERE id = ? AND state = 'renewing'",
                         ('the renewal was left by a node that is gone', t + 300, c['id']))
            jobs.unstick_deleting(store, c['id'], 'the revocation was left with no job running it')
            store.add_event('certificates', 'the renewal of %s was left by a node that is gone: '
                            'it is tried again' % c['name'], 'warn')
            n += 1
    return n


def scan(store, by='the renewer'):
    """Start a job for each certificate due and each deployment to try again.
    Returns the number of jobs started."""
    t = time.time()
    started = 0
    try:
        tidy(store)
    except Exception as e:                              # noqa: BLE001
        E.log_sparing('certs-tidy', 'tidying the certificates: %s' % e, 'warn', every=3600)
    try:
        orphans(store, t)
    except Exception as e:                              # noqa: BLE001
        E.log_sparing('certs-orphans', 'looking at renewals left: %s' % e, 'warn', every=3600)
    # Chains missing or not fitting completed from the issuer's address (1.0.220): at most once an
    # hour, in a thread of its own - nothing that fits is touched.
    try:
        from acmelib.certs import deployer
        deployer.chains_sweep(store)
    except Exception as e:                              # noqa: BLE001
        E.log_sparing('certs-chains', 'the chains of the certificates: %s' % e, 'warn', every=3600)
    # The teams' governance (1.0.138, teamgov.tick): elevations ending, access reviews, escalation.
    try:
        from acmelib.certs import teamgov
        teamgov.tick(store)
    except Exception as e:                              # noqa: BLE001
        E.log_sparing('certs-teamgov', 'the teams\' governance: %s' % e, 'warn', every=3600)
    # The periodic reports and the teams' digests due (1.0.140, reports.tick) - nothing while
    # none is defined or switched on.
    try:
        from acmelib.certs import reports
        reports.tick(store)
    except Exception as e:                              # noqa: BLE001
        E.log_sparing('certs-reports', 'the reports and digests: %s' % e, 'warn', every=3600)
    # The helpdesk (1.0.152, helpdesk.tick): what is wrong as tickets in Jira - nothing while it
    # is switched off.
    try:
        from acmelib.certs import helpdesk
        helpdesk.tick(store)
    except Exception as e:                              # noqa: BLE001
        E.log_sparing('certs-helpdesk', 'the helpdesk (Jira): %s' % e, 'warn', every=3600)
    # The CRLs of acme's own authorities made again past half their life, so
    # one published on acme (publish.py) never runs out.
    try:
        from acmelib.certs import publish
        publish.refresh(store)
    except Exception as e:                              # noqa: BLE001
        E.log_sparing('certs-crl', 'making the CRLs again: %s' % e, 'warn', every=3600)
    # The tests of what the servers serve, by themselves (certs_checks_auto, 1.0.32).
    try:
        from acmelib.certs import checks
        started += checks.scan(store, by)
    except Exception as e:                              # noqa: BLE001
        E.log_sparing('certs-checks', 'the tests of the servers: %s' % e, 'warn', every=3600)
    # Target agents (1.0.116): passive ones asked how they are, their certificates renewed.
    try:
        if store.db.value("SELECT COUNT(*) FROM cert_targets WHERE kind IN ('agent', "
                          "'agent_windows', 'agent_homeassistant', 'agent_synology')", (), 0):
            from acmelib.certs import agents
            agents.tick(store)
    except Exception as e:                              # noqa: BLE001
        E.log_sparing('certs-agents', 'the target agents: %s' % e, 'warn', every=3600)
    # The agents' fleet (1.0.138): an update rollout's next ring, when one is under way.
    try:
        if store.get_meta('fleet:rollout'):
            from acmelib.certs import fleet
            fleet.tick(store)
    except Exception as e:                              # noqa: BLE001
        E.log_sparing('certs-fleet', 'the agents\' fleet: %s' % e, 'warn', every=3600)
    rows = store.db.rows("SELECT %s FROM certs WHERE COALESCE(enabled, 1) <> 0 AND "
                         "COALESCE(auto_renew, 0) <> 0 AND COALESCE(issuer, '') <> ''"
                         % _scan_cols())
    for r in rows:
        try:
            dual = bool(r.get('key_type_alt')) and S.issuer_dual(store, r.get('issuer'), r)
            # asked (and the row read again) only when one of the windows is to be asked again
            # (hunt w6): every certificate was read twice more each look, 40000 statements
            # every five minutes for 20000 - ari_refresh reads the row again itself
            if r.get('cert_pem') and r.get('state') in ('ok', 'due') and (
                    _ari_stale(r) or (dual and r.get('alt_cert_pem') and _ari_stale(r, 'alt'))):
                ari_refresh(store, r)
                if dual and r.get('alt_cert_pem'):
                    ari_refresh(store, S.cert_get(store, r['id']) or r, 'alt')
                r = S.cert_get(store, r['id']) or r
            # Either one due: the main one due renews both; the twin alone due, the twin.
            why = main_due(r, t)
            only = None
            if not why and dual:
                why, only = alt_due(r, t), 'alt'
            if not why or jobs.cert_busy(store, r['id']):
                continue
            # Due on the row read at the start of the look: read again, now that nothing works
            # on it (hunt w1) - one failed or not issued yet, renewed by a person while the look
            # asked the CA's ARI of the others, was ordered a second time right after.
            r = S.cert_get(store, r['id'])
            if not r:
                continue
            why = main_due(r, t)
            only = None
            if not why and dual:
                why, only = alt_due(r, t), 'alt'
            if not why:
                continue
            # The first issue of one just added is the one who added it (1.0.46): "Add and issue
            # now" showed its job and version 1 as by the renewer.
            who = by
            try:
                fresh = time.time() - float(r.get('created') or 0) < 3600
            except (TypeError, ValueError):
                fresh = False
            if not r.get('cert_pem') and r.get('created_by') and fresh:
                who = str(r['created_by'])
            if E.CONFIG.get('ha_mode'):
                # A long scan (a CA slow to answer ARI) may outlive this node's lead (1.0.51): the
                # other node taking it over scans too - no more started from here then.
                cur = leader(store)
                if cur and not cur.get('me'):
                    break
            jobs.submit(store, 'renew' if r.get('cert_pem') or r.get('has_cert') else 'issue',
                        renew_job(r['id'], by=who, only=only), cert_id=r['id'],
                        by=who, said=why)
            started += 1
        except Exception as e:                          # noqa: BLE001
            E.log_sparing('certs-scan:%s' % r.get('id'), 'looking at %s: %s' % (r.get('name'), e),
                          'warn', every=3600)
    # Deployments: failed and past their wait, or not given the current version yet.
    deps = store.db.rows(
        "SELECT d.*, c.version AS cur_version, c.alt_version AS cur_alt_version, "
        "c.key_type_alt AS cur_key_type_alt, c.alt_cert_pem IS NOT NULL AS cur_has_alt "
        "FROM cert_deploys d JOIN certs c ON c.id = d.cert_id "
        # Not to a target switched off (1.0.45): a new job each scan, done nothing.
        "WHERE COALESCE(d.enabled, 1) <> 0 AND COALESCE(c.enabled, 1) <> 0 AND "
        "NOT EXISTS (SELECT 1 FROM cert_targets t WHERE t.name = d.target AND "
        "COALESCE(t.enabled, 1) = 0) AND "
        "c.cert_pem IS NOT NULL AND c.state IN ('ok', 'due', 'failed')")
    todo = {}
    revoked_now = {}
    # which certificates may hold a revoked one, which have their deployments held: read once
    # (hunt w6) - each deployment asked three statements, 100000 a look for 30000 of them
    maybe_revoked = S.revoked_maybe(store)
    held_ids = S.meta_ids(store, S.HOLD_KEY)
    for d in deps:
        # holding a revoked one (1.0.80): not deployed until a new one is issued
        if d['cert_id'] not in revoked_now:
            if int(d['cert_id']) not in maybe_revoked:
                revoked_now[d['cert_id']] = False      # its state is ok, due or failed (above)
            else:
                crow = store.db.row('SELECT id, state, fingerprint FROM certs WHERE id = ?',
                                    (d['cert_id'],)) or {}
                revoked_now[d['cert_id']] = bool(crow) and S.current_revoked(store, crow)
        if revoked_now[d['cert_id']]:
            continue
        # held since its source was changed (1.0.86): only Deploy now puts the new one there
        if int(d['cert_id']) in held_ids and S.deploy_held(store, {'id': d['cert_id'], 'version': d.get('cur_version'),
                                 'alt_version': d.get('cur_alt_version'),
                                 'key_type_alt': d.get('cur_key_type_alt'),
                                 'alt_cert_pem': 'x' if d.get('cur_has_alt') else None}):
            continue
        # just made, never tried (1.0.79): "Save and deploy now" follows in a moment as the
        # person's own - the scan took it first, as "renewed by itself", and ran it twice
        if not d.get('last_try') and float(d.get('created') or 0) > t - 30:
            continue
        if d.get('state') == 'failed':
            if float(d.get('next_try') or 0) > t:
                continue
        elif int(d.get('deployed_version') or 0) == S.generation({
                'version': d.get('cur_version'), 'alt_version': d.get('cur_alt_version'),
                'key_type_alt': d.get('cur_key_type_alt'),
                'alt_cert_pem': 'x' if d.get('cur_has_alt') else None}) or \
                (d.get('state') == 'deploying' and
                 float(d.get('last_try') or 0) > t - 7200):
            # "deploying" two hours on (1.0.44) is a deployment no job finished - a process
            # killed, a node gone: tried again (the certificate busy is still passed over).
            continue
        todo.setdefault(d['cert_id'], []).append(d['id'])
    for cert_id, ids in todo.items():
        if jobs.cert_busy(store, cert_id):
            continue
        try:
            # One deployment: its target named in the job (1.0.48 - Jobs showed "–").
            one = ids[0] if len(ids) == 1 else None
            tgt = store.db.value('SELECT target FROM cert_deploys WHERE id = ?', (one,)) if one else None
            jobs.submit(store, 'deploy', deployer.deploy_job(cert_id, ids), cert_id=cert_id,
                        deploy_id=one, target=tgt, by=by,
                        said='deployments to (re)try: %d' % len(ids))
            started += 1
        except Exception as e:                          # noqa: BLE001
            E.log_sparing('certs-deploy:%s' % cert_id, 'deploying: %s' % e, 'warn', every=3600)
    store.set_meta('certs:last_scan', json.dumps({'at': t, 'node': E.node_name(),
                                                  'started': started}))
    return started


# ---------------------------------------------------------------------------
# The thread
# ---------------------------------------------------------------------------
class Renewer(object):
    def __init__(self, daemon):
        self.daemon = daemon
        self.store = daemon.store
        self.stop_flag = threading.Event()
        self.wake = threading.Event()
        self.thread = None
        self.dns = None
        self.dns_sig = None
        self.dns_said = ''
        self.leading = False
        self.lead_until = 0.0
        self.last_scan = float('-inf')   # monotonic: 0 is the boot (1.0.44)
        self.last_lease = float('-inf')

    def start(self):
        jobs.recover(self.store)
        self.thread = threading.Thread(target=self.loop, name='certs-renewer', daemon=True)
        self.thread.start()
        return self

    def stop(self):
        self.stop_flag.set()
        self.wake.set()
        self.dns_stop()
        try:
            lease_drop(self.store)
        except Exception:                               # noqa: BLE001
            pass
        jobs.shutdown()

    def stopping(self):
        return self.stop_flag.is_set() or self.daemon.stop_flag.is_set()

    def loop(self):
        # A moment for the daemon to settle (the VIP address, the cluster).
        self.wake.wait(3)
        while not self.stopping():
            self.wake.clear()
            if E.HA_REBUILDING.is_set():
                self.wake.wait(5)
                continue
            try:
                self.dns_watch()
            except Exception as e:                      # noqa: BLE001
                E.log_sparing('certs-dns', 'acme\'s DNS server: %s' % e, 'warn', every=600)
            try:
                if self.leading and E.no_lead_now(self.store):
                    # Stepped aside, or held back while apart (1.0.14): at once, not at
                    # the next look at the lease.
                    self.leading = False
                    lease_drop(self.store)
                if time.monotonic() - self.last_lease >= LEASE_EVERY:
                    self.last_lease = time.monotonic()
                    self.leading = False
                    self.leading = lease_tick(self.store)
                    if self.leading:
                        self.lead_until = self.last_lease + LEASE_S - LEASE_EVERY
                every = max(1, int(E.CONFIG.get('certs_check_min') or 5)) * 60
                if self.leading and time.monotonic() < self.lead_until and \
                        time.monotonic() - self.last_scan >= every:
                    self.last_scan = time.monotonic()
                    # The lease read again right before (1.0.48): the VIP gone to the other
                    # node, it took the lease meanwhile - both scanned until the next look.
                    now_lead = leader(self.store) if E.CONFIG.get('ha_mode') else {'me': True}
                    if now_lead and now_lead.get('me'):
                        scan(self.store)
                    else:
                        self.leading = False
            except Exception as e:                      # noqa: BLE001
                E.log_sparing('certs-renewer', 'the renewer: %s\n%s' % (
                    e, traceback.format_exc()), 'warn', every=600)
            self.wake.wait(5)
        self.dns_stop()

    def scan_soon(self):
        self.last_scan = float('-inf')
        self.wake.set()

    # ---- acme's own DNS server ------------------------------------------------------------
    def dns_watch(self):
        sig = tuple(str(E.CONFIG.get(k)) for k in DNS_KEYS)
        # The VIP address too: switched on, moved or switched off, the DNS
        # server binds again (it answers on the VIP whatever dns_listen says).
        try:
            v = E.vip_conf(self.store) or {}
            sig += (str(v.get('address') or '') if v.get('on') else '',)
        except Exception:                               # noqa: BLE001
            pass
        on = bool(E.CONFIG.get('dns_server'))
        # Stepped aside while the nodes cannot reach each other (1.0.14): no DNS answers
        # here - the NS records name both nodes, resolvers ask the other.
        aside = on and (E.split_aside() or E.clock_aside() or E.snap_aside())
        if aside:
            on = False
            if self.dns is not None:
                E.log('acme\'s DNS server stops answering: this node stepped aside while the '
                      'nodes cannot reach each other', 'warn')
                self.dns_said = 'stepped aside'
        elif self.dns_said == 'stepped aside':
            self.dns_said = ''
        if self.dns is not None and (not on or sig != self.dns_sig):
            self.dns_stop()
            if on:
                E.log('acme\'s DNS server starts again with its new settings')
        if on and self.dns is None:
            try:
                from acmelib.certs import dnsserver
            except ImportError as e:
                if self.dns_said != 'missing':
                    self.dns_said = 'missing'
                    E.log('dns_server is on, but the DNS server is not part of this '
                          'installation (%s)' % e, 'warn')
                return
            self.dns_sig = sig
            srv = dnsserver.DnsServer(self.store)
            try:
                srv.start()
            except Exception as e:                      # noqa: BLE001
                if self.dns_said != str(e):
                    self.dns_said = str(e)
                    self.store.add_event('certificates', 'acme\'s DNS server did not start: %s'
                                         % e, 'bad')
                try:
                    srv.stop()
                except Exception:                       # noqa: BLE001
                    pass
                return
            self.dns = srv
            self.dns_said = ''

    def dns_stop(self):
        srv, self.dns = self.dns, None
        if srv is not None:
            try:
                srv.stop()
            except Exception as e:                      # noqa: BLE001
                E.log('stopping acme\'s DNS server: %s' % e, 'warn')

    def dns_state(self):
        if self.dns is None:
            return {'running': False, 'said': self.dns_said}
        try:
            got = dict(self.dns.state() or {})
        except Exception as e:                          # noqa: BLE001
            got = {'error': str(e)}
        got.setdefault('running', True)
        return got


def start(daemon):
    r = RENEWER[0]
    if r is not None:
        return r
    RENEWER[0] = Renewer(daemon).start()
    return RENEWER[0]


def stop(daemon=None):
    r, RENEWER[0] = RENEWER[0], None
    if r is not None:
        r.stop()


# ---------------------------------------------------------------------------
# For the alerts, the report, the metrics and --status
# ---------------------------------------------------------------------------
def alerts(store):
    t = time.time()
    out = []
    # Target agents not heard from, their certificates running out (1.0.116).
    try:
        if store.db.value("SELECT COUNT(*) FROM cert_targets WHERE kind IN ('agent', "
                          "'agent_windows', 'agent_homeassistant', 'agent_synology')", (), 0):
            from acmelib.certs import agents
            out += agents.alerts(store)
    except Exception as e:                              # noqa: BLE001
        E.log_sparing('certs-agents-alerts', 'the target agents\' alerts: %s' % e, 'warn',
                      every=3600)
    days = int(E.CONFIG.get('certs_notify_days') or 14)
    parked = parked_ids(store)
    for r in store.db.rows("SELECT id, name, state, not_after, auto_renew, last_error FROM certs "
                           "WHERE COALESCE(enabled, 1) <> 0 AND state NOT IN ('revoked', "
                           "'disabled', 'new')"):
        na = float(r.get('not_after') or 0)
        if int(r['id']) in parked and r['state'] != 'failed':
            continue
        if na and na < t:
            out.append({'key': 'cert-expired:%s' % r['id'], 'level': 'bad',
                        'words': 'the certificate %s has expired' % r['name']})
        elif r['state'] == 'failed':
            out.append({'key': 'cert-failed:%s' % r['id'], 'level': 'bad',
                        'words': 'renewing the certificate %s failed: %s' % (
                            r['name'], (r.get('last_error') or '')[:200])})
        elif na and days and na - t < days * 86400 and not r.get('auto_renew'):
            out.append({'key': 'cert-expiring:%s' % r['id'], 'level': 'warn',
                        'words': 'the certificate %s ends in %s and is not renewed by itself'
                                 % (r['name'], E.human_span(na - t))})
    # The twin of a dual certificate (1.0.48): its end and its failures were said nowhere - a
    # source that stopped giving one left it deployed until it ran out.
    for r in store.db.rows("SELECT id, name, alt_state, alt_not_after, alt_error FROM certs "
                           "WHERE COALESCE(enabled, 1) <> 0 AND COALESCE(alt_cert_pem, '') <> '' "
                           "AND COALESCE(key_type_alt, '') <> '' AND state NOT IN ('revoked', "
                           "'disabled')"):
        na = float(r.get('alt_not_after') or 0)
        if r.get('alt_state') == 'revoked' or int(r['id']) in parked:
            continue
        if na and na < t:
            out.append({'key': 'cert-alt-expired:%s' % r['id'], 'level': 'bad',
                        'words': 'the twin of the certificate %s has expired' % r['name']})
        elif r.get('alt_state') in ('failed', 'revoke-failed'):
            out.append({'key': 'cert-alt-failed:%s' % r['id'], 'level': 'bad',
                        'words': 'the twin of the certificate %s: %s' % (
                            r['name'], (r.get('alt_error') or r.get('alt_state'))[:200])})
    # ...only one something will try again (1.0.102: the certificate switched off or revoked,
    # its target switched off - the scan deploys none of them, and the alert stayed for good)
    held_revoked = {}
    maybe_revoked = None
    for d in store.db.rows("SELECT d.id, d.target, d.last_error, d.cert_id, c.name, c.state, "
                           "c.fingerprint FROM cert_deploys d "
                           "JOIN certs c ON c.id = d.cert_id WHERE d.state = 'failed' AND "
                           "COALESCE(d.enabled, 1) <> 0 AND COALESCE(c.enabled, 1) <> 0 AND "
                           "c.state NOT IN ('revoked', 'disabled', 'deleting', 'revoke-failed') "
                           "AND NOT EXISTS (SELECT 1 FROM cert_targets t WHERE t.name = d.target "
                           "AND COALESCE(t.enabled, 1) = 0)"):
        if d['cert_id'] not in held_revoked:
            if maybe_revoked is None:
                # read once (hunt w6): two statements for each certificate of a failed one
                maybe_revoked = S.revoked_maybe(store)
            held_revoked[d['cert_id']] = S.current_revoked_of(
                store, {'id': d['cert_id'], 'state': d['state'], 'fingerprint': d['fingerprint']},
                maybe_revoked)
        if held_revoked[d['cert_id']]:
            continue
        out.append({'key': 'cert-deploy:%s' % d['id'], 'level': 'bad',
                    'words': 'deploying %s to %s failed: %s' % (d['name'], d['target'],
                                                                (d.get('last_error') or '')[:200])})
    # A test that fails (1.0.78): among what is wrong - the overview, the SNMP traps, the
    # Prometheus alerts. Not mailed by the alerts: the test says so itself (cert_check_failed,
    # Settings → Renewal and notices), once.
    for k in store.db.rows("SELECT k.id, k.cert_id, k.test, k.last_state, k.last_said, c.name "
                           "FROM cert_checks k JOIN certs c ON c.id = k.cert_id LEFT JOIN "
                           "cert_tests t ON t.name = k.test WHERE k.last_state IN ('old', 'other', "
                           "'answer', 'unreachable') AND COALESCE(k.enabled, 1) <> 0 AND "
                           "COALESCE(t.enabled, 1) <> 0 AND COALESCE(c.enabled, 1) <> 0"):
        out.append({'key': 'cert-test:%s' % k['id'], 'level': 'bad', 'cert_id': k['cert_id'],
                    'no_mail': True,
                    'words': 'the test %s of %s fails: %s' % (k['test'], k['name'],
                                                             (k.get('last_said') or k['last_state'])[:200])})
    return out


def counts(store):
    out = {}
    for r in store.db.rows('SELECT state, COUNT(*) AS n FROM certs GROUP BY state'):
        out[r['state'] or 'new'] = int(r['n'])
    return out


REPORT_STATE_CS = {'new': 'nevydané', 'ok': 'v pořádku', 'due': 'k obnově', 'failed': 'selhalé',
                   'renewing': 'obnovuje se', 'revoked': 'odvolané', 'expired': 'prošlé',
                   'disabled': 'vypnuté', 'pending-approval': 'čeká na schválení',
                   'declined': 'zamítnuto', 'held': 'pozdrženo', 'deleting': 'maže se',
                   'revoke-failed': 'odvolání selhalo'}


def report(store, since, lang=None):
    """The certificates' part of the report - in its language (1.0.80: in English whatever
    the report's was)."""
    if lang is None:
        try:
            lang = E.report_lang()
        except Exception:                               # noqa: BLE001
            lang = 'en'
    cs = lang == 'cs'
    t = time.time()
    c = counts(store)
    n = sum(c.values())
    if cs:
        lines = ['%d %s: %s' % (n, 'certifikát' if n == 1 else 'certifikáty' if 2 <= n <= 4
                                else 'certifikátů', ', '.join(
                    '%s %d' % (REPORT_STATE_CS.get(st, st), k) for st, k in sorted(c.items()))
                 or 'žádný')]
    else:
        lines = ['%d certificate(s): %s' % (n, ', '.join(
            '%d %s' % (k, st) for st, k in sorted(c.items())) or 'none')]
    got = store.db.rows("SELECT kind, ok, COUNT(*) AS n FROM cert_jobs WHERE ts >= ? AND "
                        "kind IN ('renew', 'deploy', 'issue') GROUP BY kind, ok",
                        (float(since or 0),))
    kinds_cs = {'renew': 'obnovení', 'deploy': 'nasazení', 'issue': 'vystavení'}
    for g in got:
        if cs:
            lines.append('%s: %s %d' % (kinds_cs.get(g['kind'], g['kind']),
                                        'v pořádku' if g['ok'] else 'selhalo', g['n']))
        else:
            lines.append('%s: %d %s' % (g['kind'], g['n'], 'done' if g['ok'] else 'failed'))
    # what is revoked, switched off or going ends with nothing to do about it (hunt w9: listed
    # among those that end, as the calendar and the alerts never list them)
    soon = store.db.rows("SELECT name, not_after FROM certs WHERE not_after > ? AND not_after < ? "
                         "AND COALESCE(enabled, 1) <> 0 AND COALESCE(state, '') NOT IN "
                         "('revoked', 'disabled', 'declined', 'deleting') "
                         "ORDER BY not_after", (t, t + 30 * 86400))
    for s_ in soon[:20]:
        day = time.strftime('%d.%m.%Y' if cs else '%Y-%m-%d', time.localtime(s_['not_after']))
        lines.append(('končí %s: %s' if cs else 'ends %s: %s') % (day, s_['name']))
    for a in alerts(store)[:20]:
        lines.append('! ' + (_tr(a['words'], lang)))
    return [('Certifikáty' if cs else 'Certificates', lines)]


def _tr(words, lang):
    try:
        from acmelib.i18n_mail import tr
        return tr(words, lang)
    except Exception:                                   # noqa: BLE001
        return words


def metrics(store):
    t = time.time()
    c = counts(store)
    rows = store.db.rows("SELECT name, not_after FROM certs WHERE not_after IS NOT NULL AND "
                         "COALESCE(enabled, 1) <> 0")
    failed_d = int(store.db.value("SELECT COUNT(*) FROM cert_deploys WHERE state = 'failed'",
                                  (), 0) or 0)
    jobs_fail = int(store.db.value("SELECT COUNT(*) FROM cert_jobs WHERE ok = 0 AND ts > ?",
                                   (t - 86400,), 0) or 0)
    lead = leader(store)
    return [
        ('acme_certs', 'Certificates kept, by state', 'gauge',
         [({'state': s}, n) for s, n in sorted(c.items())]),
        ('acme_cert_expiry_seconds', 'Seconds until each certificate ends', 'gauge',
         [({'name': r['name']}, round(float(r['not_after']) - t)) for r in rows]),
        ('acme_cert_deploys_failed', 'Deployments whose last try failed', 'gauge',
         [({}, failed_d)]),
        ('acme_cert_jobs_failed_24h', 'Certificate jobs that failed in the last 24 hours',
         'gauge', [({}, jobs_fail)]),
        ('acme_cert_leader', 'Whether this node renews and deploys (1) or not (0)', 'gauge',
         [({'node': E.node_name()}, 1 if lead and lead.get('me') else 0)]),
    ]


def status_lines(store, pal):
    c = counts(store)
    total = sum(c.values())
    if not total:
        return ['certificates      none yet  (acme --cert-add NAME --names ... --issuer ...)']
    t = time.time()
    soon = int(store.db.value('SELECT COUNT(*) FROM certs WHERE not_after > ? AND not_after < ?',
                              (t, t + int(E.CONFIG.get('certs_notify_days') or 14) * 86400),
                              0) or 0)
    bad = c.get('failed', 0) + c.get('expired', 0)
    parts = ['%d %s' % (n, s) for s, n in sorted(c.items())]
    line = 'certificates      %d (%s)' % (total, ', '.join(parts))
    if soon:
        line += ', %d ending within %s days' % (soon, E.CONFIG.get('certs_notify_days') or 14)
    lead = leader(store)
    out = [pal.bad(line) if bad else (pal.warn(line) if soon else line)]
    out.append('  renewed by        %s' % ((lead or {}).get('node') or 'nobody right now'))
    r = RENEWER[0]
    if r is not None and E.CONFIG.get('dns_server'):
        st = r.dns_state()
        out.append('  DNS server        %s' % ('answering' if st.get('running') else
                                              'not running %s' % (st.get('said') or '')))
    return out
