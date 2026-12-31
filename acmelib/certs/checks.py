# -*- coding: utf-8 -*-
"""
Tests of what the servers really serve (1.0.32). A test is defined as a target is
(Certificates → Tests, table cert_tests: a module of acmelib/plugins/checks and its
settings) and attached to certificates (cert_checks: certificate × test, with how it
went last). Run, it connects as a client of its protocol would - HTTPS, SMTP with
STARTTLS, RDP... - to the address set (empty: the certificate's first name) and gives
back the chain the server sent; here it is compared with the certificate:

    ok           the current version (main or its twin), its names hold the name
                 checked, the chain sent with it
    old          an older version of the same certificate - the renewal did not
                 reach the server (a service not restarted, another node)
    other        a certificate acme did not issue for it
    answer       HTTPS asked over HTTP: the status or the words not as set
    unreachable  no connection, no STARTTLS, no TLS
    warn         the right one, but: it ends within certs_checks_warn_days, the
                 name checked is not in it, the intermediates are missing, or it is
                 not trusted here (failing only with require_trusted)

A connector (checks/ssh_relay.py) signs in over SSH to a Linux server and runs the
tests it carries from there. Run after the certificate's deployments
(certs_checks_after_deploy - a few tries, the services may still be restarting), by
themselves every certs_checks_every_min on the node that leads (certs_checks_auto),
or asked. A test that starts failing is an event and a notification
(cert_check_failed, certs_checks_alert); one that works again too (cert_check_ok).
"""
from __future__ import annotations

import functools
import hashlib
import json
import ssl
import threading
import re
import time
import urllib.parse

from acmelib import engine as E
from acmelib.certs import pki
from acmelib.certs import store as S
from acmelib.plugins.base import PluginError

STATES = ('ok', 'warn', 'old', 'other', 'answer', 'unreachable')
BAD = ('old', 'other', 'answer', 'unreachable')
AFTER_DEPLOY_TRIES = (3, 10, 20)        # seconds waited before each try after a deployment
NOTIFY_EVERY = 6 * 3600


# ---------------------------------------------------------------------------
# The rows: a test attached to a certificate
# ---------------------------------------------------------------------------
def row_public(store, r):
    d = dict(r)
    d['last_detail'] = S.jload(r.get('last_detail'), {}) or {}
    # its names too (1.0.78): a test without "Connect to" said "its first name:443"
    cert = store.db.row('SELECT id, name, names FROM certs WHERE id = ?', (r['cert_id'],))
    d['cert'] = cert['name'] if cert else '?'
    trow = S.plugin_row(store, 'check', r['test'])
    cls = S.row_class('check', trow) if trow else None
    d['kind'] = trow['kind'] if trow else ''
    d['title'] = (cls.title or cls.kind) if cls else (trow or {}).get('kind') or '?'
    d['protocol'] = getattr(cls, 'protocol', '') if cls else ''
    d['test_missing'] = trow is None
    d['test_enabled'] = bool(trow.get('enabled', 1)) if trow else False
    # 1.0.309: how many other certificates the test is attached to - none: its switch here and
    # in Tests is one and the same
    d['test_shared'] = int((store.db.row('SELECT COUNT(*) AS n FROM cert_checks WHERE test = ? AND id <> ?',
                                         (r['test'], r['id'])) or {}).get('n') or 0)
    d['where'] = label(trow, cert) if trow else r['test']
    return d


def runnable(store, ids):
    """Of these tests of certificates, those that may run: switched on here, as a test, and
    their certificate on (1.0.77: Run the tests ran every one, as the tests by themselves
    never did)."""
    if not ids:
        return []
    ok = set()
    for at in range(0, len(ids), 500):
        part = list(ids)[at:at + 500]
        ok |= {r['id'] for r in store.db.rows(
            'SELECT c.id FROM cert_checks c LEFT JOIN cert_tests t ON t.name = c.test JOIN certs x '
            'ON x.id = c.cert_id WHERE COALESCE(c.enabled, 1) <> 0 AND COALESCE(t.enabled, 1) <> 0 '
            'AND COALESCE(x.enabled, 1) <> 0 AND c.id IN (%s)' % ','.join('?' for _ in part),
            tuple(part))}
    return [i for i in ids if i in ok]


def rows(store, cert_id=None, test=None):
    where, args = [], []
    if cert_id is not None:
        where.append('cert_id = ?')
        args.append(int(cert_id))
    if test:
        where.append('test = ?')
        args.append(str(test))
    q = 'SELECT * FROM cert_checks' + (' WHERE ' + ' AND '.join(where) if where else '') + \
        ' ORDER BY cert_id, position, id'
    return [row_public(store, r) for r in store.db.rows(q, tuple(args))]


# attaching is "is it there? then add it" - one at a time in this process (1.0.95: two pages
# asking at once gave a certificate the same test twice, each run and counted by itself)
_ATTACH_LOCK = threading.RLock()


def _one_at_a_time(fn):
    @functools.wraps(fn)
    def run(*a, **k):
        with _ATTACH_LOCK:
            return fn(*a, **k)
    return run


@_one_at_a_time
def attach(store, cert_id, names, by, after_target=''):
    """Tests attached to a certificate (those attached already stay) -> the ids made; with
    after_target (1.0.65) they run after a deployment on that target only."""
    t = time.time()
    if not store.db.row('SELECT id FROM certs WHERE id = ?', (int(cert_id),)):
        raise LookupError('there is no such certificate')
    after_target = _after_checked(store, cert_id, after_list(after_target))
    have = {r['test'] for r in store.db.rows('SELECT test FROM cert_checks WHERE cert_id = ?',
                                             (int(cert_id),))}
    made = []
    pos = len(have)
    for n in names or []:
        n = str(n).strip()
        if not n or n in have:
            continue
        if not S.plugin_row(store, 'check', n):
            raise LookupError('there is no test %s (Certificates → Tests)' % n)
        # attached by a person (or asked for by name): no longer "taken off" (1.0.96)
        store.db.run('DELETE FROM meta WHERE k IN (?, ?)', (_off_key(cert_id, n),
                                                            _gone_key(cert_id, n)))
        made.append(store.db.insert('cert_checks', {
            'cert_id': int(cert_id), 'test': n, 'enabled': 1, 'position': pos, 'fails': 0,
            'created': t, 'created_by': str(by)[:190], 'updated': t,
            'updated_by': str(by)[:190], 'after_target': after_target}))
        have.add(n)
        pos += 1
    return made


@_one_at_a_time
def for_target(store, cert_id, target, by, kind='tls', host='', port=None, sni='', via=None,
               auto=False, key_want=''):
    """A test of what a target serves (1.0.77, in place of the deployment's "Check what is
    served"): made - or the same one found - attached to the certificate, run after a
    deployment on that target, and through the target's connector when it has one. A
    failing one fails the deployment there (deployer.run_deploys). `key_want` ('rsa', 'ecdsa'
    or '' - whichever the server picks): the key the test asks for, where the target serves
    an RSA and an ECDSA certificate on one port (1.0.96, served_places). -> the test's name."""
    from acmelib.certs import api
    trow = S.plugin_row(store, 'target', target)
    if not trow:
        raise LookupError('there is no target %s' % target)
    cls = S.plugin_class('check', kind)
    if cls is None or getattr(cls, 'connector', False) or kind == 'ssh_relay':
        raise ValueError('there is no test module "%s"' % kind)
    tcfg = S.plugin_config('target', trow) or {}
    if via is None:
        via = str(tcfg.get('via') or '').strip()
        if trow.get('kind') in ('agent', 'agent_windows', 'agent_homeassistant', 'agent_synology'):
            # a server with acme-agent (1.0.116): its tests go through its agent (allow probe)
            via = trow['name']
    host = str(host or '').strip()
    port = int(port or getattr(cls, 'default_port', 443) or 443)
    if not 0 < port < 65536:
        raise ValueError('the port %s is not one' % port)
    cfg = {'port': port}
    key_want = str(key_want or '').strip().lower()
    if key_want not in ('', 'rsa', 'ecdsa', 'both'):
        raise ValueError('the key asked for is rsa, ecdsa or both - not %s' % key_want)
    for k, v in (('host', host), ('sni', str(sni or '').strip()), ('via', str(via or '').strip()),
                 ('key_want', key_want)):
        if v:
            cfg[k] = v
    # the certificate must be deployed there - checked before a test is made (1.0.78: a test
    # was left behind, attached to nothing)
    _after_checked(store, cert_id, [target])
    # the same test already there (the same kind, place and way): taken as it is. The key it
    # asks for (1.0.96) tells two of acme's own apart (CUCM's tomcat and tomcat-ECDSA on one
    # port); one of acme's made before asked none is taken over (the key set, not a second
    # test made beside it), and a person's is the same test unless it asks the other key
    name, took, loose = None, None, None
    for r in store.db.rows('SELECT name, config FROM cert_tests WHERE kind = ? ORDER BY id',
                           (kind,)):
        c = S.jload(r.get('config'), {}) or {}
        if not all(str(c.get(k) or '') == str(cfg.get(k) or '')
                   for k in ('host', 'port', 'sni', 'via')):
            continue
        if not host and auto_target(store, r['name']) not in ('', target):
            continue                    # the certificate's first name: one test per target
        kw = str(c.get('key_want') or '').strip().lower()
        if kw == key_want:
            name = r['name']
            break
        if loose is None:
            if not auto_made(store, r['name']):
                if not (kw and key_want):
                    loose = r['name']
            elif not kw:
                loose, took = r['name'], dict(c, key_want=key_want)
    if name is None and loose is not None:
        name = loose
    else:
        took = None
    base = re.sub(r'[^A-Za-z0-9_.-]+', '-', '%s-%s-%d%s' % (
        target, host or 'name', port, ('-' + key_want) if key_want else '')).strip('-')
    base = base[:60] or 'test'
    # as it was named before the key asked for was in its name (1.0.95)
    base_was = re.sub(r'[^A-Za-z0-9_.-]+', '-', '%s-%s-%d' % (
        target, host or 'name', port)).strip('-')[:60] or 'test'
    # made by acme by itself (auto, served_tests): one a person took off stays off - looked at
    # before anything is made (1.0.96: made again in Tests, attached to nothing) - also under
    # the name it had before the key asked for was in it
    if auto and any(store.get_meta(_off_key(cert_id, n)) for n in {name or base, base, base_was}):
        return None
    if took is not None:
        trow_ = store.db.row('SELECT id FROM cert_tests WHERE name = ?', (name,))
        store.db.update('cert_tests', trow_['id'], {'config': json.dumps(took)})
        mark_auto(store, name, auto_target(store, name) or target)
    if name is None:
        name, n = base, 2
        while S.plugin_row(store, 'check', name):
            name = '%s-%d' % (base, n)
            n += 1
        api.family_save(store, 'check', {'name': name, 'kind': kind, 'config': cfg,
                                         'note': 'what %s serves %s' % (target, AUTO_NOTE)},
                        by)
        mark_auto(store, name, target)
    have = store.db.row('SELECT * FROM cert_checks WHERE cert_id = ? AND test = ?',
                        (int(cert_id), name))
    if have is None:
        if auto and store.get_meta(_off_key(cert_id, name)):
            return None                     # taken off by a person: left off (1.0.95)
        attach(store, cert_id, [name], by, after_target=target)
    else:
        # tied to other targets: this one too; "only by its schedule" ('-') chosen by a person
        # stays (1.0.95: every save of the deployment's options undid it) - one acme left
        # with no target when the deployment went (target_gone, its mark) is tied again
        # (1.0.96); a '-' not known to be acme's is a person's
        now = after_list(have.get('after_target'))
        if now and AFTER_NONE not in now and target not in now:
            after(store, have['id'], '\n'.join(now + [target]), by)
        elif AFTER_NONE in now and store.get_meta(_gone_key(cert_id, name)):
            after(store, have['id'], target, by)
    return name


AUTO_NOTE = '(made from its deployment)'
# a served place's host meaning "the certificate's first name" (1.0.96, plugins/base.py)
CERT_NAME = '{name}'


def _auto_key(name):
    return 'certs:test_auto:%s' % str(name)[:150]


def _made_as(row):
    """What a test is - its module, settings and note - as one value (mark_auto)."""
    cfg = S.jload(row.get('config'), {}) or {}
    return hashlib.sha256(json.dumps([str(row.get('kind') or ''), cfg,
                                      str(row.get('note') or '')], sort_keys=True,
                                     default=str).encode('utf-8')).hexdigest()


def mark_auto(store, name, target):
    """The test `name` as acme made it from a deployment to `target` (1.0.96): what it is then,
    kept - changed in any way since, by a person, it is theirs (auto_made)."""
    row = store.db.row('SELECT * FROM cert_tests WHERE name = ?', (name,))
    if row:
        store.set_meta(_auto_key(name), json.dumps({'made': _made_as(row),
                                                    'target': str(target or '')[:190]}))


def _auto_mark(store, name):
    got = S.jload(store.get_meta(_auto_key(name)), None)
    return got if isinstance(got, dict) else None


def auto_made(store, name):
    """Whether a test is one acme made from a deployment and nobody changed since (1.0.96: its
    mark, mark_auto - a test a person edited kept acme's note, the page keeps it when the box
    is left empty, and was deleted with the certificate). One made before the mark: its note
    is acme's and it was never saved again."""
    r = store.db.row('SELECT * FROM cert_tests WHERE name = ?', (name,))
    if not r:
        return False
    mark = _auto_mark(store, name)
    if mark is not None:
        return mark.get('made') == _made_as(r)
    if not str(r.get('note') or '').endswith(AUTO_NOTE):
        return False
    try:
        return abs(float(r.get('updated') or 0) - float(r.get('created') or 0)) < 1
    except (TypeError, ValueError):
        return False


def auto_target(store, name):
    """The target acme made the test `name` for ('' - none known): its mark, or its note."""
    mark = _auto_mark(store, name)
    if mark is not None and mark.get('target'):
        return str(mark['target'])
    r = store.db.row('SELECT note FROM cert_tests WHERE name = ?', (name,))
    m = re.match(r'^what (.+) serves %s$' % re.escape(AUTO_NOTE), str((r or {}).get('note') or ''))
    return m.group(1) if m else ''


def auto_target_renamed(store, old, new):
    """The target `old` renamed `new`: the marks of the tests acme made for it name it."""
    pre = _auto_key('')
    for r in store.db.rows('SELECT k, v FROM meta WHERE k LIKE ?', (pre + '%',)):
        got = S.jload(r.get('v'), None)
        if r['k'].startswith(pre) and isinstance(got, dict) and got.get('target') == old:
            got['target'] = new
            store.set_meta(r['k'], json.dumps(got))


def test_meta_out(store, name):
    """A test's rows in meta, with it in the configuration's file (1.0.96)."""
    v = store.get_meta(_auto_key(name))
    return {'auto': v} if v not in (None, '') else {}


def test_meta_in(store, name, meta):
    if isinstance(meta, dict) and meta.get('auto') not in (None, ''):
        store.set_meta(_auto_key(name), str(meta['auto']))
    else:
        store.db.run('DELETE FROM meta WHERE k = ?', (_auto_key(name),))


def test_meta_drop(store, name):
    store.db.run('DELETE FROM meta WHERE k = ?', (_auto_key(name),))


def drop_auto_left(store, by, names=None, target=None):
    """Tests acme made from a deployment (auto_made) that nothing needs any more, deleted: those
    in `names` attached to no certificate (the certificate deleted), or those made for the
    target `target` attached to none - or only where they run after no deployment, left so
    when the deployment went (target_gone, its mark), not by a person (the target deleted;
    "after any deployment" is not loose, and a '-' not known to be acme's stays). A test made
    or changed by a person stays, and one another test runs stays. -> the names deleted."""
    from acmelib.certs import api
    cand = set(str(n) for n in (names or []) if n)
    if target:
        for r in store.db.rows('SELECT name FROM cert_tests'):
            if auto_target(store, r['name']) == target:
                cand.add(r['name'])
    gone = []
    for name in sorted(cand):
        row = store.db.row('SELECT * FROM cert_tests WHERE name = ?', (name,))
        if not row or not auto_made(store, name):
            continue
        att = store.db.rows('SELECT id, cert_id, after_target FROM cert_checks WHERE test = ?',
                            (name,))
        loose = [a for a in att if after_list(a.get('after_target')) == [AFTER_NONE]
                 and store.get_meta(_gone_key(a['cert_id'], name))]
        if att and not (target and len(loose) == len(att)):
            continue
        try:
            if any(u['where'] != 'certificate' for u in api.family_uses(store, 'check', row)):
                continue                        # another test runs it
            for a in loose:
                store.db.run('DELETE FROM cert_checks WHERE id = ?', (int(a['id']),))
                store.db.run('DELETE FROM meta WHERE k = ?', (_gone_key(a['cert_id'], name),))
            api.family_delete(store, 'check', {'id': row['id']}, by, quiet=True)
            gone.append(name)
        except Exception:                                   # noqa: BLE001
            continue                            # left as it is - a person can delete it
    return gone


def verify_to_tests(store, dep, opts, by):
    """A deployment's "Check what is served" (verify, verify_sni) made into tests of its
    target (for_target) and taken out of its options (1.0.77). -> the names; `opts` changed."""
    lines = [x.strip() for x in str(opts.get('verify') or '').replace(',', '\n').split('\n')
             if x.strip()] if not isinstance(opts.get('verify'), list) else \
        [str(x).strip() for x in opts['verify'] if str(x).strip()]
    sni = str(opts.get('verify_sni') or '').strip()
    made = []
    from acmelib.plugins.targets._common import split_hostport
    trow = S.plugin_row(store, 'target', dep['target'])
    tcls = S.row_class('target', trow) if trow else None
    dport = int(getattr(tcls, 'default_verify_port', 443) or 443)
    left = []
    # a preset's "{host}" (the command line's --set preset=nginx, 1.0.95): the target's host -
    # it was made a test of a host called "{host}", never reached, failing every deployment
    thost = str((S.jload(trow.get('config'), {}) or {}).get('host') or '').strip() if trow else ''
    if ':' in thost:
        # an IPv6 address: [2001:db8::1]:443 (1.0.96) - also where the line has it in brackets
        # already ("[{host}]:8443" was [[2001:db8::1]]:8443, a test that never passed)
        thost = '[%s]' % thost.strip('[]')
        lines = [x.replace('[{host}]', '{host}') for x in lines]
    lines = [x.replace('{host}', thost) if '{host}' in x and thost else x for x in lines]
    lines = [x for x in lines if '{host}' not in x]
    for hp in lines[:10]:
        # as the old check read it (1.0.78): [v6]:port, a bare IPv6 address, the target's own
        # default port (Proxmox 8006, Synology 5001...) - not "2001:db8::1" as host "2001:db8:"
        try:
            host, port = split_hostport(hp, dport)
            made.append(for_target(store, dep['cert_id'], dep['target'], by, 'tls', host,
                                   int(port), sni))
        except (LookupError, ValueError) as e:
            left.append(hp)
            E.log('the check of what %s serves (%s) was not made a test: %s' % (
                dep['target'], hp, e), 'warn')
    for k in ('verify', 'verify_sni', 'verify_tries', 'verify_wait'):
        opts.pop(k, None)
    if left:                                    # kept, not lost: made the next time (1.0.78)
        opts['verify'] = '\n'.join(left)
        if sni:
            opts['verify_sni'] = sni
    return made


def served_places(store, dep, kinds=False):
    """Where the target of the deployment `dep` serves the certificate (its module's
    served_places for the deployment's options), as the tests made of it name it: [(host,
    port, key_want)] - host '' for the certificate's first name. None: not read."""
    trow = S.plugin_row(store, 'target', dep['target'])
    if not trow:
        return []
    try:
        from acmelib.certs import runtime
        ctx = runtime.RunContext(store, None, scope='target:%s' % trow['name'], on_hostkey=False)
        inst = S.plugin_instance(store, 'target', trow, ctx)
        places = list(inst.served_places(S.jload(dep.get('options'), {}) or {}) or [])
    except Exception as e:                              # noqa: BLE001
        E.log('where %s serves could not be read: %s' % (dep['target'], e), 'warn')
        return None
    out = []
    for place in places[:5]:
        # (host, port) - or (host, port, key): the key the test asks for, 'rsa' / 'ecdsa', where
        # one port serves both (1.0.96: CUCM's tomcat and tomcat-ECDSA); host CERT_NAME: the
        # certificate's first name (the test made with no host connects to it)
        host, port = place[0], place[1]
        want = str(place[2] or '') if len(place) > 2 else ''
        # 1.0.258: a fourth thing - the test module for the place (MikroTik's api-ssl)
        kind = str(place[3] or '') if len(place) > 3 else ''
        host = str(host or '').strip()
        first = host == CERT_NAME
        if first:
            host = ''
        if '://' in host:
            try:
                u = urllib.parse.urlsplit(host)
                host, port = u.hostname or '', u.port or port
            except ValueError:
                continue
        host = host.strip('[]').rstrip('/')
        if not host and not first:
            continue
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        if kinds:
            out.append((host, port, want.strip().lower(), kind.strip() or 'tls'))
        else:
            out.append((host, port, want.strip().lower()))
    return out


def served_off(store, dep_id, on):
    """1.0.204: no test of what a deployment serves made by acme for it (chosen when it was
    made: none, or tests of a person's attached instead) - kept while the deployment is."""
    k = 'certs:served_off:%s' % int(dep_id)
    if on:
        store.set_meta(k, '1')
    else:
        store.db.run('DELETE FROM meta WHERE k = ?', (k,))


def served_tests(store, dep, by):
    """Tests of where the target serves the certificate (its module's served_places), made
    with a new deployment (1.0.93): the module checked them itself after a deployment until
    1.0.92 - what is served is checked by the tests attached only. -> the names."""
    if dep and dep.get('id') and store.get_meta('certs:served_off:%s' % int(dep['id'])):
        return []
    places = served_places(store, dep, kinds=True)
    made = []
    for host, port, want, kind in places or []:
        try:
            got = for_target(store, dep['cert_id'], dep['target'], by, kind, host, int(port),
                             auto=True, key_want=want)
            if got:
                made.append(got)
        except (LookupError, ValueError) as e:
            E.log('the test of what %s serves (%s:%s) was not made: %s' % (
                dep['target'], host, port, e), 'warn')
    return made


@_one_at_a_time
def served_follow(store, cert_id, target, before, by):
    """A deployment's options changed so that its target serves the certificate elsewhere
    (1.0.96: a vSphere Supervisor deployment switched to the NSX ingress kept the test of the
    API endpoint, which failed every deployment after): the tests acme made of a place served
    `before` ([(host, port, key_want)], served_places) and served by none of the certificate's
    deployments there now run after it no more - detached when tied to it alone, deleted when
    attached to nothing (drop_auto_left). Tests a person made or changed stay. -> names gone."""
    if not before:
        return []
    now = set()
    for dep in store.db.rows('SELECT * FROM cert_deploys WHERE cert_id = ? AND target = ?',
                             (int(cert_id), target)):
        got = served_places(store, dep)
        if got is None:
            return []                       # not read: nothing taken away on a guess
        now |= set(got)
    gone = set(before) - now
    if not gone:
        return []
    left = []
    for r in store.db.rows('SELECT id, test, after_target FROM cert_checks WHERE cert_id = ?',
                           (int(cert_id),)):
        have = after_list(r.get('after_target'))
        if target not in have:
            continue
        t = store.db.row('SELECT config, note, kind FROM cert_tests WHERE name = ?', (r['test'],))
        if not t or t.get('kind') != 'tls' or not auto_made(store, r['test']) or \
                auto_target(store, r['test']) not in ('', target):
            continue
        c = S.jload(t.get('config'), {}) or {}
        try:
            key = (str(c.get('host') or ''), int(c.get('port') or 443),
                   str(c.get('key_want') or '').lower())
        except (TypeError, ValueError):
            continue
        if key not in gone or c.get('sni'):
            continue
        rest = [x for x in have if x != target]
        if rest:
            store.db.update('cert_checks', r['id'], {'after_target': '\n'.join(rest)})
        else:
            store.db.run('DELETE FROM cert_checks WHERE id = ?', (int(r['id']),))
            left.append(r['test'])
    gone_names = drop_auto_left(store, by, names=left) if left else []
    for n in gone_names:
        store.add_event('certificates', 'the test %s, made from a deployment to %s, deleted by %s '
                        '- the deployment serves the certificate elsewhere now' % (n, target, by),
                        who=by)
    return gone_names


def served_migrate(store, by='acme 1.0.93'):
    """Once (1.0.93): every deployment on a target whose module checked what it serves
    itself gets that as a test - none left without the check it had."""
    n = 0
    for dep in store.db.rows('SELECT * FROM cert_deploys'):
        n += len(served_tests(store, dep, by))
    return n


def _tries_for(store, chk, targets):
    """The waits of a test run after a deployment: longer where a target restarts for long
    (its module's served_wait, 1.0.93 - vCenter, a BMC)."""
    longest = None
    for tg in (after_list(chk.get('after_target')) or
               sorted(x for x in (targets or []) if '#' not in x)):
        if targets is not None and tg not in targets:
            continue
        trow = S.plugin_row(store, 'target', after_target_of(tg))
        cls = S.row_class('target', trow) if trow else None
        w = getattr(cls, 'served_wait', None) if cls else None
        if callable(w):
            did = after_deploy_of(tg)
            dep = store.db.row('SELECT options FROM cert_deploys WHERE id = ?', (did,)) if did \
                else store.db.row('SELECT options FROM cert_deploys WHERE cert_id = ? AND '
                                  'target = ?', (int(chk['cert_id']), after_target_of(tg)))
            try:
                w = w(S.jload((dep or {}).get('options'), {}) or {})
            except Exception:                           # noqa: BLE001
                w = None
        if w and (longest is None or w[0] * w[1] > longest[0] * longest[1]):
            longest = w
    if not longest:
        return AFTER_DEPLOY_TRIES
    tries, wait = max(1, int(longest[0])), max(1, int(longest[1]))
    return (3,) + (wait,) * (tries - 1)


def verify_migrate(store, by='acme 1.0.77'):
    """Every deployment's "Check what is served" made into tests, once (1.0.77)."""
    n = 0
    for dep in store.db.rows("SELECT * FROM cert_deploys WHERE options LIKE '%verify%'"):
        opts = S.jload(dep.get('options'), {}) or {}
        if not opts.get('verify') and 'verify_sni' not in opts:
            continue
        made = verify_to_tests(store, dep, opts, by)
        store.db.update('cert_deploys', dep['id'], {'options': json.dumps(opts)})
        n += len(made)
    return n


def target_gone(store, cert_id, target):
    """The certificate no longer goes to `target` (its deployment taken away or moved, 1.0.78):
    its tests that ran after a deployment there name it no more - they named it and never ran
    again, and changing them said "not deployed on ...". One left with no target runs on its
    schedule only (not after every deployment: it was tied to that one)."""
    ids = {int(r['id']) for r in store.db.rows('SELECT id FROM cert_deploys WHERE cert_id = ? '
                                               'AND target = ?', (int(cert_id), target))}
    for r in store.db.rows('SELECT id, test, after_target FROM cert_checks WHERE cert_id = ?',
                           (int(cert_id),)):
        have = after_list(r.get('after_target'))
        # 1.0.180: one deployment of several on the target gone - the tests tied to it alone
        # name it no more (the target itself stays while one is left there)
        gone = [x for x in have if after_target_of(x) == target and
                (not ids or (after_deploy_of(x) is not None and after_deploy_of(x) not in ids))]
        if gone:
            rest = [x for x in have if x not in gone]
            store.db.update('cert_checks', r['id'], {'after_target': '\n'.join(rest) or AFTER_NONE})
            if not rest:
                # left with none by acme, not by a person (1.0.96): tied again by the next
                # deployment there, and deleted with the target when acme made it
                store.set_meta(_gone_key(cert_id, r['test']), json.dumps({'at': time.time(),
                                                                          'target': target}))


def detach(store, ident):
    row = store.db.row('SELECT * FROM cert_checks WHERE id = ?', (int(ident),))
    if not row:
        raise LookupError('there is no such test of a certificate')
    store.db.run('DELETE FROM cert_checks WHERE id = ?', (int(ident),))
    store.db.run('DELETE FROM meta WHERE k = ?', (_gone_key(row['cert_id'], row['test']),))
    # one acme made from a deployment, taken off by a person, is not attached again by the
    # next save of that deployment (1.0.95)
    try:
        if auto_made(store, row['test']):
            store.set_meta(_off_key(row['cert_id'], row['test']), json.dumps({'at': time.time()}))
    except Exception:                                   # noqa: BLE001
        pass


BY_TEST = S.CERT_META_BY_TEST


def _off_key(cert_id, test):
    return BY_TEST['served_off'] % int(cert_id) + str(test)[:120]


def _gone_key(cert_id, test):
    return BY_TEST['after_gone'] % int(cert_id) + str(test)[:120]


AFTER_NONE = '-'      # after_target: no deployment runs the test - only its schedule (1.0.66)


def after_list(v):
    """The targets a test runs after (1.0.65): '' - any; one name, or several, one a line;
    '-' (AFTER_NONE, 1.0.66) - none."""
    if isinstance(v, (list, tuple)):
        items = v
    else:
        items = str(v or '').replace(',', '\n').split('\n')
    out = []
    for x in items:
        x = str(x or '').strip()
        if x and x not in out:
            out.append(x[:190])
    return out[:50]


def after_target_of(x):
    """'target' or 'target#deployment id' (1.0.180: one deployment of several on a target) ->
    the target."""
    return str(x or '').split('#', 1)[0]


def after_deploy_of(x):
    """The deployment id of 'target#id', or None (any deployment on the target)."""
    _, _, d = str(x or '').partition('#')
    try:
        return int(d) if d else None
    except ValueError:
        return None


def after_words(store, x):
    """'target' or 'target (its deployment N: what it does)' - for the plan and the console."""
    did = after_deploy_of(x)
    if did is None:
        return after_target_of(x)
    try:
        d = store.db.row('SELECT options FROM cert_deploys WHERE id = ?', (did,))
        o = S.jload((d or {}).get('options'), {}) or {}
        w = ', '.join((k if v is True else '%s %s' % (k, v)) for k, v in sorted(o.items())
                      if v not in ('', None, False) and not isinstance(v, (dict, list)) and
                      'password' not in k)[:120]
    except Exception:                                   # noqa: BLE001
        w = ''
    return '%s (its deployment %d%s)' % (after_target_of(x), did, ': ' + w if w else '')


def after_has_target(entries, target):
    """A test tied to `target` - to any deployment there, or to one of them (1.0.180)."""
    return any(after_target_of(x) == target for x in entries)


def _after_checked(store, cert_id, targets):
    if AFTER_NONE in targets:
        return AFTER_NONE
    deps = store.db.rows('SELECT id, target FROM cert_deploys WHERE cert_id = ?', (int(cert_id),))
    have = {r['target'] for r in deps}
    ids = {(r['target'], int(r['id'])) for r in deps}
    for t in targets:
        tg, did = after_target_of(t), after_deploy_of(t)
        if tg not in have:
            raise ValueError('the certificate is not deployed on %s' % tg)
        if '#' in t and (did is None or (tg, did) not in ids):
            raise ValueError('the certificate has no such deployment on %s' % tg)
    joined = '\n'.join(targets)
    if len(joined) > 190:
        # the column holds 190 characters on MariaDB (1.0.77): a vague "too big" came back
        raise ValueError('too many targets for one test (%d characters of names, 190 at most) - '
                         'choose "every deployment" instead' % len(joined))
    return joined


def after(store, ident, target, by):
    """The targets after whose deployment the test runs ('' - after any) (1.0.65)."""
    chk = store.db.row('SELECT * FROM cert_checks WHERE id = ?', (int(ident),))
    if not chk:
        raise LookupError('there is no such test of a certificate')
    target = _after_checked(store, chk['cert_id'], after_list(target))
    store.db.update('cert_checks', int(ident), {'after_target': target, 'updated': time.time(),
                                                 'updated_by': str(by)[:190]})
    # chosen by a person now: no longer the '-' acme left (target_gone)
    store.db.run('DELETE FROM meta WHERE k = ?', (_gone_key(chk['cert_id'], chk['test']),))
    return chk


def switch(store, ident, on, by, follow=True):
    """A test switched on or off on a certificate. 1.0.309: one switch with the test itself (the
    Tests list) - when the test is attached to this certificate only, the test follows; attached
    to other certificates too, only this certificate's is switched (it is "off here")."""
    store.db.update('cert_checks', int(ident), {'enabled': 1 if on else 0,
                                                 'updated': time.time(),
                                                 'updated_by': str(by)[:190]})
    if not follow:
        return
    row = store.db.row('SELECT id, test FROM cert_checks WHERE id = ?', (int(ident),))
    if not row:
        return
    others = store.db.row('SELECT COUNT(*) AS n FROM cert_checks WHERE test = ? AND id <> ?',
                          (row['test'], row['id']))
    if int((others or {}).get('n') or 0):
        return
    trow = S.plugin_row(store, 'check', row['test'])
    if trow and bool(trow.get('enabled', 1)) != bool(on):
        store.db.update('cert_tests', trow['id'], {'enabled': 1 if on else 0, 'updated': time.time()})


def follow_test(store, name, on, by):
    """The test itself switched on or off (the Tests list, 1.0.309): every certificate it is
    attached to follows - one switch, not "on" in one place and "off here" in another."""
    for r in store.db.rows('SELECT id, enabled FROM cert_checks WHERE test = ?', (name,)):
        if bool(r.get('enabled') if r.get('enabled') is not None else 1) != bool(on):
            switch(store, r['id'], on, by, follow=False)


# ---------------------------------------------------------------------------
# What is expected, where to connect
# ---------------------------------------------------------------------------
def expected(store, cert):
    """{current: {fp: (variant, version)}, old: {fp: version}, names, chain: [fp],
    not_after}."""
    cur = {}
    # A revoked one is not the current one (1.0.79: a server serving it was "ok") - also when a
    # new one could not be issued after it and it says "failed" (1.0.80)
    gone = S.revoked_fps(store, cert['id']) if cert.get('id') else set()
    if cert.get('fingerprint') and cert.get('state') != 'revoked' and \
            str(cert['fingerprint']).upper() not in gone:
        cur[str(cert['fingerprint']).upper()] = ('main', cert.get('version'))
    if cert.get('alt_fingerprint') and cert.get('alt_state') != 'revoked' and \
            str(cert['alt_fingerprint']).upper() not in gone:
        cur[str(cert['alt_fingerprint']).upper()] = ('alt', cert.get('alt_version'))
    old = {}
    for r in store.db.rows('SELECT version, fingerprint FROM cert_versions WHERE cert_id = ?',
                           (cert['id'],)):
        fp = str(r.get('fingerprint') or '').upper()
        if fp and fp not in cur:
            old[fp] = r.get('version')
    chain = []
    for _label, pem in pki.split_pem(cert.get('chain_pem') or ''):
        try:
            chain.append(pki.cert_info(pem)['sha256'])
        except Exception:                               # noqa: BLE001
            pass
    names = S.jload(cert.get('names'), []) or []
    if isinstance(names, str):
        names = [n for n in names.replace(',', ' ').split() if n]
    # what acme keeps, described - drawn beside what the server sends (1.0.34)
    infos = []
    for variant, pem_col, ver_col in (('main', 'cert_pem', 'version'), ('alt', 'alt_cert_pem', 'alt_version')):
        if not cert.get(pem_col):
            continue
        try:
            i = pki.cert_info(cert[pem_col])
        except Exception:                               # noqa: BLE001
            continue
        infos.append({'variant': variant, 'version': cert.get(ver_col),
                      'fingerprint': str(i.get('sha256') or '').upper(),
                      'subject': i.get('subject_dn'), 'issuer': i.get('issuer_dn'),
                      'not_before': i.get('not_before'), 'not_after': i.get('not_after'),
                      'names': [str(n).lower() for n in (i.get('names') or [])][:50],
                      'key': _key_words(i)})
    return {'current': cur, 'old': old, 'names': [str(n).lower() for n in names],
            'chain': chain, 'not_after': cert.get('not_after'), 'cert': cert.get('name'),
            'infos': infos,
            'key_type': _key_type_of(cert),
            'twin': bool(cert.get('alt_fingerprint')),
            # what a test asks about (1.0.175: OCSP - the certificate and its issuer)
            'cert_pem': cert.get('cert_pem') or '', 'chain_pem': cert.get('chain_pem') or ''}


def _key_words(info):
    """RSA 4096, EC 384 - a key said once (cert_info gives ec-256 and 256)."""
    kt, bits = str(info.get('key_type') or ''), str(info.get('key_bits') or '')
    fam = 'EC' if kt.lower().startswith('ec') else ('RSA' if 'rsa' in kt.lower() else kt.upper())
    return ('%s %s' % (fam, bits)).strip() if bits else (fam or kt)


def _cn(dn):
    m = re.search(r'CN=([^,/]+)', str(dn or ''))
    return m.group(1) if m else str(dn or '')


def compare(detail):
    """What acme keeps against what the server sent, line by line (1.0.34) - for the
    job's log, the event and the mail: [(what, in acme, sent, the same)]. The half of
    a dual certificate nearest to what was sent is the one set against."""
    d = detail or {}
    sv = d.get('served') or {}
    exps = d.get('expected') or []
    if not sv.get('fingerprint') or not exps:
        return []
    fp = str(sv['fingerprint']).upper()
    fam = _key_family(sv.get('key'))
    near = next((e for e in exps if e.get('fingerprint') == fp), None) or \
        next((e for e in exps if _key_family(e.get('key')) == fam), None) or exps[0]
    day = lambda t: time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(float(t))) if t else '-'  # noqa: E731
    rows = [
        ('names', ', '.join(near.get('names') or []) or '-', ', '.join(sv.get('names') or []) or '-',
         sorted(near.get('names') or []) == sorted(sv.get('names') or [])),
        ('issued by', _cn(near.get('issuer')) or '-', _cn(sv.get('issuer')) or '-',
         _cn(near.get('issuer')) == _cn(sv.get('issuer'))),
        ('valid until', day(near.get('not_after')), day(sv.get('not_after')),
         int(float(near.get('not_after') or 0)) == int(float(sv.get('not_after') or 0))),
        ('key', near.get('key') or '-', sv.get('key') or '-',
         str(near.get('key') or '').strip() == str(sv.get('key') or '').strip()),
        ('SHA-256', _short_fp(near.get('fingerprint')), _short_fp(fp), near.get('fingerprint') == fp)]
    if len(exps) > 1:
        rows.insert(0, ('set against', 'the %s (%s)' % ('twin' if near.get('variant') == 'alt'
                                                        else 'certificate', near.get('key')),
                        '', True))
    return rows


def _short_fp(fp):
    f = re.sub(r'[^0-9A-F]', '', str(fp or '').upper())
    f = ':'.join(f[i:i + 2] for i in range(0, len(f), 2))
    return f[:23] + '…' + f[-8:] if len(f) > 32 else f


def compare_lines(detail):
    """compare() as lines of text: the ones that differ first, marked - for each half of a
    test asked for both keys, the one that failed."""
    halves = (detail or {}).get('halves')
    if halves:
        out = []
        for h in halves:
            if h.get('ok'):
                out.append('  %s: %s' % (h.get('half'), h.get('said')))
                continue
            out.append('  %s: %s' % (h.get('half'), h.get('said')))
            out += ['  ' + x for x in _compare_lines(h.get('detail'))]
        return out
    return _compare_lines(detail)


def _compare_lines(detail):
    rows = compare(detail)
    out = []
    for what, mine, sent, same in sorted(rows, key=lambda r: r[3]):
        if what == 'set against':
            out.append('  set against: %s' % mine)
        elif same:
            out.append('  = %s: %s' % (what, mine))
        else:
            out.append('  ✗ %s: acme %s | sent %s' % (what, mine, sent))
    return out


def _key_type_of(cert):
    """The key type of the certificate in use: read from it, else as the row says."""
    try:
        if cert.get('cert_pem'):
            return str(pki.cert_info(cert['cert_pem']).get('key_type') or '')
    except Exception:                                   # noqa: BLE001
        pass
    return str(cert.get('key_type') or '')


def _key_family(words):
    """RSA, ECDSA or '' of a key type as acme writes it (RSA 4096, EC P-256, ec-256)."""
    w = str(words or '').strip().lower()
    if w.startswith('ec') or 'ecdsa' in w:
        return 'ECDSA'
    return 'RSA' if 'rsa' in w else ''


def target_host(trow):
    """The address of a target, as its settings say it (host, address, url...)."""
    if not trow:
        return ''
    cfg = S.plugin_config('target', trow) if trow.get('config') is not None else {}
    for k in ('host', 'address', 'hostport', 'server', 'ip', 'hostname', 'url', 'api_url',
              'base_url', 'endpoint'):
        v = str(cfg.get(k) or '').strip()
        if not v:
            continue
        if '://' in v:
            return urllib.parse.urlsplit(v).hostname or ''
        if v.startswith('['):
            return v[1:].split(']')[0]
        if v.count(':') == 1:
            return v.split(':')[0]
        return v
    return ''


def _covers(names, host):
    host = str(host or '').lower().rstrip('.')
    if any(ord(c) > 127 for c in host):
        # the names of a certificate are A-labels (1.0.52): bücher.de as typed matched none
        try:
            host = '.'.join(x.encode('idna').decode('ascii') if any(ord(c) > 127 for c in x)
                            else x for x in host.split('.'))
        except UnicodeError:
            pass
    for n in names or []:
        n = str(n).lower().rstrip('.')
        if n == host:
            return True
        if n.startswith('*.') and host.count('.') >= 1 and host.split('.', 1)[1] == n[2:]:
            return True
    return False


def judge(exp, served, host, sni, require_trusted=False, trusted=None, why_untrusted='',
          check_name='', expect='current', check_chain=True):
    """What the chain served means, against what acme expects -> the result.
    `expect`: current (the version now, or its twin) | main | alt | any (any version)."""
    t = time.time()
    cur = dict(exp['current'])
    old = dict(exp['old'])
    if expect in ('main', 'alt'):
        for fp, (variant, version) in list(cur.items()):
            if variant != expect:
                old[fp] = version
                cur.pop(fp)
    elif expect == 'any':
        for fp, version in old.items():
            cur[fp] = ('main', version)
        old = {}
    chain = served.get('chain') or []
    leaf = pki.cert_info(chain[0])
    fp = leaf['sha256'].upper()
    said_names = [str(n).lower() for n in leaf.get('names') or []]
    detail = {'served': {'fingerprint': fp, 'subject': leaf.get('subject_dn'),
                         'issuer': leaf.get('issuer_dn'), 'serial': leaf.get('serial'),
                         'not_before': leaf.get('not_before'), 'not_after': leaf.get('not_after'),
                         'names': said_names[:50], 'key': _key_words(leaf)},
              'chain_len': len(chain), 'whole_chain': bool(served.get('whole_chain')),
              'tls': served.get('tls') or '', 'cipher': served.get('cipher') or '',
              'said': str(served.get('said') or '')[:300], 'host': host, 'sni': sni,
              'trusted': trusted, 'why_untrusted': why_untrusted[:300],
              'expected': exp.get('infos') or [], 'cert': exp.get('cert') or ''}
    warns = []
    if fp in cur:
        variant, version = cur[fp]
        state = 'ok'
        words = 'serves the current certificate (version %s%s)' % (
            version, ', its twin' if variant == 'alt' else '')
        detail['version'] = version
        detail['variant'] = variant
    elif fp in old:
        state = 'old'
        words = 'serves %s (%s) of %s - not the one expected' % (
            'an old version' if fp in exp['old'] else 'the other key type', old[fp],
            exp.get('cert') or 'the certificate') if expect != 'current' else \
            'serves an old version (%s) of %s - the new one did not reach the server' % (
                old[fp], exp.get('cert') or 'the certificate')
        detail['version'] = old[fp]
    else:
        state = 'other'
        words = 'serves another certificate: %s, issued by %s, until %s' % (
            leaf.get('cn') or leaf.get('subject_dn') or '?', (leaf.get('issuer') or {}).get(
                'CN') or leaf.get('issuer_dn') or '?',
            time.strftime('%Y-%m-%d', time.gmtime(leaf.get('not_after') or 0)))
        # the other half of a dual certificate acme does not keep (1.0.34): said as that
        mine, theirs = _key_family(exp.get('key_type')), _key_family(leaf.get('key_type'))
        names = set(exp.get('names') or [])
        if mine and theirs and mine != theirs and names and set(said_names) == names \
                and not exp.get('twin'):
            detail['twin_missing'] = theirs
            words = ('serves the %s twin of this certificate (the same names, issued by %s) - '
                     'acme keeps only its %s one: import the %s one into it as its twin, or '
                     'set "Key asked for" to %s' % (
                         theirs, (leaf.get('issuer') or {}).get('CN') or '?', mine, theirs, mine))
    if state == 'ok':
        name = check_name or (sni if sni != '-' else '') or host
        # a signing certificate (OCSP) or an RA one (SCEP) holds no name of the place: not
        # looked for there unless set (1.0.175)
        if served.get('name_free') and not check_name:
            name = ''
        if name and not _covers(said_names, name):
            warns.append('%s is not one of its names' % name)
        days = int(E.CONFIG.get('certs_checks_warn_days') or 0)
        left = (leaf.get('not_after') or 0) - t
        if left <= 0 or float(leaf.get('not_before') or 0) > t:
            # not good now (1.0.52): an expired one served passed with a warning - and its
            # test alerted nobody while renewals failed
            state = 'other'
            words = ('serves the current certificate, but it has run out' if left <= 0 else
                     'serves the current certificate, but it is not valid yet')
        elif days and left < days * 86400:
            warns.append('it ends in %s' % E.human_span(max(0, left)))
        # The intermediates looked for unless switched off for the test (1.0.65: a server whose
        # clients have them already, say).
        if check_chain and served.get('whole_chain') and exp['chain'] and len(chain) < 2 and \
                not leaf.get('self_signed'):
            warns.append('the server sends no intermediate certificate')
        if trusted is False:
            if require_trusted:
                state = 'other'
                words = 'serves the current certificate, but it is not trusted here: %s' % (
                    why_untrusted or 'not verified')
            else:
                detail['note'] = 'not trusted by this machine\'s CAs: %s' % why_untrusted
        if warns and state == 'ok':
            state = 'warn'
            words += ' - but ' + '; '.join(warns)
    # what the service answered besides its certificate is wrong (1.0.175: an OCSP answer
    # stale, unsigned, "unknown"; an RA certificate missing): the certificate right, the answer
    # not - as an HTTP fault
    if served.get('fault'):
        detail['fault'] = str(served['fault'])[:400]
        if state in ('ok', 'warn'):
            state = 'answer'
            words += ' - but %s' % str(served['fault'])[:400]
    http = served.get('http')
    if http:
        detail['http'] = http
        if http.get('fault') and state in ('ok', 'warn'):
            state = 'answer'
            words += ' - but over HTTP %s' % http['fault']
        elif state in ('ok', 'warn'):
            words += ' - HTTP %s' % http.get('status')
    if served.get('alpn'):
        detail['alpn'] = served['alpn']
    detail['warnings'] = warns
    return {'state': state, 'ok': state in ('ok', 'warn'), 'said': words, 'detail': detail}


def _first_name(exp):
    return next((n for n in exp['names'] if not n.startswith('*.')), '')


def probe(store, chk, cert=None):
    """One run of a test attached to a certificate (chk: {cert_id, test}, or a test's
    settings tried before they are kept: {cert_id, kind, config}) -> {state, ok, said,
    detail, ms}. Never raises."""
    t0 = time.time()
    try:
        cert = cert or S.cert_get(store, chk['cert_id'])
        if not cert or not cert.get('cert_pem'):
            raise PluginError('the certificate has not been issued yet')
        if chk.get('config') is not None:
            cfg = dict(chk['config'])
            cls = S.plugin_class('check', chk['kind'], cfg.get(S.VERSION_KEY))
            name = 'unsaved'
        else:
            trow = S.plugin_row(store, 'check', chk['test'])
            if not trow:
                raise PluginError('there is no test %s any more' % chk['test'], retry=False)
            cls = S.row_class('check', trow)
            cfg = S.plugin_config('check', trow)
            name = trow['name']
        if cls is None:
            raise PluginError('there is no test module "%s"' % (chk.get('kind') or '?'))
        exp = expected(store, cert)
        if getattr(cls, 'composite', False):
            got = probe_relay(store, name, cls, cfg, cert, exp)
        else:
            mod = cls(cfg, None)
            host = str(cfg.get('host') or '').strip() or _first_name(exp)
            port = int(cfg.get('port') or cls.default_port)
            sni = str(cfg.get('sni') or '').strip() or _first_name(exp) or host
            via = str(cfg.get('via') or '').strip()
            got = _through(store, via, mod, host, port, sni, exp) if via else \
                _one_served(mod, host, port, sni, exp)
    except PluginError as e:
        got = {'state': 'unreachable', 'ok': False, 'said': str(e), 'detail': {}}
    except Exception as e:                              # noqa: BLE001
        got = {'state': 'unreachable', 'ok': False,
               'said': '%s: %s' % (type(e).__name__, e), 'detail': {}}
    got['ms'] = int((time.time() - t0) * 1000)
    return got


ORDER = {'ok': 0, 'warn': 1, 'old': 2, 'other': 3, 'answer': 3, 'unreachable': 4}


def _through(store, via, mod, host, port, sni, exp):
    """One test through a connector of the tests (1.0.76): signed in to its server over SSH,
    the test connected from there (ssh -W), as a target is reached through one."""
    from acmelib.certs import runtime
    from acmelib.plugins.checks import _tls
    crow = store.db.row("SELECT * FROM cert_tests WHERE name = ? AND kind = 'ssh_relay'", (via,))
    fam = 'check'
    if not crow:
        # a server with acme-agent (1.0.116): its agent connects there and says what was sent
        arow = store.db.row("SELECT * FROM cert_targets WHERE name = ? AND kind IN "
                            "('agent', 'agent_windows', 'agent_homeassistant', 'agent_synology')",
                            (via,))
        if arow:
            got = _through_agent(store, arow, mod, host, port, sni, exp)
            got.setdefault('detail', {})['via'] = via
            got['detail']['via_agent'] = True
            return got
    if not crow:
        # a connector of the targets (1.0.77): the test of a target goes the way its
        # deployment goes
        crow = store.db.row("SELECT * FROM cert_targets WHERE name = ? AND kind = 'ssh_connector'",
                            (via,))
        fam = 'target'
    if not crow:
        raise PluginError('there is no connector called %s (Tests or Targets → Connector over '
                          'SSH)' % via, retry=False)
    if crow.get('enabled') == 0:
        raise PluginError('the connector %s is switched off' % via, retry=False)
    ctx = runtime.RunContext(store, None, scope='check:%s' % via)
    try:
        conn = S.plugin_instance(store, fam, crow, ctx)
        try:
            session = conn.ssh()
        except PluginError as e:
            raise PluginError('signing in to the connector %s (%s): %s' % (
                via, conn.c('host') or '?', e))
        try:
            _tls.RELAY.fn = lambda h, p, t: session.tunnel(h, p, t)
            try:
                got = _one_served(mod, host, port, sni, exp)
            except PluginError as e:
                why = session.tunnel_said() if hasattr(session, 'tunnel_said') else ''
                raise PluginError('%s (through %s)%s' % (e, via, (' - ssh said: ' + why) if why else ''))
            finally:
                _tls.RELAY.fn = None
        finally:
            session.close()
    finally:
        ctx.tidy()
    got.setdefault('detail', {})['via'] = via
    return got


class _AgentSaw(object):
    """A test module whose served() is what the agent saw: the judging is acme's own."""

    def __init__(self, mod, seen):
        self.config = mod.config
        self.ctx = mod.ctx
        self._seen = seen

    def served(self, host, port, sni, verify=True):
        if verify:
            # trust judged here, of the chain the agent saw (this machine's CAs, as a test
            # connecting from here judges it)
            from acmelib.certs import pki
            chain = [ssl.DER_cert_to_PEM_cert(c) for c in self._seen['chain']]
            try:
                ok, why = pki.verify_chain(chain[0], chain[1:])
            except Exception as e:                      # noqa: BLE001
                ok, why = False, str(e)
            if not ok:
                err = ssl.SSLCertVerificationError(why)
                err.verify_message = why
                raise err
        return dict(self._seen)


def _through_agent(store, arow, mod, host, port, sni, exp):
    """One test through the agent of a server with acme-agent (1.0.116): the agent's server
    connects to host:port (its policy: allow probe) and sends the chain it was given; acme
    judges it as any test's."""
    from acmelib.certs import agents
    from acmelib.plugins.targets import agent as AT
    kind = getattr(mod, 'kind', '') or ''
    if getattr(mod, 'over_http', False):
        # 1.0.175: an HTTP test (OCSP, SCEP): the agent asks over HTTP, acme does the rest
        from acmelib.plugins.checks import _http
        if arow.get('enabled') == 0:
            raise PluginError('the target %s is switched off' % arow['name'], retry=False)
        _http.VIA.fn = lambda h, p, m, path, body, ct, tls, t, hh: agents.http_probe(
            store, arow, h, p, m, path, body, ct, tls, t, hh)
        try:
            return _one_served(mod, host, port, sni, exp)
        finally:
            _http.VIA.fn = None
    how = AT.probe_how(kind)
    if how is None:
        raise PluginError('the agent cannot speak %s - test it directly or through a connector '
                          'over SSH' % (getattr(mod, 'protocol', '') or kind), retry=False)
    if arow.get('enabled') == 0:
        raise PluginError('the target %s is switched off' % arow['name'], retry=False)
    want = str(mod.config.get('key_want') or '').lower()
    if not host:
        raise PluginError('no address to connect to - set it in the test', retry=False)
    send_sni = '' if sni == '-' else (sni or '')
    halves = ['rsa', 'ecdsa'] if want == 'both' else [want if want in ('rsa', 'ecdsa') else '']
    try:
        timeout = int(mod.config.get('timeout') or 15)
    except (TypeError, ValueError):
        timeout = 15
    results = []
    for kw in halves:
        seen = agents.probe(store, arow, host, int(port), send_sni or '-', how, kw, timeout)
        half = type(mod)(dict(mod.config, key_want=kw), mod.ctx) if want == 'both' else mod
        got = _served_judged(_AgentSaw(half, seen), host, port, sni, exp)
        got['half'] = kw.upper().replace('ECDSA', 'ECDSA')
        results.append(got)
    if len(results) == 1:
        return results[0]
    worst = max(results, key=lambda g: ORDER.get(g['state'], 4))
    detail = dict(worst.get('detail') or {})
    detail['key_want'] = 'both'
    detail['halves'] = [{'half': g['half'], 'state': g['state'], 'ok': g['ok'],
                         'said': g['said'], 'detail': g.get('detail') or {}} for g in results]
    return {'state': worst['state'], 'ok': all(g['ok'] for g in results),
            'said': '; '.join('%s: %s' % (g['half'], g['said']) for g in results),
            'detail': detail}


def _one_served(mod, host, port, sni, exp):
    """The test once - or, with "Key asked for: both" (1.0.36), once for RSA and once
    for ECDSA: the worse of the two is the result, each said in detail['halves']."""
    if str(mod.config.get('key_want') or '').lower() != 'both':
        return _served_judged(mod, host, port, sni, exp)
    halves = []
    for want, words in (('rsa', 'RSA'), ('ecdsa', 'ECDSA')):
        half = type(mod)(dict(mod.config, key_want=want), mod.ctx)
        try:
            got = _served_judged(half, host, port, sni, exp)
        except PluginError as e:
            got = {'state': 'unreachable', 'ok': False, 'said': str(e), 'detail': {}}
        got['half'] = words
        halves.append(got)
    worst = max(halves, key=lambda g: ORDER.get(g['state'], 4))
    said = '; '.join('%s: %s' % (g['half'], g['said']) for g in halves)
    detail = dict(worst.get('detail') or {})
    detail['expect'] = str(mod.config.get('expect') or 'current')
    detail['key_want'] = 'both'
    detail['halves'] = [{'half': g['half'], 'state': g['state'], 'ok': g['ok'], 'said': g['said'],
                         'detail': g.get('detail') or {}} for g in halves]
    return {'state': worst['state'], 'ok': all(g['ok'] for g in halves), 'said': said,
            'detail': detail}


def _served_judged(mod, host, port, sni, exp):
    from acmelib.plugins.checks import _tls
    trusted, why = None, ''
    _tls.CURRENT.cfg = dict(mod.config)
    _tls.CURRENT.exp = exp
    try:
        try:
            served = mod.served(host, port, sni, verify=True)
            trusted = True
        except ssl.SSLCertVerificationError as e:
            trusted, why = False, str(getattr(e, 'verify_message', '') or e)
            served = mod.served(host, port, sni, verify=False)
    finally:
        _tls.CURRENT.cfg = None
        _tls.CURRENT.exp = None
    req = str(mod.config.get('require_trusted', '')).lower() in ('1', 'true', 'yes', 'on')
    expect = str(mod.config.get('expect') or 'current')
    chain_on = str(mod.config.get('check_chain', True)).lower() not in ('0', 'false', 'no', 'off')
    got = judge(exp, served, host, sni, req, trusted, why,
                str(mod.config.get('check_name') or '').strip(), expect, chain_on)
    got['detail']['port'] = port
    got['detail']['expect'] = expect            # what counted as right - said under it
    got['detail']['key_want'] = str(mod.config.get('key_want') or '')
    return got


def probe_relay(store, name, cls, cfg, cert, exp):
    """A connector (checks/ssh_relay.py): signed in over SSH with its own settings, each
    test it carries run from there through `ssh -W`, each judged; the worst is the
    result, each said in detail['subs']."""
    from acmelib.certs import runtime
    from acmelib.plugins.checks import _tls
    ctx = runtime.RunContext(store, None, scope='check:%s' % name)
    subs = []
    try:
        mod = cls(cfg, ctx)
        plan = mod.plan()
        try:
            session = mod.ssh()
        except PluginError as e:
            raise PluginError('signing in to %s over SSH: %s' % (cfg.get('host') or '?', e))
        try:
            for tname in plan:
                trow = S.plugin_row(store, 'check', tname)
                sub_cls = S.row_class('check', trow) if trow else None
                if sub_cls is None or getattr(sub_cls, 'composite', False):
                    subs.append({'line': tname, 'state': 'unreachable', 'ok': False,
                                 'said': 'there is no test %s (or it is a connector too)' % tname,
                                 'detail': {}})
                    continue
                scfg = S.plugin_config('check', trow)
                sub = sub_cls(scfg, None)
                host = str(scfg.get('host') or '').strip() or _first_name(exp)
                port = int(scfg.get('port') or sub_cls.default_port)
                sni = str(scfg.get('sni') or '').strip() or _first_name(exp) or host
                _tls.RELAY.fn = lambda h, p, t: session.tunnel(h, p, t)
                try:
                    got = _one_served(sub, host, port, sni, exp)
                except PluginError as e:
                    why = session.tunnel_said() if hasattr(session, 'tunnel_said') else ''
                    got = {'state': 'unreachable', 'ok': False,
                           'said': str(e) + ((' - ssh said: ' + why) if why else ''),
                           'detail': {}}
                except Exception as e:                  # noqa: BLE001
                    got = {'state': 'unreachable', 'ok': False,
                           'said': '%s: %s' % (type(e).__name__, e), 'detail': {}}
                finally:
                    _tls.RELAY.fn = None
                got['line'] = tname
                got['label'] = '%s %s:%s' % (getattr(sub_cls, 'protocol', '') or sub_cls.kind,
                                             host, port)
                subs.append(got)
        finally:
            session.close()
    finally:
        ctx.tidy()
    worst = max(subs, key=lambda g: ORDER.get(g['state'], 4))
    bad = [g for g in subs if not g['ok']]
    via = cfg.get('host') or name
    if bad:
        said = '%d of %d from %s failed - %s' % (len(bad), len(subs), via, '; '.join(
            '%s: %s' % (g['line'], g['said']) for g in bad[:4]))
    else:
        said = 'all %d from %s serve the current certificate%s' % (
            len(subs), via, ' (with warnings)' if worst['state'] == 'warn' else '')
    return {'state': worst['state'], 'ok': not bad, 'said': said,
            'detail': {'relay': via, 'subs': [
                {'line': g['line'], 'label': g.get('label'), 'state': g['state'],
                 'said': g['said'], 'served': (g.get('detail') or {}).get('served'),
                 'tls': (g.get('detail') or {}).get('tls')} for g in subs]}}


def label(trow, cert=None):
    """A test in words: HTTPS www.example.cz:443, SSH connector backup1 (3 tests)."""
    if not trow:
        return '?'
    cfg = S.jload(trow.get('config'), {}) if not isinstance(trow.get('config'), dict) \
        else trow['config']
    cfg = cfg or {}
    cls = S.row_class('check', trow)
    proto = (getattr(cls, 'protocol', '') or trow['kind']) if cls else trow['kind']
    if cls is not None and getattr(cls, 'composite', False):
        return '%s %s (%d)' % (proto, cfg.get('host') or '?', len(cfg.get('tests') or []))
    names = S.jload((cert or {}).get('names'), []) if cert and 'names' in cert else []
    host = str(cfg.get('host') or '').strip() or next(
        (n for n in names or [] if not str(n).startswith('*.')), '') or 'its first name'
    port = cfg.get('port') or (cls.default_port if cls else '')
    return '%s %s:%s' % (proto, host, port)


def record(store, chk, got, step=None):
    """The result kept; a test that starts failing (or works again) said and told."""
    t = time.time()
    before = chk.get('last_state') or ''
    fails = int(chk.get('fails') or 0)
    fields = {'last_at': t, 'last_state': got['state'], 'last_said': got['said'][:2000],
              'last_detail': json.dumps(dict(got.get('detail') or {}, ms=got.get('ms')),
                                        default=str)}
    if got['ok']:
        fields['last_ok'] = t
        fields['fails'] = 0
    else:
        fields['fails'] = fails + 1
    store.db.update('cert_checks', chk['id'], fields)
    cert = S.cert_get(store, chk['cert_id'])
    trow = S.plugin_row(store, 'check', chk['test'])
    what = '%s (%s)' % (chk['test'], label(trow, cert)) if trow else chk['test']
    if trow:
        store.db.update('cert_tests', trow['id'], {'last_ok': t, 'last_error': ''} if got['ok']
                        else {'last_error': got['said'][:2000]})
    diff = compare_lines(got.get('detail')) if got['state'] not in ('ok', 'warn') else []
    if step:
        step('test %s: %s' % (what, got['said']), {'ok': 'ok', 'warn': 'warn'}.get(
            got['state'], 'bad'))
        for line in diff:
            step(line)
    went_bad = not got['ok'] and (before in ('', 'ok', 'warn') or fails == 0)
    came_back = got['ok'] and before in BAD
    ship_result(store, chk, got, cert, trow, fields['fails'], before,
                'bad' if went_bad else ('back' if came_back else ''))
    if went_bad or came_back:
        store.add_event('certificates', 'test %s of %s: %s%s' % (
            what, (cert or {}).get('name', '?'), got['said'],
            ('\n' + '\n'.join(diff)) if diff else ''), 'bad' if went_bad else 'info')
        if E.CONFIG.get('certs_checks_alert', 1) and cert:
            try:
                from acmelib.certs import notices
                vals = notices.cert_values(store, cert, target=chk['test'], check=what,
                                           error=got['said'][:500])
                if went_bad and diff:
                    vals['_compare'] = compare(got.get('detail'))     # drawn as a table
                notices.send(store, 'cert_check_failed' if went_bad else 'cert_check_ok',
                             'check:%s:%s' % (chk['id'], 'bad' if went_bad else 'ok'), vals,
                             mail_to=notices.recipients(store, cert))
            except Exception as e:                      # noqa: BLE001
                E.log('telling about test %s: %s' % (what, e), 'warn')
    return got


def ship_result(store, chk, got, cert, trow, fails, before, went):
    """A test's result to isemon (isemon_detail, 1.0.44): every run, with what it found -
    the values of its detail one by one (what was served, what was expected, days left...)."""
    try:
        if not E.detail_on():
            return
        f = {'event': 'result', 'check_id': chk.get('id'), 'test': chk.get('test'),
             'test_kind': (trow or {}).get('kind'), 'cert': (cert or {}).get('name'),
             'cert_id': chk.get('cert_id'), 'names': S.jload((cert or {}).get('names'), []) or None,
             'state': got.get('state'), 'ok': bool(got.get('ok')), 'ms': got.get('ms'),
             'fails': fails, 'before': before or None, 'went': went or None,
             'endpoint': label(trow, cert) if trow else None}
        for k, v in sorted((got.get('detail') or {}).items()):
            if isinstance(v, (str, int, float, bool)) and v not in ('', None):
                f['d_' + re.sub(r'[^a-z0-9_]', '_', str(k).lower())[:28]] = v
            elif isinstance(v, (list, tuple)) and all(isinstance(x, (str, int, float)) for x in v):
                f['d_' + re.sub(r'[^a-z0-9_]', '_', str(k).lower())[:28]] = ','.join(
                    str(x) for x in v[:20])
        E.ship_detail('check', {'ok': 'ok', 'warn': 'warn'}.get(got.get('state'), 'bad'),
                      'acme', f, got.get('said') or got.get('state') or '')
    except Exception:                                   # noqa: BLE001
        pass


def run(store, chk, step=None):
    chk = chk if isinstance(chk, dict) and 'cert_id' in chk else store.db.row(
        'SELECT * FROM cert_checks WHERE id = ?', (int(chk),))
    if not chk:
        raise LookupError('there is no such test of a certificate')
    return record(store, chk, probe(store, chk), step)


def after_deploy(store, job, cert_id, targets=None, failed=None):
    """The tests of a certificate just deployed, a few times while the services restart - those
    tied to a target (after_target, 1.0.65) only after a deployment on that target, those tied
    to none ('-', 1.0.66) never; `targets`:
    the targets just deployed on (None: every test, as before). `failed` (a dict, 1.0.77): a
    test tied to targets that fails says so of each of them - {target: words} - and the
    deployment there is failed by it (the place of "Check what is served" of before)."""
    if not E.CONFIG.get('certs_checks_after_deploy', 1):
        return None
    # switched off for this certificate (cert_checks) or as a test (cert_tests, 1.0.76: it ran
    # after a deployment all the same; the tests by themselves never did)
    tests = store.db.rows('SELECT c.* FROM cert_checks c LEFT JOIN cert_tests t ON t.name = c.test '
                          'WHERE c.cert_id = ? AND COALESCE(c.enabled, 1) <> 0 AND '
                          'COALESCE(t.enabled, 1) <> 0 ORDER BY c.position, c.id', (int(cert_id),))
    tests = [t for t in tests if AFTER_NONE not in after_list(t.get('after_target'))]
    if targets is not None:
        tests = [t for t in tests if not after_list(t.get('after_target')) or
                 set(after_list(t.get('after_target'))) & set(targets)]
    if not tests:
        return None
    worst = True
    for chk in tests:
        got = None
        waits = _tries_for(store, chk, targets)
        for i, wait in enumerate(waits):
            job.check()
            # a Stop heard while it waits (1.0.80: it ran to its end, the window said "running")
            pause = wait if i else min(wait, 3)
            stop = getattr(job, 'stop', None)
            if stop is not None and hasattr(stop, 'wait'):
                stop.wait(pause)
            else:
                time.sleep(pause)
            job.check()
            got = probe(store, chk)
            if got['state'] in ('ok', 'warn'):
                break
            if i + 1 < len(waits):
                job.step('test %s: %s - asked again in %d s' % (
                    chk['test'], got['said'], waits[i + 1]), 'debug')
        record(store, chk, got, job.step)
        if got['state'] == 'unreachable' and auto_made(store, chk['test']):
            # a test acme made from the deployment (1.0.95): not reached from here (a target
            # behind a proxy, a network acme does not see) says so - as the module's own check
            # did until 1.0.92 - and does not fail the deployment that went through
            job.step('test %s could not reach what is served (%s) - the deployment stands; '
                     'a test of your own fails it' % (chk['test'], got['said']), 'warn')
            continue
        worst = worst and got['ok']
        if not got['ok'] and failed is not None:
            # tied to targets, or (1.0.78) to every deployment: each target deployed on now
            for tg in (after_list(chk.get('after_target')) or
                       sorted(x for x in (targets or []) if '#' not in x)):
                if targets is None or tg in targets:
                    failed.setdefault(tg, 'the test %s after deploying here: %s' % (
                        chk['test'], got['said']))
    return worst


def due(store, t=None):
    """The tests to run by themselves now (certs_checks_auto)."""
    if not E.CONFIG.get('certs_checks_auto'):
        return []
    t = t or time.time()
    every = max(5, int(E.CONFIG.get('certs_checks_every_min') or 360)) * 60
    out = []
    for r in store.db.rows(
            'SELECT c.* FROM cert_checks c JOIN cert_tests t ON t.name = c.test JOIN certs x '
            'ON x.id = c.cert_id WHERE COALESCE(c.enabled, 1) <> 0 AND COALESCE(t.enabled, 1) '
            '<> 0 AND COALESCE(x.enabled, 1) <> 0'):
        if not r.get('last_at') or t - float(r['last_at']) >= every:
            out.append(r)
    return out


def scan(store, by='the renewer'):
    """The leader's look (renewer.scan): the tests due run in one job."""
    tests = due(store)
    if not tests:
        return 0
    from acmelib.certs import jobs
    ids = [r['id'] for r in tests]
    now = time.time()
    for at in range(0, len(ids), 500):                 # in chunks (1.0.77): the database's limit
        part = ids[at:at + 500]                        # of parameters cut tens of thousands off
        store.db.run('UPDATE cert_checks SET last_at = ? WHERE id IN (%s)' % ','.join(
            '?' for _ in part), tuple([now] + part))   # not started twice meanwhile

    def fn(job):
        return run_many(store, ids, job)
    jobs.submit(store, 'check', fn, by=by, said='%d test(s) of the servers' % len(ids))
    return 1


def run_many(store, ids, job):
    good = bad = 0
    for i in ids:
        job.check()
        try:
            got = run(store, i, job.step)
        except LookupError:
            continue
        if got['ok']:
            good += 1
        else:
            bad += 1
    if bad:
        return False, '%d of %d test(s) failed' % (bad, good + bad)
    return True, '%d test(s) passed' % good
