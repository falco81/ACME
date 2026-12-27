# -*- coding: utf-8 -*-
"""
The certificate manager's tables, read and written: the certificates and
their versions, the issuers, challenges and targets with their settings
(secrets sealed; shown as dots - and their last two characters to a full
administrator - never in clear), the deployments.

Sealing binds every secret to its place:
    a certificate's key        'certs:<id>:key_sealed:<version>'  (the same value
                               in certs and in cert_versions, so it is copied as it is)
    the twin's key (dual)      'certs:<id>:alt_key_sealed:<alt_version>'  (likewise; in
                               cert_versions the row of variant 'alt')
    a module's secret setting  '<table>:<id>:<field>'   e.g. 'cert_targets:4:password'
    a deployment's secret      'cert_deploys:<id>:<field>'
    a key waiting for a CSR's answer  'certs:<id>:csr_pending'
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import re
import threading
import time

from acmelib import engine as E
from acmelib.plugins import base

TABLE_OF = {'issuer': 'cert_issuers', 'challenge': 'cert_challenges', 'target': 'cert_targets',
            'check': 'cert_tests'}
FAMILY_OF = {v: k for k, v in TABLE_OF.items()}
NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 ._@+-]{0,119}\Z')
DNS_RE = re.compile(r'^(\*\.)?([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*'
                    r'[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.?\Z')
KEY_FORMATS = ('key-pem', 'key-rsa', 'key-der', 'combined-pem', 'pfx', 'p12', 'p12-legacy',
               'jks')
_REG_LOCK = threading.Lock()
_REG_DONE = [False]


def now():
    return time.time()


def jload(text, default=None):
    if text in (None, ''):
        return default
    if isinstance(text, (dict, list)):
        return text
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


def jdump(value):
    return json.dumps(value, ensure_ascii=False, default=str, sort_keys=True)


def epoch(v):
    """A time as epoch seconds, from whatever the PKI library gave."""
    if v in (None, ''):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, datetime.datetime):
        if v.tzinfo is None:
            v = v.replace(tzinfo=datetime.timezone.utc)
        return v.timestamp()
    s = str(v).strip()
    for fmt in ('%Y-%m-%dT%H:%M:%SZ', '%Y-%m-%d %H:%M:%S', '%b %d %H:%M:%S %Y GMT',
                '%Y%m%d%H%M%SZ', '%Y-%m-%dT%H:%M:%S%z'):
        try:
            d = datetime.datetime.strptime(s, fmt)
            if d.tzinfo is None:
                d = d.replace(tzinfo=datetime.timezone.utc)
            return d.timestamp()
        except ValueError:
            continue
    try:
        return float(s)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# The modules
# ---------------------------------------------------------------------------
def registry(again=False):
    """The registry of modules, read once (and again when asked)."""
    with _REG_LOCK:
        if again or not _REG_DONE[0]:
            base.REGISTRY.reload()
            _REG_DONE[0] = True
    return base.REGISTRY


VERSION_KEY = '_version'         # a row's config: the version of its module (1.0.32)


def plugin_class(family, kind, version=None):
    """The module's class, or None when there is no such module. `version`: that
    version of it where it is there (else its default one)."""
    try:
        return registry().get(family, kind, version)
    except base.PluginError:
        return None


def version_of(row_or_cfg):
    """The module version a row (or a config) keeps - None when it says none."""
    if not isinstance(row_or_cfg, dict):
        return None
    cfg = row_or_cfg
    if 'config' in row_or_cfg and 'kind' in row_or_cfg:
        cfg = jload(row_or_cfg.get('config'), {}) if not isinstance(
            row_or_cfg.get('config'), dict) else row_or_cfg.get('config')
    v = (cfg or {}).get(VERSION_KEY) if isinstance(cfg, dict) else None
    return None if v is None else str(v)


def row_class(family, row, kind=None):
    """The class of a saved source, validation or target - the version it keeps."""
    if not row:
        return plugin_class(family, kind) if kind else None
    k = kind or row.get('kind')
    return plugin_class(family, k, version_of(row) if k == row.get('kind') else None)


def given_class(family, kind, cfg=None, row=None):
    """The class for settings sent from a form (saved or not): the version the form
    says (its config's "_version"), else the one the row keeps when it is that kind."""
    if isinstance(cfg, dict) and VERSION_KEY in cfg:
        return plugin_class(family, kind, str(cfg.get(VERSION_KEY) or ''))
    if row and row.get('kind') == kind:
        return row_class(family, row)
    return plugin_class(family, kind)


def version_state(family, row):
    """(version kept, version used, missing): a row whose version is no longer there
    (a module of your own taken away) runs the default one - said on the page."""
    want = version_of(row)
    cls = row_class(family, row)
    used = (cls.module_version or '') if cls else ''
    missing = bool(cls) and want not in (None, '') and want != used
    return want, used, missing


def secret_fields(cls, attr='fields'):
    """The keys kept sealed: type 'secret', and a 'pem' (or any) field marked
    secret=True - a private key pasted in (the SSH key of a validation)."""
    if cls is None:
        return set()
    # every version of the module (1.0.32): a secret of one is sealed whichever is used
    try:
        sibs = list(registry().versions_of(cls.family, cls.kind).values()) or [cls]
    except Exception:                                   # noqa: BLE001
        sibs = [cls]
    if cls not in sibs:
        sibs.append(cls)
    return {f['key'] for c in sibs for f in (getattr(c, attr, None) or [])
            if f.get('type') == 'secret' or f.get('secret')}


SECRET_DOTS = '\u2022' * 8


def secret_view(plain, full=False):
    """A kept secret as it is shown (the engine's rule, secret_shown): to a full
    administrator eight dots and its last two characters, to anybody else eight
    dots, "" when none is set. A PEM key or other text of several lines: the
    last two characters of its body - the BEGIN/END lines, whitespace, '-' and
    '=' left out (those end every key alike and tell nothing)."""
    if plain in (None, ''):
        return ''
    text = str(plain)
    if not full:
        return SECRET_DOTS
    if '-----' in text or '\n' in text:
        text = re.sub(r'-----[A-Z0-9 ]+-----', '', text)
        text = re.sub(r'[\s=-]', '', text)
        if not text:
            return SECRET_DOTS
    return E.secret_shown(text) or SECRET_DOTS


def bool_fields(cls, attr='fields'):
    if cls is None:
        return set()
    return {f['key'] for f in (getattr(cls, attr, None) or []) if f.get('type') == 'bool'}


def config_open(cfg, place, secrets):
    """A module's settings with its secrets opened; `place` is '<table>:<id>'."""
    out = dict(cfg or {})
    clear = {}
    for k, v in list(out.items()):
        if k in secrets and isinstance(v, list):
            # a field kept as a list before it was marked secret (1.0.143: the webhook's
            # headers) - one value a line, sealed from now on as every secret
            v = out[k] = _list_text(v)
        if isinstance(v, str) and (v.startswith('sealed:') or k in secrets):
            if v and not v.startswith('sealed:') and E.seal_bound():
                # Kept in clear after every secret was sealed for its place (1.0.102): its
                # module was not loaded then, or the field was marked secret since - it was
                # '' from then on, saying nothing. These tables are not under the guard
                # against writes (what the module is pointed at is not either): taken as it
                # is, and sealed for its place now.
                clear[k] = v
                continue
            out[k] = E.unseal_secret(v, '%s:%s' % (place, k)) or ''
    if clear:
        _config_seal_clear(place, clear)
    return out


def _list_text(v):
    """A secret kept as a list before its field was marked secret (1.0.143: the headers of a
    webhook and of a TLS check) as the text it is now: one value a line."""
    if isinstance(v, list):
        return '\n'.join(str(x) for x in v if str(x).strip())
    return v


def _config_seal_clear(place, clear):
    """The secrets of a module's settings found in clear (config_open), sealed for their place
    in the row - those still as they were found."""
    table, _, ident = str(place).partition(':')
    col = JSON_SECRET_COLS.get(table)
    db = E.SEAL_GUARD.get('db')
    if not col or db is None or not ident.isdigit():
        return
    try:
        row = db.row('SELECT * FROM %s WHERE id = ?' % table, (int(ident),))
        cfg = jload((row or {}).get(col), {})
        if not isinstance(cfg, dict):
            return
        # (hunt w5: one kept as a list was compared with its text - never the same, so never
        # sealed, though the change log said "sealed at its first use")
        done = sorted(k for k, v in clear.items() if _list_text(cfg.get(k)) == v)
        if not done:
            return
        for k in done:
            cfg[k] = E.seal_secret(clear[k], '%s:%s' % (place, k))
        db.update(table, int(ident), {col: json.dumps(cfg)})
        E.log('%s %s: %s kept in clear, sealed for its place now' % (
            table, (row or {}).get('name') or ident, ', '.join(done)), 'warn')
    except Exception as e:                              # noqa: BLE001
        E.log_sparing('config-seal:%s' % place, 'the secrets of %s kept in clear could not be '
                      'sealed: %s' % (place, e), 'warn', every=3600)


def relay_tests(cfg):
    """The tests an SSH relay runs (its `tests`) as a list of names, whatever was kept (hunt
    w6): `true` kept there by the API made the list of tests and deleting any test fail."""
    got = (cfg if isinstance(cfg, dict) else {}).get('tests')
    if isinstance(got, str):
        got = got.splitlines()
    return [str(x).strip() for x in got if isinstance(x, (str, int))] \
        if isinstance(got, list) else []


def config_seal(new, old, place, secrets):
    """The settings to keep: each secret sealed for its place; a secret given
    as "" (or not at all) keeps the one that is set."""
    out = {}
    old = dict(old or {})
    new = dict(new or {})
    for k, v in new.items():
        if not re.match(r'^[A-Za-z0-9_.-]{1,64}\Z', str(k)):
            raise ValueError('a setting called %r is not one a module has' % k)
        if k in secrets:
            v = _list_text(v)
            # "" or what the page was shown (dots, its last two): the one kept.
            if v in (None, '') or E.is_masked(v):
                if old.get(k):
                    out[k] = _sealed_kept(old[k], '%s:%s' % (place, k))
                continue
            out[k] = E.seal_secret(str(v), '%s:%s' % (place, k))
        else:
            out[k] = v
    for k in secrets:
        if k not in new and old.get(k):
            out[k] = _sealed_kept(old[k], '%s:%s' % (place, k))
    return out


def _sealed_kept(v, place):
    """A secret kept: sealed already, or - kept in clear before its field was
    marked secret (the SSH key of a validation) - sealed now."""
    v = _list_text(v)           # (hunt w5) a list kept in clear before 1.0.143: sealed too
    if isinstance(v, str) and v and not v.startswith('sealed:'):
        return E.seal_secret(v, place)
    return v


def config_masked(cfg, secrets, place=None, full=False):
    """What a page is shown (secret_view): each secret as dots and its last two
    for a full administrator (`place` '<table>:<id>' opens it), dots for
    anybody else, "" when not set - and which ones are set."""
    out, is_set = {}, []
    for k, v in (cfg or {}).items():
        if k in secrets:
            v = _list_text(v)
        if k in secrets or (isinstance(v, str) and v.startswith('sealed:')):
            plain = None
            if v and full and place:
                # one kept in clear as config_open takes it (sealed at its next use, 1.0.102)
                plain = E.unseal_secret(v, '%s:%s' % (place, k)) \
                    if not isinstance(v, str) or v.startswith('sealed:') else v
            out[k] = secret_view(plain, True) if plain else (SECRET_DOTS if v else '')
            if v:
                is_set.append(k)
        else:
            out[k] = v
    return out, sorted(is_set)


# The settings kept as JSON, where secrets sit inside (Export and import of the
# configuration): table -> (column, what their place starts with).
JSON_SECRET_COLS = {'cert_issuers': 'config', 'cert_challenges': 'config',
                    'cert_targets': 'config', 'cert_deploys': 'options',
                    'cert_tests': 'config'}


def _row_secrets(store, table, row):
    """The keys of a row's settings its module keeps secret (set() when it cannot be told)."""
    try:
        if table == 'cert_deploys':
            return deploy_secrets(store, row) if store is not None else set()
        fam = FAMILY_OF.get(table)
        return secret_fields(row_class(fam, row)) if fam else set()
    except Exception:                                   # noqa: BLE001
        return set()


def carry_out(table, row, whole, store=None):
    """A row as the configuration's file carries it: each sealed value in its
    settings opened (`whole`, a file locked with a passphrase) or eight dots
    (secret_shown last=False) - never sealed for a row of this machine. Without the secrets,
    every field its module keeps secret is dots too - one still in clear (sealed at its next
    use) went out as it was (1.0.102)."""
    if table == 'certs' and row.get('csr_pending'):
        row = _csr_pending_out(row, whole)
    col = JSON_SECRET_COLS.get(table)
    if not col or not row.get(col):
        return row
    cfg = jload(row.get(col), {})
    if not isinstance(cfg, dict):
        return row
    secrets = set() if whole else _row_secrets(store, table, row)
    for k, v in list(cfg.items()):
        if isinstance(v, str) and v.startswith('sealed:'):
            if whole:
                cfg[k] = E.unseal_secret(v, '%s:%s:%s' % (table, row.get('id'), k)) or ''
            else:
                cfg[k] = E.secret_shown(v, last=False)
        elif k in secrets and v not in (None, '') and not E.is_masked(v):
            cfg[k] = E.secret_shown(v if isinstance(v, str) else json.dumps(v), last=False)
    return dict(row, **{col: json.dumps(cfg)})


def _csr_pending_place(cert_id):
    return 'certs:%s:csr_pending' % cert_id


def _csr_pending_out(row, whole):
    """The key of a CSR given out (certs.csr_pending) opened for the file with the secrets, left
    out of one without them (1.0.102: sealed for this machine, the answer to the CSR could not
    be taken after an import elsewhere - "the key of the CSR cannot be opened")."""
    pend = jload(row.get('csr_pending'), None)
    if not isinstance(pend, dict) or not pend.get('key_sealed'):
        return row
    pend = dict(pend)
    sealed = pend.pop('key_sealed')
    if whole:
        key = E.unseal_secret(sealed, _csr_pending_place(row.get('id')))
        if key:
            pend['key_pem'] = key
    return dict(row, csr_pending=json.dumps(pend))


def _csr_pending_in(store, ident):
    """...and sealed again for its number here when it came in clear."""
    row = store.db.row('SELECT csr_pending FROM certs WHERE id = ?', (ident,))
    pend = jload((row or {}).get('csr_pending'), None)
    if not isinstance(pend, dict) or 'key_pem' not in pend:
        return
    pend = dict(pend)
    key = pend.pop('key_pem')
    if key and not str(key).startswith('sealed:'):
        pend['key_sealed'] = E.seal_secret(key, _csr_pending_place(ident))
    store.db.update('certs', ident, {'csr_pending': json.dumps(pend)})


# A certificate's own rows in meta, by its number (1.0.88): carried with it in the
# configuration's file and taken away with it.
CERT_META = {'hold': 'certs:deploy_hold:%d', 'moved': 'cert:moved:%d', 'portal': 'certs:portal:%d',
             # a new issue made due once after its device lost its key (devicekey.py)
             'devkey': 'certs:devkey:reissue:%d',
             # "renew it by hand" said for this version (devicekey.deploy_failed, once)
             'devhand': 'certs:devkey:hand:%d',
             # the version issued for a key its device made, as the renewer saw it (1.0.96,
             # devicekey.device_made) - not guessed from a key acme does not hold
             'devmade': 'certs:devkey:made:%d',
             # the public keys (pub_sha256) of what was revoked of it (1.0.102): its versions
             # stay behind at an export, and after an import a key revoked for keyCompromise
             # was kept by "keep the key" and issued again
             'revkeys': 'certs:revoked_keys:%d',
             # whether it was renewed by itself before it was revoked (1.0.102): issued again
             # after, it is as it was - it stayed "by hand" and ran out
             'revauto': 'certs:revoked_auto:%d',
             # a switch to a key made by its agent, waiting for its renewal (1.0.140,
             # agent_keyplace.M_SWITCH; hunt v4): it stayed when the certificate was deleted -
             # a certificate given the same number later was switched - and was lost by an
             # export and import of the configuration and by the trash
             'keyswitch': 'agentkeys:switch:%d'}


# ...and by the name of a test (1.0.96, checks.py), {test: value} in the file:
#   served_off  a test acme made from a deployment, taken off by a person - not attached again
#   after_gone  a test acme left running after no deployment when the deployment went
#               (checks.target_gone) - not a person's "only by its schedule"
CERT_META_BY_TEST = {'served_off': 'certs:served_off:%d:', 'after_gone': 'certs:after_gone:%d:'}


def _by_test(store, cert_id, pat):
    pre = pat % int(cert_id)
    return {r['k'][len(pre):]: r['v'] for r in store.db.rows(
        'SELECT k, v FROM meta WHERE k LIKE ?', (pre + '%',)) if r['k'].startswith(pre)}


def cert_meta_out(store, cert_id):
    out = {}
    for k, pat in CERT_META.items():
        v = store.get_meta(pat % int(cert_id))
        if v not in (None, ''):
            out[k] = v
    for k, pat in CERT_META_BY_TEST.items():
        got = _by_test(store, cert_id, pat)
        if got:
            out[k] = got
    return out


def cert_meta_drop(store, cert_id):
    """A certificate's rows in meta taken away (its row gone, or put in from a file)."""
    for pat in CERT_META.values():
        store.db.run('DELETE FROM meta WHERE k = ?', (pat % int(cert_id),))
    for pat in CERT_META_BY_TEST.values():
        for k in _by_test(store, cert_id, pat):
            store.db.run('DELETE FROM meta WHERE k = ?', ((pat % int(cert_id)) + k,))


def cert_meta_in(store, cert_id, meta):
    """The file's (a dict - {} when it had none) put under the number here; any other gone."""
    cert_meta_drop(store, cert_id)
    if not isinstance(meta, dict):
        return
    for k, pat in CERT_META.items():
        if meta.get(k) not in (None, ''):
            store.set_meta(pat % int(cert_id), str(meta[k]))
    for k, pat in CERT_META_BY_TEST.items():
        for test, v in (meta.get(k) or {}).items() if isinstance(meta.get(k), dict) else ():
            if str(test).strip() and v not in (None, ''):
                store.set_meta((pat % int(cert_id)) + str(test)[:120], str(v))


def cert_leftovers(store, cert_id):
    """What a certificate leaves when its row goes: its versions, tests, finished jobs and
    its rows in meta (1.0.88: an import with replace left them, and a certificate given the
    same number later was held, had someone else's portal mail and old versions)."""
    db = store.db
    db.run('DELETE FROM cert_checks WHERE cert_id = ?', (int(cert_id),))
    db.run('DELETE FROM cert_deploys WHERE cert_id = ?', (int(cert_id),))
    db.run('DELETE FROM cert_versions WHERE cert_id = ?', (int(cert_id),))
    db.run("DELETE FROM cert_jobs WHERE cert_id = ? AND state NOT IN ('queued', 'running')",
           (int(cert_id),))
    cert_meta_drop(store, cert_id)


# A certificate's columns that go with its sealed key (1.0.88): a file without the secrets
# changes none of them on a certificate here - the key kept here is of the version here
# (taken with an older one, it was sealed for another version and opened no more).
CERT_WITH_KEY = {
    'key_sealed': ('cert_pem', 'chain_pem', 'version', 'serial', 'fingerprint', 'not_before',
                   'not_after', 'issuer_dn', 'subject_dn', 'ari', 'csr_pending'),
    'alt_key_sealed': ('alt_cert_pem', 'alt_chain_pem', 'alt_version', 'alt_serial',
                       'alt_fingerprint', 'alt_not_before', 'alt_not_after', 'alt_issuer_dn',
                       'alt_ari', 'alt_state'),
}


def carry_in(store, table, ident, old):
    """A row put in from such a file: a secret in clear sealed for its place
    here; eight dots (a file without the secrets) - the one kept here stays,
    or none."""
    if table == 'certs':
        _csr_pending_in(store, ident)
    col = JSON_SECRET_COLS.get(table)
    if not col:
        return
    row = store.db.row('SELECT * FROM %s WHERE id = ?' % table, (ident,))
    if not row:
        return
    if table == 'cert_deploys':
        secrets = deploy_secrets(store, row)
    else:
        fam = FAMILY_OF.get(table)
        secrets = secret_fields(row_class(fam, row)) if fam else set()
    cfg = jload(row.get(col), {})
    if not isinstance(cfg, dict):
        return
    had = jload((old or {}).get(col), {}) if old else {}
    had = had if isinstance(had, dict) else {}
    out = dict(cfg)
    for k, v in cfg.items():
        if not isinstance(v, str) or not (k in secrets or v.startswith('sealed:')):
            continue
        place = '%s:%s:%s' % (table, ident, k)
        if v == '' or E.is_masked(v):
            if had.get(k) and E.unseal_secret(had[k], place) is not None:
                out[k] = had[k]
            else:
                out.pop(k, None)
        elif not v.startswith('sealed:'):
            out[k] = E.seal_secret(v, place)
    if out != cfg:
        store.db.update(table, ident, {col: json.dumps(out)})


# The modules' own state (ctx.kv_set) that holds a key or a secret, by the slot it is kept
# under: sealed for 'certs:<slot>' (plugins/issuers/acme.py _seal).
KV_SEALED_SLOT_RE = re.compile(r'^(?:acme-account|sslmarket-acme|[A-Za-z0-9_.]+-pending):')
KV_SEALED_FIELDS = ('key', 'hmac')


def _sealed_again(v, place):
    """`v` sealed for `place` where it was sealed without one or kept in clear: (new, how) -
    (None, 'lost') where it does not open here, (None, '') where nothing is to be done."""
    if not isinstance(v, str) or not v or v.startswith(E.SEALED2):
        return None, ''
    if v.startswith(E.SEALED):
        plain = E.unseal_secret(v)
        if plain is None:
            return None, 'lost'
        return E.seal_secret(plain, place), 'v1'
    return E.seal_secret(v, place), 'clear'


def seal_migrate(store):
    """Every secret inside a module's settings (JSON) and inside its own state sealed for its
    place (1.0.102, the engine's seal_bind_all): {what how: count}."""
    said = {}

    def count(what, how):
        if how:
            said['%s %s' % (what, how)] = said.get('%s %s' % (what, how), 0) + 1
    db = store.db
    for table, col in JSON_SECRET_COLS.items():
        if table not in db.tables():
            continue
        for row in db.rows('SELECT * FROM %s' % table):
            cfg = jload(row.get(col), {})
            if not isinstance(cfg, dict) or not cfg:
                continue
            try:
                if table == 'cert_deploys':
                    secrets = deploy_secrets(store, row)
                else:
                    fam = FAMILY_OF.get(table)
                    secrets = secret_fields(row_class(fam, row)) if fam else set()
            except Exception:                           # noqa: BLE001
                secrets = set()
            out = dict(cfg)
            for k, v in cfg.items():
                if not isinstance(v, str) or not v or not (k in secrets or v.startswith('sealed:')):
                    continue
                new, how = _sealed_again(v, '%s:%s:%s' % (table, row['id'], k))
                count('%s.%s' % (table, col), how)
                if new:
                    out[k] = new
            if out != cfg:
                db.update(table, row['id'], {col: json.dumps(out)})
    for r in db.rows("SELECT k, v FROM meta WHERE k LIKE 'certs:kv:%'"):
        k = str(r['k'])
        # certs:kv:<family>:<name>:<slot> (runtime._kv_key; a name has no colon)
        parts = k[len('certs:kv:'):].split(':', 2)
        slot = parts[2] if len(parts) == 3 else ''
        if not KV_SEALED_SLOT_RE.match(slot) or '~' in slot:
            continue                        # kept under a key cut short: its slot is not known
        got = jload(r['v'], None)
        if not isinstance(got, dict):
            continue
        inner, as_text = got.get('v'), False
        if isinstance(inner, str):
            inner, as_text = jload(inner, None), True
        if not isinstance(inner, dict):
            continue
        changed = False
        for f in KV_SEALED_FIELDS:
            new, how = _sealed_again(inner.get(f), 'certs:' + slot)
            count('module state', how)
            if new:
                inner[f] = new
                changed = True
        if changed:
            got['v'] = json.dumps(inner) if as_text else inner
            store.set_meta(k, json.dumps(got, default=str))
    return said


def plugin_row(store, family, ref):
    """A row of cert_issuers / cert_challenges / cert_targets by id or name."""
    table = TABLE_OF[family]
    if ref in (None, ''):
        return None
    if isinstance(ref, int) and not isinstance(ref, bool):
        return store.db.row('SELECT * FROM %s WHERE id = ?' % table, (int(ref),))
    # by its name first (1.0.52): a target named "1" was taken for the one of id 1 - and the
    # certificate and its key went to that one's server
    got = store.db.row('SELECT * FROM %s WHERE name = ?' % table, (str(ref),))
    if got is None and isinstance(ref, str) and ref.isdigit():
        got = store.db.row('SELECT * FROM %s WHERE id = ?' % table, (int(ref),))
    return got


def plugin_config(family, row):
    """The row's settings, secrets opened."""
    cls = row_class(family, row)
    return config_open(jload(row.get('config'), {}), '%s:%s' % (TABLE_OF[family], row['id']),
                       secret_fields(cls))


def plugin_public(store, family, row, full=False, pre=None):
    """A row as it is shown; `full`: to a full administrator (its secrets as dots
    and their last two characters - dots alone otherwise). `pre`: what a whole list read once
    (plugin_list_pre) - the same answer."""
    cls = row_class(family, row)
    cfg, is_set = config_masked(jload(row.get('config'), {}), secret_fields(cls),
                                '%s:%s' % (TABLE_OF[family], row['id']), full)
    out = {k: row.get(k) for k in ('id', 'name', 'kind', 'enabled', 'note', 'created',
                                   'created_by', 'updated', 'last_ok', 'last_error')}
    out['config'] = cfg
    out['secret_set'] = is_set
    if family in ('target', 'check'):
        # the team whose device (1.0.125) or test (1.0.128) it is
        out['owner'] = row.get('owner') or ''
    out['state'] = jload(row.get('state'), {})
    if 'tags' in row:
        out['tags'] = jload(row.get('tags'), [])
    out['title'] = (cls.title or cls.kind) if cls else row.get('kind')
    out['module_missing'] = cls is None
    # the version of its module, where it came from (1.0.32)
    want, used, missing = version_state(family, row)
    out['version'] = used
    out['version_kept'] = want
    out['version_missing'] = missing
    out['origin'] = getattr(cls, '_origin', 'builtin') if cls else ''
    out['overrides'] = bool(getattr(cls, '_overrides', '')) if cls else False
    out['actions'] = [dict(a) for a in (getattr(cls, 'actions', None) or [])] if cls else []
    if family == 'challenge' and row.get('kind') == 'dns_persist':
        # what acme wrote in DNS for it (dns_persist.py) - its actions as they apply
        got = jload(store.get_meta('certs:kv:challenge:%s:written' % row['name']), {}) or {}
        out['persist_written'] = len(got.get('v') or []) if isinstance(got, dict) else 0
        has = {'writer': bool(str(cfg.get('writer') or '').strip()),
               'written': out['persist_written'] > 0}
        out['actions'] = [a for a in out['actions'] if not a.get('needs') or has.get(a['needs'])]
    from acmelib.certs import defaults as DF
    dflt = pre['default'] if pre and 'default' in pre else DF.default_name(store, family)
    out['is_default'] = bool(dflt) and dflt == row.get('name')
    # a name acme made at the first start ("This server HTTP-01"): shown in the page's language,
    # kept as it is (hunt w9)
    out['own_name'] = DF.own_name(row)
    if family == 'issuer':
        out['used_by'] = int(store.db.value('SELECT COUNT(*) FROM certs WHERE issuer = ?',
                                            (row['name'],), 0) or 0)
        # A dual certificate (ECDSA beside RSA) can come from it, as its settings are now.
        try:
            out['dual'] = bool(cls and cls.dual_for(cfg))
        except Exception:                               # noqa: BLE001
            out['dual'] = False
    elif family == 'challenge':
        # the certificates that name it - counted here, not by LIKE (hunt u4): its "_" took
        # any letter and SQLite's ignored case, and an unused dns_persist validation (dns_a
        # beside a used dns-a) was "in use (1)" and could not be deleted
        n = 0
        for r in store.db.rows("SELECT challenge, challenge_map FROM certs WHERE challenge = ? "
                               "OR challenge_map LIKE ? ESCAPE '!'",
                               (row['name'], '%' + E.like_escaped(json.dumps(row['name'])) + '%')):
            cmap = jload(r.get('challenge_map'), {})
            if r.get('challenge') == row['name'] or (
                    isinstance(cmap, dict) and row['name'] in cmap.values()):
                n += 1
        out['used_by'] = n
    elif family == 'check':
        # attached to certificates, and in the sets of the tests through SSH (1.0.32)
        n = int(store.db.value('SELECT COUNT(*) FROM cert_checks WHERE test = ?',
                               (row['name'],), 0) or 0)
        for r in store.db.rows("SELECT config FROM cert_tests WHERE kind = 'ssh_relay'"):
            if row['name'] in relay_tests(jload(r.get('config'), {})):
                n += 1
        if row.get('kind') == 'ssh_relay':
            n += via_users(store, row['name'], 'check')
        out['used_by'] = n
    else:
        if pre and isinstance(pre.get('used'), dict):
            out['used_by'] = int(pre['used'].get(row['name']) or 0)
        else:
            out['used_by'] = int(store.db.value('SELECT COUNT(*) FROM cert_deploys WHERE '
                                                'target = ?', (row['name'],), 0) or 0)
        if row.get('kind') == 'ssh_connector':
            out['used_by'] += via_users(store, row['name'], 'target')
        # the certificate whose key its device makes (certs.csr_from, one a device - 1.0.96:
        # the wizard offered a device taken already, and refused it only at the save)
        if cls is not None and getattr(cls, 'device_key', False):
            out['key_of'] = str(store.db.value('SELECT name FROM certs WHERE csr_from = ? '
                                               'ORDER BY name', (row['name'],), '') or '')
    return out


def plugin_list_pre(store, family):
    """What plugin_public asks of every row of a list, read once for the list (hunt w6): two
    statements a target, 6000 for the Targets page of 3000."""
    from acmelib.certs import defaults as DF
    pre = {'default': DF.default_name(store, family)}
    if family == 'target':
        pre['used'] = {r['target']: int(r['n'] or 0) for r in store.db.rows(
            'SELECT target, COUNT(*) AS n FROM cert_deploys GROUP BY target')}
    return pre


def over_validation_renamed(store, old, new):
    """A validation renamed (1.0.78): each certificate's own settings of it (profile.over.
    validation[name]) follow - they were kept under the old name, not used any more, and every
    later save of the profile refused "there is no validation <old>"."""
    # escaped for ESCAPE '!' (hunt u4): PostgreSQL and MariaDB took the backslash of a é
    # or \" in the JSON for LIKE's escape, and found nothing
    for r in store.db.rows("SELECT id, profile FROM certs WHERE profile LIKE ? ESCAPE '!'",
                           ('%' + E.like_escaped(json.dumps(old)[1:-1]) + '%',)):
        prof = jload(r.get('profile'), {}) or {}
        over = prof.get('over') if isinstance(prof, dict) else None
        vals = over.get('validation') if isinstance(over, dict) else None
        if isinstance(vals, dict) and old in vals:
            vals[new] = vals.pop(old)
            store.db.update('certs', r['id'], {'profile': json.dumps(prof)})


def via_users(store, name, family):
    """How many targets and tests go through the connector `name` (1.0.77: a connector in use
    was deleted - "used by 0" - and every one of them failed after). A target's "via" names
    the targets' connector first, a test's the tests' - each the other's when it has none of
    its own by that name (1.0.77: a test may go through a connector of the targets)."""
    n = 0
    tg_own = store.db.row("SELECT 1 AS x FROM cert_targets WHERE name = ? AND kind = "
                          "'ssh_connector'", (name,))
    ts_own = store.db.row("SELECT 1 AS x FROM cert_tests WHERE name = ? AND kind = 'ssh_relay'",
                          (name,))
    for table in ('cert_targets', 'cert_tests'):
        if family == 'check' and table == 'cert_targets' and tg_own:
            continue
        if family == 'target' and table == 'cert_tests' and ts_own:
            continue
        for r in store.db.rows('SELECT config FROM %s WHERE config LIKE ?' % table,
                               ('%' + json.dumps(name) + '%',)):
            if str((jload(r.get('config'), {}) or {}).get('via') or '') == name:
                n += 1
    return n


def plugin_instance(store, family, row, ctx, over=None):
    """The module of a row, with its settings - and a certificate's own values of the
    settings it may set itself (`over`, cert_over) over them."""
    cls = row_class(family, row)
    if cls is None:
        raise base.PluginError('there is no %s module "%s" (it was taken away, or did not load)'
                               % (family, row.get('kind')), retry=False)
    return cls(config_over(cls, plugin_config(family, row), over), ctx)


# ---------------------------------------------------------------------------
# A certificate's own settings of its source and validations (1.0.24)
# ---------------------------------------------------------------------------
# profile.over = {'source': {field: value}, 'validation': {validation name: {field:
# value}}} - what one certificate sets itself over the settings of its source and of
# its validations (Add a certificate: "for this certificate"), so one source serves
# certificates of other templates, products, zones... Only what a certificate may set:
# not a secret, not where or as whom the module signs in (OVER_NOT), unless the field
# says `cert: True`; `cert: False` keeps any field out.
OVER_NOT = frozenset((
    'url', 'host', 'hostname', 'port', 'server', 'servers', 'endpoint', 'base_url', 'api_url',
    'api_base', 'directory', 'user', 'username', 'login', 'account', 'account_id', 'auth',
    'domain_user',
    'token', 'api_key', 'key_id', 'client_id', 'client_cert', 'client_key', 'tenant',
    'tenant_id', 'subscription', 'subscription_id', 'region', 'project', 'project_id',
    'verify', 'ca_pem', 'timeout', 'proxy', 'eab_kid', 'eab_hmac', 'contact', 'email_contact',
    'ssh_host', 'ssh_user', 'ssh_port', 'ssh_key', 'ssh_password', 'sandbox', 'test',
    'environment', 'location', 'zone_id_api', 'directory_url', 'account_key', 'contacts',
    'api', 'api_version', 'domain_auth', 'netbios', 'access_key', 'token_url', 'scope',
    'audience', 'api_path', 'role_id', 'approle_mount', 'namespace', 'ca_fingerprint',
    'ca_ident', 'kid', 'given_kid', 'provisioner', 'reference', 'recipient', 'key_in',
    'client_token', 'auth_id', 'user_kind', 'key', 'access_key_id', 'api_user', 'client_ip',
    'user_name', 'customer', 'app_key', 'secret_id', 'tenancy', 'fingerprint', 'global_key',
    'tsig_name', 'tsig_alg', 'ftp_user', 'hostkey', 'trust_first', 'keyfile', 'session_key',
    'hosts', 'team', 'identity', 'subdomain', 'fulldomain', 'flavour', 'nsupdate_server',
    'named_conf', 'pdns_config_dir', 'pdns_api_url', 'wapi_version', 'server_id', 'cloud',
    'partition', 'protocol', 'verify_tls', 'transport', 'resource_group', 'compartment',
    # asked in Add a certificate itself already (Profile: valid for, used for)
    'days', 'eku'))
# Never by a certificate (whatever runs, or is written where): a certificate's manager
# may not set what only a full administrator sets on a module - a command, a script, a
# path or file on a machine, sudo.
OVER_NEVER = re.compile(r'(^|_)(command|commands|path|env|sudo|script|conf|file|files|'
                        r'reload|control|socket|hook|'
                        r'prepare|balancer|computer|rndc|checkzone|writer|style|mode)(_|$)')
# Where a file is written - the web root, a folder, a container, a bucket (1.0.26): a
# certificate's own only when a full administrator sets it (as on the module itself);
# a certificate administrator keeps what was set, and cannot change it.
OVER_PLACES = re.compile(r'(^|_)(webroot|folder|container|bucket)(_|$)')
OVER_TYPES = ('text', 'select', 'bool', 'number', 'list', 'catalog', 'textarea')


def over_fields(cls, full=False):
    """The fields of a module a certificate may set itself - with `full`, also where a
    file is written (OVER_PLACES: a full administrator's)."""
    out = []
    for f in (getattr(cls, 'fields', None) or []) if cls is not None else []:
        if not isinstance(f, dict) or not f.get('key'):
            continue
        mark = f.get('cert')
        if mark is False or f.get('type') == 'secret' or f.get('secret') or \
                OVER_NEVER.search(f['key']):
            continue
        if OVER_PLACES.search(f['key']):
            if full and f.get('type', 'text') in OVER_TYPES:
                out.append(f)
            continue
        if mark is True or (f.get('type', 'text') in OVER_TYPES and f['key'] not in OVER_NOT
                            and not f['key'].startswith('path_')):
            out.append(f)
    return out


def config_over(cls, cfg, over):
    """`cfg` with a certificate's own values over it - only of over_fields."""
    if not over or not isinstance(over, dict):
        return cfg
    keys = {f['key'] for f in over_fields(cls, full=True)}   # checked when saved
    out = dict(cfg or {})
    for k, v in over.items():
        if k in keys:
            out[k] = v
    return out


def cert_over(cert, family, name=''):
    """A certificate's own values for its source ('issuer') or for the validation `name`
    ('challenge'): {} when it sets none."""
    prof = cert.get('profile') if isinstance(cert, dict) else None
    if isinstance(prof, str):
        prof = jload(prof, {})
    over = (prof or {}).get('over') if isinstance(prof, dict) else None
    if not isinstance(over, dict):
        return {}
    if family == 'issuer':
        got = over.get('source')
    else:
        got = (over.get('validation') or {}).get(name) if isinstance(over.get('validation'),
                                                                      dict) else None
    return dict(got) if isinstance(got, dict) else {}


def place_keys(cls):
    """The fields of over_fields(full=True) only a full administrator sets."""
    return [f['key'] for f in over_fields(cls, full=True) if OVER_PLACES.search(f['key'])]


def clean_over(store, over, issuer, challenges, full=False, old=None):
    """profile.over as given, checked: only the fields each module lets a certificate
    set, values of their kind (a choice one of its options), the source's for the
    certificate's source and the validations' for those it uses. -> the clean dict.
    Where a file is written (OVER_PLACES) only `full` (a full administrator) sets; saved
    by anybody else, what `old` (the profile.over before) holds of it is kept as it is."""
    old = old if isinstance(old, dict) else {}
    if over in (None, ''):
        over = {}
    if not isinstance(over, dict):
        raise ValueError('profile.over is an object')
    if not over and (full or not old):
        return {}

    def one(cls, given, what, before):
        if not isinstance(given, dict):
            raise ValueError('the own settings of %s are an object' % what)
        fields = {f['key']: f for f in over_fields(cls, full=True)}
        places = set(place_keys(cls))
        before = before if isinstance(before, dict) else {}
        out = {}
        if not full:
            for k in places:
                if k in given and given[k] != before.get(k):
                    raise ValueError('%s: only a full administrator sets %s of a certificate '
                                     '(where a file is written)' % (
                                         what, (fields.get(k) or {}).get('label') or k))
                if k not in given and k in before:
                    out[k] = before[k]          # kept as a full administrator set it
        for k, v in given.items():
            f = fields.get(k)
            if f is None:
                raise ValueError('%s: a certificate cannot set "%s" itself' % (what, k))
            t = f.get('type', 'text')
            if t == 'bool':
                v = v is True or str(v).strip().lower() in ('1', 'true', 'yes', 'on')
            elif t == 'number':
                try:
                    v = float(v) if '.' in str(v) else int(v)
                except (TypeError, ValueError):
                    raise ValueError('%s: %s is a number' % (what, f.get('label') or k))
            elif t == 'list':
                if isinstance(v, str):
                    v = [x.strip() for x in v.splitlines() if x.strip()]
                if not isinstance(v, list):
                    raise ValueError('%s: %s is a list' % (what, f.get('label') or k))
                v = [str(x)[:1000] for x in v][:200]
            else:
                v = str(v if v is not None else '')
                if len(v) > 4000:
                    raise ValueError('%s: %s is too long' % (what, f.get('label') or k))
                if t == 'select' and f.get('options'):
                    allowed = [str(o[0] if isinstance(o, (list, tuple)) else o)
                               for o in f['options']]
                    if v not in allowed:
                        raise ValueError('%s: %s is one of %s' % (
                            what, f.get('label') or k, ', '.join(allowed)))
            out[k] = v
        return out
    res = {}
    old_src = old.get('source') if isinstance(old.get('source'), dict) else {}
    old_vals = old.get('validation') if isinstance(old.get('validation'), dict) else {}
    src = over.get('source')
    if src or (not full and old_src):
        irow = plugin_row(store, 'issuer', issuer) if issuer else None
        if not irow and src:
            raise ValueError('own settings of a source, but the certificate has none')
        if irow:
            got = one(row_class('issuer', irow), src or {}, irow['name'], old_src)
            if got:
                res['source'] = got
    vals = over.get('validation')
    if vals and not isinstance(vals, dict):
        raise ValueError('the own settings of the validations are an object')
    vals = dict(vals or {})
    if not full:
        for name in old_vals:
            vals.setdefault(name, {})
    keep = {}
    for name, given in vals.items():
        crow = plugin_row(store, 'challenge', name)
        if not crow:
            if name in old_vals and name not in (over.get('validation') or {}):
                continue                # gone since: nothing to keep
            raise ValueError('there is no validation %s' % name)
        if crow['name'] not in challenges:
            continue                    # a validation it no longer uses: dropped
        got = one(row_class('challenge', crow), given, crow['name'],
                  old_vals.get(name))
        if got:
            keep[crow['name']] = got
    if keep:
        res['validation'] = keep
    return res


# ---------------------------------------------------------------------------
# Names
# ---------------------------------------------------------------------------
def clean_names(names):
    """The names of a certificate: DNS names (a wildcard first label allowed)
    and IP addresses, lower case, each once, in the order given."""
    if isinstance(names, str):
        names = [n for n in re.split(r'[\s,;]+', names) if n]
    if names is not None and not isinstance(names, (list, tuple)):
        raise ValueError('the names are a list of names')     # a number (1.0.45): a traceback
    # counted before they are looked at, each once by a set (1.0.80): a list of a million names
    # from the enrolment pages took the processor for hours, the cap said only at the end
    if names is not None and len(names) > 1000:
        raise ValueError('100 names at most in one certificate')
    out, seen = [], set()
    for n in names or []:
        n = str(n).strip().lower().rstrip('.')
        if not n:
            continue
        if '%' in n:
            # An IPv6 zone id takes any character after % (1.0.45): "fd00::5%x.example.com" was an
            # address and passed the portal's domain checks.
            raise ValueError('%r is not a DNS name or an address' % n)
        try:
            n = str(ipaddress.ip_address(n))
        except ValueError:
            if any(ord(c) > 127 for c in n):
                # an international name, in its ASCII form (IDNA): žluťoučký.cz -> xn--...
                star = '*.' if n.startswith('*.') else ''
                if any(c in n for c in '\u00df\u03c2\u200c\u200d'):
                    # ß, ς and the joiners (1.0.51): Python's IDNA (2003) writes faß.de as
                    # fass.de, a CA and a browser (2008) as xn--fa-hia.de - another domain.
                    raise ValueError('%r: ß, ς and the joiners are written two ways in DNS - '
                                     'give the name in its xn-- form' % n)
                try:
                    # the last dot written as an ideographic or full-width one (。 ． ｡ - a
                    # Chinese or Japanese keyboard): IDNA turns it into "." - taken away as the
                    # ASCII one is (hunt v2: "example.com." was kept beside example.com)
                    n = star + (n[len(star):]).encode('idna').decode('ascii').rstrip('.')
                except UnicodeError:
                    raise ValueError('%r is not a DNS name' % n)
            if len(n) > 253 or not DNS_RE.match(n):
                raise ValueError('%r is not a DNS name or an address' % n)
        if n not in seen:
            seen.add(n)
            out.append(n)
            if len(out) > 100:
                break
    if len(out) > 100:
        raise ValueError('100 names at most in one certificate')
    return out


SAN_TYPES = ('dns', 'ip', 'email', 'uri', 'upn')
EMAIL_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@"
                      r"[^@\s]+\Z")
URI_RE = re.compile(r'^[A-Za-z][A-Za-z0-9+.-]*:[^\s<>"{}|\\^`]+\Z')


def san_typed(item):
    """('dns' | 'ip' | 'email' | 'uri' | 'upn', value) of one subjectAltName - given as
    {'type', 'value'}, as 'email:x@y' / 'uri:https://...' / 'dns:..' / 'ip:..', or bare
    (an address, an e-mail with @, a URI with ://, else a DNS name) - checked:
    DNS by IDNA, IP v4/v6, an e-mail of RFC 5322's plain form, an absolute URI."""
    if isinstance(item, dict):
        t, v = str(item.get('type') or '').strip().lower(), str(item.get('value') or '').strip()
    else:
        raw = str(item or '').strip()
        m = re.match(r'^(dns|ip|email|uri|upn):(.*)\Z', raw, re.I | re.S)
        if m and not (m.group(1).lower() == 'uri' and raw[4:6] == '//'):
            t, v = m.group(1).lower(), m.group(2).strip()
        else:
            t, v = '', raw
    if not t:
        if re.match(r'^[A-Za-z][A-Za-z0-9+.-]*://', v) or re.match(r'^(urn|tag|mailto|did|'
                                                                    r'spiffe|ldap|sip):', v, re.I):
            t = 'uri'
        elif '@' in v:
            t = 'email'
        else:
            try:
                ipaddress.ip_address(v.strip('[]'))
                t = 'ip'
            except ValueError:
                t = 'dns'
    if t not in SAN_TYPES:
        raise ValueError('%r: a name is a DNS name, an IP address, an e-mail, a URI or a UPN'
                         % item)
    if not v:
        raise ValueError('an empty %s name' % t)
    if t == 'ip':
        try:
            return 'ip', str(ipaddress.ip_address(v.strip('[]')))
        except ValueError:
            raise ValueError('%r is not an IP address' % v)
    if t == 'dns':
        got = clean_names([v])
        if not got or ':' in got[0] and '.' not in got[0]:
            raise ValueError('%r is not a DNS name' % v)
        try:
            ipaddress.ip_address(got[0])
            raise ValueError('%r is an IP address, not a DNS name' % v)
        except ValueError as e:
            if 'IP address, not' in str(e):
                raise
        return 'dns', got[0]
    if t == 'upn':
        # a Microsoft user principal name (otherName 1.3.6.1.4.1.311.20.2.3) - signing in to
        # Windows with a smart card or a certificate: user@domain, the domain as in AD (1.0.168)
        local, _, dom = v.rpartition('@')
        if (len(v) > 1024 or not local or not dom or re.search(r'[\s"<>,;:\\]', local)
                or any(ord(c) < 32 for c in v)):
            raise ValueError('\u201c%s\u201d is not a user principal name (user@domain)'
                             % v[:120])
        try:
            dom = clean_names([dom])[0]
        except (ValueError, IndexError):
            raise ValueError('\u201c%s\u201d is not a user principal name (its domain)' % v[:120])
        return 'upn', '%s@%s' % (local, dom)
    if t == 'email':
        if len(v) > 254 or not EMAIL_RE.match(v):
            raise ValueError('\u201c%s\u201d is not an e-mail address' % v[:120])
        local, _, dom = v.rpartition('@')
        try:
            dom = clean_names([dom])[0]
        except (ValueError, IndexError):
            raise ValueError('\u201c%s\u201d is not an e-mail address (its domain)' % v[:120])
        if '.' not in dom and dom != 'localhost':
            raise ValueError('\u201c%s\u201d is not an e-mail address (its domain has no dot)'
                             % v[:120])
        return 'email', '%s@%s' % (local, dom)
    if len(v) > 2048 or not URI_RE.match(v) or '://' in v and not re.match(
            r'^[A-Za-z][A-Za-z0-9+.-]*://[^/?#\s]+', v):
        raise ValueError('%r is not an absolute URI (scheme://host/...)' % v)
    return 'uri', v


def clean_sans(items):
    """The subjectAltNames other than DNS names and addresses, checked, each once:
    ['email:it@example.com', 'uri:https://example.com/x'] (what profile.san_other keeps).
    DNS names and addresses given here are refused: they are the certificate's names."""
    if isinstance(items, str):
        items = [x for x in re.split(r'[\n,;]+', items) if x.strip()]
    out = []
    for it in items or []:
        t, v = san_typed(it)
        if t in ('dns', 'ip'):
            raise ValueError('%s is a DNS name or an address: it goes among the names' % v)
        w = '%s:%s' % (t, v)
        if w not in out:
            out.append(w)
    if len(out) > 50:
        raise ValueError('50 e-mail, URI and UPN names at most')
    return out


def sans_of(names, profile):
    """Every subjectAltName of a certificate: its names and profile.san_other."""
    other = (profile or {}).get('san_other') or []
    return list(names or []) + [x for x in other if isinstance(x, str)]


def safe_name(text, taken=(), most=120, fallback='unnamed'):
    """A name that NAME_RE takes, made from any text - a module's title, a
    certificate's CN, a name kept by an older version: letters with accents
    as their plain letters (Šifrování -> Sifrovani), a possessive 's and
    apostrophes and quotes dropped (Let's -> Lets), brackets, colons, commas, slashes and the
    like as spaces, anything else outside the rule dropped, spaces squeezed,
    starting with a letter or a digit; and, against `taken` (case kept),
    unique: "name 2", "name 3"... Names reach shell commands, files and
    devices: no quotes, no parentheses, ever."""
    import unicodedata
    t = unicodedata.normalize('NFKD', str(text or ''))
    t = ''.join(c for c in t if not unicodedata.combining(c))
    t = t.replace('\u00df', 'ss').replace('\u0141', 'L').replace('\u0142', 'l') \
        .replace('\u00d8', 'O').replace('\u00f8', 'o').replace('\u0110', 'D') \
        .replace('\u0111', 'd').replace('\u00c6', 'AE').replace('\u00e6', 'ae')
    t = re.sub(r"['\u2019\u2018\u02bc`\"\u201c\u201d\u201e]", '', t)
    t = re.sub(r'[()\[\]{}<>:,/\\;|=*?!#$%^&~\s\u2013\u2014]+', ' ', t)
    t = re.sub(r'[^A-Za-z0-9 ._@+-]+', '', t)
    t = re.sub(r' {2,}', ' ', t).strip(' ._@+-')
    t = t[:most].rstrip(' ._@+-') or fallback
    if not re.match(r'^[A-Za-z0-9]', t):
        t = fallback
    have = {str(x) for x in (taken or ())}
    if t not in have:
        return t
    n = 2
    while True:
        tail = ' %d' % n
        cand = t[:most - len(tail)].rstrip() + tail
        if cand not in have:
            return cand
        n += 1


def clean_name(name, what='a name'):
    name = str(name or '').strip()
    if not NAME_RE.match(name):
        # a-z (hunt M round 3): names reach shell commands, files and devices (an F5 object,
        # a Kubernetes secret) - "Interní" was refused as "letters" said, "í" being one
        raise ValueError('%s: letters a-z without accents, digits, spaces and . _ @ + - (120 at '
                         'most), starting with a letter or a digit' % what)
    return name


def map_key(k):
    """A key of challenge_map, as kept: a name, a pattern of names ('*.example.com',
    '.example.com') or an IP address (1.0.101: an IPv6 one was refused - a certificate with
    DNS names on dns-01 and an IPv6 address on http-01 could not be set up), written as
    clean_names writes it. '' for none; ValueError when it is none of these."""
    k = str(k or '').strip().lower().rstrip('.')
    if not k:
        return ''
    if '%' not in k:
        try:
            return clean_names([str(ipaddress.ip_address(k))])[0]
        except ValueError:
            pass
    if not re.match(r'^(\*\.|\.)?[a-z0-9_.-]{1,253}\Z', k):
        raise ValueError('%r is not a name or a pattern of names' % k)
    return k


def _map_is_ip(k):
    try:
        ipaddress.ip_address(str(k or '').strip('[]'))
        return True
    except ValueError:
        return False


def map_ip_refused(store, key, challenge):
    """Words when `key` of challenge_map is an IP address and the validation `challenge` proves
    names by DNS only (1.0.101): DNS-01 cannot prove an address, and the CA said so only later,
    in words of its own. '' when it may be."""
    if not _map_is_ip(key):
        return ''
    row = plugin_row(store, 'challenge', challenge)
    cls = row_class('challenge', row) if row else None
    types = tuple(getattr(cls, 'types', ()) or ()) if cls else ()
    if types and not any(t in types for t in ('http-01', 'tls-alpn-01')):
        return ('%s is an IP address: the validation %s proves names in DNS only (%s), which '
                'cannot prove an address - choose an HTTP-01 validation for it'
                % (key, row['name'], ', '.join(types)))
    return ''


def _map_key_soft(k):
    try:
        return map_key(k)
    except ValueError:
        return str(k).lower().rstrip('.')


def challenge_for(cert, name):
    """The challenge (its name in cert_challenges) that proves `name`: the
    exact name in challenge_map, then a '*.parent' pattern there, then the
    longest suffix there, then the certificate's own `challenge`."""
    cmap = jload(cert.get('challenge_map'), {}) or {}
    cmap = {_map_key_soft(k): v for k, v in cmap.items() if v}
    n = _map_key_soft(name)
    if n in cmap:
        return cmap[n]
    if _map_is_ip(n):
        # An address by its own key only (1.0.101): a pattern of names ('.0.1', '*.0.0.1') is
        # no pattern of addresses - 10.0.0.1 was proved by the validation of '.0.1'.
        return cert.get('challenge') or None
    bare = n[2:] if n.startswith('*.') else n
    if '.' in bare:
        parent = bare.split('.', 1)[1]
        if '*.' + parent in cmap and not n.startswith('*.'):
            return cmap['*.' + parent]
    best, best_len = None, -1
    for k, v in cmap.items():
        k2 = k[2:] if k.startswith('*.') else k
        k2 = k2.lstrip('.')
        if bare == k2 or bare.endswith('.' + k2):
            if len(k2) > best_len:
                best, best_len = v, len(k2)
    return best or cert.get('challenge') or None


# ---------------------------------------------------------------------------
# Certificates
# ---------------------------------------------------------------------------
def key_place(cert_id, version, variant=''):
    """The bind a certificate's key is sealed under; `variant` 'alt': its twin's."""
    return 'certs:%s:%s:%s' % (cert_id, 'alt_key_sealed' if variant == 'alt' else 'key_sealed',
                               version)


def key_family(key_type):
    """'ec' | 'rsa' | 'ed' (or the text itself) of a key type: ec-256 -> ec."""
    kt = str(key_type or '').lower()
    if kt.startswith(('ec', 'ecdsa', 'p-')):
        return 'ec'
    if kt.startswith('rsa'):
        return 'rsa'
    if kt.startswith('ed'):
        return 'ed'
    return kt


def generation(row):
    """The newest version of a certificate, its twin's too: what a deployment that
    is up to date has (cert_deploys.deployed_version)."""
    return max(int(row.get('version') or 0), int(row.get('alt_version') or 0)
               if row.get('key_type_alt') and row.get('alt_cert_pem') else 0)


HOLD_KEY = 'certs:deploy_hold:%d'


def deploy_hold(store, cert_id):
    """Deployments held (1.0.86): a version newer than `from` is issued but not put on the
    targets until somebody presses Deploy now - asked when its source is changed. None: not
    held. {from, by, at}."""
    try:
        got = json.loads(store.get_meta(HOLD_KEY % int(cert_id)) or 'null')
    except (ValueError, TypeError):
        return None
    return got if isinstance(got, dict) else None


def deploy_held(store, row):
    """The version the certificate holds now waits for Deploy now."""
    h = deploy_hold(store, row['id']) if row and row.get('id') else None
    return bool(h) and generation(row) > int(h.get('from') or 0)


def deploy_hold_set(store, row, on, by=''):
    if on:
        # held again: the version waiting stays held (1.0.88: "from" moved up to it, and the
        # next look deployed what "Keep it" had promised to keep)
        had = deploy_hold(store, row['id'])
        start = generation(row)
        if had:
            try:
                start = min(start, int(had.get('from') or 0))
            except (TypeError, ValueError):
                pass
        store.set_meta(HOLD_KEY % int(row['id']), json.dumps(
            {'from': start, 'by': by, 'at': time.time()}))
    else:
        store.db.run('DELETE FROM meta WHERE k = ?', (HOLD_KEY % int(row['id']),))


def is_dual(row):
    """The certificate is dual and its twin has been issued - and not revoked (1.0.48: a revoked
    twin was put on the servers with the new main one, after a revoke and a new one)."""
    return bool(row.get('key_type_alt')) and bool(row.get('alt_cert_pem')) and \
        str(row.get('alt_state') or '') != 'revoked'


def issuer_dual(store, ref, cert=None):
    """Whether the source (a row of cert_issuers, or its name) gives a twin - for `cert`, with
    its own settings of the source over the source's (1.0.88: dual_order is one of them; the
    scan read the source's alone and started a job that did nothing every few minutes)."""
    irow = ref if isinstance(ref, dict) else plugin_row(store, 'issuer', ref)
    if not irow:
        return False
    cls = row_class('issuer', irow)
    if cls is None:
        return False
    try:
        cfg = jload(irow.get('config'), {}) or {}
        if cert is not None:
            cfg = config_over(cls, cfg, cert_over(cert, 'issuer'))
        return bool(cls.dual_for(cfg))
    except Exception:                                   # noqa: BLE001
        return False


# The twin's columns in certs, and those of the main certificate they stand for.
ALT_COLS = {'alt_cert_pem': 'cert_pem', 'alt_chain_pem': 'chain_pem',
            'alt_key_sealed': 'key_sealed', 'alt_serial': 'serial',
            'alt_fingerprint': 'fingerprint', 'alt_not_before': 'not_before',
            'alt_not_after': 'not_after', 'alt_issuer_dn': 'issuer_dn', 'alt_ari': 'ari',
            'alt_version': 'version'}
ALT_CLEAR = dict({k: None for k in ALT_COLS}, alt_state='', alt_error='', alt_fails=0,
                 alt_next_try=None)


def alt_view(row):
    """The twin of a row of certs as a row of its own (cert_pem, version...), or None."""
    if not row.get('alt_cert_pem'):
        return None
    out = {main: row.get(alt) for alt, main in ALT_COLS.items()}
    out.update(id=row.get('id'), name=row.get('name'), names=row.get('names'),
               key_type=row.get('key_type_alt'), variant='alt')
    return out


def cert_get(store, ref):
    if ref in (None, ''):
        return None
    if isinstance(ref, int) or (isinstance(ref, str) and ref.isdigit()):
        got = store.db.row('SELECT * FROM certs WHERE id = ?', (int(ref),))
        if got:
            return got
    return store.db.row('SELECT * FROM certs WHERE name = ?', (str(ref),))


def cert_need(store, ref):
    got = cert_get(store, ref)
    if not got:
        raise LookupError('there is no certificate %s' % ref)
    return got


def unapproved_why(store, row):
    """'' when nothing waits for an approval of the certificate, else why it may not be
    issued, imported into or given a CSR (1.0.106): a request that waits for approval or was
    declined, and one whose request needed an approval it never had (the request's meta says
    `waits`, and `approved` is set only by an approval - portal.approve_request). Rows from
    before 1.0.106 have neither: only their state counts."""
    state = row.get('state')
    if state == 'pending-approval':
        return '%s waits for approval - approve it first' % row['name']
    if state == 'declined':
        return '%s was declined - approve it first' % row['name']
    if not str(row.get('created_by') or '').startswith('portal:'):
        return ''                   # asked for on the portal only (a move keeps created_by)
    try:
        got = json.loads(store.get_meta(CERT_META['portal'] % int(row['id'])) or 'null')
    except (ValueError, TypeError):
        got = None
    if isinstance(got, dict) and got.get('waits') and not got.get('approved'):
        return '%s was never approved - approve it first' % row['name']
    return ''


def need_approved(store, row):
    """unapproved_why() refused with 409 (1.0.106: a CSR given out, a certificate imported or a
    CSR's answer taken moved a request that waits, or a declined one, to 'pending' or 'ok' -
    and Renew now issued it, past the approval, the names held by another team and one's own
    request)."""
    why = unapproved_why(store, row)
    if why:
        raise E.ApiError(409, why)


def revoked_fps(store, cert_id):
    """The fingerprints (upper case) of a certificate's versions revoked at the CA - and of
    those written as revoked in meta (1.0.102: after a configuration's import it has no
    versions)."""
    return {str(r['fingerprint']).upper() for r in store.db.rows(
        'SELECT fingerprint FROM cert_versions WHERE cert_id = ? AND revoked IS NOT NULL AND '
        'fingerprint IS NOT NULL', (cert_id,))} | revoked_keys_meta(store, cert_id, 'fps')


def _revoked_meta(store, cert_id):
    got = jload(store.get_meta(CERT_META['revkeys'] % int(cert_id)), {})
    return got if isinstance(got, dict) else {}


def revoked_keys_meta(store, cert_id, what='keys'):
    """The public keys (pub_sha256, upper case) - `what` 'fps': the fingerprints - written as
    revoked for a certificate (1.0.102, CERT_META 'revkeys': carried in the configuration's
    file, unlike its versions)."""
    got = _revoked_meta(store, cert_id).get(what)
    return {str(x).upper() for x in got if x} if isinstance(got, list) else set()


def revoked_keys_add(store, cert_id, pubs=(), fps=()):
    """...more of them written (the newest 50 of each kept)."""
    got = _revoked_meta(store, cert_id)
    changed = False
    for what, new in (('keys', pubs), ('fps', fps)):
        have = [str(x).upper() for x in got.get(what) or []] \
            if isinstance(got.get(what), list) else []
        for p in new:
            if p and str(p).upper() not in have:
                have.append(str(p).upper())
                changed = True
        got[what] = have[-50:]
    if changed:
        store.set_meta(CERT_META['revkeys'] % int(cert_id), json.dumps(got))


def current_revoked(store, cert):
    """Whether the certificate it holds now was revoked (1.0.80): "revoke and issue a new one"
    whose new one failed left it "failed" over the revoked one - deployed and tested as good."""
    fp = str(cert.get('fingerprint') or '').upper()
    return cert.get('state') == 'revoked' or bool(fp and fp in revoked_fps(store, cert['id']))


def meta_ids(store, pattern):
    """The certificate ids `pattern` ('certs:...:%d', CERT_META) has a row of in meta - one
    statement for a whole list or look (hunt w6), where asking each certificate was one each:
    the renewer's look asked 30000 deployments' holds every five minutes. Only which ids have
    one; the value is read as before (deploy_hold, _revoked_meta)."""
    pre = pattern.split('%d', 1)[0]
    out = set()
    for r in store.db.rows("SELECT k FROM meta WHERE k LIKE ? ESCAPE '!'",
                           (E.like_escaped(pre) + '%',)):
        k = str(r.get('k') or '')
        tail = k[len(pre):]
        if k.startswith(pre) and tail.isdigit():
            out.add(int(tail))
    return out


def revoked_maybe(store):
    """The ids of the certificates current_revoked may be true of other than by their state: a
    version revoked, or revoked fingerprints written in meta - for every other one it is false
    unless the certificate is 'revoked' itself (hunt w6: two statements a certificate)."""
    out = {int(r['cert_id']) for r in store.db.rows(
        'SELECT DISTINCT cert_id FROM cert_versions WHERE revoked IS NOT NULL AND '
        'fingerprint IS NOT NULL') if r.get('cert_id') is not None}
    return out | meta_ids(store, CERT_META['revkeys'])


def current_revoked_of(store, cert, maybe):
    """current_revoked with `maybe` (revoked_maybe, read once for many): the same answer."""
    if cert.get('state') == 'revoked':
        return True
    if maybe is not None and int(cert['id']) not in maybe:
        return False
    return current_revoked(store, cert)


def cert_key(row, variant=''):
    """The certificate's private key (PEM), or None; `variant` 'alt': its twin's."""
    if variant == 'alt':
        if not row.get('alt_key_sealed'):
            return None
        return E.unseal_secret(row['alt_key_sealed'],
                               key_place(row['id'], row.get('alt_version') or 0, 'alt'))
    if not row.get('key_sealed'):
        return None
    return E.unseal_secret(row['key_sealed'], key_place(row['id'], row.get('version') or 0))


def chain_list(text):
    if not text:
        return []
    return ['-----BEGIN CERTIFICATE-----' + p.split('-----END CERTIFICATE-----')[0] +
            '-----END CERTIFICATE-----\n'
            for p in str(text).split('-----BEGIN CERTIFICATE-----')[1:]]


def days_left(row, t=None):
    na = row.get('not_after')
    if not na:
        return None
    return int((float(na) - (t or now())) // 86400)


PUBLIC_SKIP = ('key_sealed', 'csr_pending', 'alt_key_sealed', 'csr_given')
JSON_COLS = {'names': [], 'challenge_map': {}, 'profile': {}, 'ari': {}, 'tags': [],
             'alt_ari': {}}


def cert_public(row, full=False):
    """A certificate as the pages see it: never its key."""
    out = {}
    for k, v in row.items():
        if k in PUBLIC_SKIP:
            continue
        if k in JSON_COLS:
            v = jload(v, JSON_COLS[k])
        if not full and k in ('cert_pem', 'chain_pem', 'alt_cert_pem', 'alt_chain_pem'):
            continue
        out[k] = v
    out['has_key'] = bool(row.get('key_sealed'))
    out['has_alt_key'] = bool(row.get('alt_key_sealed'))
    out['dual'] = bool(row.get('key_type_alt'))
    out['generation'] = generation(row)
    out['alt_days_left'] = days_left({'not_after': row.get('alt_not_after')}) \
        if row.get('alt_not_after') else None
    # a CSR given out waits for its answer - not one a device made for an issue not finished
    out['csr_waiting'] = bool(row.get('csr_pending')) and not row.get('csr_from')
    # Issued for a CSR sent in (a request profile, 1.0.17): acme never had its key.
    out['from_csr'] = bool(row.get('csr_given'))
    # Its key made by a target's device (devicekey.py): that target's name, '' when acme
    # makes the key.
    out['csr_from'] = row.get('csr_from') or ''
    out['days_left'] = days_left(row)
    out['state_words'] = STATES().get(row.get('state') or '', '')
    return out


def STATES():
    from acmelib.certs import schema
    return schema.STATES


def pki():
    from acmelib.certs import pki as _pki
    return _pki


def info_of(cert_pem):
    """pki.cert_info, its times as epoch seconds."""
    info = {k: v for k, v in (pki().cert_info(cert_pem) or {}).items()
            if not isinstance(v, (bytes, bytearray)) and k != 'pem'}
    for k in ('not_before', 'not_after'):
        info[k] = epoch(info.get(k))
    return info


def save_version(store, cert_id, cert_pem, chain_pems, key_pem, why, by, info=None,
                 extra=None):
    """A new certificate for a row of certs: kept in cert_versions, and made
    the current one. Returns the version's number."""
    row = cert_need(store, cert_id)
    # never into a request not approved (1.0.106), whatever brings it in
    need_approved(store, row)
    info = info or info_of(cert_pem)
    chain = ''.join(p if p.endswith('\n') else p + '\n' for p in (chain_pems or []))
    t = now()
    # the number taken again when another process took it in the meantime (1.0.80): two jobs
    # saving at once - the second one's certificate was lost to the unique key
    def put(version):
        sealed = E.seal_secret(key_pem, key_place(row['id'], version)) if key_pem else None
        store.db.insert('cert_versions', {
            'cert_id': row['id'], 'version': version, 'cert_pem': cert_pem,
            'chain_pem': chain, 'key_sealed': sealed,
            'serial': str(info.get('serial') or '')[:190],
            'fingerprint': str(info.get('sha256') or '')[:190],
            'not_before': info.get('not_before'), 'not_after': info.get('not_after'),
            'issuer_dn': info.get('issuer_dn') or '', 'created': t, 'why': str(why)[:60],
            'by_who': str(by or '')[:190], 'revoked': None, 'variant': ''})
        store.db.update('certs', row['id'], made(version, sealed))

    def made(version, sealed):
        return _main_fields(row, info, cert_pem, chain, sealed, version, t, by, extra)
    version = _version_written(store, row, put)
    prune_versions(store, row['id'], version)
    return version


def _version_written(store, row, put):
    """put(version) - the version's row and the certificate's row written in one transaction
    (hunt w6), its number taken again when another process took it meanwhile. Written one by
    one, a renewal saved beside an import (or a CSR's answer) took the next number, wrote the
    certificate's row - and the one before then wrote its own older version over it: the
    certificate held version 5 while 6 was the newest, its key, its PEM and its deployments
    one version back; and a stop between the two writes left a version the certificate did
    not hold."""
    outer = bool(getattr(store.db, 'in_tx', False))
    for attempt in range(6):
        try:
            with store.db.transaction():
                version = next_version(store, row)
                put(version)
            return version
        except Exception as e:                          # noqa: BLE001
            if attempt == 5 or not re.search(r'unique|duplicate|integrity|1062', str(e) +
                                             type(e).__name__, re.I):
                raise
            if outer and store.db.engine == 'postgres':
                raise                                   # the transaction around it is lost
            time.sleep(0.05 * (attempt + 1))


def _main_fields(row, info, cert_pem, chain, sealed, version, t, by, extra):
    fields = {
        'cert_pem': cert_pem, 'chain_pem': chain, 'key_sealed': sealed,
        'serial': str(info.get('serial') or '')[:190],
        'fingerprint': str(info.get('sha256') or '')[:190],
        'not_before': info.get('not_before'), 'not_after': info.get('not_after'),
        'issuer_dn': info.get('issuer_dn') or '', 'subject_dn': info.get('subject_dn') or '',
        'version': version, 'state': 'ok' if (info.get('not_after') or 0) > t else 'expired',
        'state_at': t, 'last_ok': t, 'last_error': '', 'fails': 0, 'next_try': None,
        # the window its CA suggested was the version before's (1.0.51): an import or a CSR's
        # answer kept it, and was renewed at once
        'ari': '{}',
        'updated': t, 'updated_by': str(by or '')[:190]}
    if info.get('cn') and not row.get('cn'):
        fields['cn'] = str(info['cn'])[:190]
    # the CSR a device made for an issue not finished (devicekey.held_csr) is done with once a
    # version is saved - an import included (1.0.96): kept, the next renewal, weeks later,
    # issued for that key again instead of asking the device for a new one
    pend = jload(row.get('csr_pending'), None)
    if isinstance(pend, dict) and pend.get('device'):
        fields['csr_pending'] = None
    if extra:
        fields.update(extra)
    return fields


def next_version(store, row):
    """The number of a certificate's next version - main and twin share one sequence."""
    version = int(store.db.value('SELECT MAX(version) FROM cert_versions WHERE cert_id = ?',
                                 (row['id'],), 0) or 0)
    return max(version, int(row.get('version') or 0), int(row.get('alt_version') or 0)) + 1


def save_alt(store, cert_id, cert_pem, chain_pems, key_pem, why, by, info=None, extra=None):
    """A new twin (the second certificate of a dual one): kept in cert_versions
    (variant 'alt') and made the current twin - the main certificate is left as
    it is. Returns the twin's version number."""
    row = cert_need(store, cert_id)
    # never into a request not approved (1.0.106), whatever brings it in
    need_approved(store, row)
    info = info or info_of(cert_pem)
    chain = ''.join(p if p.endswith('\n') else p + '\n' for p in (chain_pems or []))
    t = now()
    # the number taken again when another process took it in the meantime (1.0.80): two jobs
    # saving at once - the second one's certificate was lost to the unique key; written with
    # the certificate's row in one transaction (hunt w6, _version_written)
    def put(version):
        sealed = E.seal_secret(key_pem, key_place(row['id'], version, 'alt')) if key_pem else None
        store.db.insert('cert_versions', {
            'cert_id': row['id'], 'version': version, 'cert_pem': cert_pem,
            'chain_pem': chain, 'key_sealed': sealed,
            'serial': str(info.get('serial') or '')[:190],
            'fingerprint': str(info.get('sha256') or '')[:190],
            'not_before': info.get('not_before'), 'not_after': info.get('not_after'),
            'issuer_dn': info.get('issuer_dn') or '', 'created': t, 'why': str(why)[:60],
            'by_who': str(by or '')[:190], 'revoked': None, 'variant': 'alt'})
        fields = {
            'alt_cert_pem': cert_pem, 'alt_chain_pem': chain, 'alt_key_sealed': sealed,
            'alt_serial': str(info.get('serial') or '')[:190],
            'alt_fingerprint': str(info.get('sha256') or '')[:190],
            'alt_not_before': info.get('not_before'), 'alt_not_after': info.get('not_after'),
            'alt_issuer_dn': info.get('issuer_dn') or '', 'alt_version': version,
            'alt_state': 'ok', 'alt_error': '', 'alt_fails': 0, 'alt_next_try': None,
            'alt_ari': '{}',
            'updated': t, 'updated_by': str(by or '')[:190]}
        if extra:
            fields.update(extra)
        store.db.update('certs', row['id'], fields)
    version = _version_written(store, row, put)
    prune_versions(store, row['id'])
    return version


def alt_failed(store, cert_id, why, retry_after=0):
    """The twin did not come: said on the row, tried again after its own wait - as long as
    the CA says at least (1.0.96: the twin of the same names, the one a duplicate-certificate
    limit hits, was asked again after minutes for a week). Returns the wait in seconds."""
    row = cert_need(store, cert_id)
    fails = int(row.get('alt_fails') or 0) + 1
    wait = backoff(fails)
    try:
        wait = max(wait, min(float(retry_after or 0), 30 * 86400))
    except (TypeError, ValueError):
        pass
    # A revoked twin stays revoked (1.0.48): "failed" over it made is_dual true again, and the
    # revoked twin went out with the new main one.
    state = 'revoked' if row.get('alt_state') == 'revoked' else 'failed'
    store.db.update('certs', row['id'], {'alt_state': state, 'alt_error': str(why)[:2000],
                                         'alt_fails': fails, 'alt_next_try': now() + wait})
    return wait


def prune_versions(store, cert_id, current=None):
    """The oldest versions beyond certs_keep_versions dropped - the main ones and
    the twin's counted each on their own; the current ones always kept."""
    keep = max(1, int(E.CONFIG.get('certs_keep_versions') or 10))
    row = cert_get(store, cert_id) or {}
    mine = {int(row.get('version') or 0), int(row.get('alt_version') or 0)}
    if current is not None:
        mine.add(int(current))
    rows = store.db.rows('SELECT id, version, variant FROM cert_versions WHERE cert_id = ? '
                         'ORDER BY version DESC', (cert_id,))
    for variant in ('', 'alt'):
        some = [r for r in rows if (r.get('variant') or '') == variant]
        for r in some[keep:]:
            if r['version'] in mine:
                continue
            store.db.run('DELETE FROM cert_versions WHERE id = ?', (r['id'],))


def version_row(store, cert_id, version):
    return store.db.row('SELECT * FROM cert_versions WHERE cert_id = ? AND version = ?',
                        (cert_id, int(version)))


def version_public(r):
    return {k: r.get(k) for k in ('id', 'cert_id', 'version', 'serial', 'fingerprint',
                                  'not_before', 'not_after', 'issuer_dn', 'created', 'why',
                                  'by_who', 'revoked')} | {'has_key': bool(r.get('key_sealed')),
                                                           'variant': r.get('variant') or ''}


def bundle_of(row, version_row_=None, variant=None):
    """The certificate (or one of its versions) as a target gets it. A dual
    certificate's current one carries its twin as b.alt; `variant` 'alt' (or a
    version row of the twin) gives the twin itself, 'main' the main one alone."""
    from acmelib.certs import bundle as _bundle
    if version_row_ is None and variant in ('alt', 'main'):
        if variant == 'alt':
            alt = alt_view(row) if row.get('key_type_alt') or row.get('alt_cert_pem') else None
            if not alt:
                raise LookupError('%s has no twin (no second certificate)' % row['name'])
            return bundle_of(row, alt)
        return bundle_of(dict(row, key_type_alt='', alt_cert_pem=None))
    src = version_row_ or row
    version = src.get('version') or 0
    which = 'alt' if src.get('variant') == 'alt' else ''
    key = E.unseal_secret(src['key_sealed'], key_place(row['id'], version, which)) \
        if src.get('key_sealed') else None
    chain = chain_list(src.get('chain_pem'))
    b = _bundle.CertBundle(row['name'], src['cert_pem'], key, chain)
    b.variant_name = 'alt' if which else 'main'
    if version_row_ is None and is_dual(row):
        b.alt = bundle_of(row, alt_view(row))
    # What the contract (base.Bundle) promises, where the library left it out.
    for k, v in (('name', row['name']), ('names', jload(row.get('names'), [])),
                 ('serial', src.get('serial')), ('fingerprint', src.get('fingerprint')),
                 ('not_before', src.get('not_before')), ('not_after', src.get('not_after')),
                 ('cert_pem', src['cert_pem']), ('key_pem', key), ('chain_pems', chain),
                 ('version', version)):
        if getattr(b, k, None) in (None, '', []):
            try:
                setattr(b, k, v)
            except AttributeError:
                pass
    if not getattr(b, 'fullchain_pem', None):
        try:
            b.fullchain_pem = src['cert_pem'].rstrip('\n') + '\n' + ''.join(chain)
        except AttributeError:
            pass
    return b


# ---------------------------------------------------------------------------
# Deployments
# ---------------------------------------------------------------------------
def _deploy_target(store, row, targets=None):
    """plugin_row of the deployment's target - from `targets` ({name: row}, filled as it goes)
    where a list asks the same targets again and again (hunt w6)."""
    name = row.get('target')
    if targets is None:
        return plugin_row(store, 'target', name)
    if name not in targets:
        targets[name] = plugin_row(store, 'target', name)
    return targets[name]


def deploy_secrets(store, row, targets=None):
    t = _deploy_target(store, row, targets)
    cls = row_class('target', t) if t else None
    return secret_fields(cls, 'deploy_fields')


def deploy_options(store, row):
    return config_open(jload(row.get('options'), {}), 'cert_deploys:%s' % row['id'],
                       deploy_secrets(store, row))


def deploy_public(store, row, full=False, targets=None):
    """`targets`: {name: row} kept for a whole list (_deploy_target) - the same answer."""
    opts, is_set = config_masked(jload(row.get('options'), {}),
                                 deploy_secrets(store, row, targets),
                                 'cert_deploys:%s' % row['id'], full)
    out = {k: v for k, v in row.items() if k != 'options'}
    out['options'] = opts
    out['secret_set'] = is_set
    # Its target switched off (1.0.23): said with the deployment, where the certificate is.
    if targets is None:
        trow = store.db.row('SELECT enabled, kind FROM cert_targets WHERE name = ?',
                            (row.get('target'),))
    else:
        trow = _deploy_target(store, row, targets)
        if trow and trow.get('name') != row.get('target'):
            trow = None                 # found by its id (plugin_row), not by this name
    out['target_off'] = bool(trow) and not int(trow.get('enabled') if trow.get('enabled')
                                               is not None else 1)
    if trow and trow.get('kind') in ('agent', 'agent_windows', 'agent_homeassistant', 'agent_synology'):
        # 1.0.138 (B6): what the service on the agent's server serves - "deployed, but it
        # still serves the old certificate" (agent_guard)
        from acmelib.certs import agent_guard
        out['served'] = agent_guard.served_of_deploy(store, row)
    return out


def backoff(fails):
    """How long to wait after the n-th failure in a row: 5 min, doubled each
    time, at most certs_retry_max_h."""
    cap = max(1, int(E.CONFIG.get('certs_retry_max_h') or 6)) * 3600
    return min(cap, 300 * (2 ** max(0, int(fails or 1) - 1)))


def settings_view():
    """The settings as a module may read them: no secret."""
    return {k: v for k, v in E.CONFIG.items() if k not in E.SECRET_KEYS}
