# -*- coding: utf-8 -*-
"""
A private key and its CSR, made here and handed over (1.0.170) - for a CA acme does not talk to:

    POST /api/certs/csrgen    (the administration, anybody signed in)
    POST /api/portal/csrgen   (the enrolment pages, anybody signed in there)
        {names: [...], sans: [...], key_type, subject: {C, ST, L, O, OU, emailAddress},
         cn?, eku: [...], key_password?}
        -> {key_pem, key_encrypted, csr_pem, csr: what it says, filename}

Nothing is kept: the key goes to the person and is forgotten here - not in the database, not
in the log, not in an event (only that one was made, by whom, for which names).

And Show a certificate on the enrolment pages (1.0.170) - the viewer of the administration
(web/assets/certview.js) through the portal's routes, as acmelib/certs/api_certview.py:

    POST /api/portal/inspect          a file or a text read and described
    POST /api/portal/inspect_online   what a server serves, or a file at an address
    POST /api/portal/tlsscan          a server's TLS
    POST /api/portal/domaininfo       a domain's records
Settings: portal_cert_view (the viewer at all), portal_cert_view_online (the three that make
this server connect where the person says).
"""
from __future__ import annotations

import threading

from acmelib import engine as E
from acmelib.certs import api as A
from acmelib.certs import store as S

BUSY = threading.BoundedSemaphore(2)
EKUS = ('serverAuth', 'clientAuth', 'emailProtection', 'codeSigning', 'timeStamping',
        'OCSPSigning', 'ipsecIKE')
SUBJECT_KEYS = ('C', 'ST', 'L', 'O', 'OU', 'emailAddress')
KEY_PASSWORD_MIN = 8


def make(b, by):
    """The body asked for -> the key and its CSR (nothing kept)."""
    pki = S.pki()
    names = S.clean_names(b.get('names') or [])
    sans = S.clean_sans(b.get('sans') or [])
    cn = str(b.get('cn') or '').strip()
    if len(cn) > 64:
        raise ValueError('the common name (CN) is 64 characters at most')
    if not names and not sans and not cn:
        raise ValueError('a name at least: a DNS name, an address, an e-mail or a common name')
    kt = str(b.get('key_type') or 'rsa-2048')
    if kt not in pki.KEY_TYPES:
        raise ValueError('the key is one of %s' % ', '.join(pki.KEY_TYPES))
    subj = b.get('subject') or {}
    if not isinstance(subj, dict):
        raise ValueError('the subject is {C, ST, L, O, OU, emailAddress}')
    subject = []
    for k in SUBJECT_KEYS:
        v = subj.get(k)
        if v in (None, ''):
            continue
        v = str(v).strip()
        if k == 'C' and (len(v) != 2 or not v.isalpha()):
            raise ValueError('the country (C) is two letters, CZ for one')
        if len(v) > 128 or any(ch in v for ch in '\r\n\x00'):
            raise ValueError('%s is one line of 128 characters at most' % k)
        subject.append((k, v.upper() if k == 'C' else v))
    if cn:
        subject.append(('CN', cn))
    eku = b.get('eku') or []
    if not isinstance(eku, list) or any(e not in EKUS for e in eku):
        raise ValueError('what it is for is some of %s' % ', '.join(EKUS))
    pw = str(b.get('key_password') or '')
    if pw and len(pw) < KEY_PASSWORD_MIN:
        raise ValueError('the password of the key is %d characters at least' % KEY_PASSWORD_MIN)
    if not BUSY.acquire(timeout=30):
        raise E.ApiError(503, 'keys are being made already: try again in a moment')
    try:
        key = pki.make_key(kt)
        csr_pem, _der = pki.make_csr(key, names + sans, subject or None, eku=eku or None)
    except pki.PkiError as e:
        raise ValueError(str(e))
    finally:
        BUSY.release()
    out_key = pki.key_encrypt(key, pw) if pw else key
    info = pki.csr_info(csr_pem, strict=False)
    first = (names or [cn or 'request'])[0].replace('*', 'wildcard')
    E.log('a key (%s) and its CSR made for %s by %s - handed over, not kept'
          % (kt, ', '.join((names + sans)[:5]) or cn, by))
    return {'key_pem': out_key, 'key_encrypted': bool(pw), 'csr_pem': csr_pem,
            'csr': {k: info.get(k) for k in ('subject_dn', 'cn', 'names', 'san', 'key_type',
                                             'key_bits', 'eku', 'sha256')},
            'filename': ''.join(c if c.isalnum() or c in '.-_' else '_' for c in first)[:80]}


@A.api('POST', '/api/certs/csrgen', 'readonly')
def _csrgen(h, s):
    return make(h.body(), A.who(s))


@E.route('POST', '/api/portal/csrgen')
def _portal_csrgen(h):
    s = need_tools(h)
    return make(h.body(), 'portal:%s' % s['name'])


# ---- Show a certificate on the enrolment pages ---------------------------------------------
def need_tools(h):
    """The Tools of the pages (1.0.170): a person with tools.use on a team of theirs (a role
    gives it), or who sees everything -> their session; else 403."""
    from acmelib.certs import portal_teams as PT
    me = PT.Me(h)
    if not me.all and not me.reach('tools.use'):
        raise E.ApiError(403, 'the tools are not yours to use: a role with "use the tools" on '
                              'a team gives them')
    return me.s


def _viewer(h, online):
    s = need_tools(h)
    if not E.CONFIG.get('portal_cert_view', 1):
        raise E.ApiError(403, 'Show a certificate is not offered on these pages')
    if online and not E.CONFIG.get('portal_cert_view_online', 1):
        raise E.ApiError(403, 'looking at servers and addresses is not offered on these pages')
    return {'name': 'portal:%s' % s['name']}


def _run(fn, h, s):
    from acmelib.plugins import base
    try:
        return fn(h, s)
    except LookupError as e:
        raise E.ApiError(404, str(e).strip('\'"'))
    except base.PluginError as e:
        raise E.ApiError(400, str(e), detail=e.detail or '')


def _portal_route(path, name, online):
    def run(h):
        from acmelib.certs import api_certview as CV
        s = _viewer(h, online)
        return _run(getattr(CV, name), h, s)
    run.__name__ = '_portal' + name
    E.route('POST', path)(run)


_portal_route('/api/portal/inspect', '_inspect', False)
_portal_route('/api/portal/inspect_online', '_inspect_online', True)
_portal_route('/api/portal/tlsscan', '_tlsscan', True)
_portal_route('/api/portal/domaininfo', '_domaininfo', True)
