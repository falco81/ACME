# -*- coding: utf-8 -*-
"""
The converter (1.0.170): a certificate, a chain, a key or a keystore in any format acme reads
(formats.read_any: PEM, DER, PKCS#7/P7B, PKCS#12/PFX, JKS, JCEKS, ZIP, encrypted keys) turned
into any format acme writes (bundle.CertBundle) - nothing kept, nothing contacted.

    POST /api/certs/convert    (the administration, anybody signed in)
    POST /api/portal/convert   (the enrolment pages, anybody signed in there; portal_cert_view)
        {data_b64 + filename | text, password?}            -> what it holds, the formats it gives
        {..., to: format, out_password?, alias?}           -> {filename, mime, data_b64, ...}

A private key read from the file goes back only in the file asked for, to the person who sent
it - never kept, never logged.
"""
from __future__ import annotations

import base64
import binascii
import re
import threading

from acmelib import engine as E
from acmelib.certs import api as A
from acmelib.certs import bundle as B
from acmelib.certs import formats as F
from acmelib.certs import pki

BUSY = threading.BoundedSemaphore(3)
MOST = 6 * 1024 * 1024
# what each format is, in the order the page shows them: (format, group, needs)
#   needs: '' nothing more, 'key' the private key, 'pw' a password too, 'chain', 'root',
#   'inter', 'rsa' an RSA key, 'pwopt' the key and a password if one is given (1.0.171: a
#   PKCS#12 without a password, as Windows and openssl take it)
OUT = (
    ('fullchain-pem', 'cert', ''), ('cert-pem', 'cert', ''), ('cert-der', 'cert', ''),
    ('chain-pem', 'cert', 'chain'), ('p7b', 'cert', ''), ('p7b-pem', 'cert', ''),
    ('root-pem', 'ca', 'root'), ('root-der', 'ca', 'root'), ('intermediate-pem', 'ca', 'inter'),
    ('pfx', 'box', 'pwopt'), ('p12', 'box', 'pwopt'), ('p12-legacy', 'box', 'pwopt'),
    ('jks', 'box', 'pw'),
    ('combined-pem', 'box', 'key'),
    ('key-pem', 'key', 'key'), ('key-pem-enc', 'key', 'pw'), ('key-traditional', 'key', 'key'),
    ('key-rsa', 'key', 'rsa'), ('key-der', 'key', 'key'),
    ('csr-pem', 'csr', 'csr'), ('csr-der', 'csr', 'csr'),
)
FILES = dict(A.FORMAT_FILES)
FILES.update({'p7b-pem': ('.p7b.pem', 'application/x-pem-file'),
              'key-pem-enc': ('.enc.key', 'application/x-pem-file'),
              'key-traditional': ('.traditional.key', 'application/x-pem-file'),
              'csr-pem': ('.csr', 'application/pkcs10'),
              'csr-der': ('.csr.der', 'application/pkcs10')})


def _many(b):
    """files: [{data_b64, filename}] - several files read as one, or None."""
    fs = b.get('files')
    if not fs:
        return None
    if not isinstance(fs, list) or len(fs) > 12:
        raise ValueError('files is a list of 12 files at most')
    out, total = [], 0
    for one in fs:
        if not isinstance(one, dict):
            raise ValueError('files is a list of {data_b64, filename}')
        data = _data({'data_b64': one.get('data_b64') or '', 'text': 'x'}) if one.get('data_b64') \
            else b''
        total += len(data)
        if total > MOST:
            raise E.ApiError(413, 'files of %d MB at most together are converted'
                             % (MOST // 1024 // 1024))
        out.append((data, A._text(one, 'filename', 300)))
    return out


def _data(b):
    raw = b.get('data_b64')
    if raw:
        if not isinstance(raw, str) or re.search(r'[^A-Za-z0-9+/=_\-\s]', raw):
            raise ValueError('data_b64 is not base64')
        try:
            data = base64.b64decode(raw.strip(), validate=False)
        except (binascii.Error, ValueError):
            raise ValueError('data_b64 is not base64')
    else:
        data = A._text(b, 'text', MOST).encode('utf-8')
    if not data.strip():
        raise ValueError('nothing was given: drop a file or paste its text')
    if len(data) > MOST:
        raise E.ApiError(413, 'a file of %d MB at most is converted' % (MOST // 1024 // 1024))
    return data


def _offer(got):
    """The formats this file gives -> [{format, group, ok, why}]."""
    key = got.get('key') or (got['keys'][0] if got.get('keys') and not got.get('leaf') else None)
    leaf = got.get('leaf')
    chain = got.get('chain') or []
    root = chain and pki.cert_info(chain[-1]).get('self_signed')
    inter = [c for c in chain if not (root and c is chain[-1])]
    kt = (pki.key_info(key)['key_type'] if key else '') or ''
    out = []
    for fmt, group, need in OUT:
        why = ''
        if group in ('cert', 'ca', 'box') and not leaf:
            why = 'there is no certificate in it'
        elif need in ('key', 'pw', 'pwopt') and group in ('box', 'key') and not key:
            why = 'there is no private key in it' if not got.get('needs_password') else \
                'its private key is locked: give its password'
        elif need == 'rsa' and not (key and kt.startswith('rsa')):
            why = 'only for an RSA key' if key else 'there is no private key in it'
        elif need == 'chain' and not chain:
            why = 'there is no chain in it'
        elif need == 'root' and not root:
            why = 'its chain does not end with a root'
        elif need == 'inter' and not inter:
            why = 'there is no intermediate in it'
        elif need == 'csr' and not got.get('csrs'):
            why = 'there is no request (CSR) in it'
        if group == 'key' and not leaf and key and need != 'rsa':
            why = ''
        out.append({'format': fmt, 'group': group, 'ok': not why, 'why': why,
                    'password': need == 'pw', 'password_optional': need == 'pwopt', 'ext': FILES.get(fmt, ('.bin',))[0]})
    return out


def _issuer_words(info):
    """The issuer as words: its common name, else its name parts - never an object."""
    iss = info.get('issuer_cn') or info.get('issuer') or ''
    if isinstance(iss, dict):
        iss = iss.get('CN') or iss.get('commonName') or ', '.join(
            '%s=%s' % (k, v) for k, v in iss.items() if v)
    elif isinstance(iss, (list, tuple)):
        iss = ', '.join(str(x) for x in iss)
    return str(iss or '')[:300]


def convert(b):
    many = _many(b)
    data = None if many else _data(b)
    fn = (many[0][1] if len(many) == 1 else '') if many else A._text(b, 'filename', 300)
    if not BUSY.acquire(timeout=30):
        raise E.ApiError(503, 'too many files are being converted at once: try again')
    try:
        try:
            got = F.read_many(many, A._text(b, 'password', 1000)) if many else \
                F.read_any(data, fn, A._text(b, 'password', 1000))
        except pki.PkiError as e:
            raise ValueError(str(e))
        leaf, key = got.get('leaf'), got.get('key')
        if not leaf and got.get('keys'):
            key = got['keys'][0]
        info = got.get('info') or {}
        said = {'format': got.get('format'), 'needs_password': bool(got.get('needs_password')),
                'notes': [str(n.get('text') or n.get('words') or n) if isinstance(n, dict) else str(n)
                          for n in (got.get('notes') or [])][:20], 'certs': len(got.get('certs') or []),
                'chain': len(got.get('chain') or []), 'key': bool(key),
                'key_type': pki.key_info(key)['key_type'] if key else '',
                'csrs': len(got.get('csrs') or []), 'aliases': got.get('aliases') or [],
                'cn': info.get('cn') or '', 'names': info.get('names') or [],
                'issuer': _issuer_words(info),
                'not_after': info.get('not_after'), 'offer': _offer(got),
                'files': len(many) if many else 1}
        to = str(b.get('to') or '')
        if not to:
            return said
        hit = [o for o in said['offer'] if o['format'] == to]
        if not hit:
            raise ValueError('the format is one of %s' % ', '.join(o[0] for o in OUT))
        if not hit[0]['ok']:
            raise ValueError('%s: %s' % (to, hit[0]['why']))
        pw = str(b.get('out_password') or '')
        if (hit[0]['password'] or (hit[0].get('password_optional') and pw)) and \
                len(pw) < (6 if to == 'jks' else 4):
            raise ValueError('%s needs a password for the file (%d characters at least)'
                             % (to, 6 if to == 'jks' else 4))
        name = re.sub(r'[^A-Za-z0-9._-]+', '_', info.get('cn') or re.sub(r'\.[^.]*$', '', fn)
                      or 'converted').strip('_.') or 'converted'
        if to in ('csr-pem', 'csr-der'):
            csr = got['csrs'][0]
            out = csr.encode('ascii') if to == 'csr-pem' else pki.pem_to_der(csr)
        elif not leaf:
            bun = None
            if to == 'key-pem':
                out = key.encode('ascii')
            elif to == 'key-der':
                out = pki.key_der(key)
            elif to in ('key-traditional', 'key-rsa'):
                out = pki.key_traditional(key).encode('ascii')
            else:
                out = pki.key_encrypt(key, pw).encode('ascii')
        else:
            bun = B.CertBundle(name, leaf, key, got.get('chain') or [])
            out = bun.as_format(to, pw or None, A._text(b, 'alias', 100) or None)
        ext, mime = FILES.get(to, ('.bin', 'application/octet-stream'))
        said.update({'filename': name + ext, 'mime': mime,
                     'data_b64': base64.b64encode(out).decode('ascii'), 'to': to,
                     'size': len(out)})
        return said
    except pki.PkiError as e:
        raise ValueError(str(e))
    finally:
        BUSY.release()


@A.api('POST', '/api/certs/convert', 'readonly')
def _convert(h, s):
    return convert(h.body())


@E.route('POST', '/api/portal/convert')
def _portal_convert(h):
    from acmelib.certs import api_csrgen as G
    G._viewer(h, False)
    return convert(h.body())
