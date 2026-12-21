# -*- coding: utf-8 -*-
"""
A certificate as a target gets it: CertBundle, the real acmelib.plugins.base.Bundle.

    b = CertBundle(name, cert_pem, key_pem, chain_pems, names=None)
    b.name b.names b.serial b.fingerprint (SHA-256, hex upper) b.not_before b.not_after
    b.cert_pem b.key_pem b.chain_pems b.fullchain_pem
    b.as_format(fmt, password=None, alias=None) -> bytes

The formats (Bundle.FORMATS, and a few more):

    cert-pem cert-der            the certificate
    key-pem                      the key, PKCS#8 PEM (never encrypted - see key-pem-enc)
    key-rsa                      PKCS#1 (BEGIN RSA PRIVATE KEY) - RSA keys only
    key-der                      PKCS#8 DER
    key-pem-enc                  PKCS#8 PEM encrypted (AES-256, PBKDF2) with `password`
    key-traditional              PKCS#1 for RSA, SEC1 for EC
    chain-pem fullchain-pem      the chain; the certificate and the chain
    combined-pem                 the key, then the certificate and the chain (HAProxy, ...)
    p7b / p7b-pem                PKCS#7, certificates only (DER - as Windows writes it - / PEM)
    pfx p12                      PKCS#12, AES-256-CBC, PBKDF2, MAC SHA-256 (OpenSSL 3 default)
    p12-legacy                   PKCS#12, 3DES (PBE-SHA1-3DES) and MAC SHA-1, for old devices
                                 (Windows Server 2016 and older, old Java, appliances)
    jks                          a Java keystore (written in Python), password required

The password of `password`; the alias (friendly name) `alias`, else the
bundle's name.

A dual certificate (the same names with two kinds of key, docs/certificates.md):

    b.alt                        the twin, a CertBundle of its own (None: not dual)
    b.variant(v)                 'main' | 'alt' | 'ec' | 'rsa' | 'ed' -> that one;
                                 '' / None the main one; PkiError when there is none
    b.variants()                 [main, twin] - the twin only when there is one
    b.as_format('fmt@variant')   a format of one of them ('fullchain-pem@rsa')
    b.family                     'ec' | 'rsa' | 'ed' - the kind of its key
"""
from __future__ import annotations

import os
import re

from acmelib.certs import asn1 as A
from acmelib.certs import formats, pki
from acmelib.certs.pki import PkiError
from acmelib.plugins.base import Bundle

EXTRA_FORMATS = ('key-pem-enc', 'key-traditional', 'p7b-pem')
VARIANT_ALIASES = {'ecdsa': 'ec', 'ecc': 'ec', 'ed25519': 'ed', 'twin': 'alt', 'second': 'alt',
                   'first': 'main'}


def key_family(key_type):
    """'ec' | 'rsa' | 'ed' of a key type (ec-256, rsa-2048, ed25519)."""
    kt = str(key_type or '').lower()
    if kt.startswith('ec'):
        return 'ec'
    if kt.startswith('rsa'):
        return 'rsa'
    if kt.startswith('ed'):
        return 'ed'
    return kt

MIME = {'cert-pem': 'application/x-pem-file', 'cert-der': 'application/pkix-cert',
        'key-pem': 'application/x-pem-file', 'key-rsa': 'application/x-pem-file',
        'key-der': 'application/octet-stream', 'key-pem-enc': 'application/x-pem-file',
        'key-traditional': 'application/x-pem-file', 'chain-pem': 'application/x-pem-file',
        'fullchain-pem': 'application/x-pem-file', 'combined-pem': 'application/x-pem-file',
        'p7b': 'application/x-pkcs7-certificates', 'p7b-pem': 'application/x-pkcs7-certificates',
        'pfx': 'application/x-pkcs12', 'p12': 'application/x-pkcs12',
        'p12-legacy': 'application/x-pkcs12', 'jks': 'application/x-java-keystore'}

EXT = {'cert-pem': '.crt', 'cert-der': '.cer', 'key-pem': '.key', 'key-rsa': '.rsa.key',
       'key-der': '.key.der', 'key-pem-enc': '.enc.key', 'key-traditional': '.key',
       'chain-pem': '.chain.pem', 'fullchain-pem': '.fullchain.pem',
       'combined-pem': '.pem', 'p7b': '.p7b', 'p7b-pem': '.p7b', 'pfx': '.pfx',
       'p12': '.p12', 'p12-legacy': '.p12', 'jks': '.jks'}


def p7b_der(cert_pems):
    """A degenerate PKCS#7 SignedData holding only certificates (RFC 2315 / 5652)."""
    certs = b''.join(pki.pem_to_der(pki.cert_pem(c)) for c in cert_pems)
    signed = A.seq(A.integer(1), A.set_of(), A.seq(A.oid('1.2.840.113549.1.7.1')),
                   A.ctx(0, certs), A.set_of())
    return A.seq(A.oid('1.2.840.113549.1.7.2'), A.explicit(0, signed))


# PBKDF2 rounds of the key's and certificates' encryption and of the MAC (1.0.102): openssl's
# default is 2048 (and an 8-byte salt for the MAC). Windows 10 1709 / Server 2019 and later
# and Java 8u301 / 11 and later read AES-256 / SHA-256 PKCS#12 with this count (Java reads up
# to 5,000,000). Each of the three (the key, the certificates, the MAC) under .NET 9's
# X509CertificateLoader limits - 300,000 rounds each, 1,000,000 together: 600,000 each
# (1,800,000) was refused there. A device that cannot: p12-legacy (3DES / SHA-1, its old
# count) as before.
P12_ITER = 250000


def p12_cipher_args(legacy=False, version=None):
    """The ciphers and counts of openssl pkcs12 -export for the openssl program's `version`
    ((major, minor, ...), pki.openssl_version()). 3.0 and later: -iter is the count of the
    key's and certificates' encryption and of the MAC alike (-maciter is a no-op there, not
    given). 1.1.1 has no -iter (1.0.102 gave it, and every PKCS#12 failed there) and its
    -maciter only sets the count back to its 2048 - its own default count then, said in the
    log (1.0.106)."""
    if legacy:
        return ['-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1']
    args = ['-keypbe', 'AES-256-CBC', '-certpbe', 'AES-256-CBC', '-macalg', 'sha256']
    if tuple(version or (0, 0))[:2] >= (3, 0):
        return args + ['-iter', str(P12_ITER)]
    return args


_P12_OLD_SAID = []


def pkcs12(key_pem, cert_pem, chain_pems, password, alias='', legacy=False):
    """PKCS#12 by openssl pkcs12 -export; the password only in the environment. AES-256 and
    a SHA-256 MAC, both P12_ITER rounds (openssl 3.0 and later; 1.1.1 its 2048);
    `legacy` as old devices read it (3DES, SHA-1)."""
    version = pki.openssl_version()
    if not legacy and tuple(version[:2]) < (3, 0) and not _P12_OLD_SAID:
        _P12_OLD_SAID.append(1)
        try:
            from acmelib import engine as E
            E.log('openssl %s has no -iter: a PKCS#12 is made with its own count of 2048 '
                  'rounds, not %d - openssl 3.0 or later makes it stronger' % (
                      '.'.join(str(x) for x in version[:3]), P12_ITER), 'warn')
        except Exception:                               # noqa: BLE001
            pass
    with pki.workdir() as d:
        args = ['pkcs12', '-export', '-inkey', pki.wfile(d, 'k.key', pki.key_plain(key_pem)),
                '-in', pki.wfile(d, 'c.pem', pki.cert_pem(cert_pem)),
                '-passout', 'env:' + pki.PASS_ENV_OUT]
        if chain_pems:
            args += ['-certfile', pki.wfile(d, 'chain.pem',
                                            ''.join(pki.cert_pem(c) for c in chain_pems))]
        if alias:
            args += ['-name', alias]
        args += p12_cipher_args(legacy, version)
        return pki.openssl(args, env={pki.PASS_ENV_OUT: password or ''})


class CertBundle(Bundle):
    FORMATS = Bundle.FORMATS + EXTRA_FORMATS

    def __init__(self, name, cert_pem, key_pem, chain_pems, names=None):
        self.name = str(name or '')
        self.cert_pem = pki.cert_pem(cert_pem)
        self.key_pem = pki.key_plain(key_pem) if key_pem else None
        chain = []
        for c in chain_pems or []:
            chain += pki.certs_in(c) if isinstance(c, str) and c.count('BEGIN') > 1 \
                else [pki.cert_pem(c)]
        self.chain_pems = chain
        self.info = pki.cert_info(self.cert_pem)
        self.names = list(names) if names else list(self.info['names'])
        self.serial = self.info['serial']
        self.fingerprint = self.info['sha256']
        self.not_before = self.info['not_before']
        self.not_after = self.info['not_after']
        self.fullchain_pem = self.cert_pem + ''.join(self.chain_pems)
        self.key_type = self.info['key_type']
        self.alt = None                 # the twin of a dual certificate
        self.variant_name = 'main'

    @property
    def family(self):
        return key_family(self.key_type)

    def variants(self):
        """The main one, and the twin where there is one."""
        return [self] + ([self.alt] if self.alt is not None else [])

    def variant(self, v=None):
        """The main one or the twin: 'main' (or ''), 'alt', or by the kind of key
        ('ec' / 'ecdsa', 'rsa', 'ed' / 'ed25519') - whichever of the two has it."""
        want = VARIANT_ALIASES.get(str(v or '').strip().lower(), str(v or '').strip().lower())
        if want in ('', 'main'):
            return self
        if want == 'alt':
            if self.alt is None:
                raise PkiError('%s is not dual: it has no twin' % (self.name or 'the certificate'),
                               retry=False)
            return self.alt
        for b in self.variants():
            if b.family == want:
                return b
        raise PkiError('%s has no %s certificate (it has %s)' % (
            self.name or 'the certificate', want.upper(),
            ' and '.join(b.key_type for b in self.variants())), retry=False)

    def __repr__(self):
        return '<CertBundle %s %s>' % (self.name, self.serial)

    @property
    def chain_pem(self):
        return ''.join(self.chain_pems)

    # The authorities of its chain by themselves (1.0.169): the root, where the chain ends
    # with it (a public CA leaves it out - the clients have it), and the ones between
    @property
    def root_pem(self):
        last = self.chain_pems[-1] if self.chain_pems else None
        return last if last and pki.cert_info(last).get('self_signed') else None

    @property
    def stored_root_pem(self):
        """1.0.221: the root above a chain that ends without it, from this system's trusted roots
        - only to download by itself; never part of the chain or any other file."""
        try:
            top = self.chain_pems[-1] if self.chain_pems else self.cert_pem
            return pki.issuer_root(top, self.chain_pems) if top else None
        except Exception:                               # noqa: BLE001
            return None

    @property
    def intermediate_pems(self):
        root = self.root_pem
        return [c for c in self.chain_pems if c is not root]

    def _need_key(self, fmt):
        if not self.key_pem:
            raise PkiError('%s needs the private key, and there is none with this certificate'
                           % fmt)
        return self.key_pem

    def default_alias(self):
        a = re.sub(r'[^A-Za-z0-9._-]+', '-', self.name or (self.names[0] if self.names
                                                            else 'acme')).strip('-')
        return a or 'acme'

    def filename(self, fmt):
        base = re.sub(r'[^A-Za-z0-9._-]+', '_', self.name or self.info['cn'] or 'cert')
        return base.strip('_.') + EXT.get(fmt, '.bin')

    def as_format(self, fmt, password=None, alias=None):
        fmt = str(fmt or '').lower()
        if '@' in fmt:
            fmt, _, v = fmt.partition('@')
            return self.variant(v).as_format(fmt, password, alias)
        if fmt == 'cert-pem':
            return self.cert_pem.encode('ascii')
        if fmt == 'cert-der':
            return pki.pem_to_der(self.cert_pem)
        if fmt == 'key-pem':
            return self._need_key(fmt).encode('ascii')
        if fmt == 'key-der':
            return pki.key_der(self._need_key(fmt))
        if fmt == 'key-rsa':
            if not self.key_type.startswith('rsa'):
                raise PkiError('key-rsa (PKCS#1) is only for RSA keys; this one is %s - take '
                               'key-pem' % self.key_type, retry=False)
            return pki.key_traditional(self._need_key(fmt)).encode('ascii')
        if fmt == 'key-traditional':
            return pki.key_traditional(self._need_key(fmt)).encode('ascii')
        if fmt == 'key-pem-enc':
            if not password:
                raise PkiError('an encrypted key needs a password')
            return pki.key_encrypt(self._need_key(fmt), password).encode('ascii')
        # Two shapes more of an encrypted key (1.0.136), not offered as files: what a network
        # device reads when it is given a one-time password (FortiOS's replace in place)
        if fmt == 'key-pem-enc-compat':
            if not password:
                raise PkiError('an encrypted key needs a password')
            return pki.key_encrypt(self._need_key(fmt), password, iterations=2048).encode('ascii')
        if fmt == 'key-traditional-enc':
            if not password:
                raise PkiError('an encrypted key needs a password')
            return pki.key_traditional_encrypt(self._need_key(fmt), password).encode('ascii')
        if fmt in ('root-pem', 'root-der'):
            root = self.root_pem or self.stored_root_pem
            if not root:
                raise PkiError('the chain of %s does not end with its root - its CA gives the '
                               'root apart (a public one is in the clients already)'
                               % (self.name or 'the certificate'), retry=False)
            return root.encode('ascii') if fmt == 'root-pem' else pki.pem_to_der(root)
        if fmt == 'intermediate-pem':
            if not self.intermediate_pems:
                raise PkiError('%s is signed by its root itself: there is no intermediate'
                               % (self.name or 'the certificate'), retry=False)
            return ''.join(self.intermediate_pems).encode('ascii')
        if fmt == 'chain-pem':
            return self.chain_pem.encode('ascii')
        if fmt == 'fullchain-pem':
            return self.fullchain_pem.encode('ascii')
        if fmt == 'combined-pem':
            return (self._need_key(fmt) + self.fullchain_pem).encode('ascii')
        if fmt == 'p7b':
            return p7b_der([self.cert_pem] + self.chain_pems)
        if fmt == 'p7b-pem':
            return pki.der_to_pem(p7b_der([self.cert_pem] + self.chain_pems),
                                  'PKCS7').encode('ascii')
        if fmt in ('pfx', 'p12', 'p12-legacy'):
            return pkcs12(self._need_key(fmt), self.cert_pem, self.chain_pems,
                          password or '', alias or self.default_alias(),
                          legacy=fmt == 'p12-legacy')
        if fmt == 'jks':
            if not password:
                raise PkiError('a Java keystore (jks) needs a password', retry=False)
            return formats.jks_write(self._need_key(fmt), [self.cert_pem] + self.chain_pems,
                                     password, alias or self.default_alias())
        raise PkiError('an unknown format: %s (one of %s)' % (fmt, ' '.join(self.FORMATS)),
                       retry=False)

    def write_files(self, folder, fmts, password=None, alias=None):
        """Every format of `fmts` into `folder` (0600) -> {fmt: path}. For tests and the CLI."""
        out = {}
        for fmt in fmts:
            path = os.path.join(folder, self.filename(fmt))
            pki.wfile(folder, os.path.basename(path), self.as_format(fmt, password, alias))
            out[fmt] = path
        return out
