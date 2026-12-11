# -*- coding: utf-8 -*-
"""OCSP (RFC 6960, 1.0.175): the responder asked about the certificate tested, as a client
asks - an OCSP request (POST, application/ocsp-request) for its serial under its issuer. The
answer's signing certificate is what is "served": the certificate of a Windows Online
Responder (or another responder) that acme renews, compared as every test's. The answer is
judged too: signed by that certificate, the certificate of the CA's (its OCSP Signing usage),
"good", not stale (its next update not passed).

Through an agent: the agent's server asks (allow probe HOST:PORT); over SSH: the connector."""
from __future__ import annotations

import base64
import os
import re
import ssl
import time

from acmelib.plugins.base import Check, PluginError, field
from acmelib.plugins.checks import _http, _tls

STATUS = {1: 'malformedRequest - it did not understand the request',
          2: 'internalError - its own error (the Online Responder: its revocation configuration, '
             'its signing certificate - "Keyset does not exist": read on the key for NETWORK '
             'SERVICE)',
          3: 'tryLater - it cannot answer now',
          5: 'sigRequired - it wants signed requests',
          6: 'unauthorized - it does not answer for this CA (no revocation configuration of it)'}


def fields(port=80, path='/ocsp'):
    keep = ('host', 'expect', 'timeout', 'via')
    base = {f['key']: f for f in _tls.fields(port)}
    return [base['host'],
            field('port', 'Port', 'number', default=port, min=1, max=65535),
            field('path', 'Path', 'text', default=path, placeholder=path,
                  help='Where the service answers - the Online Responder of Windows: /ocsp; '
                       'NDES: /certsrv/mscep/mscep.dll/pkiclient.exe.'),
            field('https', 'Over HTTPS', 'bool', default=False,
                  help='HTTPS only as the way there - its own certificate is not the one '
                       'tested.')] + [base[k] for k in keep if k != 'host']


def pems_now():
    """The certificate tested and its chain (certs/checks.py sets them for the test)."""
    exp = getattr(_tls.CURRENT, 'exp', None) or {}
    return str(exp.get('cert_pem') or ''), str(exp.get('chain_pem') or '')


def parse_response(der):
    """-> (status, [certificate DER...]) of an OCSPResponse."""
    from acmelib.certs import asn1 as A
    try:
        top = A.parse(der)
        status = top[0].content[-1] if top[0].content else 0
        certs = []
        if status == 0 and len(top) > 1:
            basic = A.parse(top[1][0][1].content)
            for part in list(basic)[3:]:
                if part.is_ctx(0):
                    certs = [c.raw for c in part[0]]
        return status, certs
    except (A.Asn1Error, IndexError, ValueError):
        raise PluginError('the answer is not an OCSP response')


def judge_text(text, now=None):
    """The status of the certificate and its next update, from `openssl ocsp -resp_text`."""
    now = now or time.time()
    m = re.search(r'^\S.*?:\s*(good|revoked|unknown)\s*$', text, re.M)
    status = m.group(1) if m else ''
    nxt = re.search(r'Next Update:\s*(.+)$', text, re.M)
    left = None
    if nxt:
        try:
            left = time.mktime(time.strptime(nxt.group(1).strip(), '%b %d %H:%M:%S %Y GMT')) - \
                time.timezone - now
        except ValueError:
            left = None
    return status, left


class OcspCheck(Check):
    kind = 'ocsp'
    title = 'OCSP responder'
    protocol = 'OCSP (HTTP)'
    default_port = 80
    over_http = True
    description = ('An OCSP responder - the Online Responder of Windows, say: asked about the '
                   'certificate tested, its answer\'s signing certificate compared with the one '
                   'acme keeps, the answer checked (signed, the CA\'s, good, not stale).')
    fields = fields(80, '/ocsp')

    def talk(self, host, sni):
        return [{'send': 'POST %s HTTP/1.0 (application/ocsp-request: the certificate tested, '
                         'by its issuer and serial)' % (self.c('path') or '/ocsp')},
                {'wait': 'application/ocsp-response - its signing certificate'}]

    def test(self):
        return ('the responder is asked about the certificate tested - attach the test to the '
                'certificate the responder signs with, then run it there')

    def served(self, host, port, sni, verify=True):
        from acmelib.certs import pki
        cert, chain = pems_now()
        if not cert:
            raise PluginError('attach the test to a certificate: the responder is asked about it')
        issuer = (pki.certs_in(chain) or [''])[0] if chain else ''
        if not issuer:
            raise PluginError('the certificate has no chain kept: its issuer (the CA) is '
                              'needed to ask the responder', retry=False)
        t = float(self.c('timeout', 15) or 15)
        with pki.workdir() as d:
            for fn, pem in (('leaf.pem', cert), ('ca.pem', issuer)):
                with open(os.path.join(d, fn), 'w') as f:
                    f.write(pem.strip() + '\n')
            pki.openssl(['ocsp', '-issuer', os.path.join(d, 'ca.pem'), '-cert',
                         os.path.join(d, 'leaf.pem'), '-no_nonce', '-reqout',
                         os.path.join(d, 'req.der')])
            with open(os.path.join(d, 'req.der'), 'rb') as f:
                req = f.read()
            ans = _http.request(host, port, 'POST', str(self.c('path') or '/ocsp'), req,
                                'application/ocsp-request', bool(self.c('https')), t)
            if ans['status'] != 200:
                raise PluginError('the responder answered HTTP %d%s - the path, or the '
                                  'responder (Online Responder: IIS, its virtual folder /ocsp)'
                                  % (ans['status'], ' (%s)' % ans['ctype'] if ans['ctype']
                                     else ''))
            status, certs = parse_response(ans['body'])
            if status:
                raise PluginError('the responder refused: %s' % STATUS.get(
                    status, 'status %d' % status))
            if not certs:
                raise PluginError('the answer holds no signing certificate - the responder '
                                  'does not send it (it is signed by the CA itself, or the '
                                  'responder leaves it out): nothing to compare')
            with open(os.path.join(d, 'resp.der'), 'wb') as f:
                f.write(ans['body'])
            base = ['ocsp', '-respin', os.path.join(d, 'resp.der'), '-issuer',
                    os.path.join(d, 'ca.pem'), '-cert', os.path.join(d, 'leaf.pem'),
                    '-no_nonce', '-resp_text']
            fault = ''
            try:
                text = pki.openssl(base + ['-CAfile', os.path.join(d, 'ca.pem')])
                text = text.decode('utf-8', 'replace')
            except pki.PkiError as e:
                fault = 'its signature is not good or not of the CA\'s certificate (%s)' % str(e)[:160]
                text = pki.openssl(base + ['-noverify']).decode('utf-8', 'replace')
        status, left = judge_text(text)
        if not fault:
            if status == 'revoked':
                fault = 'it says the certificate asked about is revoked'
            elif status == 'unknown':
                fault = 'it does not know the certificate asked about (its revocation ' \
                        'configuration: the CA, its CRL)'
            elif left is not None and left < 0:
                fault = 'its answer is stale - its next update passed %s ago (the CRL it ' \
                        'reads is old)' % _ago(-left)
        signer = certs[0]
        out = {'chain': [signer] + [c for c in certs[1:]], 'tls': 'OCSP', 'cipher': '',
               'whole_chain': False, 'name_free': True,
               'said': 'OCSP: %s%s' % (status or '?', (', next update in %s' % _ago(left))
                                       if left and left > 0 else '')}
        if fault:
            out['fault'] = fault
        return out


def _ago(s):
    s = int(abs(s or 0))
    if s >= 86400:
        return '%d d' % (s // 86400)
    if s >= 3600:
        return '%d h' % (s // 3600)
    return '%d min' % max(1, s // 60)


# the module's own names kept for tests
__all__ = ['OcspCheck', 'parse_response', 'judge_text', 'fields', 'pems_now', 'base64', 'ssl']
