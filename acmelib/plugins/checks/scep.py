# -*- coding: utf-8 -*-
"""SCEP (RFC 8894, 1.0.175): GetCACert asked as a device asks - the certificates the service
hands out: its CA and its RA certificates (NDES: Exchange Enrollment Agent and CEP Encryption).
The RA certificate acme keeps is looked for among them and compared as every test's; GetCACaps
said beside it.

Through an agent: the agent's server asks (allow probe HOST:PORT); over SSH: the connector."""
from __future__ import annotations

from acmelib.plugins.base import Check, PluginError
from acmelib.plugins.checks import _http, _tls
from acmelib.plugins.checks.ocsp import fields

NDES_PATH = '/certsrv/mscep/mscep.dll/pkiclient.exe'


def certs_of(body):
    """The certificates of a GetCACert answer (PKCS#7, or one DER certificate) -> [PEM]."""
    from acmelib.certs import formats, pki
    try:
        got = formats.read_any(bytes(body or b''), 'cacert.p7b')
    except pki.PkiError as e:
        raise PluginError('the answer to GetCACert is not certificates: %s' % e)
    out = []
    for c in got.get('certs') or []:
        if c not in out:
            out.append(c)
    return out


def pick(pems, exp):
    """The certificate of `pems` acme keeps (the current one, else an old one), else the first
    RA certificate (one that is not a CA) - put first; the rest after it."""
    from acmelib.certs import pki
    infos = [(p, pki.cert_info(p)) for p in pems]
    cur = {str(k).upper() for k in (exp or {}).get('current') or {}}
    old = {str(k).upper() for k in (exp or {}).get('old') or {}}
    first = next((p for p, i in infos if i['sha256'].upper() in cur), None) or \
        next((p for p, i in infos if i['sha256'].upper() in old), None) or \
        next((p for p, i in infos if not i.get('is_ca')), None) or (pems[0] if pems else None)
    return [first] + [p for p in pems if p != first] if first else []


class ScepCheck(Check):
    kind = 'scep'
    title = 'SCEP (NDES)'
    protocol = 'SCEP (HTTP)'
    default_port = 80
    over_http = True
    description = ('A SCEP service - NDES of Windows, say: GetCACert asked as a device asks, its '
                   'RA certificate (Exchange Enrollment Agent, CEP Encryption) compared with '
                   'the one acme keeps.')
    fields = fields(80, NDES_PATH)

    def talk(self, host, sni):
        return [{'send': 'GET %s?operation=GetCACert&message=CA HTTP/1.0'
                         % (self.c('path') or NDES_PATH)},
                {'wait': 'application/x-x509-ca-ra-cert - the CA and its RA certificates'}]

    def test(self):
        from acmelib.certs import pki
        got = self.served(str(self.c('host') or '').strip(), int(self.c('port') or 80), '')
        names = [pki.cert_info(p).get('cn') or '?' for p in got['pems']]
        return 'GetCACert: %d certificate%s (%s)%s' % (
            len(names), '' if len(names) == 1 else 's', ', '.join(names),
            ('; GetCACaps: %s' % got['caps']) if got.get('caps') else '')

    def served(self, host, port, sni, verify=True):
        import ssl as _ssl
        if not host:
            raise PluginError('nothing to connect to yet: "Connect to" is empty')
        t = float(self.c('timeout', 15) or 15)
        path = str(self.c('path') or NDES_PATH)
        https = bool(self.c('https'))
        ans = _http.request(host, port, 'GET', path + '?operation=GetCACert&message=CA', b'',
                            '', https, t)
        if ans['status'] != 200:
            raise PluginError('GetCACert was answered HTTP %d - %s' % (
                ans['status'], 'the path, or NDES: its application pool, its rights (an '
                'anonymous GetCACert is allowed by default)' if ans['status'] in (401, 403, 404,
                                                                                    500)
                else 'not what SCEP answers'))
        pems = certs_of(ans['body'])
        if not pems:
            raise PluginError('GetCACert gave no certificate')
        caps = ''
        try:
            c = _http.request(host, port, 'GET', path + '?operation=GetCACaps&message=CA', b'',
                              '', https, t)
            if c['status'] == 200:
                caps = ', '.join(x.strip() for x in c['body'].decode('ascii', 'replace')
                                 .splitlines() if x.strip())[:200]
        except PluginError:
            pass
        exp = getattr(_tls.CURRENT, 'exp', None) or {}
        ordered = pick(pems, exp)
        ras = []
        from acmelib.certs import pki
        for p in pems:
            i = pki.cert_info(p)
            if not i.get('is_ca'):
                ras.append(i.get('cn') or '?')
        out = {'chain': [_ssl.PEM_cert_to_DER_cert(p) for p in ordered], 'tls': 'SCEP',
               'cipher': '', 'whole_chain': False, 'name_free': True, 'pems': pems,
               'caps': caps,
               'said': 'GetCACert: %d certificate%s, RA: %s%s' % (
                   len(pems), '' if len(pems) == 1 else 's', ', '.join(ras) or 'none',
                   ('; GetCACaps: %s' % caps) if caps else '')}
        if not ras:
            out['fault'] = 'it hands out no RA certificate - NDES without its Exchange ' \
                           'Enrollment Agent and CEP Encryption certificates'
        return out
