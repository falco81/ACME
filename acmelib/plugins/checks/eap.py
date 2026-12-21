# -*- coding: utf-8 -*-
"""1.0.215: EAP (802.1X) - the certificate a RADIUS server hands a Wi-Fi or wired client inside
PEAP, EAP-TTLS or EAP-TLS. The test is a RADIUS client (UDP, RFC 2865/3579): Access-Requests with
EAP-Message and Message-Authenticator, signed with the client's shared secret; the server's TLS
handshake carried in EAP-TLS-like fragments (RFC 5216: the L, M and S flags) and read as it comes.
No user and no password: the certificate is sent before any inner authentication, so the test
stops there (an Access-Reject after it is fine)."""
from __future__ import annotations

import hashlib
import hmac
import os
import socket
import ssl
import struct

from acmelib.plugins.base import PluginError, field
from acmelib.plugins.checks import _tls
from acmelib.plugins.checks.implicit import _tls12_chain
from acmelib.plugins.checks.tls import TlsCheck

METHODS = {'peap': 25, 'ttls': 21, 'tls': 13}
METHOD_WORDS = {25: 'PEAP', 21: 'EAP-TTLS', 13: 'EAP-TLS', 4: 'EAP-MD5', 6: 'EAP-GTC',
                26: 'EAP-MSCHAPv2', 43: 'EAP-FAST', 52: 'EAP-PWD'}
FRAG = 1000                                   # TLS bytes in one EAP packet of ours
MOST = 512 * 1024


class _Rejected(PluginError):
    """An Access-Reject in the middle of the handshake."""


def _attr(t, v):
    return bytes((t, len(v) + 2)) + v


class _Radius(object):
    """One RADIUS client conversation over UDP: each request signed (Message-Authenticator),
    each answer's Response Authenticator checked with the secret."""

    def __init__(self, host, port, secret, timeout, ident):
        self.secret, self.timeout, self.ident = secret, float(timeout), ident
        fam = str(_tls.opt('family', '') or '')
        want = socket.AF_INET if fam == '4' else socket.AF_INET6 if fam == '6' else 0
        try:
            infos = socket.getaddrinfo(host, int(port), want, socket.SOCK_DGRAM)
        except socket.gaierror as e:
            raise PluginError('%s: %s' % (host, e))
        if not infos:
            raise PluginError('%s has no address' % host)
        af, st, pr, _cn, sa = infos[0]
        self.sock = socket.socket(af, st, pr)
        src = str(_tls.opt('source', '') or '').strip()
        if src:
            self.sock.bind((src, 0))
        self.sock.connect(sa)
        self.where = '%s:%s' % (host, port)
        self.pid = os.urandom(1)[0]
        self.state = None

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def ask(self, eap):
        """An Access-Request carrying `eap` -> (code, eap of the answer)."""
        self.pid = (self.pid + 1) % 256
        auth = os.urandom(16)
        attrs = _attr(1, self.ident) + _attr(32, b'acme-check') + \
            _attr(61, struct.pack('>I', 19)) + _attr(31, b'02-00-00-00-00-01') + \
            _attr(12, struct.pack('>I', 1400))
        for i in range(0, len(eap), 253):
            attrs += _attr(79, eap[i:i + 253])
        if self.state is not None:
            attrs += _attr(24, self.state)
        attrs += _attr(80, b'\0' * 16)
        head = struct.pack('>BBH', 1, self.pid, 20 + len(attrs))
        pkt = head + auth + attrs
        mac = hmac.new(self.secret, pkt, hashlib.md5).digest()
        pkt = pkt[:-16] + mac
        if len(pkt) > 4096:
            raise PluginError('a RADIUS packet of more than 4096 bytes')
        tries = 3
        for n in range(tries):
            self.sock.settimeout(self.timeout / tries)
            try:
                self.sock.send(pkt)
            except OSError as e:
                raise PluginError('%s: %s' % (self.where, e))
            while True:
                try:
                    got = self.sock.recv(65535)
                except socket.timeout:
                    got = None
                    break
                except OSError as e:          # ICMP port unreachable: nothing listens
                    raise PluginError('%s does not answer RADIUS: %s' % (self.where, e))
                if len(got) >= 20 and got[1] == self.pid:
                    break
            if got:
                break
        else:
            raise PluginError('%s gave no RADIUS answer - this machine is not a client of the '
                              'server (clients.conf), the shared secret is not the client\'s '
                              '(a request signed with another one is dropped without a word), '
                              'or a firewall stands between' % self.where)
        code, _pid, ln = struct.unpack('>BBH', got[:4])
        if ln < 20 or ln > len(got):
            raise PluginError('a broken RADIUS answer')
        got = got[:ln]
        want = hashlib.md5(got[:4] + auth + got[20:] + self.secret).digest()
        if not hmac.compare_digest(want, got[4:20]):
            raise PluginError('the RADIUS answer is not signed with this shared secret',
                              retry=False)
        eap_back, state, i = b'', None, 20
        while i + 2 <= len(got):
            t, n = got[i], got[i + 1]
            if n < 2 or i + n > len(got):
                break
            v = got[i + 2:i + n]
            if t == 79:
                eap_back += v
            elif t == 24:
                state = v
            i += n
        self.state = state
        return code, eap_back


class EapCheck(TlsCheck):
    """The certificate of a RADIUS server's EAP (802.1X: Wi-Fi with WPA-Enterprise, wired
    802.1X) - read as a client gets it, through PEAP, EAP-TTLS or EAP-TLS."""
    kind = 'eap'
    title = 'EAP over RADIUS (802.1X)'
    protocol = 'EAP'
    default_port = 1812
    description = ('A RADIUS server\'s EAP certificate - the one Wi-Fi (WPA-Enterprise) and '
                   'wired 802.1X clients get in PEAP, EAP-TTLS or EAP-TLS: FreeRADIUS, Windows '
                   'NPS, ISE, ClearPass. acme asks as a RADIUS client with the shared secret '
                   'of clients.conf - no user, no password.')
    fields = _tls.fields(1812, [
        field('radius_secret', 'Shared secret', 'secret', required=True,
              help='The secret of the RADIUS client this machine is to the server (FreeRADIUS: '
                   'its client in clients.conf; NPS: a RADIUS client). Kept sealed.'),
        field('eap_method', 'EAP method', 'select', default='peap',
              options=[['peap', 'PEAP'], ['ttls', 'EAP-TTLS'], ['tls', 'EAP-TLS']],
              help='The method asked for; the server\'s certificate is the same in each '
                   '(FreeRADIUS: tls-common) unless it is set otherwise.'),
        field('identity', 'Outer identity', 'text', default='anonymous',
              help='The User-Name of the requests - no such user is needed, the test ends '
                   'before any password. A realm (anonymous@example.cz) when the server sends '
                   'EAP of a realm elsewhere.'),
    ])

    def served(self, host, port, sni, verify=True):
        if getattr(_tls.RELAY, 'fn', None) is not None:
            raise PluginError('an EAP test speaks RADIUS over UDP - a connector (SSH) carries '
                              'TCP only', retry=False)
        if not host:
            raise PluginError('no address to ask - set it in the test, or the target has none',
                              retry=False)
        secret = str(self.c('radius_secret') or '').encode('utf-8')
        if not secret:
            raise PluginError('the shared secret is not set', retry=False)
        method = METHODS.get(str(self.c('eap_method') or 'peap'), 25)
        ident = (str(self.c('identity') or '').strip() or 'anonymous').encode('utf-8')[:200]
        t = float(self.c('timeout', 15) or 15)
        r = _Radius(host, port, secret, t, ident)
        try:
            return self._talk(r, method, ident, sni, verify)
        finally:
            r.close()

    def _talk(self, r, method, ident, sni, verify):
        mname = METHOD_WORDS[method]
        code, eap = r.ask(struct.pack('>BBHB', 2, 0, 5 + len(ident), 1) + ident)
        eid, typ, data = self._req(code, eap, None)
        if typ != method:
            # the server proposes another method first: refused, ours asked for (a Nak)
            code, eap = r.ask(struct.pack('>BBHBB', 2, eid, 6, 3, method))
            eid, typ, data = self._req(code, eap, mname)
            if typ != method:
                raise PluginError('the server does not do %s here (it wants %s)' % (
                    mname, METHOD_WORDS.get(typ, 'EAP type %d' % typ)))
        if not data or not data[0] & 0x20:
            raise PluginError('the server did not start %s' % mname)
        ver = 0                                          # PEAPv0 / TTLSv0: the usual ones
        ctx = _tls.context(_tls.server_name(sni), verify)
        inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = ctx.wrap_bio(inb, outb, server_hostname=_tls.server_name(sni) or None)
        raw = b''
        try:
            while True:
                try:
                    obj.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    pass
                code, eid, got = self._send_tls(r, eid, method, ver, outb.read())
                if code == 2:                             # an Access-Accept: done before
                    break
                raw += got
                if len(raw) > MOST:
                    raise PluginError('the server sent too much in the handshake')
                inb.write(got)
            out = _tls.result(obj)
        except ssl.SSLCertVerificationError:
            raise
        except (ssl.SSLError, PluginError) as e:
            chain = _tls12_chain(raw)
            if not chain:
                raise e if isinstance(e, PluginError) else PluginError(
                    'the TLS handshake in %s failed: %s' % (mname, getattr(e, 'reason', None) or e))
            out = {'chain': chain, 'tls': 'TLSv1.2', 'cipher': '', 'whole_chain': True, 'alpn': '',
                   'said': ('the server refused the test after sending its certificate (%s '
                            'wants a client certificate, or the client is not allowed it) - '
                            'its certificate was read before that' % mname)
                   if isinstance(e, _Rejected) else
                   'the server ended the %s handshake (%s) - its certificate was read before '
                   'that' % (mname, e)}
        if not out.get('chain'):
            raise PluginError('the server sent no certificate')
        out.setdefault('said', '')
        out['said'] = (('%s; ' % out['said']) if out['said'] else '') + 'EAP method: ' + mname
        return out

    @staticmethod
    def _req(code, eap, mname):
        """An Access-Challenge's EAP-Request -> (id, type, data)."""
        if code == 3:
            raise _Rejected('the server refused (Access-Reject) before sending its '
                              'certificate%s' % (' - %s is not allowed for this client or '
                                                 'realm' % mname if mname else ''))
        if code != 11 or len(eap) < 5 or eap[0] != 1:
            raise PluginError('the server did not ask for EAP (RADIUS code %d)' % code)
        ln = struct.unpack('>H', eap[2:4])[0]
        return eap[1], eap[4], eap[5:ln]

    def _send_tls(self, r, eid, method, ver, data):
        """Our TLS bytes sent (in fragments, each acknowledged), the server's next TLS bytes
        gathered from its fragments (each acknowledged) -> (RADIUS code, EAP id, bytes)."""
        flags_v = ver if method != 13 else 0
        chunks = [data[i:i + FRAG] for i in range(0, len(data), FRAG)] or [b'']
        for n, ch in enumerate(chunks):
            fl = flags_v
            extra = b''
            if len(chunks) > 1 and n == 0:
                fl |= 0x80
                extra = struct.pack('>I', len(data))
            if n < len(chunks) - 1:
                fl |= 0x40
            body = bytes((method, fl)) + extra + ch
            code, eap = r.ask(struct.pack('>BBH', 2, eid, 4 + len(body)) + body)
            if code == 2:
                return 2, eid, b''
            eid, typ, d = self._req(code, eap, METHOD_WORDS[method])
            if n < len(chunks) - 1 and (typ != method or d[1:]):
                raise PluginError('the server did not take our fragments')
        got = b''
        while True:
            if typ != method or not d:
                raise PluginError('the server left %s' % METHOD_WORDS[method])
            fl = d[0]
            body = d[5:] if fl & 0x80 else d[1:]
            got += body
            if len(got) > MOST:
                raise PluginError('the server sent too much in the handshake')
            if not fl & 0x40:
                return 11, eid, got
            ack = bytes((method, flags_v))
            code, eap = r.ask(struct.pack('>BBH', 2, eid, 4 + len(ack)) + ack)
            eid, typ, d = self._req(code, eap, METHOD_WORDS[method])
