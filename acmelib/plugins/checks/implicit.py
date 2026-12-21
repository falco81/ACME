# -*- coding: utf-8 -*-
"""Services that are TLS at once on a port of their own: MQTT over TLS, SIP over TLS,
DNS over TLS. (SMTPS, IMAPS, POP3S, FTPS and LDAPS are beside their plain ones.)"""
from __future__ import annotations

from acmelib.plugins.checks import _tls
from acmelib.plugins.checks.tls import TlsCheck


class MqttsCheck(TlsCheck):
    kind = 'mqtts'
    title = 'MQTT over TLS'
    protocol = 'MQTT over TLS'
    default_port = 8883
    description = ('A message broker (MQTT - Mosquitto, EMQX, HiveMQ...) over TLS on port '
                   '8883 - the certificate a device or client would get.')
    fields = _tls.fields(8883)


class SipsCheck(TlsCheck):
    kind = 'sips'
    title = 'SIP over TLS'
    protocol = 'SIP over TLS'
    default_port = 5061
    description = ('A telephone exchange or SIP proxy over TLS on port 5061 - the '
                   'certificate a phone or another exchange would get.')
    fields = _tls.fields(5061)


class DotCheck(TlsCheck):
    kind = 'dot'
    title = 'DNS over TLS'
    protocol = 'DNS over TLS'
    default_port = 853
    description = ('A DNS resolver over TLS on port 853 (RFC 7858) - the certificate a '
                   'system resolver or a phone would get.')
    fields = _tls.fields(853)


def _tls12_chain(raw):
    """The server's certificates read from the bytes of a TLS 1.2 handshake as they came (its
    Certificate message is in clear before TLS 1.3) - [] when not there."""
    stream, i = b'', 0
    while i + 5 <= len(raw):
        ctype, ln = raw[i], int.from_bytes(raw[i + 3:i + 5], 'big')
        frag = raw[i + 5:i + 5 + ln]
        if len(frag) < ln:
            break
        if ctype == 22:
            stream += frag
        elif ctype == 20:                       # ChangeCipherSpec: what follows is encrypted
            break
        i += 5 + ln
    j = 0
    while j + 4 <= len(stream):
        mt, ml = stream[j], int.from_bytes(stream[j + 1:j + 4], 'big')
        body = stream[j + 4:j + 4 + ml]
        if len(body) < ml:
            break
        if mt == 11 and ml >= 3:
            out, k = [], 3
            while k + 3 <= len(body):
                n = int.from_bytes(body[k:k + 3], 'big')
                if n <= 0 or k + 3 + n > len(body):
                    break
                out.append(bytes(body[k + 3:k + 3 + n]))
                k += 3 + n
            return out[:10]
        j += 4 + ml
    return []


class RadsecCheck(TlsCheck):
    """1.0.214: RADIUS over TLS (RadSec, RFC 6614) on TCP port 2083. A RadSec server asks the
    client for its certificate and may refuse the handshake without one; the certificate it
    serves was sent before that, and is read from the handshake all the same."""
    kind = 'radsec'
    title = 'RADIUS over TLS (RadSec)'
    protocol = 'RadSec'
    default_port = 2083
    description = ('A RADIUS server over TLS (RadSec, RFC 6614) on port 2083 - FreeRADIUS, '
                   'radsecproxy, a Wi-Fi roaming proxy (eduroam): the certificate a peer would get. '
                   'Read even when the server refuses a client without its own certificate.')
    fields = _tls.fields(2083)

    def served(self, host, port, sni, verify=True):
        import ssl
        from acmelib.plugins.base import PluginError
        t = float(self.c('timeout', 15) or 15)
        sock = _tls.connect(host, port, t)
        sock.settimeout(t)
        ctx = _tls.context(_tls.server_name(sni), verify)
        inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = ctx.wrap_bio(inb, outb, server_hostname=_tls.server_name(sni) or None)
        raw = b''

        def flush():
            data = outb.read()
            if data:
                sock.sendall(data)
        try:
            while True:
                try:
                    obj.do_handshake()
                    flush()
                    break
                except ssl.SSLWantReadError:
                    flush()
                    got = sock.recv(16384)
                    if not got:
                        raise PluginError('the server closed the connection in the handshake')
                    raw += got
                    if len(raw) > 512 * 1024:
                        raise PluginError('the server sent too much in the handshake')
                    inb.write(got)
            out = _tls.result(obj)
        except ssl.SSLCertVerificationError:
            raise
        except (ssl.SSLError, OSError) as e:
            chain = _tls12_chain(raw)
            if not chain:
                raise PluginError('the TLS handshake failed: %s' % (getattr(e, 'reason', None)
                                                                     or e))
            out = {'chain': chain, 'tls': 'TLSv1.2', 'cipher': '', 'whole_chain': True,
                   'alpn': '',
                   'said': 'the server asks for a client certificate and refused the handshake '
                           'without one - its own certificate was read before that'}
        finally:
            try:
                sock.close()
            except OSError:
                pass
        if not out['chain']:
            raise PluginError('the server sent no certificate')
        return out
