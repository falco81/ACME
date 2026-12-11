# -*- coding: utf-8 -*-
"""
One HTTP request of a test (1.0.175: OCSP, SCEP) - over the test's own connection, so it goes
the way every test goes: from here, through a connector over SSH (_tls.RELAY), or through the
agent of a server with acme-agent (VIA.fn, set by certs/checks.py: the agent asks, its policy
`allow probe HOST:PORT` naming the place).

    request(host, port, method, path, body=b'', ctype='', tls=False, timeout=15, host_header='')
        -> {'status': 200, 'ctype': 'application/ocsp-response', 'body': b'...'}

The request is HTTP/1.0 (no chunks, the connection closed after it); the answer is read up
to MOST bytes. TLS here is only the way there (https): its certificate is not the one tested,
so it is not verified.
"""
from __future__ import annotations

import re
import ssl
import threading
import time

from acmelib.plugins.base import PluginError
from acmelib.plugins.checks import _tls

MOST = 2 * 1024 * 1024
BODY_MOST = 16 * 1024
PATH_RE = re.compile(r'/[\x21-\x7e]{0,2000}\Z')
CTYPES = ('', 'application/ocsp-request')
# a test run through an agent: VIA.fn(host, port, method, path, body, ctype, tls, timeout,
# host_header) -> {'status', 'ctype', 'body'}
VIA = threading.local()


def request(host, port, method, path, body=b'', ctype='', tls=False, timeout=15,
            host_header=''):
    method = str(method or 'GET').upper()
    if method not in ('GET', 'POST'):
        raise PluginError('a test asks with GET or POST only')
    if not PATH_RE.match(str(path or '')):
        raise PluginError('%r is not a path of HTTP (it starts with /)' % str(path)[:80],
                          retry=False)
    if ctype not in CTYPES or len(body or b'') > BODY_MOST:
        raise PluginError('not a request a test sends')
    hh = str(host_header or host)
    if ':' in hh and not hh.startswith('['):
        hh = '[%s]' % hh
    if int(port) not in (80, 443):
        hh = '%s:%d' % (hh, int(port))
    fn = getattr(VIA, 'fn', None)
    if fn is not None:
        return fn(host, int(port), method, path, bytes(body or b''), ctype, bool(tls),
                  float(timeout), hh)
    sock = _tls.connect(host, int(port), timeout)
    try:
        sock.settimeout(float(timeout))
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                sock = ctx.wrap_socket(sock, server_hostname=None if re.match(
                    r'^[\d.:\[\]]+$', str(host)) else str(host))
            except (ssl.SSLError, OSError) as e:
                raise PluginError('the TLS handshake with %s:%s failed: %s' % (
                    host, port, getattr(e, 'reason', None) or e))
        return exchange(sock, method, path, body, ctype, hh, float(timeout))
    finally:
        try:
            sock.close()
        except OSError:
            pass


def build(method, path, body, ctype, host_header):
    head = ['%s %s HTTP/1.0' % (method, path), 'Host: %s' % host_header,
            'User-Agent: acme-check', 'Accept: */*', 'Connection: close']
    if method == 'POST':
        head += ['Content-Type: %s' % (ctype or 'application/octet-stream'),
                 'Content-Length: %d' % len(body or b'')]
    return ('\r\n'.join(head) + '\r\n\r\n').encode('ascii') + (bytes(body or b'')
                                                             if method == 'POST' else b'')


def exchange(sock, method, path, body, ctype, host_header, timeout):
    try:
        sock.sendall(build(method, path, body, ctype, host_header))
    except OSError as e:
        raise PluginError('the request could not be sent: %s' % (e.strerror or e))
    data, until = b'', time.monotonic() + max(5.0, timeout * 2)
    while len(data) <= MOST:
        if time.monotonic() > until:
            raise PluginError('the server did not finish its answer in time')
        try:
            chunk = sock.recv(65536)
        except (OSError, ssl.SSLError) as e:
            if data:
                break
            raise PluginError('no answer came: %s' % (getattr(e, 'strerror', None) or e))
        if not chunk:
            break
        data += chunk
        if done(data):
            break
    return parse(data)


def done(data):
    """The whole answer read: its headers and as many bytes as its Content-Length says (a
    server that keeps the connection open is not waited for)."""
    head, sep, body = data.partition(b'\r\n\r\n')
    if not sep:
        return False
    m = re.search(rb'(?im)^content-length:\s*(\d+)\s*$', head)
    return bool(m) and len(body) >= int(m.group(1))


def parse(data):
    """The status, the content type and the body of an HTTP/1.x answer."""
    head, sep, body = bytes(data).partition(b'\r\n\r\n')
    if not sep:
        head, sep, body = bytes(data).partition(b'\n\n')
    lines = head.decode('iso-8859-1', 'replace').splitlines()
    m = re.match(r'HTTP/\d(?:\.\d)?\s+(\d{3})', lines[0] if lines else '')
    if not m:
        raise PluginError('the server does not speak HTTP there (it sent: %s)'
                          % head[:60].decode('ascii', 'replace'))
    hdr = {}
    for ln in lines[1:]:
        k, _s, v = ln.partition(':')
        hdr[k.strip().lower()] = v.strip()
    if 'chunked' in hdr.get('transfer-encoding', '').lower():
        body = unchunk(body)
    elif hdr.get('content-length', '').isdigit():
        body = body[:int(hdr['content-length'])]
    return {'status': int(m.group(1)), 'ctype': hdr.get('content-type', '').split(';')[0]
            .strip().lower(), 'body': body[:MOST]}


def unchunk(body):
    out, pos = b'', 0
    while pos < len(body):
        nl = body.find(b'\r\n', pos)
        if nl < 0:
            break
        try:
            n = int(body[pos:nl].split(b';')[0].strip() or b'0', 16)
        except ValueError:
            break
        if n == 0:
            break
        out += body[nl + 2:nl + 2 + n]
        pos = nl + 2 + n + 2
    return out
