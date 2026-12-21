"""1.0.215: the EAP test module (802.1X over RADIUS): acme as a RADIUS client asks for PEAP,
EAP-TTLS or EAP-TLS and reads the certificate the server sends inside it - against a RADIUS
server of the test's own (UDP, signed answers, its TLS in fragments, another method offered
first, a reject after the certificate), and against a real FreeRADIUS when one is installed."""
import hashlib
import hmac
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import acme  # noqa: E402,F401
from acmelib.certs import store as S  # noqa: E402
from acmelib.plugins.base import PluginError  # noqa: E402
from acmelib.plugins.checks import eap as EAP  # noqa: E402

SECRET = b'Shared-Secret-0815'


def read(p):
    with open(p) as fh:
        return fh.read()


def write(p, s):
    with open(p, 'w') as fh:
        fh.write(s)


def openssl(*a):
    subprocess.run(['openssl'] + list(a), check=True, capture_output=True)


def attrs_of(pkt):
    out, i = [], 20
    while i + 2 <= len(pkt):
        t, n = pkt[i], pkt[i + 1]
        out.append((t, pkt[i + 2:i + n]))
        i += n
    return out


class FakeRadius(object):
    """A RADIUS server speaking EAP with its own TLS: one conversation at a time. offer: the
    method proposed first; reject_after: an Access-Reject once its certificate went out."""

    def __init__(self, crt, key, method=25, offer=4, tls_max=ssl.TLSVersion.TLSv1_2,
                 reject_after=False, frag=300):
        self.crt, self.key, self.method, self.offer = crt, key, method, offer
        self.tls_max, self.reject_after, self.frag = tls_max, reject_after, frag
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]
        self.seen_ma = []
        self.reset()
        threading.Thread(target=self.run, daemon=True).start()

    def reset(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.crt, self.key)
        ctx.maximum_version = self.tls_max
        self.inb, self.outb = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.inb, self.outb, server_side=True)
        self.pending, self.eid, self.sent_cert = b'', 1, False

    def answer(self, req, code, eap):
        attrs = b''
        for i in range(0, len(eap), 253):
            attrs += bytes((79, len(eap[i:i + 253]) + 2)) + eap[i:i + 253]
        attrs += bytes((24, 6)) + b'state1'
        head = struct.pack('>BBH', code, req[1], 20 + len(attrs))
        auth = hashlib.md5(head + req[4:20] + attrs + SECRET).digest()
        return head + auth + attrs

    def eap_req(self, typ, data):
        self.eid = (self.eid + 1) % 256
        return struct.pack('>BBHB', 1, self.eid, 5 + len(data), typ) + data

    def next_frag(self):
        ch, self.pending = self.pending[:self.frag], self.pending[self.frag:]
        fl = 0x40 if self.pending else 0
        return self.eap_req(self.method, bytes((fl,)) + ch)

    def run(self):
        while True:
            try:
                req, peer = self.sock.recvfrom(65535)
            except OSError:
                return
            a = attrs_of(req)
            ma = [v for t, v in a if t == 80]
            zeroed = req.replace(ma[0], b'\0' * 16) if ma else req
            ok = ma and hmac.compare_digest(hmac.new(SECRET, zeroed, hashlib.md5).digest(), ma[0])
            self.seen_ma.append(bool(ok))
            if not ok:
                continue                                 # dropped, as FreeRADIUS does
            eap = b''.join(v for t, v in a if t == 79)
            typ = eap[4] if len(eap) > 4 else None
            if typ == 1:
                self.reset()
                out = self.eap_req(self.offer, b'\x10' + b'x' * 16 if self.offer == 4 else b'\x20')
            elif typ == 3:
                out = self.eap_req(self.method, b'\x20') if eap[5] == self.method else None
                if out is None:
                    self.sock.sendto(self.answer(req, 3, struct.pack('>BBH', 4, eap[1], 4)), peer)
                    continue
            elif typ == self.method:
                fl = eap[5]
                body = eap[10:] if fl & 0x80 else eap[6:]
                if self.pending:                         # our fragments, acknowledged
                    out = self.next_frag()
                elif not body and self.sent_cert and self.reject_after:
                    self.sock.sendto(self.answer(req, 3, struct.pack('>BBH', 4, eap[1], 4)), peer)
                    continue
                else:
                    self.inb.write(body)
                    if fl & 0x40:                        # more of the client's: an ack
                        out = self.eap_req(self.method, b'\x00')
                    else:
                        try:
                            self.tls.do_handshake()
                        except ssl.SSLWantReadError:
                            pass
                        except ssl.SSLError:
                            pass
                        self.pending = self.outb.read()
                        if not self.pending:
                            self.sock.sendto(self.answer(req, 3, struct.pack('>BBH', 4, eap[1], 4)), peer)
                            continue
                        if self.reject_after and self.sent_cert:
                            self.sock.sendto(self.answer(req, 3, struct.pack('>BBH', 4, eap[1], 4)), peer)
                            continue
                        self.sent_cert = True
                        out = self.next_frag()
            else:
                continue
            self.sock.sendto(self.answer(req, 11, out), peer)

    def close(self):
        self.sock.close()


class Eap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix='eap-')
        cls.crt, cls.key = os.path.join(cls.d, 's.crt'), os.path.join(cls.d, 's.key')
        openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', cls.key, '-out', cls.crt,
                '-days', '30', '-subj', '/CN=radius.example.test',
                '-addext', 'subjectAltName=DNS:radius.example.test')
        with open(cls.crt) as fh:
            cls.der = ssl.PEM_cert_to_DER_cert(fh.read())

    def srv(self, **kw):
        s = FakeRadius(self.crt, self.key, **kw)
        self.addCleanup(s.close)
        return s

    def served(self, port, secret=SECRET, method='peap', timeout=5):
        mod = EAP.EapCheck({'port': port, 'timeout': timeout, 'eap_method': method,
                            'radius_secret': secret.decode()}, None)
        return mod.served('127.0.0.1', port, '', verify=False)

    def test_registered(self):
        self.assertEqual(S.plugin_class('check', 'eap').__name__, 'EapCheck')
        keys = [f['key'] for f in EAP.EapCheck.fields]
        for k in ('radius_secret', 'eap_method', 'identity', 'port'):
            self.assertIn(k, keys)
        sec = [f for f in EAP.EapCheck.fields if f['key'] == 'radius_secret'][0]
        self.assertEqual(sec['type'], 'secret')

    def test_peap_tls12_another_method_first(self):
        s = self.srv(offer=4)                              # EAP-MD5 first: a Nak asks for PEAP
        got = self.served(s.port)
        self.assertEqual((got['chain'][0], got['tls']), (self.der, 'TLSv1.2'))
        self.assertIn('PEAP', got['said'])
        self.assertTrue(all(s.seen_ma))                    # every request signed right

    def test_ttls_tls13(self):
        s = self.srv(method=21, offer=21, tls_max=ssl.TLSVersion.TLSv1_3)
        got = self.served(s.port, method='ttls')
        self.assertEqual((got['chain'][0], got['tls']), (self.der, 'TLSv1.3'))

    def test_eap_tls_reject_after_the_certificate(self):
        s = self.srv(method=13, offer=13, reject_after=True)
        got = self.served(s.port, method='tls')
        self.assertEqual(got['chain'][0], self.der)
        self.assertIn('read before that', got['said'])

    def test_small_fragments(self):
        s = self.srv(frag=60)
        self.assertEqual(self.served(s.port)['chain'][0], self.der)

    def test_wrong_secret_said(self):
        s = self.srv()
        with self.assertRaises(PluginError) as e:
            self.served(s.port, secret=b'not-it', timeout=1.5)
        self.assertIn('shared secret', str(e.exception))
        self.assertNotIn('not-it', str(e.exception))
        self.assertEqual(s.seen_ma, [False, False, False])

    def test_method_refused(self):
        s = self.srv(method=25, offer=4)
        with self.assertRaises(PluginError) as e:
            self.served(s.port, method='ttls')
        self.assertIn('refused', str(e.exception))

    def test_nothing_listens(self):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(('127.0.0.1', 0))
        port = u.getsockname()[1]
        u.close()
        with self.assertRaises(PluginError):
            self.served(port, timeout=1.5)

    def test_judged_as_every_test(self):
        # the whole way of a test: the certificate served compared with the one acme keeps
        from acmelib.certs import checks as C, pki
        s = self.srv()
        with open(self.crt) as fh:
            pem = fh.read()
        fp = pki.cert_info(pem)['sha256'].upper()
        exp = {'current': {fp: ('main', 1)}, 'old': {}, 'names': ['radius.example.test'],
               'chain': [], 'cert': 'radius', 'infos': [], 'key_type': 'rsa-2048', 'twin': False,
               'cert_pem': pem, 'chain_pem': ''}
        mod = EAP.EapCheck({'port': s.port, 'timeout': 5, 'radius_secret': SECRET.decode()}, None)
        got = C._one_served(mod, '127.0.0.1', s.port, 'radius.example.test', exp)
        self.assertEqual(got['state'], 'ok', got)
        self.assertIn('PEAP', got['detail']['said'])
        self.assertNotIn(SECRET.decode(), repr(got))
        exp['current'] = {'00' * 32: ('main', 1)}                  # another certificate served
        self.assertEqual(C._one_served(mod, '127.0.0.1', s.port, 'radius.example.test', exp)['state'], 'other')

    def test_no_connector(self):
        from acmelib.plugins.checks import _tls
        _tls.RELAY.fn = lambda *a: None
        try:
            with self.assertRaises(PluginError) as e:
                self.served(1812)
            self.assertIn('UDP', str(e.exception))
        finally:
            _tls.RELAY.fn = None


@unittest.skipUnless(shutil.which('freeradius') and os.geteuid() == 0, 'no FreeRADIUS here')
class RealFreeRadius(unittest.TestCase):
    """The stock configuration of the distribution's FreeRADIUS 3, on ports of its own, with a
    certificate of the test's."""

    @classmethod
    def setUpClass(cls):
        import re
        cls.d = tempfile.mkdtemp(prefix='fr-')
        rd = os.path.join(cls.d, 'raddb')
        shutil.copytree('/etc/freeradius/3.0', rd, symlinks=True)
        crt, key = os.path.join(cls.d, 'srv.pem'), os.path.join(cls.d, 'srv.key')
        openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', crt,
                '-days', '3', '-subj', '/CN=radius.example.test')
        with open(crt) as fh:
            cls.der = ssl.PEM_cert_to_DER_cert(fh.read())
        p = os.path.join(rd, 'mods-available', 'eap')
        s = read(p)
        s = re.sub(r'private_key_file = .*', 'private_key_file = %s' % key, s)
        s = re.sub(r'certificate_file = /etc/ssl/certs/ssl-cert-snakeoil.pem', 'certificate_file = %s' % crt, s)
        s = re.sub(r'ca_file = /etc/ssl/certs/ca-certificates.crt', 'ca_file = %s' % crt, s)
        s = re.sub(r'\n(\s*)private_key_password = whatever', r'\n\1# no password', s)
        write(p, s)
        cls.port = 18000 + os.getpid() % 900
        p = os.path.join(rd, 'sites-available', 'default')
        s = read(p)
        blocks, out, i = [], [], 0
        for m in re.finditer(r'^listen \{.*?^\}', s, re.M | re.S):
            out.append(s[i:m.start()])
            b = m.group(0)
            if re.search(r'^\s*ipaddr\s*=', b, re.M):
                b = re.sub(r'ipaddr = \*', 'ipaddr = 127.0.0.1', b)
                b = re.sub(r'port = 0', 'port = %d' % (cls.port + len(blocks)), b)
                blocks.append(b)
                out.append(b)
            i = m.end()
        out.append(s[i:])
        write(p, ''.join(out))
        p = os.path.join(rd, 'sites-available', 'inner-tunnel')
        s = read(p).replace('port = 18120', 'port = %d' % (cls.port + 9))
        write(p, s)
        p = os.path.join(rd, 'radiusd.conf')
        s = read(p)
        s = re.sub(r'\n(\s*)(user|group) = freerad', r'\n\1#\2 = freerad', s)
        s = re.sub(r'\nrun_dir = .*', '\nrun_dir = %s' % cls.d, s)
        s = re.sub(r'\nlogdir = .*', '\nlogdir = %s' % cls.d, s)
        write(p, s)
        cls.proc = subprocess.Popen(['freeradius', '-X', '-d', rd], stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
        time.sleep(3)
        if cls.proc.poll() is not None:
            raise unittest.SkipTest('FreeRADIUS did not start')

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(10)
        shutil.rmtree(cls.d, ignore_errors=True)

    def test_each_method(self):
        for m in ('peap', 'ttls', 'tls'):
            mod = EAP.EapCheck({'port': self.port, 'timeout': 10, 'eap_method': m,
                                'radius_secret': 'testing123'}, None)
            got = mod.served('127.0.0.1', self.port, '', verify=False)
            self.assertEqual(got['chain'][0], self.der, m)


if __name__ == '__main__':
    unittest.main(verbosity=2)
