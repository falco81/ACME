"""1.0.214: the RadSec test module (RADIUS over TLS, RFC 6614): the certificate a RADIUS server
serves on TCP 2083 is read - also when it asks for a client certificate and refuses the
handshake without one (TLS 1.2: read from the handshake as it came; TLS 1.3: the client's side
is through before the server refuses)."""
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import acme  # noqa: E402,F401
from acmelib.plugins.base import PluginError  # noqa: E402
from acmelib.plugins.checks import implicit as I  # noqa: E402


def openssl(*a):
    subprocess.run(['openssl'] + list(a), check=True, capture_output=True)


class Radsec(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix='radsec-')
        cls.crt, cls.key = os.path.join(cls.d, 's.crt'), os.path.join(cls.d, 's.key')
        openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
                '-keyout', cls.key, '-out', cls.crt, '-days', '30', '-subj', '/CN=radius.example.test',
                '-addext', 'subjectAltName=DNS:radius.example.test')
        with open(cls.crt) as fh:
            cls.der = ssl.PEM_cert_to_DER_cert(fh.read())

    def server(self, tls_max, need_client):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.crt, self.key)
        ctx.maximum_version = tls_max
        if need_client:
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(self.crt)
        ls = socket.socket()
        ls.bind(('127.0.0.1', 0))
        ls.listen(5)
        port = ls.getsockname()[1]

        def run():
            for _ in range(3):
                try:
                    c, _a = ls.accept()
                except OSError:
                    return
                try:
                    s = ctx.wrap_socket(c, server_side=True)
                    s.recv(10)
                    s.close()
                except (ssl.SSLError, OSError):
                    c.close()
        threading.Thread(target=run, daemon=True).start()
        self.addCleanup(ls.close)
        return port

    def served(self, port):
        mod = I.RadsecCheck({'port': port, 'timeout': 5}, None)
        return mod.served('127.0.0.1', port, 'radius.example.test', verify=False)

    def test_tls12_client_certificate_required(self):
        got = self.served(self.server(ssl.TLSVersion.TLSv1_2, True))
        self.assertEqual(got['chain'][0], self.der)
        self.assertIn('client certificate', got['said'])

    def test_tls13_client_certificate_required(self):
        got = self.served(self.server(ssl.TLSVersion.TLSv1_3, True))
        self.assertEqual(got['chain'][0], self.der)

    def test_open_server(self):
        got = self.served(self.server(ssl.TLSVersion.TLSv1_3, False))
        self.assertEqual((got['chain'][0], got['tls']), (self.der, 'TLSv1.3'))

    def test_not_tls(self):
        ls = socket.socket()
        ls.bind(('127.0.0.1', 0))
        ls.listen(1)
        self.addCleanup(ls.close)

        def run():
            c, _a = ls.accept()
            c.sendall(b'HTTP/1.0 400 nope\r\n\r\n')
            c.close()
        threading.Thread(target=run, daemon=True).start()
        with self.assertRaises(PluginError):
            self.served(ls.getsockname()[1])

    def test_parser(self):
        self.assertEqual(I._tls12_chain(b''), [])
        self.assertEqual(I._tls12_chain(b'\x16\x03\x03\x00\x02ab'), [])


if __name__ == '__main__':
    unittest.main()
