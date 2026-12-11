#!/usr/bin/env python3
"""1.0.175: the tests of an OCSP responder and of a SCEP service (NDES) - a real responder
(openssl ocsp) and a GetCACert answer; judged as every test; asked through an agent too (its
HTTP request); and the agent's own CSR asked about."""
import base64
import datetime
import http.server
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'deploy', 'agent'))

from cryptography import x509 as X  # noqa: E402
from cryptography.x509.oid import NameOID as NO, ExtendedKeyUsageOID as EK  # noqa: E402
from cryptography.hazmat.primitives import hashes as HH, serialization as SS  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec as EC  # noqa: E402

import acme  # noqa: E402,F401
from acmelib.certs import checks as C  # noqa: E402
from acmelib.plugins.base import PluginError  # noqa: E402
from acmelib.plugins.checks import ocsp as O, scep as SC, _http, _tls  # noqa: E402


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def mk(cn, pub, signer, issuer, ca, eku=None, days=365):
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (X.CertificateBuilder()
         .subject_name(X.Name([X.NameAttribute(NO.COMMON_NAME, cn)]))
         .issuer_name(X.Name([X.NameAttribute(NO.COMMON_NAME, issuer)]))
         .public_key(pub).serial_number(X.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=days))
         .add_extension(X.BasicConstraints(ca=ca, path_length=None), critical=True))
    if eku:
        b = b.add_extension(X.ExtendedKeyUsage(eku), critical=False)
    return b.sign(signer, HH.SHA256())


def pem(c):
    return c.public_bytes(SS.Encoding.PEM).decode()


class World(object):
    def __init__(self):
        self.d = tempfile.mkdtemp(prefix='acme-ocsp-')
        self.cak = EC.generate_private_key(EC.SECP256R1())
        self.ca = mk('Test CA2', self.cak.public_key(), self.cak, 'Test CA2', True)
        self.sk = EC.generate_private_key(EC.SECP256R1())
        self.signer = mk('OSCP', self.sk.public_key(), self.cak, 'Test CA2', False,
                         [EK.OCSP_SIGNING])
        self.other = mk('OSCP', self.sk.public_key(), self.cak, 'Test CA2', False,
                        [EK.OCSP_SIGNING])

    def write(self, fn, data):
        p = os.path.join(self.d, fn)
        with open(p, 'w' if isinstance(data, str) else 'wb') as f:
            f.write(data)
        return p

    def responder(self, signer, status='V'):
        """openssl ocsp as a responder: the index knows the signer certificate itself."""
        ser = '%X' % signer.serial_number
        if len(ser) % 2:
            ser = '0' + ser
        exp = signer.not_valid_after_utc.strftime('%y%m%d%H%M%SZ')
        rev = time.strftime('%y%m%d%H%M%SZ', time.gmtime()) if status == 'R' else ''
        self.write('index.txt', '%s\t%s\t%s\t%s\tunknown\t/CN=OSCP\n' % (status, exp, rev, ser))
        self.write('ca.pem', pem(self.ca))
        self.write('rsigner.pem', pem(signer))
        self.write('rkey.pem', self.sk.private_bytes(SS.Encoding.PEM, SS.PrivateFormat.PKCS8,
                                                     SS.NoEncryption()))
        port = free_port()
        p = subprocess.Popen(['openssl', 'ocsp', '-index', os.path.join(self.d, 'index.txt'),
                              '-port', str(port), '-rsigner',
                              os.path.join(self.d, 'rsigner.pem'), '-rkey',
                              os.path.join(self.d, 'rkey.pem'), '-CA',
                              os.path.join(self.d, 'ca.pem'), '-nmin', '5', '-ignore_err'],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # (not connected to before it is used: openssl ocsp serves one connection at a time,
        # and an empty one holds it)
        time.sleep(1.0)
        return p, port


def exp_of(cert, chain_pem, old=()):
    from acmelib.certs import pki
    fp = pki.cert_info(pem(cert))['sha256'].upper()
    return {'current': {fp: ('main', 1)}, 'old': {pki.cert_info(pem(o))['sha256'].upper(): 1
                                                  for o in old},
            'names': [], 'chain': [], 'cert': 'ocsp', 'infos': [], 'key_type': 'ec-256',
            'twin': False, 'cert_pem': pem(cert), 'chain_pem': chain_pem}


class Ocsp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w = World()

    def test_a_sha1_answer_checked_by_itself(self):
        from cryptography.x509 import ocsp as XO
        w = self.w
        now = datetime.datetime.now(datetime.timezone.utc)
        for alg in (HH.SHA1(), HH.SHA256()):
            try:
                XO.OCSPResponseBuilder().add_response(
                    cert=w.signer, issuer=w.ca, algorithm=HH.SHA1(),
                    cert_status=XO.OCSPCertStatus.GOOD, this_update=now, next_update=None,
                    revocation_time=None, revocation_reason=None).responder_id(
                    XO.OCSPResponderEncoding.HASH, w.signer).sign(w.sk, alg)
            except Exception:                           # noqa: BLE001
                continue                                # SHA-1 signing refused here
            r = (XO.OCSPResponseBuilder()
                 .add_response(cert=w.signer, issuer=w.ca, algorithm=HH.SHA1(),
                               cert_status=XO.OCSPCertStatus.GOOD, this_update=now,
                               next_update=now + datetime.timedelta(hours=1),
                               revocation_time=None, revocation_reason=None)
                 .responder_id(XO.OCSPResponderEncoding.HASH, w.signer)
                 .certificates([w.signer]).sign(w.sk, alg))
            body = r.public_bytes(SS.Encoding.DER)
            ok, name = O.own_verify(body, w.signer.public_bytes(SS.Encoding.DER), pem(w.ca))
            self.assertIs(ok, True, ok)
            self.assertEqual(name, alg.name)
            other = EC.generate_private_key(EC.SECP256R1())
            stranger = mk('Other CA', other.public_key(), other, 'Other CA', True)
            ok, _ = O.own_verify(body, w.signer.public_bytes(SS.Encoding.DER), pem(stranger))
            self.assertIsNot(ok, True)

    def run_check(self, port, exp, **cfg):
        mod = O.OcspCheck(dict({'port': port, 'path': '/'}, **cfg), None)
        return C._one_served(mod, '127.0.0.1', port, '127.0.0.1', exp)

    def test_signer_compared_and_answer_judged(self):
        p, port = self.w.responder(self.w.signer)
        try:
            got = self.run_check(port, exp_of(self.w.signer, pem(self.w.ca)))
            self.assertEqual(got['state'], 'ok', got)
            self.assertIn('current certificate', got['said'])
            self.assertIn('OCSP: good', got['detail']['said'])
            # an old signing certificate still in use: "old"
            got = self.run_check(port, exp_of(self.w.other, pem(self.w.ca),
                                              old=[self.w.signer]))
            self.assertEqual(got['state'], 'old', got)
        finally:
            p.terminate()
            p.wait(5)

    def test_revoked_is_a_fault(self):
        p, port = self.w.responder(self.w.signer, 'R')
        try:
            got = self.run_check(port, exp_of(self.w.signer, pem(self.w.ca)))
            self.assertEqual(got['state'], 'answer', got)
            self.assertIn('revoked', got['said'])
        finally:
            p.terminate()
            p.wait(5)

    def test_needs_chain_and_a_responder(self):
        with self.assertRaises(PluginError):
            self.run_check(9, exp_of(self.w.signer, ''))
        with self.assertRaises(PluginError):
            self.run_check(free_port(), exp_of(self.w.signer, pem(self.w.ca)))

    def test_through_an_agent(self):
        """The agent's own HTTP request (probe_http) carries the OCSP request and its answer."""
        import acme_agent as AG
        p, port = self.w.responder(self.w.signer)
        try:
            def via(h, pt, m, path, body, ct, tls, t, hh):
                got = AG.probe_http(h, pt, {'method': m, 'path': path, 'ctype': ct, 'tls': tls,
                                            'host': hh, 'body': base64.b64encode(body).decode()},
                                    t)
                self.assertTrue(got['ok'], got)
                data = base64.b64decode(got['http']['body'])
                if got['http'].get('chunked'):
                    data = _http.unchunk(data)
                return {'status': got['http']['status'], 'ctype': got['http']['ctype'],
                        'body': data}
            _http.VIA.fn = via
            try:
                got = self.run_check(port, exp_of(self.w.signer, pem(self.w.ca)))
            finally:
                _http.VIA.fn = None
            self.assertEqual(got['state'], 'ok', got)
        finally:
            p.terminate()
            p.wait(5)
        # the agent sends only a test's request
        for bad in ({'method': 'DELETE', 'path': '/', 'host': 'a'},
                    {'method': 'GET', 'path': 'x', 'host': 'a'},
                    {'method': 'POST', 'path': '/', 'host': 'a', 'ctype': 'text/plain'},
                    {'method': 'GET', 'path': '/', 'host': 'a\r\nX: y'}):
            with self.assertRaises(AG.Refused):
                AG.probe_http('127.0.0.1', 9, bad)


class Scep(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w = World()
        rk = EC.generate_private_key(EC.SECP256R1())
        cls.ra = mk('CA2-MSCEP-RA', rk.public_key(), cls.w.cak, 'Test CA2', False)
        cls.ra2 = mk('CA2-MSCEP-RA', rk.public_key(), cls.w.cak, 'Test CA2', False)
        both = cls.w.write('both.pem', pem(cls.w.ca) + pem(cls.ra) + pem(cls.ra2))
        cls.p7 = subprocess.run(['openssl', 'crl2pkcs7', '-nocrl', '-certfile', both,
                                 '-outform', 'DER'], capture_output=True, check=True).stdout
        p7 = cls.p7

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if 'GetCACaps' in self.path:
                    body, ct = b'POSTPKIOperation\nSHA-256\n', 'text/plain'
                elif 'GetCACert' in self.path and self.path.startswith(SC.NDES_PATH):
                    body, ct = p7, 'application/x-x509-ca-ra-cert'
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header('Content-Type', ct)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        cls.srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def run_check(self, exp, **cfg):
        mod = SC.ScepCheck(dict({'port': self.port}, **cfg), None)
        return C._one_served(mod, '127.0.0.1', self.port, '127.0.0.1', exp)

    def test_the_ra_kept_is_found(self):
        got = self.run_check(exp_of(self.ra2, ''))
        self.assertEqual(got['state'], 'ok', got)
        self.assertIn('GetCACaps', got['detail']['said'])
        got = self.run_check(exp_of(self.w.signer, '', old=[self.ra]))
        self.assertEqual(got['state'], 'old', got)
        got = self.run_check(exp_of(self.w.signer, ''))
        self.assertEqual(got['state'], 'other', got)
        with self.assertRaises(PluginError):
            self.run_check(exp_of(self.ra, ''), path='/nothing')
        self.assertIn('GetCACert: 3 certificates',
                      SC.ScepCheck({'host': '127.0.0.1', 'port': self.port}, None).test())


class Watch(unittest.TestCase):
    def test_each_kind_found_its_test(self):
        from acmelib.certs import agent_discover as D
        from acmelib.plugins import base
        kinds = {c.kind for c in base.discover('check') if getattr(c, 'kind', '')} \
            if hasattr(base, 'discover') else set()
        want = {'ocsp': ('ocsp', 80), 'ndes': ('scep', 80), 'dovecot': ('imaps', 993),
                'openldap': ('ldap', 389), 'ldaps': ('ldaps', 636), 'winrm': ('tls', 5986),
                'lync': ('sips', 5061), 'rdp': ('rdp', 3389), 'sql': ('mssql', 1433),
                'postfix': ('smtp', 25), 'iis': ('tls', 443), 'proxmox': ('tls', 8006)}
        for k, (check, port) in want.items():
            w = D.watch_of({'kind': k, 'names': ['x.example.test']}, '10.0.0.1')
            self.assertEqual((w['kind'], w['port']), (check, port), k)
        self.assertEqual(D.watch_of({'kind': 'ocsp'}, 'h')['path'], '/ocsp')
        for k in ('ccs', 'store', 'files'):
            self.assertIsNone(D.watch_of({'kind': k}, 'h'))
        self.assertEqual(D.watch_of({'kind': 'sql', 'port': 14330}, 'h')['port'], 14330)
        # every test named is one acme has
        import importlib
        for check in {c for c, _p in D.WATCH.values()} | {'tls'}:
            found = False
            for mod in ('tls', 'smtp', 'imap', 'ldap', 'mysql', 'ftp', 'rdp', 'mssql', 'implicit',
                        'ocsp', 'scep'):
                m = importlib.import_module('acmelib.plugins.checks.' + mod)
                found = found or any(getattr(v, 'kind', None) == check for v in vars(m).values()
                                     if isinstance(v, type))
            self.assertTrue(found, check)
        self.assertIsInstance(kinds, set)


class Kept(unittest.TestCase):
    def test_the_cas_own_name_refused_before_it_is_sent(self):
        from acmelib.certs import pki
        from acmelib.plugins.issuers import _source_common as SCm
        key = pki.make_key('ec-256')
        csr = pki.make_csr(key, ['ca2.example.test'])
        csr = csr[0] if isinstance(csr, (tuple, list)) else csr
        with self.assertRaises(PluginError) as e:
            SCm.cn_not_the_cas(csr, 'CA2\\ca2.example.test')
        self.assertIn('Common name', str(e.exception))
        self.assertFalse(e.exception.retry)
        own = pki.make_csr(key, ['ca2.example.test'], subject={'CN': 'OSCP'})
        SCm.cn_not_the_cas(own[0] if isinstance(own, (tuple, list)) else own,
                           'CA2\\ca2.example.test')
        SCm.cn_not_the_cas(csr, 'CA2\\Other CA')

    def test_the_sources_say_it_before_a_key_is_made(self):
        from acmelib.plugins.issuers import ms_adcs_agent as MA, ms_adcs_rpc as MR
        a = MA.MsAdcsAgentIssuer.__new__(MA.MsAdcsAgentIssuer)
        a.c = lambda k, d=None: {'ca': 'CA2\\ca2.example.test'}.get(k, d)
        with self.assertRaises(PluginError):
            a.subject_refused('CA2.example.test.')
        a.subject_refused('OSCP')
        r = MR.MsAdcsRpcIssuer.__new__(MR.MsAdcsRpcIssuer)
        r.c = lambda k, d=None: {'ca_name': 'ca2.example.test'}.get(k, d)
        with self.assertRaises(PluginError):
            r.subject_refused('ca2.example.test')
        r.subject_refused('OSCP')
        src = open(os.path.join(ROOT, 'acmelib/certs/renewer.py')).read()
        self.assertLess(src.index("getattr(issuer, 'subject_refused'"),
                        src.index('devicekey.csr_for('))

    def test_a_csr_kept_is_asked_again(self):
        from acmelib.certs import devicekey as D
        D.check_asked({'cn': 'OSCP', 'eku': ['OCSPSigning']}, {'CN': 'OSCP'},
                      {'eku': ['OCSPSigning']})
        with self.assertRaises(PluginError):
            D.check_asked({'cn': 'ca2.example.test', 'eku': []}, {'CN': 'OSCP'}, {})
        with self.assertRaises(PluginError):
            D.check_asked({'cn': 'OSCP', 'eku': []}, {'CN': 'OSCP'}, {'eku': 'OCSPSigning'})


if __name__ == '__main__':
    unittest.main()
