"""A chain that does not fit the certificate (1.0.199): SSLmarket's "intermediate" file held an
older CA of the same brand, the certificate went out with it and mail clients refused the server.
The issuer is now fetched from the certificate's caIssuers address (AIA) - only then."""
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from acmelib.certs import pki, deployer  # noqa: E402

URL = 'http://crt.example.test/IssuingCA2.crt'


def ossl(*a, cwd):
    subprocess.run(['openssl'] + list(a), cwd=cwd, check=True, capture_output=True)


class World(object):
    """root -> ca2 -> leaf (AIA = URL); root -> old (the stale one, another name)."""

    def __init__(self):
        self.d = d = tempfile.mkdtemp(prefix='aia-')
        ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'root.key', '-out',
             'root.pem', '-subj', '/CN=Test Root', '-days', '30', cwd=d)
        for name, cn in (('ca2', 'Issuing CA 2'), ('old', 'Issuing CA')):
            ossl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', name + '.key', '-out',
                 name + '.csr', '-subj', '/CN=' + cn, cwd=d)
            open(os.path.join(d, name + '.ext'), 'w').write(
                'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n'
                'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n')
            ossl('x509', '-req', '-in', name + '.csr', '-CA', 'root.pem', '-CAkey', 'root.key',
                 '-CAcreateserial', '-out', name + '.pem', '-days', '30', '-extfile',
                 name + '.ext', cwd=d)
        ossl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr',
             '-subj', '/CN=mail.example.test', cwd=d)
        open(os.path.join(d, 'leaf.ext'), 'w').write(
            'subjectAltName=DNS:mail.example.test\nauthorityKeyIdentifier=keyid\n'
            'authorityInfoAccess=caIssuers;URI:%s\n' % URL)
        ossl('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca2.pem', '-CAkey', 'ca2.key',
             '-CAcreateserial', '-out', 'leaf.pem', '-days', '20', '-extfile', 'leaf.ext', cwd=d)
        ossl('x509', '-in', 'ca2.pem', '-outform', 'DER', '-out', 'ca2.der', cwd=d)
        ossl('crl2pkcs7', '-nocrl', '-certfile', 'ca2.pem', '-outform', 'DER', '-out', 'ca2.p7c',
             cwd=d)

    def pem(self, n):
        return open(os.path.join(self.d, n + '.pem')).read()

    def raw(self, n):
        return open(os.path.join(self.d, n), 'rb').read()


W = World()


class Fetch(object):
    def setUp(self):
        self.asked = []
        self.serve = W.raw('ca2.der')

        def fetch(url, timeout=10):
            self.asked.append(url)
            if isinstance(self.serve, Exception):
                raise self.serve
            return self.serve
        self._old = pki.aia_fetch
        pki.aia_fetch = fetch

    def tearDown(self):
        pki.aia_fetch = self._old


class Chain(Fetch, unittest.TestCase):
    def test_bytes(self):
        for raw in (W.raw('ca2.der'), W.raw('ca2.p7c'), W.pem('ca2').encode()):
            got = pki.certs_from_bytes(raw)
            self.assertEqual(len(got), 1)
            self.assertEqual(pki.cert_info(got[0])['cn'], 'Issuing CA 2')
        self.assertEqual(pki.certs_from_bytes(b'<html>nope</html>'), [])

    def test_fits(self):
        leaf = W.pem('leaf')
        self.assertTrue(pki.chain_fits(leaf, [W.pem('ca2'), W.pem('root')]))
        self.assertFalse(pki.chain_fits(leaf, [W.pem('old'), W.pem('root')]))
        self.assertTrue(pki.chain_fits(leaf, []))

    def test_a_chain_that_fits_is_left_alone(self):
        chain, notes = pki.fitting_chain(W.pem('leaf'), [W.pem('root'), W.pem('ca2')])
        self.assertEqual([pki.cert_info(c)['cn'] for c in chain], ['Issuing CA 2', 'Test Root'])
        self.assertEqual((notes, self.asked), ([], []))

    def test_the_stale_one_is_replaced(self):
        for serve in ('ca2.der', 'ca2.p7c'):
            self.serve = W.raw(serve)
            chain, notes = pki.fitting_chain(W.pem('leaf'), [W.pem('old'), W.pem('root')])
            self.assertEqual([pki.cert_info(c)['cn'] for c in chain],
                             ['Issuing CA 2', 'Test Root'])
            self.assertIn(URL, notes[0])
        self.assertEqual(self.asked, [URL, URL])
        ok, why = pki.verify_chain(W.pem('leaf'), chain[:1], [W.pem('root')])
        self.assertTrue(ok, why)

    def test_a_wrong_answer_is_not_taken(self):
        self.serve = W.pem('old').encode()
        chain, notes = pki.fitting_chain(W.pem('leaf'), [W.pem('old')])
        self.assertEqual([pki.cert_info(c)['cn'] for c in chain], ['Issuing CA'])  # as it was
        self.assertIn('did not give', notes[0])
        self.serve = OSError('no route to host')
        chain, notes = pki.fitting_chain(W.pem('leaf'), [W.pem('old')])
        self.assertIn('no route to host', notes[0])

    def test_no_address(self):
        root = W.pem('root')
        self.assertEqual(pki.complete_chain(W.pem('ca2'), [W.pem('old')])[0], [root] and [])
        self.assertIn('names no address', pki.complete_chain(W.pem('ca2'), [W.pem('old')])[1][0])
        self.assertEqual(self.asked, [])

    def test_not_http(self):
        with self.assertRaises(pki.PkiError):
            self._old('file:///etc/passwd')


class Db(object):
    def __init__(self):
        self.ran, self.upd = [], []

    def run(self, sql, args=()):
        self.ran.append((sql, args))

    def update(self, table, rid, fields):
        self.upd.append((table, rid, fields))


class Store(object):
    def __init__(self):
        self.db, self.events = Db(), []

    def add_event(self, kind, text, **kw):
        self.events.append(text)


class Deploy(Fetch, unittest.TestCase):
    def cert(self, chain):
        return {'id': 7, 'name': 'mail', 'version': 3, 'cert_pem': W.pem('leaf'),
                'chain_pem': ''.join(chain)}

    def test_mended_before_it_goes_out(self):
        st, steps = Store(), []
        got = deployer.chain_repaired(st, self.cert([W.pem('old'), W.pem('root')]),
                                      lambda t, lvl='info': steps.append((t, lvl)))
        self.assertTrue(got['chain_pem'].startswith(W.pem('ca2').strip()[:60]))
        self.assertEqual(st.db.ran[0][1][1:], (7, 3))
        self.assertEqual(st.db.upd[0][:2], ('certs', 7))
        self.assertIn('mended', steps[0][0])
        self.assertEqual(len(st.events), 1)

    def test_a_fitting_chain_is_not_touched(self):
        st, steps = Store(), []
        c = self.cert([W.pem('ca2'), W.pem('root')])
        self.assertIs(deployer.chain_repaired(st, c, lambda *a: steps.append(a)), c)
        self.assertEqual((st.db.ran, st.db.upd, steps, self.asked), ([], [], [], []))

    def test_cannot_be_mended_goes_out_as_it_is(self):
        self.serve = OSError('timed out')
        st, steps = Store(), []
        c = self.cert([W.pem('old')])
        self.assertIs(deployer.chain_repaired(st, c, lambda t, lvl='info': steps.append((t, lvl))),
                      c)
        self.assertEqual(steps[0][1], 'warn')
        self.assertIn('Issuing CA', steps[0][0])
        self.assertEqual(st.db.ran, [])


if __name__ == '__main__':
    unittest.main()
