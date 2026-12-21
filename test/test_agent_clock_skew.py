"""1.0.208: an agent whose clock is behind acme's refused the certificate acme had just made it
("the certificate is not one of the authority this agent pinned" - it was "not yet valid"
there). Checked as of the certificate's start when that is at most a day ahead; a certificate
of another authority, or one starting days later, still refused - with openssl's reason."""
import datetime as DT, os, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'deploy', 'agent'))
import acme_agent as A
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make(subject_key, issuer_key, issuer, cn, start, ca=False):
    b = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(issuer)
         .public_key(subject_key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(start).not_valid_after(start + DT.timedelta(days=30))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    return b.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()


class Skew(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        now = DT.datetime.now(DT.timezone.utc)
        self.ca_key = ec.generate_private_key(ec.SECP256R1())
        self.ca = make(self.ca_key, self.ca_key, name('acme-agents'), 'acme-agents', now - DT.timedelta(days=9), ca=True)
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.key_path = os.path.join(self.d, 'tls.key')
        with open(self.key_path, 'w') as f:
            f.write(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()).decode())
        ca_file = os.path.join(self.d, 'ca.pem')
        with open(ca_file, 'w') as f:
            f.write(self.ca)
        self.was = A.CA_FILE, A.audit
        A.CA_FILE = ca_file
        self.said = []
        A.audit = lambda **kw: self.said.append(kw)
        self.now = now

    def tearDown(self):
        A.CA_FILE, A.audit = self.was

    def leaf(self, ahead, ca_key=None):
        return make(self.key, ca_key or self.ca_key, name('acme-agents'), 'acme-agent-x',
                    self.now + DT.timedelta(seconds=ahead))

    def test_now(self):
        A.check_issued(self.leaf(-60), self.key_path)
        self.assertEqual(self.said, [])

    def test_clock_behind(self):
        A.check_issued(self.leaf(600), self.key_path)          # this machine 10 minutes behind
        self.assertIn('behind', self.said[0]['said'])

    def test_too_far_ahead(self):
        with self.assertRaises(A.Refused) as e:
            A.check_issued(self.leaf(3 * 86400), self.key_path)
        self.assertIn('not yet valid', str(e.exception))

    def test_other_authority(self):
        other = ec.generate_private_key(ec.SECP256R1())
        with self.assertRaises(A.Refused) as e:
            A.check_issued(self.leaf(600, other), self.key_path)
        self.assertIn('not one of the authority', str(e.exception))


if __name__ == '__main__':
    unittest.main()
