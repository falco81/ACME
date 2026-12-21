"""The agent's install.sh checks the package signature also where openssl has no -rawin (1.0.201).

OpenSSL 1.1.1 (RHEL 8, Ubuntu 20.04) cannot check an Ed25519 signature from the command line,
so `install.sh` refused every signed package there: "the package's signature is not acme's
release key". It now falls back to the agent's own RFC 8032 code. These tests run the check
part of install.sh with an openssl that refuses -rawin, for a good and a tampered signature.
"""
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT = os.path.join(ROOT, 'deploy', 'agent')
OPENSSL = shutil.which('openssl')

OLD_OPENSSL = '''#!/bin/bash
for a in "$@"; do
  if [ "$a" = "-rawin" ]; then echo "pkeyutl: Option unknown option -rawin" >&2; exit 1; fi
done
exec %s "$@"
''' % OPENSSL


@unittest.skipUnless(OPENSSL, 'openssl is needed')
class InstallSignature(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.pkg = os.path.join(self.tmp, 'pkg')
        os.makedirs(os.path.join(self.pkg, 'release-keys'))
        for f in ('acme_agent.py', 'install.sh'):
            shutil.copy(os.path.join(AGENT, f), self.pkg)
        key = os.path.join(self.tmp, 'k.pem')
        subprocess.run([OPENSSL, 'genpkey', '-algorithm', 'ed25519', '-out', key], check=True,
                       capture_output=True)
        subprocess.run([OPENSSL, 'pkey', '-in', key, '-pubout', '-out',
                        os.path.join(self.pkg, 'release-keys', 'acme-test-1.pub')], check=True)
        lines = []
        for f in ('acme_agent.py', 'install.sh'):
            h = hashlib.sha256(open(os.path.join(self.pkg, f), 'rb').read()).hexdigest()
            lines.append('%s  %s\n' % (h, f))
        man = os.path.join(self.pkg, 'MANIFEST')
        open(man, 'w').write(''.join(lines))
        subprocess.run([OPENSSL, 'pkeyutl', '-sign', '-inkey', key, '-rawin', '-in', man,
                        '-out', man + '.sig'], check=True)
        # only the check: install.sh up to the line after it, without the systemd need
        src = open(os.path.join(self.pkg, 'install.sh')).read().split('\n')
        out = []
        for line in src:
            if 'systemd is needed' in line:
                continue
            out.append(line)
            if 'say "note: the package is not signed' in line:
                break
        out.append('fi; fi; echo CHECKED')
        open(os.path.join(self.pkg, 'check-only.sh'), 'w').write('\n'.join(out) + '\n')
        self.bin = os.path.join(self.tmp, 'bin')
        os.makedirs(self.bin)
        p = os.path.join(self.bin, 'openssl')
        open(p, 'w').write(OLD_OPENSSL)
        os.chmod(p, 0o755)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_check(self, old=True):
        env = dict(os.environ)
        if old:
            env['PATH'] = self.bin + ':' + env['PATH']
        return subprocess.run(['bash', 'check-only.sh'], cwd=self.pkg, env=env,
                              capture_output=True, text=True, timeout=120)

    def test_old_openssl_good_signature(self):
        r = self.run_check()
        self.assertIn('the package is signed by acme-test-1', r.stdout + r.stderr)
        self.assertIn('CHECKED', r.stdout)

    def test_old_openssl_tampered_signature(self):
        sig = os.path.join(self.pkg, 'MANIFEST.sig')
        b = bytearray(open(sig, 'rb').read())
        b[5] ^= 1
        open(sig, 'wb').write(bytes(b))
        r = self.run_check()
        self.assertIn("the package's signature is not acme's release key", r.stdout + r.stderr)
        self.assertNotIn('CHECKED', r.stdout)

    def test_old_openssl_other_key(self):
        other = os.path.join(self.tmp, 'o.pem')
        subprocess.run([OPENSSL, 'genpkey', '-algorithm', 'ed25519', '-out', other], check=True,
                       capture_output=True)
        subprocess.run([OPENSSL, 'pkey', '-in', other, '-pubout', '-out',
                        os.path.join(self.pkg, 'release-keys', 'acme-test-1.pub')], check=True)
        r = self.run_check()
        self.assertIn("the package's signature is not acme's release key", r.stdout + r.stderr)

    def test_new_openssl_still_good(self):
        r = self.run_check(old=False)
        self.assertIn('the package is signed by acme-test-1', r.stdout + r.stderr)


if __name__ == '__main__':
    unittest.main()
