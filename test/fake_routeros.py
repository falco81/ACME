"""A fake MikroTik RouterOS with a CA in /certificate, for the tests of the source mikrotik_ca:
its REST API (/rest/...) and its CLI over SSH (commands, scp of a file) on one state - a
template added, signed by the CA (a real certificate, a real key made "on the router"),
exported as PEM (the key locked with the passphrase given), the files read and removed,
revoked. As RouterOS is described in the manual; nothing of a real router."""
import datetime
import json
import re
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

CURVES = {'prime256v1': ec.SECP256R1, 'secp384r1': ec.SECP384R1, 'secp521r1': ec.SECP521R1}
EKU = {'tls-server': ExtendedKeyUsageOID.SERVER_AUTH, 'tls-client': ExtendedKeyUsageOID.CLIENT_AUTH,
       'code-sign': ExtendedKeyUsageOID.CODE_SIGNING,
       'email-protect': ExtendedKeyUsageOID.EMAIL_PROTECTION}


def ros_unquote(v):
    if v.startswith('"') and v.endswith('"'):
        return re.sub(r'\\(.)', r'\1', v[1:-1])
    return v


def kv(text):
    return {k: ros_unquote(v) for k, v in
            re.findall(r'([a-z][\w-]*)=("(?:[^"\\]|\\.)*"|\S*)', text)}


def when(t):
    return t.strftime('%Y-%m-%d %H:%M:%S')


def make_key(size):
    if size in CURVES:
        return ec.generate_private_key(CURVES[size]())
    return rsa.generate_private_key(public_exponent=65537, key_size=int(size or 2048))


class FakeRouterOS(object):
    def __init__(self, ca='myCA', ca_cn='Test Router CA', version='7.16.1'):
        self.version = version
        self.certs = []                 # REST-like records, with '_key' and '_pem'
        self.files = {}
        self.n = 0
        self.calls = []                 # (how, what)
        self.sign_slow = False          # the REST sign call ends before the router answers
        self.rest_contents = True       # /rest/file gives contents
        self.ca = self._make_ca(ca, ca_cn)
        self.ca_name = ca

    # -- the state -----------------------------------------------------------------------
    def _id(self):
        self.n += 1
        return '*%X' % self.n

    def _make_ca(self, name, cn):
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
                .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False,
                                             False), True)
                .sign(key, hashes.SHA256()))
        rec = {'.id': self._id(), 'name': name, 'common-name': cn, 'key-usage':
               'key-cert-sign,crl-sign', 'trusted': 'true', 'private-key': 'true',
               'issuer': 'CN=%s' % cn, '_key': key, '_cert': cert}
        self._facts(rec)
        self.certs.append(rec)
        return rec

    def _facts(self, rec):
        c = rec['_cert']
        rec['serial-number'] = '%X' % c.serial_number
        rec['fingerprint'] = c.fingerprint(hashes.SHA256()).hex()
        rec['invalid-before'] = when(c.not_valid_before_utc)
        rec['invalid-after'] = when(c.not_valid_after_utc)

    def find(self, name_or_id):
        return next((r for r in self.certs if r['name'] == name_or_id or
                     r['.id'] == name_or_id), None)

    def add(self, props):
        if self.find(props.get('name')):
            raise ValueError('failure: certificate with the same name already exists')
        rec = dict(props, **{'.id': self._id()})
        self.certs.append(rec)
        return rec

    def sign(self, name, ca_name, key=None, crl_host=None):
        if not ca_name:
            return self.sign_self(name, crl_host)
        rec, ca = self.find(name), self.find(ca_name)
        if rec is None or ca is None:
            raise ValueError('no such item')
        # as RouterOS 7: no two signed certificates of one subject (1.0.269)
        for o in self.certs:
            if o is not rec and o.get('common-name') == rec.get('common-name') and \
                    o.get('revoked') != 'true' and '_cert' in o and o.get('organization') == rec.get('organization'):
                raise ValueError('failure: certificate with the same subject exists!')
        key = key or make_key(rec.get('key-size') or '2048')
        now = datetime.datetime.now(datetime.timezone.utc)
        attrs = [x509.NameAttribute(NameOID.COMMON_NAME, rec['common-name'])]
        if rec.get('organization'):
            attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, rec['organization']))
        sans = []
        for part in (rec.get('subject-alt-name') or '').split(','):
            if ':' not in part:
                continue
            t, v = part.split(':', 1)
            if t == 'DNS':
                sans.append(x509.DNSName(v))
            elif t == 'IP':
                import ipaddress
                sans.append(x509.IPAddress(ipaddress.ip_address(v)))
            elif t == 'email':
                sans.append(x509.RFC822Name(v))
        b = (x509.CertificateBuilder().subject_name(x509.Name(attrs))
             .issuer_name(ca['_cert'].subject).public_key(key.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(now - datetime.timedelta(minutes=5))
             .not_valid_after(now + datetime.timedelta(days=int(rec.get('days-valid') or 365))))
        if sans:
            b = b.add_extension(x509.SubjectAlternativeName(sans), False)
        ekus = [EKU[x] for x in (rec.get('key-usage') or '').split(',') if x in EKU]
        if ekus:
            b = b.add_extension(x509.ExtendedKeyUsage(ekus), False)
        if ca.get('ca-crl-host'):
            b = b.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                [x509.UniformResourceIdentifier(self.crl_url(ca))], None, None, None)]), False)
        rec['_cert'] = b.sign(ca['_key'], hashes.SHA256())
        rec['_key'] = key
        rec.update({'issuer': 'CN=%s' % ca['common-name'], 'ca': ca['name'],
                    'private-key': 'true', 'issued': 'true'})
        self._facts(rec)
        return rec

    def sign_self(self, name, crl_host=None):
        """A CA the router makes for itself: /certificate sign NAME [ca-crl-host=...]."""
        rec = self.find(name)
        if rec is None:
            raise ValueError('no such item')
        if 'key-cert-sign' not in (rec.get('key-usage') or ''):
            raise ValueError('not a CA template')
        key = make_key(rec.get('key-size') or '2048')
        now = datetime.datetime.now(datetime.timezone.utc)
        attrs = [x509.NameAttribute(NameOID.COMMON_NAME, rec['common-name'])]
        if rec.get('organization'):
            attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, rec['organization']))
        if rec.get('country'):
            attrs.append(x509.NameAttribute(NameOID.COUNTRY_NAME, rec['country']))
        subj = x509.Name(attrs)
        rec['_cert'] = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj)
                        .public_key(key.public_key()).serial_number(x509.random_serial_number())
                        .not_valid_before(now - datetime.timedelta(minutes=5))
                        .not_valid_after(now + datetime.timedelta(days=int(rec.get('days-valid') or 365)))
                        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
                        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True,
                                                     False, False), True)
                        .sign(key, hashes.SHA256()))
        rec.update({'_key': key, 'issuer': 'CN=%s' % rec['common-name'], 'private-key': 'true',
                    'trusted': 'true'})
        if crl_host:
            rec['ca-crl-host'] = crl_host
        self._facts(rec)
        return rec

    def crl_url(self, ca):
        return 'http://%s/crl/%s.crl' % (ca['ca-crl-host'], ca['serial-number'])

    def crl(self, ca):
        """The CRL of a CA, as the router serves it at its ca-crl-host."""
        now = datetime.datetime.now(datetime.timezone.utc)
        b = (x509.CertificateRevocationListBuilder().issuer_name(ca['_cert'].subject)
             .last_update(now).next_update(now + datetime.timedelta(days=1)))
        for r in self.certs:
            if r.get('revoked') == 'true' and r.get('ca') == ca['name'] and '_cert' in r:
                b = b.add_revoked_certificate(x509.RevokedCertificateBuilder()
                                              .serial_number(r['_cert'].serial_number)
                                              .revocation_date(now).build())
        return b.sign(ca['_key'], hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def http_crl(self, url):
        for r in self.certs:
            if r.get('ca-crl-host') and self.crl_url(r) == url:
                return 200, {'Content-Type': 'application/pkix-crl'}, self.crl(r)
        return 404, {}, b'not found'

    def outside(self, name, cn, sans, with_key=True, by_ca=True):
        """A certificate on the router acme did not make (one signed by hand, imported...)."""
        rec = self.add({'name': name, 'common-name': cn, 'subject-alt-name': ','.join(
            'DNS:' + s for s in sans), 'key-size': 'prime256v1', 'days-valid': '200',
            'key-usage': 'digital-signature,tls-server'})
        if by_ca:
            self.sign(name, self.ca_name)
        else:
            key = ec.generate_private_key(ec.SECP256R1())
            subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
            now = datetime.datetime.now(datetime.timezone.utc)
            rec['_cert'] = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj)
                            .public_key(key.public_key()).serial_number(5)
                            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=9))
                            .sign(key, hashes.SHA256()))
            rec.update({'_key': key, 'issuer': 'CN=%s' % cn, 'private-key': 'true'})
            self._facts(rec)
        if not with_key:
            rec.pop('_key', None)
            rec['private-key'] = 'false'
        return rec

    def export(self, name, fn, pw):
        if getattr(self, 'export_refuse', 0):
            self.export_refuse -= 1
            raise ValueError('failure: not enough permissions (9)')
        rec = self.find(name)
        if rec is None or '_cert' not in rec:
            raise ValueError('no such item')
        self.files[fn + '.crt'] = rec['_cert'].public_bytes(serialization.Encoding.PEM)
        if pw and rec.get('_key') is not None:
            self.files[fn + '.key'] = rec['_key'].private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(pw.encode()))

    def may_remove(self, rec):
        """As RouterOS 7 with a CA that has a CRL (crl_in_use): an issued certificate is not
        removed - only revoked."""
        if rec is not None and getattr(self, 'crl_in_use', False) and '_cert' in rec and \
                rec.get('ca') and not rec.get('authority'):
            raise ValueError('failure: crl in use, issued certificate can only be revoked')

    def revoke(self, name):
        rec = self.find(name)
        if rec is None:
            raise ValueError('no such item')
        rec['revoked'] = 'true'

    def public(self, rec):
        return {k: v for k, v in rec.items() if not k.startswith('_')}

    # -- REST --------------------------------------------------------------------------------
    def rest(self, method, url, body=None, headers=None, *_a):
        u = urllib.parse.urlsplit(url)
        if u.path.startswith('/crl/'):
            self.calls.append(('http', 'GET %s' % u.path))
            return self.http_crl(url)
        path = u.path[len('/rest'):]
        q = urllib.parse.parse_qs(u.query)
        b = json.loads(body) if body else {}
        self.calls.append(('rest', '%s %s' % (method, path)))
        if (headers or {}).get('Authorization', '') != 'Basic YWNtZTpzZWNyZXQ=':
            return self.ans(401, {'error': 401, 'message': 'Unauthorized'})
        try:
            if method == 'GET' and path == '/system/resource':
                return self.ans(200, {'version': self.version, 'board-name': 'RB5009'})
            if method == 'GET' and path == '/certificate':
                return self.ans(200, [self.public(r) for r in self.certs])
            if method == 'PUT' and path == '/certificate':
                return self.ans(201, self.public(self.add(b)))
            if method == 'POST' and path == '/certificate/sign':
                self.sign(b['.id'], b.get('ca'), crl_host=b.get('ca-crl-host'))
                if self.sign_slow:
                    raise TimeoutError('timed out')
                return self.ans(200, [])
            if method == 'POST' and path == '/certificate/export-certificate':
                self.export(b['.id'], b['file-name'], b.get('export-passphrase'))
                return self.ans(200, [])
            if method == 'POST' and path == '/certificate/issued-revoke':
                return self.ans(400, {'error': 400, 'message': 'Bad Request',
                                      'detail': 'no such command'})
            if method == 'POST' and path == '/certificate/revoke':
                self.revoke(b['.id'])
                return self.ans(200, [])
            if method == 'DELETE' and path.startswith('/certificate/'):
                self.may_remove(next((r for r in self.certs
                                      if r['.id'] == path.rsplit('/', 1)[1]), None))
                self.certs = [r for r in self.certs if r['.id'] != path.rsplit('/', 1)[1]]
                return self.ans(204, b'')
            if method == 'GET' and path == '/file':
                name = (q.get('name') or [''])[0]
                if name not in self.files:
                    return self.ans(200, [])
                d = {'.id': '*F' + name, 'name': name, 'size': str(len(self.files[name]))}
                if self.rest_contents:
                    d['contents'] = self.files[name].decode()
                return self.ans(200, [d])
            if method == 'DELETE' and path.startswith('/file/*F'):
                self.files.pop(path[len('/file/*F'):], None)
                return self.ans(204, b'')
        except TimeoutError:
            raise
        except (ValueError, KeyError) as e:
            return self.ans(400, {'error': 400, 'message': 'Bad Request', 'detail': str(e)})
        return self.ans(404, {'error': 404, 'message': 'Not Found'})

    @staticmethod
    def ans(st, data):
        if isinstance(data, (dict, list)):
            data = json.dumps(data).encode()
        return st, {'Content-Type': 'application/json'}, data

    # -- the API (api / api-ssl) ---------------------------------------------------------------
    def api_serve(self, sock):
        """One API connection: sentences in, replies out (until the client closes it)."""
        from acmelib.plugins.issuers.mikrotik_ca import RosApi
        api = RosApi(sock)
        signed_in = False
        try:
            while True:
                try:
                    sen = api.sentence()
                except (ConnectionError, OSError):
                    return
                if not sen:
                    continue
                cmd, attrs, query = sen[0], {}, {}
                for w in sen[1:]:
                    if w.startswith('='):
                        k, _s, v = w[1:].partition('=')
                        attrs[k] = v
                    elif w.startswith('?'):
                        k, _s, v = w[1:].partition('=')
                        query[k] = v
                self.calls.append(('api', cmd, dict(attrs), dict(query)))
                if cmd == '/login':
                    if attrs.get('name') == 'acme' and attrs.get('password') == 'secret':
                        signed_in = True
                        api.send(['!done'])
                    else:
                        api.send(['!trap', '=message=invalid user name or password (6)'])
                        api.send(['!done'])
                    continue
                if not signed_in:
                    api.send(['!fatal', 'not logged in'])
                    return
                for sen_out in self.api_do(cmd, attrs, query):
                    api.send(sen_out)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def api_do(self, cmd, a, q):
        def rows(items):
            return [['!re'] + ['=%s=%s' % (k, v) for k, v in it.items()] for it in items] + \
                [['!done']]

        def trap(msg):
            return [['!trap', '=message=' + msg], ['!done']]

        def need_id(v):
            if not str(v).startswith('*'):
                raise ValueError('invalid internal item number')
            return v
        try:
            if cmd == '/system/resource/print':
                return rows([{'version': self.version, 'board-name': 'RB5009'}])
            if cmd == '/certificate/print':
                got = [self.public(r) for r in self.certs]
                if 'name' in q:
                    got = [r for r in got if r.get('name') == q['name']]
                if a.get('.proplist'):
                    keep = a['.proplist'].split(',')
                    got = [{k: v for k, v in r.items() if k in keep} for r in got]
                return rows(got)
            if cmd == '/certificate/add':
                if self.find(a.get('name')):
                    return trap('failure: certificate with the same name already exists')
                self.add(a)
                return [['!done', '=ret=*X']]
            if cmd == '/certificate/sign':
                rec = self.find(need_id(a['.id']))
                if not a.get('ca') and 'key-cert-sign' not in (rec.get('key-usage') or ''):
                    return trap('failure: CA not found')
                self.sign(rec['name'], a.get('ca'), crl_host=a.get('ca-crl-host'))
                return [['!re', '=progress=done'], ['!done']]
            if cmd == '/certificate/export-certificate':
                rec = self.find(need_id(a['.id']))
                self.export(rec['name'], a['file-name'], a.get('export-passphrase'))
                return [['!done']]
            if cmd == '/certificate/issued-revoke':
                return trap('no such command')
            if cmd == '/certificate/revoke':
                self.revoke(self.find(need_id(a['.id']))['name'])
                return [['!done']]
            if cmd == '/certificate/remove':
                self.may_remove(next((r for r in self.certs if r['.id'] == need_id(a['.id'])),
                                     None))
                self.certs = [r for r in self.certs if r['.id'] != need_id(a['.id'])]
                return [['!done']]
            if cmd == '/file/print':
                name = q.get('name', '')
                if name not in self.files:
                    return rows([])
                d = {'.id': '*F' + name, 'name': name, 'size': str(len(self.files[name]))}
                if self.rest_contents:
                    d['contents'] = self.files[name].decode()
                return rows([d])
            if cmd == '/file/remove':
                self.files.pop(need_id(a['.id'])[2:], None)
                return [['!done']]
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            return trap(str(e) or 'failure')
        return trap('no such command prefix')

    # -- SSH ---------------------------------------------------------------------------------
    def ssh(self, conn):
        self.calls.append(('ssh-conn', dict(conn)))
        return _Session(self)

    def terse(self):
        out = []
        for i, r in enumerate(self.certs):
            flags = ('K' if r.get('private-key') == 'true' else '') + \
                ('A' if 'key-cert-sign' in (r.get('key-usage') or '') else '') + \
                ('I' if r.get('issued') == 'true' else '') + \
                ('R' if r.get('revoked') == 'true' else '') + \
                ('T' if r.get('trusted') == 'true' else '')
            props = ' '.join('%s="%s"' % (k, str(v).replace('"', '\\"'))
                             for k, v in self.public(r).items()
                             if k not in ('.id', 'private-key', 'issued', 'revoked', 'trusted'))
            out.append('%2d %-5s %s' % (i, ' '.join(flags), props))
        return '\n'.join(out) + '\n'

    def cli(self, cmd):
        self.calls.append(('ssh', cmd))
        try:
            if cmd == '/system resource print':
                return 0, '   version: %s (stable)\nboard-name: RB5009\n' % self.version, ''
            if cmd == '/certificate print detail terse without-paging':
                return 0, self.terse(), ''
            m = re.match(r'^/certificate add (.*)$', cmd)
            if m:
                self.add(kv(m.group(1)))
                return 0, '', ''
            m = re.match(r'^/certificate sign ("(?:[^"\\]|\\.)*")( .*)?$', cmd)
            if m:
                a = kv(m.group(2) or '')
                self.sign(ros_unquote(m.group(1)), a.get('ca'), crl_host=a.get('ca-crl-host'))
                return 0, '  progress: done\n', ''
            m = re.match(r'^/certificate export-certificate ("(?:[^"\\]|\\.)*") (.*)$', cmd)
            if m:
                a = kv(m.group(2))
                self.export(ros_unquote(m.group(1)), a['file-name'], a.get('export-passphrase'))
                return 0, '', ''
            m = re.match(r'^/file remove \[find name=("(?:[^"\\]|\\.)*")\]$', cmd)
            if m:
                self.files.pop(ros_unquote(m.group(1)), None)
                return 0, '', ''
            m = re.match(r'^/certificate remove \[find name=("(?:[^"\\]|\\.)*")\]$', cmd)
            if m:
                try:
                    self.may_remove(self.find(ros_unquote(m.group(1))))
                except ValueError as e:
                    return 0, '%s\n' % e, ''
                self.certs = [r for r in self.certs if r['name'] != ros_unquote(m.group(1))]
                return 0, '', ''
            if cmd.startswith('/certificate issued-revoke '):
                return 0, 'bad command name issued-revoke (line 1 column 14)\n', ''
            m = re.match(r'^/certificate revoke ("(?:[^"\\]|\\.)*")$', cmd)
            if m:
                self.revoke(ros_unquote(m.group(1)))
                return 0, '', ''
        except (ValueError, KeyError) as e:
            return 0, 'failure: %s\n' % e, ''
        return 0, 'bad command name\n', ''


class _Session(object):
    def __init__(self, router):
        self.r = router

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def close(self):
        pass

    def run(self, cmd, input=None, timeout=120, check=True):
        return self.r.cli(cmd)

    def get(self, path, via='shell'):
        self.r.calls.append(('ssh-get', '%s %s' % (via, path)))
        if via != 'scp':
            raise AssertionError('RouterOS has no cat: %s' % path)
        if path not in self.r.files:
            from acmelib.plugins.base import PluginError
            raise PluginError('scp: %s: No such file' % path)
        return self.r.files[path]

    def put(self, *a, **k):
        raise AssertionError('nothing is put on the router')
