#!/usr/bin/env python3
"""iRedMail (1.0.218, docs/target-agent.md "iRedMail"): one certificate file of a mail server -
Postfix, Dovecot, nginx and MariaDB all take /etc/pki/tls/certs/iRedMail.crt and its key.

    python3 test/test_iredmail.py

* the agent finds the four services in an iRedMail tree of the test's own (ACME_AGENT_DISCOVER_ROOT):
  nginx's certificate in a template included inside its server, Postfix's listeners read from
  master.cf (smtp and submission on, smtps commented out: the test goes to 587), and says the
  suite (/etc/iredmail-release);
* acme makes one card of them - "iRedMail 1.3.2 - ..." - with one deployment: the two files once,
  every service's test (postfix check, doveconf -n, nginx -t) and every reload (Postfix, Dovecot,
  nginx, MariaDB), the files' modes and owners as they are, the chain without its root;
* each service keeps its own test of what it serves (SMTP 587, IMAPS 993, HTTPS 443, MySQL 3306);
* a deployment's "the root in the chain": leave it out - the certificate, then the intermediates,
  in that order - or as the authority gives it (as before, the default);
* Postfix listeners: 465 (smtps, submissions) tested over TLS at once.

Temporary folders only; no private key read or said.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix='acme-iredmail-')
TREE = os.path.join(TMP, 'tree')
with open(os.path.join(TMP, 'config.json'), 'w') as f:
    f.write('{"node_name": "n1", "upgrade_check": 0}')
os.environ.update(ACME_CONFIG=os.path.join(TMP, 'config.json'), ACME_STATE=TMP, ACME_RUN=TMP,
                  ACME_LOGDIR=TMP, ACME_PLUGINS=os.path.join(TMP, 'plugins'),
                  ACME_AGENT_DISCOVER_ROOT=TREE)
for k in ('ACME_AGENT_ETC', 'ACME_AGENT_STATE', 'ACME_AGENT_ROOT_STATE', 'ACME_AGENT_RUN'):
    os.makedirs(os.path.join(TMP, k), exist_ok=True)
    os.environ[k] = os.path.join(TMP, k)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
try:
    import tmpclean  # noqa: F401,E402
except ImportError:
    from test import tmpclean  # noqa: F401,E402

import acme  # noqa: E402,F401
from acmelib.certs import agent_discover as AD  # noqa: E402
from acmelib.certs import bundle as BU  # noqa: E402
from acmelib.certs import pki  # noqa: E402
from acmelib.plugins.targets import _common as TC  # noqa: E402
from acmelib.plugins.targets import ssh as SSH  # noqa: E402

spec = importlib.util.spec_from_file_location('acme_agent_iredmail',
                                              os.path.join(ROOT, 'deploy', 'agent', 'acme_agent.py'))
AGENT = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AGENT)


def openssl(*args):
    subprocess.run(['openssl'] + list(args), capture_output=True, check=True, cwd=TMP)


def read(name):
    with open(os.path.join(TMP, name)) as f:
        return f.read()


# a root, an intermediate, the server's certificate
openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
        '-keyout', 'root.key', '-out', 'root.pem', '-days', '3650', '-subj', '/CN=Example Root')
with open(os.path.join(TMP, 'ca.ext'), 'w') as f:
    f.write('basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign\n'
            'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n')
with open(os.path.join(TMP, 'leaf.ext'), 'w') as f:
    f.write('basicConstraints=CA:false\nsubjectAltName=DNS:mail.example.test\n'
            'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n')
openssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
        '-keyout', 'int.key', '-out', 'int.csr', '-subj', '/CN=Example Intermediate')
openssl('x509', '-req', '-in', 'int.csr', '-CA', 'root.pem', '-CAkey', 'root.key',
        '-CAcreateserial', '-out', 'int.pem', '-days', '1000', '-extfile', 'ca.ext')
openssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
        '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=mail.example.test')
openssl('x509', '-req', '-in', 'leaf.csr', '-CA', 'int.pem', '-CAkey', 'int.key',
        '-CAcreateserial', '-out', 'leaf.pem', '-days', '200', '-extfile', 'leaf.ext')
LEAF, INT, ROOTC, KEY = read('leaf.pem'), read('int.pem'), read('root.pem'), read('leaf.key')


def put(rel, text, mode=0o644):
    p = os.path.join(TREE, rel.lstrip('/'))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w') as f:
        f.write(text)
    os.chmod(p, mode)


put('/etc/iredmail-release', '1.3.2 MARIADB edition.\n# Get professional support from iRedMail Team\n')
put('/etc/pki/tls/certs/iRedMail.crt', LEAF + INT + ROOTC)
put('/etc/pki/tls/private/iRedMail.key', KEY, 0o644)
put('/etc/postfix/main.cf', 'myhostname = mail.example.test\n'
    'smtpd_tls_key_file = /etc/pki/tls/private/iRedMail.key\n'
    'smtpd_tls_cert_file = /etc/pki/tls/certs/iRedMail.crt\n'
    'smtpd_tls_CAfile = /etc/pki/tls/certs/iRedMail.crt\n'
    'smtpd_tls_security_level = may\n')
put('/etc/postfix/master.cf',
    '#smtp      inet  n       -       n       -       -       smtpd\n'
    'smtp      inet  n       -       n       -       1       postscreen\n'
    'smtpd     pass  -       -       n       -       -       smtpd\n'
    '#submission inet n       -       n       -       -       smtpd\n'
    '#smtps     inet  n       -       n       -       -       smtpd\n'
    '#  -o smtpd_tls_wrappermode=yes\n'
    'pickup     unix  n       -       n       60      1       pickup\n'
    'submission inet n       -       n       -       -       smtpd\n'
    '  -o syslog_name=postfix/submission\n'
    '  -o smtpd_tls_security_level=encrypt\n')
put('/etc/dovecot/dovecot.conf', 'listen = * [::]\nprotocols = pop3 imap sieve lmtp\n'
    'ssl = required\nssl_cert = </etc/pki/tls/certs/iRedMail.crt\n'
    'ssl_key = </etc/pki/tls/private/iRedMail.key\n')
put('/etc/nginx/nginx.conf', 'events {}\nhttp {\n    include /etc/nginx/sites-enabled/*.conf;\n}\n')
put('/etc/nginx/sites-enabled/00-default-ssl.conf',
    'server {\n    listen 443 ssl http2;\n    listen [::]:443 ssl http2;\n'
    '    server_name _;\n    include /etc/nginx/templates/ssl.tmpl;\n}\n')
put('/etc/nginx/templates/ssl.tmpl', 'ssl_protocols TLSv1.2 TLSv1.3;\n'
    'ssl_certificate /etc/pki/tls/certs/iRedMail.crt;\n'
    'ssl_certificate_key /etc/pki/tls/private/iRedMail.key;\n')
put('/etc/my.cnf', '[mysqld]\nbind-address = 127.0.0.1\nssl-cert = /etc/pki/tls/certs/iRedMail.crt\n'
    'ssl-key = /etc/pki/tls/private/iRedMail.key\n')
for unit in ('postfix', 'dovecot', 'nginx', 'mariadb'):
    put('/usr/lib/systemd/system/%s.service' % unit, '[Service]\nExecStart=/bin/true\n')


def discover():
    got = AGENT.discover_linux(AGENT.parse_policy('allow discover\n'), AGENT.DISCOVER_LINUX)
    return AD.clean(json.loads(json.dumps(got)))


def view(got, host='mail.example.test'):
    """What view() makes of it, without a store: each service's prefill, items and test, then the
    sites sharing files and the services sharing a certificate."""
    found = []
    for i, f in enumerate(got['found']):
        f = dict(f, id='%s-%d' % (f['kind'], i))
        f['prefill'] = AD.prefill(f, 'linux')
        f['items'] = AD.items(f, 'linux')
        f['watch'] = AD.watch_of(f, host)
        f['kind_title'] = AD.KIND_TITLES.get(f['kind'], f['kind'])
        found.append(f)
    return AD._together(AD._shared(found, 'linux'), 'linux', got.get('suite'))


class Discovery(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.got = discover()
        cls.cards = view(cls.got)

    def test_four_services_and_the_suite(self):
        self.assertEqual(sorted(f['kind'] for f in self.got['found']),
                         ['dovecot', 'mariadb', 'nginx', 'postfix'])
        self.assertEqual(self.got['suite'], {'name': 'iRedMail', 'version': '1.3.2',
                                             'edition': 'MARIADB edition.'})
        for f in self.got['found']:
            self.assertEqual([x['path'] for x in f['files']], ['/etc/pki/tls/certs/iRedMail.crt',
                                                               '/etc/pki/tls/private/iRedMail.key'])
            self.assertEqual(f['cert']['cn'], 'mail.example.test')
        self.assertNotIn('PRIVATE KEY', json.dumps(self.got))

    def test_postfix_listeners_from_master_cf(self):
        pf = next(f for f in self.got['found'] if f['kind'] == 'postfix')
        self.assertEqual(pf['listen'], ['25 smtp (STARTTLS)', '587 submission (STARTTLS)'])
        self.assertEqual(pf['port'], 587)                   # smtps is commented out
        w = AD.watch_of(pf, 'mail.example.test')
        self.assertEqual((w['kind'], w['port'], w['sni']), ('smtp', 587, 'mail.example.test'))

    def test_one_card_one_deployment(self):
        self.assertEqual(len(self.cards), 1, [c['title'] for c in self.cards])
        card = self.cards[0]
        self.assertTrue(card['title'].startswith('iRedMail 1.3.2 - '), card['title'])
        for t in ('nginx', 'Postfix', 'Dovecot', 'MySQL / MariaDB'):
            self.assertIn(t, card['title'])
        self.assertEqual(card['suite'], 'iRedMail')
        p = card['prefill']
        self.assertEqual(p['preset'], 'custom')
        self.assertEqual(p['chain_root'], 'drop')
        # the two files once, their mode and owner as found (MariaDB reads the key as mysql)
        self.assertEqual(p['outputs'], ['fullchain-pem /etc/pki/tls/certs/iRedMail.crt 0644 root:root',
                                        'key-pem /etc/pki/tls/private/iRedMail.key 0644 root:root'])
        self.assertEqual(sorted(p['test_cmd']), ['doveconf -n >/dev/null', 'nginx -t', 'postfix check'])
        self.assertEqual(sorted(p['reload_cmd']), ['postfix reload', 'systemctl reload dovecot',
                                                   'systemctl reload nginx', 'systemctl restart mariadb'])
        # each service its own test of what it serves, and its own deployment to split off later
        tests = sorted((s['kind'], s['watch']['kind'], s['watch']['port']) for s in card['together'])
        self.assertEqual(tests, [('dovecot', 'imaps', 993), ('mariadb', 'mysql', 3306),
                                 ('nginx', 'tls', 443), ('postfix', 'smtp', 587)])
        for s in card['together']:
            self.assertNotIn('chain_root', s['prefill'])

    def test_no_suite_as_before(self):
        got = dict(self.got)
        got.pop('suite')
        card = view(got)[0]
        self.assertFalse(card['title'].startswith('iRedMail'))
        self.assertNotIn('chain_root', card['prefill'])
        self.assertNotIn('suite', card)


# 1.0.226: iRedMail 1.8.11 (AlmaLinux 9): the same two files, read by Postfix, Dovecot and nginx -
# MariaDB without TLS (its ssl-cert commented out), the key 0600, Postfix's CAfile the system's
# bundle, smtps (465) on, nginx's sites linked from sites-available
TREE18 = os.path.join(TMP, 'tree18')


def put18(rel, text, mode=0o644):
    p = os.path.join(TREE18, rel.lstrip('/'))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w') as f:
        f.write(text)
    os.chmod(p, mode)


put18('/etc/iredmail-release', '1.8.11 MARIADB edition.\n# Get professional support from iRedMail Team\n')
put18('/etc/pki/tls/certs/iRedMail.crt', LEAF + INT)
put18('/etc/pki/tls/private/iRedMail.key', KEY, 0o600)
put18('/etc/pki/tls/certs/ca-bundle.crt', ROOTC)
put18('/etc/postfix/main.cf', 'myhostname = mail.example.test\n'
      'smtpd_tls_key_file = /etc/pki/tls/private/iRedMail.key\n'
      'smtpd_tls_cert_file = /etc/pki/tls/certs/iRedMail.crt\n'
      'smtpd_tls_CAfile = /etc/pki/tls/certs/ca-bundle.crt\n'
      'smtpd_tls_CApath = /etc/pki/tls/certs\n'
      'smtp_tls_CAfile = /etc/pki/tls/certs/ca-bundle.crt\n')
put18('/etc/postfix/master.cf',
      'smtp      inet  n       -       n       -       1       postscreen\n'
      'smtpd     pass  -       -       n       -       -       smtpd\n'
      'submission inet n       -       n       -       -       smtpd\n'
      '  -o syslog_name=postfix/submission\n'
      'smtps     inet  n       -       n       -       -       smtpd\n'
      '  -o syslog_name=postfix/smtps\n  -o smtpd_tls_wrappermode=yes\n')
put18('/etc/dovecot/dovecot.conf', 'listen = * [::]\nprotocols = pop3 imap sieve lmtp\n'
      'ssl = required\nssl_min_protocol = TLSv1.2\n'
      'ssl_cert = </etc/pki/tls/certs/iRedMail.crt\n'
      'ssl_key = </etc/pki/tls/private/iRedMail.key\n')
put18('/etc/nginx/nginx.conf', 'events {}\nhttp {\n    include /etc/nginx/conf-enabled/*.conf;\n'
      '    include /etc/nginx/sites-enabled/*.conf;\n}\n')
put18('/etc/nginx/sites-available/00-default-ssl.conf',
      'server {\n    listen 443 ssl http2;\n    listen [::]:443 ssl http2;\n'
      '    server_name _;\n    include /etc/nginx/templates/misc.tmpl;\n'
      '    include /etc/nginx/templates/ssl.tmpl;\n}\n')
put18('/etc/nginx/sites-available/00-default.conf',
      'server {\n    listen 80;\n    listen [::]:80;\n    server_name _;\n    return 301 https://$host$request_uri;\n}\n')
os.makedirs(os.path.join(TREE18, 'etc/nginx/sites-enabled'), exist_ok=True)
for n in ('00-default-ssl.conf', '00-default.conf'):
    os.symlink('../sites-available/' + n, os.path.join(TREE18, 'etc/nginx/sites-enabled', n))
put18('/etc/nginx/templates/misc.tmpl', 'location = /favicon.ico { log_not_found off; }\n')
put18('/etc/nginx/templates/ssl.tmpl', 'ssl_protocols TLSv1.2 TLSv1.3;\n'
      'ssl_certificate /etc/pki/tls/certs/iRedMail.crt;\n'
      'ssl_certificate_key /etc/pki/tls/private/iRedMail.key;\n')
put18('/etc/my.cnf', '[mysqld]\nbind-address = 127.0.0.1\n#ssl-ca =\n#ssl-cert =\n#ssl-key =\n')
for unit in ('postfix', 'dovecot', 'nginx', 'mariadb'):
    put18('/usr/lib/systemd/system/%s.service' % unit, '[Service]\nExecStart=/bin/true\n')


class Version18(unittest.TestCase):
    """iRedMail 1.8.11 found as it is - no MariaDB, no other change of the deployment."""

    @classmethod
    def setUpClass(cls):
        was = AGENT.DISCOVER_ROOT
        AGENT.DISCOVER_ROOT = TREE18
        try:
            cls.got = discover()
        finally:
            AGENT.DISCOVER_ROOT = was
        cls.cards = view(cls.got)

    def test_three_services(self):
        self.assertEqual(sorted(f['kind'] for f in self.got['found']), ['dovecot', 'nginx', 'postfix'])
        self.assertEqual(self.got['suite']['version'], '1.8.11')
        pf = next(f for f in self.got['found'] if f['kind'] == 'postfix')
        self.assertEqual(pf['listen'], ['25 smtp (STARTTLS)', '465 smtps (TLS)',
                                        '587 submission (STARTTLS)'])
        for f in self.got['found']:      # the system's CA bundle is no file of the deployment
            self.assertEqual([x['path'] for x in f['files']], ['/etc/pki/tls/certs/iRedMail.crt',
                                                               '/etc/pki/tls/private/iRedMail.key'])
        self.assertNotIn('PRIVATE KEY', json.dumps(self.got))

    def test_one_card_without_mariadb(self):
        self.assertEqual(len(self.cards), 1, [c['title'] for c in self.cards])
        card = self.cards[0]
        self.assertTrue(card['title'].startswith('iRedMail 1.8.11 - '), card['title'])
        self.assertNotIn('MariaDB', card['title'])
        p = card['prefill']
        self.assertEqual(p['chain_root'], 'drop')
        self.assertEqual(p['outputs'], ['fullchain-pem /etc/pki/tls/certs/iRedMail.crt 0644 root:root',
                                        'key-pem /etc/pki/tls/private/iRedMail.key 0600 root:root'])
        self.assertEqual(sorted(p['test_cmd']), ['doveconf -n >/dev/null', 'nginx -t', 'postfix check'])
        self.assertEqual(sorted(p['reload_cmd']), ['postfix reload', 'systemctl reload dovecot',
                                                   'systemctl reload nginx'])

    def test_old_deployment_said_and_made_right(self):
        # the deployment made for 1.3.2 (MariaDB restarted) on a server that is 1.8.11 now
        card = dict(self.cards[0], cert={'managed': {'id': 7, 'current': True}})
        old = {'outputs': 'fullchain-pem /etc/pki/tls/certs/iRedMail.crt 0644 root:root\n'
                          'key-pem /etc/pki/tls/private/iRedMail.key 0644 root:root',
               'test_cmd': 'postfix check\ndoveconf -n >/dev/null\nnginx -t',
               'reload_cmd': 'postfix reload\nsystemctl reload dovecot\nsystemctl reload nginx\n'
                             'systemctl restart mariadb'}

        class Db(object):
            def rows(self, q, a=()):
                return [{'id': 3, 'options': json.dumps(old)}] if a == (7, 'mail') else []

        class St(object):
            db = Db()
        AD.deploy_diff(St(), {'name': 'mail'}, [card])
        self.assertEqual(card['deploy_diff'], {
            'id': 3, 'extra': ['systemctl restart mariadb'], 'missing': [],
            'files': [{'was': 'key-pem /etc/pki/tls/private/iRedMail.key 0644 root:root',
                       'now': 'key-pem /etc/pki/tls/private/iRedMail.key 0600 root:root'}]})
        # the same deployment on a server still 1.3.2: nothing said
        c13 = dict(view(discover())[0], cert={'managed': {'id': 7, 'current': True}})
        AD.deploy_diff(St(), {'name': 'mail'}, [c13])
        self.assertNotIn('deploy_diff', c13)


    def test_fix_saves_the_deployment(self):
        # the old deployment made right by the card: MariaDB out, the key 0600 - the rest kept
        import time
        import acmelib.engine as E
        from acmelib.certs import store as S
        st = E.Storage(E.open_db())
        t = time.time()
        cid = st.db.insert('certs', {'name': 'mail18', 'cn': 'mail.example.test', 'created': t,
                                     'names': '["mail.example.test"]', 'state': 'ok', 'version': 0})
        st.db.insert('cert_targets', {'name': 'mail18', 'kind': 'agent', 'config': '{}',
                                      'enabled': 1, 'created': t})
        old = {'outputs': 'fullchain-pem /etc/pki/tls/certs/iRedMail.crt 0644 root:root\n'
                          'key-pem /etc/pki/tls/private/iRedMail.key 0644 root:root',
               'test_cmd': 'postfix check\ndoveconf -n >/dev/null\nnginx -t',
               'reload_cmd': 'postfix reload\nsystemctl reload dovecot\nsystemctl reload nginx\n'
                             'systemctl restart mariadb', 'chain_root': 'drop'}
        dep = st.db.insert('cert_deploys', {'cert_id': cid, 'target': 'mail18', 'enabled': 1,
                                            'options': json.dumps(old), 'state': 'ok',
                                            'created': t, 'position': 0})
        card = dict(self.cards[0], cert={'managed': {'id': cid, 'current': True}})
        row = S.plugin_row(st, 'target', 'mail18')
        AD.deploy_diff(st, row, [card])
        self.assertEqual(card['deploy_diff']['id'], dep)
        saved = (AD.cached, AD.view)
        AD.cached = lambda store, r: {'found': []}
        AD.view = lambda store, r, got, by='': {'found': [card]}
        try:
            AD.deploy_fix(st, row, dep, 'test', True)
        finally:
            AD.cached, AD.view = saved
        o = S.jload(st.db.row('SELECT options FROM cert_deploys WHERE id = ?', (dep,))['options'], {})
        self.assertNotIn('mariadb', o['reload_cmd'])
        self.assertEqual(sorted(o['reload_cmd'].split('\n')), ['postfix reload', 'systemctl reload dovecot',
                                                               'systemctl reload nginx'])
        self.assertIn('iRedMail.key 0600 root:root', o['outputs'])
        self.assertIn('iRedMail.crt 0644 root:root', o['outputs'])
        self.assertEqual(o['chain_root'], 'drop')
        card2 = dict(self.cards[0], cert={'managed': {'id': cid, 'current': True}})
        AD.deploy_diff(st, row, [card2])
        self.assertNotIn('deploy_diff', card2)          # it matches now


class PostfixListeners(unittest.TestCase):

    def listen(self, master):
        put('/etc/postfix/master.cf', master)
        try:
            return AGENT._postfix_listen(AGENT._Disc(AGENT.parse_policy('allow discover\n')))
        finally:
            put('/etc/postfix/master.cf', 'smtp      inet  n       -       n       -       1       postscreen\n'
                'submission inet n       -       n       -       -       smtpd\n')

    def test_smtps_on(self):
        listen, port = self.listen('smtp inet n - n - - smtpd\nsmtps inet n - n - - smtpd\n'
                                   '  -o smtpd_tls_wrappermode=yes\n')
        self.assertEqual((listen, port), (['25 smtp (STARTTLS)', '465 smtps (TLS)'], 465))
        w = AD.watch_of({'kind': 'postfix', 'port': port, 'listen': listen,
                         'names': ['mail.example.test']}, 'h')
        self.assertEqual((w['kind'], w['port']), ('smtps', 465))

    def test_only_25_and_none(self):
        self.assertEqual(self.listen('smtp inet n - n - 1 postscreen\n'), (['25 smtp (STARTTLS)'], 25))
        self.assertEqual(self.listen('# nothing\n'), ([], 0))
        w = AD.watch_of({'kind': 'postfix', 'port': 0}, 'h')
        self.assertEqual((w['kind'], w['port']), ('smtp', 25))      # as before
        w = AD.watch_of({'kind': 'postfix', 'port': 465, 'listen': []}, 'h')
        self.assertEqual((w['kind'], w['port']), ('smtp', 25))      # an older agent's 465


class ChainWithoutRoot(unittest.TestCase):

    def bundle(self):
        return BU.CertBundle('mail', LEAF, KEY, [INT, ROOTC])

    def test_without_root(self):
        b = self.bundle()
        self.assertEqual(len(b.chain_pems), 2)
        n = TC.without_root(b)
        self.assertEqual([pki.cert_info(c)['cn'] for c in pki.certs_in(n.as_format('fullchain-pem').decode())],
                         ['mail.example.test', 'Example Intermediate'])
        self.assertEqual(len(pki.certs_in(n.as_format('combined-pem').decode())), 2)
        self.assertEqual(len(b.chain_pems), 2)                      # the bundle itself as it was
        no_root = BU.CertBundle('mail', LEAF, KEY, [INT])
        self.assertIs(TC.without_root(no_root), no_root)

    def test_deployment_option(self):
        t = SSH.SshTarget({'host': 'h', 'user': 'u'}, None)
        outs = ['fullchain-pem /etc/pki/tls/certs/iRedMail.crt 0644 root:root',
                'key-pem /etc/pki/tls/private/iRedMail.key 0644 root:root']
        b = self.bundle()
        keep = t.render(b, t.resolved(b, {'outputs': outs}))
        drop = t.render(b, t.resolved(b, {'outputs': outs, 'chain_root': 'drop'}))
        self.assertEqual(keep[0].count(b'BEGIN CERTIFICATE'), 3)    # as before: as given
        self.assertEqual(drop[0].count(b'BEGIN CERTIFICATE'), 2)
        self.assertTrue(drop[0].decode().startswith(LEAF.strip()[:60]))
        self.assertEqual(keep[1], drop[1])
        f = [x for x in SSH.SshTarget.deploy_fields if x['key'] == 'chain_root'][0]
        self.assertEqual(f['default'], 'keep')


if __name__ == '__main__':
    unittest.main(verbosity=1)
