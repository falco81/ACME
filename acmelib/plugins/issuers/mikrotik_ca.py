# -*- coding: utf-8 -*-
"""
MikroTik RouterOS as a certificate authority: certificates signed by a CA kept on the router
(/certificate), reached through the REST API (RouterOS 7) or over SSH (RouterOS 6 and 7) -
the way chosen in the source's settings. The router makes the key: acme adds a template,
has the CA sign it, exports the certificate and its key (PEM, the key locked with a one-time
passphrase), reads the two files and deletes them from the router.

    REST (RouterOS 7)                              SSH (the CLI)
    PUT  /rest/certificate {name, common-name,     /certificate add name=.. common-name=..
         subject-alt-name, key-size, days-valid,       subject-alt-name=DNS:a,IP:b key-size=..
         key-usage}                                    days-valid=.. key-usage=..
    POST /rest/certificate/sign {.id, ca}          /certificate sign "name" ca="CA"
    POST /rest/certificate/export-certificate      /certificate export-certificate "name"
         {.id, type: pem, export-passphrase,           type=pem export-passphrase=..
          file-name}                                   file-name=..
    GET  /rest/file?name=..  (contents)            scp <router>:<file> (the file itself)
    DELETE /rest/file/<id>                         /file remove [find name=..]
    GET  /rest/certificate                         /certificate print detail terse without-paging

Import from a source lists the certificates the CA signed (or every one that is not a CA, with
no CA named) and brings each in with its private key, where the router holds it. Revocation:
/certificate issued-revoke, or revoke where that is the command of the version.

Checked against api-docs/mikrotik/notes.md (the user's collection: RouterOS manual, CLI
reference 7.24-7.26, changelogs) as the MikroTik target is, and the RouterOS manual:
    https://help.mikrotik.com/docs/spaces/ROS/pages/2555969/Certificates
    https://help.mikrotik.com/docs/spaces/ROS/pages/47579162/REST+API

Less certain:
    - the REST shapes are the manual's general mapping (PUT adds, POST runs a command with the
      record's .id), not examples of /certificate;
    - a long signing (an RSA 4096 key) may outlast the REST call: acme then waits for the
      certificate to show its issuer;
    - /rest/file gives a file's contents only while it is small (a few KB - a key and a
      certificate are): a larger one needs SSH;
    - revoking: issued-revoke (RouterOS 6) or revoke (7) - acme tries both;
    - the dates RouterOS prints are in the router's time zone (only the list shows them; the
      certificate itself is read for its own).
"""
from __future__ import annotations

import hashlib
import re
import secrets
import socket
import ssl
import time

from acmelib.certs import pki
from acmelib.plugins.base import Issuer, PluginError, field
from acmelib.plugins.issuers import _source_common as sc

# How the API connection is made (1.0.256) - the tests put their own here.
OPEN = socket.create_connection


class RosApi(object):
    """The RouterOS API (api 8728 / api-ssl 8729): sentences of words, each word its length
    then its bytes; replies !re (a row), !done, !trap (refused), !fatal."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b''

    @staticmethod
    def enc_len(n):
        if n < 0x80:
            return bytes([n])
        if n < 0x4000:
            return (n | 0x8000).to_bytes(2, 'big')
        if n < 0x200000:
            return (n | 0xC00000).to_bytes(3, 'big')
        if n < 0x10000000:
            return (n | 0xE0000000).to_bytes(4, 'big')
        return b'\xf0' + n.to_bytes(4, 'big')

    def send(self, words):
        out = b''
        for w in words:
            b = w.encode('utf-8')
            out += self.enc_len(len(b)) + b
        self.sock.sendall(out + b'\x00')

    def _take(self, n):
        while len(self.buf) < n:
            got = self.sock.recv(65536)
            if not got:
                raise ConnectionError('the router closed the connection')
            self.buf += got
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _word(self):
        c = self._take(1)[0]
        if c < 0x80:
            n = c
        elif c < 0xC0:
            n = ((c & 0x3F) << 8) | self._take(1)[0]
        elif c < 0xE0:
            n = ((c & 0x1F) << 16) | int.from_bytes(self._take(2), 'big')
        elif c < 0xF0:
            n = ((c & 0x0F) << 24) | int.from_bytes(self._take(3), 'big')
        else:
            n = int.from_bytes(self._take(4), 'big')
        return self._take(n).decode('utf-8', 'replace')

    def sentence(self):
        words = []
        while True:
            w = self._word()
            if w == '':
                return words
            words.append(w)

    def talk(self, words):
        """Rows ([{attr: value}]) of a command, or ('trap', message)."""
        self.send(words)
        rows, trap, done = [], None, None
        while True:
            sen = self.sentence()
            if not sen:
                continue
            attrs = {}
            for w in sen[1:]:
                if w.startswith('='):
                    k, _sep, v = w[1:].partition('=')
                    attrs[k] = v
            if sen[0] == '!re':
                rows.append(attrs)
            elif sen[0] == '!trap':
                trap = attrs.get('message') or 'refused'
            elif sen[0] == '!fatal':
                raise ConnectionError(' '.join(sen[1:]) or 'fatal')
            elif sen[0] == '!done':
                done = attrs
                break
        return rows, trap, done


def api_job(fn):
    """A job of the plugin on one API session (1.0.261)."""
    import functools

    @functools.wraps(fn)
    def run(self, *a, **k):
        with self.api_session():
            return fn(self, *a, **k)
    return run


class _Gone(Exception):
    """A kept API session found closed."""


class RosApiMixin(object):
    """The RouterOS API for a module whose settings are host, user, password, api_tls,
    api_port, verify_tls, ca_pem, timeout: the REST calls (method, path, body) said in the
    API's words - the source and the target (1.0.257) alike."""

    def _api_open(self):
        host = str(self.c('host') or '').strip()
        if not host:
            raise PluginError('the router\'s address is not set', retry=False)
        tls = sc.as_bool(self.c('api_tls'), True)
        port = int(self.c('api_port') or (8729 if tls else 8728))
        verify = sc.as_bool(self.c('verify_tls'), True)
        tmo = int(self.c('timeout') or 60)
        opener = getattr(self, 'api_opener', None) or OPEN

        def connect():
            try:
                return opener((host.strip('[]'), port), tmo)
            except OSError as e:
                raise PluginError('%s:%d could not be reached: %s - the %s service of the router '
                                  '(IP → Services), its port here as API port; or choose REST or '
                                  'SSH' % (host, port, e, 'api-ssl' if tls else 'api'))
        if not tls:
            sock = connect()
        else:
            # 1.0.260: an api-ssl with a certificate refuses a client that offers the anonymous
            # ciphers first - plain TLS first, the anonymous one (no certificate bound) after
            ways = ['default'] if verify else ['default', 'anon']
            err = None
            for way in ways:
                raw = connect()
                if verify:
                    tctx = ssl.create_default_context()
                    if self.c('ca_pem'):
                        tctx.load_verify_locations(cadata=str(self.c('ca_pem')))
                else:
                    tctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    tctx.check_hostname = False
                    tctx.verify_mode = ssl.CERT_NONE
                    try:
                        if way == 'anon':
                            tctx.set_ciphers('aNULL:@SECLEVEL=0')
                            tctx.maximum_version = ssl.TLSVersion.TLSv1_2
                        else:
                            tctx.set_ciphers('DEFAULT:@SECLEVEL=0')
                        tctx.minimum_version = ssl.TLSVersion.TLSv1_2
                    except (ssl.SSLError, ValueError):
                        pass
                try:
                    sock = tctx.wrap_socket(raw, server_hostname=host.strip('[]'))
                    err = None
                    break
                except (ssl.SSLError, OSError) as e:
                    raw.close()
                    err = e
            if err is not None:
                hint = ('turn off "Check the device\'s certificate" for an api-ssl with no '
                        'certificate (or its own), or give its CA' if verify else
                        'the api-ssl service is on that port?')
                raise PluginError('%s:%d: TLS refused - %s - %s' % (host, port, err, hint),
                                  retry=False)
        sock.settimeout(tmo)
        api = RosApi(sock)
        try:
            rows, trap, done = api.talk(['/login', '=name=%s' % (self.c('user') or ''),
                                         '=password=%s' % (self.c('password') or '')])
            if not trap and done and done.get('ret'):           # before RouterOS 6.43
                ch = bytes.fromhex(done['ret'])
                md = hashlib.md5(b'\x00' + str(self.c('password') or '').encode() + ch)
                rows, trap, done = api.talk(['/login', '=name=%s' % (self.c('user') or ''),
                                             '=response=00' + md.hexdigest()])
        except (OSError, ConnectionError, ValueError) as e:
            sock.close()
            raise PluginError('%s:%d: the router did not answer the sign-in: %s' % (
                host, port, e))
        if trap:
            sock.close()
            raise PluginError('the router refused the sign-in of %s: %s (the user, the '
                              'password, or its group lacks the policy "api")' % (
                                  self.c('user'), trap), retry=False)
        return api

    def _api_id(self, api, base, val):
        val = str(val or '')
        if val.startswith('*'):
            return val
        rows, trap, _d = api.talk([base + '/print', '?name=' + val, '=.proplist=.id'])
        if trap or not rows or not rows[0].get('.id'):
            raise PluginError('the router has nothing called %s in %s' % (val, base))
        return rows[0]['.id']

    # 1.0.261: one API session for a whole job (a deployment, a test, an issue) - signed
    # in once, not for every command; closed at the job's end (api_session) or when the
    # plugin is let go
    def api_session(self):
        mixin = self

        class _S(object):
            def __enter__(self):
                mixin._api_depth = getattr(mixin, '_api_depth', 0) + 1
                return mixin

            def __exit__(self, *a):
                mixin._api_depth -= 1
                if mixin._api_depth <= 0:
                    mixin._api_close()
        return _S()

    def _api_close(self):
        live = getattr(self, '_api_live', None)
        self._api_live = None
        if live is not None:
            try:
                live.sock.close()
            except OSError:
                pass

    def _api_conn(self):
        live = getattr(self, '_api_live', None)
        if live is None:
            live = self._api_open()
            if getattr(self, '_api_depth', 0) > 0:
                self._api_live = live
        return live

    def _api(self, method, path, body, what, ok=None):
        try:
            return self._api_once(method, path, body, what, ok)
        except _Gone:
            # a kept session the router closed meanwhile: once more on a new one
            self._api_close()
            return self._api_once(method, path, body, what, ok)

    def _api_once(self, method, path, body, what, ok=None):
        path, _q, query = path.partition('?')
        kept = getattr(self, '_api_live', None) is not None
        api = self._api_conn()
        keep = getattr(self, '_api_live', None) is api
        try:
            if method == 'GET':
                words = [path + '/print'] + ['?%s' % x for x in query.split('&') if x]
            elif method == 'PUT':
                words = [path + '/add'] + ['=%s=%s' % (k, v) for k, v in (body or {}).items()]
            elif method == 'DELETE':
                base, _s, iid = path.rpartition('/')
                words = [base + '/remove', '=.id=%s' % iid]
            elif method == 'PATCH':                     # a record changed (the target)
                base, _s, iid = path.rpartition('/')
                words = [base + '/set', '=.id=%s' % self._api_id(api, base, iid)] + \
                    ['=%s=%s' % (k, v) for k, v in (body or {}).items()]
            else:
                base = path.rsplit('/', 1)[0]
                words = [path]
                for k, v in (body or {}).items():
                    if k == '.id':
                        v = self._api_id(api, base, v)
                    words.append('=%s=%s' % (k, v))
            if path.endswith('/sign'):
                api.sock.settimeout(max(600, int(self.c('timeout') or 60)))
            try:
                rows, trap, _done = api.talk(words)
            except (OSError, ConnectionError) as e:
                if kept:
                    raise _Gone()
                raise PluginError('the router (%s) does not answer: %s' % (what or path, e))
            finally:
                if path.endswith('/sign'):
                    api.sock.settimeout(int(self.c('timeout') or 60))
            if trap:
                if ok is not None and 400 in ok:        # a refusal the caller lets pass
                    return []
                raise PluginError('the router (%s): %s' % (what or path, trap),
                                  detail=' '.join(words[:1]))
            if path == '/system/resource':
                return rows[0] if rows else {}
            return rows
        finally:
            if not keep:
                try:
                    api.sock.close()
                except OSError:
                    pass


KEY_SIZES = {'ec-256': 'prime256v1', 'ec-384': 'secp384r1', 'rsa-2048': '2048',
             'rsa-4096': '4096'}
EKU = {'serverAuth': 'tls-server', 'clientAuth': 'tls-client', 'codeSigning': 'code-sign',
       'emailProtection': 'email-protect', 'timeStamping': 'timestamp',
       'OCSPSigning': 'ocsp-sign'}
SUBJECT = (('O', 'organization'), ('OU', 'unit'), ('C', 'country'), ('ST', 'state'),
           ('L', 'locality'))
MONTHS = {m: i + 1 for i, m in enumerate(('jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul',
                                          'aug', 'sep', 'oct', 'nov', 'dec'))}


def ros_str(s):
    return '"%s"' % str(s).replace('\\', '\\\\').replace('"', '\\"').replace('$', '\\$')


def truthy(v):
    return str(v).strip().lower() in ('true', 'yes', '1')


def ros_time(v):
    """'2027-12-24 10:00:00' (RouterOS 7.10+) or 'dec/24/2027 10:00:00' -> epoch (UTC taken)."""
    s = str(v or '').strip()
    m = re.match(r'^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)', s)
    if m:
        y, mo, d, hh, mm, ss = (int(x) for x in m.groups())
    else:
        m = re.match(r'^([a-z]{3})/(\d\d)/(\d{4}) (\d\d):(\d\d):(\d\d)', s, re.I)
        if not m or m.group(1).lower() not in MONTHS:
            return None
        mo = MONTHS[m.group(1).lower()]
        d, y, hh, mm, ss = (int(x) for x in m.groups()[1:])
    import calendar
    try:
        return calendar.timegm((y, mo, d, hh, mm, ss, 0, 0, 0))
    except (ValueError, OverflowError):
        return None


def parse_terse(out):
    """/certificate print detail terse without-paging -> [{prop: value, 'flags': 'KAT'}]."""
    rows = []
    for line in str(out or '').splitlines():
        line = line.rstrip()
        m = re.match(r'^\s*\d+\s+([A-Z ]*?)\s*(?=[a-z][\w-]*=)', line)
        if not m:
            continue
        d = {'flags': m.group(1).replace(' ', '')}
        for k, v in re.findall(r'([a-z][\w-]*)=("(?:[^"\\]|\\.)*"|\S*)', line[m.end():]):
            if v.startswith('"'):
                v = re.sub(r'\\(.)', r'\1', v[1:-1])
            d[k] = v
        rows.append(d)
    return rows


def norm(rec):
    """A certificate of the router, REST or the CLI alike: the facts acme uses."""
    flags = str(rec.get('flags') or '')
    ku = str(rec.get('key-usage') or '')
    return {
        'id': str(rec.get('.id') or ''),
        'name': str(rec.get('name') or ''),
        'cn': str(rec.get('common-name') or ''),
        'san': str(rec.get('subject-alt-name') or ''),
        'issuer': str(rec.get('issuer') or ''),
        'signed_by': str(rec.get('ca') or '') if not truthy(rec.get('ca')) else '',
        'serial': re.sub(r'[^0-9A-Fa-f]', '', str(rec.get('serial-number') or '')).upper(),
        'fingerprint': str(rec.get('fingerprint') or ''),
        'not_before': ros_time(rec.get('invalid-before')),
        'not_after': ros_time(rec.get('invalid-after')),
        'key': 'K' in flags or truthy(rec.get('private-key')),
        'ca': 'A' in flags or truthy(rec.get('authority')) or truthy(rec.get('ca')) or
              'key-cert-sign' in ku,
        'revoked': 'R' in flags or truthy(rec.get('revoked')),
        'expired': 'E' in flags or truthy(rec.get('expired')),
        'template': not (rec.get('fingerprint') or rec.get('serial-number')),
        'crl_host': str(rec.get('ca-crl-host') or ''),
    }


def san_names(san):
    out = []
    for part in str(san or '').split(','):
        part = part.strip()
        if ':' in part:
            t, v = part.split(':', 1)
            if t.strip().upper() in ('DNS', 'IP') and v.strip():
                out.append(v.strip())
    return out


class MikroTikCaIssuer(RosApiMixin, Issuer):
    kind = 'mikrotik_ca'
    discovery = True                # the CAs of the router (1.0.254)
    title = 'MikroTik RouterOS CA'
    vendor = 'MikroTik'
    description = ('Certificates signed by a CA kept on a MikroTik router, through its REST API '
                   '(RouterOS 7) or over SSH: the router makes the key, acme brings the '
                   'certificate and the key; Import from a source brings in what it signed, '
                   'keys included.')
    doc = 'docs/sources.md'
    makes_key = True
    choose_days = True
    ip_names = True
    wildcards = True
    lists_existing = True
    key_types = ('ec-256', 'ec-384', 'rsa-2048', 'rsa-4096')
    san_types = ['dns', 'ip', 'email']
    fields = [
        field('host', 'Address', 'text', required=True, placeholder='router.example.local',
              help='name or IP address'),
        field('mode', 'Speak through', 'select', default='rest',
              options=[['rest', 'REST API (RouterOS 7)'],
                     ['api', 'API: api-ssl / api (RouterOS 6 and 7)'],
                     ['ssh', 'SSH (RouterOS 6 and 7)']]),
        field('user', 'User', 'text', required=True, default='acme',
              help='a RouterOS user of a group with read, write, policy, sensitive (and api, '
                   'rest-api or ssh, ftp)'),
        field('password', 'Password', 'secret',
              help='for REST and the API, and for SSH when no key is given'),
        field('port', 'HTTPS port', 'number', default=443, show_if={'mode': ['rest']}),
        field('api_tls', 'api-ssl (TLS)', 'bool', default=True, show_if={'mode': ['api']},
              help='on: the api-ssl service (8729); off: the plain api service (8728) - the '
                   'password and the exported keys then go unencrypted'),
        field('api_port', 'API port', 'number', show_if={'mode': ['api']},
              placeholder='8729 (api-ssl) / 8728 (api)',
              help='empty: 8729 with api-ssl, 8728 without'),
        field('ssh_port', 'SSH port', 'number', default=22, show_if={'mode': ['ssh']}),
        field('ssh_key', 'The SSH key', 'sshkey', secret=True, pass_key='ssh_key_pass',
              howto='mikrotik', try_command='/certificate print count-only',
              show_if={'mode': ['ssh']},
              help='without one the password is used'),
        field('hostkey', 'SSH host key', 'text', advanced=True, show_if={'mode': ['ssh']}),
        field('trust_first', 'Trust the first host key seen', 'bool', default=True,
              advanced=True, show_if={'mode': ['ssh']}),
        # 1.0.254: found on the router (Find on the router), typed by hand (Type it
        # yourself...), or made there by a wizard over the form (Make a CA on the router...)
        field('ca', 'The CA on the router', 'catalog', required=True, placeholder='myCA',
              catalog='ca', load_label='Find on the router', depends=['host', 'user'],
              help='the name of the CA certificate in System → Certificates (flags K and A: '
                   'it holds its key and signs)',
              create={'label': 'Make a CA on the router…', 'title': 'A new CA on the router',
                      'intro': 'The router makes the CA\'s key and signs the CA itself (a '
                               'root). Its key never leaves the router. With a CRL address, '
                               'every certificate it signs carries where its CRL is, and the '
                               'router serves it over HTTP (its www service on).',
                      'go': 'Make the CA',
                      'fields': [
                          field('name', 'Name on the router', 'text', required=True,
                                default='acme-CA', help='letters, digits, . _ -'),
                          field('cn', 'Common name (CN)', 'text', required=True,
                                placeholder='Example Router CA'),
                          field('key', 'Key', 'select', default='secp384r1',
                                options=[['prime256v1', 'ECDSA P-256'],
                                         ['secp384r1', 'ECDSA P-384'],
                                         ['2048', 'RSA 2048'], ['4096', 'RSA 4096']]),
                          field('days', 'Validity (days)', 'number', default=3650),
                          field('o', 'Organisation (O)', 'text'),
                          field('c', 'Country (C)', 'text', placeholder='CZ'),
                          field('crl_host', 'CRL address (ca-crl-host)', 'text',
                                default_from='host',
                                help='the router\'s name or IP the clients reach over HTTP; '
                                     'empty: no CRL'),
                      ]}),
        field('days', 'Validity (days)', 'number', default=365,
              help='never past the end of the CA itself'),
        field('key_usage', 'Key usage', 'list',
              default='digital-signature\nkey-encipherment\ntls-server\ntls-client',
              advanced=True,
              help='RouterOS words, one a line: digital-signature, key-encipherment, '
                   'tls-server, tls-client, code-sign, email-protect...; a certificate\'s '
                   'extended key usage adds its own'),
        field('keep', 'Keep the certificate on the router', 'bool', default=True,
              help='on: the router keeps it (and its key) so it can revoke it; off: deleted '
                   'once acme has it - it can then not be revoked there'),
        field('verify_tls', 'Check the device\'s certificate', 'bool', default=True,
              show_if={'mode': ['rest', 'api']},
              help='off only for a router that still has its self-signed certificate - or, '
                   'for api-ssl, none at all (it then talks without one, anonymously)'),
        field('ca_pem', 'CA certificate', 'pem', advanced=True,
              show_if={'mode': ['rest', 'api']},
              help='the CA the router\'s own certificate is from, when not a public one'),
        field('timeout', 'Timeout (s)', 'number', default=60, advanced=True),
    ]

    # -- the two ways to the router -------------------------------------------------------
    def rest_mode(self):
        return (self.c('mode') or 'rest') != 'ssh'

    def api_mode(self):
        return (self.c('mode') or 'rest') == 'api'

    def _rest(self, method, path, body=None, ok=(200, 201, 204), what=None):
        if self.api_mode():
            return self._api(method, path, body, what)
        import base64
        host = str(self.c('host') or '').strip()
        if not host:
            raise PluginError('the router\'s address is not set', retry=False)
        h = host if ':' not in host or host.startswith('[') else '[%s]' % host
        port = int(self.c('port') or 443)
        url = 'https://%s%s/rest%s' % (h, '' if port == 443 else ':%d' % port, path)
        tok = base64.b64encode(('%s:%s' % (self.c('user') or '', self.c('password') or ''))
                               .encode()).decode()
        try:
            st, hd, data = sc.http(self.ctx, method, url, body, {'Authorization': 'Basic ' + tok},
                                   who='the router', verify=sc.as_bool(self.c('verify_tls'), True),
                                   ca_pem=self.c('ca_pem') or None,
                                   timeout=int(self.c('timeout') or 60))
        except PluginError as e:
            # 1.0.255: the REST API is the router's www-ssl service (IP → Services), not "api"
            # or "api-ssl" (8728/8729: the older API of its own, which acme does not speak)
            if re.search(r'HANDSHAKE_FAILURE|handshake failure', str(e)):
                raise PluginError('%s - the router\'s www-ssl has no certificate (IP → '
                                  'Services → www-ssl → Certificate), or another service '
                                  '(reverse-proxy) holds the port' % e, retry=False)
            if re.search(r'could not be reached|refused|timed out', str(e), re.I):
                raise PluginError('%s - REST is the www-ssl service of the router (IP → '
                                  'Services, its port here as HTTPS port), not api/api-ssl '
                                  '(8728/8729); or choose SSH' % e, retry=e.retry)
            raise
        parsed = sc.parse_json(data)
        if st not in ok:
            # the hint for a refused sign-in or a missing policy only (1.0.269): a 400 with
            # RouterOS's own "failure: ..." said that too, as if the password were wrong
            said = sc.said_of(parsed, data) or ''
            raise sc.refusal('the router (%s)' % (what or path), st, parsed, data,
                             '' if st == 400 and 'failure:' in said and
                             'permission' not in said else
                             'the user or password is wrong, or its group lacks a policy '
                             '(rest-api, read, write, policy, sensitive)')
        return parsed

    def _ssh(self):
        key = self.c('ssh_key')
        return self.ctx.ssh({
            'host': self.c('host'), 'port': int(self.c('ssh_port') or 22),
            'user': self.c('user'), 'password': None if key else self.c('password'),
            'key': key or None, 'key_pass': self.c('ssh_key_pass') or None,
            'hostkey': self.c('hostkey') or None,
            'trust_first': sc.as_bool(self.c('trust_first'), True),
            'timeout': int(self.c('timeout') or 60)})

    @staticmethod
    def _ros(s, cmd, timeout=120, check=True):
        rc, out, err = s.run(cmd, timeout=timeout, check=False)
        if isinstance(out, bytes):
            out = out.decode('utf-8', 'replace')
        out = str(out or '')
        if check and (rc not in (0, None) or re.search(
                r'^(failure|bad command|syntax error|expected end|input does not match|'
                r'no such item|invalid value)', out.strip(), re.I | re.M)):
            raise PluginError('RouterOS: %s - %s' % (cmd.split(' export-passphrase')[0][:90],
                                                     (out.strip() or str(err or ''))[-240:]),
                              detail=out + str(err or ''))
        return out

    # -- what both do ---------------------------------------------------------------------
    def _certs(self, s=None):
        if s is None:
            rows = self._rest('GET', '/certificate', what='listing the certificates') or []
            return [norm(r) for r in rows if isinstance(r, dict)]
        return [norm(r) for r in parse_terse(self._ros(
            s, '/certificate print detail terse without-paging'))]

    def _the_ca(self, certs):
        name = str(self.c('ca') or '').strip()
        if not name:
            raise PluginError('the CA on the router is not named in the source\'s settings',
                              retry=False)
        ca = next((c for c in certs if c['name'] == name), None)
        if ca is None:
            raise PluginError('the router has no certificate called %s (System → '
                              'Certificates)' % name, retry=False)
        if not ca['ca']:
            raise PluginError('%s on the router is not a CA (it has no key-cert-sign)' % name,
                              retry=False)
        if not ca['key']:
            raise PluginError('the router holds no private key of the CA %s - it cannot sign'
                              % name, retry=False)
        return ca

    def _export(self, s, cert, with_key):
        """(cert PEM, key PEM or None) of a certificate of the router, exported to two files,
        read and deleted."""
        fn = 'acme-x-%s' % secrets.token_hex(6)
        pw = secrets.token_urlsafe(18) if with_key else ''
        files = [fn + '.crt'] + ([fn + '.key'] if with_key else [])
        try:
            if s is None:
                body = {'.id': cert['id'] or cert['name'], 'type': 'pem', 'file-name': fn}
                if pw:
                    body['export-passphrase'] = pw
                self._rest('POST', '/certificate/export-certificate', body,
                           what='exporting %s' % cert['name'])
            else:
                self._ros(s, '/certificate export-certificate %s type=pem file-name=%s%s' % (
                    ros_str(cert['name']), ros_str(fn),
                    ' export-passphrase=%s' % ros_str(pw) if pw else ''))
            got = [self._read(s, f) for f in files]
        except PluginError as e:
            # 1.0.268: the router's own words ("not enough permissions") said what to change
            if re.search(r'permission', str(e), re.I):
                raise PluginError('%s - the group of acme\'s RouterOS user needs the policies '
                                  'sensitive (to export a key) and policy: System → Users → '
                                  'Groups, or /user group set [find name=<its group>] '
                                  'policy=read,write,policy,sensitive,rest-api,api,ssh,ftp'
                                  % e, retry=False)
            raise
        finally:
            for f in files:
                try:
                    self._rm(s, f)
                except PluginError as e:
                    sc.say(self.ctx, 'the file %s stays on the router: %s' % (f, e), 'warn')
        crt = sc.certs_of(got[0])
        if not crt:
            raise PluginError('the router exported no certificate for %s' % cert['name'])
        key = None
        if with_key:
            from acmelib.certs import formats
            try:
                rd = formats.read_any(got[1], 'key.pem', pw)
                key = rd.get('key') or (rd.get('keys') or [None])[0]
            except Exception as e:                      # noqa: BLE001
                raise PluginError('the key the router exported cannot be read: %s' % e)
            if not key:
                raise PluginError('the router exported no key for %s' % cert['name'])
        from acmelib.plugins.issuers import _scep_pkcs7 as p7
        return p7.pem(crt[0]), key

    def _read(self, s, name):
        if s is None:
            rows = self._rest('GET', '/file?name=%s' % name, what='reading %s' % name) or []
            rows = [r for r in rows if isinstance(r, dict) and
                    str(r.get('name') or '').rsplit('/', 1)[-1] == name]
            data = str((rows[0] if rows else {}).get('contents') or '')
            if not data.strip():
                raise PluginError('the router gave no contents of %s over %s (a larger file '
                                  'than it hands out?) - choose SSH in the source' % (
                                      name, 'the API' if self.api_mode() else 'REST'))
            return data.encode()
        from acmelib.plugins.targets._common import get_scp
        try:
            data = get_scp(s, name)
        except PluginError:
            data = self._ros(s, ':put [/file get [find name=%s] contents]' % ros_str(name))
        data = data if isinstance(data, bytes) else str(data or '').encode()
        if not data.strip():
            raise PluginError('%s could not be read from the router' % name)
        return data

    def _rm(self, s, name):
        if s is None:
            rows = self._rest('GET', '/file?name=%s' % name, what='finding %s' % name) or []
            for r in rows:
                if isinstance(r, dict) and r.get('.id'):
                    self._rest('DELETE', '/file/%s' % r['.id'], what='deleting %s' % name)
            return
        self._ros(s, '/file remove [find name=%s]' % ros_str(name))

    def _chain(self, s, ca):
        crt, _k = self._export(s, ca, False)
        return [crt]

    # -- the CAs of the router: found, made (1.0.254) ---------------------------------------
    def _all_certs(self):
        if self.rest_mode():
            return self._certs()
        with self._ssh() as s:
            return self._certs(s)

    @api_job
    def catalog(self, key):
        if key != 'ca':
            raise PluginError('there is no list called %s' % key, retry=False)
        certs = self._all_certs()
        opts, bad = [], []
        for c in certs:
            if not c['ca'] or c['template']:
                continue
            if not c['key']:
                bad.append(c['name'])
                continue
            bits = [c['cn'] or '?']
            if c['not_after']:
                bits.append('until %s' % time.strftime('%Y-%m-%d', time.gmtime(c['not_after'])))
            bits.append('CRL %s' % c['crl_host'] if c['crl_host'] else 'no CRL')
            if c['revoked'] or c['expired']:
                bits.append('expired' if c['expired'] else 'revoked')
            opts.append([c['name'], '%s - %s' % (c['name'], ', '.join(bits))])
        said = '%d CA(s) that can sign' % len(opts)
        if bad:
            said += '; without their key (cannot sign): %s' % ', '.join(bad)
        if not opts:
            said = 'no CA on the router can sign - make one: Make a CA on the router…' + (
                ' (without their key: %s)' % ', '.join(bad) if bad else '')
        return {'options': opts, 'said': said,
                'pick': opts[0][0] if len(opts) == 1 else ''}

    @api_job
    def catalog_make(self, key, values):
        """Make a CA on the router (a root, signed by itself): the wizard over the form."""
        if key != 'ca':
            raise PluginError('nothing to make for %s' % key, retry=False)
        v = dict(values or {})
        name = str(v.get('name') or '').strip()
        cn = str(v.get('cn') or '').strip()
        if not re.match(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$', name):
            raise PluginError('the name on the router is letters, digits, . _ - (up to 64)',
                              retry=False)
        if not cn or len(cn) > 64 or '"' in cn:
            raise PluginError('the common name is 1 to 64 characters, no "', retry=False)
        size = str(v.get('key') or 'secp384r1')
        if size not in ('prime256v1', 'secp384r1', '2048', '4096'):
            raise PluginError('no such key: %s' % size, retry=False)
        try:
            days = int(v.get('days') or 3650)
        except (TypeError, ValueError):
            raise PluginError('the days are a number', retry=False)
        days = max(1, min(days, 36500))
        crl = str(v.get('crl_host') or '').strip()
        if crl and not re.match(r'^[A-Za-z0-9.:-]{1,253}$', crl):
            raise PluginError('the CRL address is a name or an IP address', retry=False)
        props = {'name': name, 'common-name': cn, 'key-size': size, 'days-valid': str(days),
                 'key-usage': 'key-cert-sign,crl-sign'}
        o, c = str(v.get('o') or '').strip()[:64], str(v.get('c') or '').strip()
        if o:
            props['organization'] = o
        if c:
            if not re.match(r'^[A-Za-z]{2}$', c):
                raise PluginError('the country is two letters (CZ)', retry=False)
            props['country'] = c.upper()
        if self.rest_mode():
            return self._make(None, props, crl)
        with self._ssh() as s:
            return self._make(s, props, crl)

    def _make(self, s, props, crl):
        name = props['name']
        have = next((c for c in self._certs(s) if c['name'] == name), None)
        if have is not None and have['cn'] == props['common-name'] and \
                (have['ca'] or not have.get('fingerprint')):
            # 1.0.265: the same CA asked again - the first call was cut (acme restarted while
            # the router signed it): taken as made, or waited for if still being signed
            ca = have if have['ca'] and have['key'] else self._wait_signed(s, name, tries=300)
            if ca['ca'] and ca['key']:
                said = 'the CA %s (%s) is on the router already - taken' % (name, ca['cn'])
                sc.say(self.ctx, said, 'ok')
                return {'value': name, 'said': said}
        if have is not None:
            raise PluginError('the router has a certificate called %s already - choose it, or '
                              'another name' % name, retry=False)
        if s is None:
            self._rest('PUT', '/certificate', props, what='adding the CA %s' % name)
            body = {'.id': name}
            if crl:
                body['ca-crl-host'] = crl
            try:
                self._rest('POST', '/certificate/sign', body, what='signing the CA %s' % name)
            except PluginError as e:
                if 'answer' not in str(e) and 'timed out' not in str(e):
                    raise
                sc.say(self.ctx, 'the signing call ended before the router answered - '
                                 'waiting for it', 'warn')
        else:
            self._ros(s, '/certificate add ' + ' '.join(
                '%s=%s' % (k, ros_str(v)) for k, v in props.items()))
            self._ros(s, '/certificate sign %s%s' % (
                ros_str(name), ' ca-crl-host=%s' % ros_str(crl) if crl else ''), timeout=600)
        sc.say(self.ctx, 'the router got the CA %s (%s, %s key, %s days) - signing it' % (
            name, props['common-name'], props['key-size'], props['days-valid']))
        ca = self._wait_signed(s, name, tries=300)      # 10 min: an RSA 4096 root on a hEX
        if not ca['ca'] or not ca['key']:
            raise PluginError('the router made %s but not as a CA with its key' % name)
        said = 'the CA %s (%s) made on the router%s' % (
            name, props['common-name'],
            ', its CRL at %s' % crl if crl else ', no CRL')
        sc.say(self.ctx, said, 'ok')
        return {'value': name, 'said': said}

    def _crl_words(self, s, ca, certs):
        """Where the CA's CRL is and whether it is served (Try it)."""
        if not ca.get('crl_host'):
            return 'it publishes no CRL (no ca-crl-host)'
        mine = sorted(self._signed(certs), key=lambda c: c['not_before'] or 0, reverse=True)
        urls = []
        for c in mine[:3]:
            try:
                pem, _k = self._export(s, c, False)
                urls = [u for u in pki.cert_info(pem).get('crl') or [] if u.startswith('http')]
            except PluginError:
                continue
            if urls:
                break
        if not urls:
            return 'CRL host %s - its address shows in the first certificate it signs' % \
                ca['crl_host']
        url = urls[0]
        try:
            st, _h, data = sc.http(self.ctx, 'GET', url, None, {}, who='the CRL', verify=False,
                                   timeout=int(self.c('timeout') or 60))
        except PluginError as e:
            return 'its CRL %s could not be fetched: %s (the router\'s www service on?)' % (
                url, e)
        if st != 200:
            return 'its CRL %s answered HTTP %s (the router\'s www service on?)' % (url, st)
        try:
            info = pki.crl_info(data)
        except Exception:                               # noqa: BLE001
            return 'its CRL %s is not a CRL' % url
        nxt = info.get('next_update')
        late = nxt is not None and nxt < time.time()
        return 'its CRL %s: %d revoked%s%s' % (
            url, len(info.get('revoked') or []),
            ', next by %s' % time.strftime('%Y-%m-%d %H:%M', time.gmtime(nxt)) if nxt else '',
            ' - OUT OF DATE' if late else '')

    # -- the source -----------------------------------------------------------------------
    @api_job
    def test(self):
        if self.rest_mode():
            res = self._rest('GET', '/system/resource', what='signing in') or {}
            ver = res.get('version', '?')
            certs = self._certs()
            ca = self._the_ca(certs)
            crl = self._crl_words(None, ca, certs)
        else:
            with self._ssh() as s:
                out = self._ros(s, '/system resource print')
                m = re.search(r'version:\s*(\S+)', out)
                ver = m.group(1) if m else '?'
                certs = self._certs(s)
                ca = self._the_ca(certs)
                crl = self._crl_words(s, ca, certs)
        return 'RouterOS %s at %s: the CA %s (%s) can sign%s; %s' % (
            ver, self.c('host'), ca['name'], ca['cn'] or '?',
            ', valid until %s' % time.strftime('%Y-%m-%d', time.gmtime(ca['not_after']))
            if ca['not_after'] else '', crl)

    def _template(self, req):
        names = [str(n) for n in (req.names or []) if str(n).strip()]
        if not names:
            raise PluginError('a certificate with no name', retry=False)
        size = KEY_SIZES.get(str(req.key_type or 'ec-256'))
        if not size:
            raise PluginError('RouterOS makes RSA 2048/4096 and ECDSA P-256/P-384 keys, not %s'
                              % req.key_type, retry=False)
        sans = []
        for n in (req.sans or names):
            n = str(n).strip()
            if n.lower().startswith('email:'):
                sans.append('email:' + n[6:])
            elif ':' in n and not re.match(r'^[0-9a-fA-F:.]+$', n):
                continue                        # uri/upn: RouterOS has no place for them
            elif re.match(r'^[0-9.]+$', n) or (':' in n):
                sans.append('IP:' + n)
            else:
                sans.append('DNS:' + n)
        subj = dict(req.subject or {})
        prof = dict(req.profile or {})
        ku = [x for x in sc.lines(self.c('key_usage') or '') if x] or \
            ['digital-signature', 'key-encipherment', 'tls-server', 'tls-client']
        if prof.get('eku'):
            base = [x for x in ku if x not in EKU.values()]
            ku = base + [EKU[e] for e in prof['eku'] if e in EKU]
        days = int(req.days or self.c('days') or 365)
        name = 'acme-%s-%s' % (re.sub(r'[^A-Za-z0-9.-]', '_', names[0].replace('*.', 'wild.'))[:40],
                               time.strftime('%Y%m%d', time.gmtime()) + '-' +
                               secrets.token_hex(3))
        props = {'name': name, 'common-name': str(subj.get('CN') or names[0])[:64],
                 'subject-alt-name': ','.join(sans), 'key-size': size,
                 'days-valid': str(max(1, days)), 'key-usage': ','.join(ku)}
        for k, rk in SUBJECT:
            if subj.get(k):
                props[rk] = str(subj[k])[:64]
        return props

    def _wait_signed(self, s, name, tries=60):
        for _ in range(tries):
            c = next((x for x in self._certs(s) if x['name'] == name), None)
            if c is not None and not c['template']:
                return c
            if self.ctx.cancelled():
                raise PluginError('stopped while the router signed')
            time.sleep(2)
        raise PluginError('the router did not finish signing %s in time' % name)

    @api_job
    def issue(self, req):
        props = self._template(req)
        if self.rest_mode():
            return self._issue(None, req, props)
        with self._ssh() as s:
            return self._issue(s, req, props)

    def _issue(self, s, req, props):
        name = props['name']
        certs = self._certs(s)
        ca = self._the_ca(certs)
        # 1.0.269: one the router signed on an earlier try whose fetch failed is fetched now,
        # not signed again (its key the router made then)
        left = self._leftover(certs, req, props, ca)
        if left is not None:
            sc.say(self.ctx, 'the router signed %s on an earlier try (serial %s) - fetched '
                             'now, not signed again' % (left['name'], left['serial'] or '?'), 'ok')
            cert_pem, key_pem = self._export(s, left, True)
            chain = self._chain(s, ca)
            return self._done(s, req, left['name'], cert_pem, key_pem, chain)
        if s is None:
            self._rest('PUT', '/certificate', props, what='adding the template %s' % name)
        else:
            self._ros(s, '/certificate add ' + ' '.join(
                '%s=%s' % (k, ros_str(v)) for k, v in props.items()))
        sc.say(self.ctx, 'the router got the template %s (%s, %s key, %s days)' % (
            name, props['common-name'], props['key-size'], props['days-valid']))
        done = None
        try:
            try:
                self._sign(s, name, ca)
            except PluginError as e:
                # 1.0.269: RouterOS signs no two certificates of one subject - an earlier
                # copy of acme's own (the one kept from the last time, or one left by a try
                # that failed) is taken away, then it is signed again
                if not re.search(r'same subject', str(e), re.I):
                    raise
                if not self._clear_same(s, props, name, req):
                    raise PluginError('%s - a certificate on the router that acme did not make '
                                      'has the same subject (%s): remove or rename it there'
                                      % (e, props['common-name']), retry=False)
                self._sign(s, name, ca)
            done = self._wait_signed(s, name)
            sc.say(self.ctx, 'the CA %s signed %s (serial %s)' % (ca['name'], name,
                                                                   done['serial'] or '?'), 'ok')
            cert_pem, key_pem = self._export(s, done, True)
            chain = self._chain(s, ca)
        except Exception:
            if done is None:
                self._drop(s, name, 'it was not finished')
            else:
                # signed: kept - the next try fetches it (1.0.269), as Try again
                sc.say(self.ctx, '%s is signed and stays on the router: the next try fetches '
                                 'it, it is not signed again' % name, 'warn')
            raise
        return self._done(s, req, name, cert_pem, key_pem, chain)

    def _leftover(self, certs, req, props, ca):
        """A certificate the router signed for this request on a try that failed after it
        (acme's name, the same subject and names, its key on the router, valid, not the one
        being renewed) - or None."""
        from acmelib.certs import pki
        prev = ''
        if getattr(req, 'previous', None):
            try:
                prev = re.sub(r'[^0-9A-Fa-f]', '', str(pki.cert_info(req.previous).get('serial')
                                                       or '')).upper().lstrip('0')
            except Exception:                           # noqa: BLE001
                prev = ''
        want_san = sorted(x.strip().lower() for x in str(props.get('subject-alt-name') or '')
                          .split(',') if x.strip())
        stem = props['name'].rsplit('-', 2)[0] + '-'
        now = time.time()
        known = self._known_serials()
        found = []
        for c in certs:
            if c['ca'] or c['template'] or not c['key'] or c['revoked'] or c['expired']:
                continue
            if not c['name'].startswith(stem):
                continue
            if c['cn'].lower() != str(props.get('common-name') or '').lower():
                continue
            if sorted(x.strip().lower() for x in c['san'].split(',') if x.strip()) != want_san:
                continue
            if c['signed_by'] and c['signed_by'] != ca['name']:
                continue
            if prev and c['serial'].lstrip('0') == prev:
                continue                    # the one being renewed, kept from the last time
            if known is None or c['serial'].lstrip('0') in known:
                continue                    # one acme has (or cannot tell): never given twice
            if c['not_after'] and c['not_after'] < now + 86400:
                continue
            found.append(c)
        found.sort(key=lambda c: c['not_before'] or 0, reverse=True)
        return found[0] if found else None

    def _known_serials(self):
        """The serials (hex, no leading zeros) of every certificate version acme keeps -
        None where they cannot be read (then nothing is fetched again)."""
        store = getattr(self.ctx, 'store', None)
        if store is None:
            return None
        try:
            rows = store.db.rows('SELECT serial FROM cert_versions WHERE serial IS NOT NULL')
        except Exception:                               # noqa: BLE001
            return None
        return {re.sub(r'[^0-9A-Fa-f]', '', str(r['serial'] or '')).upper().lstrip('0')
                for r in rows}

    def _done(self, s, req, name, cert_pem, key_pem, chain):
        from acmelib.certs import pki
        if not pki.key_matches(cert_pem, key_pem):
            self._drop(s, name, 'its key did not fit')
            raise PluginError('the key the router exported does not belong to the certificate')
        if not sc.as_bool(self.c('keep'), True):
            self._drop(s, name, 'acme has it (Keep the certificate on the router: off)')
        # the router made the key: the request's own CSR (acme's) is not what was signed
        import copy
        mine = copy.copy(req)
        mine.csr_pem, mine.csr_der = '', b''
        return sc.finish(self.ctx, mine, [cert_pem], chain, info={'router_name': name},
                         key_pem=key_pem, who='the router')

    def _sign(self, s, name, ca):
        if s is None:
            t = next((x for x in self._certs() if x['name'] == name), None)
            try:
                self._rest('POST', '/certificate/sign',
                           {'.id': (t or {}).get('id') or name, 'ca': ca['name']},
                           what='signing %s' % name)
            except PluginError as e:
                if 'does not answer' not in str(e):
                    raise
                sc.say(self.ctx, 'the signing call ended before the router answered - '
                                 'waiting for it', 'warn')
        else:
            self._ros(s, '/certificate sign %s ca=%s' % (ros_str(name), ros_str(ca['name'])),
                      timeout=600)

    def _clear_same(self, s, props, name, req=None):
        """acme's own earlier copies (named acme-..., not a CA, not the template being
        signed) of the same common name, so that the router signs a new one -> their names.
        Only one acme keeps (its serial among acme's versions): taken away where the router
        lets it, else - an issued one while the CA has a CRL ("crl in use, issued certificate
        can only be revoked", 1.0.270) - revoked as superseded: RouterOS signs a subject
        again once its earlier certificate is revoked."""
        cn = str(props.get('common-name') or '').lower()
        known = self._known_serials() or set()
        # 1.0.275: the certificate being renewed, whatever its name on the router - one
        # imported from it ("iPhone", made there by hand) has no acme- name
        prev = ''
        if req is not None and getattr(req, 'previous', None):
            from acmelib.certs import pki
            try:
                prev = re.sub(r'[^0-9A-Fa-f]', '', str(pki.cert_info(req.previous).get('serial')
                                                       or '')).upper().lstrip('0')
            except Exception:                           # noqa: BLE001
                prev = ''
        done = []
        for c in self._certs(s):
            ser = re.sub(r'[^0-9A-Fa-f]', '', str(c['serial'] or '')).upper().lstrip('0')
            if c['name'] == name or c['ca'] or c['template']:
                continue
            if not c['name'].startswith('acme-') and not (prev and ser == prev):
                continue
            if str(c['cn'] or '').lower() != cn or c['revoked']:
                continue
            if c['serial'].lstrip('0') not in known:
                continue                    # not one acme has: never touched
            why = ('RouterOS signs no two certificates of one subject - an earlier copy of '
                   'acme\'s (acme keeps every one it issued)')
            # not one acme named: a service of the router may use it - kept, only revoked
            # (1.0.275)
            removed = False
            if c['name'].startswith('acme-'):
                try:
                    if s is None:
                        if c['id']:
                            self._rest('DELETE', '/certificate/%s' % c['id'],
                                       what='removing %s' % c['name'])
                    else:
                        self._ros(s, '/certificate remove [find name=%s]' % ros_str(c['name']))
                    sc.say(self.ctx, '%s removed from the router: %s' % (c['name'], why))
                    removed = True
                except PluginError as e:
                    if not re.search(r'only be revoked|crl in use', str(e), re.I):
                        raise
            if not removed:
                self._revoke(s, c['serial'].lstrip('0'))
                sc.say(self.ctx, '%s revoked on the router as superseded: %s; the router '
                                 'keeps an issued certificate for its CRL' % (c['name'], why),
                       'warn')
            done.append(c['name'])
        return done

    def _drop(self, s, name, why):
        try:
            if s is None:
                c = next((x for x in self._certs() if x['name'] == name), None)
                if c and c['id']:
                    self._rest('DELETE', '/certificate/%s' % c['id'], what='removing %s' % name)
            else:
                self._ros(s, '/certificate remove [find name=%s]' % ros_str(name))
            sc.say(self.ctx, '%s removed from the router: %s' % (name, why))
        except PluginError as e:
            sc.say(self.ctx, '%s stays on the router: %s' % (name, e), 'warn')

    # -- Import from a source -------------------------------------------------------------
    def _signed(self, certs):
        ca_name = str(self.c('ca') or '').strip()
        ca = next((c for c in certs if c['name'] == ca_name), None)
        out = []
        for c in certs:
            if c['ca'] or c['template']:
                continue
            if ca is not None and not (c['signed_by'] == ca['name'] or (
                    ca['cn'] and re.search(r'(^|,\s*)CN=%s(,|$)' % re.escape(ca['cn']),
                                           c['issuer']))):
                continue
            out.append(c)
        return out

    @api_job
    def list_existing(self):
        if self.rest_mode():
            certs = self._certs()
        else:
            with self._ssh() as s:
                certs = self._certs(s)
        out = []
        for c in self._signed(certs):
            status = 'revoked' if c['revoked'] else 'expired' if c['expired'] else 'valid'
            out.append({'ref': c['name'], 'cn': c['cn'],
                        'names': san_names(c['san']) or ([c['cn']] if c['cn'] else []),
                        'product': 'RouterOS CA %s' % (self.c('ca') or ''),
                        'status': status + ('' if c['key'] else ', no private key'),
                        'not_before': c['not_before'], 'not_after': c['not_after'],
                        'serial': c['serial'].lower(), 'downloadable': not c['revoked'],
                        'renewable': 'issue',
                        'note': 'with its private key' if c['key'] else
                                'the router holds no key of it: imported without one'})
        return out

    @api_job
    def fetch_existing(self, ref):
        if self.rest_mode():
            return self._fetch(None, ref)
        with self._ssh() as s:
            return self._fetch(s, ref)

    def _fetch(self, s, ref):
        certs = self._certs(s)
        c = next((x for x in certs if x['name'] == str(ref)), None)
        if c is None:
            raise PluginError('the router has no certificate called %s any more' % ref,
                              retry=False)
        cert_pem, key_pem = self._export(s, c, c['key'])
        chain = []
        ca = next((x for x in certs if x['name'] == str(self.c('ca') or '').strip()), None)
        if ca is not None:
            try:
                chain = self._chain(s, ca)
            except PluginError as e:
                sc.say(self.ctx, 'the CA could not be exported: %s' % e, 'warn')
        out = {'cert_pem': cert_pem, 'chain_pems': chain, 'ref': c['name']}
        if key_pem:
            out['key_pem'] = key_pem
        return out

    # -- revoking -------------------------------------------------------------------------
    @api_job
    def revoke(self, cert_pem, reason='unspecified', key_pem=None):
        serial = sc.serial_hex(cert_pem).upper().lstrip('0')
        if self.rest_mode():
            return self._revoke(None, serial)
        with self._ssh() as s:
            return self._revoke(s, serial)

    def _revoke(self, s, serial):
        c = next((x for x in self._certs(s) if x['serial'].lstrip('0') == serial), None)
        if c is None:
            raise PluginError('the router does not hold the certificate of serial %s (removed '
                              'from it?) - it cannot revoke it' % serial, retry=False)
        if c['revoked']:
            return 'revoked already on the router'
        last = None
        for cmd in ('issued-revoke', 'revoke'):
            try:
                if s is None:
                    self._rest('POST', '/certificate/%s' % cmd, {'.id': c['id'] or c['name']},
                               what='revoking %s' % c['name'])
                else:
                    self._ros(s, '/certificate %s %s' % (cmd, ros_str(c['name'])))
                return 'revoked on the router (%s)' % c['name']
            except PluginError as e:
                last = e
        raise last
