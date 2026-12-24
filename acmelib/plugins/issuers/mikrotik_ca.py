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

import re
import secrets
import time

from acmelib.plugins.base import Issuer, PluginError, field
from acmelib.plugins.issuers import _source_common as sc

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


class MikroTikCaIssuer(Issuer):
    kind = 'mikrotik_ca'
    discovery = False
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
              options=[['rest', 'REST API (RouterOS 7)'], ['ssh', 'SSH (RouterOS 6 and 7)']]),
        field('user', 'User', 'text', required=True, default='acme',
              help='a RouterOS user of a group with read, write, policy, sensitive (and api, '
                   'rest-api or ssh, ftp)'),
        field('password', 'Password', 'secret',
              help='for REST, and for SSH when no key is given'),
        field('port', 'HTTPS port', 'number', default=443, show_if={'mode': ['rest']}),
        field('ssh_port', 'SSH port', 'number', default=22, show_if={'mode': ['ssh']}),
        field('ssh_key', 'The SSH key', 'sshkey', secret=True, pass_key='ssh_key_pass',
              howto='mikrotik', try_command='/certificate print count-only',
              show_if={'mode': ['ssh']},
              help='without one the password is used'),
        field('hostkey', 'SSH host key', 'text', advanced=True, show_if={'mode': ['ssh']}),
        field('trust_first', 'Trust the first host key seen', 'bool', default=True,
              advanced=True, show_if={'mode': ['ssh']}),
        field('ca', 'The CA on the router', 'text', required=True, placeholder='myCA',
              help='the name of the CA certificate in System → Certificates (flags K and A: '
                   'it holds its key and signs)'),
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
              show_if={'mode': ['rest']},
              help='off only for a router that still has its self-signed certificate'),
        field('ca_pem', 'CA certificate', 'pem', advanced=True, show_if={'mode': ['rest']},
              help='the CA the router\'s own certificate is from, when not a public one'),
        field('timeout', 'Timeout (s)', 'number', default=60, advanced=True),
    ]

    # -- the two ways to the router -------------------------------------------------------
    def rest_mode(self):
        return (self.c('mode') or 'rest') != 'ssh'

    def _rest(self, method, path, body=None, ok=(200, 201, 204), what=None):
        import base64
        host = str(self.c('host') or '').strip()
        if not host:
            raise PluginError('the router\'s address is not set', retry=False)
        h = host if ':' not in host or host.startswith('[') else '[%s]' % host
        port = int(self.c('port') or 443)
        url = 'https://%s%s/rest%s' % (h, '' if port == 443 else ':%d' % port, path)
        tok = base64.b64encode(('%s:%s' % (self.c('user') or '', self.c('password') or ''))
                               .encode()).decode()
        st, hd, data = sc.http(self.ctx, method, url, body, {'Authorization': 'Basic ' + tok},
                               who='the router', verify=sc.as_bool(self.c('verify_tls'), True),
                               ca_pem=self.c('ca_pem') or None,
                               timeout=int(self.c('timeout') or 60))
        parsed = sc.parse_json(data)
        if st not in ok:
            raise sc.refusal('the router (%s)' % (what or path), st, parsed, data,
                             'the user or password is wrong, or its group lacks a policy '
                             '(rest-api, read, write, sensitive)')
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
                raise PluginError('the router gave no contents of %s over REST (a larger file '
                                  'than REST hands out?) - choose SSH in the source' % name)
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

    # -- the source -----------------------------------------------------------------------
    def test(self):
        if self.rest_mode():
            res = self._rest('GET', '/system/resource', what='signing in') or {}
            ver = res.get('version', '?')
            ca = self._the_ca(self._certs())
        else:
            with self._ssh() as s:
                out = self._ros(s, '/system resource print')
                m = re.search(r'version:\s*(\S+)', out)
                ver = m.group(1) if m else '?'
                ca = self._the_ca(self._certs(s))
        return 'RouterOS %s at %s: the CA %s (%s) can sign%s' % (
            ver, self.c('host'), ca['name'], ca['cn'] or '?',
            ', valid until %s' % time.strftime('%Y-%m-%d', time.gmtime(ca['not_after']))
            if ca['not_after'] else '')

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

    def issue(self, req):
        props = self._template(req)
        if self.rest_mode():
            return self._issue(None, req, props)
        with self._ssh() as s:
            return self._issue(s, req, props)

    def _issue(self, s, req, props):
        name = props['name']
        ca = self._the_ca(self._certs(s))
        if s is None:
            self._rest('PUT', '/certificate', props, what='adding the template %s' % name)
        else:
            self._ros(s, '/certificate add ' + ' '.join(
                '%s=%s' % (k, ros_str(v)) for k, v in props.items()))
        sc.say(self.ctx, 'the router got the template %s (%s, %s key, %s days)' % (
            name, props['common-name'], props['key-size'], props['days-valid']))
        done = None
        try:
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
            done = self._wait_signed(s, name)
            sc.say(self.ctx, 'the CA %s signed %s (serial %s)' % (ca['name'], name,
                                                                   done['serial'] or '?'), 'ok')
            cert_pem, key_pem = self._export(s, done, True)
            chain = self._chain(s, ca)
        except Exception:
            self._drop(s, name, 'it was not finished')
            raise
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
