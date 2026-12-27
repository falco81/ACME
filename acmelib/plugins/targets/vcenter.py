# -*- coding: utf-8 -*-
"""
VMware vCenter Server 7.0 - 9.x (vSphere Automation REST API): the machine SSL certificate
(the one port 443 serves, the vSphere Client's) replaced, the CAs of its chain added to the
trusted roots first, one by one. The plain module finds vCenter's version itself and does
what that version needs (1.0.292); the versions '7', '8' and '9' (vcenter_versions.py) are
the same for one line of vCenter each and refuse another.

    POST   /api/session                    (basic auth) -> "token"   (7.0 U2 and later)
    POST   /rest/com/vmware/cis/session    (basic auth) -> {"value": "token"}  (7.0 GA, U1)
    GET    .../vcenter/certificate-management/vcenter/tls             the one there now
    GET    .../trusted-root-chains ; GET .../trusted-root-chains/{chain}
    POST   .../trusted-root-chains   {"cert_chain": {"cert_chain": [PEM]}}   each CA missing
    PUT    .../tls                   {"cert": leaf + intermediates, "key": PEM}
    DELETE the session

/rest (7.0 GA, U1) wraps a body in {"spec": ...} and an answer in {"value": ...}; /api takes
and gives them as they are. A sign-in that answers 404 on /api goes to /rest - never one that
answers 401 (a wrong password asked again can lock the account).

What vCenter does after PUT .../tls, by its version:

    7.0 GA - 8.0 U1    restarts its services (the vSphere Client away for minutes)
    8.0 U2 - 9.x       no restart; new connections get the new certificate

Neither is relied on: after the PUT acme waits until vCenter's API itself says the new
certificate (signed in again) - and a PUT whose connection is cut (a restart) is not sent
again: its result is unknown until that check.

The version, without signing in: the VI JSON API's "about" (vCenter 8.0 U1 and later), else
the SOAP ServiceInstance's RetrieveServiceContent (every vCenter); neither readable: /api
first, a restart waited for as for 7.x.

Rights: System.Read, CertificateManagement.Manage and CertificateManagement.Administer
(Administrators of vsphere.local have them).

Certificate: RSA 2048 - 8192 bits (vCenter takes no ECDSA key for it); the SAN with vCenter's
FQDN (its PNID); no wildcard; not RSASSA-PSS, SHA-1 or MD5.

Sources: the vSphere Automation API reference (PUT .../tls, trusted-root-chains, latest =
9.1; https://developer.broadcom.com/xapis/vsphere-automation-api/latest/vcenter/
certificate_management-vcenter/tls); the VCF 9.0 / 9.1 Programming Guide "Change the Machine SSL Certificate of vCenter";
vSphere 8.0 U2 release notes (no restart); PowerCLI VMware.Sdk.vSphere.vCenter.CertManagement
1.0.103 (/api from 7.0 U2); VMware.Sdk.vSphereRuntime translation-scheme.json (/rest
envelopes); vSphere 8.0 certificate requirements; KB 376867 (keyCertSign of each CA from 8.0
U1). Less certain (not run against a vCenter): that 7.0 GA/U1 answer 404 on /api/session;
the error names of /rest; a 8.0 GA/U1 restart (taken as yes).
"""
from __future__ import annotations

import base64
import re
import time
from urllib.parse import quote

from acmelib.plugins.targets._common import (
    join_hostport, HttpTarget, PluginError, field, as_bool, fp_of, norm_fp, sha1_thumb, family_of,
    http_fields, tls_fields, verify_fields, text, as_int)
from acmelib.plugins.targets._x509 import split_chain
from acmelib.plugins.targets import _vmware as V

CM = '/vcenter/certificate-management/vcenter'
TLS = '/api' + CM + '/tls'                       # the /api paths (kept for other modules)
ROOTS = '/api' + CM + '/trusted-root-chains'
SESSION = {'api': '/api/session', 'rest': '/rest/com/vmware/cis/session'}

SOAP_ABOUT = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
    'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
    'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>'
    '<RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance'
    '</_this></RetrieveServiceContent></soapenv:Body></soapenv:Envelope>')

NO_RESTART_FROM = (8, 0, 2)      # 8.0 U2
API_FROM = (7, 0, 2)             # 7.0 U2: /api; before it /rest


def soap_about(t):
    """{'version', 'build'} from the SOAP service content (no sign-in; every vCenter) - {}."""
    try:
        st, hd, d = t.req('POST', '/sdk', SOAP_ABOUT, auth=False, what='reading the version',
                          headers={'Content-Type': 'text/xml; charset=utf-8',
                                   'SOAPAction': 'urn:vim25/7.0', 'Accept': 'text/xml'})
    except PluginError as e:
        t.ctx.debug('the version cannot be read over SOAP: %s' % e)
        return {}
    raw = d if isinstance(d, (bytes, str)) else b''
    raw = raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw
    about = re.search(r'<about\b[^>]*>(.*?)</about>', raw, re.S)
    if not about:
        return {}
    out = {}
    for k in ('version', 'build', 'name', 'apiVersion'):
        m = re.search(r'<%s>([^<]*)</%s>' % (k, k), about.group(1))
        if m:
            out[k] = m.group(1).strip()
    return out


def _status(e):
    m = re.search(r'said (\d{3})|\((\d{3})\)', str(e))
    return int(m.group(1) or m.group(2)) if m else 0


def _cut(e):
    """A PUT whose answer did not come (a restart): its result is not known."""
    return _status(e) in (502, 503, 504) or 'cannot be reached' in str(e) or \
        bool(re.search(r'timed? ?out|reset|closed|broken pipe|eof', str(e), re.I))


def _issuer_cn(pem):
    try:
        from acmelib.certs import pki
        i = pki.cert_info(pem)
        return i.get('issuer_dn') or str(i.get('issuer') or '')
    except Exception:                                   # noqa: BLE001
        return ''


def _already(e):
    return _status(e) == 400 and bool(re.search(r'already[_ ]?exists', '%s %s' % (
        e, getattr(e, 'detail', '') or ''), re.I))


class VCenterTarget(HttpTarget):
    kind = 'vcenter'
    discovery = False       # nothing to find: its fields are the sign-in
    title = 'VMware vCenter Server'
    vendor = 'VMware'
    description = ('Replaces the machine SSL certificate of vCenter 7.x, 8.x and 9.x through '
                   'its REST API: finds vCenter\'s version itself (/api or 7.0\'s older /rest, '
                   'a restart of its services or none), adds each CA of the chain vCenter does '
                   'not trust yet to its trusted roots, then checks that vCenter serves and '
                   'says the new certificate. RSA keys only.')
    doc = 'targets.md'
    fields = http_fields(443, 'vcenter.example.local') + [
        field('user', 'User', 'text', required=True, default='administrator@vsphere.local'),
        field('password', 'Password', 'secret', required=True),
    ] + tls_fields()
    deploy_fields = [
        field('root_pem', 'Root CA certificate', 'pem',
              help='The root the chain ends in (ISRG Root X1 for Let\'s Encrypt), when vCenter '
                   'does not trust it yet; empty: the last certificate of the chain'),
        field('trust_chain', 'Add the chain to the trusted roots', 'bool', default=True,
              help='vCenter takes a certificate only when it trusts its issuers: each CA of '
                   'the chain it does not have yet is added (never one removed); off: the root '
                   'is sent with the certificate instead'),
    ] + verify_fields()

    vc_major = None          # the versions: 7 / 8 / 9 - the plain one: any (found)
    session = None
    dialect = None           # 'api' / 'rest' once signed in

    # -- the version and what it means ------------------------------------------------------
    def vc_version(self):
        if '_ver' not in self.__dict__:
            about = V.vi_about(self) or soap_about(self)
            self._ver = V.parse_version(about.get('version'))
            self._build = text(about.get('build') or '')
        return self._ver

    def restarts(self):
        ver = self.vc_version()
        if ver is None:
            return self.vc_major != 9           # unknown: as for a restart (the safe wait)
        return ver < NO_RESTART_FROM

    def check_version(self):
        """vCenter's version said (and, for a version of the module, its line checked) before
        anything is changed."""
        ver = self.vc_version()
        if ver is None:
            self.ctx.step('the vCenter version cannot be read - %s' % (
                'going on as for vCenter %d' % self.vc_major if self.vc_major else
                'going on with /api and a restart waited for'), 'warn')
            return
        if self.vc_major and ver[0] != self.vc_major:
            raise PluginError(
                'this vCenter runs %s - the module version "%s" is for vCenter %d.x; choose '
                'the version for %d.x or the plain one ("VMware vCenter Server"), which finds '
                'the version itself' % (V.version_words(ver), self.version_label,
                                        self.vc_major, ver[0]), retry=False)
        if ver[:2] > (9, 1):
            self.ctx.step('vCenter %s is newer than the documents this module was checked '
                          'against (9.1) - going on as for 9.x' % V.version_words(ver), 'warn')
        self.ctx.step('vCenter %s%s - %s, %s' % (
            V.version_words(ver), ' build %s' % self._build if self._build else '',
            'the older /rest API' if ver < API_FROM else '/api',
            'its services restart after the change' if ver < NO_RESTART_FROM
            else 'replaced without a restart'))

    # -- calls --------------------------------------------------------------------------------
    def auth_headers(self):
        return {'vmware-api-session-id': self.session} if self.session else {}

    def login(self):
        basic = base64.b64encode(('%s:%s' % (self.c('user'), self.c('password') or ''))
                                 .encode()).decode()
        ver = self.vc_version() if '_ver' in self.__dict__ else None
        order = ['rest'] if ver is not None and ver < API_FROM else ['api', 'rest']
        if self.vc_major in (8, 9):
            order = ['api']
        last = None
        for d in order:
            try:
                st, hd, got = self.req('POST', SESSION[d],
                                       headers={'Authorization': 'Basic ' + basic},
                                       auth=False, what='signing in')
            except PluginError as e:
                last = e
                if _status(e) == 404 and d != order[-1]:
                    continue                    # 7.0 GA / U1: no /api - its /rest
                raise PluginError(str(e), detail=e.detail, retry=_status(e) != 401)
            if d == 'rest' and isinstance(got, dict):
                got = got.get('value')
            tok = got if isinstance(got, str) else text(got).strip().strip('"')
            if not tok:
                raise PluginError('vCenter gave no session on signing in')
            self.session, self.dialect = tok, d
            return tok
        raise last or PluginError('vCenter cannot be signed in to')

    def logout(self):
        if self.session:
            try:
                self.req('DELETE', SESSION[self.dialect or 'api'], ok=range(0, 600))
            except PluginError:
                pass
            self.session = None

    def call(self, method, path, spec=None, what=None, timeout=None):
        """A certificate-management call in the dialect signed in with: /rest wraps the body in
        {"spec": ...} and the answer in {"value": ...}."""
        rest = self.dialect == 'rest'
        body = {'spec': spec} if rest and spec is not None else spec
        st, hd, d = self.req(method, ('/rest' if rest else '/api') + CM + path, body,
                             what=what, timeout=timeout)
        if rest and isinstance(d, dict) and 'value' in d:
            d = d['value']
        return d

    def current(self):
        d = self.call('GET', '/tls', what='reading the certificate there now')
        return d if isinstance(d, dict) else {}

    def said_current(self, info):
        """The decision said (What happens): what vCenter serves now - replaced."""
        if info.get('thumbprint') or info.get('subject_dn'):
            self.ctx.step('vCenter serves %s (thumbprint %s, valid to %s) - it is replaced' % (
                info.get('subject_dn') or '?', info.get('thumbprint') or '?',
                info.get('valid_to') or '?'))

    def is_current(self, bundle, info):
        tp = norm_fp(info.get('thumbprint'))
        if tp and tp in (sha1_thumb(bundle).lower(), fp_of(bundle)):
            return True
        return bool(info.get('cert')) and V.has_cert(info.get('cert'), bundle)

    # -- the trusted roots --------------------------------------------------------------------
    def trusted_bodies(self):
        """The base64 of every certificate in vCenter's trusted roots - None when they cannot
        be listed."""
        try:
            lst = self.call('GET', '/trusted-root-chains', what='listing the trusted roots')
        except PluginError as e:
            self.ctx.step('the trusted roots cannot be listed (%s) - each CA is added, one '
                          'there already is taken as there' % e, 'warn')
            return None
        have = set()
        for it in lst if isinstance(lst, list) else []:
            cid = text((it or {}).get('chain') if isinstance(it, dict) else it)
            if not cid:
                continue
            try:
                d = self.call('GET', '/trusted-root-chains/' + quote(cid, safe=''),
                              what='reading a trusted root')
            except PluginError:
                continue
            certs = ((d or {}).get('cert_chain') or {}).get('cert_chain') \
                if isinstance(d, dict) else None
            for c in certs or []:
                c = text(c)
                for b in re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',
                                    c, re.S) or [c]:
                    have.add(V.pem_body(b) or re.sub(r'\s', '', b))
        return have

    def ensure_roots(self, cas):
        """Each CA (the root first, then the intermediates) vCenter does not trust yet added on
        its own - compared by the certificate, never by an id; none removed."""
        have = self.trusted_bodies()
        added = 0
        for pem in cas:
            body = V.pem_body(pem)
            if have is not None and body in have:
                continue
            try:
                self.call('POST', '/trusted-root-chains', {'cert_chain': {'cert_chain': [pem]}},
                          what='adding a CA to the trusted roots')
                added += 1
            except PluginError as e:
                if _already(e) or have is None:
                    self.ctx.step('a CA was not added (there already?): %s' % e, 'warn')
                    continue
                raise
        self.ctx.step('the CAs of the chain are among the trusted roots%s' % (
            ' (%d added)' % added if added else ' already'), 'ok')

    # -- what it does ---------------------------------------------------------------------------
    def test(self):
        self.check_version()
        self.login()
        try:
            info = self.current()
            ver = self.vc_version()
            return 'signed in to %s (%s); its certificate: %s, valid to %s%s' % (
                self.c('host'), '/rest' if self.dialect == 'rest' else '/api',
                info.get('subject_dn', '?'), info.get('valid_to', '?'),
                '; vCenter %s' % V.version_words(ver) if ver else '')
        finally:
            self.logout()

    def preflight(self, bundle):
        """What vCenter refuses, said before anything is sent."""
        if family_of(bundle) not in ('rsa', ''):
            raise PluginError('vCenter takes an RSA key only for its machine SSL certificate '
                              '(2048 - 8192 bits): choose an RSA key for this certificate',
                              retry=False)
        names = [text(n).lower() for n in (getattr(bundle, 'names', None) or [])]
        if any(n.startswith('*.') for n in names):
            self.ctx.step('the certificate has a wildcard name - vCenter does not support one '
                          'for its machine SSL certificate', 'warn')
        host = text(self.c('host')).lower()
        if names and host and not re.match(r'^[\d.:]+$', host) and host not in names:
            self.ctx.step('%s is not among the certificate\'s names - vCenter needs its FQDN '
                          '(PNID) in it' % host, 'warn')

    def deploy(self, bundle, options):
        options = options or {}
        self.preflight(bundle)
        self.check_version()
        force = as_bool(options.get('force'))
        restarts = self.restarts()
        unknown = False
        self.login()
        try:
            info = self.current()
            if not force and self.is_current(bundle, info):
                self.remember(bundle, options)
                return self.same(bundle, 'served by vCenter')
            self.said_current(info)
            chain, root = split_chain(bundle, options.get('root_pem'))
            if not root:
                # 1.0.295: a chain that ends without its root (Let's Encrypt and most public
                # CAs): the root above it from this system's trusted roots - vCenter checks the
                # whole path and answers 500 "No issuer certificate for certificate in
                # certification path found" without it
                root = text(getattr(bundle, 'stored_root_pem', None) or '').strip() or None
                if root:
                    root += '\n'
                    self.ctx.step('the chain ends without its root - the root above it from '
                                  'this system\'s trusted roots is used')
                else:
                    raise PluginError('the chain ends without its root CA and acme does not '
                                      'know it - put it into "Root CA certificate" of the '
                                      'deployment (ISRG Root X1 for Let\'s Encrypt): vCenter '
                                      'checks the whole path', retry=False)
            trust = as_bool(self.opt(options, 'trust_chain', True), True)
            if trust:
                cas = ([root] if root else []) + list(reversed(chain))
                if cas:
                    self.ensure_roots(cas)
            # the leaf and its intermediates (the API's guide); the root is in the trusted
            # roots, or sent as root_cert when they are not touched
            leaf = text(bundle.as_format('cert-pem'))
            body = {'cert': leaf + ''.join(('' if leaf.endswith('\n') else '\n') +
                                           text(c).strip() + '\n' for c in chain),
                    'key': text(bundle.as_format('key-pem'))}
            if root or chain:
                # 1.0.296: the intermediates and the root (the API's "root, or the intermediate
                # too") - vCenter builds the path from root_cert and takes only the leaf of
                # cert: with the root alone it answers "No issuer certificate ... found"
                body['root_cert'] = ''.join(text(c).strip() + '\n'
                                            for c in list(chain) + ([root] if root else []))
            try:
                self.call('PUT', '/tls', body, what='replacing the machine SSL certificate',
                          timeout=900)
                self.ctx.step('vCenter took the certificate%s' % (
                    ' and restarts its services (minutes)' if restarts else
                    ' - no restart, new connections get it'), 'ok')
            except PluginError as e:
                if re.search(r'no issuer certificate', '%s %s' % (e, e.detail or ''), re.I):
                    raise PluginError(
                        'vCenter cannot build the certificate\'s path to a root it trusts ("No '
                        'issuer certificate ... found") - check that "Root CA certificate" is '
                        'the root the chain ends in (the issuer of %s) and that the chain has '
                        'every intermediate' % (_issuer_cn(chain[-1] if chain else
                                                           text(bundle.as_format('cert-pem')))
                                                or 'its top certificate'),
                        detail=e.detail, retry=False)
                if _already(e):
                    self.ctx.step('vCenter serves this certificate already (AlreadyExists)')
                    self.remember(bundle, options)
                    return self.same(bundle, 'served by vCenter')
                if _cut(e):
                    # a restart cuts the connection: the PUT is not sent again
                    self.ctx.step('the answer to the change did not come (%s) - vCenter may be '
                                  'restarting; what it took is checked, nothing sent again'
                                  % e, 'warn')
                    unknown = True
                else:
                    raise
        finally:
            self.logout()
        self.confirm(bundle, restarts or unknown)
        self.remember(bundle, options)
        return 'machine SSL certificate of %s replaced%s' % (
            self.c('host'), '; its services restarted' if restarts else ' (no restart)')

    confirm_wait = {True: (40, 30), False: (12, 5)}     # (tries, seconds): a restart, none

    def confirm(self, bundle, long_wait):
        """vCenter's API itself asked (signed in again) until it says the new certificate."""
        tries, every = self.confirm_wait[bool(long_wait)]
        sleep = getattr(self, '_sleep', time.sleep)
        last = ''
        for i in range(tries):
            if i:
                sleep(every)
            try:
                self.login()
                try:
                    if self.is_current(bundle, self.current()):
                        self.ctx.step('vCenter says the new certificate (asked again)', 'ok')
                        return
                    last = 'it still says the one before'
                finally:
                    self.logout()
            except PluginError as e:
                if _status(e) in (401, 403) and i >= tries // 2:
                    raise
                last = str(e)
        raise PluginError('vCenter does not say the new certificate after %d s (%s) - check '
                          'its services and /var/log/vmware/vmcad/certificate-manager.log'
                          % (tries * every, last), retry=False)

    served_wait = (20, 15)

    def served_places(self, options):
        return [(self.c('host'), as_int(self.c('port', 443), 443))] if self.c('host') else []

    def verify(self, bundle, options):
        options = dict(options or {})
        if not options.get('verify'):
            options['verify'] = join_hostport(self.c('host'), as_int(self.c('port', 443), 443))
        options.setdefault('verify_tries', 20 if self.restarts() else 6)
        options.setdefault('verify_wait', 15 if self.restarts() else 10)
        return HttpTarget.verify(self, bundle, options)
