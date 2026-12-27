# -*- coding: utf-8 -*-
"""
MikroTik RouterOS: the files put on the router over SSH (SCP/SFTP), imported
and bound to services through the REST API (RouterOS 7) or the CLI over SSH
(RouterOS 6, or no REST); the old certificates removed.

Checked against api-docs/mikrotik/notes.md (RouterOS manual, CLI reference
7.24-7.26, changelogs): a file + /certificate/import (the certificate, then
its key), services by the certificate's name under a new name each renewal;
/ip/service's certificate "applies to www-ssl, api-ssl and reverse-proxy"
(reverse-proxy from 7.22, so it may be named here too); the OpenVPN server is
a menu of records in 7.26 - its set command first, each record changed when
that is refused. Less certain: the REST shapes are the manual's general
mapping (POST runs a command, PATCH changes a record), not examples of these
menus; whether import takes a certificate under a name already there is not
documented, so the names stay dated.

1.0.257: "One name kept across renewals" - the new certificate imported beside the old one,
the old one renamed <name>-old-<date>, the new one given the name, every use acme knows of
(IP services, hotspot profiles, IPsec identities, SSTP/OpenVPN) that pointed at the old one
pointed at the new one, the old one removed (kept, and said, when RouterOS refuses: some
other use holds it). Whether RouterOS keeps a use by the certificate's id or its name, the
uses end on the new one. The API (api-ssl / api) as a third way in, and the files written
through REST/the API (each certificate a file of its own: RouterOS takes a file's contents
up to about 4 KB) for a router without SSH - both needing no certificate on the router.
"""
from __future__ import annotations

import re
import time

from acmelib.plugins.targets._common import (
    HttpTarget, SshMixin, PluginError, field, lines, as_bool, as_int, object_name,
    name_prefix, prune, tls_fields, verify_fields, keep_field,
    norm_fp, fp_of, text, put_scp, label_of, covers)
from acmelib.plugins.issuers.mikrotik_ca import RosApiMixin, parse_terse, norm, api_job

IP_SERVICES = ('www-ssl', 'api-ssl', 'reverse-proxy')     # reverse-proxy: RouterOS 7.22+
NEWER_SERVICES = {'reverse-proxy': '7.22'}     # left out with a word on an older RouterOS
SINGLETONS = {'sstp': '/interface/sstp-server/server', 'ovpn': '/interface/ovpn-server/server'}


def hotspot_of(svc):
    """1.0.264: 'hotspot' (every hotspot server profile) or 'hotspot:<profile>' (that
    one); None for anything else."""
    s = str(svc or '')
    if s.lower() == 'hotspot':
        return ''
    if s.lower().startswith('hotspot:') and s[8:].strip():
        return s[8:].strip()
    return None


def ssh_bind(svc, name):
    """The RouterOS CLI line binding one service to the certificate name."""
    if svc in IP_SERVICES:
        return '/ip service set [find where name=%s] certificate=%s' % (ros_str(svc), ros_str(name))
    hs = hotspot_of(svc)
    if hs is not None:
        return '/ip hotspot profile set [find%s] ssl-certificate=%s' % (
            (' where name=%s' % ros_str(hs)) if hs else '', ros_str(name))
    cli = '/' + ' '.join(SINGLETONS[svc].strip('/').split('/'))
    return '%s set certificate=%s' % (cli, ros_str(name))
# The uses of a certificate acme knows of: (REST path, property, a singleton?, CLI menu)
USES = (('/ip/service', 'certificate', False, '/ip service'),
        ('/ip/hotspot/profile', 'ssl-certificate', False, '/ip hotspot profile'),
        ('/ip/ipsec/identity', 'certificate', False, '/ip ipsec identity'),
        ('/interface/sstp-server/server', 'certificate', True, '/interface sstp-server server'),
        ('/interface/ovpn-server/server', 'certificate', True, '/interface ovpn-server server'))
def bind_word(path, name):
    """1.0.292: how "Also bind it to" names a use of a certificate found on the router - None
    for one it cannot bind (an IPsec identity)."""
    if path == '/ip/service':
        return name or None
    if path == '/ip/hotspot/profile':
        return 'hotspot:%s' % name if name else None
    if path == '/interface/sstp-server/server':
        return 'sstp'
    if path == '/interface/ovpn-server/server':
        return 'ovpn'
    return None


def configured(rows):
    """1.0.263: the records of a menu without the dynamic ones - RouterOS 7.2x lists in
    /ip/service a row of each open connection (the api-ssl acme speaks through among them),
    named as the service and refused to be set ("this is configured elsewhere")."""
    out = []
    for r in rows if isinstance(rows, list) else [rows]:
        if not isinstance(r, dict):
            continue
        if str(r.get('dynamic', '')).lower() in ('true', 'yes') or r.get('connection') in (
                'true', True, 'yes') or r.get('remote-address') or r.get('remote'):
            continue
        out.append(r)
    return out


NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._@+-]{0,62}$')


def ros_str(s):
    return '"%s"' % text(s).replace('\\', '\\\\').replace('"', '\\"').replace('$', '\\$')


class MikroTikTarget(RosApiMixin, SshMixin, HttpTarget):
    kind = 'mikrotik'
    discovery = False       # nothing to find: its fields are the sign-in
    title = 'MikroTik RouterOS'
    vendor = 'MikroTik'
    description = ('Puts the certificate on the router over SSH, imports it and binds it to '
                   'www-ssl, api-ssl, SSTP or OpenVPN through the REST API (v7) or the CLI '
                   '(v6), and removes the old ones.')
    doc = 'targets.md'
    fields = [
        field('host', 'Address', 'text', required=True, placeholder='router.example.local'),
        field('mode', 'Speak through', 'select', default='rest',
              options=[['rest', 'REST API (RouterOS 7) + SSH for the files'],
                       ['api', 'API: api-ssl / api (RouterOS 6 and 7)'],
                       ['ssh', 'SSH only (RouterOS 6)']],
              help='REST: HTTPS to www-ssl (443), which needs a certificate on the router; '
                   'API: api-ssl (8729) or api (8728), no certificate needed - api-ssl talks '
                   'without one with "Check the device\'s certificate" off; SSH: port 22, none '
                   'needed either'),
        field('user', 'User', 'text', required=True, default='acme'),
        field('password', 'Password', 'secret',
              help='for REST and the API, and for SSH when no key is given'),
        field('port', 'HTTPS port', 'number', default=443, show_if={'mode': ['rest']}),
        field('api_tls', 'api-ssl (TLS)', 'bool', default=True, show_if={'mode': ['api']},
              help='on: the api-ssl service (8729); off: the plain api service (8728) - the '
                   'password and the key then go unencrypted'),
        field('api_port', 'API port', 'number', show_if={'mode': ['api']},
              placeholder='8729 (api-ssl) / 8728 (api)',
              help='empty: 8729 with api-ssl, 8728 without'),
        field('files', 'The files put on the router', 'select', default='ssh',
              show_if={'mode': ['rest', 'api']},
              options=[['ssh', 'over SSH (scp)'],
                       ['api', 'written through REST / the API - no SSH needed (RouterOS 7)']],
              help='through REST / the API: the same connection as above (REST: www-ssl, '
                   'API: api-ssl 8729) - nothing else is opened, SSH not used; over SSH: copied '
                   'by scp to the SSH port'),
        field('ssh_port', 'SSH port', 'number', default=22,
              help='used only in SSH mode, or when the files go over SSH'),
        field('ssh_key', 'The SSH key', 'sshkey', secret=True, pass_key='ssh_key_pass',
              howto='mikrotik', try_command='/system identity print',
              help='for the files over SSH (and for everything in SSH mode); without one '
                   'the password is used'),
        field('hostkey', 'SSH host key', 'text', advanced=True),
        field('trust_first', 'Trust the first host key seen', 'bool', default=True,
              advanced=True),
    ] + tls_fields()
    deploy_fields = [
        # One name kept (1.0.257): what is bound to it - by acme or by hand - stays bound
        # 1.0.259: one name is what a new deployment gets; one saved before without the
        # choice stays "a new one each time" (deploy() reads a missing one so)
        field('cert_mode', 'Certificate on the router', 'select', default='keep',
              options=[['new', 'a new one each time (acme-<name>-<date>), the services below '
                                'switched to it'],
                       ['keep', 'One name kept across renewals (replaced in place)']],
              help='One name: the certificate keeps its name at every renewal, and every use '
                   'of it acme knows (IP services, hotspot, IPsec, SSTP, OpenVPN) moves to '
                   'the new one - bind a service to it once, by hand if you like'),
        field('cert_name', 'The certificate on the router', 'catalog',
              catalog='router_certs', autoload=False, load_label='Find on the router',
              show_if={'cert_mode': ['keep']}, placeholder='acme-<certificate name>',
              empty_label='automatic: acme-<certificate name>',
              help='a certificate with its key in System → Certificates - found on the router '
                   'or typed by hand; empty: acme-<certificate name>, made by the first '
                   'deployment and kept after it'),
        field('services', 'Use it for', 'list', default='www-ssl\napi-ssl',
              show_if={'cert_mode': ['new']},
              suggest=[['www-ssl', 'Web (HTTPS), 443'], ['api-ssl', 'API over TLS, 8729'],
                       ['reverse-proxy', 'Reverse proxy, 443 (RouterOS 7.22+)'],
                       ['sstp', 'SSTP server'], ['ovpn', 'OpenVPN server'],
                       ['hotspot', 'Hotspot - every server profile (HTTPS login)']],
              help='one a line: www-ssl, api-ssl, reverse-proxy (RouterOS 7.22+), sstp, ovpn, '
                   'hotspot (every hotspot server profile) or hotspot:<profile>'),
        # 1.0.259: with one name nothing is bound unless listed - what was bound to the name
        # (by hand) keeps it, moved to the new certificate with it
        field('bind', 'Also bind it to', 'list', default='', show_if={'cert_mode': ['keep']},
              suggest=[['www-ssl', 'Web (HTTPS), 443'], ['api-ssl', 'API over TLS, 8729'],
                       ['reverse-proxy', 'Reverse proxy, 443 (RouterOS 7.22+)'],
                       ['sstp', 'SSTP server'], ['ovpn', 'OpenVPN server'],
                       ['hotspot', 'Hotspot - every server profile (HTTPS login)']],
                            placeholder='empty: nothing - what uses it now keeps using it',
              help='empty: acme binds nothing, what is bound to the certificate now (by hand) '
                   'stays bound to it after every renewal; else one a line: www-ssl, api-ssl, '
                   'reverse-proxy (RouterOS 7.22+), sstp, ovpn, hotspot (every hotspot server '
                   'profile) or hotspot:<profile>'),
        keep_field(1),
    ] + verify_fields()

    def auth_headers(self):
        import base64
        tok = base64.b64encode(('%s:%s' % (self.c('user'), self.c('password') or ''))
                               .encode()).decode()
        return {'Authorization': 'Basic ' + tok}

    def ssh(self):
        key = self.c('ssh_key')
        return self.ctx.ssh({
            'host': self.c('host'), 'port': as_int(self.c('ssh_port', 22), 22),
            'user': self.c('user'), 'password': None if key else self.c('password'),
            'key': key or None, 'key_pass': self.c('ssh_key_pass') or None,
            'hostkey': self.c('hostkey') or None,
            'trust_first': as_bool(self.c('trust_first', True), True),
            'timeout': as_int(self.c('timeout', 30), 30)})

    def rest(self, method, path, body=None, ok=None, what=None):
        if (self.c('mode') or 'rest') == 'api':
            return self._api(method, path, body, what, ok=ok)
        st, hd, d = self.req(method, '/rest' + path, body, ok=ok, what=what)
        return d

    def ros(self, s, cmd, check=True):
        rc, out, err = s.run(cmd, timeout=60, check=False)
        out = text(out)
        if check and (rc not in (0, None) or re.search(r'^(failure|bad command|syntax error|'
                                                       r'expected end)', out.strip(), re.I | re.M)):
            raise PluginError('RouterOS: %s - %s' % (cmd[:80], (out.strip() or text(err))[-200:]),
                              detail=out + text(err))
        return out

    def rest_mode(self):
        """REST or the API: the router's records (else the CLI over SSH)."""
        return (self.c('mode') or 'rest') in ('rest', 'api')

    @api_job
    def test(self):
        if self.rest_mode():
            d = self.rest('GET', '/system/resource', what='signing in')
            return 'signed in to %s%s, RouterOS %s on %s' % (
                self.c('host'), ' (API)' if self.c('mode') == 'api' else '',
                d.get('version', '?'), d.get('board-name', '?'))
        with self.ssh() as s:
            out = self.ros(s, '/system resource print')
        m = re.search(r'version:\s*(\S+)', out)
        return 'signed in to %s over SSH, RouterOS %s' % (self.c('host'),
                                                         m.group(1) if m else '?')

    def services(self, options):
        options = options or {}
        if options.get('cert_mode') == 'keep' and 'bind' in options:
            raw = options.get('bind') or ''             # empty: nothing (no default)
        else:
            raw = self.opt(options, 'services')
        out = [x if hotspot_of(x) is not None else x.lower() for x in lines(raw)]
        bad = [x for x in out if x not in IP_SERVICES and x not in SINGLETONS
               and hotspot_of(x) is None]
        if bad:
            raise PluginError('not a service acme can bind on RouterOS: %s' % ', '.join(bad),
                              retry=False)
        # the one acme speaks REST through goes last
        return sorted(out, key=lambda x: x == 'www-ssl')

    @api_job
    def deploy(self, bundle, options):
        options = options or {}
        services = self.services(options)
        if options.get('cert_mode') == 'keep':
            stable = self.keep_name_of(bundle, options)
            if self.rest_mode():
                return self._keep_rest(bundle, options, stable, services)
            return self._keep_ssh(bundle, options, stable, services)
        name = object_name(bundle, options)
        prefix = name_prefix(bundle, options)
        if self.rest_mode():
            return self._deploy_rest(bundle, options, name, prefix, services)
        return self._deploy_ssh(bundle, options, name, prefix, services)

    def _upload(self, s, name, bundle):
        crt, key = name + '.crt', name + '.key'
        put_scp(s, bundle.as_format('fullchain-pem'), crt)
        put_scp(s, bundle.as_format('key-pem'), key)
        return crt, key

    def files_by_api(self):
        return self.rest_mode() and (self.c('files') or 'ssh') == 'api'

    def _write_files(self, name, bundle):
        """The files written through REST / the API (1.0.257): each certificate of the chain
        a file of its own, then the key - RouterOS takes a file's contents up to ~4 KB."""
        pems = re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',
                          text(bundle.as_format('fullchain-pem')), re.S)
        out = []
        for i, pem in enumerate(pems):
            out.append(('%s%s.crt' % (name, '' if i == 0 else '-ca%d' % i), pem + '\n'))
        out.append((name + '.key', text(bundle.as_format('key-pem'))))
        made = []
        try:
            for fn, data in out:
                if (self.c('mode') or 'rest') == 'api':
                    self.rest('POST', '/file/add', {'name': fn, 'contents': data},
                              what='writing %s' % fn)
                else:
                    self.rest('PUT', '/file', {'name': fn, 'contents': data},
                              what='writing %s' % fn)
                made.append(fn)
        except PluginError as e:
            self._drop_files(made)
            raise PluginError('%s - the router did not take the file (RouterOS 7 writes '
                              'files through REST / the API); choose "over SSH" for the '
                              'files' % e, detail=e.detail)
        return [fn for fn, _d in out]

    def _drop_files(self, names):
        for fn in names:
            try:
                for f in self.rest('GET', '/file?name=%s' % fn, ok=(200, 404)) or []:
                    if isinstance(f, dict) and f.get('.id'):
                        self.rest('DELETE', '/file/%s' % f['.id'], ok=range(0, 600))
            except PluginError as e:
                self.ctx.step('%s could not be taken off the router: %s' % (fn, e), 'warn')

    def _import_rest(self, name, bundle):
        """The files put (SSH or REST/API), imported, deleted; the record it became."""
        fp = fp_of(bundle)
        if self.files_by_api():
            files = self._write_files(name, bundle)
        else:
            with self.ssh() as s:
                files = list(self._upload(s, name, bundle))
        self.ctx.step('put %s on the router' % ', '.join(files))
        before = self.rest('GET', '/certificate') or []
        try:
            for fn in files:
                try:
                    self.rest('POST', '/certificate/import',
                              {'file-name': fn, 'passphrase': '', 'name': name},
                              what='importing %s' % fn)
                except PluginError:
                    self.rest('POST', '/certificate/import', {'file-name': fn, 'passphrase': ''},
                              what='importing %s' % fn)
            found = self._find(fp)
            if not found:
                raise PluginError('the router did not take the certificate (its fingerprint '
                                  'is not among its certificates)')
            if found.get('private-key') not in ('true', True):
                raise PluginError('the router took the certificate without its key')
            self._tidy_chain(found, before, name)
            return found
        finally:
            self._drop_files(files)

    @staticmethod
    def ca_name(cn, taken):
        """1.0.260: a CA of the chain named acme-ca-<its CN> (not the leaf's name)."""
        base = 'acme-ca-' + (re.sub(r'[^A-Za-z0-9._@+-]+', '-', text(cn)).strip('-') or 'chain')
        base = base[:58]
        name, n = base, 2
        while name in taken:
            name, n = '%s-%d' % (base, n), n + 1
        return name

    def _tidy_chain(self, leaf, before, tmp):
        """The CAs of the chain imported with the leaf (1.0.260): one already on the router
        (the same fingerprint) - the new copy removed; else named acme-ca-<CN>. Also the
        copies an earlier acme left named <name>-new."""
        had = {c.get('.id') for c in before if isinstance(c, dict)}
        had_fp = {norm_fp(c.get('fingerprint')): c.get('name') for c in before
                  if isinstance(c, dict) and c.get('.id')}
        now = [c for c in self.rest('GET', '/certificate') or [] if isinstance(c, dict)]
        taken = {text(c.get('name')) for c in now}
        for c in now:
            if c.get('.id') == leaf.get('.id') or c.get('private-key') in ('true', True):
                continue
            name = text(c.get('name'))
            fresh = c.get('.id') not in had
            if not fresh and not name.startswith(tmp):
                continue
            fp = norm_fp(c.get('fingerprint'))
            twin = next((o for o in now if o is not c and norm_fp(o.get('fingerprint')) == fp
                         and not text(o.get('name')).startswith(tmp)), None)
            try:
                if twin or (fresh and fp in had_fp and had_fp[fp] != name):
                    self.rest('DELETE', '/certificate/%s' % c['.id'], ok=range(200, 300),
                              what='removing a second copy of a CA')
                    taken.discard(name)
                    continue
                new = self.ca_name(c.get('common-name'), taken - {name})
                if new != name:
                    self.rest('PATCH', '/certificate/%s' % c['.id'], {'name': new},
                              what='naming the CA %s' % new)
                    taken.discard(name)
                    taken.add(new)
                    self.ctx.step('the chain\'s CA %s is %s' % (c.get('common-name') or '?',
                                                               new), 'ok')
            except PluginError as e:
                self.ctx.step('the chain\'s CA %s left as %s: %s' % (
                    c.get('common-name') or '?', name, e), 'warn')

    # -- One name kept across renewals (1.0.257) --------------------------------------
    @staticmethod
    def keep_name_of(bundle, options):
        name = text((options or {}).get('cert_name')).strip()
        name = name or 'acme-' + label_of(bundle, options, 40)
        if not NAME_RE.match(name):
            raise PluginError('the certificate\'s name on the router is letters, digits and '
                              '. _ @ + - (up to 63): %s' % name, retry=False)
        return name

    def _repoint_rest(self, old, new):
        """Every use acme knows of that names the old certificate - the new one."""
        moved = []
        for path, prop, single, _cli in USES:
            try:
                got = self.rest('GET', path, ok=range(0, 600)) or []
            except PluginError:
                continue
            for rec in configured(got):
                if text(rec.get(prop)) != old:
                    continue
                what = '%s %s' % (path, rec.get('name') or rec.get('.id') or '')
                try:
                    if single or not rec.get('.id'):
                        self.rest('POST', path + '/set', {prop: new}, what=what)
                    else:
                        self.rest('PATCH', '%s/%s' % (path, rec['.id']), {prop: new}, what=what)
                except PluginError as e:
                    if 'www-ssl' not in what or 'cannot be reached' not in str(e):
                        raise
                moved.append(what.strip())
        return moved

    def _bind_rest(self, services, name, did):
        ip_services = {s_.get('name'): s_ for s_ in configured(self.rest('GET', '/ip/service')
                                                                or [])}
        for svc in services:
            try:
                if svc in IP_SERVICES:
                    cur = ip_services.get(svc)
                    if not cur and svc in NEWER_SERVICES:
                        self.ctx.step(self._not_on_this_version(svc), 'warn')
                        continue
                    if not cur:
                        raise PluginError('there is no service %s' % svc, retry=False)
                    if cur.get('certificate') != name:
                        self.rest('PATCH', '/ip/service/%s' % cur['.id'],
                                  {'certificate': name}, what='binding %s' % svc)
                elif hotspot_of(svc) is not None:
                    self.bind_hotspot(hotspot_of(svc), name)
                else:
                    self.bind_server(svc, name)
            except PluginError as e:
                if svc != 'www-ssl' or 'cannot be reached' not in str(e):
                    raise
                cur = {x.get('name'): x for x in configured(self.rest('GET', '/ip/service')
                                                            or [])}
                if cur.get('www-ssl', {}).get('certificate') != name:
                    raise
            self.ctx.step('%s uses %s' % (svc, name), 'ok')
            did.append(svc)

    def _keep_rest(self, bundle, options, stable, services):
        fp = fp_of(bundle)
        certs = self.rest('GET', '/certificate') or []
        cur = next((c for c in certs if c.get('name') == stable), None)
        did = []
        if cur and norm_fp(cur.get('fingerprint')) == fp and \
                cur.get('private-key') in ('true', True):
            if self.unchanged(bundle, options):
                return self.same(bundle, 'as %s' % stable)
            self._tidy_chain(cur, certs, stable + '-new')
            self._bind_rest(services, stable, did)
            self.remember(bundle, options)
            return ', '.join(['%s is this certificate already' % stable] + did)
        found = self._find(fp)
        if not found or found.get('private-key') not in ('true', True):
            found = self._import_rest(stable + '-new', bundle)
        else:
            self._tidy_chain(found, certs, stable + '-new')
        old = None
        if cur and cur.get('.id') != found.get('.id'):
            old = '%s-old-%s' % (stable[:40], time.strftime('%Y%m%d%H%M%S', time.gmtime()))
            self.rest('PATCH', '/certificate/%s' % cur['.id'], {'name': old},
                      what='renaming the old %s' % stable)
        if found.get('name') != stable:
            self.rest('PATCH', '/certificate/%s' % found['.id'], {'name': stable},
                      what='naming the new one %s' % stable)
        self.ctx.step('the new certificate is %s%s' % (
            stable, ' (the old one: %s)' % old if old else ''), 'ok')
        did.append('%s replaced' % stable if old else 'imported %s' % stable)
        if old:
            for w in self._repoint_rest(old, stable):
                self.ctx.step('%s moved to the new %s' % (w, stable), 'ok')
                did.append(w.rsplit('/', 1)[-1])
        self._bind_rest(services, stable, did)
        self._drop_dated(bundle, options, stable)
        if old:
            try:
                self.rest('DELETE', '/certificate/%s' % cur['.id'], ok=range(200, 300),
                          what='removing %s' % old)
                self.ctx.step('removed the old one', 'ok')
            except PluginError as e:
                self.ctx.step('the old one stays as %s - something acme does not know still '
                              'uses it: %s' % (old, e), 'warn')
        self.remember(bundle, options)
        return ', '.join(did)

    def _drop_dated(self, bundle, options, stable):
        """1.0.259: a deployment switched from "a new one each time" to one name - the dated
        acme-<name>-<date>-<serial> it left are removed when nothing acme knows uses them."""
        rx = re.compile(re.escape(name_prefix(bundle, options)) + r'\d{8}-')
        used = set()
        for path, prop, _single, _cli in USES:
            try:
                got = self.rest('GET', path, ok=range(0, 600)) or []
            except PluginError:
                continue
            for rec in (got if isinstance(got, list) else [got]):
                if isinstance(rec, dict):
                    used.add(text(rec.get(prop)))
        for c in self.rest('GET', '/certificate') or []:
            name = text(c.get('name'))
            if name == stable or not rx.match(name) or name in used or not c.get('.id'):
                continue
            try:
                self.rest('DELETE', '/certificate/%s' % c['.id'], ok=range(200, 300),
                          what='removing %s' % name)
                self.ctx.step('removed %s, left by "a new one each time"' % name, 'ok')
            except PluginError as e:
                self.ctx.step('%s stays: %s' % (name, e), 'warn')

    def _keep_ssh(self, bundle, options, stable, services):
        fp = fp_of(bundle)
        with self.ssh() as s:
            certs = [norm(x) for x in parse_terse(self.ros(
                s, '/certificate print detail terse without-paging', check=False))]
            cur = next((c for c in certs if c['name'] == stable), None)
            found = next((c for c in certs if norm_fp(c['fingerprint']) == fp), None)
            if cur and found is cur and cur['key'] and self.unchanged(bundle, options):
                return self.same(bundle, 'as %s' % stable)
            did = []
            if not found or not found['key']:
                tmp = stable[:50] + '-new'
                crt, key = self._upload(s, tmp, bundle)
                try:
                    self.ros(s, '/certificate import file-name=%s passphrase=""' % ros_str(crt))
                    self.ros(s, '/certificate import file-name=%s passphrase=""' % ros_str(key))
                finally:
                    self.ros(s, '/file remove [find where name=%s or name=%s]'
                             % (ros_str(crt), ros_str(key)), check=False)
                certs = [norm(x) for x in parse_terse(self.ros(
                    s, '/certificate print detail terse without-paging', check=False))]
                found = next((c for c in certs if norm_fp(c['fingerprint']) == fp), None)
                if not found or not found['key']:
                    raise PluginError('the router did not take the certificate with its key')
            old = None
            if cur and cur['name'] != found['name']:
                old = '%s-old-%s' % (stable[:40], time.strftime('%Y%m%d%H%M%S', time.gmtime()))
                self.ros(s, '/certificate set [find where name=%s] name=%s'
                         % (ros_str(stable), ros_str(old)))
            if found['name'] != stable:
                self.ros(s, '/certificate set [find where name=%s] name=%s'
                         % (ros_str(found['name']), ros_str(stable)))
            self.ctx.step('the new certificate is %s%s' % (
                stable, ' (the old one: %s)' % old if old else ''), 'ok')
            did.append('%s replaced' % stable if old else 'imported %s' % stable)
            if old:
                for _p, prop, single, cli in USES:
                    if single:
                        cmd = (':do {:if ([%s get %s]=%s) do={%s set %s=%s}} on-error={}'
                               % (cli, prop, ros_str(old), cli, prop, ros_str(stable)))
                    else:
                        cmd = ('%s set [find where %s=%s] %s=%s'
                               % (cli, prop, ros_str(old), prop, ros_str(stable)))
                    self.ros(s, cmd, check=False)
                self.ctx.step('the uses of the old one moved to %s' % stable, 'ok')
            for svc in services:
                if self._ssh_bind(s, svc, stable):
                    self.ctx.step('%s uses %s' % (svc, stable), 'ok')
                    did.append(svc)
            if old:
                out = self.ros(s, '/certificate remove [find where name=%s]' % ros_str(old),
                               check=False)
                if re.search(r'failure|error|in use', out, re.I):
                    self.ctx.step('the old one stays as %s - something acme does not know '
                                  'still uses it: %s' % (old, out.strip()[-200:]), 'warn')
                else:
                    self.ctx.step('removed the old one', 'ok')
        self.remember(bundle, options)
        return ', '.join(did)

    # -- where it is served, for the tests made with a new deployment (1.0.258) ---------
    def served_places(self, options):
        """www-ssl and reverse-proxy on the HTTPS port, api-ssl on 8729 (the API port when
        acme speaks to the router through api-ssl), SSTP on 443 - the services listed."""
        host = text(self.c('host')).strip()
        if not host:
            return []
        services = self.services(options or {})
        out = []
        if 'www-ssl' in services:
            out.append((host, as_int(self.c('port'), 443) if self.c('mode') in (None, '', 'rest')
                        else 443))
        if 'api-ssl' in services:
            port = 8729
            if self.c('mode') == 'api' and as_bool(self.c('api_tls'), True):
                port = as_int(self.c('api_port'), 8729) or 8729
            out.append((host, port, '', 'mikrotik-api-ssl'))
        for svc in ('reverse-proxy', 'sstp'):
            if svc in services and (host, 443) not in out:
                out.append((host, 443))
        return out

    # -- the certificates of the router, for "Find on the router" (1.0.257) -------------
    @api_job
    def catalog(self, key):
        if key != 'router_certs':
            raise PluginError('there is no list called %s here' % key, retry=False)
        uses, binds = {}, {}
        if self.rest_mode():
            certs = [norm(x) for x in self.rest('GET', '/certificate') or []
                     if isinstance(x, dict)]
            for path, prop, single, _cli in USES:
                try:
                    got = self.rest('GET', path, ok=range(0, 600)) or []
                except PluginError:
                    continue
                rows = configured(got) if path == '/ip/service' else \
                    (got if isinstance(got, list) else [got])
                for rec in rows:
                    if isinstance(rec, dict) and text(rec.get(prop)) not in ('', 'none'):
                        uses.setdefault(text(rec.get(prop)), []).append(
                            text(rec.get('name')) or path.rsplit('/', 2)[-2])
                        b = bind_word(path, text(rec.get('name')))
                        if b:
                            binds.setdefault(text(rec.get(prop)), []).append(b)
        else:
            with self.ssh() as s:
                certs = [norm(x) for x in parse_terse(self.ros(
                    s, '/certificate print detail terse without-paging', check=False))]
                for row in parse_terse(self.ros(s, '/ip service print detail terse '
                                                   'without-paging', check=False)):
                    if row.get('certificate') not in (None, '', 'none'):
                        uses.setdefault(row['certificate'], []).append(row.get('name') or '?')
                        if row.get('name'):
                            binds.setdefault(row['certificate'], []).append(row['name'])
        opts, picks = [], []
        want = [n for n in (getattr(self, 'hint_names', None) or []) if n]
        for c in certs:
            if not c['key'] or c['template']:
                continue
            names = [c['cn']] + [x.split(':', 1)[-1] for x in c['san'].split(',') if x]
            bits = [c['cn'] or '?']
            if c['not_after']:
                bits.append('until %s' % time.strftime('%Y-%m-%d', time.gmtime(c['not_after'])))
            if c['ca']:
                bits.append('a CA')
            if uses.get(c['name']):
                bits.append('used by %s' % ', '.join(uses[c['name']]))
            opts.append([c['name'], '%s - %s' % (c['name'], ', '.join(bits))])
            if want and not c['ca'] and any(covers(names, w) for w in want):
                picks.append(c['name'])
        said = '%d certificate(s) with their key on the router' % len(opts)
        if not opts:
            said = ('no certificate with its key on the router yet - leave the name empty '
                    '(acme-<certificate name>) or type one: the first deployment makes it')
        # 1.0.292: chosen, "Also bind it to" shows what is bound to it now
        sets = {c['name']: {'bind': '\n'.join(dict.fromkeys(binds.get(c['name'], [])))}
                for c in certs if c['key'] and not c['template']}
        return {'options': opts, 'said': said, 'pick': picks[0] if len(picks) == 1 else '',
                'sets': sets}

    # -- RouterOS 7, REST ---------------------------------------------------------
    def _find(self, want_fp):
        for c in self.rest('GET', '/certificate') or []:
            if norm_fp(c.get('fingerprint')) == want_fp:
                return c
        return None

    def _deploy_rest(self, bundle, options, name, prefix, services):
        fp = fp_of(bundle)
        found = self._find(fp)
        if found and self.unchanged(bundle, options):
            return self.same(bundle, 'as %s' % found.get('name'))
        if not found or found.get('private-key') not in ('true', True):
            found = self._import_rest(name, bundle)
        if found.get('name') != name:
            self.rest('PATCH', '/certificate/%s' % found['.id'], {'name': name},
                      what='naming the certificate')
        self.ctx.step('imported as %s' % name, 'ok')
        did = ['imported %s' % name]
        self._bind_rest(services, name, did)
        keep = self.keep(options)
        if keep >= 0:
            certs = self.rest('GET', '/certificate') or []
            used = set(x.get('certificate') for x in configured(self.rest('GET', '/ip/service')
                                                                 or []))
            # ...and the VPN servers' (1.0.51): an old one still bound to SSTP or OpenVPN was
            # taken away
            for path in SINGLETONS.values():
                try:
                    got = self.rest('GET', path, ok=range(0, 600)) or []
                except PluginError:
                    continue
                for r in (got if isinstance(got, list) else [got]):
                    if isinstance(r, dict) and r.get('certificate'):
                        used.add(r.get('certificate'))
            by = {c.get('name'): c for c in certs}
            for old in prune(by, prefix, keep, name):
                if old in used:
                    self.ctx.step('the old %s is still used: kept' % old, 'warn')
                    continue
                # a refusal said and gone on with, as over SSH: it failed the deployment
                # (bound already, not remembered - every renewal again) for an old one
                # RouterOS would not remove (one an IPsec identity or a hotspot still uses)
                try:
                    self.rest('DELETE', '/certificate/%s' % by[old]['.id'], ok=range(200, 300),
                              what='removing %s' % old)
                except PluginError as e:
                    self.ctx.step('the old %s stays: %s' % (old, e), 'warn')
                    continue
                self.ctx.step('removed the old %s' % old)
        self.remember(bundle, options)
        return ', '.join(did)

    def bind_hotspot(self, profile, name):
        """Hotspot: the server profiles' ssl-certificate - every profile, or the one named."""
        recs = configured(self.rest('GET', '/ip/hotspot/profile') or [])
        if profile:
            recs = [r for r in recs if r.get('name') == profile]
            if not recs:
                raise PluginError('there is no hotspot server profile %s' % profile, retry=False)
        if not recs:
            raise PluginError('there is no hotspot server profile on the router', retry=False)
        for r in recs:
            if r.get('ssl-certificate') != name:
                self.rest('PATCH', '/ip/hotspot/profile/%s' % r['.id'], {'ssl-certificate': name},
                          what='binding hotspot profile %s' % (r.get('name') or r['.id']))

    def bind_server(self, svc, name):
        """SSTP / OpenVPN server: its settings' set command (POST .../set); on a
        RouterOS where the OpenVPN server is a menu of records (7.26 lists it as a
        Directory), each record is changed (PATCH) when set is refused."""
        try:
            self.rest('POST', SINGLETONS[svc] + '/set', {'certificate': name},
                      what='binding %s' % svc)
            return
        except PluginError as e:
            first = e
        recs = self.rest('GET', SINGLETONS[svc], ok=range(200, 300), what='reading %s' % svc)
        recs = [r for r in (recs if isinstance(recs, list) else []) if isinstance(r, dict)
                and r.get('.id')]
        if not recs:
            raise first
        for r in recs:
            if r.get('certificate') != name:
                self.rest('PATCH', '%s/%s' % (SINGLETONS[svc], r['.id']), {'certificate': name},
                          what='binding %s %s' % (svc, r.get('name') or r['.id']))

    # -- RouterOS 6, CLI over SSH -------------------------------------------------
    def _not_on_this_version(self, svc, s=None):
        """A service a newer RouterOS has (reverse-proxy from 7.22, 1.0.279): on an older one
        it is left out with a word, not a failed deployment - the rest is bound."""
        ver = ''
        try:
            if s is not None:
                ver = self.ros(s, ':put [/system resource get version]', check=False).strip()
            else:
                ver = str((self.rest('GET', '/system/resource', what='its version') or {})
                          .get('version') or '')
        except Exception:                               # noqa: BLE001
            ver = ''
        return '%s left out: RouterOS %s has no such service (it is there from %s)' % (
            svc, (ver.split()[0] if ver else '?'), NEWER_SERVICES[svc])

    def _ssh_bind(self, s, svc, name):
        """True when bound; False when the RouterOS is too old for the service."""
        if svc in IP_SERVICES:      # the CLI's set on [find] of nothing is no error either
            n = self.ros(s, ':put [:len [/ip service find where name=%s]]' % ros_str(svc),
                         check=False)
            if n.strip() == '0':        # an answer of nothing (an older CLI): bound as before
                if svc in NEWER_SERVICES:
                    self.ctx.step(self._not_on_this_version(svc, s), 'warn')
                    return False
                raise PluginError('there is no service %s' % svc, retry=False)
        hs = hotspot_of(svc)
        if hs is not None:          # the CLI's set on [find] of nothing is no error
            n = self.ros(s, ':put [:len [/ip hotspot profile find%s]]'
                         % ((' where name=%s' % ros_str(hs)) if hs else ''), check=False)
            if n.strip() in ('', '0'):
                raise PluginError('there is no hotspot server profile %s' % hs if hs else
                                  'there is no hotspot server profile on the router', retry=False)
        self.ros(s, ssh_bind(svc, name))
        return True

    def _names(self, s, prefix):
        out = self.ros(s, ':foreach c in=[/certificate find where name~%s] do={:put '
                          '[/certificate get $c name]}' % ros_str('^' + re.escape(prefix)),
                       check=False)
        return [x.strip() for x in out.splitlines() if x.strip()]

    def _used_ssh(self, s):
        """The certificates the IP services and the SSTP/OpenVPN servers are bound to."""
        cmds = [':foreach i in=[/ip service find] do={:put ("USED " . [/ip service get $i '
                'certificate])}']
        for path in SINGLETONS.values():
            cli = '/' + ' '.join(path.strip('/').split('/'))
            cmds.append(':do {:put ("USED " . [%s get certificate])} on-error={}' % cli)
        used = set()
        for c in cmds:
            for ln in self.ros(s, c, check=False).splitlines():
                ln = ln.strip()
                if ln.startswith('USED ') and ln[5:].strip() not in ('', 'none', '*0'):
                    used.add(ln[5:].strip())
        return used

    def _deploy_ssh(self, bundle, options, name, prefix, services):
        with self.ssh() as s:
            have = self._names(s, prefix)
            if name in have and self.unchanged(bundle, options):
                return self.same(bundle, 'as %s' % name)
            if name not in have or as_bool(options.get('force')):
                crt, key = self._upload(s, name, bundle)
                try:
                    # inside (hunt t5): a refused remove left the key's file on the router
                    if name in have:
                        self.ros(s, '/certificate remove [find where name=%s]' % ros_str(name))
                    self.ros(s, '/certificate import file-name=%s passphrase=""' % ros_str(crt))
                    self.ros(s, '/certificate import file-name=%s passphrase=""' % ros_str(key))
                    # v6 names it after the file: <file>_0
                    self.ros(s, ':foreach c in=[/certificate find where name~%s] do={'
                                '/certificate set $c name=%s}'
                             % (ros_str('^' + re.escape(crt) + '_0$'), ros_str(name)), check=False)
                finally:
                    # the key's file never left on the router (1.0.51)
                    self.ros(s, '/file remove [find where name=%s or name=%s]'
                             % (ros_str(crt), ros_str(key)), check=False)
                if name not in self._names(s, prefix):
                    raise PluginError('the router did not take the certificate as %s' % name)
            self.ctx.step('imported as %s' % name, 'ok')
            for svc in services:
                if self._ssh_bind(s, svc, name):
                    self.ctx.step('%s uses %s' % (svc, name), 'ok')
            keep = self.keep(options)
            if keep >= 0:
                used = self._used_ssh(s)
                for old in prune(self._names(s, prefix), prefix, keep, name):
                    if old in used:             # as over REST (1.0.79): one in use stays
                        self.ctx.step('the old %s is still used: kept' % old, 'warn')
                        continue
                    self.ros(s, '/certificate remove [find where name=%s]' % ros_str(old),
                             check=False)
                    self.ctx.step('removed the old %s' % old)
        self.remember(bundle, options)
        return 'imported %s, %s' % (name, ', '.join(services) or 'not bound')
