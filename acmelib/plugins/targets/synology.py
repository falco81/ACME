# -*- coding: utf-8 -*-
"""
Synology DSM: the certificate imported (or the one acme put there before
replaced) through the DSM web API, optionally made the default and assigned to
services.

1.0.280, checked against the DSM API notes (SYNO.Core.Certificate* is not
documented by Synology; the calls are those of acme.sh, N4S4 and the terraform
provider):
- the sign-in path and version are asked of SYNO.API.Info (at most 7), not
  fixed to entry.cgi v6;
- 2-step verification: a TOTP secret (a code made at each sign-in), or a one-time
  code once - DSM then gives a device token, kept, and later sign-ins use it;
- the SynoToken goes as the header and as the SynoToken= parameter of the import;
- after an import or a change of services DSM restarts its web server - a
  connection cut then is no failure: acme waits and checks with a new list;
- the services the certificate had stay with it (checked), and "Use it for"
  moves services to it (SYNO.Core.Certificate.Service set; one that has it
  already is not sent - DSM 6 would drop it);
- a certificate on the NAS can be picked to be replaced (Find on the NAS);
- DSM's error numbers in words.
- as on MikroTik and FortiGate, "Certificate on the NAS": one certificate kept
  across renewals (replaced in place, its services stay with it) - picked on the
  NAS, typed, or automatic acme-<certificate name> - or a new one each time
  (acme-<name>-<date>-<serial>), the services moved to it and the older ones
  removed. A new deployment gets the first.
A deployment saved before without the choice works as before: the certificate
with the description "acme <name>" (or the one typed) replaced, made the default
if asked or if it was.
"""
from __future__ import annotations

import json
import time
import urllib.parse

from acmelib.plugins.targets._common import (
    HttpTarget, PluginError, field, as_bool, label_of, http_fields, tls_fields, verify_fields,
    multipart, form, text, keep_field, object_name, name_prefix, prune)

ERRORS = {100: 'an unknown error', 101: 'a parameter is missing', 102: 'no such API',
          103: 'no such method', 104: 'this version is not supported',
          105: 'not allowed - the account must be in the administrators group',
          106: 'the session timed out', 107: 'the session was ended by another sign-in',
          119: 'the session is not valid'}
SIGN_IN_ERRORS = {400: 'wrong account or password', 401: 'the account is disabled',
                  402: 'permission denied', 403: '2-step verification: a code is needed',
                  404: 'the 2-step verification code is wrong',
                  406: '2-step verification is enforced for this account',
                  407: 'this IP address is blocked', 408: 'the password has expired',
                  409: 'the password has expired', 410: 'the password must be changed'}
DEVICE = 'acme'
SERVICES_SUGGESTED = [['System default', 'DSM itself (System default / DSM Desktop Service)'],
                      ['FTPS', 'FTPS'], ['WebDAV Server', 'WebDAV'],
                      ['Synology Drive Server', 'Synology Drive'],
                      ['VPN Server', 'VPN Server'], ['Log Receiving', 'Log Receiving'],
                      ['KMIP', 'KMIP'],
                      ['Synology Storage Console Server', 'Synology Storage Console'],
                      ['*', 'every service']]
# DSM itself is "DSM Desktop Service" on one DSM and "System default" on another (7.2): the
# same service (system/default) - either name finds it
SAME_SERVICE = {'dsm desktop service': ('system', 'default'),
                'system default': ('system', 'default'), 'dsm': ('system', 'default')}


def service_named(s, name):
    n = text(name).strip().lower()
    return text(s.get('display_name')).strip().lower() == n or \
        (n in SAME_SERVICE and service_key(s) == SAME_SERVICE[n])


def words_of(api, code):
    if api == 'SYNO.API.Auth' and code in SIGN_IN_ERRORS:
        return SIGN_IN_ERRORS[code]
    return ERRORS.get(code, 'error %s' % code)


def totp(secret_b32, now=None):
    from acmelib.plugins.challenges.inwx import totp as t
    return t(secret_b32, now)


def service_key(s):
    return (s.get('subscriber'), s.get('service'))


def wanted_services(lines):
    out = []
    for ln in text(lines or '').replace(',', '\n').splitlines():
        ln = ln.strip()
        if ln and ln not in out:
            out.append(ln)
    return out


class SynologyTarget(HttpTarget):
    kind = 'synology'
    # 1.0.280: discovery - signed in, the DSM and its certificates shown
    discovery = True
    discover_keys = ['host', 'port', 'user', 'password', 'totp_secret', 'otp', 'verify_tls']
    title = 'Synology DSM'
    vendor = 'Synology'
    description = ('Imports the certificate through the DSM web API, replacing the one acme '
                   'put there before, can make it the default certificate and assign it to '
                   'services.')
    doc = 'targets.md'
    default_verify_port = 5001
    fields = http_fields(5001, 'nas.example.local') + [
        field('user', 'User', 'text', required=True,
              help='a member of the administrators group (best one made only for acme)'),
        field('password', 'Password', 'secret', required=True),
        field('totp_secret', '2-step verification secret', 'secret',
              help='only for an account with 2-step verification: the secret (base32) shown '
                   'as text when it was set up - acme makes the code at each sign-in. Or leave '
                   'it empty and use the one-time code below once'),
        field('otp', 'One-time code (once)', 'text',
              help='only for an account with 2-step verification and no secret above: type '
                   'the current code from the authenticator app and press Try it - DSM gives '
                   'acme a device token, kept, and later sign-ins need no code'),
    ] + tls_fields()
    deploy_fields = [
        # 1.0.280: one certificate is what a new deployment gets; one saved before without
        # the choice works as before (deploy() reads a missing one so)
        field('cert_mode', 'Certificate on the NAS', 'select', default='keep',
              options=[['keep', 'One certificate kept across renewals (replaced in place)'],
                       ['new', 'a new one each time (acme-<name>-<date>), the services below '
                               'moved to it']],
              help='One certificate: it is replaced in place at every renewal, so whatever '
                   'uses it on the NAS (DSM, FTPS, WebDAV, a reverse proxy entry …) keeps it - '
                   'assign it to services once, by hand if you like'),
        field('desc', 'The certificate on the NAS', 'catalog', catalog='nas_certs',
              autoload=False, load_label='Find on the NAS',
              placeholder='acme-<certificate name>',
              empty_label='automatic: acme-<certificate name>',
              show_if={'cert_mode': ['keep']},
              help='its description in Control Panel → Security → Certificate - found on the '
                   'NAS or typed by hand; empty: acme-<certificate name>, made by the first '
                   'deployment and kept after it'),
        field('bind', 'Also use it for', 'list', default='', show_if={'cert_mode': ['keep']},
              suggest=SERVICES_SUGGESTED,
              placeholder='empty: what uses it now keeps using it',
              help='empty: nothing is moved - the services the certificate has keep it after '
                   'every renewal; else one a line, the name as Control Panel → Security → '
                   'Certificate → Settings shows it (a reverse proxy entry by its host name), '
                   'or * for every service'),
        field('services', 'Use it for', 'list', default='System default',
              show_if={'cert_mode': ['new']}, suggest=SERVICES_SUGGESTED,
              help='one a line, the name as Control Panel → Security → Certificate → Settings '
                   'shows it (a reverse proxy entry by its host name), or * for every service; '
                   'what used the previous one acme made moves too'),
        field('default', 'Make it the default certificate', 'bool', default=False),
        keep_field(1),
    ] + verify_fields(5001)

    sid = None
    syno_token = None
    auth_path = 'entry.cgi'
    auth_version = 6

    # -- calls -------------------------------------------------------------------------
    def api(self, params, body=None, ctype=None, what=None, path=None):
        q = dict(params)
        if self.sid:
            q['_sid'] = self.sid
        h = {}
        if self.syno_token:
            h['X-SYNO-TOKEN'] = self.syno_token
        path = path or 'entry.cgi'
        if body is None:
            body, ctype = form(q), 'application/x-www-form-urlencoded'
            url = '/webapi/' + path
        else:
            if self.syno_token:
                q['SynoToken'] = self.syno_token
            url = '/webapi/%s?%s' % (path, urllib.parse.urlencode(q))
        h['Content-Type'] = ctype
        try:
            st, hd, d = self.req('POST', url, body, h, what=what)
        except PluginError as e:
            if '(404)' in str(e):
                # 1.0.281: a web page of DSM's web server (its "not found" page, HTML in the
                # words) - the address answers, but it is not DSM's own: a reverse proxy rule or
                # a Web Station site on that name, or the port of another service
                raise PluginError(
                    '%s: %s:%s answers with a web page, not DSM\'s API (/webapi/%s is not there) '
                    '- DSM sends that name elsewhere (its Customized domain in Control Panel → '
                    'Login Portal, a reverse proxy rule or a Web Station site), or the port is '
                    'another service\'s: use the NAS\'s IP address (or another name of it) and '
                    'DSM\'s own port (HTTPS 5001 unless it was changed in Login Portal)' % (
                        what or params.get('api'), self.c('host'), self.c('port'), path),
                    retry=False)
            raise
        if not isinstance(d, dict) or not d.get('success'):
            code = (d.get('error') or {}).get('code') if isinstance(d, dict) else None
            api = params.get('api')
            raise PluginError('%s: DSM said %s' % (what or api, words_of(api, code)
                                                   if code is not None else 'no answer it reads'),
                              detail=text(d)[:400],
                              retry=code not in (105, 400, 401, 402, 403, 404, 406, 407, 408,
                                                 409, 410) and code not in range(101, 105))
        return d.get('data') or {}

    def _device_key(self):
        return 'synology:device:%s@%s' % (self.c('user'), self.c('host'))

    def login(self):
        try:
            info = self.api({'api': 'SYNO.API.Info', 'version': 1, 'method': 'query',
                             'query': 'SYNO.API.Auth'}, what='asking DSM its sign-in',
                            path='query.cgi').get('SYNO.API.Auth') or {}
            self.auth_path = info.get('path') or 'entry.cgi'
            self.auth_version = max(3, min(int(info.get('maxVersion') or 6), 7))
        except (PluginError, ValueError, TypeError):
            self.auth_path, self.auth_version = 'entry.cgi', 6     # as before 1.0.280
        q = {'api': 'SYNO.API.Auth', 'version': self.auth_version, 'method': 'login',
             'account': self.c('user'), 'passwd': self.c('password'),
             'session': 'Certificate', 'format': 'sid', 'enable_syno_token': 'yes'}
        kept = None
        try:
            kept = self.ctx.kv_get(self._device_key())
        except Exception:                               # noqa: BLE001
            kept = None
        secret = (self.c('totp_secret') or '').strip()
        code = (self.c('otp') or '').strip()
        if secret:
            try:
                # a code close to its end may be gone by the time DSM reads it
                left = 30 - int(time.time()) % 30
                if left < 4:
                    time.sleep(left + 1)
                q['otp_code'] = totp(secret)
            except (ValueError, TypeError):
                raise PluginError('the 2-step verification secret is not base32 text',
                                  retry=False)
        elif kept and kept.get('id'):
            q['device_name'] = DEVICE
            q['device_id'] = kept['id']
        elif code:
            q.update({'otp_code': code, 'enable_device_token': 'yes', 'device_name': DEVICE})
        try:
            d = self.api(q, what='signing in', path=self.auth_path)
        except PluginError as e:
            if 'a code is needed' in str(e):
                raise PluginError('signing in: the account has 2-step verification - put its '
                                  'secret in "2-step verification secret", or type the current '
                                  'code in "One-time code (once)" and press Try it',
                                  retry=False)
            if kept and kept.get('id') and 'code' in str(e):
                try:
                    self.ctx.kv_set(self._device_key(), None)
                except Exception:                       # noqa: BLE001
                    pass
            raise
        self.sid, self.syno_token = d.get('sid'), d.get('synotoken')
        if not self.sid:
            raise PluginError('DSM gave no session', retry=False)
        did = d.get('device_id') or d.get('did')
        if did and not secret:
            try:
                self.ctx.kv_set(self._device_key(), {'id': did, 'at': int(time.time())})
            except Exception:                           # noqa: BLE001
                pass
            if code:
                self.ctx.step('DSM gave acme a device token: later sign-ins need no code '
                              '(the one-time code can be emptied)', 'ok')

    def logout(self):
        if self.sid:
            try:
                self.api({'api': 'SYNO.API.Auth', 'version': self.auth_version,
                          'method': 'logout', 'session': 'Certificate'}, path=self.auth_path)
            except PluginError:
                pass
            self.sid = self.syno_token = None

    def certs(self):
        return self.api({'api': 'SYNO.Core.Certificate.CRT', 'version': 1, 'method': 'list'},
                        what='listing the certificates').get('certificates') or []

    def certs_after(self, seconds=90):
        """After an import or a change of services DSM restarts its web server: the list
        is asked again until it answers (signing in again if the session went with it)."""
        end = time.time() + seconds
        last = None
        while True:
            try:
                return self.certs()
            except PluginError as e:
                last = e
                if 'cannot be reached' not in str(e) and 'session' not in str(e):
                    raise
            if time.time() > end:
                raise PluginError('DSM did not answer after the change: %s' % last)
            time.sleep(3)
            if last and 'session' in str(last):
                self.sid = self.syno_token = None
                try:
                    self.login()
                except PluginError:
                    pass

    # -- tests and lists ---------------------------------------------------------------
    def test(self):
        self.login()
        try:
            return 'signed in to %s, %d certificates' % (self.c('host'), len(self.certs()))
        finally:
            self.logout()

    def discover_setup(self):
        """Read-only: signed in, DSM's model and version (SYNO.DSM.Info getinfo) and the
        certificates on it, with the services each serves."""
        out = {'sets': {}, 'choices': {}, 'facts': [], 'notes': []}
        self.login()
        try:
            try:
                d = self.api({'api': 'SYNO.DSM.Info', 'version': 2, 'method': 'getinfo'},
                             what='asking DSM about itself')
            except PluginError:
                d = {}
            for label, v in (('Model', d.get('model')),
                             ('DSM', d.get('version_string') or d.get('version')),
                             ('Serial number', d.get('serial'))):
                if text(v).strip():
                    out['facts'].append([label, text(v).strip()])
            certs = self.certs()
        finally:
            self.logout()
        out['facts'].append(['Certificates on the NAS', str(len(certs))])
        for c in certs:
            svc = [s.get('display_name') for s in c.get('services') or [] if s.get('display_name')]
            out['facts'].append([c.get('desc') or c.get('id') or '?', '%s, until %s%s%s' % (
                (c.get('subject') or {}).get('common_name') or '?', c.get('valid_till') or '?',
                ', the default' if c.get('is_default') else '',
                (', used by ' + ', '.join(svc)) if svc else '')])
        out['notes'].append('Which certificate a deployment replaces is picked in the '
                            'deployment: The certificate on the NAS → Find on the NAS')
        return out

    def catalog(self, key):
        if key != 'nas_certs':
            raise PluginError('there is no list called %s here' % key, retry=False)
        self.login()
        try:
            got = self.certs()
        finally:
            self.logout()
        opts, sets = [], {}
        for c in got:
            subj = c.get('subject') or {}
            svc = [s.get('display_name') for s in c.get('services') or [] if s.get('display_name')]
            # 1.0.292: chosen, the form shows what uses it now and whether it is the default
            sets[c.get('desc') or c.get('id')] = {'bind': '\n'.join(svc),
                                                  'default': bool(c.get('is_default'))}
            label = '%s - %s, until %s%s%s' % (
                c.get('desc') or '(no description)', subj.get('common_name') or '?',
                c.get('valid_till') or '?', ', the default' if c.get('is_default') else '',
                (', used by ' + ', '.join(svc[:4]) + (' …' if len(svc) > 4 else '')) if svc
                else '')
            opts.append([c.get('desc') or c.get('id'), label])
        return {'options': opts, 'sets': sets}

    # -- deploying ---------------------------------------------------------------------
    def _bind(self, cid, names, certs):
        everything = '*' in names
        settings, seen = [], set()
        for c in certs:
            for s in c.get('services') or []:
                name = s.get('display_name')
                hit = [n for n in names if n != '*' and service_named(s, n)]
                if not (everything or hit):
                    continue
                seen.update(hit)
                if c.get('id') == cid:
                    continue                    # has it: not sent (DSM 6 would drop it)
                if s.get('user_setable') is False:
                    self.ctx.step('%s: DSM does not let it change - left' % name, 'warn')
                    continue
                settings.append({'service': s, 'old_id': c.get('id'), 'id': cid})
        missing = [n for n in names if n != '*' and n not in seen]
        if missing:
            raise PluginError('no service called %s on the NAS (the names as Control Panel → '
                              'Security → Certificate → Settings shows them)'
                              % ', '.join(missing), retry=False)
        if not settings:
            return []
        try:
            self.api({'api': 'SYNO.Core.Certificate.Service', 'version': 1, 'method': 'set',
                      'settings': json.dumps(settings, separators=(',', ':'))},
                     what='assigning the services')
        except PluginError as e:
            if 'cannot be reached' not in str(e):
                raise
            self.ctx.step('the connection was cut (DSM restarts its web server) - checking',
                          'info')
        now = next((c for c in self.certs_after() if c.get('id') == cid), {})
        have = {service_key(s) for s in now.get('services') or []}
        bad = [x['service'].get('display_name') for x in settings
               if service_key(x['service']) not in have]
        if bad:
            raise PluginError('the certificate was not assigned to %s' % ', '.join(
                text(b) for b in bad))
        return [text(x['service'].get('display_name')) for x in settings]

    def _import(self, bundle, desc, old, make_default):
        """-> the certificate as DSM lists it after the import (and that list)."""
        chain = text(bundle.as_format('chain-pem'))
        parts = [('key', ('privkey.pem', bundle.as_format('key-pem'), 'application/x-pem-file')),
                 ('cert', ('cert.pem', bundle.as_format('cert-pem'), 'application/x-pem-file'))]
        if chain.strip():
            parts.append(('inter_cert', ('chain.pem', chain.encode(), 'application/x-pem-file')))
        parts += [('id', old.get('id', '') if old else ''), ('desc', desc)]
        if make_default:
            parts.append(('as_default', 'true'))
        body, ctype = multipart(parts)
        new_id = None
        try:
            r = self.api({'api': 'SYNO.Core.Certificate', 'version': 1, 'method': 'import'},
                         body, ctype, what='importing the certificate')
            new_id = (r or {}).get('id')
        except PluginError as e:
            if 'cannot be reached' not in str(e):
                raise
            self.ctx.step('the connection was cut (DSM restarts its web server) - checking',
                          'info')
        after = self.certs_after()
        if old:
            new = next((c for c in after if c.get('id') == old.get('id')), None)
        else:
            new = next((c for c in after if new_id and c.get('id') == new_id), None) or \
                next((c for c in after if c.get('desc') == desc), None)
        if not new:
            raise PluginError('DSM did not show the certificate "%s" after the import' % desc)
        if old:
            lost = {service_key(s) for s in old.get('services') or []} - \
                {service_key(s) for s in new.get('services') or []}
            if lost:
                self.ctx.step('services the certificate had lost it: %s' % ', '.join(
                    text(s[1]) for s in sorted(lost, key=text)), 'warn')
        return new, after

    @staticmethod
    def _pick(certs, want):
        """The certificate a description (or a DSM id) names - the default first, if two."""
        got = [c for c in certs if want and (c.get('desc') == want or c.get('id') == want)]
        got.sort(key=lambda c: not c.get('is_default'))
        return got[0] if got else None

    def deploy(self, bundle, options):
        options = options or {}
        mode = options.get('cert_mode') or 'before'     # saved before 1.0.280: as before
        self.login()
        try:
            if mode == 'new':
                return self._deploy_new(bundle, options)
            typed = text(options.get('desc')).strip()
            if mode == 'keep':
                desc = typed or 'acme-' + label_of(bundle, options, 60)
                names = wanted_services(options.get('bind'))
            else:
                desc = typed or 'acme %s' % label_of(bundle, options)
                names = wanted_services(options.get('services'))
            certs = self.certs()
            old = self._pick(certs, desc)
            if old and old.get('desc'):
                desc = old['desc']
            if self.unchanged(bundle, options, present=lambda: bool(old)):
                moved = self._bind(old.get('id'), names, certs) if names else []
                if not moved:
                    return self.same(bundle, 'as "%s"' % desc)
                for m in moved:
                    self.ctx.step('%s uses it' % m, 'ok')
                return 'the same certificate, ' + ', '.join(moved)
            make_default = as_bool(options.get('default')) or bool(old and old.get('is_default'))
            new, after = self._import(bundle, desc, old, make_default)
            words = '%s "%s"%s' % ('replaced' if old else 'imported', desc,
                                   ' (default)' if make_default else '')
            self.ctx.step(words, 'ok')
            moved = self._bind(new.get('id'), names, after) if names else []
            for m in moved:
                self.ctx.step('%s uses it' % m, 'ok')
            self.remember(bundle, options)
            return words + (', ' + ', '.join(moved) if moved else '')
        finally:
            self.logout()

    def _deploy_new(self, bundle, options):
        """A new certificate each time (acme-<name>-<date>-<serial>): the services asked and
        those the previous ones acme made had move to it; the older ones without a service
        are removed beyond "Previous versions to keep"."""
        name = object_name(bundle, options, 120)
        prefix = name_prefix(bundle, options, 120)
        certs = self.certs()
        cur = self._pick(certs, name)
        mine = [c for c in certs if text(c.get('desc')).startswith(prefix) and c is not cur]
        if self.unchanged(bundle, options, present=lambda: bool(cur)):
            return self.same(bundle, 'as "%s"' % name)
        make_default = as_bool(options.get('default')) or any(c.get('is_default') for c in mine)
        if cur:
            new, after = cur, certs
            words = '"%s" is there already' % name
        else:
            new, after = self._import(bundle, name, None, make_default)
            words = 'imported "%s"%s' % (name, ' (default)' if make_default else '')
            self.ctx.step(words, 'ok')
        names = wanted_services(options.get('services'))
        for c in mine:                      # what used the previous ones follows
            for s in c.get('services') or []:
                if s.get('display_name') and not any(service_named(s, n) for n in names):
                    names.append(s['display_name'])
        moved = self._bind(new.get('id'), names, after) if names else []
        for m in moved:
            self.ctx.step('%s uses it' % m, 'ok')
        gone = self._prune(prefix, name, options)
        self.remember(bundle, options)
        return words + (', ' + ', '.join(moved) if moved else '') + \
            (', removed %d older' % gone if gone else '')

    def _prune(self, prefix, name, options):
        keep = self.keep(options)
        if keep < 0:
            return 0
        certs = self.certs_after()
        by_desc = {text(c.get('desc')): c for c in certs if text(c.get('desc')).startswith(prefix)}
        drop = []
        for d in prune(list(by_desc), prefix, keep, name):
            c = by_desc[d]
            if c.get('services') or c.get('is_default'):
                self.ctx.step('the old "%s" is still used: kept' % d, 'warn')
                continue
            drop.append(c)
        if not drop:
            return 0
        try:
            self.api({'api': 'SYNO.Core.Certificate.CRT', 'version': 1, 'method': 'delete',
                      'ids': json.dumps([c.get('id') for c in drop])},
                     what='removing the older ones')
        except PluginError as e:
            if 'cannot be reached' not in str(e):
                self.ctx.step('the older ones stay: %s' % e, 'warn')
                return 0
        for c in drop:
            self.ctx.step('removed the old "%s"' % c.get('desc'), 'ok')
        return len(drop)
