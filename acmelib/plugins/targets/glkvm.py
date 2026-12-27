# -*- coding: utf-8 -*-
"""
GL.iNet KVM (Comet GL-RM1 / GL-RM1PE / GL-RM4PE, the GLKVM firmware built on kvmd): the
certificate of its web interface (HTTPS) set over its HTTP API - one call, then the device
restarts its nginx by itself.

    POST https://<kvm>/api/system/ssl_cert     X-KVMD-User: admin  X-KVMD-Passwd: <password>
      {"ssl_cert": "<leaf first, then the intermediates, PEM>", "ssl_key": "<PEM, not
       encrypted>"}
      -> 200 {"ok": true, "result": {"message": "... Nginx will be restarted",
                                     "success": true}}
    GET  https://<kvm>/api/upgrade/version   -> {"ok": true, "result": {version, model}}
    With 2-step verification (TOTP) the 6-digit code is put right after the password, in
    every request.
    Errors: {"ok": false, "result": {"error": ..., "error_msg": ...}}; 400 a bad parameter
    (certificate, key, the key not of the first certificate, JSON), 401 / 403 the account,
    the password or the TOTP code, 409 busy, 413 the body too large (32 KiB; older firmware
    8 KiB), 429 the sign-in lock.

Checked against the user's collection of documents, glkvm-rm4pe-api/ (01-vymena-certifikatu,
02-autentizace, 03-api-reference, openapi.json, overeni/PROTOKOL.md: firmware RM4PE 1.10.5,
run in an emulation, not on a device) and the device's public source code:
    https://github.com/gl-inet/glkvm (kvmd 1.10.0: the system and auth API)
    https://docs.gl-inet.com/kvm/en/user_guide/gl-rm1/ (the certificate since firmware 1.8.0)

Less certain:
    - GL.iNet does not document this API: a newer firmware may change it;
    - HTTP 200 means only "saved": nginx restarts half a second after the answer and the API
      does not say how it went - acme waits for the device to serve the new certificate;
    - the API checks only the first certificate of the chain: a damaged second one is taken,
      and nginx then does not start (put right only over SSH) - acme parses every
      certificate before it sends them;
    - an empty {} puts the device's self-signed certificate back and answers success - acme
      never sends an empty certificate or key;
    - GET /api/system/ssl_cert answers the private key too: acme never reads it, it compares
      what the device serves in a TLS handshake;
    - the restart breaks open connections (the video too), about a second.
"""
from __future__ import annotations

import hashlib
import time

from acmelib.plugins.targets._common import (
    HttpTarget, PluginError, field, text, norm_fp, fp_of, http_fields, tls_fields,
    verify_fields, join_hostport, pem_blocks, pem_to_der, as_int, as_bool, without_root,
    served_fingerprint)

LIMIT = 32 * 1024           # the body nginx takes for /api/system/ssl_cert (1.10.5)
WAIT_S = 60                 # for nginx to serve the new certificate after the answer

# the start of error_msg of a 400 (01-vymena-certifikatu.md, Chyby) in words
BAD_WORDS = [
    ('Certificate and key match validation failed',
     'the key does not belong to the first certificate - the chain must start with the '
     'certificate itself'),
    ('Certificate validation failed', 'the device did not take the certificate as PEM'),
    ('Private key validation failed',
     'the device did not take the key (not PEM, or with a password)'),
    ('ssl_cert parameter is required', 'the certificate was missing in the request'),
    ('ssl_key parameter is required', 'the key was missing in the request'),
    ('Invalid JSON format', 'the device did not read the request as JSON'),
]


def totp(secret_b32, now=None):
    from acmelib.plugins.challenges.inwx import totp as t
    return t(secret_b32, now)


class GlKvmTarget(HttpTarget):
    kind = 'glkvm'
    discovery = False       # nothing to find: one device, its address and password
    title = 'GL.iNet KVM (Comet GL-RM1 / RM1PE / RM4PE)'
    vendor = 'GL.iNet'
    description = ('Sets the HTTPS certificate of a GL.iNet Comet KVM (GLKVM firmware 1.8.0 '
                   'or later) over its API (POST /api/system/ssl_cert) with the admin '
                   'password; the device restarts its web server by itself and acme waits '
                   'until it serves the new certificate.')
    doc = 'targets.md'
    fields = http_fields(443, 'kvm.example.local') + [
        field('user', 'User', 'text', default='admin',
              help='the KVM\'s account - admin'),
        field('password', 'Password', 'secret', required=True,
              help='the password of the KVM\'s web interface (also the root password of its '
                   'SSH)'),
        field('totp_secret', '2-step verification secret', 'secret',
              help='only with 2-step verification (TOTP) on the KVM: its secret (base32) - '
                   'acme puts the current code after the password in each request'),
    ] + tls_fields()
    deploy_fields = verify_fields()

    # -- the API ------------------------------------------------------------------------------
    def passwd(self):
        pw = text(self.c('password'))
        sec = text(self.c('totp_secret')).replace(' ', '').strip()
        if sec:
            try:
                pw += totp(sec)
            except Exception as e:                      # noqa: BLE001
                raise PluginError('the 2-step verification secret is not base32: %s' % e,
                                  retry=False)
        return pw

    def auth_headers(self):
        return {'X-KVMD-User': text(self.c('user', 'admin')).strip() or 'admin',
                'X-KVMD-Passwd': self.passwd()}

    def call(self, method, path, body=None, what=None):
        if not text(self.c('password')):
            raise PluginError('the KVM\'s password is needed', retry=False)
        what = what or path
        st, hd, d = self.req(method, path, body, ok=range(200, 600), what=what)
        res = d.get('result') if isinstance(d, dict) else None
        msg = text(res.get('error_msg') or res.get('message')) if isinstance(res, dict) else ''
        if st == 200 and isinstance(d, dict) and d.get('ok') is not False:
            if isinstance(res, dict) and res.get('success') is False:
                raise PluginError('%s: the KVM answered without success: %s'
                                  % (what, msg or 'no reason'), detail=text(d)[:2000],
                                  retry=False)
            return res
        if st in (401, 403):
            raise PluginError('%s: the KVM refused the account (%d) - the user, the password, '
                              'or with 2-step verification on the secret' % (what, st),
                              retry=False)
        if st == 404:
            raise PluginError('%s: the KVM has no such API (404) - GLKVM firmware 1.8.0 or '
                              'later is needed' % what, retry=False)
        if st == 409:
            raise PluginError('%s: the KVM is busy (409) - tried again later' % what,
                              detail=text(d)[:2000], retry=True)
        if st == 413:
            raise PluginError('%s: the request is too large for the KVM (413) - use an ECDSA '
                              'P-256 key (much smaller than RSA) or a shorter chain; older '
                              'firmware takes only 8 KiB' % what, retry=False)
        if st == 429:
            raise PluginError('%s: the KVM locked sign-ins from acme\'s address for a while '
                              '(429, 10 wrong passwords in 10 minutes)' % what, retry=True)
        if st == 400:
            words = next((w for k, w in BAD_WORDS if msg.startswith(k)), msg or 'a bad request')
            raise PluginError('%s: %s' % (what, words), detail=text(d)[:2000], retry=False)
        raise PluginError('%s: the KVM said %d%s' % (what, st, ' - %s' % msg if msg else ''),
                          detail=text(d)[:2000], retry=st >= 500)

    def version(self):
        r = self.call('GET', '/api/upgrade/version', what='reading the version')
        return r if isinstance(r, dict) else {}

    def port(self):
        return as_int(self.c('port', 443), 443)

    def served(self):
        """The SHA-256 of the certificate the KVM serves now, '' when it does not answer."""
        try:
            return served_fingerprint(self.c('host'), self.port(), self.c('host'))
        except Exception:                               # noqa: BLE001
            return ''

    # -- what acme does -------------------------------------------------------------------------
    def test(self):
        v = self.version()
        fp = self.served()
        return '%s %s at %s%s' % (
            text(v.get('model')) or 'GL.iNet KVM', text(v.get('version')) or '(version not '
            'read)', self.c('host'), ' - serves %s' % fp[:16] if fp else '')

    @staticmethod
    def checked_chain(pem):
        """The chain as it is sent: every certificate parsed (the KVM checks only the first;
        a damaged one after it stops its web server), nothing else in it."""
        blocks = pem_blocks(text(pem))
        if not blocks:
            raise PluginError('there is no certificate to send', retry=False)
        from acmelib.certs import pki
        for i, b in enumerate(blocks):
            try:
                pki.cert_info(b)
            except Exception as e:                      # noqa: BLE001
                raise PluginError('certificate %d of the chain cannot be read (%s) - not sent: '
                                  'the KVM would take it and its web server would not start'
                                  % (i + 1, e), retry=False)
        return ''.join(text(b).strip() + '\n' for b in blocks)

    def deploy(self, bundle, options):
        options = options or {}
        kt = text(getattr(bundle, 'key_type', '') or '').lower()
        if kt and not kt.startswith(('rsa', 'ec')):
            raise PluginError('the KVM takes an RSA or ECDSA key, not %s' % kt, retry=False)
        want = norm_fp(fp_of(bundle))
        if not as_bool(options.get('force')) and norm_fp(self.served()) == want:
            self.remember(bundle, options)
            return self.same(bundle, 'served by the KVM')
        chain = self.checked_chain(without_root(bundle).fullchain_pem)
        if hashlib.sha256(pem_to_der(pem_blocks(chain)[0])).hexdigest() != want.replace(
                ':', '').lower():
            raise PluginError('the chain does not start with the certificate itself - not '
                              'sent', retry=False)
        key = text(bundle.as_format('key-pem'))
        if 'PRIVATE KEY-----' not in key or 'ENCRYPTED' in key:
            raise PluginError('there is no private key without a password to send - not sent '
                              '(an empty one would put the KVM\'s own certificate back)',
                              retry=False)
        body = {'ssl_cert': chain, 'ssl_key': key}
        import json as _json
        if len(_json.dumps(body).encode()) > LIMIT:
            raise PluginError('the certificate, chain and key are over the KVM\'s 32 KiB - use '
                              'an ECDSA P-256 key (much smaller than RSA)', retry=False)
        self.call('POST', '/api/system/ssl_cert', body,
                  what='setting the certificate (/api/system/ssl_cert)')
        self.ctx.step('the KVM saved the certificate and restarts its web server', 'ok')
        # 200 is only "saved": nginx restarts after the answer, and says nothing of it
        sleep = getattr(self, '_sleep', time.sleep)
        got = ''
        for _i in range(max(1, as_int(options.get('wait_s', WAIT_S), WAIT_S) // 2)):
            sleep(2)
            got = norm_fp(self.served())
            if got == want:
                break
        if got != want:
            raise PluginError(
                'the KVM saved the certificate, but %s - its web server may not have started: '
                'over SSH (root, the same password) look at /etc/kvmd/user/ssl/server.crt and '
                '/etc/init.d/S99kvmd-nginx restart' % (
                    'it still serves another one' if got else 'its HTTPS does not answer'),
                retry=False)
        self.ctx.step('the KVM serves the new certificate', 'ok')
        self.remember(bundle, options)
        return 'set the HTTPS certificate (the web server restarted)'

    def served_places(self, options):
        return [(self.c('host'), self.port())] if self.c('host') else []

    def verify(self, bundle, options):
        options = dict(options or {})
        if not options.get('verify') and self.c('host'):
            options['verify'] = join_hostport(self.c('host'), self.port())
        return HttpTarget.verify(self, bundle, options)
