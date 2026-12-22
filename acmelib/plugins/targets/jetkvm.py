# -*- coding: utf-8 -*-
"""
JetKVM: the certificate of its web interface (HTTPS) set over its JSON-RPC API with an API
token of the Admin role - the device takes it at once, for the next connections, without a
restart.

    POST https://<kvm>/api/rpc  Authorization: Bearer jk_...   one JSON-RPC 2.0 call a request
      {"jsonrpc":"2.0","id":1,"method":"getLocalVersion"}            (role View) appVersion
      {"jsonrpc":"2.0","id":1,"method":"getTLSState"}                (role Admin) mode, certificate
      {"jsonrpc":"2.0","id":1,"method":"setTLSState","params":{"state":{
          "mode":"custom","certificate":"<leaf + intermediates, PEM>","privateKey":"<PEM>"}}}
    A method that failed answers HTTP 200 with "error" (-32603, the reason in error.data);
    401 / -32001 a bad, revoked or expired token, 403 / -32002 a role below Admin,
    403 / -32004 the API switched off, 409 / -32005 a person controls the KVM.

Checked against the user's collection of the vendor's documents, api-docs/jetkvm/
(01-ACME-vymena-certifikatu.md, 02-HTTP-endpointy.md, 03-RPC-metody.md,
04-RPC-datove-typy.md, official/JetKVM-API.md), made from the device's source code:
    https://github.com/jetkvm/kvm (jsonrpc.go: getTLSState / setTLSState, web_tls.go: TLSState,
    api_access.go: the token roles; commit 1c9cb7d4, firmware 0.5.12 and 0.5.13)
    https://jetkvm.com/docs

Less certain:
    - JetKVM does not promise its API stays as it is: a newer firmware may change or drop these
      methods (the documents are from the code, not from a published reference);
    - the device checks only that the certificate and the key belong together - not the name,
      not the dates: acme checks those before it sends them;
    - a write of the files to /userdata/jetkvm/tls fails silently (only in its log): the next
      start of the device would serve its own certificate again - acme's test after the
      deployment sees what it serves now, not after a restart;
    - getTLSState answers "" for a switched-off HTTPS on 0.5.12, "disabled" later;
    - port 80 keeps running and is not sent on to https in the custom mode;
    - a factory reset deletes the certificate.
"""
from __future__ import annotations

import hashlib

from acmelib.plugins.targets._common import (
    HttpTarget, PluginError, field, text, norm_fp, fp_of, http_fields, tls_fields,
    verify_fields, join_hostport, pem_blocks, pem_to_der, as_int, as_bool, without_root)

# The JSON-RPC error codes of /api/rpc, in words (02-HTTP-endpointy.md)
RPC_WORDS = {
    -32001: 'the API token is not valid, revoked or expired - make a new one in Settings > '
            'Agents and API',
    -32002: 'the API token\'s role is not enough - setTLSState needs the Admin role',
    -32004: 'API access is switched off - Settings > Agents and API > Allow agents and API '
            'access',
    -32005: 'a person controls the KVM now - try again later',
    -32601: 'this firmware has no such method (JetKVM 0.5.12 or later is needed)',
    -32700: 'the request was not one JSON-RPC call',
}


class JetKvmTarget(HttpTarget):
    kind = 'jetkvm'
    discovery = False       # nothing to find: one device, its address and token
    title = 'JetKVM'
    vendor = 'JetKVM'
    description = ('Sets the HTTPS certificate of a JetKVM over its JSON-RPC API '
                   '(setTLSState, the custom mode) with an API token of the Admin role; the '
                   'device takes it at once, without a restart.')
    doc = 'targets.md'
    fields = http_fields(443, 'kvm.example.local') + [
        field('token', 'API token', 'secret', required=True,
              help='Settings > Agents and API: Allow agents and API access on, a token of the '
                   'Admin role (jk_...); it is shown once. A token with an expiry stops the '
                   'renewals when it expires'),
    ] + tls_fields()
    deploy_fields = verify_fields()

    def auth_headers(self):
        tok = text(self.c('token')).strip()
        if tok.lower().startswith('bearer '):
            tok = tok[7:].strip()
        return {'Authorization': 'Bearer %s' % tok}

    def rpc(self, method, params=None, what=None):
        body = {'jsonrpc': '2.0', 'id': 1, 'method': method}
        if params is not None:
            body['params'] = params
        if not text(self.c('token')).strip():
            raise PluginError('the API token is needed (Settings > Agents and API on the '
                              'JetKVM)', retry=False)
        st, hd, d = self.req('POST', '/api/rpc', body, ok=range(200, 500),
                             what=what or method)
        err = d.get('error') if isinstance(d, dict) else None
        if st == 404:
            raise PluginError('%s: the device has no /api/rpc (404) - JetKVM firmware 0.5.12 '
                              'or later is needed' % (what or method), retry=False)
        if st == 421:
            raise PluginError('%s: the device does not know the name %s (421 Unknown host) - '
                              'set a password on the JetKVM, or add the name in Other names '
                              'for this JetKVM' % (what or method, self.c('host')), retry=False)
        if err is None and st >= 300:
            raise PluginError('%s: the device said %d' % (what or method, st),
                              detail=text(d)[:2000], retry=st not in (400, 401, 403))
        if err is not None:
            code = as_int(err.get('code') if isinstance(err, dict) else None, 0)
            why = RPC_WORDS.get(code) or text(
                (err.get('data') or err.get('message')) if isinstance(err, dict) else err)
            raise PluginError('%s: %s' % (what or method, why),
                              detail=text(d)[:2000], retry=code in (-32005, -32603))
        if not isinstance(d, dict) or 'result' not in d:
            raise PluginError('%s: the device did not answer as JetKVM does' % (what or method),
                              detail=text(d)[:2000])
        return d['result']

    def tls_state(self):
        st = self.rpc('getTLSState', what='reading the HTTPS state (getTLSState)')
        return st if isinstance(st, dict) else {'mode': text(st)}

    def version(self):
        try:
            v = self.rpc('getLocalVersion', what='reading the version')
        except PluginError:
            return ''
        return text((v or {}).get('appVersion')) if isinstance(v, dict) else ''

    @staticmethod
    def leaf_fp(pem):
        blocks = pem_blocks(text(pem))
        if not blocks:
            return ''
        return hashlib.sha256(pem_to_der(blocks[0])).hexdigest()

    def test(self):
        ver = self.version()
        st = self.tls_state()
        mode = text(st.get('mode')) or 'disabled'
        fp = self.leaf_fp(st.get('certificate'))
        return 'JetKVM %s at %s: HTTPS %s%s' % (
            ver or '(version not read)', self.c('host'), mode,
            ' - certificate %s' % fp[:16] if fp and mode == 'custom' else '')

    def deploy(self, bundle, options):
        options = options or {}
        kt = text(getattr(bundle, 'key_type', '') or '').lower()
        if kt and not kt.startswith(('rsa', 'ec')):
            raise PluginError('JetKVM takes an RSA or ECDSA key, not %s' % kt, retry=False)
        b = without_root(bundle)
        want = norm_fp(fp_of(bundle))
        if not as_bool(options.get('force')):
            cur = self.tls_state()
            if text(cur.get('mode')) == 'custom' and norm_fp(self.leaf_fp(
                    cur.get('certificate'))) == want:
                self.remember(bundle, options)
                return self.same(bundle, 'set on the JetKVM')
            was = text(cur.get('mode')) or 'disabled'
        else:
            was = '?'
        self.rpc('setTLSState', {'state': {
            'mode': 'custom', 'certificate': text(b.fullchain_pem),
            'privateKey': text(bundle.as_format('key-pem'))}},
            what='setting the certificate (setTLSState)')
        self.ctx.step('the JetKVM took the certificate (HTTPS %s -> custom); it serves it to new '
                      'connections at once' % was, 'ok')
        try:
            now = self.tls_state()
            if norm_fp(self.leaf_fp(now.get('certificate'))) != want:
                raise PluginError('the JetKVM answered without an error, but getTLSState shows '
                                  'another certificate - it did not keep it',
                                  detail=text(now.get('certificate'))[:400])
        except PluginError as e:
            if 'another certificate' in str(e):
                raise
            self.ctx.step('could not read the HTTPS state back: %s' % e, 'warn')
        self.remember(bundle, options)
        return 'set the HTTPS certificate (custom)'

    def served_places(self, options):
        return [(self.c('host'), as_int(self.c('port', 443), 443))] if self.c('host') else []

    def verify(self, bundle, options):
        options = dict(options or {})
        if not options.get('verify') and self.c('host'):
            options['verify'] = join_hostport(self.c('host'), as_int(self.c('port', 443), 443))
        return HttpTarget.verify(self, bundle, options)
