# -*- coding: utf-8 -*-
"""
FortiGate (FortiOS REST API with an API token): the certificate imported
under a dated name, then used for the admin GUI, SSL VPN, SSL/SSH inspection
profiles and virtual IPs as asked; older acme ones deleted.

Versions of the module (1.0.94), by the FortiOS REST API documents (Fortinet's
Ansible collection 2.6.0 - every CMDB attribute with the FortiOS versions it is
in, 6.0.0 to 8.0.0 -, schemas read from a FortiGate on 7.4.8, the official 6.0.4
reference, the 7.6 monitor API). What acme uses is the same everywhere but two
reference fields:

  firewall ssl-ssh-profile server-cert   a name up to 6.4; a list of {"name"} from 7.0.0
                                         (its "name" member is in the data from v7.0.0)
  firewall vip ssl-certificate           a name up to 7.4.1; a list of {"name"} from 7.4.2
                                         ("ssl-certificate" v6.0.0-v7.4.1, the list -
                                         Ansible's ssl-certificate-dict - v7.4.2-)

monitor/vpn-certificate/local/import, ca/import, cmdb vpn.certificate/local,
system global admin-server-cert and vpn ssl settings servercert are alike in
6.0 - 8.0. SSL VPN tunnel mode is gone from 7.6.3 (tunnel-ip-pools, dtls-tunnel
... end at v7.6.2), web mode is "Agentless VPN" since, its servercert kept - so
no version of its own. Hence three versions, besides the plain one:

  ''        any version - reads it (monitor/system/status), the other shape tried
            when it is not known or the first is refused (as before 1.0.94)
  '6.0'     FortiOS 6.0 - 6.4      profile: a name     VIP: a name
  '7.0'     FortiOS 7.0 - 7.4.1    profile: a list     VIP: a name
  '7.4.2'   FortiOS 7.4.2 - 8.0    profile: a list     VIP: a list

A version sends its shapes and no other; the FortiOS version the box says is
checked first, one outside the range refused before anything is changed.

Replace in place (1.0.128, every version): a deployment may instead update a local certificate
the FortiGate has already - chosen from "Find on the device" or typed. Its name stays, so every
policy, VIP, ZTNA rule or user-auth setting bound to it keeps it; nothing is re-pointed but what
the deployment lists. "How to replace" (replace_via, 1.0.130):

  api (default)  the REST API, the token's admin profile needing VPN (vpngrp) read-write only -
                 measured on FortiOS 7.6.8 build 3744 (the package of 2026-11-18):
    1. GET cmdb vpn.certificate/local/<name>?with_meta=1      not there / factory: stop
    2. GET monitor/system/available-certificates?scope=<range>&with_ca=1   SHA-256 of every
       local and CA certificate - the cmdb listing says "certificate": "" on 7.6.8 (only the
       GET of one gives its PEM); without fingerprints: the names, then each read
    3. POST monitor/vpn-certificate/ca/import for each intermediate not there (-328: there
       already) - BEFORE the PUT: FortiOS keeps the leaf only and sends the chain from its CA
       certificates, from the first second when they are there before
    4. the very certificate there already: nothing more
    5. a copy of the new certificate under another name ("This local certificate is
       duplicated", -651 - the 1.0.128 failure): acme's own (acme-<label>-) deleted, -23 ("It's
       currently being used" - q_ref of cmdb leaves the admin GUI out) stops; another's stops
    6. PUT cmdb vpn.certificate/local/<name> {"password": <one-time>, "private-key": <PKCS#8
       encrypted with it>, "certificate": <the leaf>} - refused: nothing changed
       (revision_changed false), said by cli_error (-651: duplicated / invalid private key /
       not a valid/matched certificate)
    7. read back: its fingerprint must be the new one; q_ref changed: a warning
  ssh            the FortiOS CLI over SSH (1.0.129), the target's optional SSH sign-in:

    [config global | config vdom / edit <vdom>]      (VDOMs on: by the certificate's range)
    config vpn certificate local
      edit "<name>"
        set password "<one-time>"                     (the key encrypted PKCS#8; refused: plain)
        set private-key "<PEM>"
        set certificate "<the leaf, PEM>"
      abort    - first, to see FortiOS take the lines; then the same with next / end

    its answer read for errors ("Command fail", "-651", "duplicated", "not a valid"...), the
    certificate read back (REST, else CLI show); the duplicates as in 5.

Cleanup never takes the replaced one, and no certificate is imported under a new name in this
mode (that copy would be a duplicate). FortiOS never renames a local certificate.

1.0.136, from a FortiGate-40F on 7.4.13 (real hardware): a name the FortiGate does not have is
created under that name (replace_missing: create, the default; stop - as until 1.0.135); the
key goes in the format chosen (replace_key), "auto" trying each in turn while FortiOS says the
key is not right (PKCS#8 encrypted with PBKDF2 2048, PKCS#8 encrypted, traditional encrypted,
PKCS#8, traditional; in the CLI the plain ones first); the CLI's answer is read with the prompt
before it on its line, the prompt "$" and the console's pager ("--More--").
"""
from __future__ import annotations

import base64
import hashlib
import re
import urllib.parse

from acmelib.plugins.base import Plugin
from acmelib.plugins.targets._common import (
    HttpTarget, PluginError, field, lines, as_bool, object_name, name_prefix, prune,
    http_fields, tls_fields, verify_fields, keep_field, chain_list, random_password, text, ours, SEG_PATTERN,
    pem_to_der, pem_blocks, fp_of, norm_fp, family_of, ssh_fields, ssh_conn, label_of)

# The REST addresses of replace in place (1.0.130)
LOCAL = '/api/v2/cmdb/vpn.certificate/local'
AVAIL = '/api/v2/monitor/system/available-certificates'
CA_IMPORT = '/api/v2/monitor/vpn-certificate/ca/import'


class NeedsCli(Exception):
    """Replace in place that the REST API cannot do on this FortiGate (1.0.136: a certificate
    of a VDOM's range in a VDOM that is not the management VDOM, FortiOS 7.4)."""


def b64(data):
    return base64.b64encode(data if isinstance(data, bytes) else data.encode()).decode()


def fos_words(ver):
    return '.'.join(str(x) for x in ver)


# The module versions and the FortiOS versions each is for (first, last; None: open) -
# for the words said when the box runs another one.
RANGES = (('6.0', 'FortiOS 6.0 - 6.4', (6, 0, 0), (6, 4, 999)),
          ('7.0', 'FortiOS 7.0 - 7.4.1', (7, 0, 0), (7, 4, 1)),
          ('7.4.2', 'FortiOS 7.4.2 - 8.0', (7, 4, 2), None))


def version_for(ver):
    """The module version made for FortiOS `ver` ((major, minor, patch)): (module_version,
    its label), ('', '') when none is (older than 6.0)."""
    for mv, label, lo, hi in RANGES:
        if ver >= lo and (hi is None or ver <= hi):
            return mv, label
    return '', ''


# The SSH sign-in (1.0.129): only "Replace an existing certificate in place" with "How to replace"
# SSH uses it (1.0.130: the REST API by default) - never needed otherwise.
SSH_ONLY = 'only when "How to replace" is SSH - empty: not used'
SSH_LABELS = {
    'ssh_port': ('SSH port', None),
    'ssh_user': ('SSH user (replace over SSH)',
                 'an administrator who may change VPN certificates (vpngrp read-write; a '
                 'certificate in the global range: scope global) - ' + SSH_ONLY),
    'ssh_auth': ('SSH: sign in with', None),
    'ssh_key': ('The SSH key (replace over SSH)', None),
    'ssh_password': ('SSH password', SSH_ONLY),
    'ssh_hostkey': ('SSH host key', None),
    'ssh_trust_first': ('Trust the first SSH host key seen', None),
}


def fgt_ssh_fields():
    out = ssh_fields(sudo=False, prefix='ssh_', user_default='', howto='generic',
                     try_command='get system status', via=False)
    for f in out:
        label, help_ = SSH_LABELS.get(f.get('key'), (None, None))
        if label:
            f['label'] = label
        if help_:
            f['help'] = help_
        if f.get('key') == 'ssh_port':
            f['advanced'] = True
    return out


# What the FortiOS CLI says when it does not take a line - read in its answer (1.0.129)
CLI_BAD = re.compile(r'(command fail|return code\s*-?\d+|duplicated|not a valid|parse error|'
                     r'node_check_object fail|unknown action|entry not found|not found|'
                     r'permission denied|access denied|invalid|not allowed|cannot|can\'t|'
                     r'being used|'
                     r'new entry .* added)', re.I)
B64_LINE = re.compile(r'^[A-Za-z0-9+/=]{12,}$')
# what is left of a PEM line FortiOS cut short ("MIIBjTCCA" after "value parse error", 1.0.130):
# DER in base64 begins with MI
B64_STUB = re.compile(r'^MI[A-Za-z0-9+/=]{3,}$')


def scrub_lines(lines_, hide=()):
    """FortiOS's lines with nothing of a PEM or a password in them: a line cut where a
    PEM begins, a base64 line dropped, a password replaced."""
    out = []
    for ln in lines_:
        ln = text(ln)
        for h in hide or ():
            if h:
                ln = ln.replace(text(h), '\u2026')
        cut = re.search(r'-----(BEGIN|END) ', ln)
        if cut:
            ln = ln[:cut.start()].rstrip() + ' \u2026'
        st = ln.strip().strip('"\'')
        if not st or B64_LINE.match(st) or B64_STUB.match(st):
            continue
        out.append(ln.rstrip()[:200])
    return out


# What a FortiOS CLI answer carries besides its lines (1.0.136): its pager ("--More--", the
# console's "output more" - SSH with no terminal pages too), backspaces and terminal codes.
CLI_PAGER = re.compile(r'[ \t]*--More--[ \t\x08]*\r?')
CLI_CODES = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x08\x0b\x0c\x0e-\x1f]')
# Spaces after a command whose answer may be paged: each goes on to the next page; at the
# prompt they are nothing.
CLI_PAGE_ON = ' ' * 40 + '\n'


def cli_clean(out):
    """A FortiOS CLI answer with no pager prompts, carriage returns or terminal codes."""
    t = text(out).replace('\r\n', '\n')
    t = CLI_PAGER.sub('\n', t)
    t = t.replace('\r', '\n')
    return CLI_CODES.sub('', t)


def cli_errors(out, hide=()):
    """The lines of a FortiOS CLI answer that say it refused something (scrubbed)."""
    return [ln.strip() for ln in scrub_lines(text(out).splitlines(), hide)
            if CLI_BAD.search(ln)]


def trim_answer(raw):
    """A FortiOS REST answer fit to be kept in a job's steps: its cli_error lines with no PEM
    in them, no certificate or key; anything else of it scrubbed line by line."""
    import json as _json
    d = raw
    if not isinstance(d, (dict, list)):
        try:
            d = _json.loads(text(raw))
        except ValueError:
            return '\n'.join(scrub_lines(text(raw).splitlines()))[:2000]
    if isinstance(d, dict):
        d = dict(d)
        for k in ('certificate', 'private-key', 'password', 'results'):
            d.pop(k, None)
        if isinstance(d.get('cli_error'), list):
            d['cli_error'] = [x for x in scrub_lines(d['cli_error']) if CLI_BAD.search(x)]
        for k, v in list(d.items()):
            if isinstance(v, str) and ('-----BEGIN' in v or '\n' in v):
                d[k] = ' / '.join(scrub_lines(v.splitlines()))
    out = _json.dumps(d, default=str, ensure_ascii=False)
    if '-----BEGIN' in out:
        out = out[:out.index('-----BEGIN')] + '\u2026'
    return out[:3000]


def cli_quote(v):
    return '"%s"' % text(v).replace('\\', '\\\\').replace('"', '\\"')


class FortiGateTarget(HttpTarget):
    kind = 'fortigate'
    title = 'FortiGate'
    vendor = 'Fortinet'
    module_version = ''
    version_label = 'any version (detects it)'
    description = ('Imports the certificate through the FortiOS REST API and uses it for the '
                   'admin GUI, SSL VPN, inspection profiles and virtual IPs; deletes older '
                   'ones acme put there. Any FortiOS: the shapes of the profile and VIP '
                   'certificate fields are taken from the version the FortiGate says. Or '
                   'replaces a certificate the FortiGate has in place (its name and uses kept).')
    doc = 'targets.md'
    fields = http_fields(443, 'fw.example.local') + [
        field('token', 'API token', 'secret', required=True,
              help='System → Administrators → REST API Admin'),
        field('vdom', 'VDOM', 'text', default='root',
              help='empty on a FortiGate without VDOMs'),
        # 1.0.136: a token of vpngrp only reads system global with its defaults (measured on
        # 7.4.13) - the management VDOM is then typed here, or the token reads sysgrp too
        field('mgmt_vdom', 'Management VDOM', 'text', advanced=True, pattern=SEG_PATTERN,
              help='with VDOMs: the management VDOM (System → Settings), when the token\'s '
                   'profile cannot read it (sysgrp read); empty: read from the FortiGate'),
    ] + tls_fields() + fgt_ssh_fields()
    deploy_fields = [
        # Replace in place (1.0.128): the certificate the FortiGate has already - its name,
        # and everything that uses it (policies, VIPs, ZTNA, user auth...) kept
        field('mode', 'Certificate on the FortiGate', 'select', default='new',
              options=[['new', 'a new one each time (acme-<name>-<date>), the uses below '
                                'switched to it'],
                       ['replace', 'Replace an existing certificate in place']],
              help='Replace in place: the certificate keeps its name and everything bound '
                   'to it keeps using it - nothing is re-pointed; through the REST API (the '
                   'token, VPN read-write) unless "How to replace" says SSH'),
        field('replace_name', 'The certificate on the FortiGate', 'catalog',
              catalog='local_certs', autoload=False, pattern=SEG_PATTERN,
              load_label='Find on the device', show_if={'mode': ['replace']},
              placeholder='acme-<certificate name>',
              help='a local certificate (System → Certificates) - found on the device or '
                   'typed by hand; its certificate and key are replaced, its name stays. '
                   'Empty: acme-<certificate name>, kept across renewals'),
        # How (1.0.130): the REST API by default - what 1.0.128 failed at was a duplicate, not
        # the API; SSH (the FortiOS CLI, 1.0.129) kept as the other way
        field('replace_via', 'How to replace', 'select', default='api',
              show_if={'mode': ['replace']},
              options=[['api', 'the REST API (the API token; VPN read-write is enough)'],
                       ['ssh', 'SSH - the FortiOS CLI (the target\'s SSH sign-in)']],
              help='the REST API needs nothing but the token; SSH needs the target\'s SSH '
                   'user and its key or password'),
        # When the certificate named is not on the FortiGate (1.0.136): made under that name
        # (imported, as a new one is), or the deployment stops as until 1.0.135
        field('replace_missing', 'When it is not there', 'select', default='create',
              show_if={'mode': ['replace']},
              options=[['create', 'create it under this name (imported as a new one)'],
                       ['stop', 'stop - nothing is changed']],
              help='a name typed by hand that the FortiGate does not have yet: created by the '
                   'first deployment, replaced in place by every one after it'),
        # The shape of the key given to FortiOS (1.0.136): every refusal changes nothing, so
        # "automatic" tries the next one when FortiOS says the key is not right
        field('replace_key', 'Key format', 'select', default='auto', advanced=True,
              show_if={'mode': ['replace']},
              options=[['auto', 'automatic - each in turn until FortiOS takes one'],
                       ['pkcs8-enc-compat', 'PKCS#8, encrypted (AES-256, PBKDF2 2048)'],
                       ['pkcs8-enc', 'PKCS#8, encrypted (AES-256, PBKDF2 600000)'],
                       ['traditional-enc', 'traditional (PKCS#1 / SEC1), encrypted (AES-256)'],
                       ['pkcs8', 'PKCS#8, not encrypted'],
                       ['traditional', 'traditional (PKCS#1 / SEC1), not encrypted']],
              help='how the private key goes to FortiOS when a certificate is replaced in '
                   'place; a refused one changes nothing'),
        field('admin', 'Admin GUI certificate', 'bool', default=False,
              help='system global admin-server-cert'),
        field('sslvpn', 'SSL VPN certificate', 'bool', default=False,
              help='vpn ssl settings servercert'),
        field('ssl_ssh_profiles', 'SSL/SSH inspection profiles', 'list', pattern=SEG_PATTERN,
              help='firewall ssl-ssh-profile names (server certificate of inbound inspection)'),
        field('vips', 'Virtual IPs', 'list', pattern=SEG_PATTERN, help='firewall vip names (ssl-certificate)'),
        field('vdom', 'VDOM', 'text', advanced=True, help='empty: the target\'s'),
        field('scope', 'Import into', 'select', default='global', advanced=True,
              options=[['global', 'global (every VDOM, the admin GUI)'], ['vdom', 'the VDOM']]),
        field('import_as', 'Import as', 'select', default='pkcs12', advanced=True,
              options=[['pkcs12', 'PKCS#12'], ['regular', 'certificate + key (PEM)']]),
        field('import_chain', 'Import the intermediates as CA certificates', 'bool',
              default=True, advanced=True),
        keep_field(2),
    ] + verify_fields()

    # What a version of the module sends (1.0.94): True - a list of {"name"}; False - a
    # name; None - by the version the FortiGate says, the other shape tried after.
    profile_cert_list = None        # firewall ssl-ssh-profile server-cert
    vip_cert_list = None            # firewall vip ssl-certificate
    fos_min = None                  # the FortiOS versions it is for (None: any)
    fos_max = None
    fos_checked_to = (8, 0)         # the newest FortiOS in the documents it was checked by

    def auth_headers(self):
        return {'Authorization': 'Bearer %s' % self.c('token')}

    def vdom(self, options=None):
        return ((options or {}).get('vdom') or self.c('vdom') or '').strip()

    def path(self, p, vdom=None, **q):
        if vdom:
            q['vdom'] = vdom
        if q:
            p += ('&' if '?' in p else '?') + urllib.parse.urlencode(q)
        return p

    def api(self, method, p, body=None, ok=None, what=None, vdom=None, **q):
        st, hd, d = self.req(method, self.path(p, vdom, **q), body, ok=ok, what=what)
        if isinstance(d, dict) and st < 300 and d.get('status') == 'error':
            raise PluginError('%s: FortiOS said error %s' % (what or p, d.get('error', '?')),
                              detail=trim_answer(d))
        return st, d

    # An answer of FortiOS kept in a job's steps (1.0.129): its error lines, never a PEM -
    # its cli_error had said back every line of the certificate sent
    def req(self, *a, **k):
        try:
            return HttpTarget.req(self, *a, **k)
        except PluginError as e:
            if e.detail:
                e.detail = trim_answer(e.detail)
            raise

    def http_error(self, status, parsed, raw, method, path, what=None):
        if isinstance(parsed, dict) and isinstance(parsed.get('cli_error'), list):
            parsed = dict(parsed, cli_error=[x for x in scrub_lines(parsed['cli_error'])
                                             if CLI_BAD.search(x)])
        return HttpTarget.http_error(self, status, parsed, trim_answer(raw).encode(), method,
                                     path, what)

    def test(self):
        st, d = self.api('GET', '/api/v2/monitor/system/status', what='signing in',
                         vdom=self.vdom())
        r = d.get('results') or {}
        self._fos = self.parse_version(d.get('version'))
        self.check_version()
        said = 'signed in to %s (%s), FortiOS %s' % (
            r.get('hostname', self.c('host')), r.get('model_name', d.get('serial', '?')),
            d.get('version', '?'))
        if self.ssh_ready():
            # the SSH sign-in of "replace in place" (1.0.129), tried as well: a harmless
            # get system status
            with self.fgt_ssh() as s:
                st_ = self.cli_status(s)
            said += '; over SSH as %s: %s' % (self.ssh_user(), st_['words'])
        return said

    @staticmethod
    def parse_version(v):
        m = re.match(r'^v?(\d+)\.(\d+)\.(\d+)', text(v).strip())
        return tuple(int(x) for x in m.groups()) if m else None

    def range_words(self):
        if self.fos_min is None:
            return 'any FortiOS'
        lo = fos_words(self.fos_min[:2] if self.fos_min[2] == 0 else self.fos_min)
        if self.fos_max is None:
            return 'FortiOS %s and later' % lo
        hi = self.fos_max[:2] if self.fos_max[2] >= 999 else self.fos_max
        return 'FortiOS %s - %s' % (lo, fos_words(hi))

    def check_version(self, vdom=None):
        """A version of the module on a FortiOS it is not for: refused, before anything is
        changed (its shapes would be wrong). Not known: said, and gone on."""
        if self.fos_min is None:
            return
        ver = self.fos_version(vdom if vdom is not None else self.vdom())
        if ver is None:
            self.ctx.step('the FortiOS version cannot be read - the shapes of %s are used'
                          % self.range_words(), 'warn')
            return
        if ver < self.fos_min or (self.fos_max is not None and ver > self.fos_max):
            fit = version_for(ver)[1] or FortiGateTarget.version_label
            raise PluginError(
                'this FortiGate runs FortiOS %s - the module version "%s" is for %s; choose '
                'the version "%s" of the target' % (fos_words(ver), self.version_label,
                                                    self.range_words(), fit),
                retry=False)
        if ver[:2] > tuple(self.fos_checked_to):
            self.ctx.step('FortiOS %s is newer than the documents this module version was '
                          'checked against (%s)' % (fos_words(ver),
                                                    fos_words(self.fos_checked_to)), 'warn')

    # -- discovery (1.0.29): the form filled in from the FortiGate --------------------------
    discover_keys = ['host', 'port', 'token', 'verify_tls']

    def discover_setup(self):
        """Read-only: monitor/system/status asked without a VDOM - the VDOM FortiOS answers
        in (the "vdom" of its answer) offered, its version, model and name shown. FortiOS
        lists its VDOMs only through calls acme does not make: another one is typed."""
        out = Plugin.discover_setup(self)
        st, d = self.api('GET', '/api/v2/monitor/system/status', what='signing in')
        r = d.get('results') or {}
        for label, v in (('FortiOS', d.get('version')), ('Model', r.get('model_name')),
                         ('Host name', r.get('hostname')), ('Serial number', d.get('serial'))):
            if text(v).strip():
                out['facts'].append([label, text(v).strip()])
        ver = self.parse_version(d.get('version'))
        if ver is not None and version_for(ver)[0]:
            out['facts'].append(['Module version for it', version_for(ver)[1]])
        v = text(d.get('vdom')).strip()
        if v:
            self.offer(out, 'vdom', [['', 'Empty: a FortiGate without VDOMs'], [v, v]], pick=v)
            out['notes'].append('FortiOS says only the VDOM the token answers in - another '
                                'VDOM is typed by hand')
        return out

    def fos_version(self, vdom):
        """(major, minor, patch) of FortiOS, None when it cannot be read."""
        if '_fos' not in self.__dict__:
            ver = None
            try:
                st, d = self.api('GET', '/api/v2/monitor/system/status', vdom=vdom)
                ver = self.parse_version(d.get('version'))
                self._serial = text(d.get('serial'))
            except PluginError as e:
                self.ctx.debug('the FortiOS version cannot be read: %s' % e)
            self._fos = ver
        return self._fos

    def list_first(self, since, vdom, default):
        """Whether a reference field is a [{name}] list on this FortiOS (since `since`)."""
        ver = self.fos_version(vdom)
        return default if ver is None else ver >= since

    def form(self, fixed, since, vdom, default):
        """(a list?, the other shape tried after?) - a version's own, or detected."""
        if fixed is not None:
            return fixed, False
        return self.list_first(since, vdom, default), True

    def exists(self, name, vdom):
        st, d = self.api('GET', '/api/v2/cmdb/vpn.certificate/local/%s'
                         % urllib.parse.quote(name, safe=''), ok=(200, 404), vdom=vdom)
        return st == 200 and bool(d.get('results'))

    def set_ref(self, p, key, name, vdom, list_first, what, prefix=None, fallback=True):
        """Point an object at the certificate - as a string or a [{name}] list,
        whichever this FortiOS version takes (fallback=False: only the one asked)."""
        listed = [{'name': name}]
        if prefix and (fallback or list_first):
            # The list as it is, ours in it replaced (1.0.51): a profile's other server
            # certificates, a VIP's ECDSA beside the RSA one, were dropped by the PUT.
            try:
                st, d = self.api('GET', p, vdom=vdom, what=what)
                r = (d or {}).get('results') if isinstance(d, dict) else None
                r = r[0] if isinstance(r, list) and r else (r if isinstance(r, dict) else {})
                cur = r.get(key) if isinstance(r, dict) else None
                if isinstance(cur, list):
                    keep = [{'name': text(c.get('name'))} for c in cur if isinstance(c, dict)
                            and c.get('name') and not ours(c.get('name'), prefix)
                            and c.get('name') != name]
                    listed = keep + [{'name': name}]
            except PluginError:
                pass
        forms = [listed, name]
        if not list_first:
            forms.reverse()
        if not fallback:
            forms = forms[:1]
        err = None
        for value in forms:
            try:
                self.api('PUT', p, {key: value}, vdom=vdom, what=what)
                return
            except PluginError as e:
                err = e
                if getattr(e, 'retry', True) is False and 'not found' in str(e):
                    raise
        raise err

    def deploy(self, bundle, options):
        options = options or {}
        vdom = self.vdom(options)
        if self.mode_of(options) == 'replace':
            return self.deploy_replace(bundle, options, vdom)
        name = object_name(bundle, options, maxlen=35, serial_len=6)
        prefix = name_prefix(bundle, options, maxlen=35, serial_len=6)
        scope = options.get('scope') or 'global'
        if self.unchanged(bundle, options, present=lambda: self.exists(name, vdom)):
            return self.same(bundle, 'as %s' % name)
        self.check_version(vdom)
        ver = self.fos_version(vdom)
        if ver is not None:
            self.ctx.step('FortiOS %s' % fos_words(ver))
        did = []
        if self.exists(name, vdom) and not as_bool(options.get('force')):
            self.ctx.step('%s is there already' % name)
        else:
            if (options.get('import_as') or 'pkcs12') == 'pkcs12':
                pw = random_password()
                body = {'type': 'pkcs12', 'certname': name, 'password': pw, 'scope': scope,
                        'file_content': b64(bundle.as_format('p12-legacy', password=pw,
                                                             alias=name))}
            else:
                body = {'type': 'regular', 'certname': name, 'scope': scope, 'password': '',
                        'file_content': b64(bundle.as_format('cert-pem')),
                        'key_file_content': b64(bundle.as_format('key-pem'))}
            self.api('POST', '/api/v2/monitor/vpn-certificate/local/import', body,
                     vdom=vdom if scope == 'vdom' else None, what='importing %s' % name)
            self.ctx.step('imported %s' % name, 'ok')
            did.append('imported %s' % name)
            self.import_cas(bundle, options)
        self.point_at(name, prefix, vdom, options, did)
        self.cleanup(prefix, name, vdom, self.keep(options))
        self.remember(bundle, options)
        return ', '.join(did) or 'already %s' % name

    # -- replace in place (1.0.128; the REST API by default since 1.0.130, SSH the other way) --
    # The name and every reference to it stay; nothing is imported under a new name (it would
    # be a duplicate of the one replaced, which FortiOS refuses).
    def state_key(self, options):
        o = dict(options or {})
        if self.mode_of(o) != 'replace':
            # a deployment saved before (or with the mode as it was): its key as before, so
            # opening and saving its form does not deploy it again
            o.pop('mode', None)
            o.pop('replace_name', None)
            o.pop('replace_via', None)
            o.pop('replace_missing', None)
            o.pop('replace_key', None)
        else:
            if self.via_of(o) == 'api':
                # the default way: a deployment saved before the option (1.0.129) keeps its key
                o.pop('replace_via', None)
            # ...and so with the options of 1.0.136 as they come (saving a form with them
            # deploys nothing again)
            if text(o.get('replace_missing') or 'create').strip().lower() != 'stop':
                o.pop('replace_missing', None)
            if text(o.get('replace_key') or 'auto').strip().lower() == 'auto':
                o.pop('replace_key', None)
        return HttpTarget.state_key(self, o)

    @staticmethod
    def mode_of(options):
        return 'replace' if text((options or {}).get('mode')).strip().lower() == 'replace' \
            else 'new'

    @staticmethod
    def via_of(options):
        """How replace in place goes (1.0.130): 'api' (default) or 'ssh'."""
        return 'ssh' if text((options or {}).get('replace_via')).strip().lower() == 'ssh' \
            else 'api'

    @staticmethod
    def factory(name, row=None):
        """A certificate FortiOS came with (Fortinet_Factory, Fortinet_SSL...): not replaced."""
        src = text((row or {}).get('source')).strip().lower()
        return src == 'factory' or bool((row or {}).get('is_built_in')) or \
            text(name).startswith('Fortinet_')

    def local_row(self, name, vdom):
        """The local certificate `name` as cmdb has it ({} when there is none) - the GET of
        one certificate, the only one that gives its PEM on FortiOS 7.6."""
        st, d = self.api('GET', LOCAL + '/%s' % urllib.parse.quote(name, safe=''),
                         ok=(200, 404), vdom=vdom, what='reading the certificate %s' % name,
                         with_meta=1)
        if st != 200 or not isinstance(d, dict):
            return {}
        r = d.get('results')
        r = r[0] if isinstance(r, list) and r else r
        return r if isinstance(r, dict) and text(r.get('name') or name) == name else {}

    @staticmethod
    def pem_facts(pem):
        """What a certificate PEM says: {cn, names, not_after, issuer, key, fp}, {} unread."""
        pem = text(pem).strip()
        if '-----BEGIN CERTIFICATE-----' not in pem:
            return {}
        try:
            from acmelib.certs import pki
            i = pki.cert_info(pem)
        except Exception:                               # noqa: BLE001
            return {}
        iss = i.get('issuer') or {}
        return {'cn': text(i.get('cn')), 'names': [text(n).lower() for n in i.get('names') or []],
                'not_after': i.get('not_after'), 'key': text(i.get('key_type')),
                'bits': i.get('key_bits'),
                'issuer': text(iss.get('CN') or iss.get('O') or i.get('issuer_dn') or ''),
                'fp': norm_fp(i.get('sha256'))}

    @classmethod
    def avail_facts(cls, r):
        """What monitor/system/available-certificates says of a certificate: {cn, not_after
        (a day 'YYYY-MM-DD'), issuer, key, fp}."""
        subj = r.get('subject') if isinstance(r.get('subject'), dict) else {}
        iss = r.get('issuer') if isinstance(r.get('issuer'), dict) else {}
        day = ''
        to = r.get('valid_to')
        if isinstance(to, (int, float)) and to > 0:
            day = cls.day(to)
        if not day:
            m = re.match(r'\s*(\d{4}-\d\d-\d\d)', text(r.get('valid_to_raw') or to))
            day = m.group(1) if m else ''
        key = text(r.get('key_type')).strip()
        if key and text(r.get('key_size')).strip():
            key += ' %s' % text(r.get('key_size')).strip()
        return {'cn': text(subj.get('CN') or (r.get('subject') if isinstance(
            r.get('subject'), str) else '')).strip(), 'names': [], 'day': day,
            'issuer': text(iss.get('CN') or iss.get('O') or (r.get('issuer') if isinstance(
                r.get('issuer'), str) else '')).strip(),
            'key': key, 'fp': norm_fp(r.get('fingerprint'))}

    @staticmethod
    def day(epoch):
        try:
            import time as _t
            return _t.strftime('%Y-%m-%d', _t.gmtime(int(epoch)))
        except (TypeError, ValueError, OverflowError):
            return '?'

    def holds(self, name, vdom, bundle):
        """Whether the certificate `name` on the device is this very one (unknown: there)."""
        row = self.local_row(name, vdom)
        if not row:
            return False
        got = self.pem_facts(row.get('certificate')).get('fp')
        return not got or got == norm_fp(fp_of(bundle))

    def fos(self, method, p, body=None, what=None, vdom=None, **q):
        """A REST call whose answer is read whatever its status (FortiOS says 500 with its
        error number): (status, the answer as a dict)."""
        if 'global_' in q:
            q.pop('global_')
            q['global'] = 1
        st, hd, d = self.req(method, self.path(p, vdom, **q), body, ok=range(100, 600),
                             what=what)
        return st, (d if isinstance(d, dict) else {})

    @staticmethod
    def fos_ok(st, d):
        return st == 200 and text(d.get('status')).lower() == 'success'

    @staticmethod
    def fos_lines(d):
        """cli_error of a FortiOS answer - nothing of a PEM or a key in it."""
        cli = d.get('cli_error')
        cli = text(cli).splitlines() if isinstance(cli, str) else list(cli or [])
        return [ln.strip() for ln in scrub_lines(cli) if ln.strip()]

    def fos_said(self, st, d):
        """A refused FortiOS answer in words: HTTP <status>, error <n>: <its lines>."""
        lines_ = self.fos_lines(d)
        return 'HTTP %s, error %s: %s' % (st, d.get('error', '?'),
                                         '; '.join(lines_[:4]) or '-')

    @staticmethod
    def replace_name_of(bundle, options):
        """The certificate replaced in place: the name chosen or typed, else (1.0.194, as the
        NetScaler's certkey) acme-<certificate name> - the same name at every renewal, made by
        the first deployment ("When it is not there": create), replaced in place after it."""
        name = text((options or {}).get('replace_name')).strip()
        return name or 'acme-' + label_of(bundle, options, 30)

    def deploy_replace(self, bundle, options, vdom):
        name = self.replace_name_of(bundle, options)
        if self.factory(name):
            raise PluginError('%s is a Fortinet factory certificate - it is not replaced; '
                              'choose a certificate of your own' % name, retry=False)
        prefix = name_prefix(bundle, options, maxlen=35, serial_len=6)
        if self.unchanged(bundle, options, present=lambda: self.holds(name, vdom, bundle)):
            return self.same(bundle, 'in %s' % name)
        self.check_version(vdom)
        ver = self.fos_version(vdom)
        if ver is not None:
            self.ctx.step('FortiOS %s' % fos_words(ver))
        # 1. the certificate replaced: there, not a factory one
        row = self.local_row(name, vdom)
        if not row:
            if text(options.get('replace_missing') or 'create').strip().lower() == 'stop':
                raise PluginError('there is no local certificate %s on the FortiGate%s - '
                                  'nothing was changed (Find on the device lists them; the '
                                  'name is case-sensitive)'
                                  % (name, (' (VDOM %s)' % vdom) if vdom else ''), retry=False)
            did = self.create_named(bundle, options, vdom, name, prefix)
            self.point_at(name, prefix, vdom, options, did)
            self.cleanup(prefix, name, vdom, self.keep(options))
            self.remember(bundle, options)
            return ', '.join(did)
        if self.factory(name, row):
            raise PluginError('%s is a Fortinet factory certificate - it is not replaced; '
                              'choose a certificate of your own' % name, retry=False)
        via = self.via_of(options)
        if via == 'ssh' and not self.ssh_ready():
            raise PluginError(
                'replace in place over SSH ("How to replace": SSH) and the target has no SSH '
                'sign-in: fill in the target\'s SSH user and its key or password (an '
                'administrator who may change VPN certificates), or choose the REST API - '
                'nothing was changed', retry=False)
        old = self.pem_facts(row.get('certificate'))
        uses = row.get('q_ref')
        now = []
        if old:
            now.append('now %s, valid to %s' % (old.get('cn') or '?',
                                                self.day(old.get('not_after'))))
        if text(uses).strip().isdigit():
            now.append('used %s times' % uses if text(uses).strip() != '1' else 'used once')
        self.ctx.step('replacing the certificate %s in place: the same name, everything that '
                      'uses it keeps using it%s' % (name, (' (%s)' % '; '.join(now))
                                                    if now else ''))
        new_fp = norm_fp(fp_of(bundle))
        new_fam = family_of(bundle)
        old_fam = 'ec' if old.get('key', '').startswith('ec') else (
            'rsa' if old.get('key', '').startswith('rsa') else old.get('key', ''))
        if old_fam and new_fam and old_fam != new_fam:
            self.ctx.step('the key type changes from %s to %s - what uses %s keeps it (a VIP '
                          'that holds an RSA and an ECDSA certificate side by side may need a '
                          'look)' % (old_fam.upper(), new_fam.upper(), name))
        if via == 'ssh':
            did = self.ssh_replace(bundle, options, vdom, name, row, old, new_fp, prefix)
        else:
            try:
                did = self.api_replace(bundle, options, vdom, name, row, old, new_fp, prefix)
            except NeedsCli as e:
                v, mgmt = e.args
                if mgmt:
                    words = ('FortiOS refuses to replace %s, a certificate of the range of VDOM '
                             '%s, over the REST API (FortiOS 7.4: every PUT of another '
                             'certificate refused; through the global range only in the '
                             'management VDOM, %s - elsewhere it empties the certificate)'
                             % (name, v, mgmt))
                else:
                    words = ('%s is a certificate of the range of VDOM %s and the management '
                             'VDOM is not known (the token\'s profile cannot read system '
                             'global): FortiOS 7.4 lets the REST API replace it only through '
                             'the global range, in the management VDOM - elsewhere that empties '
                             'it. Type the target\'s "Management VDOM" (or give its token '
                             'sysgrp read)' % (name, v))
                if not self.ssh_ready():
                    raise PluginError(words + ' - nothing was changed. Fill in the target\'s '
                                      'SSH sign-in (an administrator who may change VPN '
                                      'certificates in that VDOM) and acme replaces it in the '
                                      'FortiOS CLI', retry=False, lasting=True)
                self.ctx.step(words + ' - nothing was changed; it is replaced in the FortiOS '
                              'CLI over the target\'s SSH sign-in', 'warn')
                did = self.ssh_replace(bundle, options, vdom, name, row, old, new_fp, prefix)
        self.point_at(name, prefix, vdom, options, did)
        self.cleanup(prefix, name, vdom, self.keep(options))
        self.remember(bundle, options)
        return ', '.join(did) or 'already in place in %s' % name

    def create_named(self, bundle, options, vdom, name, prefix):
        """Replace in place of a name the FortiGate does not have (1.0.136, "When it is not
        there": create): the certificate imported under that very name - as a new one is,
        PKCS#12 -, the intermediates as CA certificates; acme's own copy of it under another
        name deleted first (FortiOS refuses a duplicate). -> what was done."""
        if len(name) > 35:
            raise PluginError('%s cannot be created: FortiOS takes names of 35 characters at '
                              'most - nothing was changed' % name, retry=False)
        scope = options.get('scope') or 'global'
        self.ctx.step('there is no local certificate %s on the FortiGate%s - it is created '
                      'under this name ("When it is not there": create); the deployments '
                      'after this one replace it in place'
                      % (name, (' (VDOM %s)' % vdom) if vdom else ''))
        new_fp = norm_fp(fp_of(bundle))
        try:
            found = self.certs_on_device(vdom, self.avail_scope(vdom, {'range': scope}),
                                         warn=True)
        except PluginError as e:
            self.ctx.debug('the certificates on the FortiGate cannot be read: %s' % e)
            found = {'local': {}, 'ca': {}, 'via': ''}
        for n in self.duplicates(name, vdom, new_fp, prefix, found):
            self.drop_copy(n, vdom, name)
        pw = random_password()
        body = {'type': 'pkcs12', 'certname': name, 'password': pw, 'scope': scope,
                'file_content': b64(bundle.as_format('p12-legacy', password=pw, alias=name))}
        where = vdom if scope == 'vdom' else None
        if text(vdom).strip() and self.multi_vdom():
            mgmt = self.mgmt_vdom()
            if scope != 'vdom':
                where = mgmt            # the global table lives in the management VDOM
            elif vdom != mgmt:
                mgmt = mgmt or '?, not known - see "Management VDOM"'
                self.ctx.step('%s is made in the range of VDOM %s, which is not the management '
                              'VDOM (%s): FortiOS 7.4 lets the REST API put no other '
                              'certificate into it later - the next deployments need the '
                              'target\'s SSH sign-in (or "Import into": global)'
                              % (name, vdom, mgmt), 'warn')
        self.api('POST', '/api/v2/monitor/vpn-certificate/local/import', body,
                 vdom=where, what='importing %s' % name)
        # read back: FortiOS cuts a longer name without a word (measured on 7.4.13)
        try:
            made = self.local_row(name, vdom if scope == 'vdom' else (where or vdom))
        except PluginError as e:
            made = None
            self.ctx.debug('%s cannot be read back: %s' % (name, e))
        if made == {}:
            raise PluginError('FortiOS answered that it imported %s, yet there is no local '
                              'certificate of that name - look on the FortiGate for one of a '
                              'similar name' % name, retry=False, lasting=True)
        self.ctx.step('created %s - the new certificate imported under this name' % name, 'ok')
        self.import_cas(bundle, options)
        return ['created %s' % name]

    # -- the key given to FortiOS (1.0.136): each shape in turn, a refusal changes nothing --
    KEY_FORMS = ('pkcs8-enc-compat', 'pkcs8-enc', 'traditional-enc', 'pkcs8', 'traditional')
    KEY_WORDS = {'pkcs8-enc-compat': 'encrypted with a one-time password',
                 'pkcs8-enc': 'encrypted with a one-time password (PKCS#8, PBKDF2 600000)',
                 'traditional-enc': 'encrypted with a one-time password (traditional, PKCS#1 '
                                    '/ SEC1)',
                 'pkcs8': 'as plain PEM',
                 'traditional': 'as plain PEM (traditional, PKCS#1 / SEC1)'}

    CLI_KEY_FORMS = ('pkcs8', 'traditional', 'pkcs8-enc-compat', 'pkcs8-enc', 'traditional-enc')

    def key_forms(self, bundle, options, cli=False):
        """[(form, password, key PEM)] to try, in turn: the one chosen ("Key format"), or with
        "automatic" every one - those that cannot be made here left out. In the CLI the plain
        key first (1.0.136, measured on 7.4.13: an existing certificate refuses "set password"
        - "Certificate '<name>' has password.", -14; the SSH channel is encrypted and FortiOS
        keeps the key encrypted with its own)."""
        want = text((options or {}).get('replace_key') or 'auto').strip().lower()
        order = self.CLI_KEY_FORMS if cli else self.KEY_FORMS
        names = order if want not in self.KEY_FORMS else (want,)
        out, bad = [], []
        for f in names:
            try:
                if '-enc' in f:
                    pw = random_password()
                    fmt = {'pkcs8-enc': 'key-pem-enc', 'pkcs8-enc-compat': 'key-pem-enc-compat',
                           'traditional-enc': 'key-traditional-enc'}[f]
                    key = text(bundle.as_format(fmt, password=pw))
                else:
                    pw = ''
                    key = text(bundle.as_format('key-pem' if f == 'pkcs8' else
                                                'key-traditional'))
            except Exception as e:                      # noqa: BLE001
                self.ctx.debug('the key cannot be made as %s here: %s' % (f, e))
                continue
            key = key.replace('\r\n', '\n').strip() + '\n'
            if any(k == key for _f, _p, k in out):
                continue                                # the same text (Ed25519: one shape)
            if not self.pair_ok(bundle, key, pw):
                bad.append(f)
                self.ctx.debug('the key made as %s does not open with its password or is not '
                               'the certificate\'s - not sent' % f)
                continue
            out.append((f, pw, key))
        if not out and bad:
            raise PluginError('the private key is not the certificate\'s (or does not open with '
                              'its password) - checked here, nothing was sent to the FortiGate',
                              retry=False, lasting=True)
        if not out:
            raise PluginError('the key cannot be made in the format chosen ("Key format": %s)'
                              % want, retry=False)
        return out

    def sys_global(self):
        """cmdb system global ({} unread), once per deployment."""
        if getattr(self, '_sysg', None) is None:
            self._sysg = {}
            try:
                st, d = self.fos('GET', '/api/v2/cmdb/system/global', global_=None,
                                 what='reading the VDOM mode and the management VDOM')
                r = d.get('results') if st == 200 else None
                r = r[0] if isinstance(r, list) and r else r
                if isinstance(r, dict):
                    self._sysg = r
            except PluginError as e:
                self.ctx.debug('cmdb system global cannot be read: %s' % e)
        return self._sysg

    def sys_global_real(self):
        """system global as it is - {} when the token reads only its defaults (measured on
        7.4.13: with vpngrp alone vdom-mode no-vdom, an empty hostname, management-vdom root,
        whatever the FortiGate has)."""
        g = self.sys_global()
        return g if text(g.get('hostname')).strip() else {}

    def all_vdoms(self):
        """The VDOMs (cmdb system vdom - vpngrp reads it); None when it cannot be read."""
        if getattr(self, '_vdoms', 0) == 0:
            self._vdoms = None
            try:
                st, d = self.fos('GET', '/api/v2/cmdb/system/vdom', what='listing the VDOMs')
                if st == 200 and isinstance(d.get('results'), list):
                    self._vdoms = [text(r.get('name')) for r in d['results']
                                   if isinstance(r, dict) and text(r.get('name')).strip()]
            except PluginError as e:
                self.ctx.debug('the VDOMs cannot be listed: %s' % e)
        return self._vdoms

    def multi_vdom(self):
        """VDOMs on: more than one VDOM listed; else what system global says, when it is
        real; else None (unknown)."""
        v = self.all_vdoms()
        if v and (len(v) > 1 or v[0] != 'root'):
            # a VDOM but root: VDOMs are on (a token of one VDOM lists only its own)
            return True
        mode = text(self.sys_global_real().get('vdom-mode')).strip()
        if mode:
            return mode != 'no-vdom'
        if v:
            return False
        return None

    def mgmt_vdom(self):
        """The management VDOM: the target's "Management VDOM", else system global's when it
        is real; None when it is not known (never guessed: the way through the global range
        in another VDOM empties the certificate)."""
        typed = text(self.c('mgmt_vdom')).strip()
        real = text(self.sys_global_real().get('management-vdom')).strip()
        if typed and real and typed != real:
            # what the FortiGate says wins: a wrong one typed would take the global range
            # in a VDOM that is not the management one (it empties the certificate there)
            if not getattr(self, '_mgmt_said', False):
                self._mgmt_said = True
                self.ctx.step('the target\'s "Management VDOM" says %s, the FortiGate says %s '
                              '- %s is taken' % (typed, real, real), 'warn')
            return real
        if typed:
            vd = self.all_vdoms()
            if vd and typed not in vd:
                if not getattr(self, '_mgmt_said', False):
                    self._mgmt_said = True
                    self.ctx.step('the target\'s "Management VDOM" %s is not a VDOM of this '
                                  'FortiGate (%s) - the management VDOM is not known'
                                  % (typed, ', '.join(vd)), 'warn')
                return None
            return typed
        return real or None

    def delete_local(self, n, vdom, rng):
        """A local certificate deleted - one of the global range on a FortiGate with VDOMs in
        the management VDOM and then wherever it is left (measured on 7.4.13: deleted in one
        VDOM it stays in the others as an empty entry). -> (status, answer) of the first."""
        path = LOCAL + '/%s' % urllib.parse.quote(n, safe='')
        if rng != 'global' or not self.multi_vdom():
            return self.fos('DELETE', path, vdom=vdom, what='deleting %s' % n)
        first = self.mgmt_vdom() or vdom
        st, d = self.fos('DELETE', path, vdom=first, what='deleting %s' % n)
        if not self.fos_ok(st, d):
            return st, d
        for v in self.all_vdoms() or []:
            if v == first:
                continue
            try:
                st2, d2 = self.fos('GET', path, vdom=v, what='looking for %s in %s' % (n, v))
                if st2 != 200 or not (d2.get('results') or []):
                    continue
                st2, d2 = self.fos('DELETE', path, vdom=v, what='deleting %s in %s' % (n, v))
                if self.fos_ok(st2, d2):
                    self.ctx.step('deleted what was left of %s in VDOM %s' % (n, v))
            except PluginError as e:
                self.ctx.debug('%s in %s: %s' % (n, v, e))
        return st, d

    @staticmethod
    def pair_ok(bundle, key, pw):
        """The key opens with `pw` and its public key is the certificate's (1.0.136) - what
        FortiOS 7.4.13 does not check on a certificate of the global range."""
        try:
            from acmelib.certs import pki
            return pki.key_matches(text(bundle.as_format('cert-pem')), key, pw or None)
        except Exception:                               # noqa: BLE001
            return False

    @staticmethod
    def avail_scope(vdom, row=None):
        """The scope available-certificates is asked in (1.0.136, measured on 7.4.13 with
        VDOMs): scope=vdom gives the global certificates and those of the VDOM's range, scope
        global the global ones only - a copy in the VDOM missed. Without a VDOM: the range."""
        if text(vdom).strip():
            return 'vdom'
        return 'vdom' if text((row or {}).get('range')).strip().lower() == 'vdom' else 'global'

    @staticmethod
    def range_of(row):
        return 'vdom' if text((row or {}).get('range')).strip().lower() == 'vdom' else 'global'

    def api_replace(self, bundle, options, vdom, name, row, old, new_fp, prefix):
        """Replace in place over the REST API (1.0.130), as measured on FortiOS 7.6.8: the
        fingerprints, the missing intermediates as CA, acme's own copy of the new certificate
        deleted, PUT, read back. -> what was done."""
        self.ctx.step('it is replaced over the REST API (PUT cmdb vpn.certificate/local/%s) - '
                      'the token is enough, no SSH' % name)
        # FortiOS before 7.6 and a certificate of a VDOM's range: through the global range in
        # the management VDOM, else the CLI - decided before anything is written (1.0.136: the
        # CA certificates too were imported before a stop)
        ver = self.fos_version(vdom) or (0, 0, 0)
        straight = self.range_of(row) == 'vdom' and text(vdom).strip() and \
            tuple(ver[:2]) < (7, 6)
        if straight:
            mgmt = self.mgmt_vdom()
            if mgmt is None or vdom != mgmt:
                raise NeedsCli(vdom, mgmt)
        if self.range_of(row) == 'global' and text(vdom).strip() and self.multi_vdom() and \
                self.mgmt_vdom() and vdom != self.mgmt_vdom():
            self.ctx.step('%s is of the global range: it is written in the management VDOM (%s) '
                          '- in VDOM %s it is that one\'s image' % (name, self.mgmt_vdom(), vdom))
            vdom = self.mgmt_vdom()
        # 2. the fingerprints of every local and CA certificate, at once
        found = self.certs_on_device(vdom, self.avail_scope(vdom, row))
        old_fp = old.get('fp') or next((fp for fp, rows in found['local'].items()
                                        if name in [r['name'] for r in rows]), '')
        # the key checked against the certificate before anything is written (a CA imported
        # or acme's copy deleted and then a stop on a key that is not the certificate's)
        forms = None if old_fp and old_fp == new_fp else self.key_forms(bundle, options)
        # 3. the intermediates missing: as CA certificates, before the PUT
        self.eval_check(bundle, options, found)
        self.cas_before(bundle, options, found)
        # 4. there already
        if old_fp and old_fp == new_fp:
            self.ctx.step('%s holds this certificate already - it is in place' % name, 'ok')
            return []
        # 5. a copy of the new one under another name: FortiOS would refuse it as a duplicate
        for n in self.duplicates(name, vdom, new_fp, prefix, found):
            self.drop_copy(n, vdom, name)
        # 6. the PUT - or, FortiOS before 7.6 and a certificate of the VDOM's range, straight
        # through the global range (management VDOM) or the CLI (elsewhere): no trial PUT
        if straight:
            switched = self.api_put(bundle, vdom, name, options, row, switch=True, forms=forms)
        else:
            switched = self.api_put(bundle, vdom, name, options, row, forms=forms)
        # 7. read back
        self.api_check(name, vdom, new_fp, row.get('q_ref'), found, bundle, row, switched)
        self.ctx.step('%s replaced in place - its name and every use of it kept' % name, 'ok')
        return ['%s replaced in place' % name]

    def api_put(self, bundle, vdom, name, options=None, row=None, switch=False, forms=None):
        """PUT cmdb vpn.certificate/local/<name>: the leaf (FortiOS keeps the leaf only), the
        key PKCS#8 encrypted with a one-time password. Refused: said by its cli_error -
        FortiOS changes nothing then (revision_changed false)."""
        leaf = pem_blocks(text(bundle.as_format('cert-pem')))
        if not leaf:
            raise PluginError('the certificate has no PEM to send', retry=False)
        forms = forms or self.key_forms(bundle, options)
        if switch:
            form, pw, key = forms[0]
            return self.range_switch(name, vdom, form, pw, key, leaf[0], None, bundle=bundle)
        tried = []
        for i, (form, pw, key) in enumerate(forms):
            body = {}
            if pw:
                body['password'] = pw
            body['private-key'] = key
            body['certificate'] = leaf[0]
            self.ctx.step('the new certificate (the leaf - FortiOS keeps the leaf only, the '
                          'chain comes from its CA certificates) and its key, %s, put into %s'
                          % (self.KEY_WORDS[form], name))
            st, d = self.fos('PUT', LOCAL + '/%s' % urllib.parse.quote(name, safe=''), body,
                             vdom=vdom, what='replacing %s' % name)
            if self.fos_ok(st, d):
                self.ctx.step('FortiOS took the new certificate and key for %s' % name, 'ok')
                if tried:
                    self.ctx.step('this FortiGate takes the key %s - "Key format" may be set '
                                  'to it' % self.KEY_WORDS[form])
                return False
            tried.append(form)
            said = '\n'.join(self.fos_lines(d))
            # A certificate of a VDOM's range (1.0.136): FortiOS 7.4.13 refuses every PUT of
            # another certificate with "not a valid/matched" alone, whatever the key - it is
            # put in through the global range and back (measured, K5/K6, W3/W4)
            if (self.range_of(row) == 'vdom' and text(vdom).strip() and
                    'not a valid/matched certificate' in said and
                    'This local certificate is duplicated' not in said and
                    'Invalid private key' not in said and 'password' not in said):
                # ...in the management VDOM only (measured on 7.4.13: in another VDOM the
                # global range is an image of the management VDOM's - the certificate emptied,
                # the range not set back, -145 "The field private-key is empty!")
                mgmt = self.mgmt_vdom()
                if mgmt is None or vdom != mgmt:
                    raise NeedsCli(vdom, mgmt)
                return self.range_switch(name, vdom, form, pw, key, leaf[0], d,
                                         bundle=bundle)
            key_said = ('This local certificate is duplicated' not in said and
                        ('not a valid/matched certificate' in said or
                         'Invalid private key' in said or 'password may be required' in said))
            if key_said and i + 1 < len(forms):
                self.ctx.step('FortiOS did not take the key %s (nothing was changed) - the '
                              'next format' % self.KEY_WORDS[form], 'warn')
                continue
            break
        self.put_refused(name, st, d, tried)

    def range_switch(self, name, vdom, form, pw, key, leaf, refused, bundle=None):
        """FortiOS 7.4.13 with VDOMs: the certificate of the VDOM's range replaced through
        the global range - PUT {key, certificate, range global}, then PUT {range vdom}. FortiOS
        checks nothing on that way (the pair is checked here before, the copies looked for,
        the fingerprint read after); everything bound to the name keeps it. -> True."""
        if refused is None:
            self.ctx.step('%s is of the range of VDOM %s, the management VDOM: FortiOS before '
                          '7.6 refuses every new certificate of a VDOM\'s range (and a refused '
                          'one may still change the key it keeps) - it is put in through the '
                          'global range and back to the VDOM\'s' % (name, vdom))
        else:
            self.ctx.step('FortiOS refused it as "not a valid/matched certificate" although the '
                          'key is the certificate\'s (checked here) - FortiOS 7.4 refuses every '
                          'new certificate of a VDOM\'s range this way; it is put in through the '
                          'global range and back to the VDOM\'s (VDOM %s)' % vdom, 'warn')
        path = LOCAL + '/%s' % urllib.parse.quote(name, safe='')
        body = {}
        if pw:
            body['password'] = pw
        body.update({'private-key': key, 'certificate': leaf, 'range': 'global'})
        st, d = self.fos('PUT', path, body, vdom=vdom,
                         what='replacing %s through the global range' % name)
        if not self.fos_ok(st, d):
            self.put_refused(name, st, d, [form])
        self.ctx.step('the new certificate and key put into %s, its range global for a moment'
                      % name)
        # read between the two: FortiOS checks nothing on this way - an emptied certificate
        # or the old one still there stops here, before the range is touched again
        new_fp = norm_fp(fp_of(bundle)) if bundle is not None else ''
        try:
            now = self.certs_on_device(vdom, 'vdom', quiet=True)
        except PluginError as e:
            now = {}
            self.ctx.debug('the fingerprints cannot be read: %s' % e)
        if name in (now.get('empty') or {}):
            raise PluginError('%s has no certificate now - FortiOS emptied it when its range '
                              'was set to global (VDOM %s); it is broken: put a certificate '
                              'into it on the FortiGate (the CLI, config vdom, edit %s, config '
                              'vpn certificate local, edit "%s") - acme does not try again by '
                              'itself' % (name, vdom, vdom, name), retry=False, lasting=True)
        got = next((fp for fp, rows in (now.get('local') or {}).items()
                    if name in [r.get('name') for r in rows]), '')
        if new_fp and got and got != new_fp:
            raise PluginError('FortiOS answered that it took the new certificate for %s through '
                              'the global range, yet %s holds another one (SHA-256 %s…) and is '
                              'of the global range now - check it on the FortiGate; acme does '
                              'not try again by itself' % (name, name, got[:16].upper()),
                              retry=False, lasting=True)
        st, d = self.fos('PUT', path, {'range': 'vdom'}, vdom=vdom,
                         what='setting the range of %s back to the VDOM' % name)
        if self.fos_ok(st, d):
            self.ctx.step('%s is of the VDOM\'s range again' % name, 'ok')
            return True
        self.ctx.step('the range of %s could not be set back to the VDOM (%s) - the new '
                      'certificate is in place, yet of the global range: every VDOM sees it. '
                      'Not tried again by itself; set it on the FortiGate (config vdom, edit %s, '
                      'config vpn certificate local, edit "%s", set range vdom) if it must be '
                      'the VDOM\'s only' % (name, self.fos_said(st, d), vdom, name), 'warn')
        return 'global'

    def put_refused(self, name, st, d, tried=()):
        lines_ = self.fos_lines(d)
        said = '\n'.join(lines_)
        if 'This local certificate is duplicated' in said:
            why = ('the new certificate is on the FortiGate already under another name ("This '
                   'local certificate is duplicated") that acme did not find - in another '
                   'VDOM? Delete that copy (System → Certificates) or use the default mode')
        elif 'Invalid private key' in said or 'password may be required' in said:
            why = ('it did not take the private key ("Invalid private key, password may be '
                   'required")')
        elif 'not a valid/matched certificate' in said:
            why = ('the key does not belong to the certificate ("Input is not a valid/matched '
                   'certificate")')
        else:
            why = self.fos_said(st, d)
        if len(tried) > 1:
            why += '; the key was given in %d formats' % len(tried)
        raise PluginError('FortiOS refused to replace %s in place: %s - %s is untouched '
                          '(FortiOS changes nothing when it refuses)' % (name, why, name),
                          detail=trim_answer(d), retry=False)

    def api_check(self, name, vdom, new_fp, uses_before, found, bundle=None, row=None,
                  switched=False):
        """The certificate read back: its fingerprint must be the new one (available-
        certificates first, 1.0.136 - the GET of one certificate of the global range gives no
        PEM in a VDOM on 7.4.13), its key of the size of the new one; its count of uses the
        same as before (else a warning)."""
        try:
            after = self.local_row(name, vdom)
        except PluginError as e:
            self.ctx.debug('%s cannot be read back: %s' % (name, e))
            after = {}
        got = self.pem_facts(after.get('certificate')).get('fp') or ''
        avail, again = None, {}
        if found.get('via') == 'monitor':
            try:
                again = self.certs_on_device(vdom, self.avail_scope(vdom, after or row),
                                             quiet=True)
                for fp, rows in again['local'].items():
                    for r in rows:
                        if r.get('name') == name:
                            avail = dict(r, fp=fp)
            except PluginError as e:
                self.ctx.debug('the fingerprints cannot be read again: %s' % e)
        if not got and avail:
            got = avail['fp']
        if not got and name in (again.get('empty') or {}):
            raise PluginError('%s has no certificate now (no fingerprint, no key) - FortiOS '
                              'answered that it took the new one, yet the entry is empty: it is '
                              'broken - put a certificate into it on the FortiGate; acme does '
                              'not try again by itself' % name, retry=False, lasting=True)
        if not got:
            raise PluginError('FortiOS took the new certificate for %s, yet it cannot be read '
                              'back to check it - look at it on the FortiGate' % name,
                              retry=False)
        if got != new_fp:
            # 200 and the old certificate still there (measured on 7.4.13: a copy of it in the
            # VDOM, the write dropped without a word) - its key may have been written all the
            # same
            raise PluginError('FortiOS answered that it took the new certificate for %s, yet '
                              '%s still holds another one (SHA-256 %s…, expected %s…) - '
                              'FortiOS dropped the write without saying so (a copy of this '
                              'certificate under another name?); its key may have been '
                              'written: check %s on the FortiGate before anything uses it '
                              'again' % (name, name, got[:16].upper(), new_fp[:16].upper(),
                                          name), retry=False, lasting=True)
        if avail and avail.get('fp') == new_fp and bundle is not None:
            want = self.pem_facts(text(bundle.as_format('cert-pem'))).get('bits')
            has = text(avail.get('key_size')).strip()
            if want and has.isdigit() and int(has) != int(want):
                raise PluginError('FortiOS holds the new certificate in %s, yet its key reads '
                                  'as %s bits, not %s - the key may not have been taken: '
                                  'check %s on the FortiGate (Key format may be set to '
                                  'another one)' % (name, has, want, name), retry=False,
                                  lasting=True)
        self.ctx.step('checked: %s holds the new certificate now (SHA-256 %s…)'
                      % (name, new_fp[:16]), 'ok')
        u0, u1 = text(uses_before).strip(), text(after.get('q_ref')).strip()
        if u0.isdigit() and u1.isdigit() and u0 != u1:
            self.ctx.step('%s was used %s times before and %s times now - look at what uses it'
                          % (name, u0, u1), 'warn')

    def ssh_replace(self, bundle, options, vdom, name, row, old, new_fp, prefix):
        """Replace in place over SSH, the FortiOS CLI (1.0.129) -> what was done."""
        if old.get('fp') and old['fp'] == new_fp:
            # the very certificate there already: nothing to send (FortiOS would call it a
            # duplicate of itself)
            self.ctx.step('%s holds this certificate already - it is in place' % name, 'ok')
            return []
        found = self.certs_on_device(vdom, self.avail_scope(vdom, row), warn=True)
        drop = self.duplicates(name, vdom, new_fp, prefix, found)
        # the key checked before anything is written (a copy deleted, then a stop)
        kf = self.key_forms(bundle, options, cli=True)
        with self.fgt_ssh() as s:
            status = self.cli_status(s)
            self.ctx.step('signed in over SSH as %s: %s - the certificate is replaced in the '
                          'FortiOS CLI' % (self.ssh_user(), status['words']), 'ok')
            scope, where = self.scope_of(row, self.vdoms_on(status, s), vdom)
            for n in drop:
                self.drop_copy(n, vdom, name)
            self.cli_replace(s, bundle, name, scope, where, vdom, row, options, kf=kf)
            self.check_in_place(s, name, scope, where, vdom, new_fp)
        self.ctx.step('%s replaced in place - its name and every use of it kept' % name, 'ok')
        self.import_cas(bundle, options)
        return ['%s replaced in place' % name]

    # -- what the FortiGate holds: the fingerprints of every certificate (1.0.130) -----------
    def certs_on_device(self, vdom, scope, warn=False, quiet=False):
        """{'local': {fp: [rows]}, 'ca': {fp: [rows]}, 'via': 'monitor' | 'cmdb' | ''} -
        GET monitor/system/available-certificates (SHA-256 of each, its q_ref counting the
        admin GUI too; q_name local - local-cer and local-ca - or ca); without fingerprints
        there (an older FortiOS?) the cmdb names, each read (only the GET of one gives the
        PEM on 7.6). Unreadable: a PluginError - or, warn, said and none."""
        q = {'scope': 'vdom' if scope == 'vdom' else 'global', 'with_ca': 1}
        local, ca = {}, {}
        try:
            st, d = self.fos('GET', AVAIL, vdom=vdom or None,
                             what='reading the fingerprints of the certificates', **q)
        except PluginError as e:
            st, d = 0, {}
            self.ctx.debug('available-certificates: %s' % e)
        rows = d.get('results') if st == 200 else None
        if isinstance(rows, list) and rows and all(isinstance(r, dict) and 'fingerprint' in r
                                                   for r in rows):
            empty = {}
            for r in rows:
                fp = norm_fp(r.get('fingerprint'))
                if not text(r.get('name')).strip():
                    continue
                if not fp:
                    if text(r.get('q_name')).strip() in ('local', '') and \
                            text(r.get('type')).startswith('local'):
                        empty[text(r.get('name'))] = r
                    continue
                qn = text(r.get('q_name')).strip() or (
                    'local' if text(r.get('type')).startswith('local') else 'ca')
                bucket = local if qn == 'local' else ca if qn == 'ca' else None
                if bucket is not None:
                    bucket.setdefault(fp, []).append(r)
            if not quiet:
                self.ctx.step('the fingerprints of the certificates on the FortiGate read '
                              '(monitor/system/available-certificates): %d local, %d CA'
                              % (sum(len(v) for v in local.values()),
                                 sum(len(v) for v in ca.values())))
            return {'local': local, 'ca': ca, 'via': 'monitor', 'empty': empty}
        try:
            st, d = self.api('GET', LOCAL, vdom=vdom, format='name',
                             what='listing the local certificates')
        except PluginError as e:
            if warn:
                self.ctx.step('the local certificates cannot be listed to look for a copy of '
                              'this one (%s) - FortiOS says so itself if there is one' % e,
                              'warn')
                return {'local': {}, 'ca': {}, 'via': ''}
            raise PluginError('the certificates on the FortiGate cannot be read (%s) - the '
                              'admin profile of the token needs VPN (vpngrp) read-write; '
                              'nothing was changed' % e, detail=e.detail, retry=False)
        names = [text((r or {}).get('name')) for r in (d.get('results') if isinstance(
            d, dict) else None) or [] if isinstance(r, dict)]
        if not quiet:
            self.ctx.step('the FortiGate gives no fingerprints in monitor/system/available-'
                          'certificates - its %d local certificates are read one by one'
                          % len(names))
        for n in names:
            if not n:
                continue
            try:
                r = self.local_row(n, vdom)
            except PluginError as e:
                self.ctx.debug('%s cannot be read: %s' % (n, e))
                continue
            fp = self.pem_facts(r.get('certificate')).get('fp')
            if fp:
                local.setdefault(fp, []).append(dict(r, name=n))
        return {'local': local, 'ca': ca, 'via': 'cmdb'}

    @staticmethod
    def key_words(f):
        k = text(f.get('key')).upper() or '?'
        bits = text(f.get('bits') or '')
        return '%s %s' % (k, bits) if bits and bits not in k else k

    def ca_key_rejected(self, pem, st=None, d=None):
        """FortiOS -324 on a CA import (measured on a FortiGate-VM EVAL, 7.6.8): the CA's key
        refused - an EVAL/trial licence takes RSA up to 512 bits only. Lasting: not tried
        again by itself."""
        f = self.pem_facts(pem)
        return PluginError(
            'the FortiGate refused the intermediate CA certificate (error -324; intermediate: '
            '%s, CN=%s) - a FortiGate with an EVAL/trial licence takes RSA keys of 512 bits '
            'at most: use an EC (ECDSA) certificate, or a FortiGate with a full licence; '
            'nothing was replaced' % (self.key_words(f), f.get('cn') or '?'),
            detail=trim_answer(d) if d else None, retry=False, lasting=True)

    def eval_check(self, bundle, options, found=None):
        """Before anything is written: a FortiGate-VM with an EVAL licence (serial FGVMEV...)
        and an RSA intermediate over 512 bits - refused here, as FortiOS would (-324)."""
        if not as_bool(self.opt(options, 'import_chain', True), True):
            return
        serial = text(getattr(self, '_serial', '') or '')
        if not serial.upper().startswith('FGVMEV'):
            return
        for pem in chain_list(bundle):
            f = self.pem_facts(pem)
            if f.get('fp') and f['fp'] in (found or {}).get('ca', {}):
                continue                                # on the FortiGate already
            if text(f.get('key')).upper().startswith('RSA') and (f.get('bits') or 0) > 512:
                raise self.ca_key_rejected(pem)

    def cas_before(self, bundle, options, found):
        """Step 3: the intermediates the FortiGate has not as CA certificates, imported before
        the PUT - FortiOS keeps the leaf only and sends the chain from its CA certificates.
        -328: there already (measured on 7.6.8). Another refusal stops it, nothing replaced."""
        if not as_bool(self.opt(options, 'import_chain', True), True):
            return
        there = 0
        for pem in chain_list(bundle):
            der = self.der_of(pem)
            fp = hashlib.sha256(der).hexdigest() if der else ''
            if fp and fp in found.get('ca', {}):
                there += 1
                continue
            st, d = self.fos('POST', CA_IMPORT, {'import_method': 'file', 'scope': 'global',
                                                 'file_content': b64(pem)},
                             what='importing a CA certificate')
            if self.fos_ok(st, d):
                cn = self.pem_facts(pem).get('cn') or '?'
                self.ctx.step('imported the intermediate CA certificate %s before the replace - '
                              'FortiOS sends it along with the certificate' % cn, 'ok')
                continue
            if d.get('error') == -328 or text(d.get('error')) == '-328':
                there += 1
                continue
            if d.get('error') == -324 or text(d.get('error')) == '-324':
                raise self.ca_key_rejected(pem, st, d)
            raise PluginError('the intermediate CA certificate cannot be imported (%s) - it goes '
                              'in before the replace, so the whole chain is served; nothing '
                              'was replaced' % self.fos_said(st, d), detail=trim_answer(d))
        if there:
            self.ctx.step('the intermediate CA certificate%s on the FortiGate already' % (
                ' is' if there == 1 else 's are'))

    # -- duplicates: FortiOS refuses a local certificate identical to another (1.0.129) -----
    def duplicates(self, name, vdom, new_fp, prefix, found):
        """The other local certificates that are this very one (by the fingerprints found),
        looked at before anything changes: acme's own copies (acme-<label>-...) are to be
        deleted (their names returned); one acme did not make stops the deployment here. The
        replaced one is never among them."""
        same = [r for r in found.get('local', {}).get(new_fp, [])
                if text(r.get('name')) and text(r.get('name')) != name]
        if not same:
            if found.get('via'):
                self.ctx.step('no other local certificate on the FortiGate is this one (FortiOS '
                              'refuses a duplicate)')
            return []
        for r in same:
            n = text(r.get('name'))
            if not self.factory(n, r) and n.startswith('acme-') and not ours(n, prefix):
                raise PluginError(
                    'the FortiGate has this very certificate already as %s, an acme name of '
                    'another deployment (this one deletes only its own %s… copies) - FortiOS '
                    'refuses a local certificate identical to another one ("This local '
                    'certificate is duplicated"), so %s cannot take it. Nothing was changed: '
                    'delete %s on the FortiGate (System → Certificates) if nothing uses it, or '
                    'point what uses it at %s first' % (n, prefix, name, n, name), retry=False)
            if self.factory(n, r) or not ours(n, prefix):
                raise PluginError(
                    'the FortiGate has this very certificate already as %s, which acme did not '
                    'make - FortiOS refuses a local certificate identical to another one ("This '
                    'local certificate is duplicated"), so %s cannot take it. Nothing was '
                    'changed: delete %s on the FortiGate (System → Certificates) if nothing '
                    'uses it, or point what uses it at %s first' % (n, name, n, name),
                    retry=False)
        drop = []
        self._copy_range = {}
        for r in same:
            n = text(r.get('name'))
            self._copy_range[n] = text(r.get('range')).strip().lower()
            self.ctx.step('%s is this very certificate already - a copy acme imported earlier; '
                          'it is deleted first (FortiOS refuses two identical local '
                          'certificates)' % n)
            drop.append(n)
        return drop

    def drop_copy(self, n, vdom, name=''):
        """acme's copy of the new certificate deleted - FortiOS refuses one in use (-23, "It's
        currently being used": cmdb q_ref leaves the admin GUI out, so the DELETE decides)."""
        st, d = self.delete_local(n, vdom, getattr(self, '_copy_range', {}).get(n, ''))
        if self.fos_ok(st, d):
            self.ctx.step('deleted %s, the unused copy of this certificate' % n, 'ok')
            return
        if d.get('error') == -23 or text(d.get('error')) == '-23':
            raise PluginError(
                'the FortiGate has this very certificate already as %s, an earlier import of '
                'acme that is in use - FortiOS refused to delete it (-23, "currently being '
                'used") and refuses a local certificate identical to another one, so %s cannot '
                'take it. Nothing else was changed: point what uses %s at %s, then deploy again '
                '(the copy is deleted then)' % (n, name or '?', n, name or '?'),
                detail=trim_answer(d), retry=False)
        raise PluginError('%s, an unused copy of this very certificate, cannot be deleted '
                          '(%s) - nothing else was changed; delete it on the FortiGate, then '
                          'deploy again' % (n, self.fos_said(st, d)), detail=trim_answer(d),
                          retry=False)

    # -- the SSH sign-in and the FortiOS CLI (1.0.129) ---------------------------------------
    def ssh_user(self):
        return text(self.c('ssh_user')).strip()

    def ssh_ready(self):
        """Whether the target has an SSH sign-in: a user, and its key or password."""
        if not self.ssh_user():
            return False
        if text(self.c('ssh_auth') or 'key') == 'password':
            return bool(self.c('ssh_password'))
        return bool(self.c('ssh_key'))

    def ssh_host(self):
        h = text(self.c('host')).strip()
        if '://' in h:
            h = urllib.parse.urlsplit(h).hostname or h
        elif h.count(':') == 1:
            h = h.split(':', 1)[0]
        return h.strip('[]')

    def fgt_ssh(self):
        conn = ssh_conn(self, prefix='ssh_')
        conn['host'] = self.ssh_host()
        return self.ctx.ssh(conn)

    def cli(self, s, script):
        """Lines given to the FortiOS CLI over SSH (a shell session) -> what it answered."""
        rc, out, err = s.run('', input=script, timeout=180, check=False)
        return cli_clean(text(out) + '\n' + text(err))

    def cli_status(self, s):
        """get system status - harmless: {'version', 'vdoms' (None: not said), 'words'}."""
        # The spaces after it go on through FortiOS's pager (1.0.136: "--More--" on a FortiGate
        # whose console pages); the line may follow the prompt with no line break (no terminal)
        out = self.cli(s, 'get system status\n' + CLI_PAGE_ON)
        m = re.search(r'(?:^|[\s#$>])Version:\s*(.*?)\s*$', out, re.M)
        if not m:
            bad = cli_errors(out)
            words = ('signed in over SSH as %s, but "get system status" was not answered as '
                     'FortiOS answers it - is it the FortiGate\'s CLI?' % self.ssh_user())
            if bad:
                words = ('signed in over SSH as %s, but "get system status" was not answered '
                         'as FortiOS answers it (%s) - is it the FortiGate\'s CLI?'
                         % (self.ssh_user(), '; '.join(bad[:3])))
            raise PluginError(words, detail='\n'.join(scrub_lines(out.splitlines()[-20:])),
                              retry=False)
        v = re.search(r'v(\d+\.\d+\.\d+)', m.group(1))
        vd = re.search(r'(?:^|[\s#$>])Virtual domain configuration:\s*(\S+)', out,
                       re.M | re.I)
        vdoms = None if not vd else vd.group(1).lower() not in ('disable', 'disabled',
                                                                 'no-vdom')
        host = re.search(r'(?:^|[\s#$>])Hostname:\s*(\S+)', out, re.M)
        words = 'FortiOS %s' % (v.group(1) if v else m.group(1)[:60])
        if host:
            words += ' on %s' % host.group(1)
        if vdoms is not None:
            words += ', VDOMs %s' % ('on (%s)' % vd.group(1) if vdoms else 'off')
        return {'version': v.group(1) if v else '', 'vdoms': vdoms, 'words': words}

    def vdoms_on(self, status, s=None):
        if status.get('vdoms') is not None:
            return status['vdoms']
        # 1.0.136: an administrator of a profile gets no "Virtual domain configuration:" line,
        # and a token of vpngrp reads system global's defaults - the list of VDOMs first, then
        # the CLI: "config vdom" taken (VDOMs on) or refused (off)
        on = self.multi_vdom()
        if on is not None:
            return on
        if s is not None:
            out = self.cli(s, 'config vdom\nend\n')
            if re.search(r'unknown action|parse error|command fail', out, re.I):
                return False
            if re.search(r'\(vdom\)', out):
                return True
        try:
            st, d = self.api('GET', '/api/v2/cmdb/system/global', what='reading the VDOM mode')
            r = (d or {}).get('results') if isinstance(d, dict) else None
            r = r[0] if isinstance(r, list) and r else r
            if isinstance(r, dict):
                if text(r.get('vdom-mode')).strip():
                    return text(r.get('vdom-mode')).strip() != 'no-vdom'
                if text(r.get('vdom-admin')).strip():
                    return text(r.get('vdom-admin')).strip() == 'enable'
        except PluginError as e:
            self.ctx.debug('the VDOM mode cannot be read: %s' % e)
        self.ctx.step('whether VDOMs are on cannot be read - the CLI lines go without config '
                      'global / config vdom', 'warn')
        return False

    @staticmethod
    def scope_of(row, vdoms, vdom):
        """('', '') no VDOMs; ('global', '') a certificate of the global range on a box with
        VDOMs; ('vdom', <vdom>) one of a VDOM's."""
        if not vdoms:
            return '', ''
        if text((row or {}).get('range')).strip().lower() == 'vdom':
            return 'vdom', vdom or 'root'
        return 'global', ''

    @staticmethod
    def in_scope(scope, where, lines_):
        if scope == 'global':
            return ['config global'] + lines_ + ['end']
        if scope == 'vdom':
            return ['config vdom', 'edit %s' % cli_quote(where)] + lines_ + ['end']
        return lines_

    def cert_script(self, scope, where, name, pw, key, cert, commit):
        """The CLI lines that put `key` and `cert` into the local certificate `name`: ended
        with abort (taken, nothing saved) or with next / end (saved)."""
        body = ['config vpn certificate local', 'edit %s' % cli_quote(name)]
        if pw:
            body.append('set password %s' % cli_quote(pw))
        body += ['set private-key %s' % cli_quote(text(key).strip()),
                 'set certificate %s' % cli_quote(text(cert).strip())]
        body += ['next', 'end'] if commit else ['abort']
        return '\n'.join(self.in_scope(scope, where, body)) + '\n'

    def cli_replace(self, s, bundle, name, scope, where, vdom, row, options=None, kf=None):
        """The certificate and key of `name` replaced in the CLI: the lines first ended with
        abort - FortiOS checks each, nothing is saved -, the key encrypted with a one-time
        password (as FortiOS keeps it), as plain PEM when that is refused; then, taken, the
        same lines saved. Refused: said, the old certificate read back to say it is as it was."""
        cert = text(bundle.as_format('cert-pem')).strip()
        kf = kf or self.key_forms(bundle, options, cli=True)
        forms = [(p, k.strip()) for _f, p, k in kf]
        words = [self.KEY_WORDS[f] for f, _p, _k in kf]
        hide = [p for p, _k in forms if p]
        bad, use = [], None
        where_words = {'global': ', in config global', 'vdom': ', in config vdom, edit %s'
                       % where}.get(scope, '')
        for i, (p, key) in enumerate(forms):
            self.ctx.step('the new key and certificate given to the CLI for %s (the key %s%s), '
                          'ended with abort - FortiOS checks the lines, nothing is saved yet'
                          % (name, words[i], where_words))
            bad = cli_errors(self.cli(s, self.cert_script(scope, where, name, p, key, cert,
                                                          False)), hide)
            if not bad:
                use = (p, key)
                break
            if i + 1 < len(forms) and not re.search(
                    r'duplicated|new entry|not found|permission|access denied|unknown action',
                    ' '.join(bad), re.I):
                self.ctx.step('FortiOS did not take the key %s (%s) - the next format'
                              % (words[i], '; '.join(bad[:2])), 'warn')
                continue
            break
        if use is None:
            self.refused(name, vdom, row, bad, 'nothing was saved: acme ended its lines with '
                                               'abort')
        self.ctx.step('FortiOS took the lines - given again and saved (next, end)')
        bad = cli_errors(self.cli(s, self.cert_script(scope, where, name, use[0], use[1], cert,
                                                      True)), hide)
        if bad:
            self.refused(name, vdom, row, bad, '')

    def refused(self, name, vdom, row, bad, how):
        words = 'FortiOS refused to replace %s in place: %s' % (name, '; '.join(bad[:4]) or '?')
        if any(re.search(r'new entry', b, re.I) for b in bad):
            words += ' (the name is not in the scope it was asked in)'
        try:
            now = self.local_row(name, vdom)
            same = text(now.get('certificate')).strip() == text(row.get('certificate')).strip()
        except PluginError:
            now, same = {}, None
        if now and same:
            words += ' - %s is untouched (the old certificate, nothing deleted)' % name
        elif now:
            words += ' - check %s on the FortiGate' % name
        if how:
            words += '; %s' % how
        raise PluginError(words, detail='\n'.join(bad), retry=False)

    def check_in_place(self, s, name, scope, where, vdom, new_fp):
        """The certificate `name` read back - through REST, else the CLI's show: its
        fingerprint must be the new one."""
        got = ''
        try:
            got = self.pem_facts(self.local_row(name, vdom).get('certificate')).get('fp') or ''
        except PluginError as e:
            self.ctx.debug('%s cannot be read back over REST: %s' % (name, e))
        if not got:
            out = self.cli(s, '\n'.join(self.in_scope(scope, where, [
                'show vpn certificate local %s' % cli_quote(name)])) + '\n' + CLI_PAGE_ON)
            m = re.search(r'set certificate "(-----BEGIN CERTIFICATE-----.*?-----END '
                          r'CERTIFICATE-----)', out.replace('\r', ''), re.S)
            # a page break of FortiOS's pager inside the PEM leaves an empty line (1.0.136)
            got = self.pem_facts(re.sub(r'\n\s*\n', '\n', m.group(1))).get('fp') if m else ''
        if not got:
            raise PluginError('FortiOS took the lines, yet the certificate %s cannot be read '
                              'back to check it - look at it on the FortiGate' % name,
                              retry=False)
        if got != new_fp:
            raise PluginError('FortiOS took the lines, yet %s still holds another certificate '
                              '- it may not replace a certificate of this kind in place (a '
                              'factory or CA-made one?)' % name, retry=False)
        self.ctx.step('checked: %s holds the new certificate now (SHA-256 %s…)'
                      % (name, new_fp[:16]), 'ok')

    def import_cas(self, bundle, options):
        """The intermediates as CA certificates (a new certificate each time, and replace in
        place over SSH). One there already is said once, quietly: FortiOS answers the import
        of a CA certificate it holds with 500 and error -328 - "there already", measured on
        FortiOS 7.6.8 (1.0.130: no longer checked against its CA list)."""
        if not as_bool(self.opt(options, 'import_chain', True), True):
            return
        there = 0
        for pem in chain_list(bundle):
            try:
                self.api('POST', CA_IMPORT,
                         {'import_method': 'file', 'scope': 'global',
                          'file_content': b64(pem)}, what='importing a CA certificate')
            except PluginError as e:
                if self.dup(e):
                    there += 1
                    continue
                self.ctx.step('the CA certificate is not imported: %s' % e)
        if there:
            self.ctx.step('the intermediate CA certificate%s on the FortiGate already' % (
                ' is' if there == 1 else 's are'))

    @staticmethod
    def der_of(pem):
        try:
            return pem_to_der(pem)
        except Exception:                               # noqa: BLE001
            return b''

    @staticmethod
    def dup(e):
        """FortiOS error -328 on a CA import: that certificate is there already (measured)."""
        for s in (getattr(e, 'detail', None), str(e)):
            if re.search(r'(?<![\d])-328(?!\d)', text(s)):
                return True
        return False

    def point_at(self, name, prefix, vdom, options, did):
        """The admin GUI, SSL VPN, profiles and VIPs listed: pointed at `name`."""
        if as_bool(options.get('admin')):
            self.api('PUT', '/api/v2/cmdb/system/global', {'admin-server-cert': name},
                     what='setting the admin certificate')
            self.ctx.step('admin GUI uses %s' % name, 'ok')
            did.append('admin GUI')
        if as_bool(options.get('sslvpn')):
            self.api('PUT', '/api/v2/cmdb/vpn.ssl/settings', {'servercert': name}, vdom=vdom,
                     what='setting the SSL VPN certificate')
            self.ctx.step('SSL VPN uses %s' % name, 'ok')
            did.append('SSL VPN')
        for p in lines(options.get('ssl_ssh_profiles')):
            first, fallback = self.form(self.profile_cert_list, (7, 0, 0), vdom, True)
            self.set_ref('/api/v2/cmdb/firewall/ssl-ssh-profile/%s' % urllib.parse.quote(p, safe=''),
                         'server-cert', name, vdom, first, 'setting profile %s' % p, prefix,
                         fallback)
            self.ctx.step('profile %s uses %s' % (p, name), 'ok')
            did.append('profile %s' % p)
        for v in lines(options.get('vips')):
            first, fallback = self.form(self.vip_cert_list, (7, 4, 2), vdom, False)
            self.set_ref('/api/v2/cmdb/firewall/vip/%s' % urllib.parse.quote(v, safe=''),
                         'ssl-certificate', name, vdom, first, 'setting VIP %s' % v, prefix,
                         fallback)
            self.ctx.step('VIP %s uses %s' % (v, name), 'ok')
            did.append('VIP %s' % v)

    # -- Find on the device: the local certificates, for "replace in place" ------------------
    hint_names = None               # the deployed certificate's names (api_catalog, the page)

    def catalog(self, key):
        if key != 'local_certs':
            raise PluginError('there is no list called %s here' % key, retry=False)
        vdom = self.vdom()
        try:
            st, d = self.api('GET', LOCAL, vdom=vdom, with_meta=1,
                             what='listing the local certificates')
        except PluginError as e:
            m = re.search(r'\((\d{3})\)|said (\d{3})', str(e))
            code = (m.group(1) or m.group(2)) if m else ''
            if code in ('401', '403'):
                why = ('the token may not read the certificates (%s) - its admin profile '
                       'needs VPN (vpngrp) read, and the acme server among its trusted hosts'
                       % code)
            elif code == '404':
                why = 'the VDOM %s is not there (404)' % (vdom or '?')
            else:
                why = str(e)
            raise PluginError('the certificates cannot be listed: %s - type the name of the '
                              'certificate instead' % why, detail=e.detail, retry=False)
        rows = [r for r in (d.get('results') if isinstance(d, dict) else None) or []
                if isinstance(r, dict) and text(r.get('name')).strip()]
        # The facts of each (1.0.130): FortiOS 7.6 lists every one with "certificate" empty -
        # its CN, expiry, issuer and fingerprint come from monitor/system/available-
        # certificates (any admin may read it), else from the GET of each one
        avail = self.avail_rows(vdom) if any(
            not text(r.get('certificate')).strip() for r in rows) else {}
        want = [text(n).lower().rstrip('.') for n in (self.hint_names or []) if text(n).strip()]
        opts, factory, best, read_each = [], 0, None, 0
        for r in rows:
            name = text(r.get('name'))
            a = avail.get(name) or {}
            if self.factory(name, r) or self.factory(name, a):
                factory += 1
                continue
            f = self.pem_facts(r.get('certificate'))
            if not f and a.get('fingerprint') is not None:
                f = self.avail_facts(a)
            if not f and read_each < 50:
                read_each += 1
                try:
                    f = self.pem_facts(self.local_row(name, vdom).get('certificate'))
                except PluginError as e:
                    self.ctx.debug('%s cannot be read: %s' % (name, e))
            bits = []
            if f.get('cn'):
                bits.append('CN %s' % f['cn'])
            if f.get('not_after') or f.get('day'):
                bits.append('→ %s' % (f.get('day') or self.day(f['not_after'])))
            if f.get('issuer'):
                bits.append(f['issuer'])
            if text(r.get('range') or a.get('range')).strip():
                bits.append(text(r.get('range') or a.get('range')).strip())
            # its uses: the monitor's count takes the admin GUI in, cmdb's does not
            uses = a.get('q_ref') if a.get('q_ref') not in (None, '') else r.get('q_ref')
            if uses not in (None, ''):
                bits.append('%s×' % uses)
            if f.get('fp'):
                bits.append('SHA-256 %s…' % f['fp'][:8].upper())
            score = 0
            if want and f:
                if f.get('cn', '').lower().rstrip('.') in want:
                    score = 2
                elif set(f.get('names') or []) & set(want):
                    score = 1
            stamp = f.get('day') or (self.day(f['not_after']) if f.get('not_after') else '')
            if score and (best is None or (score, stamp) > best[0]):
                best = ((score, stamp), name)
            opts.append([name, ' · '.join([name] + bits), score])
        opts.sort(key=lambda o: (-o[2], o[0].lower()))
        pick = best[1] if best else ''
        out = [[o[0], ('★ ' if o[0] == pick else '') + o[1]] for o in opts]
        said = '%d certificate%s found on the FortiGate' % (len(out), '' if len(out) == 1
                                                             else 's')
        if factory:
            said += '; %d Fortinet factory one%s left out (not replaced)' % (
                factory, '' if factory == 1 else 's')
        if pick:
            said += '; ★ %s has the names of this certificate' % pick
        return {'options': out, 'sets': {}, 'said': said, 'pick': pick}

    def avail_rows(self, vdom):
        """monitor/system/available-certificates, the local ones by name ({} unread)."""
        q = {'scope': 'vdom', 'vdom': vdom} if vdom else {'scope': 'global'}
        try:
            st, d = self.fos('GET', AVAIL, what='reading the certificates\' facts', **q)
        except PluginError as e:
            self.ctx.debug('available-certificates: %s' % e)
            return {}
        out = {}
        for r in (d.get('results') if st == 200 else None) or []:
            if isinstance(r, dict) and text(r.get('name')).strip() and (
                    text(r.get('q_name')).strip() or 'local') == 'local':
                out.setdefault(text(r.get('name')), r)
        return out

    def cleanup(self, prefix, current, vdom, keep):
        if keep < 0:
            return
        try:
            st, d = self.api('GET', '/api/v2/cmdb/vpn.certificate/local', vdom=vdom,
                             format='name')
        except PluginError as e:
            self.ctx.step('the old certificates cannot be listed: %s' % e, 'warn')
            return
        names = [r.get('name', '') for r in d.get('results') or []]
        for old in prune(names, prefix, keep, current):
            try:
                self.api('DELETE', '/api/v2/cmdb/vpn.certificate/local/%s'
                         % urllib.parse.quote(old, safe=''), vdom=vdom,
                         what='deleting %s' % old)
                self.ctx.step('deleted the old %s' % old)
            except PluginError as e:
                self.ctx.step('the old %s stays (still used?): %s' % (old, e), 'warn')


# -- the versions (1.0.94) ------------------------------------------------------------------
_SAME = (' Imports the certificate (monitor/vpn-certificate/local/import), uses it for the '
         'admin GUI (system global admin-server-cert), SSL VPN (vpn ssl settings '
         'servercert), inspection profiles and virtual IPs, deletes older ones acme put '
         'there - or replaces a certificate the FortiGate has in place (its name and uses '
         'kept). Refused on a FortiGate that says another FortiOS.')


class FortiGate60Target(FortiGateTarget):
    """FortiOS 6.0 - 6.4: an inspection profile's server-cert and a VIP's ssl-certificate
    are names (the server-cert list's "name" member is in the data from 7.0.0 only)."""
    module_version, version_label, fos_min, fos_max = RANGES[0]
    description = ('FortiOS 6.0 - 6.4: an inspection profile\'s server-cert and a virtual '
                   'IP\'s ssl-certificate are set as a name.' + _SAME)
    profile_cert_list = False
    vip_cert_list = False


class FortiGate70Target(FortiGateTarget):
    """FortiOS 7.0 - 7.4.1: server-cert a list of {name}, ssl-certificate still a name."""
    module_version, version_label, fos_min, fos_max = RANGES[1]
    description = ('FortiOS 7.0 - 7.4.1: an inspection profile\'s server-cert is a list of '
                   'certificates (others in it kept), a virtual IP\'s ssl-certificate a '
                   'name.' + _SAME)
    profile_cert_list = True
    vip_cert_list = False


class FortiGate742Target(FortiGateTarget):
    """FortiOS 7.4.2 - 8.0: both lists of {name}. SSL VPN web mode is "Agentless VPN"
    from 7.6.3 (tunnel mode gone) - vpn ssl settings servercert is the same."""
    module_version, version_label, fos_min, fos_max = RANGES[2]
    description = ('FortiOS 7.4.2 - 8.0 (7.4.x, 7.6.x, 8.0): an inspection profile\'s '
                   'server-cert and a virtual IP\'s ssl-certificate are lists of '
                   'certificates (others in them kept); "SSL VPN" is the Agentless VPN of '
                   '7.6.3 and later.' + _SAME)
    profile_cert_list = True
    vip_cert_list = True
