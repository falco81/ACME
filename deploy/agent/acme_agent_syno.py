"""acme_agent_syno.py - acme-agent as a Synology DSM package (1.0.281, docs/agent-synology.md).

The same agent as on any Linux server - the same two sides, the same policy and its lines
(`acme-agent allow ...`), the same jobs signed by acme, the same update from acme - in the
package DSM runs it in. What is different here:

  * DSM runs a third-party package only as its own account (the package's user), never as root:
    both sides run as that account (acme_agent.SOLO) and own the agent's folders themselves.
  * a deployment writes the certificate, its chain and its key into the agent's own folder
    (/var/packages/acmeagent/var/certs), then the unit `dsm` imports them into DSM's
    certificates through DSM's own web API on this NAS (127.0.0.1) - replaced in place (its
    services stay with it) or a new one each time - and gives it the services the deployment
    names (FTPS, WebDAV, System default ...):
        acme-agent allow file /var/packages/acmeagent/var/certs owner=acmeagent:acmeagent mode=0600
        acme-agent allow unit dsm import
    DSM's API needs an account in its administrators group: it is set in the package's window in
    DSM (DSM account) and kept by the agent on the NAS only - acme never has it.
  * the discovery knows DSM's certificates and what each serves;
  * its window in DSM (main menu → acme agent, administrators only): the join, what the agent is,
    the DSM account, the certificates, its policy - commands pasted and sent, as on a console
    (DSM has no command line of its own for it).
  * `acme-agent syno run` - the package's one process: both sides kept running (each started
    again when it ends; both started again after an update or a join, as systemd does).

Loaded by acme_agent.py when ACME_AGENT_SYNO is set (the package's start script sets it); never
on other servers. Python 3 standard library only.
"""
import base64
import calendar
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

A = None                    # acme_agent.py's globals (install)
Refused = Exception

PKG = os.environ.get('ACME_SYNO_PKG') or 'acmeagent'
VAR = os.environ.get('ACME_SYNO_VAR') or '/var/packages/%s/var' % PKG
CERTS = os.path.join(VAR, 'certs')
DSM_URLS = tuple(u.strip().rstrip('/') for u in (
    os.environ.get('ACME_SYNO_DSM') or 'https://127.0.0.1:5001,http://127.0.0.1:5000').split(',')
    if u.strip())
AUTH_CGI = os.environ.get('ACME_SYNO_AUTH') or '/usr/syno/synoman/webman/modules/authenticate.cgi'
SYS = os.environ.get('ACME_SYNO_SYS') or ''         # the tests' layout of /etc.defaults, /proc
SYNO_VERBS = ('import',)
DISCOVER_SYNO = ('dsm', 'files')
SPEC_SYNO = {'dsm': ('Synology DSM certificate', 'dsm', (), '', 'dsm import', 443)}
DEVICE = 'acme-agent'
CMD_MOST = 60
ORIG = {}

ERRORS = {100: 'an unknown error', 101: 'a parameter is missing', 102: 'no such API',
          103: 'no such method', 104: 'this version is not supported',
          105: 'not allowed - the account must be in the administrators group',
          106: 'the session timed out', 107: 'the session was ended by another sign-in',
          119: 'the session is not valid'}
SIGN_IN_ERRORS = {400: 'wrong account or password', 401: 'the account is disabled',
                  402: 'permission denied - the account is not in the administrators group (Control Panel → User & Group → the account → Edit → User Groups), or DSM is denied to it under Applications', 403: '2-step verification: a code is needed',
                  404: 'the 2-step verification code is wrong',
                  406: '2-step verification is enforced for this account',
                  407: 'this IP address is blocked', 408: 'the password has expired',
                  409: 'the password has expired', 410: 'the password must be changed'}
SAME_SERVICE = {'dsm desktop service': ('system', 'default'),
                'system default': ('system', 'default'), 'dsm': ('system', 'default')}


def recommended():
    who = account()
    return [
        '# Synology DSM: the certificate, its chain and key in the agent\'s own folder, then',
        '# imported into DSM\'s certificates (and given to the services the deployment names);',
        '# a discovery of DSM\'s certificates; tests of it from here; updates from acme',
        'allow file %s owner=%s mode=0600' % (CERTS, who),
        'allow unit dsm import',
        'allow discover',
        'allow probe local',
        'allow self-update',
        # 1.0.287: the audit chain of every job (acme's watching checks it, as on a server)
        'audit chain',
    ]


def account():
    """user:group of the account the package runs as."""
    import grp
    import pwd
    try:
        u = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        u = str(os.getuid())
    try:
        g = grp.getgrgid(os.getgid()).gr_name
    except KeyError:
        g = str(os.getgid())
    return '%s:%s' % (u, g)


# ---- small things ------------------------------------------------------------------------------
def _jload(path, default):
    try:
        with open(path) as f:
            v = json.load(f)
        return v if isinstance(v, type(default)) else default
    except (OSError, ValueError):
        return default


def _jsave(path, value, mode=0o600):
    A._write(path, json.dumps(value, indent=1), mode)


def _sys(path):
    return os.path.join(SYS, path.lstrip('/')) if SYS else path


def _text(v, most=200):
    return str(v if v is not None else '')[:most]


def totp(secret_b32, now=None):
    s = re.sub(r'[\s-]', '', str(secret_b32 or '')).upper()
    s += '=' * (-len(s) % 8)
    key = base64.b32decode(s)
    t = int((now if now is not None else time.time()) // 30)
    mac = hmac.new(key, struct.pack('>Q', t), hashlib.sha1).digest()
    o = mac[-1] & 15
    return '%06d' % ((struct.unpack('>I', mac[o:o + 4])[0] & 0x7fffffff) % 1000000)


def service_key(s):
    return (s.get('subscriber'), s.get('service'))


def service_named(s, name):
    n = _text(name).strip().lower()
    return _text(s.get('display_name')).strip().lower() == n or \
        (n in SAME_SERVICE and service_key(s) == SAME_SERVICE[n])


def word_list(v):
    out = []
    for ln in _text(v, 4000).replace(',', '\n').splitlines():
        ln = ln.strip()
        if ln and ln not in out:
            out.append(ln)
    return out


def _multipart(parts):
    boundary = '----acme' + secrets.token_hex(12)
    out = []
    for name, value in parts:
        out.append(('--%s\r\n' % boundary).encode())
        if isinstance(value, tuple):
            fn, data, ctype = value
            out.append(('Content-Disposition: form-data; name="%s"; filename="%s"\r\n'
                        'Content-Type: %s\r\n\r\n' % (name, fn, ctype)).encode())
            out.append(data if isinstance(data, bytes) else str(data).encode())
        else:
            out.append(('Content-Disposition: form-data; name="%s"\r\n\r\n' % name).encode())
            out.append(str(value).encode())
        out.append(b'\r\n')
    out.append(('--%s--\r\n' % boundary).encode())
    return b''.join(out), 'multipart/form-data; boundary=%s' % boundary


# ---- DSM's web API on this NAS ------------------------------------------------------------------
class DsmError(Exception):
    def __init__(self, words, code=None, cut=False):
        Exception.__init__(self, words)
        self.code, self.cut = code, cut


def dsm_file():
    return os.path.join(A.STATE, 'dsm.json')


def dsm_account():
    return _jload(dsm_file(), {})


class Dsm(object):
    """A session with DSM on this NAS (127.0.0.1 - its own certificate is not checked: the
    connection never leaves the NAS)."""

    def __init__(self, acct=None, say=None):
        self.acct = dict(acct if acct is not None else dsm_account())
        self.say = say or (lambda words, level='info': None)
        self.sid = self.token = None
        self.base = None
        self.auth_path, self.auth_version = 'entry.cgi', 6

    def _post(self, path, body, ctype, timeout=60):
        bases = [self.base] if self.base else list(DSM_URLS)
        last = None
        for b in bases:
            req = urllib.request.Request(b + '/webapi/' + path, data=body, method='POST',
                                         headers={'Content-Type': ctype})
            if self.token:
                req.add_header('X-SYNO-TOKEN', self.token)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                    raw = r.read(8 * 1024 * 1024)
                self.base = b
                try:
                    return json.loads(raw.decode('utf-8', 'replace'))
                except ValueError:
                    raise DsmError('DSM answered something that is not its API (%s)' % b)
            except urllib.error.HTTPError as e:
                raise DsmError('DSM answered HTTP %s' % e.code)
            except (urllib.error.URLError, OSError) as e:
                last = e
        raise DsmError('DSM on this NAS cannot be reached (%s)' % _text(
            getattr(last, 'reason', last), 160), cut=True)

    def api(self, params, files=None, what=None, path=None):
        q = dict(params)
        if self.sid:
            q['_sid'] = self.sid
        path = path or 'entry.cgi'
        if files is None:
            body, ctype = urllib.parse.urlencode(q).encode(), 'application/x-www-form-urlencoded'
            d = self._post(path, body, ctype)
        else:
            if self.token:
                q['SynoToken'] = self.token
            body, ctype = _multipart(files)
            d = self._post('%s?%s' % (path, urllib.parse.urlencode(q)), body, ctype)
        if not isinstance(d, dict) or not d.get('success'):
            code = (d.get('error') or {}).get('code') if isinstance(d, dict) else None
            api = params.get('api')
            words = (SIGN_IN_ERRORS.get(code) if api == 'SYNO.API.Auth' else None) or \
                ERRORS.get(code, 'error %s' % code)
            raise DsmError('%s: DSM said %s' % (what or api, words), code)
        return d.get('data') or {}

    def login(self):
        if not self.acct.get('user'):
            raise DsmError('no DSM account is set up - in DSM: main menu → acme agent → DSM '
                           'account (an account in the administrators group)')
        try:
            info = self.api({'api': 'SYNO.API.Info', 'version': 1, 'method': 'query',
                             'query': 'SYNO.API.Auth'}, path='query.cgi').get('SYNO.API.Auth') or {}
            self.auth_path = info.get('path') or 'entry.cgi'
            self.auth_version = max(3, min(int(info.get('maxVersion') or 6), 7))
        except (DsmError, ValueError, TypeError) as e:
            if getattr(e, 'cut', False):
                raise
        q = {'api': 'SYNO.API.Auth', 'version': self.auth_version, 'method': 'login',
             'account': self.acct['user'], 'passwd': self.acct.get('password') or '',
             'session': 'Certificate', 'format': 'sid', 'enable_syno_token': 'yes'}
        secret = (self.acct.get('totp') or '').strip()
        code = (self.acct.get('otp') or '').strip()
        if secret:
            left = 30 - int(time.time()) % 30
            if left < 4:
                time.sleep(left + 1)
            try:
                q['otp_code'] = totp(secret)
            except (ValueError, TypeError):
                raise DsmError('the 2-step verification secret is not base32 text')
        elif self.acct.get('device_id'):
            q.update(device_name=DEVICE, device_id=self.acct['device_id'])
        elif code:
            q.update(otp_code=code, enable_device_token='yes', device_name=DEVICE)
        try:
            d = self.api(q, what='signing in to DSM', path=self.auth_path)
        except DsmError as e:
            if e.code == 403:
                raise DsmError('signing in to DSM: the account has 2-step verification - put its '
                               'secret in the DSM account, or a one-time code once', 403)
            if self.acct.get('device_id') and e.code in (403, 404):
                self.acct.pop('device_id', None)
                self._keep()
            raise
        self.sid, self.token = d.get('sid'), d.get('synotoken')
        if not self.sid:
            raise DsmError('DSM gave no session')
        did = d.get('device_id') or d.get('did')
        if did and not secret and did != self.acct.get('device_id'):
            self.acct['device_id'] = did
            self.acct.pop('otp', None)
            self._keep()
            self.say('DSM gave the agent a device token: later sign-ins need no code', 'ok')
        return self

    def _keep(self):
        try:
            if os.path.exists(dsm_file()):
                _jsave(dsm_file(), self.acct)
        except OSError:
            pass

    def logout(self):
        if self.sid:
            try:
                self.api({'api': 'SYNO.API.Auth', 'version': self.auth_version, 'method': 'logout',
                          'session': 'Certificate'}, path=self.auth_path)
            except DsmError:
                pass
            self.sid = self.token = None

    def __enter__(self):
        return self.login()

    def __exit__(self, *_):
        self.logout()

    def info(self):
        try:
            return self.api({'api': 'SYNO.DSM.Info', 'version': 2, 'method': 'getinfo'})
        except DsmError:
            return {}

    def certs(self):
        return self.api({'api': 'SYNO.Core.Certificate.CRT', 'version': 1, 'method': 'list'},
                        what='listing the certificates').get('certificates') or []

    def certs_after(self, seconds=90):
        """After an import or a change of services DSM restarts its web server: the list asked
        again until it answers (signed in again if the session went with it)."""
        end = time.time() + seconds
        last = None
        while True:
            try:
                return self.certs()
            except DsmError as e:
                last = e
                if not e.cut and e.code not in (106, 107, 119):
                    raise
            if time.time() > end:
                raise DsmError('DSM did not answer after the change: %s' % last)
            time.sleep(float(os.environ.get('ACME_SYNO_WAIT') or 3))
            if last.code in (106, 107, 119):
                self.sid = self.token = None
                try:
                    self.login()
                except DsmError:
                    pass

    def import_cert(self, cert, key, chain, desc, old_id, make_default):
        parts = [('key', ('privkey.pem', key, 'application/x-pem-file')),
                 ('cert', ('cert.pem', cert, 'application/x-pem-file'))]
        if chain.strip():
            parts.append(('inter_cert', ('chain.pem', chain, 'application/x-pem-file')))
        parts += [('id', old_id or ''), ('desc', desc)]
        if make_default:
            parts.append(('as_default', 'true'))
        try:
            r = self.api({'api': 'SYNO.Core.Certificate', 'version': 1, 'method': 'import'},
                         parts, what='importing the certificate')
            return (r or {}).get('id')
        except DsmError as e:
            if not e.cut:
                raise
            self.say('the connection was cut (DSM restarts its web server) - checking')
            return None

    def bind(self, cid, names, certs):
        """The services named given to the certificate cid -> the names that moved."""
        everything = '*' in names
        settings, seen = [], set()
        for c in certs:
            for s in c.get('services') or []:
                hit = [n for n in names if n != '*' and service_named(s, n)]
                if not (everything or hit):
                    continue
                seen.update(hit)
                if c.get('id') == cid:
                    continue
                if s.get('user_setable') is False:
                    self.say('%s: DSM does not let it change - left' % s.get('display_name'),
                             'warn')
                    continue
                settings.append({'service': s, 'old_id': c.get('id'), 'id': cid})
        missing = [n for n in names if n != '*' and n not in seen]
        if missing:
            raise DsmError('no service called %s on this NAS (the names as Control Panel → '
                           'Security → Certificate → Settings shows them)' % ', '.join(missing))
        if not settings:
            return []
        try:
            self.api({'api': 'SYNO.Core.Certificate.Service', 'version': 1, 'method': 'set',
                      'settings': json.dumps(settings, separators=(',', ':'))},
                     what='assigning the services')
        except DsmError as e:
            if not e.cut:
                raise
            self.say('the connection was cut (DSM restarts its web server) - checking')
        now = next((c for c in self.certs_after() if c.get('id') == cid), {})
        have = {service_key(s) for s in now.get('services') or []}
        bad = [_text(x['service'].get('display_name')) for x in settings
               if service_key(x['service']) not in have]
        if bad:
            raise DsmError('the certificate was not given to %s' % ', '.join(bad))
        return [_text(x['service'].get('display_name')) for x in settings]

    def delete(self, ids):
        self.api({'api': 'SYNO.Core.Certificate.CRT', 'version': 1, 'method': 'delete',
                  'ids': json.dumps(list(ids))}, what='removing the older ones')


def _pem_certs(text):
    return re.findall(r'-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----',
                      text or '')


def _when(v):
    """DSM's "Mar 15 10:00:00 2027 GMT" -> epoch, or None."""
    try:
        return calendar.timegm(time.strptime(_text(v).replace(' GMT', '').strip(),
                                             '%b %d %H:%M:%S %Y'))
    except (ValueError, TypeError):
        return None


# ---- the unit `dsm`: what a deployment wrote, imported into DSM ---------------------------------
def _files_of(dep):
    """(cert, key, chain) PEM text of the files this deployment wrote, as their formats say."""
    got = {}
    for f in dep.args.get('files') or []:
        if not isinstance(f, dict) or not f.get('path'):
            continue
        fmt = str(f.get('format') or '')
        p = str(f['path'])
        if not os.path.realpath(p).startswith(os.path.realpath(CERTS) + os.sep):
            continue
        try:
            with open(p) as fh:
                txt = fh.read(4 * 1024 * 1024)
        except OSError:
            continue
        got.setdefault(fmt, txt)
    certs = []
    cert = chain = ''
    for fmt in ('fullchain-pem', 'combined-pem', 'cert-pem'):
        if got.get(fmt):
            certs = _pem_certs(got[fmt])
            if certs:
                cert = certs[0] + '\n'
                chain = '\n'.join(certs[1:]) + ('\n' if certs[1:] else '')
                break
    if got.get('chain-pem') and not chain.strip():
        chain = '\n'.join(_pem_certs(got['chain-pem'])) + '\n'
    key = ''
    for fmt in ('key-pem', 'key-rsa', 'combined-pem'):
        m = re.search(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.+?-----END [A-Z ]*PRIVATE KEY-----',
                      got.get(fmt) or '', re.S)
        if m:
            key = m.group(0) + '\n'
            break
    return cert, key, chain


def _thumb(pem):
    m = re.search(r'-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----', pem or '', re.S)
    if not m:
        return ''
    return hashlib.sha1(base64.b64decode(re.sub(r'\s', '', m.group(1)))).hexdigest()


def dsm_import(dep):
    """(exit code, words) - the deployment's certificate imported into DSM (the unit dsm,
    verb import): what it is called, replaced in place or a new one, the services it is given -
    as the deployment says in its ACME_DSM_* values."""
    env = dep.args.get('env') if isinstance(dep.args.get('env'), dict) else {}
    cert, key, chain = _files_of(dep)
    if not cert or not key:
        return 1, ('the deployment wrote no certificate and key into %s (a PEM certificate or '
                   'full chain and a PEM key there are what DSM imports)' % CERTS)
    mode = str(env.get('ACME_DSM_MODE') or 'keep')
    desc = _text(env.get('ACME_DSM_NAME') or env.get('ACME_NAME') or 'acme', 120).strip()
    names = word_list(env.get('ACME_DSM_SERVICES'))
    make_default = str(env.get('ACME_DSM_DEFAULT') or '') in ('1', 'true', 'yes')
    try:
        keep = int(env.get('ACME_DSM_KEEP') or 2)
    except ValueError:
        keep = 2
    said = []

    def say(words, level='info'):
        dep.step('DSM: %s' % words, level)
    try:
        with Dsm(say=say) as d:
            certs = d.certs()
            if mode == 'new':
                prefix = _text(env.get('ACME_DSM_PREFIX') or desc, 120)
                cur = next((c for c in certs if c.get('desc') == desc), None)
                mine = [c for c in certs if _text(c.get('desc')).startswith(prefix) and
                        c is not cur]
                make_default = make_default or any(c.get('is_default') for c in mine)
                if cur:
                    new, after = cur, certs
                    said.append('"%s" is there already' % desc)
                else:
                    nid = d.import_cert(cert, key, chain, desc, '', make_default)
                    after = d.certs_after()
                    new = next((c for c in after if nid and c.get('id') == nid), None) or \
                        next((c for c in after if c.get('desc') == desc), None)
                    if not new:
                        return 1, 'DSM did not show the certificate "%s" after the import' % desc
                    said.append('imported "%s"%s' % (desc, ' (default)' if make_default else ''))
                for c in mine:
                    for s in c.get('services') or []:
                        if s.get('display_name') and not any(service_named(s, n) for n in names):
                            names.append(s['display_name'])
                moved = d.bind(new.get('id'), names, after) if names else []
                gone = _prune(d, prefix, desc, keep)
                return 0, ', '.join(said + moved + (['removed %d older' % gone] if gone else []))
            old = [c for c in certs if c.get('desc') == desc or c.get('id') == desc]
            old.sort(key=lambda c: not c.get('is_default'))
            old = old[0] if old else None
            make_default = make_default or bool(old and old.get('is_default'))
            nid = d.import_cert(cert, key, chain, desc, old.get('id') if old else '',
                                make_default)
            after = d.certs_after()
            if old:
                new = next((c for c in after if c.get('id') == old.get('id')), None)
            else:
                new = next((c for c in after if nid and c.get('id') == nid), None) or \
                    next((c for c in after if c.get('desc') == desc), None)
            if not new:
                return 1, 'DSM did not show the certificate "%s" after the import' % desc
            if old:
                lost = {service_key(s) for s in old.get('services') or []} - \
                    {service_key(s) for s in new.get('services') or []}
                if lost:
                    say('services the certificate had lost it: %s' % ', '.join(
                        _text(s[1]) for s in sorted(lost, key=str)), 'warn')
            said.append('%s "%s"%s' % ('replaced' if old else 'imported', desc,
                                       ' (default)' if make_default else ''))
            moved = d.bind(new.get('id'), names, after) if names else []
            return 0, ', '.join(said + ['%s uses it' % m for m in moved])
    except DsmError as e:
        return 1, str(e)


def _prune(d, prefix, name, keep):
    if keep < 0:
        return 0
    certs = d.certs_after()
    mine = sorted((c for c in certs if _text(c.get('desc')).startswith(prefix) and
                   c.get('desc') != name), key=lambda c: _text(c.get('desc')), reverse=True)
    drop = []
    for c in mine[keep:]:
        if c.get('services') or c.get('is_default'):
            continue
        drop.append(c.get('id'))
    if drop:
        try:
            d.delete(drop)
        except DsmError:
            return 0
    return len(drop)


def deploy_unit_verb(self, op):
    if op.get('unit') == 'dsm' and op.get('verb') == 'import':
        return dsm_import(self)
    return 1, '%s is no unit of this NAS (the unit here is dsm: allow unit dsm import)' % op.get(
        'unit')


def norm_unit(name):
    n = str(name or '').strip().lower()
    if n.endswith('.service'):
        n = n[:-len('.service')]
    if n in ('dsm', 'synology', 'dsm-certificate', 'dsm-certificates'):
        return 'dsm'
    raise Refused('%r is no unit of this Synology NAS: the unit here is dsm (allow unit dsm '
                  'import - the certificate imported into DSM)' % str(name)[:80])


def op_words(op):
    if 'unit' in op and 'any' not in op:
        return 'dsm %s' % op['verb'] if op['unit'] == 'dsm' else \
            'dsm %s %s' % (op['verb'], op['unit'])
    return ORIG['op_words'](op)


def syno_op(op):
    """`dsm import` (as acme sends what a deployment says) as the unit it means."""
    argv = op.get('argv') if isinstance(op, dict) else None
    if isinstance(argv, list) and [str(x) for x in argv] in (['dsm', 'import'],
                                                              ['synology', 'import']):
        return {'unit': 'dsm', 'verb': 'import'}
    return op


def cmd_check(pol, op, needs):
    return ORIG['cmd_check'](pol, syno_op(op), needs)


def owner_ids(user, group):
    """Only the package's own account can own what it writes (DSM runs it as nothing else)."""
    import pwd
    me = os.getuid()
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        uid = int(user) if str(user).isdigit() else None
    if uid != me:
        raise Refused('on a Synology NAS the agent writes files only as its own account %s, '
                      'not %s' % (account(), user))
    return me, os.getgid()


# ---- both sides started again by the package's one process -------------------------------------
def _runner_pid():
    try:
        with open(os.path.join(A.RUN, 'runner.pid')) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return 0


def restart_later(delay=2.0):
    pid = _runner_pid()
    if not pid:
        return False

    def go():
        time.sleep(delay)
        try:
            os.kill(pid, signal.SIGUSR1)
        except OSError:
            pass
    threading.Thread(target=go, daemon=True).start()
    return True


def restart_services():
    pid = _runner_pid()
    if pid:
        try:
            os.kill(pid, signal.SIGUSR1)
        except OSError:
            pass


# ---- what it tells about its NAS ----------------------------------------------------------------
_FACTS = {}


def dsm_facts():
    """DSM's version and the model, from the files any account reads (kept a minute)."""
    if _FACTS.get('at', 0) > time.time() - 60:
        return dict(_FACTS.get('v') or {})
    v = {}
    try:
        with open(_sys('/etc.defaults/VERSION')) as f:
            kv = dict(re.findall(r'(?m)^(\w+)="?([^"\n]*)"?', f.read()))
        ver = kv.get('productversion') or '.'.join(x for x in (kv.get('majorversion'),
                                                                kv.get('minorversion')) if x)
        if ver:
            v['dsm'] = ver + ('-' + kv['buildnumber'] if kv.get('buildnumber') else '') + \
                (' Update %s' % kv['smallfixnumber'] if kv.get('smallfixnumber') not in
                 (None, '', '0') else '')
    except OSError:
        pass
    for p in ('/proc/sys/kernel/syno_hw_version',):
        try:
            with open(_sys(p)) as f:
                m = f.read(80).strip()
            if m:
                v['model'] = m
        except OSError:
            pass
    if not v.get('model'):
        try:
            with open(_sys('/etc.defaults/synoinfo.conf')) as f:
                m = re.search(r'(?m)^upnpmodelname="?([^"\n]+)', f.read())
            if m:
                v['model'] = m.group(1)
        except OSError:
            pass
    _FACTS.update(at=time.time(), v=v)
    return dict(v)


def os_name():
    f = dsm_facts()
    words = 'Synology DSM %s' % f['dsm'] if f.get('dsm') else 'Synology DSM'
    if f.get('model'):
        words += ' (%s)' % f['model']
    return words[:80]


def system_facts(pol=None):
    # 1.0.281: the collector wrapped (system_info gives (facts, hash) - wrapping it changed
    # nothing before)
    out = ORIG['system_facts'](pol)
    try:
        out = dict(out)
        f = dsm_facts()
        out['platform'] = 'synology'
        out['os'] = os_name()
        if f.get('dsm'):
            out['dsm'] = f['dsm']
        if f.get('model'):
            out['model'] = f['model']
        out['account'] = account()
    except Exception:                                   # noqa: BLE001
        pass
    return out


# ---- the discovery ------------------------------------------------------------------------------
def discover_kinds():
    return DISCOVER_SYNO


def discover_syno(pol, kinds):
    D = A._Disc(pol)
    for k in kinds:
        if D.late():
            D.skipped.append({'kind': k, 'why': 'the discovery took too long'})
            continue
        try:
            {'dsm': _d_dsm, 'files': A.DISCOVER_LINUX_FN['files']}[k](D)
        except Exception as e:                          # noqa: BLE001
            D.skipped.append({'kind': k, 'why': 'it could not be read: %s' % A._dtext(e, 200)})
    certs = sorted(D.certs.values(), key=lambda c: (c.get('not_after') or 0))
    return {'found': D.found, 'certs': certs, 'skipped': D.skipped,
            'suite': {'name': 'Synology DSM', 'version': dsm_facts().get('dsm') or ''}}


def _d_dsm(D):
    if not dsm_account().get('user'):
        D.skipped.append({'kind': 'dsm', 'why': 'no DSM account is set up in the agent\'s window '
                                                'in DSM - its certificates cannot be read'})
        return
    with Dsm() as d:
        certs = d.certs()
    for c in certs:
        subj = c.get('subject') or {}
        iss = c.get('issuer') or {}
        names = [subj.get('common_name')] + [n for n in subj.get('sub_alt_name') or []
                                             if n != subj.get('common_name')]
        svc = [_text(s.get('display_name'), 80) for s in c.get('services') or []
               if s.get('display_name')]
        desc = _text(c.get('desc'), 120) or _text(c.get('id'), 60)
        D.add('dsm', 'DSM certificate "%s"' % desc, [n for n in names if n], [],
              svc or ['no service'],
              {'unit': 'dsm', 'reload': 'dsm import', 'account': account(),
               'dsm_desc': desc, 'dsm_id': _text(c.get('id'), 60),
               'dsm_services': svc, 'dsm_default': bool(c.get('is_default')),
               'cert': {'subject': 'CN=%s' % _text(subj.get('common_name'), 253),
                        'issuer': 'CN=%s' % _text(iss.get('common_name'), 253),
                        'not_after': _when(c.get('valid_till')),
                        'sans': [n for n in subj.get('sub_alt_name') or []][:40],
                        'thumbprint': ''}})


# ---- the window in DSM (a CGI the web server runs as the package's account) ---------------------
CMD_PREFIX = re.compile(r'^(sudo\s+)?(acme-agent|/usr/local/s?bin/acme-agent)\s+')
CMD_VERBS = ('allow', 'deny', 'limit', 'require', 'audit')
HEREDOC = re.compile(r'''^(?:sudo\s+)?(?:acme-agent|/usr/local/s?bin/acme-agent)\s+policy\s+'''
                     r'''apply\s+-\s*<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1\s*$''')


def _blocks(text):
    lines = str(text or '').replace('\r', '').split('\n')
    i = 0
    while i < len(lines):
        m = HEREDOC.match(lines[i].strip())
        if m:
            end, body = m.group(2), []
            i += 1
            while i < len(lines) and lines[i].strip() != end:
                body.append(lines[i])
                i += 1
            yield 'apply', '\n'.join(body).strip('\n') + '\n'
            i += 1
            continue
        yield 'line', lines[i]
        i += 1


def _agent(argv, stdin=None, timeout=60):
    p = subprocess.run([sys.executable, '-I', os.path.join(A.lib_dir(), 'acme_agent.py')] + argv,
                       capture_output=True, timeout=timeout,
                       input=stdin.encode() if stdin is not None else None)
    return p.returncode, (p.stdout + p.stderr).decode('utf-8', 'replace').strip()


def run_commands(text):
    """The commands pasted in the window (acme-agent allow / deny / limit / require / audit
    on|off|verify, a policy apply block as acme gives it), each run as on a console."""
    import shlex
    out = []
    items = [(k, x if k == 'apply' else x.strip()) for k, x in _blocks(text)]
    items = [(k, x) for k, x in items if k == 'apply' or (x and not x.startswith('#'))]
    if len(items) > CMD_MOST:
        raise Refused('at most %d commands at once' % CMD_MOST)
    for kind, ln in items:
        if kind == 'apply':
            got = A.policy_check(ln, machine=True)
            if got['errors']:
                out.append({'line': 'acme-agent policy apply', 'ok': False, 'said': '; '.join(
                    'line %s: %s' % (e['line'], e['words']) for e in got['errors'])[:600]})
                continue
            rc, said = _agent(['policy', 'apply', '-'], ln)
            out.append({'line': 'acme-agent policy apply', 'ok': rc == 0, 'said': said[-600:]})
            continue
        try:
            argv = shlex.split(CMD_PREFIX.sub('', ln))
        except ValueError:
            out.append({'line': ln, 'ok': False, 'said': 'it cannot be read as a command'})
            continue
        if argv == ['audit', 'chain']:
            argv = ['audit', 'on']          # 1.0.288: the policy's own line, pasted as a command
        if not argv or argv[0] not in CMD_VERBS or (
                argv[0] == 'audit' and argv[1:] not in (['on'], ['off'], ['verify'])):
            out.append({'line': ln, 'ok': False,
                        'said': 'not one the window runs: allow, deny, limit, require, '
                                'audit on|off|verify'})
            continue
        try:
            rc, said = _agent(argv)
            out.append({'line': ln, 'ok': rc == 0, 'said': said[-600:]})
        except subprocess.TimeoutExpired:
            out.append({'line': ln, 'ok': False, 'said': 'it took longer than a minute'})
    return out


def _policy_said(got):
    return {'errors': got.get('errors') or [], 'warnings': got.get('warnings') or [],
            'entries': len(A.policy_lines(got['pol'])) if got.get('pol') else 0}


def package_version():
    """The version DSM has of the installed package (its INFO) - 1.0.288. acme's update
    replaces the agent's program, not the package: DSM keeps the package's version, name, icon
    and window until the package is updated in Package Center."""
    for p in (os.path.join(os.path.dirname(os.path.normpath(VAR)), 'INFO'),):
        try:
            with open(p) as f:
                for ln in f:
                    m = re.match(r'^version="?([^"\s]+)"?', ln.strip())
                    if m:
                        return m.group(1)
        except OSError:
            pass
    return ''


def refresh_catalogue(force=False):
    """1.0.299: after acme updated this agent, Package Center asked to read its catalogues
    again (as its own refresh button does: SYNO.Core.Package.Server list, blforcereload) - it
    then offers the package of the new version at once, not the one of its older catalogue.
    Once a version, only when the package in DSM is older than the agent; never an error (no
    DSM account, DSM busy: Package Center reads its catalogues itself later).
    -> words of what was done, or '' """
    pv = package_version()
    if not pv or pv.split('-')[0] == A.VERSION:
        return ''
    mark = os.path.join(VAR, 'catalogue-refreshed')
    try:
        with open(mark) as f:
            if f.read().strip() == A.VERSION and not force:
                return ''
    except OSError:
        pass
    if not dsm_account().get('user'):
        return ''
    try:
        with Dsm() as d:
            last = None
            for v in (2, 1):
                try:
                    d.api({'api': 'SYNO.Core.Package.Server', 'version': v, 'method': 'list',
                           'blforcereload': 'true', 'blloadothers': 'true'},
                          what='refreshing Package Center\'s catalogues')
                    last = None
                    break
                except DsmError as e:
                    last = e
            if last is not None:
                raise last
    except DsmError as e:
        return 'Package Center\'s catalogues not refreshed: %s' % e
    try:
        with open(mark, 'w') as f:
            f.write(A.VERSION)
    except OSError:
        pass
    return ('Package Center read its catalogues again: it offers the package %s (DSM has %s)'
            % (A.VERSION, pv))


def _refresh_later(delay=60.0):
    """In the background, once DSM and acme's catalogue answer after a start."""
    def go():
        time.sleep(delay)
        try:
            words = refresh_catalogue()
        except Exception as e:                          # noqa: BLE001
            words = 'Package Center\'s catalogues not refreshed: %s' % _text(e, 160)
        if words:
            print('acme-agent: %s' % words, flush=True)
    t = threading.Thread(target=go, name='catalogue', daemon=True)
    t.start()
    return t


def panel_status():
    acct = dsm_account()
    out = {'agent': A.status_facts(), 'policy': A._read(A.POLICY, '') or '',
           'recommended': '\n'.join(recommended()), 'dsm': dsm_facts(), 'version': A.VERSION,
           'package': package_version(),
           'account': account(), 'folder': CERTS,
           'dsm_account': {'user': acct.get('user') or '', 'totp': bool(acct.get('totp')),
                           'device': bool(acct.get('device_id')),
                           'password': bool(acct.get('password'))}}
    return out


def dsm_certs():
    """DSM's certificates as the window shows them (the account set up), or the reason not."""
    if not dsm_account().get('user'):
        return {'ok': False, 'error': 'no DSM account is set up yet'}
    try:
        with Dsm() as d:
            info = d.info()
            got = d.certs()
    except DsmError as e:
        return {'ok': False, 'error': str(e)}
    out = []
    for c in got:
        subj = c.get('subject') or {}
        out.append({'desc': _text(c.get('desc'), 120), 'id': _text(c.get('id'), 60),
                    'cn': _text(subj.get('common_name'), 253),
                    'sans': [_text(x, 253) for x in subj.get('sub_alt_name') or []][:20],
                    'issuer': _text((c.get('issuer') or {}).get('common_name'), 253),
                    'until': _when(c.get('valid_till')), 'default': bool(c.get('is_default')),
                    'broken': bool(c.get('is_broken')),
                    'services': [_text(s.get('display_name'), 80) for s in c.get('services')
                                 or [] if s.get('display_name')]})
    return {'ok': True, 'certs': out, 'model': _text(info.get('model'), 60),
            'version': _text(info.get('version_string') or info.get('version'), 60)}


def save_account(body):
    old = dsm_account()
    user = _text(body.get('user'), 128).strip()
    if not user:
        if body.get('remove'):
            try:
                os.unlink(dsm_file())
            except FileNotFoundError:
                pass
            return {'ok': True, 'said': 'the DSM account is removed'}
        raise Refused('the account\'s name is needed')
    acct = {'user': user}
    pw = body.get('password')
    acct['password'] = _text(pw, 512) if pw else (old.get('password') if old.get('user') == user
                                                  else '')
    if not acct['password']:
        raise Refused('its password is needed')
    sec = _text(body.get('totp'), 128).strip()
    if sec:
        try:
            totp(sec)
        except (ValueError, TypeError):
            raise Refused('the 2-step verification secret is not base32 text')
        acct['totp'] = sec
    elif not body.get('totp_clear') and old.get('user') == user and old.get('totp'):
        acct['totp'] = old['totp']
    if old.get('user') == user and old.get('device_id') and not acct.get('totp'):
        acct['device_id'] = old['device_id']
    code = _text(body.get('otp'), 12).strip()
    if code:
        acct['otp'] = code
        acct.pop('device_id', None)
    said = []
    d = Dsm(acct, say=lambda w, level='info': said.append(w))
    try:
        d.login()
        n = len(d.certs())
    except DsmError as e:
        return {'ok': False, 'error': str(e)}
    finally:
        d.logout()
    acct = d.acct
    acct.pop('otp', None)
    _jsave(dsm_file(), acct)
    return {'ok': True, 'said': 'signed in as %s - %d certificates on this NAS%s' % (
        user, n, ('; ' + '; '.join(said)) if said else '')}


def panel_api(method, action, body):
    if method == 'GET' and action == 'state':
        return 200, panel_status()
    if method == 'GET' and action == 'certs':
        return 200, dsm_certs()
    if method != 'POST':
        return 404, {'error': 'not here'}
    if action == 'policy-check':
        return 200, _policy_said(A.policy_check(str(body.get('text') or ''), machine=True))
    if action == 'commands':
        try:
            got = run_commands(body.get('text'))
        except Refused as e:
            return 400, {'error': str(e)}
        return 200, {'results': got, 'ok': all(r['ok'] for r in got)}
    if action == 'policy-apply':
        text = str(body.get('text') or '')
        got = A.policy_check(text, machine=True)
        if got['errors']:
            return 200, dict(_policy_said(got), written=False)
        rc, said = _agent(['policy', 'apply', '-'], text)
        return 200, dict(_policy_said(got), written=rc == 0, said=said[-1500:])
    if action == 'join':
        code = str(body.get('code') or '').strip()
        if not code or len(code) > 8000 or not re.fullmatch(r'[A-Za-z0-9._~=+/-]+', code):
            return 400, {'error': 'that is not a join code of acme'}
        rc, said = _agent(['join', code, '--no-wait'], timeout=120)
        m = re.search(r'\n\s{4}(\S[^\n]+)\n', '\n' + said + '\n')
        if rc == 0:
            restart_later()
        return (200 if rc == 0 else 400), {'ok': rc == 0, 'said': said[-2000:],
                                           'fingerprint': m.group(1).strip() if m and rc == 0
                                           else ''}
    if action == 'forget':
        rc, said = _agent(['forget'])
        restart_later()
        return 200, {'ok': rc == 0, 'said': said[-1000:]}
    if action == 'account':
        try:
            return 200, save_account(body)
        except Refused as e:
            return 400, {'error': str(e)}
    if action == 'restart':
        return 200, {'ok': restart_later(0.5)}
    return 404, {'error': 'not here'}


def _admins():
    if os.environ.get('ACME_SYNO_ADMINS') is not None:
        return [x for x in os.environ['ACME_SYNO_ADMINS'].split(',') if x]
    import grp
    try:
        return list(grp.getgrnam('administrators').gr_mem)
    except KeyError:
        return []


def _in_admins(user):
    if user in _admins():
        return True
    if os.environ.get('ACME_SYNO_ADMINS') is not None:
        return False
    # 1.0.282: a member DSM keeps elsewhere (a domain/LDAP administrator, /etc/group not
    # listing it): the groups the system says
    try:
        p = subprocess.run(['id', '-Gn', user], capture_output=True, timeout=10)
        return 'administrators' in p.stdout.decode('utf-8', 'replace').split()
    except (OSError, subprocess.TimeoutExpired):
        return False


WHY = ''


def signed_in_admin():
    """The DSM user of this request (DSM's own authenticate.cgi says it from the request's
    cookie and SynoToken) - only one in the administrators group; else None (WHY says why)."""
    global WHY
    WHY = ''
    q = urllib.parse.parse_qs(os.environ.get('QUERY_STRING') or '')
    if not (q.get('SynoToken') or [''])[0] and not os.environ.get('HTTP_X_SYNO_TOKEN'):
        WHY = 'no SynoToken came with the request'
    try:
        p = subprocess.run([AUTH_CGI], capture_output=True, timeout=15, env=dict(os.environ))
    except (OSError, subprocess.TimeoutExpired) as e:
        WHY = 'DSM\'s authenticate.cgi did not run: %s' % _text(e, 120)
        return None
    user = p.stdout.decode('utf-8', 'replace').strip().splitlines()
    user = user[-1].strip() if user else ''
    if p.returncode != 0 or not re.fullmatch(r'[A-Za-z0-9._@\\-]{1,128}', user or ''):
        WHY = WHY or 'DSM did not say who is signed in'
        return None
    if not _in_admins(user):
        WHY = '%s is not in the group administrators' % user
        return None
    return user


def _cgi_out(status, ctype, body, extra=()):
    if isinstance(body, str):
        body = body.encode('utf-8')
    head = 'Status: %s\r\nContent-Type: %s\r\nCache-Control: no-store\r\n' \
        'X-Content-Type-Options: nosniff\r\nX-Frame-Options: SAMEORIGIN\r\n' % (status, ctype)
    head += ''.join('%s: %s\r\n' % kv for kv in extra)
    sys.stdout.buffer.write(head.encode() + b'\r\n' + body)
    sys.stdout.buffer.flush()


def cgi_main():
    """One request of the window: the page (GET), its state or what it is asked (JSON)."""
    method = os.environ.get('REQUEST_METHOD') or 'GET'
    q = urllib.parse.parse_qs(os.environ.get('QUERY_STRING') or '')
    action = (q.get('a') or [''])[0]
    if not action:
        # the page itself holds nothing of the NAS's (everything comes by its requests below,
        # each checked) - DSM opens the window without its SynoToken in the address
        here = os.path.dirname(os.path.realpath(__file__))
        with open(os.path.join(here, 'acme_agent_syno_panel.html'), 'rb') as f:
            page = f.read()
        _cgi_out('200 OK', 'text/html; charset=utf-8', page)
        return 0
    user = signed_in_admin()
    if not user:
        _cgi_out('403 Forbidden', 'application/json', json.dumps(
            {'error': 'only an administrator signed in to DSM', 'why': WHY}))
        return 0
    body = {}
    if method == 'POST':
        # a request of the window's own page only: JSON with its header (another site's form
        # can send neither)
        if (os.environ.get('HTTP_X_ACME') or '') != '1' or \
                not (os.environ.get('CONTENT_TYPE') or '').startswith('application/json'):
            _cgi_out('400 Bad Request', 'application/json', json.dumps({'error': 'not a request '
                                                                        'of the window'}))
            return 0
        try:
            n = min(int(os.environ.get('CONTENT_LENGTH') or 0), 256 * 1024)
            body = json.loads(sys.stdin.buffer.read(n).decode('utf-8') or '{}')
        except (ValueError, OSError):
            body = {}
        if not isinstance(body, dict):
            body = {}
    try:
        st, out = panel_api(method, action, body)
    except Exception as e:                              # noqa: BLE001
        st, out = 500, {'error': _text(e, 400)}
    if method == 'POST':
        A.audit(op='window', ok=st == 200, said='%s by %s in DSM' % (action, user))
    _cgi_out({200: '200 OK', 400: '400 Bad Request', 404: '404 Not Found'}.get(st, '500 Error'),
             'application/json; charset=utf-8', json.dumps(out))
    return 0


# ---- the package's one process ------------------------------------------------------------------
def _lib_ready():
    """The program in VAR/lib (an update from acme, kept across the package's restarts - the
    package's own folder is DSM's): the package's copied there when it is newer (a newer .spk
    installed in Package Center); -> the folder to run from."""
    img = os.path.dirname(os.path.realpath(__file__))
    lib = os.path.join(VAR, 'lib')
    if os.path.realpath(img) == os.path.realpath(lib):
        return lib

    def ver(d):
        try:
            with open(os.path.join(d, 'release')) as f:
                return A.vtuple(f.read().strip())
        except OSError:
            return ()
    if ver(lib) < ver(img) or not os.path.isfile(os.path.join(lib, 'acme_agent.py')):
        import shutil
        tmp = lib + '.new'
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.copytree(img, tmp, ignore=shutil.ignore_patterns('__pycache__'))
        shutil.rmtree(lib + '.old', ignore_errors=True)
        if os.path.isdir(lib):
            os.replace(lib, lib + '.old')
        os.replace(tmp, lib)
        shutil.rmtree(lib + '.old', ignore_errors=True)
    return lib


def _lib_version(lib):
    try:
        with open(os.path.join(lib, 'release')) as f:
            return f.read().strip()[:20]
    except OSError:
        return ''


def run_main():
    """`acme-agent syno run`: both sides kept running (as the package's account)."""
    os.makedirs(VAR, exist_ok=True)
    lib = _lib_ready()
    here = os.path.dirname(os.path.realpath(__file__))
    if os.path.realpath(here) != os.path.realpath(lib) and not os.environ.get('ACME_SYNO_NO_LIB'):
        os.execv(sys.executable, [sys.executable, '-I', os.path.join(lib, 'acme_agent.py'),
                                  'syno', 'run'])
    A.cmd_init()
    os.makedirs(CERTS, exist_ok=True)
    os.chmod(CERTS, 0o700)
    os.makedirs(A.RUN, exist_ok=True)
    with open(os.path.join(A.RUN, 'runner.pid'), 'w') as f:
        f.write(str(os.getpid()))
    prog = [sys.executable, '-I', os.path.join(A.lib_dir(), 'acme_agent.py')]
    procs = {}
    flags = {'restart': False, 'stop': False}

    def start(name):
        procs[name] = subprocess.Popen(prog + [name], env=dict(os.environ))
        if name == 'root':
            time.sleep(1.0)

    def on_usr1(_s, _f):
        flags['restart'] = True

    def on_term(_s, _f):
        flags['stop'] = True
    signal.signal(signal.SIGUSR1, on_usr1)
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    for n in ('root', 'serve'):
        start(n)
    print('acme-agent %s: running on Synology DSM as %s (both sides)' % (A.VERSION, account()),
          flush=True)
    if not os.environ.get('ACME_SYNO_NO_REFRESH'):
        _refresh_later()
    last = {}
    while not flags['stop']:
        time.sleep(1)
        if flags['restart']:
            flags['restart'] = False
            print('acme-agent: both sides started again', flush=True)
            for n in ('serve', 'root'):
                p = procs.get(n)
                if p and p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(15)
                    except subprocess.TimeoutExpired:
                        p.kill()
            # 1.0.281: an update from acme (op update wrote VAR/lib): this process starts again
            # in the new version too - not only both sides
            if _lib_version(lib) not in ('', A.VERSION) and \
                    not os.environ.get('ACME_SYNO_NO_LIB'):
                print('acme-agent: %s installed - starting again in it' % _lib_version(lib),
                      flush=True)
                os.execv(sys.executable, [sys.executable, '-I',
                                          os.path.join(lib, 'acme_agent.py'), 'syno', 'run'])
            for n in ('root', 'serve'):
                start(n)
            continue
        for n, p in list(procs.items()):
            if p.poll() is not None:
                if time.time() - last.get(n, 0) < 10:
                    time.sleep(3)
                last[n] = time.time()
                start(n)
    for p in procs.values():
        if p.poll() is None:
            p.terminate()
    for p in procs.values():
        try:
            p.wait(15)
        except subprocess.TimeoutExpired:
            p.kill()
    return 0


def syno_main(argv):
    sub = (argv or [''])[0]
    if sub == 'run':
        return run_main()
    if sub == 'cgi':
        return cgi_main()
    if sub == 'certs':
        print(json.dumps(dsm_certs(), indent=1))
        return 0
    if sub == 'facts':
        print(json.dumps(dict(dsm_facts(), account=account(), folder=CERTS), indent=1))
        return 0
    raise SystemExit('acme-agent syno run | cgi | certs | facts')


# ---- the hook -----------------------------------------------------------------------------------
REPLACED = ('norm_unit', 'op_words', 'restart_later', 'restart_services', 'discover_kinds',
            '_os_name', 'system_facts', 'cmd_check', 'owner_ids')


def install(g):
    global A, Refused
    A = _View(g)
    Refused = g['Refused']
    for name in REPLACED:
        if name in g and name not in ORIG:
            ORIG[name] = g[name]
    ORIG['main'] = g['main']
    g['DISCOVER_SPEC'] = dict(g['DISCOVER_SPEC'], **SPEC_SYNO)
    here = globals()
    g.update(PLATFORM='synology', SOLO=True, VERBS=SYNO_VERBS, USER=account().split(':')[0],
             norm_unit=here['norm_unit'], op_words=here['op_words'],
             restart_later=here['restart_later'], restart_services=here['restart_services'],
             discover_kinds=here['discover_kinds'], discover_linux=discover_syno,
             _os_name=os_name, system_facts=system_facts, cmd_check=here['cmd_check'],
             owner_ids=here['owner_ids'], SYNO=sys.modules.get(__name__))
    g['Deploy'].unit_verb = deploy_unit_verb

    def main(argv):
        if argv[:1] == ['syno']:
            return syno_main(argv[1:])
        return ORIG['main'](argv)
    g['main'] = main
    return g


class _View(object):
    """acme_agent.py's globals read at the time of use."""
    def __init__(self, g):
        object.__setattr__(self, '_g', g)

    def __getattr__(self, name):
        try:
            return self._g[name]
        except KeyError:
            raise AttributeError(name)
