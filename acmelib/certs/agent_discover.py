# -*- coding: utf-8 -*-
"""
Discovery through a target's agent (1.0.125, docs/target-agent.md "Discovery"): what services of
the server use certificates, where their files are, which certificate each serves now - read by
the agent (op `discover`), only where its policy says `allow discover` (every kind) or
`allow discover KIND,KIND`. Read-only on the server, bounded, never a secret: of a certificate
found only its subject, names, issuer, the end, thumbprint and serial; of a key file only that it
is there, its owner and mode.

acme makes of it what its pages offer (agents.js "Found on this server", the policy designer's
"From discovery"): for each service found the deployment that would put a certificate of acme
there (the deployment dialog prefilled: the preset, the files with their paths, owners and modes,
the reload; on Windows the machine store, the IIS bindings, the listener, the role), the lines of
the policy that deployment needs, a test of what it serves - and which of the certificates found
acme manages.

The functions others call (the API, the command line, the console, the teams portal):

    run(store, row, kinds=None, by='')  a signed `discover` job to the agent of target `row`;
                                        its answer kept (meta agents:discover:<target id>) ->
                                        view
    cached(store, row)                  the last answer kept, as a view (None: never asked)
    view(store, row, got)               an answer (or a kept one) as the pages take it: each
                                        service with `prefill`, `items`, `watch`, `managed`
    allowed_kinds(policy, platform)     the kinds the agent's policy (as it last said it)
                                        allows; [] - none
    allow_line(kinds)                   the policy line that allows those kinds
    prefill(finding, platform)          the options of a deployment of that service
    items(finding, platform)            what that deployment needs of the policy (the builder's
                                        items, each with its line)
    forget(store, row)                  the kept answer taken away (the target deleted)

A team's portal (docs/teams.md) calls run() / cached() for a target of the team and keeps of the
view only the kinds its caps allow (`kinds=`).
"""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import ssl
import time

from acmelib.plugins.base import PluginError

KINDS_LINUX = ('nginx', 'apache', 'haproxy', 'postfix', 'dovecot', 'exim', 'tomcat', 'proxmox',
               'pbs', 'openldap', 'grafana', 'cockpit', 'webmin', 'vsftpd', 'pureftpd', 'mariadb', 'pihole', 'freeradius',
               'files')
# 1.0.222: the app acme agent in Home Assistant
KINDS_HA = ('homeassistant', 'nginxproxy', 'files')
# 1.0.281: the package acme agent on a Synology NAS - DSM's certificates
KINDS_SYNO = ('dsm', 'files')
KINDS_WINDOWS = ('store', 'iis', 'rdp', 'sql', 'exchange', 'adfs', 'wap', 'winrm', 'ldaps',
                 'sstp', 'ftp', 'ccs', 'rdgw', 'rds', 'sharepoint', 'wac', 'lync', 'ocsp', 'ndes')
KIND_TITLES = {
    'nginx': 'nginx', 'apache': 'Apache httpd', 'haproxy': 'HAProxy', 'postfix': 'Postfix',
    'dovecot': 'Dovecot', 'exim': 'Exim', 'tomcat': 'Tomcat', 'proxmox': 'Proxmox VE',
    'pbs': 'Proxmox Backup Server', 'openldap': 'OpenLDAP', 'grafana': 'Grafana',
    'cockpit': 'Cockpit', 'webmin': 'Webmin', 'vsftpd': 'vsftpd', 'pureftpd': 'Pure-FTPd', 'pihole': 'Pi-hole (FTL)', 'freeradius': 'FreeRADIUS',
    'mariadb': 'MySQL / MariaDB',
    'homeassistant': 'Home Assistant', 'nginxproxy': 'NGINX Home Assistant SSL proxy',
    'dsm': 'Synology DSM',
    'files': 'Certificate files', 'store': 'Machine store', 'iis': 'IIS sites',
    'rdp': 'Remote Desktop', 'sql': 'SQL Server', 'exchange': 'Exchange', 'adfs': 'AD FS',
    'wap': 'Web Application Proxy', 'winrm': 'WinRM HTTPS', 'ldaps': 'LDAPS', 'sstp': 'SSTP VPN',
    'ftp': 'IIS FTP', 'ccs': 'IIS Central Certificate Store', 'rdgw': 'RD Gateway',
    'rds': 'Remote Desktop Services', 'sharepoint': 'SharePoint', 'wac': 'Windows Admin Center',
    'lync': 'Skype for Business', 'ocsp': 'Online Responder (OCSP)', 'ndes': 'NDES (SCEP)'}
ROLES_WIN = ('sql', 'exchange', 'adfs', 'wap', 'winrm', 'ldaps', 'sstp', 'ftp', 'ccs', 'rdgw',
             'rds', 'sharepoint', 'wac', 'lync', 'ocsp', 'ndes')
FORMATS = ('cert-pem', 'fullchain-pem', 'chain-pem', 'key-pem', 'combined-pem', 'jks', 'pfx')
ROLES = ('cert', 'key', 'chain', 'combined', 'keystore')
# the test of what a service serves (the check modules, family 'check'): kind -> (check, port)
WATCH = {'postfix': ('smtp', 25), 'exim': ('smtp', 25), 'mariadb': ('mysql', 3306),
         'homeassistant': ('https', 443), 'nginxproxy': ('https', 443),
         'vsftpd': ('ftp', 21), 'pureftpd': ('ftp', 21), 'pihole': ('https', 443), 'ftp': ('ftp', 21), 'rdp': ('rdp', 3389), 'sql': ('mssql', 1433),
         # 1.0.175: each kind found its own test and port - Dovecot IMAP over TLS, OpenLDAP and
         # LDAPS their LDAP, the web consoles their own ports, Skype for Business SIP over TLS,
         # the Online Responder and NDES over HTTP (OCSP, SCEP)
         'dovecot': ('imaps', 993), 'openldap': ('ldap', 389), 'ldaps': ('ldaps', 636),
         'winrm': ('tls', 5986), 'proxmox': ('tls', 8006), 'pbs': ('tls', 8007),
         'cockpit': ('tls', 9090), 'webmin': ('tls', 10000), 'grafana': ('tls', 3000),
         'tomcat': ('tls', 8443), 'lync': ('sips', 5061), 'ocsp': ('ocsp', 80),
         'ndes': ('scep', 80)}
# the port found is the one tested for these (an instance, a listener of its own); the others
# speak their protocol on its own port
WATCH_PORT_FOUND = ('sql', 'winrm', 'ldaps', 'mariadb', 'rdp', 'proxmox', 'pbs', 'cockpit',
                    'webmin', 'grafana', 'tomcat', 'wac', 'postfix')
# the path a test of these asks (the Windows defaults)
WATCH_PATH = {'ocsp': '/ocsp', 'ndes': '/certsrv/mscep/mscep.dll/pkiclient.exe'}
KEPT_MOST = 1024 * 1024
TIMEOUT = 180


def M_DISC(tid):
    return 'agents:discover:%d' % int(tid)


def _G():
    from acmelib.certs import agents
    return agents


def _txt(v, most=300):
    return re.sub(r'[\x00-\x08\x0b-\x1f\x7f\x80-\x9f]', '', str(v if v is not None else ''))[:most]


def _num(v, lo=0, hi=2 ** 40):
    try:
        f = float(v)
    except (TypeError, ValueError, OverflowError):
        return None
    return f if f == f and lo <= f <= hi else None


def known_kinds(platform):
    if platform == 'homeassistant':
        return KINDS_HA
    if platform == 'synology':
        return KINDS_SYNO
    return KINDS_WINDOWS if platform == 'windows' else KINDS_LINUX


def allowed_kinds(policy, platform):
    """The kinds the policy (as the agent last said it) lets acme discover - [] none."""
    have = (policy or {}).get('discover') or []
    k = known_kinds(platform)
    return list(k) if '*' in have else [x for x in k if x in have]


def allow_line(kinds=None):
    """`acme-agent allow discover[ KIND,KIND]` - the line the agent takes (its own order)."""
    kinds = [k for k in (kinds or []) if k != '*']
    return 'acme-agent allow discover' + (' %s' % ','.join(kinds) if kinds else '')


# ---- the agent's answer, its shape checked -------------------------------------------------
def _clean_cert(c):
    if not isinstance(c, dict):
        return None
    t = re.sub(r'[^0-9A-Fa-f]', '', str(c.get('thumbprint') or '')).upper()
    out = {'thumbprint': t if len(t) == 40 else '', 'subject': _txt(c.get('subject')),
           'issuer': _txt(c.get('issuer')), 'cn': _txt(c.get('cn'), 253),
           'serial': re.sub(r'[^0-9A-Fa-f]', '', str(c.get('serial') or '')).upper()[:80],
           'not_after': _num(c.get('not_after')),
           'sans': [_txt(x, 253) for x in (c.get('sans') or [])[:40] if isinstance(x, str)]
           if isinstance(c.get('sans'), list) else []}
    for k in ('has_key', 'acme', 'missing', 'ca'):
        if c.get(k):
            out[k] = True
    if c.get('friendly'):
        out['friendly'] = _txt(c.get('friendly'), 120)
    if isinstance(c.get('where'), list):
        out['where'] = [_txt(x, 300) for x in c['where'][:12] if isinstance(x, str)]
    if not out['thumbprint'] and not out['subject']:
        return None
    return out


def _is_ca(c):
    # a root as an older agent says it: its own issuer, no name of a server in it
    return bool(c) and not c.get('sans') and (bool(c.get('ca')) or (bool(c.get('subject')) and
                                              c.get('subject') == c.get('issuer')))


def _words(v, most=40, n=253):
    return [_txt(x, n) for x in v[:most] if isinstance(x, (str, int))] \
        if isinstance(v, list) else []


def clean(d):
    """What an agent says of its discovery (op discover) - every value of its shape, cut to size;
    a text that holds a private key is never kept (no agent of acme sends one)."""
    if not isinstance(d, dict):
        return {}
    kinds = set(KINDS_LINUX) | set(KINDS_WINDOWS) | set(KINDS_HA) | set(KINDS_SYNO)
    out = {'platform': d.get('platform') if d.get('platform') in ('windows', 'synology')
           else 'linux',
           'kinds': [k for k in _words(d.get('kinds')) if k in kinds],
           'at': _num(d.get('at')), 'ms': _num(d.get('ms'), 0, 86400000),
           'found': [], 'certs': [], 'skipped': [], 'truncated': bool(d.get('truncated'))}
    for f in (d.get('found') or [])[:200] if isinstance(d.get('found'), list) else []:
        if not isinstance(f, dict) or f.get('kind') not in kinds:
            continue
        one = {'kind': f['kind'], 'title': _txt(f.get('title'), 120),
               'preset': _txt(f.get('preset'), 40), 'config': _txt(f.get('config'), 1024),
               'unit': _txt(f.get('unit'), 128), 'names': _words(f.get('names')),
               'listen': _words(f.get('listen'), 20, 80), 'cert': _clean_cert(f.get('cert')),
               'port': int(_num(f.get('port'), 0, 65535) or 0), 'files': []}
        for k, n in (('reload', 600), ('test', 600), ('note', 400), ('section', 120),
                     ('site', 256), ('state', 20), ('detail', 200), ('ccs_path', 260), ('ha_mode', 10),
                     ('dir', 1024)):
            if f.get(k):
                one[k] = _txt(f[k], n)
        for x in (f.get('files') or [])[:12] if isinstance(f.get('files'), list) else []:
            if not isinstance(x, dict) or x.get('role') not in ROLES or \
                    x.get('format') not in FORMATS:
                continue
            fx = {'role': x['role'], 'format': x['format'], 'path': _txt(x.get('path'), 1024),
                  'there': bool(x.get('there'))}
            if x.get('dynamic'):
                fx['dynamic'] = True
            if re.fullmatch(r'0[0-7]{3}', str(x.get('mode') or '')):
                fx['mode'] = x['mode']
            for k in ('owner', 'group'):
                if x.get(k):
                    fx[k] = _txt(x[k], 32)
            if fx['path']:
                one['files'].append(fx)
        if isinstance(f.get('bindings'), list):
            one['bindings'] = []
            for b in f['bindings'][:16]:
                if isinstance(b, dict):
                    t = re.sub(r'[^0-9A-F]', '', str(b.get('thumb') or '').upper())
                    one['bindings'].append({'site': _txt(b.get('site'), 256),
                                            'host': _txt(b.get('host'), 253),
                                            'port': int(_num(b.get('port'), 0, 65535) or 0),
                                            'ip': _txt(b.get('ip'), 60),
                                            'thumb': t if len(t) == 40 else '',
                                            'sni': bool(b.get('sni'))})
        if isinstance(f.get('instances'), list):
            one['instances'] = [{'name': _txt(i.get('name'), 120),
                                 'thumb': _txt(i.get('thumb'), 40)}
                                for i in f['instances'][:16] if isinstance(i, dict)]
        if isinstance(f.get('listeners'), list):
            one['listeners'] = [{'host': _txt(i.get('host'), 253), 'port': _txt(i.get('port'), 8),
                                 'thumb': _txt(i.get('thumb'), 40)}
                                for i in f['listeners'][:8] if isinstance(i, dict)]
        if f.get('default_cert'):
            one['default_cert'] = _clean_cert(f.get('default_cert'))
        if f['kind'] == 'dsm':
            # 1.0.281: a certificate in DSM - its description, its id, the services using it
            one['dsm_desc'] = _txt(f.get('dsm_desc'), 120)
            one['dsm_id'] = _txt(f.get('dsm_id'), 60)
            one['dsm_services'] = _words(f.get('dsm_services'), 40, 80)
            one['dsm_default'] = bool(f.get('dsm_default'))
            if re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}',
                            str(f.get('account') or '')):
                one['account'] = f['account']
        out['found'].append(one)
    # 1.0.204: a certificate file a service already names (nginx's ssl_certificate) is not a
    # card of its own under "Certificate files" too - the folder allowed for a deployment
    # (allow file /etc/nginx/certs) showed the same file twice
    used = set(x['path'] for f in out['found'] if f['kind'] != 'files' for x in f['files'])
    out['found'] = [f for f in out['found'] if f['kind'] != 'files' or not f['files'] or
                    not all(x['path'] in used for x in f['files'])]
    # 1.0.213: nor an authority's certificate (a root - its subject its issuer - or, as a newer
    # agent says, CA:TRUE) lying in an allowed folder: no service's own, nothing to deploy there
    out['found'] = [f for f in out['found'] if f['kind'] != 'files' or not _is_ca(f.get('cert'))]
    for c in (d.get('certs') or [])[:300] if isinstance(d.get('certs'), list) else []:
        c = _clean_cert(c)
        if c:
            out['certs'].append(c)
    for s in (d.get('skipped') or [])[:40] if isinstance(d.get('skipped'), list) else []:
        if isinstance(s, dict):
            out['skipped'].append({'kind': _txt(s.get('kind'), 40), 'why': _txt(s.get('why'))})
    su = d.get('suite')
    if isinstance(su, dict) and su.get('name') in ('iRedMail', 'Home Assistant', 'Synology DSM'):
        out['suite'] = {'name': su['name'], 'version': _txt(su.get('version'), 40),
                        'edition': _txt(su.get('edition'), 80)}
    ha = d.get('ha')
    if isinstance(ha, dict) and ha.get('mode') in ('http', 'native', 'nginx'):
        out['ha'] = {'mode': ha['mode'], 'port': int(_num(ha.get('port'), 0, 65535) or 0),
                     'closed_8123': bool(ha.get('closed_8123'))}
    raw = json.dumps(out)
    if 'PRIVATE KEY' in raw:
        raise PluginError('the agent\'s answer holds a private key - not taken', retry=False)
    return out


# ---- what acme makes of it -----------------------------------------------------------------------
def _thumb_of_pem(pem):
    try:
        text = pem.decode('utf-8', 'replace') if isinstance(pem, bytes) else str(pem or '')
        m = re.search(r'-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----', text)
        if not m:
            return ''
        return hashlib.sha1(ssl.PEM_cert_to_DER_cert(m.group(0))).hexdigest().upper()
    except (ValueError, TypeError):
        return ''


def managed_map(store):
    """thumbprint -> {id, name, current} of every certificate acme holds (each version)."""
    out = {}
    try:
        rows = store.db.rows('SELECT id, name, cert_pem, alt_cert_pem FROM certs')[:5000]
        names = {}
        for r in rows:
            names[r['id']] = r['name']
            for k in ('cert_pem', 'alt_cert_pem'):
                t = _thumb_of_pem(r.get(k))
                if t:
                    out[t] = {'id': r['id'], 'name': r['name'], 'current': True}
        for v in store.db.rows('SELECT cert_id, cert_pem FROM cert_versions ORDER BY id DESC')[
                :20000]:
            t = _thumb_of_pem(v.get('cert_pem'))
            if t and t not in out and v.get('cert_id') in names:
                out[t] = {'id': v['cert_id'], 'name': names[v['cert_id']], 'current': False}
    except Exception:                                   # noqa: BLE001
        pass
    return out


def _preset(key):
    from acmelib.plugins.targets import ssh as SSH
    return SSH.PRESETS.get(key) or {}


def _preset_defaults(key):
    """format -> (mode, owner) of the preset's files."""
    out = {}
    for line in _preset(key).get('outputs') or []:
        w = line.split()
        if len(w) >= 3:
            out.setdefault(w[0], (w[2], w[3] if len(w) > 3 else 'root:root'))
    return out


def _unit_base(f):
    u = str(f.get('unit') or '')
    return u[:-len('.service')] if u.endswith('.service') else u


def prefill(f, platform):
    """The options of a deployment that puts a certificate of acme where the service found takes
    it (the deployment dialog's fields) - {} when there is nothing to fill."""
    if platform == 'windows':
        k = f.get('kind')
        if k == 'iis':
            lines = []
            for b in f.get('bindings') or []:
                ip = b.get('ip') or ''
                more = (' | %s' % ip) if ip and ip not in ('*', '') else ''
                lines.append('%s | %s | %d%s' % (b.get('site') or f.get('site'),
                                                 b.get('host') or '', int(b.get('port') or 443),
                                                 more))
            return {'store': True, 'iis': lines, 'rdp': False}
        if k == 'rdp':
            return {'store': True, 'rdp': True}
        if k in ROLES_WIN:
            o = {'store': True, 'role_%s' % k: True}
            if k == 'sql' and f.get('instances'):
                o['sql_instance'] = f['instances'][0]['name'] or 'MSSQLSERVER'
            if k == 'ccs' and f.get('ccs_path'):
                o['ccs_path'] = f['ccs_path']
            return o
        return {}
    if f.get('kind') == 'dsm':
        # 1.0.281: that certificate of DSM replaced in place, its services keep it
        return {'cert_mode': 'keep', 'desc': f.get('dsm_desc') or '', 'bind': '',
                'default': False}
    # an output line is "format path mode owner": a path with a space in it (Apache's quoted
    # "/etc/ssl/my cert.pem") or not absolute cannot be one - left out, not a broken line
    files = [x for x in f.get('files') or [] if x.get('path') and not x.get('dynamic') and
             x['path'].startswith('/') and not re.search(r'\s', x['path'])]
    if not files:
        return {}
    preset = f.get('preset') if _preset(f.get('preset') or '') else 'custom'
    dflt = _preset_defaults(preset)
    outs = []
    for x in files:
        fmt = x['format']
        mode, owner = dflt.get(fmt, ('0600' if fmt in ('key-pem', 'combined-pem', 'jks', 'pfx')
                                     else '0644', 'root:root'))
        if x.get('there') and x.get('mode'):
            mode = '%04o' % (int(x['mode'], 8) & 0o666)
            owner = '%s:%s' % (x.get('owner') or 'root', x.get('group') or x.get('owner') or
                               'root')
        outs.append('%s %s %s %s' % (fmt, x['path'], mode, owner))
    o = {'preset': preset, 'outputs': outs}
    if f.get('test'):
        o['test_cmd'] = [f['test']]
    if f.get('reload'):
        o['reload_cmd'] = [f['reload']]
    if _unit_base(f):
        o['service'] = _unit_base(f)
    return o


def items(f, platform):
    """What a deployment of that service needs of the agent's policy - the builder's items
    ({kind, ...}), each with the line that allows it."""
    out = []
    if platform == 'windows':
        wc = _G().wincert_mod()
        k = f.get('kind')
        if k in ('iis', 'rdp') or k in ROLES_WIN:
            out.append({'kind': 'store', 'allow': 'acme-agent allow store'})
        if k == 'iis' and f.get('site'):
            out.append({'kind': 'iis', 'site': f['site'], 'allow': wc.allow_iis_words(f['site'])})
        elif k == 'rdp':
            out.append({'kind': 'rdp', 'allow': 'acme-agent allow rdp'})
        elif k in ROLES_WIN:
            extra = f.get('ccs_path') if k == 'ccs' else None
            if k != 'ccs' or extra:
                out.append({'kind': 'role', 'role': k, 'extra': extra or '',
                            'allow': wc.allow_role_words(k, extra)})
        return out
    from acmelib.plugins.targets import agent as AT
    if f.get('kind') == 'dsm':
        # 1.0.281: the package's folder (its account) and the unit dsm import
        from acmelib.plugins.targets import agent_synology as SN
        owner = f.get('account') or SN.OWNER
        return [{'kind': 'file', 'path': SN.CERTS + '/', 'mode': 0o600,
                 'owner': owner.split(':')[0], 'group': owner.split(':')[1],
                 'allow': 'acme-agent allow file %s --owner %s --mode 0600' % (SN.CERTS, owner)},
                {'kind': 'unit', 'unit': 'dsm', 'verb': 'import', 'step': 'reload',
                 'allow': 'acme-agent allow unit dsm import'}]
    o = prefill(f, platform)
    for line in o.get('outputs') or []:
        fmt, path, mode, owner = line.split(' ', 3)
        u, _, g = owner.partition(':')
        d = path.rsplit('/', 1)[0] or '/'
        allow = 'acme-agent allow file %s --owner %s --mode %s' % (shlex.quote(d), owner, mode)
        if any(x.get('allow') == allow for x in out):
            continue                       # two files of one folder: one line allows both
        out.append({'kind': 'file', 'path': path, 'mode': int(mode, 8), 'owner': u,
                    'group': g or u, 'allow': 'acme-agent allow file %s --owner %s --mode %s'
                    % (shlex.quote(d), owner, mode)})
    for key, step in (('test_cmd', 'test'), ('reload_cmd', 'reload')):
        for line in o.get(key) or []:
            try:
                if f.get('kind') in ('homeassistant', 'nginxproxy'):
                    from acmelib.plugins.targets import agent_homeassistant as AH
                    ops = AH.ha_cmd_ops(line)
                else:
                    ops = AT.cmd_ops(line)
            except PluginError:
                continue
            for op in ops:
                a = op['any'][0] if 'any' in op and op['any'] else op
                if 'unit' in a:
                    u = a['unit'] if '.' in a['unit'] or AT.ha_unit(a['unit']) or a.get('ha') or a.get('syno') else \
                        a['unit'] + '.service'
                    out.append({'kind': 'unit', 'unit': u, 'verb': a['verb'], 'step': step,
                                'allow': AT._allow_of(a)})
                elif 'argv' in a:
                    out.append({'kind': 'test', 'argv': a['argv'], 'step': step,
                                'allow': AT._allow_of(a)})
    return out


def watch_of(f, host):
    """A test of what the service serves: {kind (a check module), host, port, sni}."""
    k = f.get('kind')
    if k in ('files', 'store'):
        return None
    if k in ('ccs',):
        return None                         # files in a folder: nothing listens for them
    if k == 'freeradius':
        # 1.0.214: a RadSec listener: radsec; 1.0.215: EAP read through RADIUS (UDP 1812) by
        # the eap test - it wants the shared secret of a client acme is (clients.conf)
        if not str(f.get('port') or '').isdigit() or not int(f['port']):
            return {'kind': 'eap', 'host': host or '', 'port': 1812, 'sni': ''}
        names = list((f.get('cert') or {}).get('sans') or [])
        return {'kind': 'radsec', 'host': host or '', 'port': int(f['port']),
                'sni': next((n for n in names if '*' not in n), '')}
    check, port = WATCH.get(k, ('tls', int(f.get('port') or 0) or 443))
    if k in WATCH_PORT_FOUND and str(f.get('port') or '').isdigit() and int(f['port']) and \
            (k != 'postfix' or f.get('listen')):
        # Postfix: only a port read from master.cf (an agent before 1.0.218 said 465 always)
        port = int(f['port'])
    if k == 'iis' and f.get('bindings'):
        port = int(f['bindings'][0].get('port') or 443)
    for x in f.get('listen') or []:
        m = re.search(r'(?:^|:)(\d{2,5})(?:\s|$)', str(x))
        if m and k in ('nginx', 'apache', 'haproxy', 'webmin', 'tomcat'):
            port = int(m.group(1))
            break
    names = list(f.get('names') or []) or list((f.get('cert') or {}).get('sans') or [])
    # a name to ask for: a host name - not nginx's .example.com, example.* or ~regex forms
    sni = next((n for n in names if n and re.fullmatch(r'[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*\.?',
                                                          str(n))), '')
    if k == 'postfix' and port == 465:
        check = 'smtps'                     # 1.0.218: submissions - TLS at once, no STARTTLS
    out = {'kind': check, 'host': host or '', 'port': port, 'sni': sni}
    if k in WATCH_PATH:
        out['path'] = WATCH_PATH[k]
    return out


# 1.0.211: several sites (an Apache's or nginx's virtual hosts) that take the same certificate
# files are one card with one deployment - each site listed, with its own test, and a way to give
# one of them its own certificate later: its own files and the lines of its configuration to change
DIRECTIVES = {'apache': {'cert': 'SSLCertificateFile', 'key': 'SSLCertificateKeyFile',
                         'chain': 'SSLCertificateChainFile', 'combined': 'SSLCertificateFile'},
              'nginx': {'cert': 'ssl_certificate', 'key': 'ssl_certificate_key',
                        'combined': 'ssl_certificate'},
              'haproxy': {'combined': 'crt', 'cert': 'crt'},
              'lighttpd': {'cert': 'ssl.pemfile', 'combined': 'ssl.pemfile', 'key': 'ssl.privkey',
                           'chain': 'ssl.ca-file'},
              'postfix': {'cert': 'smtpd_tls_cert_file', 'key': 'smtpd_tls_key_file'},
              'dovecot': {'cert': 'ssl_cert', 'key': 'ssl_key'}}


def _site_word(f, i):
    for n in list(f.get('names') or []) + list(f.get('listen') or []):
        w = re.sub(r'[^A-Za-z0-9._-]+', '-', str(n).lstrip('*.~')).strip('.-')
        if w and re.search(r'[A-Za-z0-9]', w):
            return w[:80]
    base = str(f.get('site') or f.get('config') or '').rsplit('/', 1)[-1]
    w = re.sub(r'[^A-Za-z0-9._-]+', '-', base).strip('.-')
    return (w or 'site-%d' % (i + 1))[:80]


def _own(f, word, platform):
    """One site given its own certificate: a deployment that writes its own files beside the
    shared ones, and the lines of its configuration that then point at them."""
    o = prefill(f, platform)
    if not o.get('outputs'):
        return None
    outs, lines = [], []
    names = DIRECTIVES.get(f.get('kind'), {})
    roles = {x['path']: x['role'] for x in f.get('files') or []}
    for line in o['outputs']:
        fmt, path, rest = line.split(' ', 2)
        d, _, base = path.rpartition('/')
        stem, dot, ext = base.rpartition('.')
        new = '%s/%s%s%s' % (d, word, '.' if dot else '', ext if dot else base)
        if new == path:
            new = '%s/%s-%s' % (d, word, base)
        outs.append('%s %s %s' % (fmt, new, rest))
        role = roles.get(path, 'cert')
        lines.append({'role': role, 'old': path, 'new': new,
                      'line': ('%s %s' % (names[role], new)) if role in names else ''})
    return {'prefill': dict(o, outputs=outs), 'lines': lines, 'config': f.get('config') or '',
            'word': word}


def _shared(found, platform):
    if platform == 'windows':
        return found
    out, seen = [], {}
    for f in found:
        paths = tuple(sorted(x['path'] for x in f.get('files') or [] if x.get('path')))
        key = (f['kind'], paths)
        if f['kind'] == 'files' or not paths or not f.get('prefill'):
            out.append(f)
            continue
        if key in seen:
            seen[key].append(f)
            continue
        seen[key] = [f]
        out.append(f)
    for key, group in seen.items():
        if len(group) < 2:
            continue
        head = group[0]
        sites = []
        used = set()
        for i, f in enumerate(group):
            word = _site_word(f, i)
            while word in used:
                word += '-%d' % (i + 1)
            used.add(word)
            sites.append({'title': f.get('site') or f.get('title') or '', 'config': f.get('config') or '',
                          'names': list(f.get('names') or []), 'listen': list(f.get('listen') or []),
                          'watch': f.get('watch'), 'cert': f.get('cert'),
                          'own': _own(f, word, platform)})
        head['sites'] = sites
        names = []
        for x in sites:
            names += [n for n in x['names'] if n not in names]
        head['names'] = names
        for f in group[1:]:
            for it in f.get('items') or []:
                if it not in head['items']:
                    head['items'].append(it)
    return out


# 1.0.214: several services that serve the same certificate from files of their own (a RADIUS
# server's EAP and its web interface's Apache): one card with one deployment that writes the files
# of each and reloads each, and each split off to a deployment of its own later
def _together(found, platform, suite=None):
    if platform == 'windows':
        return found
    by_tp = {}
    for f in found:
        c = f.get('cert') or {}
        tp = c.get('thumbprint')
        if f.get('kind') == 'files' or not tp or _is_ca(c) or \
                not (f.get('prefill') or {}).get('outputs'):
            continue
        by_tp.setdefault(tp, []).append(f)
    groups = {tp: g for tp, g in by_tp.items() if len(g) > 1}
    if not groups:
        return found
    out, done = [], set()
    for f in found:
        tp = (f.get('cert') or {}).get('thumbprint')
        if tp not in groups or f not in groups[tp]:
            out.append(f)
            continue
        if tp in done:
            continue
        done.add(tp)
        g = groups[tp]
        svcs, outs, tests, reloads, items, names, listen, files, paths = [], [], [], [], [], [], [], [], set()
        for x in g:
            p = x['prefill']
            svcs.append({'kind': x['kind'], 'kind_title': x.get('kind_title') or x['kind'],
                         'title': x.get('site') or x.get('title') or '', 'config': x.get('config') or '',
                         'unit': x.get('unit') or '', 'files': list(x.get('files') or []),
                         'names': list(x.get('names') or []), 'listen': list(x.get('listen') or []),
                         'watch': x.get('watch'), 'prefill': p, 'items': list(x.get('items') or []),
                         'sites': len(x.get('sites') or [])})
            for line in p.get('outputs') or []:
                path = line.split(' ', 2)[1] if len(line.split(' ')) > 1 else line
                if path not in paths:
                    paths.add(path)
                    outs.append(line)
            for c in p.get('test_cmd') or []:
                if c not in tests:
                    tests.append(c)
            for c in p.get('reload_cmd') or []:
                if c not in reloads:
                    reloads.append(c)
            for it in x.get('items') or []:
                if it not in items:
                    items.append(it)
            names += [n for n in (x.get('names') or []) if n not in names]
            listen += [n for n in (x.get('listen') or []) if n not in listen]
            files += [y for y in (x.get('files') or []) if y.get('path') not in [z.get('path') for z in files]]
        titles = []
        for s in svcs:
            # one service twice (FreeRADIUS's EAP and RadSec): told apart by what each serves
            same = sum(1 for o in svcs if o['kind_title'] == s['kind_title'])
            lab = s['kind_title'] if same == 1 else (s['title'] or s['kind_title'])
            if lab not in titles:
                titles.append(lab)
        title = ' + '.join(titles)
        suite_of = None
        if suite and suite.get('name') == 'iRedMail' and \
                {s['kind'] for s in svcs} & {'postfix', 'dovecot'}:
            # 1.0.218: iRedMail's one certificate of its mail and web services
            suite_of = 'iRedMail'
            title = 'iRedMail%s - %s' % ((' ' + suite['version']) if suite.get('version')
                                         else '', title)
        head = dict(g[0], id='together-%s' % tp[:12], title=title, site='',
                    unit='', config='', together=svcs, names=names, listen=listen, files=files,
                    items=items, watch=next((s['watch'] for s in svcs if s['watch']), None),
                    prefill={'preset': 'custom', 'outputs': outs, 'test_cmd': tests,
                             'reload_cmd': reloads})
        if suite_of:
            # its guide: the certificate, then the intermediates - no root
            head['suite'] = suite_of
            head['prefill']['chain_root'] = 'drop'
        head.pop('sites', None)
        out.append(head)
    return out


def _ha_one(found, platform):
    """1.0.225: Home Assistant and its NGINX SSL proxy app read the same /ssl files, and only one
    of them serves https at a time: one card, one deployment (the preset 'Whatever serves /ssl' -
    the agent restarts only what reads them now, nothing while Home Assistant is on http)."""
    if platform == 'windows':
        return found
    ha = [f for f in found if f.get('kind') == 'homeassistant']
    px = [f for f in found if f.get('kind') == 'nginxproxy']
    if len(ha) != 1 or len(px) != 1:
        return found
    h, p = ha[0], px[0]
    paths = lambda f: sorted(x.get('path') for x in f.get('files') or [] if x.get('path'))
    if not paths(h) or paths(h) != paths(p):
        return found                    # Home Assistant's own https from other files: two cards
    native = any('https' in str(x) for x in h.get('listen') or [])
    running = str(p.get('state') or '').lower() == 'started'
    svcs = []
    for x, now in ((h, 'serves' if native else 'idle'),
                   (p, 'serves' if running and not native else 'idle')):
        svcs.append({'kind': x['kind'], 'kind_title': x.get('kind_title') or x['kind'],
                     'title': x.get('title') or '', 'config': x.get('config') or '',
                     'unit': x.get('unit') or '', 'files': list(x.get('files') or []),
                     'names': list(x.get('names') or []), 'listen': list(x.get('listen') or []),
                     'watch': x.get('watch'), 'prefill': x.get('prefill'),
                     'items': list(x.get('items') or []), 'sites': 0, 'now': now})
    f = dict(h, preset='ha-ssl', reload='ha ssl restart', test='')
    f['prefill'] = prefill(f, platform)
    f['items'] = items(f, platform)
    names = []
    for x in (h, p):
        names += [n for n in (x.get('names') or []) if n not in names]
    listen = []
    for x in (h, p):
        listen += [n for n in (x.get('listen') or []) if n not in listen]
    f.update(id='ha-ssl', title='Home Assistant + NGINX Home Assistant SSL proxy', site='',
             unit='', config='', together=svcs, names=names, listen=listen, one_place=True,
             watch=p.get('watch') or h.get('watch'), cert=h.get('cert') or p.get('cert'))
    f.pop('sites', None)
    out = []
    for x in found:
        if x is h:
            out.append(f)
        elif x is not p:
            out.append(x)
    return out


def _cmds(v):
    if isinstance(v, (list, tuple)):
        v = '\n'.join(str(x) for x in v)
    return [x.strip() for x in str(v or '').splitlines() if x.strip()]


def deploy_diff(store, row, found):
    """1.0.226: a card whose certificate acme deploys here: what its deployment tests and reloads
    that the server does not need now (iRedMail 1.3 restarted MariaDB, 1.8 has no TLS there) and
    what it lacks -> card['deploy_diff'] = {id, extra, missing} (commands), only when they differ."""
    for f in found:
        m = (f.get('cert') or {}).get('managed') or {}
        p = f.get('prefill') or {}
        if not m.get('current') or not (p.get('reload_cmd') or p.get('test_cmd')):
            continue
        try:
            rows = store.db.rows('SELECT id, options FROM cert_deploys WHERE cert_id = ? AND '
                                 'target = ?', (m['id'], row['name']))
        except Exception:                               # noqa: BLE001
            continue
        if len(rows) != 1:
            continue                                    # none, or several: not guessed
        o = S_jload(rows[0].get('options'))
        want = _cmds(p.get('test_cmd')) + _cmds(p.get('reload_cmd'))
        have = _cmds(o.get('test_cmd')) + _cmds(o.get('reload_cmd'))
        extra = [c for c in have if c not in want]
        missing = [c for c in want if c not in have]
        # a file both write, its mode or owner other on the server now (the key 0644 of
        # iRedMail 1.3, 0600 in 1.8): the server's
        mine = {_out_path(x): x for x in _cmds(o.get('outputs'))}
        files = []
        for x in _cmds(p.get('outputs')):
            was = mine.get(_out_path(x))
            if was and was.split() != x.split():
                files.append({'was': was, 'now': x})
        if extra or missing or files:
            f['deploy_diff'] = {'id': rows[0]['id'], 'extra': extra, 'missing': missing,
                                'files': files}
    return found


def _out_path(line):
    w = str(line).split()
    return w[1] if len(w) > 1 else ''


def S_jload(v):
    from acmelib.certs import store as S
    return S.jload(v, {}) or {}


def deploy_fix(store, row, deploy_id, by, full):
    """The deployment of a card made to test and reload what the card says (deploy_diff) -
    saved as the page saves it (its history, its checks); its files and the rest as they are."""
    from acmelib.certs import api as API
    from acmelib.certs import store as S
    got = cached(store, row)
    if not got:
        raise ValueError('look on the server first')
    v = view(store, row, got)
    card = next((f for f in v['found'] if (f.get('deploy_diff') or {}).get('id') ==
                 int(deploy_id)), None)
    if not card:
        raise ValueError('that deployment does what the server needs - nothing to change')
    d = store.db.row('SELECT * FROM cert_deploys WHERE id = ?', (int(deploy_id),))
    opts = dict(S.deploy_public(store, d, full=True)['options'])
    opts['test_cmd'] = '\n'.join(_cmds(card['prefill'].get('test_cmd')))
    opts['reload_cmd'] = '\n'.join(_cmds(card['prefill'].get('reload_cmd')))
    now = {_out_path(x['now']): x['now'] for x in card['deploy_diff'].get('files') or []}
    if now:
        opts['outputs'] = '\n'.join(now.get(_out_path(x), x) for x in _cmds(opts.get('outputs')))
    API.deploy_save(store, {'id': d['id'], 'options': opts}, by, full=full)
    store.add_event('certificates', 'the deployment to %s made to reload what the server needs '
                    '(by %s)' % (d['target'], by), who=by)
    return {'id': d['id'], 'test_cmd': _cmds(opts['test_cmd']),
            'reload_cmd': _cmds(opts['reload_cmd'])}


def view(store, row, got, by=''):
    """A discovery (as kept) for the pages: each service with what acme makes of it."""
    G = _G()
    platform = got.get('platform') or G.platform_of(store, row)
    conf = G.target_conf(row)
    st = G.state(store, row['id'])
    host = str(conf.get('host') or st.get('host') or '')
    mm = managed_map(store)
    now = time.time()
    out = {'target': row['name'], 'platform': platform, 'at': got.get('at'),
           'by': got.get('by') or by, 'kinds': got.get('kinds') or [],
           'skipped': got.get('skipped') or [], 'truncated': bool(got.get('truncated')),
           'found': [], 'certs': [], 'host': host}
    if isinstance(got.get('suite'), dict):
        out['suite'] = got['suite']

    def mark(c):
        if not c:
            return c
        c = dict(c)
        m = mm.get(c.get('thumbprint') or '')
        if m:
            c['managed'] = m
        if c.get('not_after'):
            c['days'] = int((c['not_after'] - now) // 86400)
        return c
    for i, f in enumerate(got.get('found') or []):
        f = dict(f)
        f['id'] = '%s-%d' % (f['kind'], i)
        f['cert'] = mark(f.get('cert'))
        f['prefill'] = prefill(f, platform)
        f['items'] = items(f, platform)
        f['watch'] = watch_of(f, host)
        f['kind_title'] = KIND_TITLES.get(f['kind'], f['kind'])
        out['found'].append(f)
    out['found'] = _together(_shared(_ha_one(out['found'], platform), platform), platform,
                             out.get('suite'))
    try:
        deploy_diff(store, row, out['found'])
    except Exception:                                   # noqa: BLE001
        pass
    served = set((f.get('cert') or {}).get('thumbprint') for f in out['found'])
    for c in got.get('certs') or []:
        c = mark(c)
        if _is_ca(c) and c.get('thumbprint') not in served:
            continue            # 1.0.213: an authority's certificate is not one to manage here
        if not c.get('managed') and not c.get('acme'):
            # where it is served: the test of the first service that uses it
            for f in out['found']:
                if (f.get('cert') or {}).get('thumbprint') == c.get('thumbprint') and f['watch']:
                    c['watch'] = f['watch']
                    break
        out['certs'].append(c)
    out['unmanaged'] = len([c for c in out['certs'] if not c.get('managed') and
                            not c.get('acme')])
    return out


def _keep(store, row, got, by):
    k = dict(got, by=_txt(by, 120))
    raw = json.dumps(k, sort_keys=True)
    if len(raw) <= KEPT_MOST:
        store.set_meta(M_DISC(row['id']), raw)


def cached(store, row):
    """The last discovery kept for the target, as a view - None when it was never asked."""
    try:
        got = json.loads(store.get_meta(M_DISC(row['id'])) or 'null')
    except (TypeError, ValueError):
        got = None
    if not isinstance(got, dict):
        return None
    return view(store, row, got)


def forget(store, row):
    try:
        store.db.run('DELETE FROM meta WHERE k = ?', (M_DISC(row['id']),))
    except Exception:                                   # noqa: BLE001
        pass


def run(store, row, kinds=None, by=''):
    """A discovery through the agent of `row` (a signed job, read-only on the server) -> the
    view; the agent's refusal (its policy) -> {refused, said, needs, allow} with the line that
    allows it. Kept for the target with its time."""
    G = _G()
    platform = G.platform_of(store, row)
    known = known_kinds(platform)
    if isinstance(kinds, str):
        kinds = [k.strip() for k in kinds.split(',') if k.strip()]
    kinds = list(kinds or [])
    bad = [k for k in kinds if k not in known]
    if bad:
        raise ValueError('%s is not a kind discovered on %s (%s)' % (
            bad[0], 'Windows' if platform == 'windows' else 'Linux', ', '.join(known)))
    got = G.call(store, row, 'discover', {'kinds': kinds} if kinds else {}, timeout=TIMEOUT)
    if not got.get('ok'):
        said = got.get('said') or 'the agent refused'
        needs = got.get('needs') or []
        if 'not an operation of this agent' in said:
            said = 'the agent on %s is older than discovery (acme 1.0.125) - update it' % (
                row['name'])
        out = {'target': row['name'], 'platform': platform, 'refused': True, 'said': said,
               'needs': needs, 'found': [], 'certs': []}
        out['allow'] = next((n.get('allow') for n in needs if n.get('kind') == 'discover'), '') \
            or (allow_line(kinds) if 'policy' in said else '')
        return out
    d = got.get('discover') or {}
    if not d:
        raise PluginError('the agent answered no discovery', retry=False)
    d['at'] = d.get('at') or time.time()
    _keep(store, row, d, by)
    store.add_event('certificates', 'a discovery on the server of target %s by %s: %s' % (
        row['name'], by or 'acme', got.get('said') or ''), who=by or None)
    out = view(store, row, dict(d, by=by), by)
    out['said'] = got.get('said') or ''
    return out


def lines(v):
    """A view as the command line prints it."""
    out = []
    for f in v.get('found') or []:
        c = f.get('cert') or {}
        head = '%-10s %s' % (f['kind'], f.get('site') or f.get('config') or '')
        if f.get('unit'):
            head += '  (%s)' % f['unit']
        out.append(head)
        if f.get('names'):
            out.append('    names     %s' % ', '.join(f['names'][:8]))
        for x in f.get('files') or []:
            out.append('    %-9s %s %s%s' % (x['role'], x['path'], x.get('mode') or '',
                                             '' if x.get('there') else '  (not there)'))
        for b in f.get('bindings') or []:
            out.append('    binding   %s:%s %s' % (b.get('ip') or '*', b.get('port'),
                                                   b.get('host') or ''))
        if c:
            out.append('    serves    %s - %s%s%s' % (
                c.get('cn') or c.get('subject') or c.get('thumbprint'), c.get('issuer') or '?',
                (', %d days left' % c['days']) if c.get('days') is not None else '',
                (', acme: %s' % c['managed']['name']) if c.get('managed') else ''))
        if f.get('reload'):
            out.append('    reload    %s' % f['reload'])
        for it in f.get('items') or []:
            out.append('    -> %s' % it['allow'])
    for s in v.get('skipped') or []:
        out.append('! %s: %s' % (s.get('kind'), s.get('why')))
    return out
