"""The drawings of the report "Where acme keeps certificates" (1.0.181, docs/reports.md).

Four layouts of the same thing - the servers acme deploys to, the services on each and the
certificate each serves:

    map            certificates on the left, servers with their services on the right, a link
                   for every deployment
    constellation  servers around, the certificates in the middle
    rack           a card for every server, its services and their certificates
    matrix         certificates down, servers across, a tile where a service serves it

A layout makes shapes (y downward, points); svg() writes them for the pages (the colours are
the pages' own, var(--rm-*) in reports.css) and pdf() puts them on a pdfwriter page (light
colours, on paper). Big estates are drawn in parts (chunks): a part fits a page.

The diagram (reports._map makes it):
    {'servers': [{'name', 'kind', 'where', 'fam', 'letter',
                  'services': [{'svc', 'code', 'cert', 'left', 'tone'}]}],
     'certs':   [{'name', 'left', 'tone', 'days', 'n'}],
     'words':   {...}}                                   the words in the report's language
"""
from __future__ import annotations

import math
import re

from acmelib.certs import pdfwriter as P

LAYOUTS = ('map', 'constellation', 'rack', 'matrix')
LAYOUT_WORDS = {'map': 'The map', 'constellation': 'The constellation', 'rack': 'The rack',
                'matrix': 'The matrix'}
LAYOUT_SAYS = {
    'map': 'Certificates on the left, servers with their services on the right - a line for '
           'every deployment.',
    'constellation': 'Servers around, the certificates in the middle - a line for every '
                     'deployment.',
    'rack': 'A card for every server: its services and the certificate each serves.',
    'matrix': 'Certificates down, servers across - a tile where a service serves it.'}

# ---------------------------------------------------------------------------
# What a deployment serves
# ---------------------------------------------------------------------------
ROLE_WORDS = {'rds': ('Remote Desktop Services', 'RDS'), 'rdgw': ('RD Gateway', 'RDGW'),
              'adfs': ('AD FS', 'ADFS'), 'wap': ('Web Application Proxy', 'WAP'),
              'sql': ('SQL Server', 'SQL'), 'ldaps': ('LDAPS', 'LDAPS'),
              'winrm': ('WinRM HTTPS', 'WRM'), 'sstp': ('SSTP VPN', 'SSTP'),
              'ccs': ('IIS Central Certificate Store', 'CCS'), 'ftp': ('IIS FTP', 'FTP'),
              'ocsp': ('Online Responder', 'OCSP'), 'ndes': ('NDES', 'NDES'),
              'exchange': ('Exchange', 'EXCH'), 'lync': ('Skype for Business', 'SFB'),
              'sharepoint': ('SharePoint', 'SP'), 'wac': ('Windows Admin Center', 'WAC')}
PRESET_WORDS = {'nginx': ('nginx', 'NGX'), 'apache': ('Apache httpd', 'APA'),
                'haproxy': ('HAProxy', 'HAP'), 'postfix': ('Postfix', 'SMTP'),
                'dovecot': ('Dovecot', 'IMAP'), 'exim': ('Exim', 'SMTP'),
                'proxmox': ('Proxmox VE', 'PVE'), 'pbs': ('Proxmox Backup Server', 'PBS'),
                'tomcat': ('Tomcat', 'TOM'), 'docker': ('Docker', 'DCK'),
                'kubernetes': ('Kubernetes', 'K8S'), 'webmin': ('Webmin', 'WMN'),
                'cockpit': ('Cockpit', 'CPT'), 'vsftpd': ('vsftpd', 'FTP'), 'pureftpd': ('Pure-FTPd', 'FTP'), 'pihole': ('Pi-hole', 'DNS'), 'freeradius': ('FreeRADIUS', 'RAD'),
                'openldap': ('OpenLDAP', 'LDAP'), 'grafana': ('Grafana', 'GRF'),
                'plex': ('Plex', 'PLEX'), 'mariadb': ('MySQL / MariaDB', 'SQL'),
                'unifi': ('UniFi Network', 'UNI'),
                'homeassistant': ('Home Assistant', 'HA'), 'ha-ssl': ('Home Assistant', 'HA'), 'ha-nginx': ('NGINX SSL proxy', 'HA')}


def _on(v):
    return v is True or v == 1 or str(v).strip().lower() in ('1', 'true', 'on', 'yes')


def code_of(words):
    """A short code of a service's name: its capitals, else its first letters."""
    w = [x for x in str(words or '').replace('/', ' ').replace('-', ' ').split() if x]
    if not w:
        return '?'
    if len(w) == 1:
        return w[0][:4].upper()
    return ''.join(x[0] for x in w)[:4].upper()


SKIP_FIELDS = ('variant', 'verify', 'verify_sni', 'keep', 'skip_same', 'backup', 'backup_format',
               'pfx_password_mode', 'script_mode', 'script_interp', 'exportable', 'pfx_format',
               'mode')


def _from_fields(o, fields):
    """What any other module's own deployment fields say: the switches on, the choices made."""
    out = []
    for f in fields or []:
        k = str(f.get('key') or '')
        v = o.get(k)
        if not k or k in SKIP_FIELDS or k.startswith(('check', 'verify')) or v in (None, '') or any(
                x in k.lower() for x in ('password', 'secret', 'token')) or k.endswith('key'):
            continue
        lab = str(f.get('label') or k)
        if lab.lower().endswith(' certificate'):
            lab = lab[:-12]
        if f.get('type') == 'bool':
            if _on(v) and len(lab.split()) <= 5:
                out.append((lab, code_of(lab)))
        elif f.get('type') == 'select':
            for opt in f.get('options') or []:
                ov, ol = (opt[0], opt[1]) if isinstance(opt, (list, tuple)) else (opt, opt)
                if str(ov) == str(v) and str(v) != str(f.get('default')):
                    w = str(ol).split(' (')[0]
                    out.append((w, code_of(w)))
        elif (isinstance(v, str) and v.strip() and len(v) < 60 and '\n' not in v and not re.search(
                r'owner|group|user|mode|perm|path|dir|file|cmd|command|host|port|url|where|addr|ip|'
                r'tmp|timeout|chain|format', k, re.I) and not re.search(r'[/:=@\\]|\s{2}', v)):
            out.append((v.strip(), code_of(v.strip())))
    return out


def _flat(v):
    items = v if isinstance(v, (list, tuple)) else str(v or '').splitlines()
    return '\n'.join(x if isinstance(x, str) else str((x or {}).get('path') or (x or {}).get('file')
                                                         or (x or {}).get('cmd') or '')
                     for x in items)


def unit_of(o):
    """The service a custom SSH deployment reloads: "systemctl reload X", "service X restart",
    "docker restart X" - else a known service in its files' paths; (words, code) or None."""
    cmds = '\n'.join(_flat(o.get(k)) for k in ('reload_cmd', 'post_cmd', 'test_cmd'))
    tool = (re.search(r'\b(apache2?ctl)\b', cmds) or
            re.search(r'\b(nginx|haproxy|postfix|dovecot|exim)\s+-[tcs]?\b', cmds))
    m = (re.search(r'systemctl\s+(?:--\S+\s+)*(?:reload-or-restart|try-reload-or-restart|reload|'
                   r'restart|start|stop)\s+([\w@.\-]+)', cmds) or
         re.search(r'\bservice\s+([\w@.\-]+)\s+(?:reload|restart)', cmds) or
         re.search(r'\b(?:docker|podman)\s+(?:container\s+)?(?:restart|kill\s+-s\s+\w+)\s+([\w.\-]+)',
                   cmds))
    u = re.sub(r'\.service$', '', m.group(1)) if m else \
        re.sub(r'2?ctl$', '', tool.group(1)) if tool else ''
    if u.lower() in ('httpd', 'apache2'):
        u = 'apache'
    for k, wc in PRESET_WORDS.items():
        if u and u.lower().startswith(k):
            return wc
    if u:
        return u, code_of(u)
    paths = _flat(o.get('outputs')).lower()
    for k, wc in PRESET_WORDS.items():
        if re.search(r'[/\\\-_.]' + re.escape(k) + r'([/\\\-_.]|$)', paths, re.M):
            return wc
    return None


def services_of(options, title, say=lambda w: w, fields=None):
    """[(service, code)] of one deployment, from its settings; the target's own name where
    they say nothing (a FortiGate, an F5 ... serve it as themselves)."""
    o = options if isinstance(options, dict) else {}
    out = []
    raw = o.get('iis')
    items = raw if isinstance(raw, (list, tuple)) else str(raw or '').splitlines()
    iis = []
    for ln in items:
        ln = (ln.get('site') or ln.get('name') or '') if isinstance(ln, dict) else ln
        ln = str(ln or '').split('|')[0].strip()
        if ln:
            iis.append(ln)
    if iis:
        out.append(('IIS ' + ', '.join(iis), 'IIS'))
    if _on(o.get('rdp')):
        out.append((say('Remote Desktop'), 'RDP'))
    if str(o.get('exchange') or '').strip():
        out.append(('Exchange', 'EXCH'))
    for k, (w, c) in ROLE_WORDS.items():
        if _on(o.get('role_' + k)):
            out.append((w, c))
    pre = str(o.get('preset') or '')
    if pre and pre != 'custom':
        out.append(PRESET_WORDS.get(pre, (pre, code_of(pre))))
    elif pre == 'custom':
        u = unit_of(o)
        if u:
            out.append(u)
    if isinstance(o.get('service'), str) and o['service'].strip():
        s = o['service'].strip()
        out.append((s, code_of(s)))
    if _on(o.get('admin')):
        out.append((say('Admin GUI'), 'ADM'))
    if _on(o.get('sslvpn')):
        out.append(('SSL VPN', 'VPN'))
    if not out and _on(o.get('store')):
        out.append((say('certificate store'), 'STORE'))
    if not out:
        out = _from_fields(o, fields)
    if not out:
        t = str(title or '?').split(' (')[0].replace(' with acme-agent', '')
        out.append((t, code_of(t)))
    seen, got = set(), []
    for w, c in out:
        if w not in seen:
            seen.add(w)
            got.append((w, c))
    return got


WINDOWS = ('agent_windows', 'windows_ssh', 'windows_products')
LINUX = ('ssh', 'agent', 'local', 'ssh_connector', 'docker_swarm', 'kubernetes', 'caddy',
         'traefik', 'haproxy', 'nginx_unit', 'nginx_proxy_manager', 'strongswan', 'zimbra')
VIRT = ('vcenter', 'esxi', 'proxmox', 'proxmox_backup', 'nutanix', 'nsx', 'nsx_manager',
        'sddc_manager', 'vcd', 'vsphere_supervisor', 'vcf_component', 'aria_automation',
        'aria_lifecycle', 'horizon_cs', 'omnissa_uag', 'vmware_dr')
CLOUD_START = ('aws_', 'azure_', 'gcp_', 'cloudflare', 'fastly', 'bunny', 'digitalocean',
               'hetzner', 'vault', 'webhook', 'acme_push')


def family(kind):
    """('w' | 'l' | 'v' | 'c' | 'a', the letter on the badge)"""
    k = str(kind or '')
    if k in WINDOWS:
        return 'w', 'W'
    if k in LINUX:
        return 'l', 'L'
    if k in VIRT:
        return 'v', 'V'
    if k.startswith(CLOUD_START):
        return 'c', 'C'
    return 'a', (k[:1] or 'A').upper()


def tone(left):
    if left is None:
        return 'dim'
    if left < 14:
        return 'bad'
    if left < 30:
        return 'warn'
    return 'good'


# ---------------------------------------------------------------------------
# Shapes
# ---------------------------------------------------------------------------
class Sketch(object):
    def __init__(self):
        self.shapes = []

    def rect(self, x, y, w, h, fill=None, r=0.0, stroke=None, op=1.0, sw=1.0, dash=False):
        self.shapes.append(('rect', x, y, w, h, fill, r, stroke, op, sw, dash))

    def text(self, x, y, words, size, ink='tx', bold=False, align='start', room=None, rot=False):
        words = str(words if words is not None else '')
        self.shapes.append(('text', x, y, words, size, ink, bold, align, rot))

    def curve(self, x1, y1, c1x, c1y, c2x, c2y, x2, y2, ink='blue', w=1.6, op=1.0):
        self.shapes.append(('curve', x1, y1, c1x, c1y, c2x, c2y, x2, y2, ink, w, op))

    def circle(self, x, y, r, fill=None, stroke=None, op=1.0, sw=1.0, dash=False):
        self.shapes.append(('circle', x, y, r, fill, stroke, op, sw, dash))


def _tw(words, size, bold=False):
    return P.width(words, size, bold)


def legend(sk, x, y, words):
    for k, t in (('good', words['30']), ('warn', words['under 30']), ('bad', words['under 14'])):
        sk.rect(x, y - 8, 9, 9, t_fill(k), r=2.5)
        sk.text(x + 14, y, t, 9.5, 'mut')
        x += 34 + _tw(t, 9.5)
    return x


def t_fill(k):
    return k


def _days(left, words):
    if left is None:
        return words['not issued']
    if left < 0:
        return words['expired']
    return words['{0} d'].replace('{0}', str(left))


# ---------------------------------------------------------------------------
# The layouts: (diagram part, width) -> (Sketch, height)
# ---------------------------------------------------------------------------
def _certs_of(servers, certs):
    """The certificates the servers serve, in the order they first appear."""
    by = {c['name']: c for c in certs}
    out, seen = [], set()
    for s in servers:
        for v in s['services']:
            if v['cert'] not in seen and v['cert'] in by:
                seen.add(v['cert'])
                out.append(by[v['cert']])
    return out


def wrap(words, size, room, bold=False):
    """The words in lines no wider than room - never cut short (1.0.182); a word wider than
    the room is broken where it must be."""
    words = str(words if words is not None else '')
    if room is None or room <= 8:
        return [words]
    room = room / 1.06                                  # the pages' font runs a little wider
    out, cur = [], ''
    for w in words.split(' '):
        t = (cur + ' ' + w) if cur else w
        if _tw(t, size, bold) <= room:
            cur = t
            continue
        if cur:
            out.append(cur)
        while len(w) > 1 and _tw(w, size, bold) > room:
            i = len(w) - 1
            while i > 1 and _tw(w[:i], size, bold) > room:
                i -= 1
            out.append(w[:i])
            w = w[i:]
        cur = w
    if cur or not out:
        out.append(cur)
    return out


def lines(sk, x, y, rows, size, ink='tx', bold=False, align='start', lh=None):
    """Draws wrapped lines from the baseline y; the baseline after them."""
    lh = lh or size * 1.3
    for i, r in enumerate(rows):
        sk.text(x, y + i * lh, r, size, ink, bold, align)
    return y + len(rows) * lh


def cert_info(c, room, size=9.5):
    """CN and SAN lines of a certificate, wrapped."""
    out = []
    if c.get('cn'):
        out += wrap('CN ' + str(c['cn']), size, room)
    sans = [x for x in (c.get('sans') or []) if x]
    if sans:
        out += wrap('SAN ' + ', '.join(sans), size, room)
    return out


def _svc_words(c, words):
    return (words['1 service'] if c['n'] == 1 else
            words['{0} services'].replace('{0}', str(c['n'])))


def lay_map(servers, certs, W, words):
    sk = Sketch()
    lw = min(340.0, W * 0.31)
    rw = min(440.0, W * 0.40)
    rx = W - rw
    # the certificates: name, CN, SAN, how many services - every word
    cbox = []
    for c in certs:
        nm = wrap(c['name'], 12, lw - 100, True)
        info = cert_info(c, lw - 30)
        h = 14 + 15.0 * len(nm) + 12.5 * len(info) + 16
        cbox.append((c, nm, info, max(42.0, h)))
    # the servers: name, kind and where, then a row for every service
    sbox = []
    for s in servers:
        nm = wrap(s['name'], 12, rw - 56, True)
        side = wrap(' · '.join(x for x in (s['kind'], s['where']) if x), 9, rw - 56)
        hh = 12 + 15.0 * len(nm) + 11.5 * len(side)
        rows, y = [], hh + 8
        for v in s['services']:
            sv = wrap(v['svc'], 11, rw * 0.54 - 16, False)
            ce = wrap(v['cert'], 9.5, rw * 0.40 - 30, False)
            rh = max(13.5 * len(sv), 12.0 * len(ce)) + 10
            rows.append((v, sv, ce, y))
            y += rh
        sbox.append((s, nm, side, hh, rows, y + 4))
    tot_s = sum(b[5] for b in sbox) + 12.0 * max(0, len(sbox) - 1)
    tot_c = sum(b[3] for b in cbox) + 10.0 * max(0, len(cbox) - 1)
    H = max(tot_s, tot_c) + 34.0
    top_s = (H - 34.0 - tot_s) / 2.0
    y = (H - 34.0 - tot_c) / 2.0
    cy = {}
    cpos = []
    for b in cbox:
        cpos.append(y)
        cy[b[0]['name']] = y + b[3] / 2.0
        y += b[3] + 10.0
    spos = []
    y = top_s
    for b in sbox:
        spos.append(y)
        y += b[5] + 12.0
    x1, x2 = lw, rx
    bend = (x2 - x1) * 0.45
    for b, sy in zip(sbox, spos):
        for v, sv, ce, ry in b[4]:
            if v['cert'] not in cy:
                continue
            ty = sy + ry + 6
            y1 = cy[v['cert']]
            sk.curve(x1, y1, x1 + bend, y1, x2 - bend, ty, x2, ty, v['tone'], 1.8, 0.55)
            sk.circle(x2, ty, 3.4, 'blue')
    for (c, nm, info, h), y in zip(cbox, cpos):
        sk.rect(0, y, lw, h, 'panel2', 10, 'line')
        sk.rect(0, y, 4, h, c['tone'], 2)
        yy = lines(sk, 16, y + 18, nm, 12, 'tx', True, lh=15)
        yy = lines(sk, 16, yy - 1, info, 9.5, 'soft', lh=12.5)
        sk.text(16, yy + 2, _svc_words(c, words), 9.5, 'mut')
        sk.text(lw - 12, y + 18, c['days'], 11, c['tone'], True, 'end')
        sk.circle(lw, y + h / 2.0, 4, c['tone'])
    for (s, nm, side, hh, rows, h), sy in zip(sbox, spos):
        sk.rect(rx, sy, rw, h, 'panel2', 12, 'line')
        sk.rect(rx + 10, sy + 9, 24, 22, 'os-' + s['fam'], 6, op=0.18)
        sk.text(rx + 22, sy + 24, s['letter'], 10.5, 'os-' + s['fam'], True, 'middle')
        yy = lines(sk, rx + 44, sy + 19, nm, 12, 'tx', True, lh=15)
        lines(sk, rx + 44, yy - 2, side, 9, 'mut', lh=11.5)
        sk.rect(rx + 10, sy + hh + 1, rw - 20, 0.8, 'line')
        for v, sv, ce, ry in rows:
            yy = sy + ry
            lines(sk, rx + 16, yy + 10, sv, 11, 'soft', lh=13.5)
            lines(sk, rx + rw - 26, yy + 9.5, ce, 9.5, 'mut', align='end', lh=12)
            sk.circle(rx + rw - 14, yy + 6, 4, v['tone'])
    legend(sk, 0, H - 6, words)
    return sk, H


def lay_constellation(servers, certs, W, words):
    sk = Sketch()
    n = max(1, len(servers))
    bw = 220.0
    sbox = {}
    for s in servers:
        nm = wrap(s['name'], 11.5, bw - 48, True)
        kd = wrap(s['kind'], 8.5, bw - 48, True)
        sv = [wrap(v['svc'], 10.5, bw - 36) for v in s['services']]
        h = 14 + 14.0 * len(nm) + 11.0 * len(kd) + 6 + sum(13.5 * len(x) + 3.5 for x in sv) + 6
        sbox[s['name']] = (nm, kd, sv, max(44.0, h))
    cw = 240.0
    cbox = {}
    for c in certs:
        nm = wrap(c['name'], 11, cw - 50, True)
        info = cert_info(c, cw - 24, 8.5)
        cbox[c['name']] = (nm, info, 14 + 14.0 * len(nm) + 11.0 * len(info) + 10)
    tallest = max([b[3] for b in sbox.values()] or [44.0])
    gcols = 1 if len(certs) <= 3 else 2 if len(certs) <= 10 or W < 1000 else 3
    grow = [certs[i:i + gcols] for i in range(0, len(certs), gcols)]
    rows_h = [max(cbox[c['name']][2] for c in r) for r in grow]
    grid_h = sum(rows_h) + 12.0 * max(0, len(grow) - 1)
    H = max(560.0, 2 * tallest + 300.0, grid_h + 2 * tallest + 200.0)
    cx, cy = W / 2.0, (H - 30) / 2.0
    rx_s, ry_s = W / 2.0 - bw / 2.0 - 8, cy - tallest / 2.0 - 4
    sk.circle(cx, cy, min(rx_s, ry_s) * 0.95, 'blue', op=0.06)
    for f in (0.42, 0.7, 0.95):
        sk.circle(cx, cy, min(rx_s, ry_s) * f, None, 'line', dash=True)
    pos = {}
    for i, s in enumerate(servers):
        a = -math.pi / 2 + i * 2 * math.pi / n
        pos[s['name']] = (cx + math.cos(a) * rx_s, cy + math.sin(a) * ry_s)
    cpos = {}
    gw = gcols * cw + 14.0 * (gcols - 1)
    y = cy - grid_h / 2.0
    for r, rh in zip(grow, rows_h):
        for k, c in enumerate(r):
            cpos[c['name']] = (cx - gw / 2.0 + k * (cw + 14.0) + cw / 2.0, y + rh / 2.0)
        y += rh + 12.0
    by = {c['name']: c for c in certs}
    for s in servers:
        p = pos[s['name']]
        for v in s['services']:
            q = cpos.get(v['cert'])
            if q:
                sk.curve(q[0], q[1], (q[0] + cx) / 2, (q[1] + cy) / 2, (p[0] + cx) / 2,
                         (p[1] + cy) / 2, p[0], p[1], v['tone'], 1.6, 0.45)
    for s in servers:
        p = pos[s['name']]
        nm, kd, sv, h = sbox[s['name']]
        x, y = p[0] - bw / 2, p[1] - h / 2
        sk.rect(x, y, bw, h, 'panel', 12, 'os-' + s['fam'], sw=1.2)
        sk.rect(x + 10, y + 9, 20, 20, 'os-' + s['fam'], 6, op=0.18)
        sk.text(x + 20, y + 23, s['letter'], 9.5, 'os-' + s['fam'], True, 'middle')
        yy = lines(sk, x + 38, y + 18, nm, 11.5, 'tx', True, lh=14)
        yy = lines(sk, x + 38, yy - 2, kd, 8.5, 'os-' + s['fam'], True, lh=11)
        yy += 6
        for v, rows in zip(s['services'], sv):
            sk.circle(x + 16, yy - 4, 3, v['tone'])
            yy = lines(sk, x + 26, yy, rows, 10.5, 'soft', lh=13.5) + 3.5
    for c in certs:
        q = cpos[c['name']]
        nm, info, h = cbox[c['name']]
        w = cw
        x, y = q[0] - w / 2, q[1] - h / 2
        sk.rect(x, y, w, h, 'panel2', 12, c['tone'], sw=1.4)
        yy = lines(sk, x + 12, y + 17, nm, 11, 'tx', True, lh=14)
        lines(sk, x + 12, yy - 2, info, 8.5, 'mut', lh=11)
        sk.circle(x + w - 14, y + 13, 9, c['tone'])
        sk.text(x + w - 14, y + 16.5, str(by[c['name']]['n']), 8.5, 'on', True, 'middle')
    legend(sk, 0, H - 6, words)
    return sk, H


def lay_rack(servers, certs, W, words):
    sk = Sketch()
    cols = 4 if W >= 980 else 3 if W >= 700 else 2
    gap = 14.0
    cw = (W - gap * (cols - 1)) / cols
    by = {c['name']: c for c in certs}
    cards = []
    for s in servers:
        worst = min([v['left'] for v in s['services'] if v['left'] is not None] or [None]) \
            if any(v['left'] is not None for v in s['services']) else None
        dw = _days(worst, words)
        tw = _tw(dw, 10, True) + 18
        nm = wrap(s['name'], 12, cw - 80 - tw, True)
        side = wrap(' · '.join(z for z in (s['kind'], s['where']) if z), 9.5, cw - 70)
        top = 22 + 15.0 * len(nm) + 12.0 * len(side) + 8
        top = max(top, 58.0)
        rows, y = [], top
        for v in s['services']:
            cwid = max(26.0, _tw(v['code'], 8.5, True) + 10)
            d = _days(v['left'], words)
            room = cw - 24 - cwid - _tw(d, 9.5, True) - 26
            sv = wrap(v['svc'], 10.5, room)
            c = by.get(v['cert']) or {}
            ce = wrap(' · '.join([v['cert']] + cert_info(c, 10 ** 6, 9)), 9, cw - 48)
            rh = 9 + 13.0 * len(sv) + 11.5 * len(ce) + 5
            rows.append((v, cwid, d, sv, ce, y, rh))
            y += rh + 5
        cards.append((s, worst, dw, tw, nm, side, rows, y + 12))
    y = 0.0
    for r0 in range(0, len(cards), cols):
        row = cards[r0:r0 + cols]
        h = max(c[7] for c in row)
        for i, (s, worst, dw, tw, nm, side, rows, _h) in enumerate(row):
            x = i * (cw + gap)
            sk.rect(x, y, cw, h, 'panel', 14, 'line')
            sk.rect(x + 1, y + 1, cw - 2, 3, 'os-' + s['fam'], 1.5)
            sk.rect(x + 14, y + 16, 32, 32, 'os-' + s['fam'], 9, 'os-' + s['fam'], op=0.16,
                    sw=0.8)
            sk.text(x + 30, y + 36, s['letter'], 11, 'os-' + s['fam'], True, 'middle')
            wt = tone(worst)
            sk.rect(x + cw - 14 - tw, y + 20, tw, 20, wt, 10, wt, op=0.14, sw=0.8)
            sk.text(x + cw - 14 - tw / 2, y + 34, dw, 10, wt, True, 'middle')
            yy = lines(sk, x + 56, y + 29, nm, 12, 'tx', True, lh=15)
            lines(sk, x + 56, yy - 1, side, 9.5, 'mut', lh=12)
            for v, cwid, d, sv, ce, ry, rh in rows:
                yy = y + ry
                sk.rect(x + 12, yy, cw - 24, rh, 'panel2', 8, 'line')
                sk.rect(x + 18, yy + 6, cwid, 13, 'blue', 4, op=0.14)
                sk.text(x + 18 + cwid / 2, yy + 15.5, v['code'], 8.5, 'blue', True, 'middle')
                sk.text(x + cw - 20, yy + 16.5, d, 9.5, v['tone'], True, 'end')
                b = lines(sk, x + 24 + cwid, yy + 16.5, sv, 10.5, 'tx', lh=13)
                lines(sk, x + 24, b, ce, 9, 'mut', lh=11.5)
            n = max(1, len(s['services']))
            seg = (cw - 28 - 2 * (n - 1)) / n
            for k, v in enumerate(s['services']):
                sk.rect(x + 14 + k * (seg + 2), y + h - 10, seg, 4, v['tone'], 2)
        y += h + gap
    H = y + 18
    legend(sk, 0, H - 6, words)
    return sk, H


def lay_matrix(servers, certs, W, words):
    sk = Sketch()
    nw = 280.0
    ew = 86.0
    cell = 44.0
    for s in servers:
        for c in certs:
            here = ' '.join(v['code'] for v in s['services'] if v['cert'] == c['name'])
            cell = max(cell, min(84.0, _tw(here, 8.5, True) + 16))
    head = max([130.0] + [_tw(s['name'], 10.5, True) + 30 for s in servers])
    x0 = nw
    for j, s in enumerate(servers):
        cx = x0 + j * cell + cell / 2
        sk.circle(cx, head - 6, 3.5, 'os-' + s['fam'])
        sk.text(cx + 4, head - 14, s['name'], 10.5, 'mut', True, rot=True)
    sk.text(x0 + len(servers) * cell + 10, head - 8, words['ends'], 10.5, 'mut', True)
    y = head
    for i, c in enumerate(certs):
        nm = wrap(c['name'], 11.5, nw - 16, True)
        info = cert_info(c, nw - 16, 9)
        cells = []
        for s in servers:
            here = [v['code'] for v in s['services'] if v['cert'] == c['name']]
            cells.append(wrap(' '.join(here), 8.5, cell - 12, True) if here else None)
        rh = max(38.0, 14 + 14.0 * len(nm) + 11.5 * len(info) + 16,
                 max([11.0 * len(x) + 16 for x in cells if x] or [0]))
        if i % 2 == 0:
            sk.rect(0, y, x0 + len(servers) * cell + ew + 6, rh, 'panel2', 8, op=0.5)
        yy = lines(sk, 8, y + 16, nm, 11.5, 'tx', True, lh=14)
        yy = lines(sk, 8, yy - 1, info, 9, 'soft', lh=11.5)
        sk.text(8, yy + 2, _svc_words(c, words), 9, 'mut')
        for j, lab in enumerate(cells):
            x = x0 + j * cell + 3
            if lab:
                sk.rect(x, y + 4, cell - 6, rh - 8, c['tone'], 8, c['tone'], op=0.2, sw=0.8)
                t = y + rh / 2 - (len(lab) - 1) * 5.5 + 3
                lines(sk, x + (cell - 6) / 2, t, lab, 8.5, c['tone'], True, 'middle', lh=11)
            else:
                sk.rect(x, y + 4, cell - 6, rh - 8, None, 8, 'line', dash=True)
        ex = x0 + len(servers) * cell + 8
        d = c['days']
        tw = _tw(d, 10, True) + 18
        sk.rect(ex, y + 9, tw, 20, c['tone'], 10, c['tone'], op=0.14, sw=0.8)
        sk.text(ex + tw / 2, y + 23, d, 10, c['tone'], True, 'middle')
        y += rh
    H = y + 34
    legend(sk, 0, H - 6, words)
    return sk, H


LAYOUT_FN = {'map': lay_map, 'constellation': lay_constellation, 'rack': lay_rack,
             'matrix': lay_matrix}


def parts(diagram, layout, W, Hmax=None):
    """The drawing in parts: [(Sketch, width, height)] - one a page in a PDF (Hmax its room);
    the pages draw them one under another."""
    servers = list(diagram.get('servers') or [])
    certs = list(diagram.get('certs') or [])
    words = diagram['words']
    fn = LAYOUT_FN.get(layout, lay_map)
    if not servers:
        return []
    groups = []
    if layout == 'constellation':
        per = 10 if len(servers) > 12 else len(servers)
        groups = [servers[i:i + per] for i in range(0, len(servers), per)]
        return [_one(fn, g, _certs_of(g, certs), W, words) for g in groups]
    if layout == 'matrix':
        cols = max(1, int((W - 280 - 100) // 52))
        out = []
        for i in range(0, len(servers), cols):
            g = servers[i:i + cols]
            cur = []
            for c in _certs_of(g, certs):
                trial = cur + [c]
                if Hmax and cur and fn(g, trial, W, words)[1] > Hmax:
                    out.append(_one(fn, g, cur, W, words))
                    trial = [c]
                cur = trial
            if cur:
                out.append(_one(fn, g, cur, W, words))
        return out
    if not Hmax:
        return [_one(fn, servers, _certs_of(servers, certs), W, words)]
    # map and rack: as many servers a part as fit
    out, cur = [], []
    for s in servers:
        trial = cur + [s]
        sk, h = fn(trial, _certs_of(trial, certs), W, words)
        if cur and h > Hmax:
            out.append(_one(fn, cur, _certs_of(cur, certs), W, words))
            cur = [s]
        else:
            cur = trial
    if cur:
        out.append(_one(fn, cur, _certs_of(cur, certs), W, words))
    return out


def _one(fn, servers, certs, W, words):
    sk, h = fn(servers, certs, W, words)
    return sk, W, h


# ---------------------------------------------------------------------------
# For the pages: SVG in the pages' colours
# ---------------------------------------------------------------------------
def _esc(v):
    return (str(v).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            .replace('"', '&quot;'))


def _c(name):
    return 'var(--rm-%s)' % name


def _f(v):
    return ('%.1f' % v).rstrip('0').rstrip('.')


def svg(sk, W, H):
    out = ['<svg xmlns="http://www.w3.org/2000/svg" class="rm-svg" viewBox="0 0 %s %s" '
           'width="100%%" role="img" preserveAspectRatio="xMidYMin meet" '
           'style="font-family:Arial,Helvetica,\'Liberation Sans\',sans-serif">' % (_f(W), _f(H))]
    for s in sk.shapes:
        t = s[0]
        if t == 'rect':
            _t, x, y, w, h, fill, r, stroke, op, sw, dash = s
            st = 'fill:%s;' % (_c(fill) if fill else 'none')
            if op != 1.0 and fill:
                st += 'fill-opacity:%s;' % _f(op)
            if stroke:
                st += 'stroke:%s;stroke-width:%s;' % (_c(stroke), _f(sw))
                if dash:
                    st += 'stroke-dasharray:3 4;'
            out.append('<rect x="%s" y="%s" width="%s" height="%s" rx="%s" style="%s"/>'
                       % (_f(x), _f(y), _f(w), _f(h), _f(r), st))
        elif t == 'circle':
            _t, x, y, r, fill, stroke, op, sw, dash = s
            st = 'fill:%s;' % (_c(fill) if fill else 'none')
            if op != 1.0 and fill:
                st += 'fill-opacity:%s;' % _f(op)
            if stroke:
                st += 'stroke:%s;stroke-width:%s;' % (_c(stroke), _f(sw))
                if dash:
                    st += 'stroke-dasharray:3 6;'
            out.append('<circle cx="%s" cy="%s" r="%s" style="%s"/>' % (_f(x), _f(y), _f(r), st))
        elif t == 'curve':
            _t, x1, y1, a, b, c, d, x2, y2, ink, w, op = s
            out.append('<path d="M%s,%s C%s,%s %s,%s %s,%s" style="fill:none;stroke:%s;'
                       'stroke-width:%s;stroke-opacity:%s"/>'
                       % (_f(x1), _f(y1), _f(a), _f(b), _f(c), _f(d), _f(x2), _f(y2), _c(ink),
                          _f(w), _f(op)))
        elif t == 'text':
            _t, x, y, words, size, ink, bold, align, rot = s
            tr = ' transform="rotate(-90 %s %s)"' % (_f(x), _f(y)) if rot else ''
            out.append('<text x="%s" y="%s" font-size="%s"%s%s style="fill:%s"%s>%s</text>'
                       % (_f(x), _f(y), _f(size), ' font-weight="700"' if bold else '',
                          ' text-anchor="%s"' % align if align != 'start' else '', _c(ink), tr,
                          _esc(words)))
    out.append('</svg>')
    return ''.join(out)


# ---------------------------------------------------------------------------
# For the PDF: light colours on paper
# ---------------------------------------------------------------------------
PAPER = {'tx': (0.067, 0.094, 0.153), 'mut': (0.420, 0.447, 0.502),
         'soft': (0.24, 0.27, 0.33), 'panel': (0.976, 0.980, 0.988),
         'panel2': (0.953, 0.961, 0.973), 'line': (0.85, 0.87, 0.90),
         'good': (0.086, 0.537, 0.243), 'warn': (0.73, 0.49, 0.03), 'bad': (0.80, 0.19, 0.17),
         'dim': (0.55, 0.58, 0.63), 'blue': (0.145, 0.388, 0.922),
         'os-w': (0.03, 0.55, 0.60), 'os-l': (0.145, 0.388, 0.922),
         'os-v': (0.45, 0.30, 0.82), 'os-c': (0.05, 0.55, 0.85), 'os-a': (0.85, 0.42, 0.06),
         'on': (1, 1, 1)}


def _mix(rgb, op):
    return tuple(c * op + 1.0 * (1 - op) for c in rgb)


def pdf(page, sk, x0, y0, s):
    """The sketch on a pdfwriter page: its top left at (x0, y0) (PDF points, y upward),
    `s` its scale."""
    for sh in sk.shapes:
        t = sh[0]
        if t == 'rect':
            _t, x, y, w, h, fill, r, stroke, op, sw, dash = sh
            X, Y, Wd, Hd = x0 + x * s, y0 - (y + h) * s, w * s, h * s
            if fill:
                page.rect(X, Y, Wd, Hd, _mix(PAPER[fill], op), radius=r * s)
            if stroke:
                page.outline(X, Y, Wd, Hd, PAPER[stroke] if op == 1.0 or fill is None else
                             _mix(PAPER[stroke], min(1.0, op * 3)), r * s, sw * s * 0.8, dash)
        elif t == 'circle':
            _t, x, y, r, fill, stroke, op, sw, dash = sh
            if fill:
                page.circle(x0 + x * s, y0 - y * s, r * s, _mix(PAPER[fill], op))
            if stroke:
                page.circle(x0 + x * s, y0 - y * s, r * s, None, PAPER[stroke], sw * s * 0.8,
                            dash)
        elif t == 'curve':
            _t, x1, y1, a, b, c, d, x2, y2, ink, w, op = sh
            page.curve(x0 + x1 * s, y0 - y1 * s, x0 + a * s, y0 - b * s, x0 + c * s, y0 - d * s,
                       x0 + x2 * s, y0 - y2 * s, _mix(PAPER[ink], op), w * s)
        elif t == 'text':
            _t, x, y, words, size, ink, bold, align, rot = sh
            page.text(x0 + x * s, y0 - y * s, words, size * s, PAPER[ink], bold=bold,
                      align={'middle': 'center', 'end': 'right'}.get(align, 'left'), rot=rot)
