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
                'cockpit': ('Cockpit', 'CPT'), 'vsftpd': ('vsftpd', 'FTP'),
                'openldap': ('OpenLDAP', 'LDAP'), 'grafana': ('Grafana', 'GRF'),
                'plex': ('Plex', 'PLEX'), 'mariadb': ('MySQL / MariaDB', 'SQL'),
                'unifi': ('UniFi Network', 'UNI')}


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
        if not k or k in SKIP_FIELDS or v in (None, '') or any(
                x in k.lower() for x in ('password', 'secret', 'token')) or k.endswith('key'):
            continue
        lab = str(f.get('label') or k)
        if lab.lower().endswith(' certificate'):
            lab = lab[:-12]
        if f.get('type') == 'bool':
            if _on(v):
                out.append((lab, code_of(lab)))
        elif f.get('type') == 'select':
            for opt in f.get('options') or []:
                ov, ol = (opt[0], opt[1]) if isinstance(opt, (list, tuple)) else (opt, opt)
                if str(ov) == str(v) and str(v) != str(f.get('default')):
                    w = str(ol).split(' (')[0]
                    out.append((w, code_of(w)))
        elif isinstance(v, str) and v.strip() and len(v) < 60 and '\n' not in v:
            out.append((v.strip(), code_of(v.strip())))
    return out[:3]


def services_of(options, title, say=lambda w: w, fields=None):
    """[(service, code)] of one deployment, from its settings; the target's own name where
    they say nothing (a FortiGate, an F5 ... serve it as themselves)."""
    o = options if isinstance(options, dict) else {}
    out = []
    iis = [ln.split('|')[0].strip() for ln in str(o.get('iis') or '').splitlines()
           if ln.split('|')[0].strip()]
    if iis:
        out.append(('IIS ' + ', '.join(iis[:2]) + (' +%d' % (len(iis) - 2) if len(iis) > 2
                                                     else ''), 'IIS'))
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
    if isinstance(o.get('service'), str) and o['service'].strip():
        s = o['service'].strip()[:40]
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
    return got[:4]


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
        if room is not None and room > 4:
            words = P.fit(words, size, room, bold)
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


def lay_map(servers, certs, W, words):
    sk = Sketch()
    lw = min(300.0, W * 0.28)
    rw = min(340.0, W * 0.32)
    rx = W - rw
    slot = 48.0
    blocks = []
    for s in servers:
        blocks.append(46.0 + 24.0 * len(s['services']))
    tot_s = sum(blocks) + 12.0 * max(0, len(blocks) - 1)
    tot_c = slot * len(certs)
    H = max(tot_s, tot_c) + 34.0
    top_s = (H - 34.0 - tot_s) / 2.0
    top_c = (H - 34.0 - tot_c) / 2.0
    cy = {}
    for i, c in enumerate(certs):
        cy[c['name']] = top_c + slot * i + slot / 2.0
    pos = []
    y = top_s
    for s, h in zip(servers, blocks):
        pos.append(y)
        y += h + 12.0
    x1, x2 = lw, rx
    bend = (x2 - x1) * 0.45
    # the links first: under the boxes
    for s, sy in zip(servers, pos):
        for k, v in enumerate(s['services']):
            if v['cert'] not in cy:
                continue
            ty = sy + 50.0 + 24.0 * k
            y1 = cy[v['cert']]
            sk.curve(x1, y1, x1 + bend, y1, x2 - bend, ty, x2, ty, v['tone'], 1.8, 0.55)
            sk.circle(x2, ty, 3.4, 'blue')
    for c in certs:
        y = cy[c['name']]
        sk.rect(0, y - 19, lw, 38, 'panel2', 10, 'line')
        sk.rect(0, y - 19, 4, 38, c['tone'], 2)
        sk.text(16, y - 3, c['name'], 12, 'tx', True, room=lw - 90)
        n = c['n']
        sk.text(16, y + 12, (words['1 service'] if n == 1 else
                             words['{0} services'].replace('{0}', str(n))), 9.5, 'mut')
        sk.text(lw - 12, y + 4, c['days'], 11, c['tone'], True, 'end')
        sk.circle(lw, y, 4, c['tone'])
    for s, sy, h in zip(servers, pos, blocks):
        sk.rect(rx, sy, rw, h, 'panel2', 12, 'line')
        sk.rect(rx + 10, sy + 9, 24, 22, 'os-' + s['fam'], 6, op=0.18)
        sk.text(rx + 22, sy + 24, s['letter'], 10.5, 'os-' + s['fam'], True, 'middle')
        side = ' · '.join(x for x in (s['kind'], s['where']) if x)
        sk.text(rx + 44, sy + 19, s['name'], 12, 'tx', True, room=rw - 56)
        sk.text(rx + 44, sy + 32, side, 9, 'mut', room=rw - 56)
        sk.rect(rx + 10, sy + 38, rw - 20, 0.8, 'line')
        for k, v in enumerate(s['services']):
            yy = sy + 50.0 + 24.0 * k
            sk.text(rx + 16, yy + 4, v['svc'], 11, 'soft', room=rw * 0.48)
            sk.text(rx + rw - 26, yy + 3.5, v['cert'], 9.5, 'mut', align='end', room=rw * 0.40)
            sk.circle(rx + rw - 14, yy, 4, v['tone'])
    legend(sk, 0, H - 6, words)
    return sk, H


def lay_constellation(servers, certs, W, words):
    sk = Sketch()
    n = max(1, len(servers))
    H = max(560.0, 420.0 + 26.0 * max(len(s['services']) for s in servers)) if servers else 300.0
    H = max(H, 300.0 + 22.0 * len(certs))
    cx, cy = W / 2.0, (H - 30) / 2.0
    bw = 200.0
    tallest = 44.0 + 17.0 * max([len(s['services']) for s in servers] or [1])
    rx_s, ry_s = W / 2.0 - bw / 2.0 - 8, cy - tallest / 2.0 - 4
    sk.circle(cx, cy, min(rx_s, ry_s) * 0.95, 'blue', op=0.06)
    for f in (0.42, 0.7, 0.95):
        sk.circle(cx, cy, min(rx_s, ry_s) * f, None, 'line', dash=True)
    pos = {}
    for i, s in enumerate(servers):
        a = -math.pi / 2 + i * 2 * math.pi / n
        pos[s['name']] = (cx + math.cos(a) * rx_s, cy + math.sin(a) * ry_s)
    cpos = {}
    m = max(1, len(certs))
    rings = 1 if m <= 6 else 2 if m <= 14 else 3
    for i, c in enumerate(certs):
        a = -math.pi / 2 + i * 2 * math.pi / m + 0.3
        ring = i % rings
        f = (0.0, 0.0, 0.0)[ring] if m == 1 else (0.30 + 0.22 * ring)
        cpos[c['name']] = (cx + math.cos(a) * rx_s * f, cy + math.sin(a) * ry_s * (f + 0.05))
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
        h = 44.0 + 17.0 * len(s['services'])
        x, y = p[0] - bw / 2, p[1] - h / 2
        sk.rect(x, y, bw, h, 'panel', 12, 'os-' + s['fam'], sw=1.2)
        sk.rect(x + 10, y + 9, 20, 20, 'os-' + s['fam'], 6, op=0.18)
        sk.text(x + 20, y + 23, s['letter'], 9.5, 'os-' + s['fam'], True, 'middle')
        sk.text(x + 38, y + 18, s['name'], 11.5, 'tx', True, room=bw - 48)
        sk.text(x + 38, y + 30, s['kind'], 8.5, 'os-' + s['fam'], True, room=bw - 48)
        for k, v in enumerate(s['services']):
            yy = y + 46 + 17 * k
            sk.circle(x + 16, yy, 3, v['tone'])
            sk.text(x + 26, yy + 4, v['svc'], 10.5, 'soft', room=bw - 36)
    for c in certs:
        q = cpos[c['name']]
        name = P.fit(c['name'], 11, 210, True)
        w = _tw(name, 11, True) + 34
        sk.rect(q[0] - w / 2, q[1] - 15, w, 30, 'panel2', 15, c['tone'], sw=1.4)
        sk.text(q[0], q[1] + 4, name, 11, 'tx', True, 'middle')
        sk.circle(q[0] + w / 2 - 2, q[1] - 13, 9, c['tone'])
        sk.text(q[0] + w / 2 - 2, q[1] - 9.5, str(by[c['name']]['n']), 8.5, 'on', True, 'middle')
    legend(sk, 0, H - 6, words)
    return sk, H


def lay_rack(servers, certs, W, words):
    sk = Sketch()
    cols = 4 if W >= 980 else 3 if W >= 700 else 2
    gap = 14.0
    cw = (W - gap * (cols - 1)) / cols
    y = 0.0
    for r0 in range(0, len(servers), cols):
        row = servers[r0:r0 + cols]
        h = max(70.0 + 30.0 * len(s['services']) for s in row)
        for i, s in enumerate(row):
            x = i * (cw + gap)
            sk.rect(x, y, cw, h, 'panel', 14, 'line')
            sk.rect(x + 1, y + 1, cw - 2, 3, 'os-' + s['fam'], 1.5)
            sk.rect(x + 14, y + 16, 32, 32, 'os-' + s['fam'], 9, 'os-' + s['fam'], op=0.16,
                    sw=0.8)
            sk.text(x + 30, y + 36, s['letter'], 11, 'os-' + s['fam'], True, 'middle')
            worst = min([v['left'] for v in s['services'] if v['left'] is not None] or [None]) \
                if any(v['left'] is not None for v in s['services']) else None
            wt = tone(worst)
            dw = _days(worst, words)
            tw = _tw(dw, 10, True) + 18
            sk.rect(x + cw - 14 - tw, y + 20, tw, 20, wt, 10, wt, op=0.14, sw=0.8)
            sk.text(x + cw - 14 - tw / 2, y + 34, dw, 10, wt, True, 'middle')
            sk.text(x + 56, y + 29, s['name'], 12, 'tx', True, room=cw - 80 - tw)
            sk.text(x + 56, y + 43, ' · '.join(z for z in (s['kind'], s['where']) if z), 9.5,
                    'mut', room=cw - 70)
            for k, v in enumerate(s['services']):
                yy = y + 58 + 30 * k
                sk.rect(x + 12, yy, cw - 24, 25, 'panel2', 8, 'line')
                cwid = max(26.0, _tw(v['code'], 8.5, True) + 10)
                sk.rect(x + 18, yy + 6, cwid, 13, 'blue', 4, op=0.14)
                sk.text(x + 18 + cwid / 2, yy + 15.5, v['code'], 8.5, 'blue', True, 'middle')
                d = _days(v['left'], words)
                dwid = _tw(d, 9.5, True)
                sk.text(x + cw - 20, yy + 16.5, d, 9.5, v['tone'], True, 'end')
                room = cw - 24 - cwid - dwid - 26
                svc = P.fit(v['svc'], 10.5, room * 0.55)
                sk.text(x + 24 + cwid, yy + 16.5, svc, 10.5, 'tx')
                sk.text(x + 32 + cwid + _tw(svc, 10.5), yy + 16.5, '· ' + v['cert'], 10, 'mut',
                        room=room - _tw(svc, 10.5) - 8)
            n = max(1, len(s['services']))
            seg = (cw - 28 - 2 * (n - 1)) / n
            for k, v in enumerate(s['services']):
                sk.rect(x + 14 + k * (seg + 2), y + h - 12, seg, 4, v['tone'], 2)
        y += h + gap
    H = y + 18
    legend(sk, 0, H - 6, words)
    return sk, H


def lay_matrix(servers, certs, W, words):
    sk = Sketch()
    nw = 230.0
    ew = 86.0
    cell = 44.0
    for s in servers:
        for c in certs:
            here = ' '.join(v['code'] for v in s['services'] if v['cert'] == c['name'])
            cell = max(cell, min(84.0, _tw(here, 8.5, True) + 16))
    head = 130.0
    rh = 38.0
    x0 = nw
    for j, s in enumerate(servers):
        cx = x0 + j * cell + cell / 2
        sk.circle(cx, head - 6, 3.5, 'os-' + s['fam'])
        sk.text(cx + 4, head - 14, s['name'], 10.5, 'mut', True, rot=True, room=head - 20)
    sk.text(x0 + len(servers) * cell + 10, head - 8, words['ends'], 10.5, 'mut', True)
    for i, c in enumerate(certs):
        y = head + i * rh
        if i % 2 == 0:
            sk.rect(0, y, x0 + len(servers) * cell + ew + 6, rh, 'panel2', 8, op=0.5)
        sk.text(8, y + 17, c['name'], 11.5, 'tx', True, room=nw - 16)
        sk.text(8, y + 30, (words['1 service'] if c['n'] == 1 else
                            words['{0} services'].replace('{0}', str(c['n']))), 9, 'mut')
        for j, s in enumerate(servers):
            here = [v['code'] for v in s['services'] if v['cert'] == c['name']]
            x = x0 + j * cell + 3
            if here:
                sk.rect(x, y + 4, cell - 6, rh - 8, c['tone'], 8, c['tone'], op=0.2, sw=0.8)
                label = ' '.join(here)
                size = 8.5 if _tw(label, 8.5, True) <= cell - 12 else 7
                sk.text(x + (cell - 6) / 2, y + rh / 2 + 3, label, size, c['tone'], True,
                        'middle', room=cell - 8)
            else:
                sk.rect(x, y + 4, cell - 6, rh - 8, None, 8, 'line', dash=True)
        ex = x0 + len(servers) * cell + 8
        d = c['days']
        tw = _tw(d, 10, True) + 18
        sk.rect(ex, y + 9, tw, 20, c['tone'], 10, c['tone'], op=0.14, sw=0.8)
        sk.text(ex + tw / 2, y + 23, d, 10, c['tone'], True, 'middle')
    H = head + len(certs) * rh + 34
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
        cols = max(1, int((W - 230 - 100) // 52))
        out = []
        for i in range(0, len(servers), cols):
            g = servers[i:i + cols]
            cs = _certs_of(g, certs)
            per = len(cs) if not Hmax else max(1, int((Hmax - 170) // 38))
            for k in range(0, len(cs), per):
                out.append(_one(fn, g, cs[k:k + per], W, words))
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
