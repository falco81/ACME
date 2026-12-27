"""acme_agent_ha.py - acme-agent as a Home Assistant app (add-on) (1.0.222, docs/agent-homeassistant.md).

The same agent as on any Linux server - the same two sides, the same policy, the same jobs signed
by acme - in the container Home Assistant's Supervisor runs it in. What is different here:

  * "units" are Home Assistant's own: `core` (Home Assistant itself) and `addon:SLUG` (an app,
    e.g. addon:core_nginx_proxy) - restarted through the Supervisor's API, never systemctl:
        acme-agent allow unit core restart
        acme-agent allow unit addon:core_nginx_proxy restart
    A restart of Home Assistant is done only when its configuration passes its own check.
  * the discovery knows Home Assistant (configuration.yaml's http: ssl_certificate/ssl_key,
    its port) and the NGINX Home Assistant SSL proxy app (its certfile/keyfile, its ports);
  * the panel in Home Assistant's sidebar (ingress, administrators only): the join, what the
    agent is, its policy written and checked there, and HTTPS for Home Assistant switched on -
    port 443, port 80 sent on to https, port 8123 closed - checked, and put back by itself when
    Home Assistant does not answer on https afterwards;
  * `acme-agent ha run` - the app's one process: both sides of the agent, the panel and the
    redirect of port 80 kept running (each started again when it ends; both sides started again
    after an update or a join, as systemd does on other servers). The network side runs as the
    account acme-agent without the Supervisor's token; only root's side holds it.

Loaded by acme_agent.py when ACME_AGENT_HA is set (the app's image sets it); never on other
servers. Python 3 standard library only.
"""
import json
import os
import re
import secrets
import signal
import shlex
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

A = None                    # acme_agent.py's globals (install)
Refused = Exception

SUPERVISOR = os.environ.get('ACME_HA_SUPERVISOR') or 'http://supervisor'
HA_CONFIG = os.environ.get('ACME_HA_CONFIG') or ''
HA_SSL = os.environ.get('ACME_HA_SSL') or '/ssl'
HA_DATA = os.environ.get('ACME_HA_DATA') or '/data'
PANEL_PORT = int(os.environ.get('ACME_HA_PANEL_PORT') or 8099)
# 1.0.223: Home Assistant's terminal (an app of its own): /config/acme-agent asks this app, from
# Home Assistant's own network only, with the token in /config/.acme-agent
CLI_FROM = tuple(x for x in (os.environ.get('ACME_HA_CLI_FROM') or '172.30.32.0/23,127.0.0.1/32')
                 .split(',') if x)
CLI_URL = os.environ.get('ACME_HA_CLI_URL') or 'http://172.30.32.1:%d' % PANEL_PORT
CLI_READ = ('status', 'version', 'fingerprint')
PANEL_FROM = tuple(x for x in (os.environ.get('ACME_HA_PANEL_FROM') or '172.30.32.2').split(',')
                   if x)
REDIRECT_PORT = int(os.environ.get('ACME_HA_REDIRECT_PORT') or 80)
HTTPS_PORT = int(os.environ.get('ACME_HA_HTTPS_PORT') or 443)
NGINX = 'core_nginx_proxy'
# Home Assistant's own network inside the host: the Supervisor's apps (the NGINX proxy) come from
# 172.30.33.0/24; Home Assistant is 172.30.32.1 there - bound to it alone, port 8123 is no longer
# reachable from the network, only from the apps (the proxy)
APPS_NET = '172.30.33.0/24'
# 1.0.229: the NGINX SSL proxy app runs in the host's network - its requests reach Home Assistant
# from the Supervisor's own network (172.30.32.0/23) or from the host itself, not only from the
# apps' 172.30.33.0/24: Home Assistant answers 400 Bad Request to a proxy it does not trust
TRUSTED_PROXIES = ['172.30.32.0/23', '127.0.0.1', '::1']
HA_INSIDE = '172.30.32.1'
SLUG_RE = re.compile(r'[a-z0-9_]{1,64}\Z')
HA_VERBS = ('restart', 'reload')
CORE_WAIT_S = int(os.environ.get('ACME_HA_CORE_WAIT') or 600)
MANAGED = ('server_port', 'ssl_certificate', 'ssl_key', 'server_host', 'use_x_forwarded_for',
           'trusted_proxies')
MARK = '# acme-agent'
DISCOVER_HA = ('homeassistant', 'nginxproxy', 'files')
SPEC_HA = {
    'homeassistant': ('Home Assistant', 'ha-ssl', (), '', 'ha ssl restart', 8123),
    'nginxproxy': ('NGINX Home Assistant SSL proxy', 'ha-ssl', (), '', 'ha ssl restart', 443),
}
RECOMMENDED = [
    '# Home Assistant: the certificate and its key in /ssl, then Home Assistant (or the NGINX',
    '# proxy app) restarted; a discovery of what serves https here; tests of it from here',
    'allow file /ssl owner=root:root mode=0600',
    'allow unit ssl restart',
    'allow unit core restart',
    'allow unit addon:%s restart' % NGINX,
    'allow discover',
    'allow probe local',
    'allow self-update',
]
ORIG = {}


def config_dir():
    if HA_CONFIG:
        return HA_CONFIG
    for d in ('/homeassistant', '/config'):
        if os.path.isfile(os.path.join(d, 'configuration.yaml')):
            return d
    return '/homeassistant'


def state_file():
    return os.path.join(HA_DATA, 'ha-https.json')


def _jload(path, default):
    try:
        with open(path) as f:
            v = json.load(f)
        return v if isinstance(v, type(default)) else default
    except (OSError, ValueError):
        return default


def _jsave(path, value):
    tmp = path + '.new'
    with open(tmp, 'w') as f:
        json.dump(value, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


# ---- the Supervisor ----------------------------------------------------------------------------
class SupervisorError(Exception):
    pass


def sv(method, path, body=None, timeout=30):
    """One call of the Supervisor's API -> its `data` (or SupervisorError with what it said)."""
    token = os.environ.get('SUPERVISOR_TOKEN') or ''
    if not token:
        raise SupervisorError('there is no Supervisor token here (the app runs without '
                              'hassio_api, or this is not the app\'s root side)')
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(SUPERVISOR.rstrip('/') + path, data=data, method=method,
                                 headers={'Authorization': 'Bearer ' + token,
                                          'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(4 * 1024 * 1024)
    except urllib.error.HTTPError as e:
        raw = e.read(64 * 1024)
        try:
            msg = json.loads(raw.decode('utf-8', 'replace')).get('message') or ''
        except (ValueError, AttributeError):
            msg = raw.decode('utf-8', 'replace')[:200]
        raise SupervisorError('the Supervisor said %s to %s %s%s' % (
            e.code, method, path, (': ' + msg) if msg else ''))
    except (OSError, ValueError) as e:
        raise SupervisorError('the Supervisor could not be reached (%s %s): %s' % (
            method, path, e))
    if path.startswith('/core/api'):
        return raw.decode('utf-8', 'replace')
    try:
        got = json.loads(raw.decode('utf-8', 'replace') or '{}')
    except ValueError:
        raise SupervisorError('the Supervisor answered %s %s with what is not JSON' % (
            method, path))
    if isinstance(got, dict) and got.get('result') == 'error':
        raise SupervisorError('the Supervisor refused %s %s: %s' % (
            method, path, got.get('message') or '?'))
    return got.get('data', got) if isinstance(got, dict) else got


def sv_try(method, path, body=None, timeout=30, default=None):
    try:
        return sv(method, path, body, timeout)
    except SupervisorError:
        return default


HA_PROBE_HOST = os.environ.get('ACME_HA_PROBE_HOST') or '127.0.0.1'


def core_answer(timeout=5, expect=None):
    """1.0.247: Home Assistant's own http answers -> 'port N: HTTP/1.1 200 ...', '' when not.
    Asked on this machine (the app runs on the host's network as Home Assistant does), never
    through the Supervisor: its proxy /core/api/ refuses an app without homeassistant_api
    ("Not permitted API access", 401) whether Home Assistant runs or not - so up to 1.0.246
    core_up never saw it come back and _down always saw it stopped. Any answer of http counts
    (its setup read and in place); /manifest.json needs no login (no ban, no warning)."""
    if os.environ.get('ACME_HA_PROBE_PORT'):           # tests: the one port asked
        tries = [(int(os.environ['ACME_HA_PROBE_PORT']), False)]
        return _probe(tries, timeout)
    # 1.0.250: after a write only the port the new setup names counts - a Home Assistant whose
    # http failed on it (443 held by the NGINX app) still answers on 8123 (its fallback), which
    # 1.0.249 took for "it came back as set up"
    if expect:
        return _probe([expect], timeout)
    info = sv_try('GET', '/core/info', timeout=10) or {}
    tries = []
    try:
        tries.append((int(info.get('port') or 8123), bool(info.get('ssl'))))
    except (TypeError, ValueError):
        pass
    for t in ((8123, False), (8123, True), (HTTPS_PORT, True)):
        if t not in tries:
            tries.append(t)
    return _probe(tries, timeout)


def _probe(tries, timeout):
    for port, tls in tries:
        try:
            with socket.create_connection((HA_PROBE_HOST, port), timeout=timeout) as so:
                so.settimeout(timeout)
                if tls:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    so = ctx.wrap_socket(so)
                so.sendall(b'GET /manifest.json HTTP/1.1\r\nHost: localhost\r\n'
                           b'Connection: close\r\n\r\n')
                head = b''
                while b'\r\n\r\n' not in head and len(head) < 8192:
                    got = so.recv(2048)
                    if not got:
                        break
                    head += got
                lines = head.decode('latin-1', 'replace').split('\r\n')
                server = [x for x in lines if x.lower().startswith('server:')]
                # the NGINX proxy app on 443 answers (502) while Home Assistant is down - not it
                if lines[0].startswith('HTTP/') and not any('nginx' in x.lower() for x in server):
                    return 'port %d%s: %s' % (port, ' (tls)' if tls else '', lines[0])
        except (OSError, ValueError):
            continue
    return ''


def core_up(wait=CORE_WAIT_S, expect=None):
    """Home Assistant's http answers (asked on this machine) within `wait` seconds - on
    `expect` (port, tls) when given."""
    end = time.time() + wait
    while True:
        if core_answer(expect=expect):
            return True
        if time.time() >= end:
            return False
        time.sleep(3)


def core_check():
    """(ok, words): Home Assistant's own check of its configuration."""
    try:
        got = sv('POST', '/core/check', timeout=300)
    except SupervisorError as e:
        return False, str(e)
    if isinstance(got, dict) and got.get('result') == 'error':
        return False, str(got.get('message') or 'it does not pass')
    return True, 'it passes'


def addon_info(slug):
    return sv_try('GET', '/addons/%s/info' % slug) or {}


# ---- the units: core and addon:SLUG -------------------------------------------------------------
def norm_unit(name):
    n = str(name or '').strip()
    low = n.lower()
    if low.endswith('.service'):
        low = low[:-len('.service')]   # 1.0.227: a line written for a Linux server (ssl.service)
    if low in ('core', 'homeassistant', 'home-assistant', 'home_assistant', 'ha'):
        return 'core'
    if low == 'ssl':
        return 'ssl'                   # 1.0.225: whatever serves /ssl now (ssl_restart)
    for p in ('addon:', 'app:', 'addons:', 'apps:'):
        if low.startswith(p):
            slug = low[len(p):]
            if SLUG_RE.match(slug):
                return 'addon:' + slug
    raise Refused('%r is no unit of Home Assistant: core, or addon:SLUG (an app, e.g. '
                  'addon:%s)' % (n[:80], NGINX))


def ssl_unit():
    """1.0.225: what serves the files in /ssl now - 'core' (Home Assistant's own https), the
    NGINX proxy app's unit when it runs, or None (Home Assistant on http: nothing reads them)."""
    st = https_state()
    if st['mode'] == 'native':
        return 'core'
    ngx = st.get('nginx') or {}
    if ngx.get('state') == 'started':
        return 'addon:' + NGINX
    return None


def unit_restart(unit, verb):
    """(exit code, words) - Home Assistant (checked first) or an app restarted, then its state."""
    if unit == 'ssl':
        # one deployment of /ssl whichever way Home Assistant serves https: only that one is
        # restarted - a stopped proxy app is never started by it
        real = ssl_unit()
        if real is None:
            return 0, ('nothing serves /ssl yet (Home Assistant on http) - nothing restarted; '
                       'the files are in place for the switch to https')
        rc, words = unit_restart(real, verb)
        return rc, '%s %s' % ('Home Assistant' if real == 'core' else 'the NGINX proxy app', words)
    if unit == 'core':
        ok, words = core_check()
        if not ok:
            return 1, 'Home Assistant\'s configuration does not pass its check - not restarted: ' \
                      '%s' % words
        try:
            sv('POST', '/core/restart', timeout=CORE_WAIT_S)
        except SupervisorError as e:
            return 1, str(e)
        if not core_up():
            return 1, 'Home Assistant did not answer within %d s of its restart' % CORE_WAIT_S
        return 0, ('is running (restarted%s)' % ('' if verb == 'restart' else
                                                  ' - it has no reload'))
    slug = unit.split(':', 1)[1]
    try:
        sv('POST', '/addons/%s/restart' % slug, timeout=180)
    except SupervisorError as e:
        return 1, str(e)
    st = ''
    for _i in range(20):
        st = str((addon_info(slug) or {}).get('state') or '')
        if st == 'started':
            break
        time.sleep(1)
    if st != 'started':
        return 1, 'the app %s is %s after its restart' % (slug, st or 'in no state it says')
    return 0, 'is started'


def deploy_unit_verb(self, op):
    return unit_restart(op['unit'], op['verb'])


def op_words(op):
    if 'unit' in op and 'any' not in op:
        u = op['unit']
        if u == 'ssl':
            return 'ha ssl %s' % op['verb']
        return 'ha core %s' % op['verb'] if u == 'core' else \
            'ha apps %s %s' % (op['verb'], u.split(':', 1)[-1])
    return ORIG['op_words'](op)


def ha_op(op):
    """A command line `ha core restart|reload` or `ha apps|addons restart|reload SLUG` (as acme
    sends what a deployment says) as the unit it means - anything else as it is."""
    argv = op.get('argv') if isinstance(op, dict) else None
    if not isinstance(argv, list) or not argv or argv[0] not in ('ha', '/usr/bin/ha'):
        return op
    rest = [str(x) for x in argv[1:]]
    if len(rest) == 2 and rest[0] in ('core', 'homeassistant') and rest[1] in HA_VERBS:
        return {'unit': 'core', 'verb': rest[1]}
    if len(rest) == 2 and rest[0] == 'ssl' and rest[1] in HA_VERBS:
        return {'unit': 'ssl', 'verb': rest[1]}
    if len(rest) == 3 and rest[0] in ('apps', 'addons', 'app', 'addon') and \
            rest[1] in HA_VERBS and SLUG_RE.match(rest[2].lower()):
        return {'unit': 'addon:' + rest[2].lower(), 'verb': rest[1]}
    return op


def cmd_check(pol, op, needs):
    return ORIG['cmd_check'](pol, ha_op(op), needs)


# ---- both sides started again by the app's one process --------------------------------------------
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


# ---- what it tells about its server ---------------------------------------------------------------
_FACTS = {}


def ha_facts():
    """Home Assistant's versions (cached a minute)."""
    if _FACTS.get('at', 0) > time.time() - 60:
        return dict(_FACTS.get('v') or {})
    info = sv_try('GET', '/info', timeout=5) or {}
    core = sv_try('GET', '/core/info', timeout=5) or {}
    osi = sv_try('GET', '/os/info', timeout=5) or {}
    v = {k: str(x)[:40] for k, x in (('core', core.get('version') or info.get('homeassistant')),
                                     ('supervisor', info.get('supervisor')),
                                     ('os', osi.get('version') or info.get('hassos')),
                                     ('machine', info.get('machine')),
                                     ('port', core.get('port')), ('ssl', core.get('ssl')))
         if x not in (None, '')}
    _FACTS.update(at=time.time(), v=v)
    return dict(v)


def os_name():
    f = ha_facts()
    if f.get('os'):
        words = 'Home Assistant OS %s' % f['os']
    elif f.get('supervisor'):
        words = 'Home Assistant (Supervised)'
    else:
        words = 'Home Assistant'
    if f.get('core'):
        words += ' (Core %s)' % f['core']
    return words[:80]


def system_facts(pol=None):
    # 1.0.281: the collector wrapped (system_info gives (facts, hash) - wrapping it changed
    # nothing before)
    out = ORIG['system_facts'](pol)
    try:
        out = dict(out)
        f = ha_facts()
        out['platform'] = 'homeassistant'
        out['os'] = os_name()
        if f.get('core'):
            out['ha_core'] = f['core']
        if f.get('supervisor'):
            out['ha_supervisor'] = f['supervisor']
    except Exception:                                   # noqa: BLE001
        pass
    return out


# ---- configuration.yaml: its http: block ------------------------------------------------------------
def _indent(line):
    return len(line) - len(line.lstrip(' '))


def http_where(cfg):
    """Where Home Assistant's http: settings are -> (file, text, start, end, indent) with the
    block's lines [start, end) of that file's lines (top: the whole file, indent 0), or
    (file, text, None, None, None) when there is none yet; Refused for a shape not edited here."""
    path = os.path.join(cfg, 'configuration.yaml')
    try:
        with open(path, encoding='utf-8') as f:
            text = f.read()
    except OSError as e:
        raise Refused('Home Assistant\'s configuration.yaml could not be read: %s' % e)
    lines = text.split('\n')
    for i, line in enumerate(lines):
        m = re.match(r'http\s*:\s*(.*?)\s*$', line)
        if not m or line[:1] in (' ', '\t'):
            continue
        rest = re.sub(r'\s+#.*$', '', m.group(1))
        if rest.startswith('#'):
            rest = ''
        if not rest:
            end = i + 1
            ind = None
            while end < len(lines):
                ln = lines[end]
                if ln.strip() and not ln.lstrip().startswith('#') and _indent(ln) == 0:
                    break
                if ln.strip() and not ln.lstrip().startswith('#') and ind is None:
                    ind = _indent(ln)
                end += 1
            while end > i + 1 and not lines[end - 1].strip():
                end -= 1
            return path, text, i + 1, end, ind or 2
        inc = re.match(r'!include\s+(\S+)$', rest)
        if inc:
            sub = os.path.normpath(os.path.join(cfg, inc.group(1)))
            if not sub.startswith(os.path.normpath(cfg) + os.sep):
                raise Refused('http: is included from outside the configuration folder')
            try:
                with open(sub, encoding='utf-8') as f:
                    t2 = f.read()
            except OSError as e:
                raise Refused('http: comes from %s, which could not be read: %s' % (
                    inc.group(1), e))
            n2 = t2.rstrip('\n').split('\n') if t2.strip() else []
            return sub, t2, 0, len(n2), 0
        raise Refused('http: in configuration.yaml is written as "%s" - only a block of its own '
                      'lines (or !include FILE) is changed here; put it so and switch again'
                      % rest[:60])
    return path, text, None, None, None


def http_values(cfg):
    """{key: value} of the http: block, for what is read here (strings; lists as lists)."""
    try:
        path, text, start, end, ind = http_where(cfg)
    except Exception:                                   # noqa: BLE001
        return {}
    if start is None:
        return {}
    lines = text.split('\n')[start:end]
    out, key = {}, None
    for ln in lines:
        s = ln.split(' #', 1)[0].rstrip()
        if not s.strip() or s.strip().startswith('#'):
            continue
        m = re.match(r'(\s*)([A-Za-z_]+)\s*:\s*(.*)$', s)
        if m and _indent(s) == ind:
            key = m.group(2)
            v = m.group(3).strip().strip('"\'')
            out[key] = v if v else []
            continue
        m = re.match(r'\s*-\s*(.+)$', s)
        if m and key and isinstance(out.get(key), list):
            out[key].append(m.group(1).strip().strip('"\''))
    return out


# ---- 1.0.234: Home Assistant 2026.8 and later keep the http setup in .storage/http -------------
# (its http: block of configuration.yaml read once, then left unread - "yaml_migration_done");
# the setup written there while Home Assistant is stopped, it reads it when it starts
def http_store(cfg):
    """(path, its JSON) of .storage/http when Home Assistant keeps the http setup there, else
    None (an older one: configuration.yaml's http: block is what counts)."""
    path = os.path.join(cfg, '.storage', 'http')
    try:
        with open(path, encoding='utf-8') as f:
            d = json.load(f)
    except (OSError, ValueError):
        return None
    data = d.get('data') if isinstance(d, dict) else None
    if not isinstance(data, dict) or not data.get('yaml_migration_done') or \
            not isinstance(data.get('stable'), dict):
        return None
    return path, d


def store_values(cfg):
    """{key: value} of MANAGED as Home Assistant keeps them in .storage/http - None when it
    keeps them in configuration.yaml."""
    got = http_store(cfg)
    if not got:
        return None
    stb = got[1]['data']['stable']
    return {k: stb[k] for k in MANAGED if k in stb}


def store_text(d, values):
    """.storage/http with the keys of MANAGED taken out and `values` put in (not written)."""
    d = json.loads(json.dumps(d))
    stb = d['data']['stable']
    for k in MANAGED:
        if k != 'server_port':
            stb.pop(k, None)
    for k, v in (values or {}).items():
        if k == 'server_port' and str(v).isdigit():
            v = int(v)
        elif k == 'use_x_forwarded_for' and isinstance(v, str):
            v = v.lower() == 'true'
        if k == 'server_host':
            continue                    # 1.0.236: Home Assistant's http does not start with it
        stb[k] = v
    # 1.0.238: Home Assistant's http does not start without server_port in .storage/http - it
    # is never taken out, and put back as 8123 when it is missing
    if not isinstance(stb.get('server_port'), int):
        stb['server_port'] = 8123
    return json.dumps(d, indent=2, ensure_ascii=False)


class Busy(Exception):
    """The Supervisor would not stop Home Assistant (another job of it runs) - nothing written."""


def core_job():
    """1.0.240: the name of a job of the Supervisor on Home Assistant that has not ended (a
    start, stop, restart, update) - '' when none. Another one is refused while it runs."""
    got = sv_try('GET', '/jobs/info', timeout=15) or {}

    def walk(js):
        for j in js if isinstance(js, list) else []:
            if not isinstance(j, dict):
                continue
            if not j.get('done') and str(j.get('name') or '').startswith('home_assistant_core'):
                return str(j.get('name'))
            r = walk(j.get('child_jobs'))
            if r:
                return r
        return ''
    return walk(got.get('jobs') if isinstance(got, dict) else [])


def _settle(wait, expect=None):
    """The Supervisor's job on Home Assistant ended and Home Assistant answers - within `wait`
    seconds, asked every few seconds (a slow start is waited for, never blocked on)."""
    end = time.time() + wait
    time.sleep(float(os.environ.get('ACME_HA_SETTLE_S') or 5))
    while core_job():
        if time.time() >= end:
            return False
        time.sleep(5)
    return core_up(max(5, int(end - time.time())), expect)


_SAY = {'fn': None}


def _say(words, level='info'):
    """1.0.245: a step of the switch running now (where a long wait is) - the panel shows it."""
    fn = _SAY.get('fn')
    if fn:
        try:
            fn(words, level)
        except Exception:                               # never stops the switch
            pass


def _down(wait):
    """Home Assistant stopped: the Supervisor's job on it ended and its http answers no more."""
    end = time.time() + wait
    while time.time() < end:
        if not core_job() and not core_answer(3):
            return True
        time.sleep(3)
    return False


def _norm(v):
    if isinstance(v, (list, tuple)):
        return sorted(str(x).strip().lower() for x in v)
    if v is None:
        return None
    return str(v).strip().lower()


def store_kept(path, text):
    """Home Assistant kept what was written: the keys acme-agent manages read back the same
    (it may write the file again in its own order, with keys of its own - that is no change)."""
    try:
        with open(path, encoding='utf-8') as f:
            now = json.load(f)['data']['stable']
        want = json.loads(text)['data']['stable']
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return all(_norm(now.get(k)) == _norm(want.get(k)) for k in MANAGED)


def _store_expect(text):
    """1.0.250: (port, tls) Home Assistant answers on with the setup `text` - None when unread."""
    try:
        stb = json.loads(text)['data']['stable']
        return int(stb.get('server_port') or 8123), bool(stb.get('ssl_certificate'))
    except (ValueError, KeyError, TypeError):
        return None


def store_write(path, text, wait=CORE_WAIT_S):
    """.storage/http written while Home Assistant is stopped -> it came back and kept it (bool).
    Written while it runs, Home Assistant writes its own copy over it when it stops (1.0.240's
    restart was undone so). 1.0.243: stop and start asked and never blocked on (a slow Home
    Assistant held such calls for minutes) - their end watched; Busy, nothing written, when a
    job of the Supervisor on it runs, the stop is refused or it does not stop."""
    busy = core_job()
    if busy:
        raise Busy('the Supervisor runs %s' % busy)
    try:
        with open(path, encoding='utf-8') as f:
            old = f.read()
    except OSError:
        old = None
    try:
        sv('POST', '/core/stop', timeout=20)
    except SupervisorError as e:
        if 'could not be reached' not in str(e):        # refused: nothing stops
            raise Busy(str(e))
    _say('waiting until Home Assistant has stopped (up to %d s)' % wait)
    if not _down(wait):
        sv_try('POST', '/core/start', timeout=20)
        raise Busy('Home Assistant did not stop within %d s' % wait)
    write_text(path, text)
    _say('Home Assistant stopped, its http setup written; it starts again - waiting until it '
         'answers (up to %d s)' % wait, 'ok')
    try:
        sv('POST', '/core/start', timeout=20)
    except SupervisorError as e:
        if 'could not be reached' not in str(e):        # refused: started as it was
            if old is not None:
                write_text(path, old)
            sv_try('POST', '/core/start', timeout=20)
            raise Busy(str(e))
    expect = _store_expect(text)
    if not _settle(wait, expect):
        _say('Home Assistant did not answer within %d s of its start%s' % (
            wait, ' on port %d' % expect[0] if expect else ''), 'bad')
        return False
    ok = store_kept(path, text)
    _say('Home Assistant answers and kept the setup' if ok else
         'Home Assistant answers but its http setup is not the one written', 'ok' if ok else 'bad')
    return ok


def http_edit(cfg, values):
    """The http: block's keys of MANAGED taken out and `values` (key -> str or list) put in
    -> {'file', 'before' (its text), 'removed' (the lines taken out), 'after'} - not written."""
    path, text, start, end, ind = http_where(cfg)
    lines = text.split('\n')
    if start is None:
        block_lines, ind = [], 2
        head = lines[:]
        while head and not head[-1].strip():
            head.pop()
        tail = []
        prefix = head + ['', 'http:']
    else:
        block_lines = lines[start:end]
        prefix, tail = lines[:start], lines[end:]
    kept, removed, skip_at = [], [], None
    for ln in block_lines:
        s = ln.strip()
        if skip_at is not None:
            if s and (_indent(ln) > skip_at or (_indent(ln) == skip_at and s.startswith('- '))):
                removed.append(ln)
                continue
            if not s:
                continue
            skip_at = None
        m = re.match(r'\s*([A-Za-z_]+)\s*:', ln)
        if m and _indent(ln) == ind and m.group(1) in MANAGED:
            removed.append(ln)
            skip_at = ind
            continue
        if s == MARK.strip() or s.startswith(MARK + ':'):
            continue
        kept.append(ln)
    while kept and not kept[-1].strip():
        kept.pop()
    pad = ' ' * ind
    add = []
    if values:
        add.append(pad + MARK + ': ' + time.strftime('%Y-%m-%d %H:%M'))
    for k in MANAGED:
        if k not in values:
            continue
        v = values[k]
        if isinstance(v, list):
            add.append('%s%s:' % (pad, k))
            add += ['%s  - %s' % (pad, x) for x in v]
        elif isinstance(v, bool):
            add.append('%s%s: %s' % (pad, k, 'true' if v else 'false'))
        else:
            add.append('%s%s: %s' % (pad, k, v))
    block = kept + add
    if start is None and not block:
        new = text
    elif start is None:
        new = '\n'.join(prefix + block) + '\n'
    elif start == 0 and ind == 0:
        new = '\n'.join(block) + ('\n' if block else '')
        new += '\n'.join(tail).lstrip('\n') if any(x.strip() for x in tail) else ''
    else:
        if not block:                                   # an empty http: block would be null
            block = [pad + '# acme-agent: nothing of its own here']
            # http: with no keys left is valid YAML (null) - Home Assistant takes it as defaults
        new = '\n'.join(prefix + block + ([''] if tail and tail[0].strip() else []) + tail)
    return {'file': path, 'before': text, 'removed': removed, 'after': new}


def removed_values(removed):
    """The http: lines taken out, read back to {key: value} (to put back as they were)."""
    out, key = {}, None
    for ln in removed or []:
        s = ln.split(' #', 1)[0].rstrip()
        m = re.match(r'\s*([A-Za-z_]+)\s*:\s*(.*)$', s)
        if m and not s.strip().startswith('- '):
            key = m.group(1)
            v = m.group(2).strip()
            if v.lower() in ('true', 'false'):
                out[key] = v.lower() == 'true'
            else:
                out[key] = v if v else []
            continue
        m = re.match(r'\s*-\s*(.+)$', s)
        if m and key and isinstance(out.get(key), list):
            out[key].append(m.group(1).strip())
    return out


def write_text(path, text):
    tmp = '%s.acme-%s' % (path, secrets.token_hex(4))
    st = None
    try:
        st = os.stat(path)
    except OSError:
        pass
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    if st:
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
            os.chmod(tmp, st.st_mode & 0o7777)
        except OSError:
            pass
    os.replace(tmp, path)


def backup(path, text):
    d = os.path.join(HA_DATA, 'backup')
    os.makedirs(d, exist_ok=True)
    fn = os.path.join(d, '%s.%s' % (os.path.basename(path), time.strftime('%Y%m%d-%H%M%S')))
    with open(fn, 'w', encoding='utf-8') as f:
        f.write(text)
    old = sorted(x for x in os.listdir(d) if x.startswith(os.path.basename(path) + '.'))
    for x in old[:-20]:
        try:
            os.unlink(os.path.join(d, x))
        except OSError:
            pass
    return fn


# ---- HTTPS for Home Assistant -------------------------------------------------------------------
def cert_files(cert, key):
    """(facts, problem) of the certificate and key the switch would use."""
    cp = os.path.join(HA_SSL, cert) if not cert.startswith('/') else cert
    kp = os.path.join(HA_SSL, key) if not key.startswith('/') else key
    for p, what in ((cp, 'the certificate'), (kp, 'its key')):
        if not os.path.isfile(p):
            return None, '%s is not in %s yet (%s) - let acme deploy it there first' % (
                what, HA_SSL, p)
    try:
        with open(cp) as f:
            pem = f.read()
        facts = A.cert_facts(pem)
    except Exception as e:                              # noqa: BLE001
        return None, 'the certificate %s could not be read: %s' % (cp, e)
    try:
        pub_c = A._openssl(['x509', '-noout', '-pubkey'], pem)
        with open(kp) as f:
            pub_k = A._openssl(['pkey', '-pubout'], f.read())
        if pub_c.strip() != pub_k.strip():
            return None, 'the key %s is not the key of the certificate %s' % (kp, cp)
    except Exception as e:                              # noqa: BLE001
        return None, 'the key %s could not be read: %s' % (kp, e)
    facts = dict(facts, cert_path=cp, key_path=kp)
    return facts, ''


def _cert_holds(names, domain):
    """1.0.250: `domain` is one of the certificate's names (*.example.net: one label more)."""
    d = domain.strip().lower().rstrip('.')
    for n in names:
        n = str(n).strip().lower().rstrip('.')
        if n == d or (n.startswith('*.') and d.count('.') == n.count('.')
                      and d.split('.', 1)[1] == n[2:]):
            return True
    return False


def https_state():
    """What HTTPS of Home Assistant is now -> {mode, port, ssl, nginx, ...}."""
    cfg = config_dir()
    sv_ = store_values(cfg)
    vals = sv_ if sv_ is not None else http_values(cfg)
    st = _jload(state_file(), {})
    ngx = addon_info(NGINX) if os.environ.get('SUPERVISOR_TOKEN') else {}
    port = int(vals.get('server_port') or 8123) if str(vals.get('server_port') or '8123').isdigit() \
        else 8123
    mode = 'http'
    if vals.get('ssl_certificate'):
        mode = 'native'
    elif ngx.get('state') == 'started' and vals.get('use_x_forwarded_for') in ('true', True):
        mode = 'nginx'
    host = vals.get('server_host')
    closed = (port != 8123) or (host and (host == HA_INSIDE or host == [HA_INSIDE]))
    out = {'mode': mode, 'port': port, 'closed_8123': bool(closed),
           'ssl_certificate': vals.get('ssl_certificate') or '',
           'nginx': {'installed': bool(ngx), 'state': ngx.get('state') or '',
                     'options': {k: (ngx.get('options') or {}).get(k) for k in
                                 ('domain', 'certfile', 'keyfile')} if ngx else {}},
           'switched': st.get('switched') or None, 'job': _job_settled(st, mode),
           'config': os.path.join(cfg, '.storage', 'http') if sv_ is not None else
           os.path.join(cfg, 'configuration.yaml')}
    return out


_JOB = {'lock': threading.Lock(), 'run': None}


def _job_alive(st):
    """1.0.235: a switch shown running only while it runs in this process - one cut short (the
    app updated or restarted in the middle) is told so, never "switching..." for ever."""
    job = st.get('job') or None
    # 1.0.245: and one running longer than any of its waits can take (30 min) - never a
    # "switching..." the panel cannot get out of
    if isinstance(job, dict) and job.get('state') == 'running' and (
            not _JOB['lock'].locked() or time.time() - float(job.get('at') or 0) > 1800):
        job = dict(job, state='interrupted')
        job['steps'] = list(job.get('steps') or []) + [{
            'at': round(time.time(), 1), 'level': 'warn',
            'words': 'the switch was cut short (the app restarted) - check the state above and '
                     'switch again if needed'}]
        st['job'] = job
        _jsave(state_file(), st)
    return job


def _job_settled(st, mode):
    """1.0.242: a switch cut short whose mode is the one now in place is done - its setup was
    written before the app restarted, nothing is to be switched again."""
    job = _job_alive(st)
    # 1.0.244: also one put back that Home Assistant has all the same (it wrote the new setup
    # back over the one put back) - what was asked for is in place
    if isinstance(job, dict) and job.get('state') in ('interrupted', 'rolled-back') and \
            job.get('mode') == mode and mode != 'http':
        job = dict(job, state='done')
        job['steps'] = list(job.get('steps') or []) + [{
            'at': round(time.time(), 1), 'level': 'ok',
            'words': 'it is in place all the same - Home Assistant runs as asked, nothing to '
                     'switch again'}]
        st['job'] = job
        _jsave(state_file(), st)
    return job


def _job_save(job):
    st = _jload(state_file(), {})
    st['job'] = job
    _jsave(state_file(), st)


def https_switch(mode, domain='', cert='fullchain.pem', key='privkey.pem', close=True,
                 wait=CORE_WAIT_S, sync=False):
    """Home Assistant on https: mode 'nginx' (the NGINX proxy app on 443 and 80, Home Assistant
    behind it - only the app restarted when the certificate is renewed), 'native' (Home
    Assistant itself on 443, port 80 sent on by this app) or 'http' (back to 8123). Runs in a
    thread; its steps in the state file (job). Refused at once when it cannot begin."""
    if mode not in ('nginx', 'native', 'http'):
        raise Refused('the mode is nginx, native or http')
    if not os.environ.get('SUPERVISOR_TOKEN'):
        raise Refused('the Supervisor is not reachable from here')
    facts = None
    if mode != 'http':
        facts, problem = cert_files(cert, key)
        if problem:
            raise Refused(problem)
        names = list(facts.get('sans') or [])
        domain = (domain or (names[0] if names else '')).strip().lower()
        if not domain or not A.DNS_RE.match(domain) or domain.startswith('*'):
            raise Refused('a name of Home Assistant (its domain) - one of the certificate\'s')
        # 1.0.250: and one the certificate holds - 1.0.249 took any name (test.example.net on a
        # certificate for ha.example.net: "done", and https on the real name gone)
        if names and not _cert_holds(names, domain):
            raise Refused('the certificate in %s is not for %s - it holds %s' % (
                HA_SSL, domain, ', '.join(names[:6])))
    if http_store(config_dir()) is None:
        http_where(config_dir())                        # its shape checked before it begins
    if not _JOB['lock'].acquire(False):
        raise Refused('a switch runs already - wait for it to end')
    job = {'id': secrets.token_hex(6), 'mode': mode, 'domain': domain, 'at': time.time(),
           'state': 'running', 'steps': []}
    _job_save(job)

    def go():
        try:
            _switch(job, mode, domain, facts, close, wait)
        except Exception as e:                          # noqa: BLE001
            _step(job, 'it stopped: %s' % e, 'bad')
            job['state'] = 'failed'
        finally:
            job['ended'] = time.time()
            _job_save(job)
            _JOB['lock'].release()
    if sync:
        go()
    else:
        threading.Thread(target=go, daemon=True).start()
    return job


def _step(job, words, level='info'):
    job['steps'].append({'at': round(time.time(), 1), 'level': level, 'words': str(words)[:400]})
    _job_save(job)
    try:
        A.audit(op='ha-https', ok=level != 'bad', said=str(words)[:300])
    except Exception:                                   # noqa: BLE001
        pass


def _switch(job, mode, domain, facts, close, wait):
    cfg = config_dir()
    st = _jload(state_file(), {})
    before_vals = (st.get('switched') or {}).get('before')
    # the http: settings as they were before acme-agent's first switch: kept to go back to
    store = http_store(cfg)
    if before_vals is None:
        if store:
            before_vals = store_values(cfg) or {}
        else:
            probe = http_edit(cfg, {})
            before_vals = removed_values(probe['removed'])
    was = st.get('switched') or {}
    if mode == 'http':
        values = dict(before_vals)                      # the http: settings as they were
    elif mode == 'native':
        values = {'server_port': str(HTTPS_PORT), 'ssl_certificate': facts['cert_path'],
                  'ssl_key': facts['key_path']}
    else:
        values = {'use_x_forwarded_for': True, 'trusted_proxies': list(TRUSTED_PROXIES)}
        if close:
            values['server_host'] = [HA_INSIDE]
    # 1.0.231: the proxy app as it was - a switch that does not go through stops it again, never
    # leaves it running in front of a Home Assistant not set up for it (400 Bad Request)
    nginx_was = (addon_info(NGINX) or {}).get('state')
    # 1.0.250: on .storage/http the NGINX app starts after Home Assistant came back off 443 (in
    # _switch_store_run) - from "https by Home Assistant itself" 443 was Home Assistant's and
    # 80 this app's redirect: the start was refused ("port 80 is already in use")
    if mode == 'nginx' and not store:
        _nginx_up(job, domain, facts)
    if store:
        # 1.0.236: on .storage/http the user's own settings kept (server_port, ...) - only what
        # the mode needs changed; server_host is refused there (Home Assistant's http does not
        # start), so port 8123 stays open on such a Home Assistant
        values = dict(before_vals or {}, **{k: v for k, v in values.items()
                                            if k != 'server_host'})
        # 1.0.247: proxies the user trusts besides the NGINX app's kept on the way back
        # (the state before the first switch may not have them - added later by hand)
        # 1.0.248: on every switch - to the proxy too (1.0.247 dropped them there: the NGINX
        # app's list was written in place of the one Home Assistant had)
        cur = store_values(cfg) or {}
        have = cur.get('trusted_proxies')
        have = have if isinstance(have, list) else ([have] if have else [])
        keep = list(values.get('trusted_proxies') or [])
        own = [x for x in have if x not in TRUSTED_PROXIES and x not in keep]
        if own:
            values['trusted_proxies'] = keep + own
            values['use_x_forwarded_for'] = True
        if mode != 'native':
            values.pop('ssl_certificate', None)
            values.pop('ssl_key', None)
            # 1.0.249: off Home Assistant's own https its port goes back to 8123 (or the one it
            # had before the first switch) - store_text never takes server_port out, so 443
            # was left there when the state before did not name it
            port = str((before_vals or {}).get('server_port') or '8123')
            values['server_port'] = int(port) if port.isdigit() and int(port) != HTTPS_PORT \
                else 8123
        if mode == 'nginx':
            values.pop('server_host', None)
            if close:
                _step(job, 'port 8123 stays open: Home Assistant 2026.8 and later do not take a '
                           'listening address from acme-agent', 'warn')
            close = False
        return _switch_store(job, mode, domain, close, wait, store, values, before_vals, was,
                             nginx_was, facts)
    edit = http_edit(cfg, values)
    if edit['after'] != edit['before']:
        kept = backup(edit['file'], edit['before'])
        write_text(edit['file'], edit['after'])
        _step(job, '%s changed (the one before kept as %s)' % (edit['file'], kept), 'ok')
    ok, words = core_check()
    if not ok:
        write_text(edit['file'], edit['before'])
        _step(job, 'Home Assistant\'s check refused the change - put back: %s' % words, 'bad')
        _nginx_back(job, mode, nginx_was)
        job['state'] = 'failed'
        return
    _step(job, 'Home Assistant\'s check: %s' % words, 'ok')
    # the Supervisor told where Home Assistant answers (its watchdog, its API proxy)
    core_opts = {'port': HTTPS_PORT, 'ssl': True} if mode == 'native' else \
        {'port': 8123, 'ssl': False}
    sv_try('POST', '/core/options', core_opts)
    st = _jload(state_file(), {})
    st['redirect'] = mode == 'native'
    _jsave(state_file(), st)
    _kick_redirect()
    _step(job, 'Home Assistant restarts (it takes a minute or two)')
    try:
        sv('POST', '/core/restart', timeout=wait)
    except SupervisorError as e:
        _step(job, str(e), 'warn')
    if not core_up(wait) or not _answers(mode, domain):
        _step(job, 'Home Assistant does not answer as it should - everything put back', 'bad')
        write_text(edit['file'], edit['before'])
        sv_try('POST', '/core/options', {'port': int(was.get('port') or 8123),
                                         'ssl': was.get('mode') == 'native'})
        st = _jload(state_file(), {})
        st['redirect'] = was.get('mode') == 'native'
        _jsave(state_file(), st)
        _kick_redirect()
        _nginx_back(job, mode, nginx_was)
        sv_try('POST', '/core/restart', timeout=wait)
        core_up(wait)
        job['state'] = 'rolled-back'
        return
    st = _jload(state_file(), {})
    st['switched'] = {'mode': mode, 'domain': domain, 'at': time.time(),
                      'port': HTTPS_PORT if mode == 'native' else 8123, 'before': before_vals,
                      'closed': bool(close) or mode == 'native'}
    if mode == 'http':
        st['switched'] = {'mode': 'http', 'at': time.time(), 'before': before_vals}
    _jsave(state_file(), st)
    if mode != 'nginx' and (addon_info(NGINX) or {}).get('state') == 'started' and \
            (st.get('nginx_ours') or mode == 'http'):
        _nginx_stop()
        _step(job, 'the NGINX proxy app stopped (not needed now)', 'ok')
    words = {'nginx': 'https://%s (port 443) through the NGINX proxy app; port 80 sends on to it'
                      % domain + ('; port 8123 is closed to the network' if close else ''),
             'native': 'https://%s - Home Assistant itself on port 443; port 80 sends on to it; '
                       'port 8123 is closed' % domain,
             'http': 'Home Assistant is back on http, port 8123'}[mode]
    _step(job, words, 'ok')
    job['state'] = 'done'


def _redirect(on):
    st = _jload(state_file(), {})
    st['redirect'] = bool(on)
    _jsave(state_file(), st)
    _kick_redirect()


def _switch_store(job, *a):
    """1.0.245: the steps of the long waits inside it written to the job as they happen."""
    _SAY['fn'] = lambda words, level: _step(job, words, level)
    try:
        return _switch_store_run(job, *a)
    finally:
        _SAY['fn'] = None


def _switch_store_run(job, mode, domain, close, wait, store, values, before_vals, was, nginx_was,
                      facts=None):
    """1.0.234: the switch on a Home Assistant that keeps its http setup in .storage/http.
    1.0.250: the ports in order - to "native" the NGINX app is stopped before Home Assistant
    starts on 443 (1.0.249: its http failed, "address in use"); to "nginx" the app starts after
    Home Assistant came back off 443 and this app's redirect left 80; put back, it runs again
    as it ran before."""
    path, d = store
    before = json.dumps(d, indent=2, ensure_ascii=False)
    kept = backup(path, before)
    if mode == 'native' and (addon_info(NGINX) or {}).get('state') == 'started':
        _nginx_stop()
        _step(job, 'the NGINX proxy app stopped first (it holds 443 and 80, which Home Assistant '
                   'and this app take now)', 'ok')
    elif mode == 'http' and (addon_info(NGINX) or {}).get('state') == 'started':
        # 1.0.251: before Home Assistant comes back without the proxy setup - in 1.0.250 the
        # proxy ran on for some 15 s in front of it (400, "not set-up for reverse proxies")
        _nginx_stop()
        _step(job, 'the NGINX proxy app stopped first (Home Assistant answers without it now)',
              'ok')
    core_opts = {'port': HTTPS_PORT, 'ssl': True} if mode == 'native' else \
        {'port': 8123, 'ssl': False}
    sv_try('POST', '/core/options', core_opts)
    _redirect(mode == 'native')
    new_text = store_text(d, values)
    # 1.0.250: only another name on the proxy (its http setup the same) - the NGINX app gets the
    # name, Home Assistant is not restarted (1.0.249 stopped and started it for nothing)
    if mode == 'nginx' and was.get('mode') == 'nginx' and store_kept(path, new_text):
        _step(job, 'Home Assistant\'s http setup stays as it is - only the NGINX proxy app gets '
                   'the new name; Home Assistant is not restarted', 'ok')
        came = True
    else:
        came = None
        _step(job, 'Home Assistant stops, its http setup (%s) is changed - the one before kept as '
                   '%s - and it starts again (a few minutes on a big one)' % (path, kept))
    try:
        if came is None:
            came = store_write(path, new_text, wait)
    except Busy as e:
        _step(job, 'Home Assistant could not be stopped - the Supervisor runs another job of it '
                   '(%s); nothing changed - switch again when it has ended' % e, 'bad')
        sv_try('POST', '/core/options', {'port': int(was.get('port') or 8123),
                                         'ssl': was.get('mode') == 'native'})
        _redirect(was.get('mode') == 'native')
        _nginx_back(job, mode, nginx_was)
        _nginx_again(job, nginx_was)                    # 1.0.250: stopped first for "native"
        job['state'] = 'failed'
        return
    why = '' if came else 'Home Assistant did not come back with the new setup in %d s, or ' \
        'wrote another over it' % wait
    if not why and mode == 'nginx':
        try:
            _nginx_up(job, domain, facts)
        except SupervisorError as e:
            why = 'the NGINX proxy app did not start (%s)' % e
    if not why and not _answers(mode, domain):
        why = _ANS['why'] or 'https on port 443 did not answer (or answered an error) within ' \
            '%d s' % int(os.environ.get('ACME_HA_ANSWER_WAIT') or 300)
    if why:
        _step(job, '%s - everything put back' % why, 'bad')
        sv_try('POST', '/core/options', {'port': int(was.get('port') or 8123),
                                         'ssl': was.get('mode') == 'native'})
        _nginx_back(job, mode, nginx_was)
        _redirect(was.get('mode') == 'native')
        try:
            store_write(path, before, min(wait, 300))   # 1.0.247: shorter when put back
        except Busy as e:
            _step(job, 'Home Assistant could not be stopped to put it back (%s) - its http setup '
                       'before is kept as %s' % (e, kept), 'bad')
        _nginx_again(job, nginx_was)
        job['state'] = 'rolled-back'
        return
    st = _jload(state_file(), {})
    st['switched'] = {'mode': mode, 'domain': domain, 'at': time.time(),
                      'port': HTTPS_PORT if mode == 'native' else 8123, 'before': before_vals,
                      'closed': bool(close) or mode == 'native', 'store': True}
    if mode == 'http':
        st['switched'] = {'mode': 'http', 'at': time.time(), 'before': before_vals,
                          'store': True}
    _jsave(state_file(), st)
    ngx = addon_info(NGINX) or {}
    if mode != 'nginx' and ngx and (ngx.get('state') == 'started' or ngx.get('boot') == 'auto'):
        # 1.0.250: also when it does not run - a switch to the proxy that failed left it on
        # boot auto, and it stood before Home Assistant after the next start (400)
        _nginx_stop()
        _step(job, 'the NGINX proxy app stopped and left off at start (not needed now)', 'ok')
    _step(job, {'nginx': 'https://%s (port 443) through the NGINX proxy app; port 80 sends on to '
                         'it' % domain + ('; port 8123 is closed to the network' if close else ''),
                'native': 'https://%s - Home Assistant itself on port 443; port 80 sends on to '
                          'it; port 8123 is closed' % domain,
                'http': 'Home Assistant is back on http, port 8123'}[mode], 'ok')
    job['state'] = 'done'


def _nginx_stop():
    """1.0.247: the NGINX proxy app stopped and left off at the next start of the machine
    (boot manual) - started again by itself it stood before a Home Assistant no longer set up
    for it (400 Bad Request). A switch to the proxy sets boot auto again (_nginx_up)."""
    sv_try('POST', '/addons/%s/options' % NGINX, {'boot': 'manual'}, timeout=30)
    sv_try('POST', '/addons/%s/stop' % NGINX, timeout=60)


def _nginx_back(job, mode, was):
    """A switch to the proxy that did not go through: the app stopped again unless it ran before.
    1.0.250: also when its start failed - boot manual again (it was set to auto before)."""
    if mode == 'nginx' and was != 'started':
        ngx = addon_info(NGINX) or {}
        if ngx.get('state') == 'started' or ngx.get('boot') == 'auto':
            _nginx_stop()
            _step(job, 'the NGINX proxy app stopped again (it did not run before)', 'ok')


def _nginx_again(job, was):
    """1.0.250: put back - the NGINX app runs again when it ran before the switch (a switch to
    "native" stopped it first)."""
    if was != 'started' or (addon_info(NGINX) or {}).get('state') == 'started':
        return
    sv_try('POST', '/addons/%s/options' % NGINX, {'boot': 'auto'}, timeout=30)
    try:
        sv('POST', '/addons/%s/start' % NGINX, timeout=180)
        _step(job, 'the NGINX proxy app runs again, as before', 'ok')
    except SupervisorError as e:
        _step(job, 'the NGINX proxy app could not be started again: %s' % e, 'bad')


def _nginx_up(job, domain, facts):
    info = addon_info(NGINX)
    if not info:
        _step(job, 'the NGINX Home Assistant SSL proxy app is installed (from the official '
                   'store)')
        sv('POST', '/store/addons/%s/install' % NGINX, timeout=900)
        info = addon_info(NGINX)
        st = _jload(state_file(), {})
        st['nginx_ours'] = True
        _jsave(state_file(), st)
    opts = dict(info.get('options') or {})
    rel = lambda p: os.path.relpath(p, HA_SSL) if p.startswith(HA_SSL.rstrip('/') + '/') else p
    opts.update(domain=domain, certfile=rel(facts['cert_path']), keyfile=rel(facts['key_path']))
    opts.setdefault('hsts', 'max-age=31536000; includeSubDomains')
    opts.setdefault('cloudflare', False)
    opts.setdefault('customize', {'active': False, 'default': 'nginx_proxy_default*.conf',
                                  'servers': 'nginx_proxy/*.conf'})
    sv('POST', '/addons/%s/options' % NGINX, {'options': opts, 'boot': 'auto',
                                              'network': {'443/tcp': HTTPS_PORT,
                                                          '80/tcp': REDIRECT_PORT}})
    _step(job, 'the NGINX proxy app: %s, certificate %s, ports 443 and 80' % (
        domain, opts['certfile']), 'ok')
    if info.get('state') == 'started':
        sv('POST', '/addons/%s/restart' % NGINX, timeout=180)
    else:
        sv('POST', '/addons/%s/start' % NGINX, timeout=180)
    _step(job, 'the NGINX proxy app started', 'ok')


_ANS = {'why': ''}


def _answers(mode, domain):
    """Home Assistant answers as the mode says: https on 443 (with the certificate's name).
    1.0.251: through the proxy, an NGINX app that stopped or failed after its start ends the
    wait at once (1.0.250 waited the whole 300 s for an app that had failed in 2 s)."""
    _ANS['why'] = ''
    if mode == 'http':
        return True
    begun, down = time.time(), 0
    # 1.0.239: a Home Assistant with many integrations answers through the proxy minutes
    # after it started - 90 s put a working switch back
    end = time.time() + int(os.environ.get('ACME_HA_ANSWER_WAIT') or 300)
    # 1.0.244: asked on this machine and, when it does not answer there, by its name - the
    # way people reach it (127.0.0.1 is not where the proxy app listens on every machine)
    hosts = [os.environ.get('ACME_HA_HOST') or '127.0.0.1']
    if domain and not os.environ.get('ACME_HA_HOST'):
        hosts.append(domain)
    while time.time() < end:
        for host in hosts:
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((host, HTTPS_PORT), timeout=10) as s:
                    with ctx.wrap_socket(s, server_hostname=domain) as t:
                        t.sendall(('GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n'
                                   % domain).encode())
                        first = t.recv(64).decode('latin-1', 'replace')
                        # 1.0.229: an answer, and not an error (400: the proxy not trusted)
                        m = re.match(r'HTTP/1\.\d (\d{3})', first)
                        if m and int(m.group(1)) < 400:
                            return True
            except OSError:
                pass
        if mode == 'nginx' and time.time() - begun > float(os.environ.get('ACME_HA_NGINX_GRACE') or 10):
            st = (addon_info(NGINX) or {}).get('state')
            down = down + 1 if st in ('error', 'stopped') else 0
            if down >= 2:
                _ANS['why'] = 'the NGINX proxy app stopped after its start (state %s - its log ' \
                    'says why: Settings > Apps > NGINX Home Assistant SSL proxy > Log)' % st
                return False
        time.sleep(3)
    return False


def _kick_redirect():
    """The redirect process started again by the runner (it reads the state as root, binds
    port 80 and gives root up - it cannot bind again later)."""
    try:
        with open(os.path.join(A.RUN, 'redirect.pid')) as f:
            os.kill(int(f.read().strip()), signal.SIGTERM)
    except (OSError, ValueError):
        pass


# ---- port 80 sent on to https (native mode) -------------------------------------------------------
def redirect_main():
    st = _jload(state_file(), {})
    if not st.get('redirect'):
        while True:                                     # nothing to do until the state says so
            time.sleep(30)
            if _jload(state_file(), {}).get('redirect'):
                return 0                                # started again, now binding port 80
    import http.server
    port = HTTPS_PORT

    class H(http.server.BaseHTTPRequestHandler):
        server_version = 'acme-agent'
        sys_version = ''

        def do_GET(self):
            host = (self.headers.get('Host') or '').split(':')[0].strip() or \
                str((_jload(state_file(), {}).get('switched') or {}).get('domain') or '')
            if not re.match(r'[A-Za-z0-9.-]{1,253}\Z', host):
                self.send_error(400)
                return
            path = self.path if self.path.startswith('/') else '/'
            loc = 'https://%s%s%s' % (host, '' if port == 443 else ':%d' % port, path)
            self.send_response(301)
            self.send_header('Location', loc)
            self.send_header('Content-Length', '0')
            self.end_headers()
        do_HEAD = do_GET

        def log_message(self, *a):
            pass

    class S(http.server.ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True
    srv = S(('0.0.0.0', REDIRECT_PORT), H)
    _drop_root()
    srv.serve_forever()
    return 0


def _drop_root():
    if os.geteuid() != 0:
        return
    import pwd
    pw = pwd.getpwnam('nobody')
    os.setgroups([])
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)


# ---- the discovery ----------------------------------------------------------------------------------
def discover_kinds():
    return DISCOVER_HA


def discover_ha(pol, kinds):
    D = A._Disc(pol)
    for k in kinds:
        if D.late():
            D.skipped.append({'kind': k, 'why': 'the discovery took too long'})
            continue
        try:
            {'homeassistant': _d_homeassistant, 'nginxproxy': _d_nginxproxy,
             'files': A.DISCOVER_LINUX_FN['files']}[k](D)
        except Exception as e:                          # noqa: BLE001
            D.skipped.append({'kind': k, 'why': 'it could not be read: %s' % A._dtext(e, 200)})
    certs = sorted(D.certs.values(), key=lambda c: (c.get('not_after') or 0))
    out = {'found': D.found, 'certs': certs, 'skipped': D.skipped,
           'suite': {'name': 'Home Assistant', 'version': ha_facts().get('core') or ''}}
    try:
        out['ha'] = {k: v for k, v in https_state().items() if k in ('mode', 'port', 'closed_8123')}
    except Exception:                                   # noqa: BLE001
        pass
    return out


def _d_homeassistant(D):
    cfg = config_dir()
    path = os.path.join(cfg, 'configuration.yaml')
    if not os.path.isfile(path):
        return
    v = http_values(cfg)
    port = int(v['server_port']) if str(v.get('server_port') or '').isdigit() else 8123
    files = []
    if v.get('ssl_certificate'):
        files.append(('cert', v['ssl_certificate'], 'pem'))
    if v.get('ssl_key'):
        files.append(('key', v['ssl_key'], 'key-pem'))
    names = []
    if not files:
        # Home Assistant on http: where acme puts its certificate - and the switch to https
        files = [('cert', os.path.join(HA_SSL, 'fullchain.pem'), 'fullchain-pem'),
                 ('key', os.path.join(HA_SSL, 'privkey.pem'), 'key-pem')]
    D.add('homeassistant', path, names, files,
          ['%d %s' % (port, 'https' if v.get('ssl_certificate') else 'http')],
          {'unit': 'core', 'port': port, 'ha_mode': 'native' if v.get('ssl_certificate')
           else 'http'})


def _d_nginxproxy(D):
    info = addon_info(NGINX)
    if not info:
        return
    o = info.get('options') or {}
    net = info.get('network') or {}
    port = net.get('443/tcp') or 443
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = 443
    files = [('cert', os.path.join(HA_SSL, o.get('certfile') or 'fullchain.pem'), 'fullchain-pem'),
             ('key', os.path.join(HA_SSL, o.get('keyfile') or 'privkey.pem'), 'key-pem')]
    listen = ['%d https' % port] + (['%s http (sent on to https)' % net['80/tcp']]
                                    if net.get('80/tcp') else [])
    D.add('nginxproxy', 'app %s' % NGINX, [o.get('domain')] if o.get('domain') else [], files,
          listen, {'unit': 'addon:' + NGINX, 'port': port,
                   'state': str(info.get('state') or '')})


# ---- the panel (ingress) ----------------------------------------------------------------------------
def panel_status():
    s = A.status_facts()
    pol_text = A._read(A.POLICY, '') or ''
    out = {'agent': s, 'policy': pol_text, 'recommended': '\n'.join(RECOMMENDED),
           'ha': ha_facts(), 'version': A.VERSION}
    try:
        out['https'] = https_state()
    except Exception as e:                              # noqa: BLE001
        out['https'] = {'error': str(e)}
    for c, k in (('fullchain.pem', 'privkey.pem'),):
        facts, problem = cert_files(c, k)
        out['cert'] = {'cn': (facts or {}).get('subject', ''), 'sans': (facts or {}).get('sans')
                       or [], 'not_after': (facts or {}).get('not_after'),
                       'issuer': (facts or {}).get('issuer', ''), 'problem': problem}
    return out


def _policy_said(got):
    return {'errors': got.get('errors') or [], 'warnings': got.get('warnings') or [],
            'entries': len(A.policy_lines(got['pol'])) if got.get('pol') else 0}


CMD_PREFIX = re.compile(r'^(sudo\s+)?(acme-agent|/usr/local/sbin/acme-agent|/usr/local/bin/acme-agent)'
                        r'\s+')
CMD_VERBS = ('allow', 'deny', 'limit', 'require', 'audit')
CMD_MOST = 60


def _entry(words):
    return ' '.join(words.split())


HEREDOC = re.compile(r'''^(?:sudo\s+)?(?:acme-agent|/usr/local/s?bin/acme-agent)\s+policy\s+apply\s+-\s*'''
                     r'''<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1\s*$''')
FLAGS = re.compile(r'\s--(owner|mode)\s+(\S+)')


def _blocks(text):
    """The text in pieces: ('apply', the policy) for a `sudo acme-agent policy apply - <<'EOF'`
    block (as acme gives it to copy), ('line', a line) for every other line."""
    lines = str(text or '').replace('\r', '').split('\n')
    i = 0
    while i < len(lines):
        m = HEREDOC.match(lines[i].strip())
        if m:
            end = m.group(2)
            body = []
            i += 1
            while i < len(lines) and lines[i].strip() != end:
                body.append(lines[i])
                i += 1
            yield 'apply', '\n'.join(body).strip('\n') + '\n'
            i += 1
            continue
        yield 'line', lines[i]
        i += 1


def _as_entry(s):
    """`allow file DIR --owner U:G --mode M` (the command's form) as the policy's line."""
    return FLAGS.sub(lambda m: ' %s=%s' % (m.group(1), m.group(2)), s).strip()


def policy_text_of(text):
    """The policy as the panel's text gives it: lines pasted as commands (sudo acme-agent allow
    ...) taken as policy lines, and the commands that take an entry away (deny ..., audit off,
    require key any) done on the lines above them - `audit on` is the entry `audit chain`."""
    out = []
    for kind, ln in _blocks(text):
        if kind == 'apply':
            out = ln.rstrip('\n').split('\n')         # the whole policy, as acme wrote it
            continue
        st = ln.strip()
        s = _as_entry(CMD_PREFIX.sub('', st))
        if s == st:
            out.append(ln.rstrip())
            continue
        gone = None
        if s == 'audit on':
            s = 'audit chain'
        elif s == 'audit off':
            gone = 'audit chain'
        elif s == 'require key any':
            gone = 'require key local'
        elif s.startswith('deny '):
            gone = s[5:]
        if gone is not None:
            out = [x for x in out if _entry(x) not in (_entry(gone), _entry('allow ' + gone))]
            continue
        out.append(s)
    return '\n'.join(out).strip('\n') + '\n'


CLI_SCRIPT = r"""#!/bin/sh
# acme-agent in Home Assistant's terminal (docs/agent-homeassistant.md): the app acme agent runs
# the command - its policy (allow, deny, limit, require, audit), its state; nothing else.
# `/config/acme-agent setup` makes `acme-agent ...` and `sudo acme-agent ...` work in this
# terminal until it starts again.
here=$(dirname "$(readlink -f "$0")")
. "$here/.acme-agent" || { echo "acme-agent: $here/.acme-agent is not there - start the app acme agent" >&2; exit 1; }
if [ "$1" = "setup" ]; then
  mkdir -p /usr/local/bin
  ln -sf "$here/acme-agent" /usr/local/bin/acme-agent
  if ! command -v sudo >/dev/null 2>&1; then
    printf '#!/bin/sh\nexec "$@"\n' > /usr/local/bin/sudo && chmod 0755 /usr/local/bin/sudo
  fi
  echo "acme-agent is ready in this terminal (and sudo acme-agent ...)"
  exit 0
fi
command -v curl >/dev/null 2>&1 || { echo "acme-agent: curl is needed in this terminal" >&2; exit 1; }
n=$#
in=""
case " $* " in *" policy apply - "*) in=1;; esac
for a in "$@"; do set -- "$@" --data-urlencode "a=$a"; done
shift $n
[ -n "$in" ] && set -- "$@" --data-urlencode "s@-"
body=$(curl -sS --max-time 330 -H "Authorization: Bearer $ACME_AGENT_TOKEN" \
  -H "X-Requested-With: acme-agent" --data "go=1" "$@" "$ACME_AGENT_URL/cli") || {
  echo "acme-agent: the app acme agent does not answer at $ACME_AGENT_URL" >&2; exit 1; }
rc=$(printf '%s\n' "$body" | head -n 1 | sed 's/^rc //')
printf '%s\n' "$body" | tail -n +2
case "$rc" in ''|*[!0-9]*) exit 1;; *) exit "$rc";; esac
"""


def cli_token():
    path = os.path.join(HA_DATA, 'cli-token')
    try:
        with open(path) as f:
            t = f.read().strip()
        if len(t) >= 32:
            return t
    except OSError:
        pass
    t = secrets.token_urlsafe(32)
    os.makedirs(HA_DATA, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(t + '\n')
    return t


def cli_files():
    """/config/acme-agent and /config/.acme-agent (its address and token, root's alone) - put
    there again when they are not what this app holds."""
    cfg = config_dir()
    if not os.path.isdir(cfg):
        return False
    conf = '# the app acme agent - for /config/acme-agent (do not share)\nACME_AGENT_URL=%s\n' \
        'ACME_AGENT_TOKEN=%s\n' % (CLI_URL, cli_token())
    for name, text, mode in (('.acme-agent', conf, 0o600), ('acme-agent', CLI_SCRIPT, 0o755)):
        path = os.path.join(cfg, name)
        try:
            with open(path) as f:
                if f.read() == text and (os.stat(path).st_mode & 0o777) == mode:
                    continue
        except OSError:
            pass
        tmp = path + '.new'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, 'w') as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    return True


def cli_from_ok(ip):
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
        if getattr(a, 'ipv4_mapped', None):
            a = a.ipv4_mapped
        return any(a in ipaddress.ip_network(n, strict=False) for n in CLI_FROM)
    except ValueError:
        return False


def debug_dump():
    """1.0.246: `acme-agent debug` in Home Assistant's terminal - what the https switch does now
    and what the Supervisor says, to find where it waits. Read only; no secrets (the token,
    keys and the certificate are never shown)."""
    import traceback
    out = []
    now = time.time()
    add = out.append
    add('acme-agent %s debug - %s' % (getattr(A, 'VERSION', '?'),
                                      time.strftime('%Y-%m-%d %H:%M:%S')))
    st = _jload(state_file(), {})
    job = st.get('job') or {}
    add('\n== the switch (state file) ==')
    add('lock held: %s' % _JOB['lock'].locked())
    if job:
        add('mode %s, state %s, started %d s ago' % (job.get('mode'), job.get('state'),
                                                    now - float(job.get('at') or now)))
        for x in job.get('steps') or []:
            add('  -%5d s [%s] %s' % (now - float(x.get('at') or now), x.get('level'),
                                      x.get('words')))
    else:
        add('no switch')
    add('\n== where the switch thread is now ==')
    found = False
    for th in threading.enumerate():
        if th is threading.current_thread() or th.name == 'MainThread':
            continue
        fr = sys._current_frames().get(th.ident)
        if fr is None:
            continue
        stack = traceback.format_stack(fr)
        if not any('acme_agent_ha' in x for x in stack):
            continue
        found = True
        add('thread %s:' % th.name)
        for x in stack[-12:]:
            add('  ' + x.rstrip().replace('\n', '\n  '))
    if not found:
        add('no thread of a switch runs')
    add('\n== the Supervisor ==')
    t0 = time.time()
    add('jobs of it on Home Assistant not ended: %r (%.1f s)' % (core_job(), time.time() - t0))
    got = sv_try('GET', '/jobs/info', timeout=15) or {}

    def walk(js, depth=0):
        for j in js if isinstance(js, list) else []:
            if isinstance(j, dict) and (not j.get('done') or
                                        'core' in str(j.get('name') or '')):
                add('  %s%s done=%s progress=%s stage=%s errors=%s' % (
                    '  ' * depth, j.get('name'), j.get('done'), j.get('progress'),
                    j.get('stage'), (j.get('errors') or '')))
            if isinstance(j, dict):
                walk(j.get('child_jobs'), depth + 1)
    walk(got.get('jobs') if isinstance(got, dict) else [])
    info = sv_try('GET', '/core/info', timeout=15) or {}
    add('core: version %s, port %s, ssl %s, boot %s, watchdog %s' % (
        info.get('version'), info.get('port'), info.get('ssl'), info.get('boot'),
        info.get('watchdog')))
    t0 = time.time()
    got = core_answer()
    add('its http (asked on this machine): %s (%.1f s)' % (got or 'does not answer',
                                                          time.time() - t0))
    ngx = addon_info(NGINX)
    add('NGINX proxy app: %s' % (ngx.get('state') or 'not installed'))
    add('\n== its http setup ==')
    cfg = config_dir()
    hs = http_store(cfg)
    if hs:
        stb = hs[1]['data']['stable']
        add('%s: %s' % (hs[0], json.dumps({k: stb.get(k) for k in MANAGED if k in stb})))
        try:
            add('changed %d s ago' % (now - os.path.getmtime(hs[0])))
        except OSError:
            pass
    else:
        add('configuration.yaml: %s' % json.dumps(http_values(cfg)))
    add('\n== https answers ==')
    name = job.get('domain') or (st.get('switched') or {}).get('domain') or \
        (addon_info(NGINX).get('options') or {}).get('domain') or ''
    job = dict(job, domain=name)
    for host in ['127.0.0.1'] + ([name] if name else []):
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, HTTPS_PORT), timeout=5) as so:
                with ctx.wrap_socket(so, server_hostname=job.get('domain') or host) as t:
                    t.sendall(('GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n'
                               % (job.get('domain') or host)).encode())
                    add('%s:443 -> %s' % (host, t.recv(40).decode('latin-1', 'replace')
                                          .split('\r\n')[0]))
        except OSError as e:
            add('%s:443 -> %s' % (host, e))
    return 0, '\n'.join(str(x) for x in out)


def run_cli(argv, stdin=None):
    """(exit code, words) of one acme-agent command from the terminal: the panel's commands, and
    status, version, fingerprint, policy show|check, audit show|verify."""
    argv = [str(a) for a in argv][:64]
    while argv[:1] in (['sudo'], ['acme-agent'], ['/usr/local/bin/acme-agent']):
        argv = argv[1:]
    ok = (argv[:1] and argv[0] in ('allow', 'deny', 'limit', 'require')) or \
        argv[:1] and argv[0] in CLI_READ or \
        argv[:2] in (['policy', 'show'], ['policy', 'check']) or \
        argv[:3] == ['policy', 'apply', '-'] or \
        (argv[:1] == ['audit'] and (argv[1:2] in ([], ['show'], ['verify'], ['on'], ['off'])))
    if argv[:1] == ['debug']:
        return debug_dump()
    if not argv:
        return 0, ('acme-agent in Home Assistant\'s terminal - the app acme agent runs:\n'
                   '  acme-agent allow ... | deny ... | limit ... | require key local|any\n'
                   '  acme-agent audit on | off | show | verify\n'
                   '  acme-agent policy show | check | apply - (the policy on stdin)\n'
                   '  acme-agent status | version | fingerprint\n'
                   '  acme-agent debug (what the https switch does now)\n'
                   'join, forget and the https switch: the app\'s panel (side bar).')
    if not ok:
        return 2, ('acme-agent %s: not run from Home Assistant\'s terminal - join, forget and the '
                   'https switch are in the app\'s panel' % (argv[0][:40]))
    try:
        p = subprocess.run([sys.executable, '-I', os.path.join(A.lib_dir(), 'acme_agent.py')]
                           + argv, capture_output=True, timeout=300,
                           input=(stdin or '').encode() if argv[:2] == ['policy', 'apply'] else None)
    except subprocess.TimeoutExpired:
        return 1, 'it took longer than five minutes'
    return p.returncode, (p.stdout + p.stderr).decode('utf-8', 'replace')[-20000:]


def run_commands(text):
    """The panel's commands (acme-agent allow / deny / limit / require / audit on|off|verify),
    each run as on a console - one result a line; nothing else is run."""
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
            p = subprocess.run([sys.executable, '-I', os.path.join(A.lib_dir(), 'acme_agent.py'),
                                'policy', 'apply', '-'], input=ln.encode(), capture_output=True,
                               timeout=60)
            out.append({'line': 'acme-agent policy apply', 'ok': p.returncode == 0,
                        'said': (p.stdout + p.stderr).decode('utf-8', 'replace').strip()[-600:]})
            continue
        s = CMD_PREFIX.sub('', ln)
        try:
            argv = shlex.split(s)
        except ValueError:
            out.append({'line': ln, 'ok': False, 'said': 'it cannot be read as a command'})
            continue
        if argv == ['audit', 'chain']:
            argv = ['audit', 'on']          # 1.0.288: the policy's own line, pasted as a command
        if not argv or argv[0] not in CMD_VERBS or (
                argv[0] == 'audit' and argv[1:] not in (['on'], ['off'], ['verify'])):
            out.append({'line': ln, 'ok': False,
                        'said': 'not one the panel runs: allow, deny, limit, require, '
                                'audit on|off|verify'})
            continue
        try:
            p = subprocess.run([sys.executable, '-I', os.path.join(A.lib_dir(), 'acme_agent.py')]
                               + argv, capture_output=True, timeout=60)
            said = (p.stdout + p.stderr).decode('utf-8', 'replace').strip()
            out.append({'line': ln, 'ok': p.returncode == 0, 'said': said[-600:]})
        except subprocess.TimeoutExpired:
            out.append({'line': ln, 'ok': False, 'said': 'it took longer than a minute'})
    return out


def panel_api(method, path, body):
    if method == 'GET' and path == '/api/state':
        return 200, panel_status()
    if method != 'POST':
        return 404, {'error': 'not here'}
    if path == '/api/policy/check':
        return 200, _policy_said(A.policy_check(policy_text_of(body.get('text')), machine=True))
    if path == '/api/policy/apply':
        text = policy_text_of(body.get('text'))
        got = A.policy_check(text, machine=True)
        if got['errors']:
            return 200, dict(_policy_said(got), written=False)
        p = subprocess.run([sys.executable, '-I', os.path.join(A.lib_dir(), 'acme_agent.py'),
                            'policy', 'apply', '-'], input=text.encode(), capture_output=True,
                           timeout=60)
        return 200, dict(_policy_said(got), written=p.returncode == 0,
                         said=(p.stdout + p.stderr).decode('utf-8', 'replace')[-1500:])
    if path == '/api/commands':
        try:
            got = run_commands(body.get('text'))
        except Refused as e:
            return 400, {'error': str(e).split(': ', 1)[-1]}
        return 200, {'results': got, 'ok': all(r['ok'] for r in got)}
    if path == '/api/join':
        code = str(body.get('code') or '').strip()
        if not code or len(code) > 8000 or not re.fullmatch(r'[A-Za-z0-9._~=+/-]+', code):
            return 400, {'error': 'that is not a join code of acme'}
        p = subprocess.run([sys.executable, '-I', os.path.join(A.lib_dir(), 'acme_agent.py'),
                            'join', code, '--no-wait'], capture_output=True, timeout=120)
        said = (p.stdout + p.stderr).decode('utf-8', 'replace')
        m = re.search(r'\n\s{4}(\S[^\n]+)\n', said)
        return (200 if p.returncode == 0 else 400), {
            'ok': p.returncode == 0, 'said': said[-2000:],
            'fingerprint': m.group(1).strip() if m and p.returncode == 0 else ''}
    if path == '/api/forget':
        p = subprocess.run([sys.executable, '-I', os.path.join(A.lib_dir(), 'acme_agent.py'),
                            'forget'], capture_output=True, timeout=60)
        return 200, {'ok': p.returncode == 0,
                     'said': (p.stdout + p.stderr).decode('utf-8', 'replace')[-1000:]}
    if path == '/api/https':
        try:
            job = https_switch(str(body.get('mode') or ''), str(body.get('domain') or ''),
                               close=bool(body.get('close', True)))
        except (Refused, SupervisorError) as e:
            return 400, {'error': str(e).split(': ', 1)[-1] if isinstance(e, Refused) else str(e)}
        return 200, {'ok': True, 'job': job}
    return 404, {'error': 'not here'}


def _core_restart():
    """1.0.233: Home Assistant restarted so it reads its http setup - said when it was not
    (the setup is read only when it starts)."""
    try:
        sv('POST', '/core/restart', timeout=CORE_WAIT_S)
    except SupervisorError as e:
        if not core_up(CORE_WAIT_S):
            return ' - Home Assistant did not come back after its restart (%s)' % e
    if not core_up(CORE_WAIT_S):
        return ' - Home Assistant did not come back after its restart'
    return ' - Home Assistant restarted'


def proxy_repair(restart=True):
    """1.0.229: a switch to the NGINX proxy app made before 1.0.229 trusted only 172.30.33.0/24 -
    Home Assistant then answered 400 Bad Request through the proxy. Its trusted proxies made what
    the proxy really comes from and Home Assistant restarted - only when acme-agent's own switch
    is in force and the line is its own; anything else written there is left as it is."""
    st = _jload(state_file(), {})
    cfg = config_dir()
    if http_store(cfg):
        return _repair_store(st, cfg, restart)
    probe = http_edit(cfg, {})
    vals = removed_values(probe['removed'])
    have = vals.get('trusted_proxies')
    have = have if isinstance(have, list) else ([have] if have else [])
    if (st.get('switched') or {}).get('mode') != 'nginx':
        # 1.0.231: the NGINX proxy app runs (a switch before 1.0.231 left it so when it was put
        # back), but Home Assistant has no proxy setting at all - every page is 400 Bad Request.
        # Only then, and only with nothing of the user's in the way: the setting the switch
        # writes, the state recorded as switched (so "Back to http" undoes it)
        if (addon_info(NGINX) or {}).get('state') != 'started' or have or \
                vals.get('use_x_forwarded_for') is not None:
            return 'not switched to the proxy'
        vals['use_x_forwarded_for'] = True
        vals['trusted_proxies'] = list(TRUSTED_PROXIES)
        edit = http_edit(cfg, vals)
        before_vals = removed_values(probe['removed'])
        backup(edit['file'], edit['before'])
        write_text(edit['file'], edit['after'])
        ok, words = core_check()
        if not ok:
            write_text(edit['file'], edit['before'])
            return 'Home Assistant\'s check refused it - put back: %s' % words
        st['switched'] = {'mode': 'nginx', 'domain': '', 'at': time.time(), 'port': 8123,
                          'before': before_vals, 'closed': False}
        _jsave(state_file(), st)
        return 'Home Assistant set up for the NGINX proxy app that runs in front of it' + (
            _core_restart() if restart else '')
    if not have or any(x in have for x in TRUSTED_PROXIES[:1]):
        return 'nothing to repair'
    vals['trusted_proxies'] = have + [x for x in TRUSTED_PROXIES if x not in have]
    vals['use_x_forwarded_for'] = True
    edit = http_edit(cfg, vals)
    if edit['after'] == edit['before']:
        return 'nothing to repair'
    backup(edit['file'], edit['before'])
    write_text(edit['file'], edit['after'])
    ok, words = core_check()
    if not ok:
        write_text(edit['file'], edit['before'])
        return 'Home Assistant\'s check refused it - put back: %s' % words
    return 'trusted proxies repaired (%s)' % ', '.join(vals['trusted_proxies']) + (
        _core_restart() if restart else '')


def yaml_cleanup(cfg):
    """1.0.237: on a Home Assistant that keeps its http setup in .storage/http, the http: block
    of configuration.yaml is unread (a repair asks to delete it, 2027.2 refuses it). Taken out
    when it is acme-agent's own - its mark in it and nothing but the keys the agent writes;
    anything of the user's in it: left as it is. -> what was done, '' when nothing."""
    try:
        path, text, start, end, ind = http_where(cfg)
    except Refused:
        return ''
    if start is None or start == 0 or os.path.basename(path) != 'configuration.yaml':
        return ''
    lines = text.split('\n')
    block = lines[start:end]
    ours = False
    for ln in block:
        t = ln.strip()
        if not t:
            continue
        if t.startswith(MARK):
            ours = True
            continue
        m = re.match(r'([A-Za-z_]+)\s*:', t)
        if m and _indent(ln) == ind:
            if m.group(1) not in MANAGED:
                return ''
            continue
        if t.startswith('- ') and _indent(ln) >= ind:
            continue
        return ''                                       # a comment or line of the user's
    if not ours:
        return ''
    head = start - 1
    while head > 0 and not lines[head - 1].strip():
        head -= 1
    new = lines[:head] + lines[end:]
    while new and not new[-1].strip():
        new.pop()
    backup(path, text)
    write_text(path, '\n'.join(new) + '\n')
    return 'its own http: block taken out of configuration.yaml (Home Assistant keeps the ' \
        'setup in .storage/http and reads it no more)'


def _repair_store(st, cfg, restart):
    """proxy_repair on a Home Assistant that keeps its http setup in .storage/http."""
    path, d = http_store(cfg)
    gone = yaml_cleanup(cfg)
    if gone:
        sys.stderr.write('acme-agent: %s\n' % gone)
    if not isinstance(d['data']['stable'].get('server_port'), int):
        # 1.0.238: a switch of 1.0.234-1.0.237 took server_port out - Home Assistant's http
        # does not start without it; put back (8123) and Home Assistant started again
        before = json.dumps(d, indent=2, ensure_ascii=False)
        backup(path, before)
        text = store_text(d, store_values(cfg) or {})
        try:
            if restart:
                store_write(path, text)
            else:
                write_text(path, text)
            sys.stderr.write('acme-agent: server_port 8123 put back into %s\n' % path)
        except Busy as e:
            return 'server_port is missing in %s but Home Assistant could not be stopped (%s)' % (
                path, e)
        path, d = http_store(cfg)
    vals = store_values(cfg) or {}
    have = vals.get('trusted_proxies')
    have = have if isinstance(have, list) else ([have] if have else [])
    switched = (st.get('switched') or {}).get('mode') == 'nginx'
    if not switched:
        if (addon_info(NGINX) or {}).get('state') != 'started' or have or \
                vals.get('use_x_forwarded_for') is not None:
            return 'not switched to the proxy'
        new = dict(vals, use_x_forwarded_for=True, trusted_proxies=list(TRUSTED_PROXIES))
    else:
        if not have or TRUSTED_PROXIES[0] in have:
            return 'nothing to repair'
        new = dict(vals, use_x_forwarded_for=True,
                   trusted_proxies=have + [x for x in TRUSTED_PROXIES if x not in have])
    before = json.dumps(d, indent=2, ensure_ascii=False)
    backup(path, before)
    text = store_text(d, new)
    if not restart:
        write_text(path, text)
        ok = True
    else:
        try:
            came = store_write(path, text)
        except Busy as e:
            return 'Home Assistant could not be stopped to set it up (%s) - nothing changed' % e
        if not came:
            try:
                store_write(path, before)
            except Busy:
                pass
            return 'Home Assistant did not come back with the proxy setting - put back'
        ok = True
    if ok and not switched:
        st['switched'] = {'mode': 'nginx', 'domain': '', 'at': time.time(), 'port': 8123,
                          'before': vals, 'closed': False, 'store': True}
        _jsave(state_file(), st)
        return 'Home Assistant set up for the NGINX proxy app that runs in front of it (%s)%s' % (
            path, ' - Home Assistant restarted' if restart else '')
    return 'trusted proxies repaired (%s)%s' % (', '.join(new['trusted_proxies']),
                                                ' - Home Assistant restarted' if restart else '')


def panel_main():
    import http.server
    here = os.path.dirname(os.path.realpath(__file__))
    try:
        import threading
        threading.Thread(target=lambda: sys.stderr.write('acme-agent: %s\n' % proxy_repair()),
                         daemon=True).start()
    except Exception:                                   # never in the panel's way
        pass

    class H(http.server.BaseHTTPRequestHandler):
        server_version = 'acme-agent'
        sys_version = ''

        def _ok_from(self):
            ip = self.client_address[0]
            return '*' in PANEL_FROM or ip in PANEL_FROM

        def _send(self, code, body, ctype='application/json'):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Security-Policy', "default-src 'self'; style-src 'self' "
                             "'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' "
                             "data:; frame-ancestors 'self'")
            self.end_headers()
            self.wfile.write(data)

        def _cli(self):
            import hmac
            import urllib.parse
            if not cli_from_ok(self.client_address[0]) or \
                    self.headers.get('X-Requested-With') != 'acme-agent' or \
                    not hmac.compare_digest(str(self.headers.get('Authorization') or ''),
                                            'Bearer ' + cli_token()):
                self._send(403, b'rc 1\nacme-agent: refused - only from Home Assistant\'s own '
                                b'apps, with /config/.acme-agent\n', 'text/plain; charset=utf-8')
                return
            n = int(self.headers.get('Content-Length') or 0)
            if n > 64 * 1024:
                self._send(413, b'rc 1\ntoo long\n', 'text/plain; charset=utf-8')
                return
            q = urllib.parse.parse_qs(self.rfile.read(n).decode('utf-8', 'replace'),
                                      keep_blank_values=True)
            rc, words = run_cli(q.get('a') or [], (q.get('s') or [''])[0])
            self._send(200, ('rc %d\n%s' % (rc, words.rstrip('\n'))).encode(),
                       'text/plain; charset=utf-8')

        def _route(self, method):
            if method == 'POST' and self.path.split('?', 1)[0] == '/cli':
                self._cli()
                return
            if not self._ok_from():
                self._send(403, {'error': 'only through Home Assistant\'s panel'})
                return
            path = self.path.split('?', 1)[0]
            if method == 'GET' and path in ('/', '/index.html'):
                try:
                    with open(os.path.join(here, 'acme_agent_ha_panel.html'), 'rb') as f:
                        page = f.read()
                except OSError:
                    page = b'<p>the panel is not in this package</p>'
                self._send(200, page, 'text/html; charset=utf-8')
                return
            body = {}
            if method == 'POST':
                if self.headers.get('X-Requested-With') != 'acme-agent':
                    self._send(403, {'error': 'refused'})
                    return
                n = int(self.headers.get('Content-Length') or 0)
                if n > 64 * 1024:
                    self._send(413, {'error': 'too big'})
                    return
                try:
                    body = json.loads(self.rfile.read(n).decode('utf-8') or '{}')
                except ValueError:
                    self._send(400, {'error': 'not JSON'})
                    return
                if not isinstance(body, dict):
                    body = {}
            try:
                code, out = panel_api(method, path, body)
            except Exception as e:                      # noqa: BLE001
                code, out = 500, {'error': str(e)[:400]}
            self._send(code, out)

        def do_GET(self):
            self._route('GET')

        def do_POST(self):
            self._route('POST')

        def log_message(self, *a):
            pass

    class S(http.server.ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True
    try:
        cli_files()
    except OSError as e:
        sys.stderr.write('acme-agent: /config/acme-agent not written: %s\n' % e)
    S((os.environ.get('ACME_HA_PANEL_BIND') or '0.0.0.0', PANEL_PORT), H).serve_forever()
    return 0


# ---- the app's one process ---------------------------------------------------------------------------
def _lib_ready():
    """The program in /data/lib (an update from acme kept across the app's restarts): the
    image's copied there when it is newer; -> the folder to run from."""
    img = os.path.dirname(os.path.realpath(__file__))
    lib = os.path.join(HA_DATA, 'lib')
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


def run_main():
    """`acme-agent ha run`: everything of the app kept running."""
    if os.geteuid() != 0:
        raise SystemExit('acme-agent ha run: as root (the app\'s container)')
    lib = _lib_ready()
    here = os.path.dirname(os.path.realpath(__file__))
    if os.path.realpath(here) != os.path.realpath(lib) and not os.environ.get('ACME_HA_NO_LIB'):
        os.execv(sys.executable, [sys.executable, '-I', os.path.join(lib, 'acme_agent.py'),
                                  'ha', 'run'])
    A.cmd_init()
    ids = A.agent_ids()
    os.makedirs(A.RUN, exist_ok=True)
    os.chown(A.RUN, 0, ids[1])
    os.chmod(A.RUN, 0o750)
    with open(os.path.join(A.RUN, 'runner.pid'), 'w') as f:
        f.write(str(os.getpid()))
    prog = [sys.executable, '-I', os.path.join(lib, 'acme_agent.py')]
    env_root = dict(os.environ)
    env_net = {k: v for k, v in os.environ.items() if k not in ('SUPERVISOR_TOKEN',
                                                                'HASSIO_TOKEN')}

    def as_agent():
        os.setgroups([])
        os.setgid(ids[1])
        os.setuid(ids[0])
    kids = {'root': (prog + ['root'], env_root, None),
            'serve': (prog + ['serve'], env_net, as_agent),
            'panel': (prog + ['ha', 'panel'], env_root, None),
            'redirect': (prog + ['ha', 'redirect'], env_net, None)}
    procs = {}
    flags = {'restart': False, 'stop': False}

    def start(name):
        argv, env, pre = kids[name]
        procs[name] = subprocess.Popen(argv, env=env, preexec_fn=pre)
        if name == 'redirect':
            with open(os.path.join(A.RUN, 'redirect.pid'), 'w') as f:
                f.write(str(procs[name].pid))
        if name == 'root':
            time.sleep(1.0)                             # its socket there before the network side

    def on_usr1(_s, _f):
        flags['restart'] = True

    def on_term(_s, _f):
        flags['stop'] = True
    signal.signal(signal.SIGUSR1, on_usr1)
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    for n in ('root', 'serve', 'panel', 'redirect'):
        start(n)
    print('acme-agent %s: running in Home Assistant (both sides, the panel, port 80)'
          % A.VERSION, flush=True)
    last = {}
    while not flags['stop']:
        time.sleep(1)
        if flags['restart']:
            flags['restart'] = False
            print('acme-agent: both sides started again', flush=True)
            for n in ('serve', 'root', 'panel'):
                p = procs.get(n)
                if p and p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(15)
                    except subprocess.TimeoutExpired:
                        p.kill()
            for n in ('root', 'serve', 'panel'):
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


def ha_main(argv):
    sub = (argv or [''])[0]
    if sub == 'run':
        return run_main()
    if sub == 'panel':
        return panel_main()
    if sub == 'redirect':
        return redirect_main()
    if sub == 'state':
        print(json.dumps(https_state(), indent=1))
        return 0
    if sub == 'https':
        rest = argv[1:]
        mode = (rest or [''])[0]
        dom = rest[1] if len(rest) > 1 and not rest[1].startswith('-') else ''
        job = https_switch(mode, dom, close='--keep-8123' not in rest, sync=True)
        for s in job['steps']:
            print('  [%s] %s' % (s['level'], s['words']))
        return 0 if job['state'] == 'done' else 1
    raise SystemExit('acme-agent ha run | panel | redirect | state | https nginx|native|http '
                     '[DOMAIN] [--keep-8123]')


# ---- the hook --------------------------------------------------------------------------------------
REPLACED = ('norm_unit', 'op_words', 'restart_later', 'restart_services', 'discover_kinds',
            '_os_name', 'system_facts', 'cmd_check')


def install(g):
    global A, Refused
    A = _View(g)
    Refused = g['Refused']
    for name in REPLACED:
        if name in g and name not in ORIG:
            ORIG[name] = g[name]
    ORIG['main'] = g['main']
    ORIG['discover_linux'] = g['discover_linux']
    g['DISCOVER_SPEC'] = dict(g['DISCOVER_SPEC'], **SPEC_HA)
    here = globals()
    g.update(PLATFORM='homeassistant', VERBS=HA_VERBS, norm_unit=here['norm_unit'],
             op_words=here['op_words'], restart_later=here['restart_later'],
             restart_services=here['restart_services'], discover_kinds=here['discover_kinds'],
             discover_linux=discover_ha, _os_name=os_name, system_facts=system_facts,
             cmd_check=here['cmd_check'], HA=sys.modules.get(__name__))
    g['Deploy'].unit_verb = deploy_unit_verb

    def main(argv):
        if argv[:1] == ['ha']:
            return ha_main(argv[1:])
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
