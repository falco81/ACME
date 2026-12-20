# -*- coding: utf-8 -*-
from __future__ import annotations
# ---- colour in every output (1.0.132) ---------------------------------------------
# With colour on, every table and every line the command line prints is
# coloured the same way - tables by their cells, other lines as they read:
# "key: value", addresses, times, and the words that say how a thing is.
# Whatever already carries its own colour is left as it is.
TABLE_PAL = None
TONE_GOOD = {'on', 'yes', 'active', 'ok', 'accept', 'accepted', 'running', 'answering',
             'in place', 'in service', 'done', 'synchronised', 'healthy', 'up', 'enabled',
             'signed in', 'good', 'valid', 'sent', 'taken', 'checked'}
TONE_BAD = {'off', 'no', 'reject', 'rejected', 'failed', 'fail', 'error', 'gone', 'down',
            'locked', 'locked out', 'expired', 'not answering', 'inactive', 'dead', 'disabled',
            'refused', 'missing', 'broken', 'lost', 'crit'}
TONE_WARN = {'pending', 'waiting', 'maintenance', 'in maintenance', 'paused', 'warn',
             'warning', 'not set up', 'unknown', 'stale', 'not yet'}
TONE_DIM = {'never', '-', '–', '(none)', 'none', 'as they come', 'not set', ''}
RE_ADDR = re.compile(r'(?<![\w.:])(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?::\d{1,5})?)(?![\w.])')
RE_TIME = re.compile(r'\b(\d{2}-\d{2}-\d{4}|\d{4}-\d{2}-\d{2})([ T]\d{2}:\d{2}(?::\d{2})?)?\b')


def tone_cell(text, pal):
    """One value coloured by what it says."""
    t = str(text)
    if not pal or not pal.on or ANSI.search(t):
        return t
    low = t.strip().lower()
    if low in TONE_GOOD:
        return pal.good(t)
    if low in TONE_BAD:
        return pal.bad(t)
    if low in TONE_WARN:
        return pal.warn(t)
    if low in TONE_DIM:
        return pal.dim(t)
    if RE_TIME.fullmatch(t.strip()):
        return pal.dim(t)
    return tone_words(t, pal)


def tone_words(t, pal):
    """Addresses and times inside a text."""
    t = RE_ADDR.sub(lambda m: pal.addr(m.group(1)), t)
    return RE_TIME.sub(lambda m: pal.dim(m.group(0)), t)


def _cut(text, width):
    """`text` no wider than `width` on the screen, its colour kept or - when it
    has to be cut - taken off."""
    if plain_len(text) <= width:
        return text
    return ANSI.sub('', text)[:width]


def table(rows, heads, widths=None):
    if not rows:
        return '  (none)'
    pal = TABLE_PAL
    cells = [[tone_cell(term_safe(c), pal) for c in r] for r in rows]
    cols = list(zip(*([heads] + [[str(c) for c in r] for r in cells])))
    w = widths or [min(48, max(plain_len(x) for x in col)) for col in cols]
    head = '  ' + '  '.join(h.upper().ljust(w[i]) for i, h in enumerate(heads))
    out = [pal.head(head) if pal and pal.on else head]
    for r in cells:
        out.append('  ' + '  '.join(plain_pad(_cut(str(c), w[i]), w[i])
                                    for i, c in enumerate(r)))
    return '\n'.join(out)


class ColourOut(object):
    """stdout, every line coloured on its way out unless it is already."""
    LINE_KV = re.compile(r'^(\s*)([A-Za-z][\w .()/\'-]{0,40}?)(:\s+|\s{2,})(\S.*)$')

    def __init__(self, stream, pal):
        self.s, self.pal, self.buf = stream, pal, ''

    def _line(self, ln):
        p = self.pal
        ln = term_safe(ln)
        if not p.on or not ln.strip() or ANSI.search(ln):
            return ln
        m = self.LINE_KV.match(ln)
        if m and not ln.lstrip().startswith(('$', '#')):
            return '%s%s%s%s' % (m.group(1), p.info(m.group(2)), m.group(3),
                                 tone_cell(m.group(4), p))
        return tone_words(ln, p)

    def write(self, text):
        self.buf += str(text)
        if '\n' in self.buf:
            done, self.buf = self.buf.rsplit('\n', 1)
            self.s.write('\n'.join(self._line(x) for x in done.split('\n')) + '\n')
        return len(text)

    def flush(self):
        if self.buf:
            self.s.write(self.buf)
            self.buf = ''
        self.s.flush()

    def __getattr__(self, name):
        return getattr(self.s, name)


def ask_password(prompt='password', twice=True, env='ACME_PASSWORD'):
    # Each secret its own variable (1.0.139): ACME_PASSWORD, set for an
    # account, became a client's shared secret.
    said = os.environ.get(env) if env else None
    if said:
        return said
    # No terminal (cron, ssh without -t, a pipe): one line of stdin, as --set
    # KEY=- takes it (1.0.205) - getpass read it, asked "and again" and ended
    # in a traceback at the end of the input.
    if not sys.stdin.isatty():
        line = sys.stdin.readline()
        if not line:
            raise SystemExit('acme: %s: nothing on stdin and no terminal to ask on' % prompt)
        return line.rstrip('\r\n')
    try:
        first = getpass.getpass('%s: ' % prompt)
        if twice:
            again = getpass.getpass('and again: ')
            if first != again:
                raise SystemExit('those two are not the same')
    except (EOFError, KeyboardInterrupt):
        raise SystemExit('acme: %s: not given' % prompt)
    return first


def not_on_command_line(what, value, how):
    """A secret written out on the command line is refused (1.0.187): ps, the
    shell's history and the process accounting all keep it. - asks for it."""
    # Only - (asked, or a line of stdin) or nothing (1.0.205): '@envSecret' was
    # taken as it was written, the secret on the command line after all. --set
    # KEY=@env reads ACME_VALUE_KEY before this is asked.
    if value not in (None, '', '-'):
        raise SystemExit('acme: %s is not taken on the command line, where ps and the shell\'s '
                         'history keep it: %s' % (what, how))


def ask_secret_value(key):
    """KEY=- of --set: from ACME_VALUE_<KEY>, else asked (twice), else one line of stdin."""
    env = 'ACME_VALUE_' + key.upper()
    if os.environ.get(env):
        return os.environ[env]
    if sys.stdin.isatty():
        return ask_password(key, twice=True, env=None)
    line = sys.stdin.readline().rstrip('\r\n')
    if not line:
        # Nothing on stdin (a cron job, ssh without -t) saved an empty value
        # over the secret (1.0.207). Emptied on purpose: KEY= with nothing.
        raise SystemExit('acme: %s: nothing came on stdin and there is no terminal to ask on '
                         '(to empty it on purpose: --set %s=)' % (key, key))
    return line


class CliApiHandler(ApiHandler):
    """What a page asks, asked by the command line (1.0.188): the route's own
    checks, events and words, as a full administrator called 'command line'
    (root on this machine is that already). No HTTP: no socket, no session."""

    def __init__(self, daemon, who, body=None, args=None, path=''):
        self.server = type('S', (), {'daemon': daemon})()
        self.headers = {'X-Acme-Client': '127.0.0.1'}
        self.client_address = ('127.0.0.1', 0)
        self.args = dict(args or {})
        self._body = dict(body or {})
        self.route_path = path
        self.who = who

    def me(self, role='readonly'):
        return {'id': 0, 'name': self.who, 'role': 'fulladmin', 'kind': 'admin',
                'account': {'name': self.who, 'role': 'fulladmin', 'source': 'local'}}

    def session(self, kind='admin'):
        return self.me()


def cli_ok(args, pal, words):
    """A line that went well - or, with --json, {ok, message} (1.0.88: text in the JSON)."""
    if getattr(args, 'json', False):
        print(json.dumps({'ok': True, 'message': str(words)}, ensure_ascii=False))
    else:
        print(pal.ok_line(words))


def cli_api(daemon, who, method, path, body=None, args=None, printed=False):
    """One route of the pages, run here: its answer, or SystemExit with its words. `printed`:
    the answer goes to the screen whole (--api) - a private key is refused then (1.0.88: it
    was refused for every option, and no key could be exported with --out at all)."""
    fn = ROUTES.get((method, path))
    if not fn:
        raise SystemExit('acme: the pages have no %s %s' % (method, path))
    b_ = body or {}
    if printed and ((path.endswith('/sshkey/download') and str(b_.get('half') or '') == 'private') or
                    (path == '/api/certs/export' and 'key' in str(b_.get('format') or '').lower()
                     or path == '/api/certs/export' and str(b_.get('format') or '').lower().startswith(
                         ('p12', 'pfx', 'jks', 'combined', 'haproxy'))) or
                    (path == '/api/cas/export' and str(b_.get('format') or '').lower() in
                     ('key', 'p12', 'pfx')) or
                    (path == '/api/sshkeys' and str(b_.get('action') or '') in ('uk_make', 'rk_make'))):
        # an authority's key (1.0.88), as --ca-export asks; a key pair made for a user (1.0.108)
        # a private key not printed to a screen (1.0.80), as --export and --target-key ask --out
        raise SystemExit('acme: a private key is written to a file: acme --export NAME --format '
                         'FORMAT --out FILE, acme --ca-export CA --what key --out FILE, or '
                         'acme --target-key NAME private --out FILE')
    if path in ('/api/db/download', '/api/rbackup/download'):
        # a file, not an answer (1.0.79): it raised half way, its "downloaded" event written
        raise SystemExit('acme: %s hands a file to a browser - here: acme --backup (a copy '
                         'made now, its path said) or acme --backup-info FILE' % path)
    # changes wait while the nodes are apart, here as on the pages (1.0.96: the command line
    # went past split_freeze)
    if method == 'POST':
        frozen = split_refuses(method, path, str((b_ or {}).get('action') or '')
                               if isinstance(b_, dict) else '')
        if frozen:
            raise SystemExit('acme: %s' % frozen)
    h = CliApiHandler(daemon, who, body, args, path)
    try:
        return fn(h)
    except ApiError as e:
        raise SystemExit('acme: %s' % e)
    except (ValueError, BadSetting) as e:
        raise SystemExit('acme: %s' % e)


def cli_ask_wait(store, kind, asked, secs=90, say=None):
    """What every node answered to an ask (asked = {'id', 'nodes'}): waited for
    until all have, or secs. {node: answer or None}."""
    end = time.time() + secs
    got = {}
    while time.time() < end:
        got = {n: v for n, v in node_ask_results(store, kind, asked['id']).items()
               if n in asked['nodes']}
        if got and all(got.get(n) for n in asked['nodes']):
            break
        time.sleep(0.5)
    return {n: got.get(n) for n in asked['nodes']}


def cli_show(obj, pal, indent=2, depth=0, most=60):
    """A view of the pages as lines: KEY  value, nested ones indented."""
    pad = ' ' * indent
    if isinstance(obj, dict):
        for k, v in obj.items():
            if v in (None, '', [], {}):
                continue
            if isinstance(v, (dict, list)) and depth < 3:
                print('%s%s' % (pad, pal.dim(str(k)) if pal else k))
                cli_show(v, pal, indent + 2, depth + 1, most)
            else:
                text = json.dumps(v, ensure_ascii=False, default=str) if isinstance(v, (dict, list)) \
                    else (stamp(v) if isinstance(v, float) and v > 1e9 and str(k).endswith(('at', 'end', 'since', 'after', 'before')) else str(v))
                print('%s%-24s %s' % (pad, k, text[:200]))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:most]):
            if isinstance(v, (dict, list)):
                print('%s- %s' % (pad, next((str(v[k]) for k in ('name', 'node', 'target', 'rule', 'key',
                                                               'kind', 'what') if v.get(k)), '')
                                  if isinstance(v, dict) else ''))
                cli_show(v, pal, indent + 2, depth + 1, most)
            else:
                print('%s- %s' % (pad, v))
        if len(obj) > most:
            print('%s… %d more' % (pad, len(obj) - most))
    else:
        print('%s%s' % (pad, obj))


def cli_split(args, pal, store, api, out):
    """--split and its choices (1.0.14): the card's own save, try and view."""
    view = api('GET', '/api/split')
    arb = {}
    for one in args.split_arbiter or []:
        if '=' not in one:
            raise SystemExit('acme: --split-arbiter NODE=TARGETS')
        k, v = one.split('=', 1)
        arb[k.strip()] = v.strip()
    conf = {}
    if args.split_mode:
        conf['split_mode'] = args.split_mode
    if args.split_prefer is not None:
        conf['split_prefer'] = '' if args.split_prefer in ('', 'first') else args.split_prefer
    if args.split_after is not None:
        conf['split_after_s'] = args.split_after
    for k in ('renew', 'halve', 'freeze', 'report'):
        v = getattr(args, 'split_' + k)
        if v:
            conf['split_' + k] = 1 if v == 'on' else 0
    checked = False
    if args.split_try or (conf.get('split_mode') == 'arbiter' and
                          view['conf'].get('split_mode') != 'arbiter'):
        targets = {n['name']: arb.get(n['name'], n.get('arbiter') or '') for n in view['nodes']}
        say = (lambda *a, **k: None) if getattr(args, 'json', False) else print
        asked = api('POST', '/api/split', {'action': 'try', 'targets': targets})
        say(pal.dim('  each node asks its own arbiter: %s' % ', '.join(asked['nodes'])))
        got = cli_ask_wait(store, 'split_arbiter', asked, 25)
        for n, g in got.items():
            if not g:
                say(pal.bad_line('%s: no answer - is acme running there?' % n))
                continue
            line = ', '.join('%s %s' % (x['target'], {True: 'replies', False: 'no answer'}.get(
                x['ok'], 'cannot be asked') + (' (%s)' % x['words'] if x.get('words') else ''))
                for x in g.get('targets') or []) or g.get('error') or \
                'no arbiter: no default gateway - give one'
            say((pal.ok_line if g.get('verdict') is True else pal.bad_line)('%s: %s' % (n, line)))
        checked = bool(got) and all(g and g.get('verdict') is True for g in got.values())
        if conf.get('split_mode') == 'arbiter' and not checked:
            raise SystemExit('acme: not every node reaches its arbiter - nothing was saved: a '
                             'node that cannot reach its arbiter would step aside the moment '
                             'the other is away')
    if conf or arb:
        got = api('POST', '/api/split', {'action': 'save', 'conf': conf, 'arbiter': arb,
                                         'checked': checked})
        if not args.json:                   # JSON alone (1.0.48)
            print(pal.ok_line(got['message']))
        view = got['view']
    elif args.split_try:
        # Its exit says whether every node reached its arbiter (1.0.48: 0 whatever it said).
        if args.json:
            out({'checked': checked, 'nodes': got})
        return 0 if checked else 1
    if args.json:
        out(view)
        return 0
    c = view['conf']
    if not view['active']:
        print(pal.dim('one database (or one node) - nothing to choose: the database decides'))
        return 0
    print(pal.head('when the nodes lose each other') + pal.dim(
        '  (%s; preferred: %s)' % ('as until now - not watched' if not view['engaged'] else
                                   'mode %s' % c.get('split_mode'), view['preferred'] or '?')))
    print('  %-16s %s s' % ('apart after', c.get('split_after_s')))
    for k in ('split_renew', 'split_halve', 'split_freeze', 'split_report'):
        print('  %-16s %s' % (k[6:], 'on' if int(c.get(k) or 0) else 'off'))
    for n in view['nodes']:
        st = n.get('state') or {}
        if not view['engaged']:
            words = 'not watched'
        elif not n['fresh']:
            words = 'not heard from'
        else:
            words = '%s, %s%s' % ('stepped aside' if st.get('role') == 'aside' else 'answers',
                                  'apart since %s' % stamp(st['since']) if st.get('apart')
                                  else 'reaches the other node',
                                  ' - ' + st['why'] if st.get('why') and st.get('apart') else '')
        mark = pal.bad_line if st.get('role') == 'aside' or st.get('apart') else pal.ok_line
        print(mark('%-16s %s  (arbiter: %s)' % (n['name'], words, n.get('arbiter') or
                                                 'its gateway %s' % (st.get('gateway') or '?'))))
    rep = view.get('report') or {}
    if rep.get('at'):
        print(pal.head('the last time apart') + pal.dim('  %s - %s' % (stamp(rep['since']),
                                                                      stamp(rep['at']))))
        print('  done without the other node knowing: %s' % (', '.join(
            '%s: %d' % kv for kv in sorted((rep.get('taken') or {}).items())) or '0'))
        for x in rep.get('twice') or []:
            print(pal.bad_line('done on both: %s (%s)' % (x.get('name'), x.get('kind'))))
    return 0


def cli_ask_said(pal, answers):
    """Each node's answer to an ask, one block each; the exit code."""
    bad = 0
    for n, got in answers.items():
        if not got:
            bad += 1
            print(pal.bad_line('%s: no answer - is acme running there?' % n))
            continue
        ok = got.get('ok', not got.get('error'))
        bad += 0 if ok else 1
        print((pal.ok_line if ok else pal.bad_line)('%s: %s' % (n, got.get('error') or got.get('said') or ('ok' if ok else 'failed'))))
        cli_show({k: v for k, v in got.items() if k not in ('id', 'at', 'node', 'ok', 'error', 'said')}, pal, 4)
    return 1 if bad else 0


class HelpfulParser(argparse.ArgumentParser):
    """An ArgumentParser whose help is isemon's: two columns, in colour.
    Anything going wrong in the drawing falls back to argparse's own."""
    palette = None

    def format_help(self):
        try:
            return help_text(self, self.palette or Palette(False))
        except Exception:
            return super(HelpfulParser, self).format_help()

    def error(self, message):
        pal = self.palette or Palette(False)
        sys.stderr.write('%s\n' % pal.bad_line(message))
        sys.stderr.write(pal.dim('try:  acme --help') + '\n')
        raise SystemExit(2)


def help_option_words(action):
    names = ', '.join(action.option_strings)
    if action.nargs == 0:
        return names, ''
    if action.metavar:
        meta = ' '.join(action.metavar) if isinstance(action.metavar, tuple) else action.metavar
    elif action.choices:
        meta = '{%s}' % ','.join(str(c) for c in action.choices)
    else:
        meta = action.dest.upper()
    if action.nargs in ('+', '*'):
        meta += ' ...'
    return names, meta


def help_text(parser, pal):
    """The whole of --help, in the width of this terminal."""
    import textwrap
    width = pal.width
    out = ['%s %s' % (pal.head('acme'), pal.bold(__version__)),
           pal.dim('%s - Let\'s Encrypt and any ACME CA, your own authorities, AD CS, '
                   'SCEP; on servers, load balancers and firewalls' % ACME_WHAT),
           '',
           '%s acme %s' % (pal.paint('usage:', pal.c_key), pal.dim('[--json] [--no-color] '
                                                                  '[what to do]')),
           pal.dim('       acme is the same command; with nothing at all it says what it is doing')]
    every = [a for g in parser._action_groups for a in g._group_actions]
    left = min(34, max([len(' '.join(x for x in help_option_words(a) if x))
                        for a in every] or [20]) + 2)
    for group in parser._action_groups:
        actions = [a for a in group._group_actions if a.help != argparse.SUPPRESS]
        if not actions:
            continue
        out.append('')
        out.append(pal.head((group.title or '').upper()))
        if group.description:
            for line in textwrap.wrap(group.description, width - 2):
                out.append('  ' + pal.dim(line))
        for action in actions:
            names, meta = help_option_words(action)
            painted = pal.good(names) + (' ' + pal.warn(meta) if meta else '')
            says = action.help or ''
            if (action.default not in (None, False, '', argparse.SUPPRESS)
                    and action.nargs != 0 and action.default != []
                    and '[%s]' % action.default not in says):
                says += ' [%s]' % action.default
            lines = textwrap.wrap(says, max(24, width - left - 4)) or ['']
            if plain_len(painted) > left:
                out.append('  ' + painted)
                lines_at = 0
            else:
                out.append('  %s  %s' % (plain_pad(painted, left), lines[0]))
                lines_at = 1
            for more in lines[lines_at:]:
                out.append('  %s  %s' % (' ' * left, more))
    out.append('')
    out.append(pal.head('THINGS PEOPLE ACTUALLY TYPE'))
    wide = min(36, max(len(c.split('\n')[0]) for c, _ in HELP_EXAMPLES) + 2)
    for command, says in HELP_EXAMPLES:
        first, *rest = command.split('\n')
        if len(first) + 2 > wide:
            out.append('  ' + pal.info(first) + ('' if rest or not says else ''))
            for r in rest:
                out.append('  ' + pal.info(r))
            if says:
                out.append('  %s  %s' % (' ' * wide, pal.dim(says)))
        else:
            out.append('  %s%s' % (plain_pad(pal.info(first), wide), pal.dim(says)))
            for r in rest:
                out.append('  ' + pal.info(r))
    out.append('')
    for note in ('the pages are at https://<this machine>/ (enrolment) and /admin/ · '
                 'the configuration is %s' % CONFIG_FILE,
                 'typed with nothing at all it is --status; systemd runs the daemon as '
                 '--daemon, and only one runs at a time',
                 'colour is off when this is piped, and with --no-color or NO_COLOR=1'
                 + ('' if HAVE_COLORAMA else ' (colorama is not installed; colour is '
                                             'written by hand)')):
        for line in textwrap.wrap(note, width - 4):
            out.append('  ' + pal.dim(line))
    out.append('')
    return '\n'.join(out)


ACME_WHAT = 'certificates kept, renewed and deployed by themselves'


class SelinuxVerb(argparse.Action):
    """--selinux VERB [ARGS...] (1.0.120): the verb in args.selinux as before (check, prepare, apply,
    enforce, permissive - and look, fix, rules, report), what follows it in args.selinux_more."""
    VERBS = ('check', 'look', 'fix', 'rules', 'prepare', 'apply', 'enforce', 'permissive', 'report')

    def __call__(self, parser, namespace, values, option_string=None):
        verb = values[0]
        if verb not in self.VERBS:
            parser.error('argument --selinux: invalid choice: %r (choose from %s)'
                         % (verb, ', '.join(self.VERBS)))
        if verb not in ('fix', 'report') and len(values) > 1:
            parser.error('argument --selinux %s: nothing goes after it' % verb)
        setattr(namespace, 'selinux', verb)
        setattr(namespace, 'selinux_more', list(values[1:]))


def build_parser():
    # Options whole, never shortened (1.0.146): --js was taken for --json -
    # and --check --js went round itself until the stack ran out.
    p = HelpfulParser(prog='acme', add_help=False, allow_abbrev=False, usage='acme [--json] [--no-color] [what to do]',
                      description='acme - %s' % ACME_WHAT,
                      formatter_class=lambda prog: argparse.RawDescriptionHelpFormatter(
                          prog, max_help_position=36, width=100))
    g = p.add_argument_group('EVERYWHERE')
    g.add_argument('-h', '--help', action='store_true', help='this, and stop')
    g.add_argument('--version', action='store_true', help='which version this is, and stop')
    g.add_argument('--config', metavar='FILE', help='use this config file')
    g.add_argument('--no-color', '--no-colour', action='store_true', dest='no_color',
                   help='plain text, no colour')
    g.add_argument('--json', action='store_true', help='answer as JSON where it makes sense')
    g.add_argument('--daemon', action='store_true',
                   help='run the daemon in the foreground (what systemd starts); one at a time')
    g.add_argument('--debug', action='store_true', help='say everything, this run only')
    g = p.add_argument_group('LOOKING', 'Reading what it knows. None of these change anything.')
    g.add_argument('--status', action='store_true', help='what it is doing, in one screen')
    g.add_argument('--check', action='store_true', help='a health check, every part of it')
    g.add_argument('--events', action='store_true', help='this daemon’s own events')
    g.add_argument('--hand', action='store_true',
                   help='what waits for a person on every node (To be done by hand), and what was done lately')
    g.add_argument('--hand-done', metavar='ID@NODE',
                   help='a step that cannot be checked written down as done (the command line as who)')
    g.add_argument('--hand-clear', action='store_true',
                   help='empty Done lately - what is still to be done stays')
    g.add_argument('--limit', type=int, default=40, metavar='N', help='how many rows [40]')
    g.add_argument('--hours', type=float, default=24, metavar='N', help='the last N hours [24]')
    g.add_argument('--search', metavar='TEXT', default='', help='only rows holding this')
    g = p.add_argument_group('ACTIVE DIRECTORY', 'The directories administrators (and the '
                             'enrolment pages) sign people in against.')
    g.add_argument('--directories', action='store_true', help='the directories')
    g.add_argument('--dir-caps', action='store_true',
                   help='each directory\'s cap of wrong passwords on these pages, and its domain\'s '
                        'policy as last read')
    g.add_argument('--dir-cap', metavar='NAME=SPEC', action='append',
                   help='a directory\'s own cap: NAME=3/30 (3 wrong passwords in 30 min), '
                        'NAME=setting (as the setting), NAME=none (no cap)')
    g.add_argument('--dir-sample', nargs=2, metavar=('NAME', 'USER'),
                   help='every attribute of one person in a directory - where the e-mail address '
                        'and the mobile number can be read')
    g.add_argument('--dir-policy', metavar='NAME',
                   help='read the domain\'s lockout and password policy (and its fine-grained ones) '
                        'and say the cap recommended')
    g.add_argument('--add-directory', metavar='NAME', help='add (or change) one: --hosts, '
                   '--base, --bind-dn, --bind-pw, --tls, --port, --no-verify')
    g.add_argument('--hosts', metavar='H1,H2', help='its servers, in order')
    g.add_argument('--base', metavar='DN', help='where to look: DC=example,DC=local')
    g.add_argument('--bind-dn', metavar='WHO', help='the account it reads with')
    g.add_argument('--bind-pw', metavar='-', help='its password: - asks for it (or '
                   'ACME_BIND_PW) - not on the command line, where ps shows it')
    g.add_argument('--tls', choices=('ldaps', 'starttls', 'none'), help='how it is reached')
    g.add_argument('--port', type=int, metavar='N', help='its port')
    g.add_argument('--no-verify', action='store_true', help='do not check its certificate')
    g.add_argument('--verify-cert', dest='verify_cert', choices=('on', 'off'),
                   help='a directory: check its certificate (on) or not (off) - --no-verify '
                        'could only switch it off')
    g.add_argument('--weak-certs', choices=('on', 'off'), help='take old, weak certificates '
                   '(a 1024-bit key, SHA-1, TLS 1.0) - still checked against the authority')
    g.add_argument('--ca', metavar='FILE', help='the certificate authority (PEM) that signed it')
    g.add_argument('--del-directory', metavar='NAME', help='take one away')
    g.add_argument('--directory-test', metavar='NAME', help='reach every server of it, step by '
                   'step')
    g.add_argument('--directory-user', nargs=2, metavar=('NAME', 'USER'),
                   help='what the directory says about one person, groups and all')
    g = p.add_argument_group('THE SETTINGS AND THE ACCOUNTS')
    g.add_argument('--settings', action='store_true', help='every setting, as it stands')
    g.add_argument('--set', action='append', metavar='KEY=VALUE', help='change one (again for '
                   'more); a secret (a password, a token) as KEY=-: asked for, or one line of '
                   'stdin, or ACME_VALUE_KEY - never written out here')
    g.add_argument('--get', action='append', metavar='KEY', help='what one says, the value '
                   'alone (again for more: KEY=VALUE a line); a secret shown hidden, as --settings')
    g.add_argument('--users', action='store_true', help='who may open the administration pages')
    g.add_argument('--add-user', metavar='NAME', help='make an account (--role)')
    g.add_argument('--role', choices=ROLES_ALL, default=None, help='its role (with --add-user read-only when not given)')
    g.add_argument('--passwd', metavar='NAME', help='set or reset a password - its sign-ins and its '
                   'calendar link end (ACME_PASSWORD in the environment for a script)')
    g.add_argument('--set-role', metavar='NAME', help='change what an account may do (--role)')
    g.add_argument('--del-user', metavar='NAME', help='remove an account')
    g.add_argument('--disable-user', metavar='NAME', help='stop an account signing in')
    g.add_argument('--enable-user', metavar='NAME', help='let it sign in again')
    g.add_argument('--user-contact', metavar='NAME',
                   help='the e-mail address (--mail) and the mobile number (--mobile) of an account '
                        'of acme\'s own: where the portal\'s one-time code goes (empty: none)')
    g.add_argument('--mail', metavar='ADDRESS', default=None, help='with --user-contact or --add-user')
    g.add_argument('--mobile', metavar='NUMBER', default=None, help='with --user-contact or --add-user')
    g.add_argument('--console', action='store_true',
                   help='the acme console: the whole of acme by its menus and the live log '
                        '(q leaves it)')
    g.add_argument('--selinux-check', action='store_true',
                   help='how SELinux stands for acme on this machine: the mode, acme\'s module, the '
                        'labels, booleans and ports it needs, what was refused since the start '
                        '(as root; nothing is changed)')
    g.add_argument('--selinux-want', action='store_true', help=argparse.SUPPRESS)
    g.add_argument('--selinux-after', action='store_true', help=argparse.SUPPRESS)
    g.add_argument('--selinux', nargs='+', action=SelinuxVerb, metavar='VERB',
                   help='SELinux on this machine, as on the pages (Settings - SELinux): check; look (what '
                   'SELinux refuses, sorted, with ids and fixes); fix ID... or fix --all (lists what root '
                   'will do, asks first unless --yes); rules [--take-away ID] (acme\'s local rules); '
                   'prepare (permissive at the next start, from disabled), apply (put in what acme needs, '
                   'while permissive), enforce, permissive - asked first unless --yes; report [FILE] '
                   '(as root)')
    g.add_argument('--all', action='store_true', help='with --selinux fix: everything that can be put right')
    g.add_argument('--take-away', metavar='ID', default=None,
                   help='with --selinux rules: take this rule of acme\'s local module away')
    g.add_argument('--selinux-report', nargs='?', const='', metavar='FILE',
                   help='what SELinux says on this machine, for whoever writes acme\'s module: one '
                        'file (/root/acme-selinux-report-NODE-DATE.tar.gz unless named); nothing '
                        'is changed (as root)')
    g.add_argument('--local-users', action='store_true',
                   help='the local users of each node\'s system (root and UID 1000 and up): who is '
                        'there, sudo, locked, the password')
    g.add_argument('--local-user', nargs=2, metavar=('WHAT', 'NAME'),
                   help='change a local user on the nodes (never root): add, password, aging, set '
                        '(--local-full-name, --local-shell), lock, unlock, sudo-on, sudo-off, drop or '
                        'drop-home - a password is asked, never given on the command line')
    g.add_argument('--local-nodes', metavar='NODES', default='',
                   help='with --local-user: only these nodes (separated by commas); every node if not given')
    g.add_argument('--local-full-name', metavar='TEXT', default=None, help='with --local-user add or '
                   'set: the full name')
    g.add_argument('--local-shell', metavar='PATH', default=None,
                   help='with --local-user add or set: the shell (add: /bin/bash if not given)')
    g.add_argument('--local-must-change', action='store_true',
                   help='with --local-user add or password: to be changed at the next sign-in')
    g.add_argument('--local-sudo', action='store_true',
                   help='with --local-user add: may become root with sudo (as the page\'s "sudo"; '
                        'needs a password)')
    g.add_argument('--local-max-days', metavar='N', type=int, default=None,
                   help='with --local-user aging: days the password is good for (99999: no end)')
    g.add_argument('--local-min-days', metavar='N', type=int, default=None,
                   help='with --local-user aging: the least days between two changes')
    g.add_argument('--local-warn-days', metavar='N', type=int, default=None,
                   help='with --local-user aging: warned so many days before it runs out')
    # The system's trusted roots (1.0.59, as otp 1.0.265): Settings -> Certificates and TLS.
    g.add_argument('--os-roots', action='store_true',
                   help='the system\'s trusted roots: the certificate authorities acme added to the '
                        'trust of every node\'s system, and how each node stands')
    g.add_argument('--os-roots-add', metavar='FILE',
                   help='add the certificate authorities of a file (PEM - one or a chain - or DER) to '
                        'the trust of every node\'s system; asked first unless --yes')
    g.add_argument('--os-roots-remove', metavar='FINGERPRINT',
                   help='take one acme added out of the trust of every node\'s system: its SHA-256 '
                        'fingerprint (12 characters of it at least); asked first unless --yes')
    g.add_argument('--local-policy', action='store_true',
                   help='the password policy of the local users: as set, and as in effect on each node')
    g.add_argument('--local-policy-set', nargs='+', metavar='KEY=VALUE',
                   help='set the password policy of the local users: managed=1 minlen=14 minclass=3 '
                        'maxrepeat=3 difok=5 dictcheck=1 usercheck=1 remember=5 max_days=90 '
                        'min_days=1 warn_days=7 deny=5 unlock_time=900 fail_interval=900 existing=1 - '
                        'or managed=0 (as each system has it)')
    g.add_argument('--console-users', metavar='USERS',
                   help='the console at login for normal users too, through sudo: * (every one), '
                        'none, or names separated by spaces or commas')
    g.add_argument('--console-at-login', choices=('on', 'off', 'status'), metavar='on|off|status',
                   help='open the console when root signs in at the console or over SSH')
    g.add_argument('--admin-2fa', choices=('on', 'off', 'status'), metavar='on|off|status',
                   help='the second step of signing in to these pages, for every account: '
                        'switch it on or off, or say how it stands')
    g.add_argument('--reset-2fa', metavar='NAME', help='take away the second step an account set '
                   'up for these pages: it sets it up again at its next sign-in')
    # Who is signed in (hunt w5), as Settings - Accounts - Signed in now on the pages.
    g.add_argument('--sessions', action='store_true',
                   help='who is signed in now, to these pages and to the portal: the id, the '
                        'account, where, from which address, since, last asked')
    g.add_argument('--session-end', metavar='ID|NAME',
                   help='end a sign-in at once (its id from --sessions), or every sign-in of the '
                        'account NAME')
    g.add_argument('--note', metavar='TEXT', default='', help='a note beside what is made')
    g = p.add_argument_group('THE DATABASE AND ISEMON')
    g.add_argument('--export-config', metavar='FILE', help='the whole configuration into a JSON '
                   'file - settings, directories, accounts, the certificates of the pages, the '
                   'web address, the firewall, and the tables a module carries (its issuers, '
                   'targets...); the certificates and the logs are in --backup')
    g.add_argument('--with-secrets', action='store_true', help='--export-config: with the '
                   'secrets in the clear (passwords, private keys)')
    g.add_argument('--import-config', metavar='FILE', help='a file of --export-config (or of the '
                   'pages\' export) put in (--yes); with --replace, what is not in the file '
                   'is taken away and settings not in it go back to their defaults')
    g.add_argument('--replace', action='store_true', help='with --import-config: replace what '
                   'is here already')
    g.add_argument('--backup', action='store_true', help='a copy of the database, now')
    # The daemon's copies made by a process of their own (1.0.150), not shown.
    g.add_argument('--dump-copy', action='store_true', help=argparse.SUPPRESS)
    g.add_argument('--read-copy', metavar='FILE', help=argparse.SUPPRESS)
    g.add_argument('--restore', metavar='FILE', help='put a copy back (--yes); without --yes, '
                   'what is in it and where it was made')
    g.add_argument('--restore-bundle', metavar='FILE', help='put back a backup sent to a '
                   'destination (acme-backup-....tar.gz.enc): everything - the database, the key '
                   'of its secrets, the node\'s name; without --yes, what is in it')
    g.add_argument('--passphrase-file', metavar='FILE', help='with --restore-bundle: the '
                   'password of the backups, one line (else ACME_BACKUP_PASSWORD, else asked)')
    g.add_argument('--keep-node-name', action='store_true', help='with --restore-bundle or '
                   '--restore: this machine keeps its node name')
    g.add_argument('--rbackup-now', action='store_true', help='a backup to every destination '
                   'switched on (Settings → Backups), now')
    g.add_argument('--rbackup-status', action='store_true', help='the backup destinations and '
                   'the last backups sent')
    g.add_argument('--backup-info', metavar='FILE', help='what a copy holds and the machine it '
                   'was made on, its config.json among it')
    g.add_argument('--tidy', action='store_true', help='delete what has been kept long enough')
    g.add_argument('--isemon-test', action='store_true', help='send one line to isemon’s '
                   'receivers and say what happened')
    g.add_argument('--isemon-sync', metavar='DAYS', type=int, nargs='?', const=365,
                   help='the first full sync to isemon: every certificate, deployment, test, '
                   'target and source as it is now, and the history of DAYS days (365; 0 none)')
    g = p.add_argument_group('WHAT THE PAGES DO, HERE TOO', 'For a server without its pages '
                             '(installed --no-web) or with them down (1.0.187).')
    g.add_argument('--acme', action='store_true', help='the certificates of the pages by ACME: '
                   'each one\'s name, end, who looks after it, its last order')
    g.add_argument('--acme-order', metavar='TARGET', help='order it now, followed here: a node\'s '
                   'name, vip, or all (each one ACME looks after)')
    g.add_argument('--updates', choices=('status', 'check', 'start', 'cancel'), help='the updates '
                   'of the operating system: how they stand, look for them now, start them on '
                   '--node NAME,NAME (every node when none) one at a time, or stop them')
    g.add_argument('--reboot', choices=('ask', 'auto', 'never'), default='ask', help='with '
                   '--updates start: restart a node whose update needs it - ask on the pages, '
                   'by itself, or never [ask]')
    g.add_argument('--restart-nodes', metavar='NODE,NODE', help='restart these machines now, one '
                   'at a time, the service kept on the others (all: every node)')
    # The page's Power off (hunt w5): it had no command line and no place in the console.
    g.add_argument('--power-off-nodes', metavar='NODE,NODE', help='switch these machines off '
                   'now, together (all: every node) - nothing answers on them until somebody '
                   'switches them on at the machines (--yes)')
    g.add_argument('--restarts', action='store_true', help='the restarts asked for, and how they '
                   'went')
    g.add_argument('--mail-test', metavar='ADDRESS', help='send a test mail now, every step said')
    g.add_argument('--sms-test', metavar='NUMBER', help='send a test SMS now (a code that opens '
                   'nothing)')
    g.add_argument('--ssh-tokens', action='store_true', help='the SSH tokens (Settings - SSH '
                   'server), each one\'s way and when last used')
    g.add_argument('--ssh-token-add', metavar='NAME', help='an SSH token for the account NAME: '
                   'from the app (its QR code shown once), or --by mail|sms --to')
    g.add_argument('--ssh-token-del', metavar='NAME', help='take an SSH token away')
    g.add_argument('--by', choices=('app', 'mail', 'sms'), help='with --ssh-token-add: the codes '
                   'come from the app (the default), or are sent by mail or SMS')
    g.add_argument('--to', metavar='ADDRESS|NUMBER', help='with --ssh-token-add --by mail|sms: '
                   'where the codes go')
    g.add_argument('--no-qr', action='store_true', help='with --ssh-token-add: no QR code, the '
                   'key only')
    g.add_argument('--invert', action='store_true', help='the QR code for a light terminal')
    g.add_argument('--lockouts', action='store_true', help='who and what is locked out now: '
                   'the pages\' sign-ins, the codes sent')
    g.add_argument('--lockouts-clear', metavar='all|KIND:WHO', help='forget a lockout (the KIND '
                   'and WHO --lockouts shows), or every one, on every node')
    g.add_argument('--siem-test', action='store_true', help='a test line to the syslog servers '
                   '(SIEM), sent by every node (--node: one), and what each said')
    g.add_argument('--proxy-test', metavar='URL', nargs='?', const='', help='the way out through '
                   'the proxy tried on every node (an address of your own, or the upgrades\' one)')
    g.add_argument('--snmp-test', action='store_true', help='each node\'s SNMPv3 agent asked as a '
                   'manager would ask it')
    g.add_argument('--snmp-trap', action='store_true', help='a test trap from every node to the '
                   'receivers set')
    # Settings → Alerts and reports, and Monitoring's preview, on the command line (hunt w2)
    g.add_argument('--alerts', nargs='?', const='show', choices=('show', 'check', 'test', 'forget'),
                   help='the alerts: what they see wrong now (show), look now and mail what is '
                   'new (check), a test mail to their addresses (test), forget what was sent '
                   '(forget, --yes) - as Settings → Alerts and reports')
    g.add_argument('--metrics-preview', action='store_true', help='what this node answers '
                   'Prometheus now (/metrics), as Settings → Monitoring shows it')
    g.add_argument('--snmp-mib', action='store_true', help='ACME-MIB, the objects the SNMPv3 '
                   'agent answers - to stdout, or into --out FILE')
    g.add_argument('--snmp-zabbix-template', action='store_true', help='the template "acme by '
                   'SNMP" for Zabbix 7.0 (YAML, made from ACME-MIB) - to stdout, or into --out '
                   'FILE; import it in Zabbix: Data collection, Templates, Import')
    g.add_argument('--db-tls', action='store_true', help='encryption to the database server: how '
                   'each node reaches it, and its certificates')
    g.add_argument('--db-tls-probe', metavar='MODE', choices=('require', 'verify-ca', 'verify-full'),
                   help='try that mode from every node, changing nothing')
    g.add_argument('--db-tls-apply', metavar='PHASE', choices=('server', 'connect', 'server_off'),
                   help='a step of the wizard on every node: server (acme\'s certificates into the '
                   'PostgreSQLs), connect (each node\'s connection to --db-tls-mode), server_off')
    g.add_argument('--db-tls-mode', choices=('', 'require', 'verify-ca', 'verify-full'), default=None,
                   help='with --db-tls-apply connect: the mode ("" no TLS) [verify-full]')
    g.add_argument('--db-tls-ca', choices=('acme', 'system', 'given', 'keep'), default='acme',
                   help='whose authority checks the server: acme\'s, the system\'s, one given '
                   'with --ca FILE, the one kept [acme]')
    g.add_argument('--isemon-tls', action='store_true', help='the encrypted sending to isemon: '
                   'how it stands on each node')
    g.add_argument('--isemon-tls-probe', metavar='HOST[:PORT]', help='isemon over TLS tried from '
                   'every node (--db-tls-ca acme|system|given --ca FILE; --no-verify; --mtls)')
    g.add_argument('--isemon-tls-apply', metavar='HOST[:PORT]', help='send to isemon over TLS from '
                   'now on')
    g.add_argument('--isemon-tls-off', metavar='HOST', nargs='?', const='', help='back to plain '
                   'TCP (514)')
    g.add_argument('--isemon-tls-bundle', metavar='FILE', help='the zip for isemon\'s side (its '
                   'certificate and key, locked with a passphrase asked for; --names, --mtls)')
    g.add_argument('--names', metavar='N1,N2', help='with --isemon-tls-bundle, --tls-csr, '
                   '--tls-selfsigned: the names it is for')
    g.add_argument('--mtls', action='store_true', help='with --isemon-tls-*: each node shows its '
                   'own certificate too')
    g.add_argument('--ntp', action='store_true', help='the time: each node\'s servers and how far off')
    g.add_argument('--ntp-sync', action='store_true', help='set the clock of this node (--node: '
                   'another) from its servers now')
    g.add_argument('--net', action='store_true', help='each node\'s network as it read it')
    g.add_argument('--hisec', action='store_true', help='high security: every rule, kept or not, '
                   'and its exceptions')
    g.add_argument('--guard-status', action='store_true',
                   help='the guard against writes to the database on this node: on or off, and '
                        'every row that reaches root not as acme wrote it')
    g.add_argument('--hisec-waive', nargs=2, metavar=('RULE', 'on|off'), help='make RULE an '
                   'exception of high security, or not any more')
    g.add_argument('--sso-status', action='store_true',
                   help='the sign-in by a load balancer or WAF on the enrolment pages: on or off, '
                        'which balancers, which header, and the last sign-in each node saw')
    g.add_argument('--sso-key', action='store_true',
                   help='make a new key for the balancer to send in X-Acme-Sso-Key, shown once '
                        '(the one before is no longer taken)')
    g.add_argument('--kerberos', action='store_true',
                   help='signing in with Windows (Kerberos): each part on or off, its realm, the '
                        'keytab\'s principals (never a key), the names and their SPNs, each node')
    g.add_argument('--kerberos-keytab', metavar='FILE',
                   help='put in the keytab of the service account (made by ktpass) - for both '
                        'parts, every node writes it out itself')
    g.add_argument('--kerberos-keytab-off', action='store_true',
                   help='take the keytab away: nobody signs in with Windows until another is put in')
    g.add_argument('--cert-login', action='store_true',
                   help='signing in with a certificate (a smart card, a YubiKey): each part on or '
                        'off, the port, the authorities put in, the CRLs fetched, each node')
    g.add_argument('--cert-login-ca', metavar='FILE',
                   help='put in the authorities of the people\'s certificates (the issuing one and '
                        'its root; PEM, DER or .p7b) - for both parts, every node writes them out')
    g.add_argument('--cert-login-ca-off', metavar='SHA256',
                   help='take one authority away, by its SHA-256 (the first 12 characters or more, '
                        'as acme --cert-login shows it)')
    g.add_argument('--cert-login-crl', action='store_true',
                   help='the CRLs of the sign-in with a certificate: each address, its authority, '
                        'number, this and next update, revoked entries, signature, and each node\'s '
                        'fetch - those the authorities name and not fetched yet too')
    g.add_argument('--cert-login-crl-fetch', metavar='URL', nargs='?', const='',
                   help='fetch every CRL again now (or the one at URL) - on every node, each '
                        'itself; a fetch that fails lets nobody in that was not before')
    g.add_argument('--cert-login-crl-clear', metavar='URL', nargs='?', const='',
                   help='forget the CRLs kept (or the one at URL) on every node - the next sign-in '
                        'fetches them again (all of them: asks; --yes)')
    g.add_argument('--cert-login-ocsp', action='store_true',
                   help='the OCSP answers of the sign-in with a certificate kept on each node: '
                        'the certificate, its status, the responder, this and next update, errors')
    g.add_argument('--cert-login-ocsp-fetch', metavar='KEY', nargs='?', const='',
                   help='ask every OCSP responder again now (or the one answer of KEY, as '
                        '--cert-login-ocsp --json says it) - on every node, each itself; exit 1 '
                        'if one did not answer')
    g.add_argument('--cert-login-ocsp-clear', metavar='KEY', nargs='?', const='',
                   help='forget the OCSP answers kept (or the one of KEY) on every node - the next '
                        'sign-in asks again (all of them: asks; --yes)')
    g.add_argument('--cert-login-lookup', metavar='NAME',
                   help='look a person up for their certificate request (an account, DOMAIN\\name, '
                        'a UPN or an e-mail address): the CN, the UPN and the SAN URL of the strong '
                        'mapping (KB5014754), the SID, the account\'s state, the role it would '
                        'get, and the request for openssl and certreq - read only')
    g.add_argument('--part', choices=('admin', 'portal'), default='admin',
                   help='with --cert-login-lookup: the administration (admin, the default) or the '
                        'enrolment pages (portal)')
    g.add_argument('--api', nargs='+', metavar=('METHOD PATH', 'BODY'), help='any page\'s question '
                   'as the pages ask it: GET /api/ntp, or POST /api/osup \'{"action": "check"}\' '
                   '(BODY - : read from stdin, for one holding a secret) - the answer as JSON')
    g = p.add_argument_group('MAINTENANCE AND UPGRADES')
    g.add_argument('--maintenance', choices=('on', 'off', 'status'), help='this node out of '
                   'service (no work of its own, /healthz 503) or back; status says which')
    g.add_argument('--node', metavar='NAME', help='with --maintenance, --set (a node\'s own '
                   'setting; * for the cluster\'s own value), --change-keep: another node of '
                   'the cluster rather than this one')
    g.add_argument('--why', metavar='TEXT', help='with --maintenance on: why, for the events; '
                   'with --approve, --decline: what the person who asked is told')
    g.add_argument('--upgrade-status', action='store_true', help='the package sent on the pages '
                   'and how an upgrade started there is going')
    g.add_argument('--upgrade-check', action='store_true', help='look at upgrade_url now for a '
                   'newer acme (as Settings → Upgrades → Look now)')
    g.add_argument('--upgrade-online', nargs='?', const='newest', metavar='VERSION',
                   help='fetch the newest acme (or VERSION) from upgrade_url, check its '
                        'signature, and upgrade every node one at a time - followed here with '
                        'its progress (--yes: without asking)')
    g.add_argument('--upgrade-follow', action='store_true', help='follow an upgrade going on, '
                   'with its progress, until it ends')
    g.add_argument('--downgrade-check', action='store_true', help='the versions at upgrade_url '
                   'older than this one, and whether each may be gone back to')
    g.add_argument('--downgrade', metavar='VERSION|FILE', help='go back to an older acme - VERSION '
                   'from upgrade_url, or an acme-X.Y.Z.tar.gz - only when it is safe: checked '
                   'against how far back the versions that ran here allow, and against the '
                   'database\'s tables; the database itself is not touched. Every node, one at '
                   'a time (--yes: without asking)')
    g.add_argument('--rename-from-opt', action='store_true', help=argparse.SUPPRESS)
    g.add_argument('--web-access', nargs='*', metavar='PART=WHO', help='who may reach the '
                   'pages (Settings - Firewall and access): without PART=WHO, the lists as they '
                   'are; PART is admin, portal, health or all, WHO is everybody or addresses and '
                   'networks with commas (admin=10.0.0.0/8,192.168.1.5); a part not given stays '
                   'as it is. On trial: keep it with --change-keep fw')
    g.add_argument('--change-keep', metavar='net|fw', choices=('net', 'fw'),
                   help='keep a change on trial: a node\'s new network (with --node) or the '
                        'firewall - not kept, it goes back by itself')
    g.add_argument('--change-back', metavar='net|fw', choices=('net', 'fw'),
                   help='put back now what was there before a change on trial')
    g.add_argument('--upgrade-cancel', action='store_true', help='stop an upgrade started on '
                   'the pages: the nodes not yet begun stay as they are')
    g = p.add_argument_group('HIGH AVAILABILITY (TWO NODES, ONE POSTGRESQL)')
    g.add_argument('--ha-status', action='store_true', help='the nodes of the cluster and how '
                   'long since each was heard from')
    g.add_argument('--ha-setup', action='store_true', help='the wizard, on the first node (as '
                   'root): checks, opens PostgreSQL to the second node, writes the bundle')
    g.add_argument('--ha-bundle', metavar='FILE', help='only the bundle for the second node, '
                   'locked with a passphrase that is printed once')
    g.add_argument('--ha-join', metavar='FILE', help='on the second node (as root): join the '
                   'cluster the bundle came from')
    g.add_argument('--ha-peer', metavar='ADDRESS', help='the other node\'s address (for '
                   '--ha-setup)')
    g.add_argument('--ha-peer-port', type=int, metavar='N', default=None,
                   help='the other node\'s PostgreSQL port (5432)')
    g.add_argument('--ha-address', metavar='ADDRESS', help='this node\'s address as the other '
                   'reaches it (default: the one it uses to reach the outside)')
    g.add_argument('--ha-shared', action='store_true', help='with --ha-setup: both nodes open '
                   'one PostgreSQL elsewhere, instead of each its own, replicated')
    g.add_argument('--ha-pause', nargs='?', const='both', choices=('both', 'in', 'out'),
                   help='stop replicating for now (in: what this node takes, out: what the '
                   'other takes from it); it waits in the slot, up to %s' % HA_SLOT_KEEP)
    g.add_argument('--ha-resume', nargs='?', const='both', choices=('both', 'in', 'out'),
                   help='replicate again, from where it stopped')
    g.add_argument('--ha-stop', action='store_true', help='replication off for good: each node '
                   'goes on alone (--yes)')
    g.add_argument('--ha-resync', action='store_true', help='rebuild this node from the other: '
                   'its tables emptied and every row copied over')
    g.add_argument('--pg-checksums', nargs='?', const='status', choices=('status', 'on'),
                   help='the data checksums of this node\'s PostgreSQL: status, or on (as root, '
                        '--yes; PostgreSQL stopped a moment - in a cluster one node at a time, '
                        'the other answering)')
    g.add_argument('--ha-compare', action='store_true', help='the rows of every table here and '
                   'on the other node, side by side: are they the same?')
    g.add_argument('--ha-readdress', action='store_true', help='a node\'s address changed '
                   '(as root): --ha-address NEW for this node\'s own, --ha-peer NEW for the '
                   'other\'s - this node put right and the other told (docs/renaming-and-'
                   'readdressing.md)')
    g.add_argument('--ha-tls', action='store_true', help='the link between the two databases: '
                   'how it is protected, each node\'s step and certificate')
    g.add_argument('--ha-tls-repair', action='store_true', help='encrypt and check the link '
                   'between the databases (verify-full) on both nodes - or start the steps again')
    g.add_argument('--ha-tls-off', action='store_true', help='TLS between the databases off '
                   'again on both nodes (the steps the other way round; --yes)')
    g.add_argument('--ha-renamed', metavar='OLD', help='this node was called OLD: what was '
                   'kept under that name (its own settings, maintenance, certificate, place in '
                   'the VIP address) carried to its name now, and OLD off the list')
    g.add_argument('--ha-forget', metavar='NAME', help='take a node off the list for good (one '
                   'that was removed or reinstalled under another name)')
    g.add_argument('--ha-standalone', action='store_true', help='leave the cluster and go on '
                   'alone, keeping everything: replication off, the other node forgotten, '
                   'config.json one server\'s again (--yes)')
    # When the nodes lose each other (1.0.14, docs/split-brain.md): the card of High
    # availability on the command line.
    g.add_argument('--split', action='store_true', help='when the two nodes lose each other: '
                   'what each does now, the choices, the last time apart')
    g.add_argument('--split-mode', choices=('off', 'arbiter', 'priority'), help='who answers '
                   'while the nodes are apart: off (both, as before), arbiter (the node that '
                   'reaches neither the other nor its arbiter steps aside - tried from every '
                   'node first), priority (the preferred node alone)')
    g.add_argument('--split-prefer', metavar='NODE|first', help='the preferred node (first: '
                   'the first node of the cluster)')
    g.add_argument('--split-after', type=int, metavar='S', help='seconds without the other '
                   'node\'s database before the nodes count as apart, 5-300 [20]')
    g.add_argument('--split-arbiter', action='append', metavar='NODE=TARGETS', help='a node\'s '
                   'arbiter: addresses or name:port, up to five; NODE= alone: its gateway')
    for _k, _w in (('renew', 'renewals, deployments and signing only on the preferred node'),
                   ('halve', 'half the tries to the pause'),
                   ('freeze', 'changes only on the preferred node'),
                   ('report', 'an alert, and a report afterwards')):
        g.add_argument('--split-' + _k, choices=('on', 'off'), help='while apart: ' + _w)
    g.add_argument('--split-try', action='store_true', help='try each node\'s arbiter from '
                   'that node (as saved, or as given with --split-arbiter)')
    g.add_argument('--ha-db-host', metavar='HOST', help='the database\'s address as the other '
                   'node reaches it (default: this machine\'s)')
    g.add_argument('--node-name', metavar='NAME', help='this node\'s name (--ha-join, '
                   '--ha-setup)')
    g.add_argument('--trusted-proxy', action='append', metavar='CIDR', help='the load '
                   'balancer\'s address: nginx takes the client\'s from X-Forwarded-For when '
                   'it comes from there (again for more)')
    g = p.add_argument_group('TLS AND THE VIP ADDRESS')
    g.add_argument('--web-status', action='store_true', help='the certificates of the nodes and '
                   'of the VIP address, their TLS settings, and where the address is')
    g.add_argument('--tls-for', metavar='TARGET', help='which: a node\'s name, or vip (the web '
                   'address) [this node]')
    g.add_argument('--tls-import', nargs='+', metavar='FILE', help='a certificate in: PEM '
                   'files (certificate, key, chain, root - in any order, or all in one) or a '
                   '.pfx / .p12; its password in ACME_TLS_PASSWORD. An RSA and an ECDSA '
                   'certificate of the same names together (both keys in the PEM, or two .pfx): '
                   'both put in, the ECDSA one beside')
    g.add_argument('--tls-preset', choices=['standard', 'intermediate', 'modern'],
                   help='the protocols and ciphers: standard (TLS 1.2+1.3, ECDHE), intermediate '
                   '(Mozilla, with DHE), modern (TLS 1.3 only)')
    g.add_argument('--tls-dh', choices=sorted(DH_WORDS), help='the DH parameters')
    g.add_argument('--tls-hsts', type=int, metavar='SECONDS', help='Strict-Transport-Security '
                   '(0 = none)')
    g.add_argument('--tls-csr', metavar='CN', help='a certificate request for --tls-for (its key '
                   'waits here; --names, --org): printed, for your authority - then --tls-import what '
                   'it sends back')
    g.add_argument('--tls-selfsigned', metavar='CN', help='a certificate of its own for --tls-for '
                   '(--names; --days [825])')
    g.add_argument('--org', metavar='TEXT', default='', help='with --tls-csr, --tls-selfsigned: the '
                   'organisation')
    g.add_argument('--days', type=int, default=None,
                   help='how many days: --tls-selfsigned [825, 1-3650], --selfsigned [365], '
                        '--ca-create [3650], an intermediate [1825], --ca-sign [the profile\'s]')
    g.add_argument('--tls-chain', action='store_true', help='the chain of --tls-for checked '
                   'against the system\'s roots and completed: an intermediate it did not come '
                   'with fetched from its CA Issuers address (nginx then sends the whole chain)')
    g.add_argument('--tls-chain-add', metavar='FILE', help='the missing authority of --tls-for\'s '
                   'chain by hand (PEM or .cer): intermediates into the chain, a root kept to '
                   'check with, never sent')
    g.add_argument('--tls-export', nargs=2, metavar=('FORMAT', 'FILE'), help='the certificate of '
                   '--tls-for into FILE: pem, fullchain, der, p7b, pfx or pemkey (the last two with '
                   'its private key, locked with a password asked for; --legacy: a PFX older Windows '
                   'open)')
    g.add_argument('--legacy', action='store_true', help='with --tls-export pfx: 3DES, for Windows '
                   'before 10 (1709) and Server 2016')
    g.add_argument('--tls-forget', action='store_true', help='acme no longer looks after the TLS of '
                   '--tls-for (nginx keeps the files it has; --yes)')
    g.add_argument('--vip-set', metavar='ADDRESS/PREFIX', help='the VIP address (192.0.2.10/24), '
                   'with --vip-fqdn, --vip-vrid, --vip-iface')
    g.add_argument('--vip-fqdn', metavar='NAME', help='its host name')
    g.add_argument('--vip-vrid', type=int, metavar='N', help='its VRRP id, 1-255 [51]')
    g.add_argument('--vip-iface', action='append', metavar='NODE=IFACE', help='the interface '
                   'it goes on, on that node (again for the other; default: the one with the '
                   'node\'s address)')
    g.add_argument('--vip', choices=['on', 'off'], help='the VIP address on or off')
    g.add_argument('--vip-move', metavar='NODE', help='the VIP address to that node')
    g.add_argument('--vip-return', metavar='NODE|stay', help='where the VIP address goes back '
                   'to when it is well: a node (always back to it), or "stay" (it stays where it '
                   'is until that node fails or it is moved by hand)')
    g.add_argument('--web-retry', action='store_true', help='this node asks root again for what '
                   'failed')
    g.add_argument('--yes', action='store_true', help='do not ask')
    g.add_argument('--discard-local', action='store_true',
                   help='--ha-join: go on even though this node holds secrets of its own, '
                        'which joining throws away (1.0.59: --yes alone no longer means that)')
    for fn in HOOKS['cli_args']:
        fn(p)
    return p


HELP_EXAMPLES = [
    ('acme', 'what it is doing (the same as --status)'),
    ('acme --check', 'every part of it: the key, the copies, PHP, the directories'),
    ('acme --console', 'the menus, on the server\'s own screen'),
    ("acme --add-directory AD --hosts dc1.example.local,dc2.example.local \\\n"
     "    --base DC=example,DC=local --bind-dn acme@example.local --bind-pw -", ''),
    ("acme --set admin_directory=AD --set 'admin_group_cert=CERT_ADMINS'", ''),
    ('acme --set isemon=1 --set isemon_targets=isemon.example.local:514/tcp', ''),
    ('acme --ha-setup --ha-peer 192.0.2.12', 'make this the first node of two; then copy the '
     'bundle over'),
    ('acme --ha-join /root/acme-join-acme1.json', 'on the second node: join'),
]



def become_service_user():
    """Run as the daemon's own account when started as root, so that nothing
    the command line writes - the database file and its journal, a copy, the
    key of the secrets - ends up root's and out of the daemon's reach."""
    if os.geteuid() != 0 or os.environ.get('ACME_STAY_ROOT'):
        return
    try:
        import pwd
        import grp
        pw = pwd.getpwnam(SERVICE_USER)
    except (KeyError, ImportError):
        return
    try:
        groups = [g.gr_gid for g in grp.getgrall() if SERVICE_USER in g.gr_mem]
        os.setgroups(sorted(set(groups + [pw.pw_gid])))
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
    except OSError as e:
        sys.stderr.write('acme: could not become %s (%s); going on as root\n' % (SERVICE_USER, e))


def chown_to_service(path, mode=None):
    """A file root just wrote, given to the daemon's account - opened without
    following a link, and changed as the open file (1.0.101): by its name,
    a link put in its place meanwhile handed the service any file."""
    if os.geteuid() != 0:
        return
    ids = service_ids()
    if not ids:
        return
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0))
    except OSError:
        return
    try:
        if (os.fstat(fd).st_mode & 0o170000) != 0o100000:    # not a plain file
            return
        os.fchown(fd, ids[0], ids[1])
        if mode is not None:
            os.fchmod(fd, mode)
    except OSError:
        pass
    finally:
        os.close(fd)


NGINX_CONF_PATHS = ('/etc/nginx/conf.d/acme.conf', '/etc/nginx/sites-enabled/acme.conf',
                    '/etc/nginx/sites-available/acme.conf')


def nginx_trusted_proxies(cidrs, pal):
    """The load balancer's addresses into nginx: the client's own address is
    then taken from X-Forwarded-For when a request comes from one of them -
    for the allow lists, the sign-in throttle and every log."""
    conf = next((p for p in NGINX_CONF_PATHS if os.path.exists(p)), None)
    if not conf:
        print(pal.bad_line('no nginx configuration of acme was found (%s)'
                           % ', '.join(NGINX_CONF_PATHS)))
        return False
    for c in cidrs:
        address_net(c)
    text = Path(conf).read_text()
    if '# ACME-REALIP-BEGIN' in text:
        # Set on the pages (otp 1.0.237): one place for it, not two that undo each other.
        print(pal.bad_line('it is set on the pages (Settings - Firewall and access - Behind a load '
                           'balancer or WAF): change it there, or acme --set web_proxy_from=\'%s\''
                           % ' '.join(cidrs)))
        return False
    block = ('    # REALIP-BEGIN - the load balancer(s), written by acme --trusted-proxy\n'
             + ''.join('    set_real_ip_from %s;\n' % c for c in cidrs)
             + ('    real_ip_header X-Forwarded-For;\n    real_ip_recursive on;\n' if cidrs else '')
             + '    # REALIP-END\n')
    if '# REALIP-BEGIN' in text:
        text = re.sub(r'    # REALIP-BEGIN.*?# REALIP-END\n', lambda m: block, text, flags=re.S)
    else:
        # ...in the HTTPS server, which is the one with the pages - not the
        # first block in the file, which is the port-80 redirect. The block
        # whose `listen` names 443 is the one; failing that, the last one.
        heads = list(re.finditer(r'server\s*\{[^\n]*\n', text))
        if not heads:
            print(pal.bad_line('no server block was found in %s' % conf))
            return False
        chosen = heads[-1]
        for i, h in enumerate(heads):
            end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
            if re.search(r'^\s*listen\s[^;]*\b443\b', text[h.end():end], re.M):
                chosen = h
                break
        text = text[:chosen.end()] + block + text[chosen.end():]
    Path(conf + '.before-realip').write_text(Path(conf).read_text())
    Path(conf).write_text(text)
    got = subprocess.run(['nginx', '-t'], capture_output=True, text=True)
    if got.returncode != 0:
        Path(conf).write_text(Path(conf + '.before-realip').read_text())
        print(pal.bad_line('nginx did not take it, so it was put back: %s'
                           % (got.stderr.strip().split('\n')[-1])))
        return False
    subprocess.run(['systemctl', 'reload', 'nginx'], capture_output=True)
    print(pal.ok_line('nginx takes the client\'s address from X-Forwarded-For when it comes '
                      'from %s' % ', '.join(cidrs) if cidrs else 'nginx trusts no proxy'))
    return True


def cli_ha(args, pal):
    """The high-availability wizard and its parts, as root."""
    def ask(prompt, default=''):
        if args.yes or not sys.stdin.isatty():
            return default
        got = input('%s%s: ' % (prompt, ' [%s]' % default if default else '')).strip()
        return got or default

    if os.geteuid() != 0 and (args.ha_setup or args.ha_join or args.trusted_proxy):
        raise SystemExit('acme: run this as root - it changes PostgreSQL, nginx and the key '
                         'of the sealed secrets')
    os.environ['ACME_STAY_ROOT'] = '1'
    load_config(saved=None)
    if args.trusted_proxy and not (args.ha_setup or args.ha_join):
        return 0 if nginx_trusted_proxies(args.trusted_proxy, pal) else 1

    if args.ha_join:
        try:
            bundle = Path(args.ha_join).read_text()
        except OSError as e:
            raise SystemExit('acme: %s' % e)
        phrase = os.environ.get('ACME_HA_PASSPHRASE') or getpass.getpass(
            'The passphrase printed with the bundle: ')
        try:
            data = bundle_open(bundle, phrase)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        peer = data.get('peer') or {}
        if data.get('mode') == 'replicated':
            return cli_ha_join_replicated(args, pal, data, ask)
        print(pal.head('joining the cluster of %s' % (peer.get('name') or '?'))
              + pal.dim('  (%s)' % db_where(data['db'])))
        name = args.node_name or ask('This node\'s name', socket.gethostname().split('.')[0])
        try:
            store0 = Storage(open_db())
            HA_STORE['store'] = store0
        except Exception:                               # noqa: BLE001
            pass
        def said(step, ok, words):
            print((pal.ok_line if ok else pal.warn_line)(words))
            if step == 'firewall':
                for a in {str(peer.get('address') or ''), str(data['db'].get('db_host') or '')}:
                    try:
                        plain_ip(a, 'address')
                    except ValueError:
                        continue
                    okb, w = iptables_open(a)
                    if w:
                        print((pal.ok_line if okb else pal.bad_line)(w))
        try:
            got = ha_join(data, name, even_if_data=args.discard_local, by='command line',
                          say=said, root_now=True)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        chown_to_service(sealing_key_path(), 0o600)
        chown_to_service(CONFIG_FILE, 0o640)
        print(pal.ok_line('the database: %s (%s record(s) in it)' % (got['where'], got['rows'])))
        print(pal.ok_line('the key that opens the sealed secrets is the cluster\'s'))
        if args.trusted_proxy:
            nginx_trusted_proxies(args.trusted_proxy, pal)
        if not os.environ.get('ACME_HA_NO_RESTART'):
            # Stopped first, the guard's file emptied again while it is (1.0.101): the daemon
            # running meanwhile could write back what it had counted on its old database.
            subprocess.run(['systemctl', 'stop', 'acme'], capture_output=True)
            dbguard_forget_seen('this node joined the cluster on the command line', hold=True)
            chown_to_service(DBGUARD_FILE, 0o600)
            subprocess.run(['systemctl', 'start', 'acme'], capture_output=True)
            print(pal.ok_line('acme started again on it as %s' % name))
        print(pal.dim('  Both nodes are in the list:  acme --ha-status'))
        print(pal.dim('  Sign in with the accounts of the cluster - the ones of this node were '
                      'in its own database, which is no longer used.'))
        return 0

    if args.ha_resync:
        return cli_ha_resync(args, pal)
    if args.ha_standalone:
        return cli_ha_standalone(args, pal)
    # --ha-setup and --ha-bundle: the first node.
    store = Storage(open_db())
    load_config(saved=store.settings_saved())
    HA_STORE['store'] = store
    host0 = str(CONFIG.get('db_host') or '')
    if store.db.engine == 'postgres' and (host0 in ('', 'localhost', '127.0.0.1', '::1') or
                                          db_agent_here()) \
            and not args.ha_shared and (args.ha_setup or CONFIG.get('ha_mode') == 'replicated'):
        if not args.ha_setup and CONFIG.get('ha_mode') == 'replicated':
            return cli_ha_bundle_again(args, pal, store)
        return cli_ha_setup_replicated(args, pal, store, ask)
    print(pal.head('high availability - the first node') + pal.dim('  (%s)' % node_name()))
    bad = False
    for c in ha_checks(store):
        if c['ok'] and not c.get('warn'):
            print(pal.ok_line(c['says']))
        elif c.get('warn'):
            print(pal.warn_line(c['says']))
        else:
            print(pal.bad_line(c['says']))
            bad = True
    if bad:
        return 1
    host = str(CONFIG.get('db_host') or '')
    local = host in ('', 'localhost', '127.0.0.1', '::1')
    db_host = args.ha_db_host or (node_address() if local else host)
    if args.ha_setup:
        peer = args.ha_peer or ask('The other node\'s address')
        if local:
            if not peer:
                raise SystemExit('acme: the other node\'s address is needed: --ha-peer ADDRESS')
            try:
                peer_address(peer)
            except ValueError as e:
                raise SystemExit('acme: %s' % e)
            try:
                for line in pg_open_to(peer, CONFIG.get('db_name'), CONFIG.get('db_user')):
                    print(pal.ok_line('PostgreSQL: %s' % line))
            except ValueError as e:
                raise SystemExit('acme: PostgreSQL could not be opened to %s: %s' % (peer, e))
            if True:
                listen = pg_local_admin('SELECT pending_restart FROM pg_settings WHERE '
                                        "name = 'listen_addresses'")
                if listen == 't':
                    unit = tune_restart_unit() or 'postgresql'
                    if args.yes or ask('PostgreSQL has to start again to listen on the network '
                                       '- restart %s now? (yes/no)' % unit, 'yes') == 'yes':
                        subprocess.run(['systemctl', 'restart', unit], capture_output=True)
                        print(pal.ok_line('%s started again' % unit))
                    else:
                        print(pal.bad_line('restart %s before the other node joins' % unit))
            firewall_peer(peer, pal, 5432)
        if peer:
            cli_ha_open_now(store, peer, pal)
        if args.trusted_proxy:
            nginx_trusted_proxies(args.trusted_proxy, pal)
        name = args.node_name
        if name and name != node_name():
            write_file_settings({'node_name': name})
            chown_to_service(CONFIG_FILE, 0o640)
    data = ha_bundle_data(store, db_host)
    if args.ha_setup and args.ha_peer:
        data['joining'] = args.ha_peer
    phrase = ha_passphrase()
    target = Path(args.ha_bundle or '/root/acme-join-%s.json' % node_name())
    write_private(target, json.dumps(dict(bundle_lock(data, phrase), about=ha_bundle_about(data)),
                                     indent=1) + '\n')
    store.add_event('settings', 'a bundle for a second node was made on the command line '
                    '(the database at %s)' % db_host, 'warn', who='command line')
    print('')
    print(pal.ok_line('the bundle for the second node: %s' % target))
    print('  ' + pal.bold('its passphrase, shown only now: ') + pal.info(phrase))
    print('')
    print(pal.head('on the second node'))
    print('  1. install the same version:   ./install.sh --with-db postgres --yes')
    print('  2. copy the bundle over:       scp %s root@SECOND:/root/' % target)
    print('  3. join:                       acme --ha-join /root/%s' % target.name)
    print('')
    print(pal.head('in front of both'))
    print('  HTTPS: round robin, no stickiness needed; health check  GET /healthz  (200 = up).')
    print('  The load balancer\'s address on both nodes:  acme --trusted-proxy CIDR')
    return 0


def cli_ha_open_now(store, peer, pal):
    """The node being joined let into this node's firewall at once (1.0.210),
    for a day - before the cluster is made, the firewall knew of no other
    node and kept it out."""
    try:
        ips = ha_pending_add(store, peer, 'command line', 'the node being joined')
        got = fw_apply_wait(store, 60, run_helper=True)
    except Exception as e:                              # noqa: BLE001
        print(pal.warn_line('the firewall could not be opened to %s: %s' % (peer, e)))
        return
    if got['state'] == 'done':
        print(pal.ok_line('acme\'s firewall (ACME-IN) lets %s in, for a day until it has joined '
                          '- applied: %s' % (', '.join(ips), got['said'])))
    elif got['state'] == 'off':
        print(pal.dim('  acme\'s firewall (ACME-IN): %s' % got['said']))
    else:
        print(pal.bad_line('acme\'s firewall (ACME-IN) does NOT let %s in yet: %s' % (
            ', '.join(ips), got['said'])))
    for ip in ips:
        okb, words = iptables_open(ip)
        if words:
            print((pal.ok_line if okb else pal.bad_line)(words))


def firewall_peer(peer, pal, port=5432):
    """firewalld letting the other node - one address - reach PostgreSQL."""
    if db_agent_here():
        # On the database server, by its agent (1.0.113): the other server and the other node.
        try:
            for line in db_agent_fw([peer] + db_agent_link_peers()).get('said') or []:
                print(pal.ok_line('the database server: %s' % line))
        except ValueError as e:
            print(pal.bad_line('the database server\'s firewall: %s' % e))
        return
    if shutil.which('firewall-cmd'):
        a = peer_address(peer)
        rule = ('rule family="%s" source address="%s/%d" port port="%d" protocol="tcp" accept'
                % ('ipv4' if a.version == 4 else 'ipv6', a, 32 if a.version == 4 else 128,
                   port))
        # Every step checked and said as it is (1.0.210): "lets ... in" was
        # printed whatever firewall-cmd answered.
        if subprocess.run(['firewall-cmd', '--state'], capture_output=True).returncode != 0:
            return
        bad = ''
        for args in (['--permanent', '--add-rich-rule=' + rule], ['--add-rich-rule=' + rule]):
            got = subprocess.run(['firewall-cmd'] + args, capture_output=True, text=True)
            if got.returncode != 0 and 'ALREADY_ENABLED' not in (got.stderr + got.stdout):
                bad = (got.stderr or got.stdout).strip()[-200:] or 'exit %d' % got.returncode
                break
        live = subprocess.run(['firewall-cmd', '--query-rich-rule=' + rule], capture_output=True)
        if bad or live.returncode != 0:
            print(pal.bad_line('firewalld does NOT let %s reach PostgreSQL (TCP %d): %s - as '
                               'root:  firewall-cmd --permanent --add-rich-rule=\'%s\' && '
                               'firewall-cmd --reload' % (peer, port, bad or 'the rule is not '
                                                          'in force', rule)))
            return
        print(pal.ok_line('firewalld lets %s reach PostgreSQL (TCP %d, zone %s): %s'
                          % (peer, port, _fw_zone(), rule)))


def cli_ha_bundle_again(args, pal, store):
    """--ha-bundle on a node already replicating: the bundle for the other
    node, made again - nothing set up, nothing restarted (1.0.207)."""
    data = ha_replicated_bundle_data(store)
    if data['db'].get('db_password') in (None, '') or is_masked(str(data['db'].get('db_password'))):
        raise SystemExit('acme: the database password is not in config.json here - the bundle '
                         'could not carry it')
    phrase = ha_passphrase()
    target = Path(args.ha_bundle or '/root/acme-join-%s.json' % node_name())
    write_private(target, json.dumps(bundle_lock(data, phrase), indent=1) + '\n')
    store.add_event('settings', 'a bundle for the other node (slot %d) was made again on the '
                    'command line - it carries the key that opens every secret' % data['slot'],
                    'warn', who='command line')
    print(pal.ok_line('the bundle for the other node (slot %d): %s' % (data['slot'], target)))
    print('  ' + pal.bold('its passphrase, shown only now: ') + pal.info(phrase))
    print('  on the other node: acme --ha-join %s --node-name NAME' % target.name)
    return 0


def cli_ha_setup_replicated(args, pal, store, ask):
    """The first node of two, each with its own PostgreSQL, replicating."""
    say = lambda t: print(pal.ok_line(t))
    print(pal.head('high availability - the first node, replicated') + pal.dim(
        '  (%s: a PostgreSQL on each node, replicating both ways)' % node_name()))
    peer = args.ha_peer or CONFIG.get('ha_peer') or ask('The other node\'s address')
    if not peer:
        raise SystemExit('acme: the other node\'s address is needed: --ha-peer ADDRESS')
    try:
        peer_address(peer)
    except ValueError as e:
        raise SystemExit('acme: %s' % e)
    port = int(CONFIG.get('db_port') or 5432)
    name, user, pw = CONFIG.get('db_name'), CONFIG.get('db_user'), CONFIG.get('db_password')
    if db_agent_here():
        # Each node's database on a server of its own (1.0.113): --ha-peer is the other
        # database server, --ha-peer-node the other acme node.
        pn = getattr(args, 'ha_peer_node', None) or peer
        # This node's own address too (1.0.115): ha_address is its database server here, and
        # what is the nodes' own (keepalived's unicast_src_ip, the other node's firewall) takes
        # the address this node reaches the other node from.
        db_agent_put({'peer_node': pn, 'node_address': db_agent_my_address(pn)})
    try:
        restart, major = pg_prepare_local(port, peer, name, user, pw, say)
        if restart:
            if args.yes or ask('PostgreSQL has to start again for this (wal_level = logical, '
                               'listening on the network) - restart it now? (yes/no)',
                               'yes') == 'yes':
                pg_restart_local(port)
                say('PostgreSQL started again')
                store.db.close()
                store.db.connect()
            else:
                raise SystemExit('acme: restart PostgreSQL, then run this again')
        pg_publication(port, name)
        say('PostgreSQL publishes every table of %s (inserts, updates, deletes)' % name)
        ha_sequences(store.db, 1)
        say('this node numbers its rows odd, the other even - they never collide')
    except ValueError as e:
        raise SystemExit('acme: %s' % e)
    firewall_peer(peer, pal, port)
    cli_ha_open_now(store, peer, pal)
    if args.trusted_proxy:
        nginx_trusted_proxies(args.trusted_proxy, pal)
    me = args.ha_address or CONFIG.get('ha_address') or (
        db_agent_db_host() if db_agent_here() else node_address())
    changes = {'ha_mode': 'replicated', 'ha_slot': 1, 'ha_peer': peer,
               'ha_peer_port': int(args.ha_peer_port or 5432), 'ha_address': me}
    if args.node_name:
        changes['node_name'] = args.node_name
    write_file_settings(changes)
    chown_to_service(CONFIG_FILE, 0o640)
    load_config(saved=store.settings_saved())
    # A node's own settings saved while it was alone made its own now (1.0.206):
    # kept as the plain key, they became the cluster's - the second node greeted
    # mail servers by the first one's name.
    me_now = node_name()
    held = store.settings_saved()
    for k in NODE_KEYS:
        if k in held and (k + '@' + me_now) not in held:
            store.save_setting(k + '@' + me_now, held[k], 'acme (cluster made)')
            store.drop_setting(k)
    load_config(saved=store.settings_saved())
    # Made here if the daemon never ran yet (1.0.140): the bundle held an empty
    # key, and the second node wrote an empty secrets.key and could not start.
    data = {'mode': 'replicated', 'key': sealing_key(make=True).hex(), 'pg_major': major,
            'slot': 2,
            'db': {'db_name': name, 'db_user': user, 'db_password': pw},
            'peer': {'name': node_name(), 'address': me, 'port': port, 'slot': 1},
            'cluster': CONFIG.get('site_name') or 'acme', 'joining': peer}
    if db_agent_here():
        # The node itself, apart from its database server (1.0.113).
        data['peer']['node'] = (db_agent() or {}).get('node_address') or node_address()
    phrase = ha_passphrase()
    target = Path(args.ha_bundle or '/root/acme-join-%s.json' % node_name())
    write_private(target, json.dumps(dict(bundle_lock(data, phrase), about=ha_bundle_about(data)),
                                     indent=1) + '\n')
    store.add_event('settings', 'this node became the first of two, replicating with %s; a '
                    'bundle for the second was made on the command line' % peer, 'warn',
                    who='command line')
    if not os.environ.get('ACME_HA_NO_RESTART'):
        subprocess.run(['systemctl', 'restart', 'acme'], capture_output=True)
    print('')
    say('the bundle for the second node: %s' % target)
    print('  ' + pal.bold('its passphrase, shown only now: ') + pal.info(phrase))
    print('')
    print(pal.head('on the second node (%s)' % peer))
    print('  1. install the same version:   ./install.sh --with-db postgres --yes')
    print('  2. copy the bundle over:       scp %s root@%s:/root/' % (target, peer))
    print('  3. join:                       acme --ha-join /root/%s --node-name NAME' % target.name)
    print('     It installs PostgreSQL %d there if it is missing, copies every row from this '
          'node' % major)
    print('     and sets both directions of the replication up. The same command rebuilds it '
          'after a reinstall.')
    return 0


def cli_ha_join_replicated(args, pal, data, ask):
    say = lambda t: print(pal.ok_line(t))
    peer = data.get('peer') or {}
    db = data.get('db') or {}
    name, user, pw = db.get('db_name'), db.get('db_user'), db.get('db_password')
    if not re.match(r'^[0-9a-f]{64}\Z', str(data.get('key') or '')):
        raise SystemExit('acme: the bundle holds no key - make it again on the first node '
                         '(acme --ha-bundle), with this version')
    print(pal.head('joining %s - a PostgreSQL on each node, replicating both ways'
                   % (peer.get('name') or '?')))
    node = args.node_name or ask('This node\'s name', socket.gethostname().split('.')[0])
    port = int(FILE_CONFIG.get('db_port') or 5432) if FILE_CONFIG.get('db_engine') == 'postgres' \
        else 5432
    here = '127.0.0.1'
    # This node's database goes onto its agent's server (1.0.113) when it joined one and its
    # database is not on another PostgreSQL already (one on this machine stays looked after
    # by the root helper, as without an agent).
    if db_agent_on() and (FILE_CONFIG.get('db_engine') != 'postgres' or
                          db_agent_is_target(FILE_CONFIG)):
        DBAGENT_STATE['target'] = True
        # This node's database on a server of its own (1.0.113): its agent prepares it, the
        # other node's own address let in there too.
        port = int((db_agent() or {}).get('pg_port') or port)
        here = db_agent_db_host()
        pn = str(peer.get('node') or peer.get('address') or '')
        # This node's own address beside it (1.0.115, see ha_own_node): ha_address is its
        # database server.
        db_agent_put({'peer_node': pn, 'node_address': db_agent_my_address(pn)})
        if not args.ha_address:
            args.ha_address = here
    # Marked as begun (1.0.210): a join that stops half way left a PostgreSQL
    # account with the cluster's password and config.json without it, and
    # every command said only "password authentication failed".
    try:
        write_private(HA_JOINING_FILE, json.dumps({
            'at': time.time(), 'file': str(Path(args.ha_join).resolve()), 'node': node,
            'peer': peer.get('address'), 'peer_name': peer.get('name')}) + '\n')
    except OSError:
        pass
    # This node's own address before PostgreSQL is prepared (1.0.210): its
    # line in pg_hba.conf is for the address given here, the one the other
    # node's subscription comes back to.
    if args.ha_address:
        CONFIG['ha_address'] = args.ha_address
    # The first node let into this one's firewall before anything is asked of
    # it (1.0.210): with the firewall on, the copy failed on a dropped packet.
    try:
        # The database this node has now (not HA_STORE: the rebuild below
        # writes its maintenance into that one).
        FW_HERE['store'] = Storage(open_db())
        fw = ha_join_open(FW_HERE['store'], data, 'command line', root_now=True)
        (say if fw['state'] in ('done', 'off') else (lambda t: print(pal.bad_line(t))))(
            'the firewall: %s' % fw['said'])
        okb, words = iptables_open(peer.get('address') or '')
        if words:
            print((pal.ok_line if okb else pal.bad_line)(words))
    except Exception as e:                              # noqa: BLE001
        print(pal.warn_line('the firewall could not be opened to %s: %s' % (
            peer.get('address'), e)))
    try:
        if not pg_local_running(port):
            pg_install_local(int(data.get('pg_major') or 16), say)
        restart, major = pg_prepare_local(port, peer['address'], name, user, pw, say)
        if restart:
            pg_restart_local(port)
            say('PostgreSQL started again')
        firewall_peer(peer['address'], pal, port)
        # Both ways tried before anything is copied (1.0.210): the other
        # node's database from here, and this node's own by its address - the
        # one the other node's subscription comes to - each failure said with
        # its cause, not met half way through.
        me0 = args.ha_address or CONFIG.get('ha_address') or node_address()
        for host, p, whose, src in ((peer['address'], int(peer.get('port') or 5432),
                                     'the other node (%s)' % peer['address'], me0),
                                    (me0, port, 'this node (%s, by its own address)' % me0,
                                     peer['address'])):
            try:
                db_open({'db_engine': 'postgres', 'db_host': host, 'db_port': p, 'db_name': name,
                         'db_user': user, 'db_password': pw, 'db_timeout_s': 10}).close()
            except Exception as e:                      # noqa: BLE001
                raise ValueError('the database of %s cannot be reached from here: %s' % (
                    whose, ha_subscribe_trouble(e, whose, src if whose.startswith('this')
                                                else '')))
            say('the database of %s answers from here' % whose)
        local = db_open({'db_engine': 'postgres', 'db_host': here, 'db_port': port,
                         'db_name': name, 'db_user': user, 'db_password': pw})
        local.make_tables()
        local.add_missing_columns()
        pg_publication(port, name)
        remote = db_open({'db_engine': 'postgres', 'db_host': peer['address'],
                          'db_port': int(peer.get('port') or 5432), 'db_name': name,
                          'db_user': user, 'db_password': pw})
        me = args.ha_address or node_address()
        # The daemon stopped while the rows come over, as --ha-resync does
        # (1.0.59): its heartbeat written into the tables being copied
        # stopped the copy on a duplicate key. Started again at the end.
        if os.geteuid() == 0 and not os.environ.get('ACME_HA_NO_RESTART') and \
                subprocess.run(['systemctl', 'is-active', '--quiet', 'acme']).returncode == 0:
            subprocess.run(['systemctl', 'stop', 'acme'], capture_output=True)
            say('acme is stopped on this node while the rows come over')
        got = ha_rebuild(local, remote, int(data.get('slot') or 2), int(peer.get('slot') or 1),
                         me, port, peer['address'], int(peer.get('port') or 5432),
                         name, user, pw, lambda t: print(pal.dim('  ' + t)))
        remote.close()
        local.close()
        # The rows are the other node's now, as the pages' rebuild has it (1.0.101): what the
        # guard had seen here forgotten, or each row seen newer here is refused as put back.
        dbguard_forget_seen('this node joined the cluster on the command line, its rows taken '
                            'from %s' % (peer.get('name') or peer['address']))
        chown_to_service(DBGUARD_FILE, 0o600)
    except (ValueError, DbError) as e:
        if os.geteuid() == 0 and not os.environ.get('ACME_HA_NO_RESTART'):
            subprocess.run(['systemctl', 'start', 'acme'], capture_output=True)
        try:
            j = json.loads(HA_JOINING_FILE.read_text())
            j['error'] = scrub_secret(str(e))[:300]
            write_private(HA_JOINING_FILE, json.dumps(j) + '\n')
        except (OSError, ValueError):
            pass
        raise SystemExit('acme: %s\nacme: the join stopped half way - run the same command '
                         'again: it drops what was left and starts afresh' % e)
    now = sealing_key()
    if now and now.hex() != data['key']:
        write_replacing(sealing_key_path().with_name('secrets.key.before-join'), now.hex() + '\n',
                        0o600)
    write_replacing(sealing_key_path(), data['key'] + '\n', 0o600)
    chown_to_service(sealing_key_path(), 0o600)
    write_file_settings({'db_engine': 'postgres', 'db_host': here, 'db_port': port,
                         'db_name': name, 'db_user': user, 'db_password': pw,
                         'node_name': node, 'ha_mode': 'replicated',
                         'ha_slot': int(data.get('slot') or 2), 'ha_peer': peer['address'],
                         'ha_peer_port': int(peer.get('port') or 5432), 'ha_address': me})
    chown_to_service(CONFIG_FILE, 0o640)
    try:
        HA_JOINING_FILE.unlink()
    except OSError:
        pass
    say('every row of %s is here: %d' % (peer.get('name') or 'the other node', got['rows']))
    say('both directions replicate: this node -> %s and %s -> this node'
        % (peer.get('name'), peer.get('name')))
    if db_agent_on():
        # The agent told the cluster's authorities now (1.0.115): this node joined it with an
        # authority of its own (standalone) - its next join, or the other node's certificate
        # on that server, was refused as another cluster's.
        try:
            ts = Storage(db_open({'db_engine': 'postgres', 'db_host': here, 'db_port': port,
                                  'db_name': name, 'db_user': user, 'db_password': pw}),
                         quick=True)
            try:
                if db_agent_trust_sync(ts, force=True):
                    say('the database agent knows the cluster\'s authorities')
            finally:
                ts.db.close()
        except Exception as e:                          # noqa: BLE001
            print(pal.warn_line('the database agent was not told the cluster\'s authorities: %s '
                                '- acme tells it once it runs' % str(e)[:200]))
    if args.trusted_proxy:
        nginx_trusted_proxies(args.trusted_proxy, pal)
    if not os.environ.get('ACME_HA_NO_RESTART'):
        subprocess.run(['systemctl', 'restart', 'acme'], capture_output=True)
        say('acme started again as %s, on its own PostgreSQL' % node)
    print(pal.dim('  acme --ha-status shows both nodes and both directions.'))
    return 0


def cli_sure(args, what):
    """A destructive step asked about once (1.0.59): --yes says it ahead,
    a terminal is asked, anything else is refused."""
    if getattr(args, 'yes', False):
        return
    if sys.stdin.isatty():
        try:
            said = input('acme: %s. Type yes to go on: ' % what)
        except EOFError:
            said = ''
        if said.strip().lower() == 'yes':
            return
        raise SystemExit('acme: nothing was changed')
    raise SystemExit('acme: %s - again with --yes' % what)


def cli_ha_resync(args, pal):
    load_config(saved=None)
    if CONFIG.get('ha_mode') != 'replicated':
        raise SystemExit('acme: this node does not replicate (ha_mode is not "replicated")')
    # Root only (1.0.59): anybody else could not stop the daemon, and the
    # copy went on with it writing - the very thing that stops it for good.
    if os.geteuid() != 0:
        raise SystemExit('acme: --ha-resync is run as root (sudo acme --ha-resync --yes)')
    if not args.yes:
        raise SystemExit('acme: this empties this node\'s tables and copies every row from '
                         '%s - again with --yes' % CONFIG.get('ha_peer'))
    # The daemon stopped while the rows come over (1.0.47): it is another
    # process, and its heartbeat written meanwhile met the same row coming
    # from the other node - the copy stopped there for good.
    stopped = False
    if os.geteuid() == 0 and not os.environ.get('ACME_HA_NO_RESTART') and \
            subprocess.run(['systemctl', 'is-active', '--quiet', 'acme']).returncode == 0:
        subprocess.run(['systemctl', 'stop', 'acme'], capture_output=True)
        stopped = True
        print(pal.dim('  acme is stopped on this node while it is rebuilt (the other node answers)'))
    try:
        local = open_db()
        # What is here kept first, as the pages do (1.0.47): a rebuild
        # replaces all of it.
        try:
            kept = make_backup(Storage(local), 'before this node was rebuilt from the other, '
                               'on the command line')
            print(pal.ok_line('a copy of what was here: %s' % kept))
        except Exception as e:                          # noqa: BLE001
            raise SystemExit('acme: no copy of what is here could be made, so nothing was '
                             'changed: %s' % e)
        remote = ha_peer_db()
        got = ha_rebuild(local, remote, int(CONFIG.get('ha_slot') or 2),
                         3 - int(CONFIG.get('ha_slot') or 2),
                         CONFIG.get('ha_address') or node_address(),
                         int(CONFIG.get('db_port') or 5432), CONFIG.get('ha_peer'),
                         int(CONFIG.get('ha_peer_port') or 5432), CONFIG.get('db_name'),
                         CONFIG.get('db_user'), CONFIG.get('db_password'),
                         lambda t: print(pal.dim('  ' + t)))
        # As the pages' rebuild does (1.0.101): the rows are the other node's, as old as they
        # are there - what the guard had seen here forgotten before acme starts again, or each
        # row seen newer here is refused as an older one put back.
        dbguard_forget_seen('this node was rebuilt from the other on the command line')
        chown_to_service(DBGUARD_FILE, 0o600)
    except (ValueError, DbError) as e:
        raise SystemExit('acme: %s' % e)
    finally:
        if stopped:
            subprocess.run(['systemctl', 'start', 'acme'], capture_output=True)
            print(pal.dim('  acme is started again on this node'))
    print(pal.ok_line('rebuilt from %s: %d row(s)' % (CONFIG.get('ha_peer'), got['rows'])))
    return 0


def pg_checksums_tool(port):
    """pg_checksums of the PostgreSQL that answers on `port`: its own major version's."""
    try:
        major = int(str(pg_admin('SHOW server_version_num', port)).strip()) // 10000
    except Exception:                                   # noqa: BLE001
        major = 0
    for p in ('/usr/lib/postgresql/%d/bin/pg_checksums' % major,
              '/usr/pgsql-%d/bin/pg_checksums' % major):
        if major and os.path.exists(p):
            return p
    found = shutil.which('pg_checksums')
    if found:
        try:
            said = subprocess.run([found, '--version'], capture_output=True, text=True,
                                  timeout=10).stdout
            m = re.search(r'(\d+)', said or '')
            if not major or (m and int(m.group(1)) == major):
                return found
        except (OSError, subprocess.SubprocessError):
            pass
    return ''


PG_SUMS_UNIT = {}


def _pg_stop_start(port, what):
    """PostgreSQL on this machine stopped or started: its one systemd unit, or its cluster."""
    unit = tune_restart_unit() or PG_SUMS_UNIT.get('unit') or ''
    if unit:
        PG_SUMS_UNIT['unit'] = unit
        r = subprocess.run(['systemctl', what, unit], capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            raise ValueError('systemctl %s %s: %s' % (what, unit,
                                                      (r.stderr or r.stdout).strip()[-300:]))
        return unit
    if shutil.which('pg_lsclusters'):
        for line in subprocess.run(['pg_lsclusters', '-h'], capture_output=True,
                                   text=True).stdout.splitlines():
            f = line.split()
            if len(f) >= 3 and f[2] == str(port):
                r = subprocess.run(['pg_ctlcluster', f[0], f[1], what], capture_output=True,
                                   text=True, timeout=300)
                if r.returncode != 0:
                    raise ValueError('pg_ctlcluster %s %s %s: %s' % (
                        f[0], f[1], what, (r.stderr or r.stdout).strip()[-300:]))
                return 'cluster %s/%s' % (f[0], f[1])
    raise ValueError('no single service of PostgreSQL was found on this machine to %s' % what)


def cli_pg_checksums(args, pal):
    """The data checksums of this node's PostgreSQL (1.0.197): said, or switched on - PostgreSQL
    stopped cleanly a moment, pg_checksums --enable over its files, started again. In a cluster
    one node at a time: this one in maintenance, the other answering meanwhile."""
    # The configuration read first (1.0.198): open_db() before it was this machine's SQLite, and
    # the command said "the database is sqlite" on every node of PostgreSQL.
    load_config(saved=None)
    try:
        store = Storage(open_db())
    except DbError as e:
        raise SystemExit('acme: %s' % e)
    load_config(saved=store.settings_saved())
    if store.db.engine != 'postgres':
        raise SystemExit('acme: the database is %s - data checksums are PostgreSQL\'s'
                         % store.db.engine)
    if args.pg_checksums == 'status':
        rows = db_sums_view(store) or []
        print(pal.head('data checksums of PostgreSQL'))
        for n in rows:
            if n.get('unknown') or n.get('error'):
                print(pal.dim('  %-14s not known yet%s' % (n.get('name'), (': ' + n['error'])
                                                         if n.get('error') else
                                                         ' (its health row says it within a few '
                                                         'minutes of 1.0.197 there)')))
                continue
            line = '%-14s data checksums %s, database %s%s' % (
                n.get('name'), 'ON' if n.get('on') else 'off',
                bytes_words(int(n.get('size') or 0)),
                ', %d page(s) found changed by the storage' % n['failures']
                if n.get('failures') else '')
            print((pal.ok_line if n.get('on') and not n.get('failures') else pal.bad_line)(line))
        if not all(n.get('on') for n in rows):
            print(pal.dim('  switch them on, one node at a time, as root: acme --pg-checksums on --yes'))
        return 0
    if os.geteuid() != 0:
        raise SystemExit('acme: --pg-checksums on is run as root: acme --pg-checksums on --yes')
    if db_agent_here():
        raise SystemExit('acme: PostgreSQL of this node is on its database server (%s): switch '
                         'the checksums on there, by PostgreSQL\'s own pg_checksums --enable'
                         % db_agent_db_host())
    host = str(CONFIG.get('db_host') or '').lower()
    if host not in ('', 'localhost', '127.0.0.1', '::1', socket.gethostname().lower()):
        raise SystemExit('acme: PostgreSQL runs on another machine (%s) - switch the checksums '
                         'on there, by its own pg_checksums --enable' % host)
    port = int(CONFIG.get('db_port') or 5432)
    try:
        on = str(pg_admin('SHOW data_checksums', port)).strip() == 'on'
        datadir = str(pg_admin('SHOW data_directory', port)).strip()
    except ValueError as e:
        raise SystemExit('acme: PostgreSQL could not be asked: %s' % e)
    try:
        size = int(store.db.value('SELECT pg_database_size(current_database())') or 0)
    except Exception:                                   # noqa: BLE001
        size = 0
    if on:
        print(pal.ok_line('the data checksums of %s are on already' % node_name()))
        return 0
    tool = pg_checksums_tool(port)
    if not tool:
        raise SystemExit('acme: pg_checksums of this PostgreSQL is not installed (dnf install '
                         'postgresql-server / apt install postgresql-NN) - nothing was changed')
    ha = CONFIG.get('ha_mode') == 'replicated'
    others = [n['name'] for n in ha_nodes(store) if not n.get('me') and n.get('alive')
              and not n.get('maintenance')] if ha else []
    if ha and not others:
        raise SystemExit('acme: the other node is not in service now - it answers while this '
                         'one\'s PostgreSQL is stopped. Nothing was changed.')
    if ha and (ha_repl_state(store).get('broken') or []):
        raise SystemExit('acme: the replication between the nodes is broken - rebuild first '
                         '(acme --ha-status says how). Nothing was changed.')
    if not args.yes:
        print(pal.head('data checksums on %s' % node_name()))
        print(pal.dim('  PostgreSQL is stopped cleanly, pg_checksums writes a checksum into every '
                      'page of it (%s here, about %s), and it is started again.' % (
                          bytes_words(size), human_span(max(5, size // (150 << 20))))))
        if ha:
            print(pal.dim('  %s is in maintenance meanwhile: %s answers. Then the other node, '
                          'the same way, on it.' % (node_name(), ', '.join(others))))
        else:
            print(pal.bad_line('a single server: the pages do not answer meanwhile'))
        raise SystemExit('acme: again with --yes')
    who = cli_who()
    was_maint = bool((maintenance_row(store) or {}).get('on'))
    if not was_maint:
        maintenance_set(store, True, 'data checksums switched on', by=who)
        print(pal.ok_line('%s: in maintenance' % node_name()))
    store.db.close()
    stopped = False
    if not os.environ.get('ACME_HA_NO_RESTART') and \
            subprocess.run(['systemctl', 'is-active', '--quiet', 'acme']).returncode == 0:
        subprocess.run(['systemctl', 'stop', 'acme'], capture_output=True)
        stopped = True
        print(pal.dim('  acme is stopped on this node'))
    failed = None
    try:
        what = _pg_stop_start(port, 'stop')
        print(pal.dim('  PostgreSQL stopped (%s)' % what))
        t0 = time.time()
        r = None
        for runner in (['runuser', '-u', 'postgres', '--'], ['sudo', '-u', 'postgres']):
            if shutil.which(runner[0]):
                r = subprocess.run(runner + [tool, '--enable', '-D', datadir],
                                   capture_output=True, text=True, timeout=6 * 3600)
                break
        if r is None:
            failed = 'neither runuser nor sudo is on this machine'
        elif r.returncode != 0:
            failed = 'pg_checksums: %s' % (r.stderr or r.stdout).strip()[-400:]
        else:
            print(pal.dim('  every page written with its checksum (%s)'
                          % human_span(max(1, int(time.time() - t0)))))
    except (ValueError, OSError, subprocess.SubprocessError) as e:
        failed = str(e)
    finally:
        try:
            _pg_stop_start(port, 'start')
            for _ in range(60):
                if pg_local_running(port):
                    break
                time.sleep(1)
            print(pal.dim('  PostgreSQL started again'))
        except ValueError as e:
            failed = (failed + '; ' if failed else '') + 'PostgreSQL did not start again: %s' % e
        if stopped:
            subprocess.run(['systemctl', 'start', 'acme'], capture_output=True)
            print(pal.dim('  acme is started again on this node'))
    store = Storage(open_db())
    PG_SUMS['at'] = -1e12
    now_on = str(store.db.value('SHOW data_checksums') or '').strip() == 'on'
    if failed or not now_on:
        store.add_event('ha', '%s could not switch the data checksums of %s on: %s' % (
            who, node_name(), failed or 'PostgreSQL says off'), 'bad', who=who)
        print(pal.bad_line('the data checksums are not on: %s' % (failed or
                                                                  'PostgreSQL says off')))
        print(pal.dim('  %s stays in maintenance - put right, then: acme --maintenance off'
                      % node_name()))
        return 1
    if ha:
        back = False
        for _ in range(30):     # replication back before the node is (it reconnects in seconds)
            st = ha_repl_state(store)
            if st.get('incoming') and all(x.get('running') for x in st['incoming']) and \
                    st.get('outgoing') and all(x.get('active') for x in st['outgoing']):
                back = True
                break
            time.sleep(2)
        print(pal.dim('  the replication goes both ways again' if back else
                      '  the replication is not back yet - it catches up by itself'))
    if not was_maint:
        maintenance_set(store, False, by=who)
        print(pal.ok_line('%s: back in service' % node_name()))
    store.add_event('ha', '%s switched the data checksums of %s on' % (who, node_name()), 'warn',
                    who=who)
    print(pal.ok_line('the data checksums of %s are on' % node_name()))
    if ha:
        print(pal.dim('  now the other node, on it as root: acme --pg-checksums on --yes'))
    return 0


def cli_ha_standalone(args, pal):
    """This node out of the cluster, on its own, with everything it has
    (1.0.47): the replication taken away (as --ha-stop), what is left of it
    in this PostgreSQL removed, the other nodes forgotten, and config.json
    a single server's again. The database, the key, the settings, the
    certificates and the accounts stay as they are."""
    if os.geteuid() != 0:
        raise SystemExit('acme: run this as root - it writes config.json and restarts acme')
    if not CONFIG.get('ha_mode') and not args.yes:
        raise SystemExit('acme: this node is not one of a cluster (ha_mode is empty)')
    if not args.yes:
        raise SystemExit('acme: this takes this node out of the cluster for good: the replication '
                         'goes, the other node is forgotten, and it answers alone with what it '
                         'has - again with --yes')
    say = lambda t: print(pal.ok_line(t))
    try:
        store = Storage(open_db())
    except DbError as e:
        raise SystemExit('acme: %s' % e)
    load_config(saved=store.settings_saved())
    HA_STORE['store'] = store
    mode = CONFIG.get('ha_mode') or ''
    if mode == 'replicated' and store.db.engine == 'postgres':
        try:
            say(ha_control(store, 'stop', by='command line')['message'])
        except Exception as e:                          # noqa: BLE001
            print(pal.warn_line('the replication: %s' % str(e).split('\n')[0][:200]))
        # Whatever is left of it here - the other node gone for good, or
        # names from before - taken away too.
        for r in store.db.rows("SELECT subname FROM pg_subscription WHERE subdbid = (SELECT oid "
                               "FROM pg_database WHERE datname = current_database()) AND subname "
                               "LIKE 'acme!_from!_%' ESCAPE '!'"):
            ha_drop_sub(store.db, r['subname'])
            say('the subscription %s is gone' % r['subname'])
        for r in store.db.rows("SELECT slot_name FROM pg_replication_slots WHERE slot_name "
                               "LIKE 'acme!_from!_%' ESCAPE '!' AND database = current_database()"):
            try:
                _ha_drop_slot(store.db, r['slot_name'])
                say('the replication slot %s is gone (nothing is kept for the other node '
                    'any more)' % r['slot_name'])
            except Exception as e:                      # noqa: BLE001
                print(pal.warn_line('the slot %s: %s' % (r['slot_name'], e)))
    for n in ha_nodes(store):
        if n['me']:
            continue
        ha_forget(store, n['name'])
        store.db.run('DELETE FROM meta WHERE k IN (?, ?)',
                     ('maint:' + n['name'], 'upgrade:node:' + n['name']))
        say('%s is off the list of nodes' % n['name'])
    write_file_settings({'ha_mode': '', 'ha_slot': 0, 'ha_peer': '', 'ha_address': '',
                         'ha_peer_port': DEFAULTS.get('ha_peer_port')})
    chown_to_service(CONFIG_FILE, 0o640)
    say('%s: a single server again (the database, the key and the node\'s name are kept)'
        % CONFIG_FILE)
    store.add_event('settings', '%s left the cluster on the command line and answers alone'
                    % node_name(), 'warn', who='command line')
    store.db.close()
    if not os.environ.get('ACME_HA_NO_RESTART'):
        subprocess.run(['systemctl', 'restart', 'acme'], capture_output=True)
        say('acme started again, alone')
    if mode == 'shared':
        print(pal.warn_line('the other node still opens the same database: stop it or '
                            'uninstall it there, or it goes on answering from it'))
    print(pal.dim('  The other node, if it still runs: acme --ha-standalone --yes there too, '
                  'or uninstall it.'))
    return 0


# What a row of each table of the configuration holds, compared between the
# nodes - without what changes at every sign-in (1.0.207). A module's tables of
# the configuration (HOOKS['carry_tables']) are compared row by row whole.
HA_CONTENT = {
    'settings': ('k', "concat_ws('/', k, v)"),
    'accounts': ('name', "concat_ws('/', name, role, pw, source, disabled, must_change, dn)"),
    'directories': ('name', "concat_ws('/', name, hosts, port, tls, verify, ca, base, bind_dn, "
                            "bind_pw, user_attr, nested, timeout_s, enabled, weak, mail_attr, "
                            "mobile_attr)"),
}


def cli_ha_compare(store, pal, as_json=False):
    """Every table counted here and on the other node (1.0.47)."""
    if CONFIG.get('ha_mode') != 'replicated':
        raise SystemExit('acme: this node does not replicate (ha_mode is %r) - with one shared '
                         'database there is nothing to compare' % (CONFIG.get('ha_mode') or ''))
    try:
        far = ha_peer_db()
    except Exception as e:                              # noqa: BLE001
        raise SystemExit('acme: the other node\'s PostgreSQL cannot be reached: %s'
                         % str(e).split('\n')[0][:200])
    rows, same = [], True
    try:
        for t in TABLES:
            if t == 'meta':
                q = ("SELECT COUNT(*) FROM meta WHERE " + ' AND '.join(
                    "k NOT LIKE '%s%%'" % p for p in META_TRANSIENT))
                here_n, there_n = store.db.value(q), far.value(q)
                here_m = there_m = None
            else:
                here_n = store.db.value('SELECT COUNT(*) FROM %s' % t)
                there_n = far.value('SELECT COUNT(*) FROM %s' % t)
                if 'id' in [c.lower() for c in store.db.columns(t)]:
                    here_m = store.db.value('SELECT MAX(id) FROM %s' % t)
                    there_m = far.value('SELECT MAX(id) FROM %s' % t)
                else:
                    here_m = there_m = None
            ok = int(here_n or 0) == int(there_n or 0) and here_m == there_m
            if ok and t not in HA_CONTENT and t in carry_tables():
                q = ("SELECT md5(COALESCE(string_agg(row_to_json(x)::text, '|' ORDER BY x.id), "
                     "'')) FROM %s x" % t)
                ok = store.db.value(q) == far.value(q)
            elif ok and t in HA_CONTENT:
                # The same number of rows, but what is in them (1.0.207): a
                # setting or an account changed on both nodes while the link
                # was down stayed swapped and was counted "same".
                q = ("SELECT md5(COALESCE(string_agg(%s, '|' ORDER BY %s COLLATE \"C\"), '')) "
                     "FROM %s" % (HA_CONTENT[t][1], HA_CONTENT[t][0], t))
                ok = store.db.value(q) == far.value(q)
            same = same and ok
            rows.append((t, here_n, there_n, here_m, there_m, ok))
    finally:
        far.close()
    if as_json:
        print(json.dumps({'same': same, 'tables': [dict(zip(
            ('table', 'here', 'there', 'max_id_here', 'max_id_there', 'same'), r))
            for r in rows]}, default=str))
        return 0 if same else 4
    print(table([(t, str(a), str(b), str(c if c is not None else '-'),
                  str(d if d is not None else '-'), 'same' if ok else 'DIFFERENT')
                 for t, a, b, c, d, ok in rows],
                ['table', 'rows here (%s)' % node_name(), 'rows there', 'last id here',
                 'last id there', '']))
    if same:
        print(pal.ok_line('both nodes hold the same rows'))
    else:
        print(pal.warn_line('they differ. A moment after a change that is normal (the logs '
                            'grow on both): ask again in a few seconds. If it stays so, see '
                            'acme --ha-status; the node that was away is rebuilt with '
                            'acme --ha-resync --yes ON THAT NODE.'))
    return 0 if same else 4


WEB_ACCESS_EVERYBODY = ('everybody', 'all', 'any', 'everyone', '*', '0.0.0.0/0')


def web_access_parse(words, now):
    """--web-access PART=WHO ...: the three lists as /api/firewall takes them, the parts not
    named as they are now (1.0.163)."""
    want = {k: {'any': bool((now.get(k) or {}).get('any')),
                'from': list((now.get(k) or {}).get('from') or [])} for k in ACCESS_WORDS}
    for w in words:
        part, eq, who = str(w).partition('=')
        part, who = part.strip().lower(), who.strip()
        if not eq or not who:
            raise SystemExit('acme: %s: give PART=WHO - e.g. admin=everybody or '
                             'admin=10.0.0.0/8,192.168.1.5' % w)
        parts = list(ACCESS_WORDS) if part == 'all' else [part]
        if parts[0] not in ACCESS_WORDS:
            raise SystemExit('acme: %s: the part is admin, portal, health or all' % part)
        if who.lower() in WEB_ACCESS_EVERYBODY:
            one = {'any': True, 'from': []}
        else:
            nets = [x for x in re.split(r'[\s,;]+', who) if x]
            if any(x.lower() in WEB_ACCESS_EVERYBODY for x in nets):
                raise SystemExit('acme: %s: everybody, or a list of addresses - not both' % w)
            one = {'any': False, 'from': nets}
        for k in parts:
            want[k] = dict(one, **{'from': list(one['from'])})
    return want


def cli_web_access(args, pal, store):
    """Who may reach the pages on the command line (1.0.163), as Settings - Firewall and
    access sets it: through the same route, so the trial, the event, the check of high
    security and of nobody shut out are those of the pages."""
    who = cli_who()
    d = Daemon(store, serve=False)
    if args.web_access:
        now = cli_api(d, who, 'GET', '/api/firewall').get('access') or {}
        want = web_access_parse(args.web_access, now)
        got = cli_api(d, who, 'POST', '/api/firewall', dict(want, action='access'))
        if not args.json:
            print(pal.ok_line(got.get('message') or 'kept'))
            n = fw_trial_min()
            if n:
                print(pal.warn_line('on trial: not kept within %d min, it goes back by itself - '
                                    'keep it with  acme --change-keep fw' % n))
    v = cli_api(d, who, 'GET', '/api/firewall')
    a = v.get('access') or {}
    nodes = [{'node': x.get('name'), 'nginx': x.get('access') or {}} for x in v.get('nodes') or []]
    if args.json:
        print(json.dumps({'access': {k: a.get(k) for k in ACCESS_WORDS},
                          'from_nginx': bool(a.get('from_nginx')), 'nodes': nodes,
                          'trials': [x for x in trials_view(store) if x['kind'] == 'fw']},
                         indent=2, default=str, ensure_ascii=False))
        return 0

    def words(one):
        if not isinstance(one, dict) or not one:
            return '?'
        if one.get('any'):
            return 'everybody'
        return ('only from ' + ', '.join(one['from'])) if one.get('from') else \
            '? (nginx not read)'
    print('who may reach the pages%s:' % (' (as nginx has it - never set here)'
                                         if a.get('from_nginx') else ''))
    for k, label in (('portal', 'portal  /'), ('admin', 'admin   /admin/'),
                     ('health', 'health  /healthz')):
        print('  %-18s %s' % (label, words(a.get(k))))
    print(pal.dim('  always let in: 127.0.0.1, ::1, the other node and the VIP address'))
    for x in nodes:
        ng = x['nginx']
        if not ng:
            continue
        same = all(bool((ng.get(k) or {}).get('any')) == bool((a.get(k) or {}).get('any')) and
                   sorted((ng.get(k) or {}).get('from') or []) ==
                   sorted((a.get(k) or {}).get('from') or []) for k in ACCESS_WORDS)
        print('  nginx on %-10s %s' % (x['node'], pal.good('as above') if same else pal.warn(
            'not yet: ' + '; '.join('%s %s' % (k, words(ng.get(k))) for k in ACCESS_WORDS))))
    for t in trials_view(store):
        if t['kind'] == 'fw':
            print(pal.warn_line('the change waits to be kept: %d min left - acme --change-keep fw'
                                ' (or --change-back fw)' % max(0, int((t['until'] - time.time())
                                                                     // 60))))
    return 0


def cli_web(args, pal, store):
    """TLS and the VIP address on the command line (1.0.47)."""
    who = cli_who()
    me = node_name()
    target = args.tls_for or me
    if (args.tls_import or args.tls_preset or args.tls_dh or args.tls_hsts is not None) and \
            target not in tls_targets(store):
        raise ValueError('there is no node or address called %s (a node\'s name, or vip)'
                         % target)
    said = []
    if args.tls_import:
        pem, pfx, pfx2 = '', b'', b''
        for raw in args.tls_files:
            if b'-----BEGIN' in raw:
                pem += raw.decode('utf-8', 'replace') + '\n'
            else:
                # Two (otp 1.0.240): the RSA and the ECDSA certificate of the same names.
                if pfx2:
                    raise ValueError('two .pfx / .p12 at most (an RSA and an ECDSA one)')
                if pfx:
                    pfx2 = raw
                else:
                    pfx = raw
        prof = tls_profile(store, target) or {}
        pending = unseal_secret(prof['pending_key'], 'web:tls') if prof.get('pending_key') else ''
        got, got2 = cert_bundles(cert=pem, pfx=pfx, password=os.environ.get('ACME_TLS_PASSWORD', ''),
                                 pending_key=pending, pfx2=pfx2)
        # As on the pages (1.0.187): one run out is not put in.
        if got['info'].get('not_after') and got['info']['not_after'] < time.time():
            raise ValueError('this certificate ran out on %s' % stamp(got['info']['not_after']))
        prof.update(cert=got['cert'], chain=got['chain'], root=got['root'],
                    key=seal_secret(got['key'], 'web:tls'), info=got['info'],
                    chain_info=got['chain_info'], root_info=got['root_info'], chain_state=got.get('chain_state'),
                    verify=got['verify'], how='imported on the command line')
        if got2:
            prof['alt'] = {'cert': got2['cert'], 'chain': got2['chain'],
                           'key': seal_secret(got2['key'], 'web:tls'), 'info': got2['info'],
                           'for': tls_alt_for(got['cert'])}
        else:
            prof.pop('alt', None)
        prof.pop('pending_key', None)
        prof.pop('csr', None)
        prof.setdefault('preset', 'standard')
        prof.setdefault('dh', 'none')
        tls_save(store, target, prof, who)
        # One put in by hand is kept (1.0.170; here too since 1.0.187): ACME's
        # next renewal replaced it.
        acme_care_set(store, target, False, who, 'a certificate was put in by hand')
        i = got['info']
        said.append('%s: %s, until %s, %d in the chain, root %s%s' % (
            target, i.get('subject'), stamp(i.get('not_after')), len(got['chain_info']),
            'given' if got['root'] else 'not given',
            ', chain checked' if got['verify'] == 'ok' else
            (' - the chain does not check: %s' % got['verify'] if got['verify'] else '')) +
            (', with a second one beside it (%s)' % (got2['info'].get('key') or 'ECDSA') if got2 else ''))
        store.add_event('settings', 'a certificate was put in for %s on the command line: %s%s'
                        % (target, i.get('subject'),
                           ' - with a second one beside it, %s' % (got2['info'].get('key') or 'ECDSA')
                           if got2 else ''), 'warn', who=who)
    if args.tls_preset or args.tls_dh or args.tls_hsts is not None:
        prof = tls_profile(store, target) or {}
        pol = tls_policy_checked({'preset': args.tls_preset or prof.get('preset') or 'standard',
                                  'protocols': prof.get('protocols'),
                                  'ciphers': prof.get('ciphers'),
                                  'dh': args.tls_dh or prof.get('dh') or 'none',
                                  'prefer': prof.get('prefer'),
                                  'hsts': args.tls_hsts if args.tls_hsts is not None
                                  else prof.get('hsts') or 0})
        prof.update(pol)
        tls_save(store, target, prof, who)
        said.append('%s: %s, DH %s, HSTS %s' % (target, pol['preset'], pol['dh'],
                                               pol['hsts'] or 'off'))
        store.add_event('settings', 'the TLS of %s was changed on the command line: %s, DH %s, '
                        'HSTS %s' % (target, pol['preset'], pol['dh'], pol['hsts'] or 'off'), who=who)
    if args.vip_set or args.vip or args.vip_move or args.vip_return:
        if not CONFIG.get('ha_mode'):
            raise ValueError('the VIP address is for a cluster: acme --ha-setup first')
    if args.vip_set:
        v = vip_conf(store)
        ifaces = dict(v.get('ifaces') or {})
        for one in args.vip_iface or []:
            if '=' not in one:
                raise ValueError('--vip-iface NODE=IFACE')
            k, val = one.split('=', 1)
            ifaces[k.strip()] = val.strip()
        got = vip_checked({'address': args.vip_set, 'fqdn': args.vip_fqdn
                           if args.vip_fqdn is not None else v.get('fqdn'),
                           'vrid': args.vip_vrid or v.get('vrid') or 51, 'ifaces': ifaces},
                          store)
        vip_set(store, who, **got)
        said.append('the VIP address: %s%s, VRRP id %d' % (
            got['address'], ' (%s)' % got['fqdn'] if got['fqdn'] else '', got['vrid']))
    if args.vip:
        v = vip_conf(store)
        if args.vip == 'on' and not v.get('address'):
            raise ValueError('give the address first: --vip-set 192.0.2.10/24')
        vip_set(store, who, on=args.vip == 'on')
        store.add_event('settings', 'the VIP address was turned %s on the command line'
                        % args.vip, 'warn', who=who)
        said.append('the VIP address is %s' % args.vip)
    if args.vip_return:
        if args.vip_return == 'stay':
            vip_set(store, who, mode='stays')
            said.append('the VIP address stays where it is: it moves only when that node fails '
                        'or by hand')
        else:
            if args.vip_return not in {n['name'] for n in ha_nodes(store)}:
                raise ValueError('there is no node called %s' % args.vip_return)
            vip_set(store, who, mode='back', prefer=args.vip_return)
            said.append('the VIP address always goes back to %s' % args.vip_return)
        store.add_event('settings', 'the VIP address: %s, on the command line' % said[-1],
                        'warn', who=who)
    if args.vip_move:
        names = {n['name']: n for n in ha_nodes(store)}
        if args.vip_move not in names:
            raise ValueError('there is no node called %s' % args.vip_move)
        if vip_conf(store).get('mode') == 'stays':
            vip_set(store, who, move_to=args.vip_move, move_at=time.time())
        else:
            vip_set(store, who, prefer=args.vip_move)
        store.add_event('settings', 'the VIP address was moved to %s on the command line'
                        % args.vip_move, 'warn', who=who)
        said.append('the VIP address goes to %s (when it is healthy)' % args.vip_move)
    if args.web_retry:
        store.set_meta('web:retry:' + me, str(time.time()))
        said.append('%s asks root again' % me)
    for w in said:
        print(pal.ok_line(w))
    if said:
        print(pal.dim('  each node puts it in within a few seconds: acme --web-status'))
        return 0
    # --web-status
    v = vip_conf(store)
    beats = {n['name']: n for n in ha_nodes(store)}
    if args.json:
        print(json.dumps({'vip': v, 'nodes': {k: (b.get('web') if not b['me'] else web_state(store))
                                               for k, b in beats.items()},
                          'tls': {t: tls_view(tls_profile(store, t)) for t in tls_targets(store)}},
                         default=str))
        return 0
    print(pal.head('the VIP address'))
    if not CONFIG.get('ha_mode'):
        print(pal.dim('  one server: no VIP address (it is for a cluster)'))
    elif not v.get('address'):
        print(pal.dim('  not set: acme --vip-set 192.0.2.10/24 --vip-fqdn acme.example.cz'))
    else:
        print('  %s%s, VRRP id %s, %s, meant to be on %s' % (
            v['address'], ' (%s)' % v['fqdn'] if v.get('fqdn') else '', v.get('vrid') or 51,
            pal.good('ON') if v.get('on') else pal.dim('off'), vip_prefer(store, v)))
    for name, b in sorted(beats.items()):
        # What the daemons said in their heartbeats - not this command's own
        # look, which knows nothing of the daemon's health checks.
        w = b.get('web') or {}
        line = '%-16s %s' % (name, 'HOLDS THE ADDRESS' if w.get('vip_here') else
                             (w.get('role') or '-'))
        hl = w.get('health') or {}
        if v.get('on'):
            line += '  health: %s' % ('ok' if hl.get('ok') else 'NOT OK - %s' % (hl.get('why') or '?'))
        line += '  root: %s%s' % (w.get('state') or 'nothing asked yet',
                                  '' if w.get('current') or not w.get('state') else ' (not current)')
        print(('  ' + line) if b.get('alive') else pal.bad_line(line + ' (not answering)'))
        for s in (w.get('said') or [])[-3:]:
            print(pal.dim('      ' + s))
    print(pal.head('TLS'))
    for t in tls_targets(store):
        prof = tls_profile(store, t)
        b = beats.get(t, {})
        now = (b.get('web') or {}).get('cert_now') if t != 'vip' else None
        if t == me:
            now = web_state(store).get('cert_now')
        i = (prof or {}).get('info') or now or {}
        left = (float(i['not_after']) - time.time()) / 86400 if i.get('not_after') else None
        print('  %-16s %s%s' % (t, i.get('subject') or pal.dim('no certificate of its own'),
                                ', until %s (%d days)' % (stamp(i['not_after']), left)
                                if left is not None else ''))
        if prof:
            print(pal.dim('                   %s, DH %s%s%s' % (
                prof.get('preset') or 'standard', prof.get('dh') or 'none',
                ', HSTS %s s' % prof['hsts'] if prof.get('hsts') else '',
                ', a request waits for its certificate' if prof.get('pending_key') else '')))
        elif t != 'vip':
            print(pal.dim('                   as install.sh made it (acme does not look after it)'))
    return 0


def cli_stage_files(args):
    """The files named on the command line, opened as whoever typed it - root
    - before the service's account takes over (1.0.103): a backup, a
    configuration in /root was not the acme account's
    to read, and the documented recovery failed with "Permission denied".
    Copied into a folder of the service's own, taken away at the end; a file
    to write is opened now and written to later."""
    if os.geteuid() != 0 or os.environ.get('ACME_STAY_ROOT'):
        return
    ids = service_ids()
    if not ids:
        return
    import atexit
    import stat

    def reachable(path):
        """A file the acme account can get at by itself (1.0.149): any step of
        its path that account's, or under its own folders. Not copied by
        root - the acme account opens it, and a link it planted there leads
        only where it may go anyway (/etc/shadow was copied to it)."""
        p = os.path.abspath(str(path))
        try:
            real = os.path.realpath(p)
        except OSError:
            real = p
        for own in (STATE_DIR, LOG_DIR, RUN_DIR, CONFIG_FILE.parent):
            o = os.path.realpath(str(own))
            if real == o or real.startswith(o + os.sep) or p.startswith(o + os.sep):
                return True
        cur = p
        while True:
            try:
                if os.lstat(cur).st_uid == ids[0]:
                    return True
            except OSError:
                pass
            up = os.path.dirname(cur)
            if up == cur:
                return False
            cur = up

    def copy_in(src, dst):
        """One file copied by its descriptors, never by name: not through a
        link at either end, into a new file only."""
        fi = os.open(str(src), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0))
        try:
            if not stat.S_ISREG(os.fstat(fi).st_mode):
                raise OSError('%s is not a plain file' % src)
            fo = os.open(str(dst), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                while True:
                    chunk = os.read(fi, 1 << 20)
                    if not chunk:
                        break
                    view = memoryview(chunk)
                    while view:
                        view = view[os.write(fo, view):]
                os.fchown(fo, ids[0], ids[1])
            finally:
                os.close(fo)
        finally:
            os.close(fi)

    def stage(path, with_key=False):
        src = Path(path)
        if not src.exists() or reachable(src):
            return path             # said by the command itself / its own to open
        if src.is_symlink():
            src = Path(os.path.realpath(str(src)))   # a link of root's own, followed
        # A folder of root's for each file, 0700 while it is filled, the acme
        # account's only once it is (1.0.149): handed over before the copy,
        # a link put in it in between had root write wherever it led.
        d = tempfile.mkdtemp(prefix='.acme-cli-', dir=str(STATE_DIR))
        atexit.register(shutil.rmtree, d, True)
        dst = Path(d) / src.name
        if src.is_dir():
            shutil.copytree(str(src), str(dst), symlinks=False)
            for root, dirs, files in os.walk(str(dst)):
                for n in dirs + files:
                    os.lchown(os.path.join(root, n), ids[0], ids[1])
            os.lchown(str(dst), ids[0], ids[1])
        else:
            copy_in(src, dst)
            if with_key:
                k = _key_beside(src)
                if k is not None and Path(k).is_file():
                    copy_in(k, Path(d) / Path(k).name)
        os.chown(d, ids[0], ids[1])
        return str(dst)
    try:
        if getattr(args, 'restore', None):
            args.restore = stage(args.restore, with_key=True)
        if getattr(args, 'restore_bundle', None):
            args.restore_bundle = stage(args.restore_bundle)
        if getattr(args, 'passphrase_file', None):
            args.passphrase_file = stage(args.passphrase_file)
        if getattr(args, 'backup_info', None):
            args.backup_info = stage(args.backup_info, with_key=True)
        if getattr(args, 'import_config', None):
            args.import_config = stage(args.import_config)
        # A package to go back to and a directory's authority (1.0.146): in
        # /root, where the docs put them, the acme account could not read them.
        if getattr(args, 'downgrade', None) and (
                args.downgrade.endswith(('.tar.gz', '.tgz')) or os.path.sep in args.downgrade):
            args.downgrade = stage(args.downgrade)
        if getattr(args, 'ca', None):
            args.ca = stage(args.ca)
        # A certificate authority to trust (1.0.59): in /root, as such files are.
        if getattr(args, 'os_roots_add', None):
            args.os_roots_add = stage(args.os_roots_add)
        if getattr(args, 'export_config', None) and args.export_config != '-':
            mode = 0o600 if getattr(args, 'with_secrets', False) else 0o640
            # emptied only when the export is there to write (1.0.52): a passphrase too short
            # left the export made before at 0 bytes
            fd = os.open(args.export_config, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, mode)
            os.fchmod(fd, mode)
            args.export_fd = fd
    except OSError as e:
        raise SystemExit('acme: %s' % e)


HA_JOINING_FILE = STATE_DIR / 'ha-joining.json'


def ha_joining_words():
    """A join begun on this node and not finished (1.0.210), in words that say
    what state it is left in and what to run - '' when there is none."""
    try:
        j = json.loads(HA_JOINING_FILE.read_text())
    except (OSError, ValueError):
        return ''
    return ('this node is half joined: acme --ha-join %s (the cluster of %s at %s) began %s '
            'and did not finish%s. Its PostgreSQL account already has the cluster\'s password '
            '(so config.json\'s no longer opens it) and its tables may be half copied. Run it '
            'again - it starts afresh, dropping what was left:  acme --ha-join %s --node-name '
            '%s   (acme --ha-status on %s shows the other side)' % (
                j.get('file') or 'FILE', j.get('peer_name') or '?', j.get('peer') or '?',
                time.strftime('%Y-%m-%d %H:%M', time.localtime(float(j.get('at') or 0))),
                (' (%s)' % j['error']) if j.get('error') else '', j.get('file') or 'FILE',
                j.get('node') or 'NAME', j.get('peer_name') or 'the other node'))


def cli_who():
    """Who did it, for the events: the command line - and, run through sudo (the console of a
    normal user, 1.0.240), whose sudo it was."""
    # Run by the root helper for the pages (1.0.198): who asked there - root only, and a name of
    # the safe signs only ("admin (pages, on node1)", its comma too).
    asked = os.environ.get('ACME_ASKED_BY') or ''
    root0 = CLI_STARTED_ROOT[0] if CLI_STARTED_ROOT[0] is not None else os.geteuid() == 0
    if root0 and asked and re.match(r'^[\w .,@()\-]{1,140}$', asked):
        return asked
    by = os.environ.get('SUDO_USER') or ''
    # Root as it was started (1.0.44): asked after the switch to the service's account,
    # geteuid() was never 0 any more, and "(sudo alice)" never came.
    root = CLI_STARTED_ROOT[0] if CLI_STARTED_ROOT[0] is not None else os.geteuid() == 0
    if root and by and by != 'root' and re.match(r'^[A-Za-z_][A-Za-z0-9_.-]{0,31}$', by):
        return 'command line (sudo %s)' % by
    return 'command line'


CLI_STARTED_ROOT = [None]


def cli_local_policy(args, pal):
    """acme --local-policy, --local-policy-set KEY=VALUE... (1.0.43, as otp 1.0.245)."""
    store = cli_store()
    who = cli_who()
    if args.local_policy_set:
        b = dict(pwp_conf(store))
        for kv in args.local_policy_set:
            if '=' not in kv:
                print('KEY=VALUE, e.g. managed=1 minlen=14')
                return 2
            k, v = kv.split('=', 1)
            k = k.strip()
            if k not in PWP_DEFAULT:
                print('no such rule: %s (the rules: %s)' % (k, ', '.join(sorted(PWP_DEFAULT))))
                return 2
            # The switches as words too (1.0.47): dictcheck=off, a text, was taken as on.
            flags = ('managed', 'existing', 'dictcheck', 'usercheck')
            if k in flags and v.strip().lower() not in ('1', 'yes', 'on', 'true', '0', 'no', 'off', 'false'):
                print('%s is on or off' % k)
                return 2
            b[k] = v.strip().lower() in ('1', 'yes', 'on', 'true') if k in flags else v.strip()
        try:
            c = pwp_checked_api(b)
        except ValueError as e:
            print('refused: %s' % e)
            return 1
        store.set_meta('host:pwpolicy:conf', json.dumps(dict(c, at=time.time(), by=who)))
        store.add_event('settings', '%s %s the password policy of the local users (command line)' % (
            who, 'set' if c['managed'] else 'gave back to the system'), 'warn', who=who)
        if not getattr(args, 'json', False):
            print('saved - each node puts it in within a few seconds')
    c = pwp_conf(store)
    v = osu_view(store)
    if getattr(args, 'json', False):
        # --json answered as text (hunt 1.0.141): the policy set and each node's in effect
        print(json.dumps({'policy': c, 'policy_refused': bool(v.get('policy_refused')),
                          'nodes': [{k: n.get(k) for k in ('name', 'alive', 'policy',
                                                           'policy_error', 'policy_applied')}
                                    for n in v['nodes']]}, indent=2, default=str,
                         ensure_ascii=False))
        return 0
    print('the password policy of the local users: %s' % ('set by acme on every node' if c['managed']
                                                         else 'the system\'s own on every node'))
    if c['managed']:
        print('  at least %d characters, %d kinds, at most %d alike in a row, %d not in the old one; '
              'no word of the dictionary: %s; not the user\'s name: %s' % (
                  c['minlen'], c['minclass'], c['maxrepeat'], c['difok'],
                  'yes' if c['dictcheck'] else 'no', 'yes' if c['usercheck'] else 'no'))
        print('  good for %s, warned %d days before, %d days between two changes, the last %d not again'
              % ('%d days' % c['max_days'] if c['max_days'] < 99999 else 'ever', c['warn_days'],
                 c['min_days'], c['remember']))
        print('  %s' % ('locked after %d wrong for %d s (counted within %d s)' % (
            c['deny'], c['unlock_time'], c['fail_interval']) if c['deny'] else 'never locked'))
    if v.get('policy_refused'):
        print('  the row of the policy is refused by the guard of root\'s actions - every node keeps '
              'what it has put in')
    for n in v['nodes']:
        p = n.get('policy') or {}
        q = p.get('pwquality') or {}
        a = p.get('aging') or {}
        state = ('not answering' if not n['alive'] else 'refused: %s' % n['policy_error']
                 if n['policy_error'] else ('as set here' if c['managed'] else 'the system\'s own')
                 if n['policy_applied'] else 'being put in')
        print('  %-12s %s - in effect: %s characters, %s kinds, good for %s' % (
            n['name'], state, q.get('minlen', '?'), q.get('minclass', '?'),
            'ever' if (a.get('max_days') or 99999) >= 99999 else '%s days' % a.get('max_days')))
    return 0


def cli_osusers(args, pal):
    """acme --local-users, --local-user WHAT NAME (1.0.243): Settings -> Local users. The change is
    asked as from the pages - each node's daemon has its root helper do it."""
    import getpass
    store = cli_store()
    who = cli_who()
    every = host_nodes(store)
    nodes = [n.strip() for n in str(args.local_nodes or '').split(',') if n.strip()] or every
    bad = [n for n in nodes if n not in every]
    if bad:
        print('no such node: %s (the nodes: %s)' % (', '.join(bad), ', '.join(every)))
        return 2

    def settle(secs=60):
        end = time.time() + secs
        while time.time() < end:
            v = osu_view(store)
            if not any(n['pending'] for n in v['nodes'] if n['name'] in nodes):
                return v
            time.sleep(1)
        return osu_view(store)

    if args.local_user:
        what, name = args.local_user
        f = {'name': name}
        do = {'add': 'add', 'password': 'password', 'aging': 'aging', 'lock': 'lock', 'unlock': 'unlock',
              'sudo-on': 'sudo', 'sudo-off': 'sudo', 'drop': 'drop', 'drop-home': 'drop',
              'set': 'set'}.get(what)
        if not do:
            print('add, password, aging, set, lock, unlock, sudo-on, sudo-off, drop or drop-home')
            return 2
        if do == 'set':
            # The page's "Name and shell" (v4): the full name and / or the shell of a user there
            if args.local_full_name is None and args.local_shell is None:
                print('--local-user set NAME --local-full-name TEXT and / or --local-shell PATH')
                return 2
            if args.local_full_name is not None:
                f['gecos'] = args.local_full_name
            if args.local_shell is not None:
                f['shell'] = args.local_shell
        if do == 'aging':
            # A user's own password aging (1.0.43, as otp 1.0.245): what is not given stays as it is.
            u = next((x for n in osu_view(store)['nodes'] for x in n.get('users') or []
                      if x.get('name') == name), {})
            f['max_days'] = args.local_max_days if args.local_max_days is not None else \
                (u.get('max_days') if u.get('max_days') is not None else 99999)
            f['min_days'] = args.local_min_days if args.local_min_days is not None else (u.get('min_days') or 0)
            f['warn_days'] = args.local_warn_days if args.local_warn_days is not None else \
                (u.get('warn_days') if u.get('warn_days') is not None else 7)
        if do in ('add', 'password'):
            if not sys.stdin.isatty():
                print('the password is asked at a terminal only - never given on the command line')
                return 2
            one = getpass.getpass('the password for %s%s: ' % (name, ' (empty: none - a key only)'
                                                               if do == 'add' else ''))
            if one or do == 'password':
                if getpass.getpass('again: ') != one:
                    print('the two passwords are not the same - nothing done')
                    return 1
            f['password'] = one
            f['must_change'] = bool(args.local_must_change)
        if do == 'add':
            if args.local_full_name is not None:
                f['gecos'] = args.local_full_name
            f['shell'] = args.local_shell or '/bin/bash'
            f['sudo'] = bool(getattr(args, 'local_sudo', False))   # v5: the page and console had it
        if do == 'sudo':
            f['on'] = what == 'sudo-on'
        if do == 'drop':
            f['home'] = what == 'drop-home'
            # Asked as every destructive step is (1.0.48): from a script or cron, without a
            # terminal, it took the account and its home away on every node unasked.
            cli_sure(args, 'take %s away on %s%s' % (
                name, ', '.join(nodes), ' with the home folder' if f['home'] else ''))
        try:
            osu_ask(store, nodes, 'list', who)
            settle(30)                      # what each node has, read first (the UID)
            done = osu_ask(store, nodes, do, who, **f)
        except ValueError as e:
            print(pal.bad('refused: %s' % e) if hasattr(pal, 'bad') else 'refused: %s' % e)
            return 1
        print('asked of %s - waiting for each node...' % ', '.join(done))
        v = settle()
        rc = 0
        for n in v['nodes']:
            if n['name'] not in done:
                continue
            last = [x for x in n.get('said') or [] if x.get('name') == name][-1:]
            if n['pending']:
                print('  %s: not done yet (is acme running there?)' % n['name'])
                rc = 1
            elif last:
                print('  %s: %s%s' % (n['name'], 'done' if last[0]['ok'] else 'refused',
                                      (' - ' + last[0]['said']) if last[0].get('said') else ''))
                rc = rc or (0 if last[0]['ok'] else 1)
        return rc
    osu_ask(store, nodes, 'list', who)
    v = settle(30)
    if getattr(args, 'json', False):
        # --json answered as text (hunt 1.0.141): the nodes as the page reads them
        print(json.dumps({'nodes': [n for n in v['nodes'] if n['name'] in nodes]}, indent=2,
                         default=str, ensure_ascii=False))
        return 0
    for n in v['nodes']:
        if n['name'] not in nodes:
            continue
        print('%s%s%s' % (n['name'], '' if n['alive'] else ' (not answering)',
                          (' - ' + n['error']) if n.get('error') else ''))
        if not n.get('at'):
            print('  not read yet')
            continue
        for u in n['users']:
            if not u.get('login') and not u.get('root'):
                continue
            tags = []
            if u.get('root'):
                tags.append('view only')
            if u.get('sudo') and not u.get('root'):
                tags.append('sudo')
            if u.get('locked'):
                tags.append('locked')
            tags.append('password: ' + ('none' if not u.get('password') else 'to change at sign-in'
                                        if u.get('must_change') else 'set'))
            print('  %-20s UID %-6s %-16s %s%s' % (u['name'], u['uid'], u.get('shell') or '-',
                                                   ', '.join(tags),
                                                   ('  (' + u['gecos'] + ')') if u.get('gecos') else ''))
        others = sum(1 for u in n['users'] if not u.get('login') and not u.get('root'))
        if others:
            print('  and %d account(s) with no shell' % others)
    return 0


def cli_store():
    become_service_user()
    load_config(saved=None)
    try:
        db = open_db()
    except DbError as e:
        half = ha_joining_words()
        if half:
            raise SystemExit('acme: %s\nacme: %s' % (e, half))
        raise SystemExit('acme: %s' % e)
    store = Storage(db, quick=True)
    _cli_name_held()
    load_config(saved=store.settings_saved())
    return store


def _cli_name_held():
    """The name the running daemon answers under (1.0.207): node_name changed in
    config.json applies when it starts again - the command line took the new
    one at once and acted as a node that was not there (maintenance of a phantom,
    --ha-forget of the running node)."""
    try:
        pid = int((STATE_DIR / 'acme.lock').read_text().strip() or 0)
        held = NODE_NAME_FILE.read_text().strip()
        if pid > 1 and held:
            os.kill(pid, 0)
        else:
            return
    except (OSError, ValueError):
        return
    if held != node_name():
        print('acme: the daemon runs as %s until it starts again (node_name %s is for then) - '
              'this acts as %s' % (held, node_name(), held), file=sys.stderr)
        CONFIG['node_name'] = held
        NAME_HELD[0] = True


def bump(store):
    store.set_meta('conf_serial', '%.6f:%s' % (time.time(), node_name()))


def upgrade_percent(st, plan):
    """How far one node is, as the pages draw it."""
    now = time.time()
    since = now - float(st.get('at') or now)
    state = st.get('state')
    if state in ('done', 'failed'):
        return 100
    if state == 'draining':
        return round(3 + 17 * min(1, since / max(1, float(plan.get('drain_s') or 20))))
    if state == 'installing':
        asked = now - float(st.get('asked') or st.get('at') or now)
        # Step N of M (1.0.120) when root said how many; of six, as before, when not.
        of = float(st.get('parts') or 0) or 6
        return round(min(82, 20 + 60 * min(0.95, float(st.get('part') or 0) / of)
                         + min(6, asked / 15)))
    if state == 'checking':
        return round(85 + min(10, since / 3))
    return 0


def cli_get(store, args):
    """--get KEY (again for more): the counterpart of --set. One key: its value alone, for
    a script; more: KEY=VALUE a line, as --set takes them; --json: {key: value}. A secret
    as --settings shows it (hidden); a key that is no setting refused, nothing printed."""
    keys = [str(k).strip() for k in args.get]
    unknown = [k for k in keys if k not in DEFAULTS]
    if unknown:
        raise SystemExit('acme: there is no setting %s (acme --settings lists them)'
                         % ', '.join(unknown))
    rows = {r['key']: r['value'] for r in Daemon(store, serve=False).settings_state(True)}
    got = {}
    for k in keys:
        if k in rows:
            got[k] = rows[k]
        else:
            # The cluster's wiring and what a card of its own draws: not listed, still read.
            v = CONFIG.get(k)
            if k in SECRET_KEYS:
                plain = setting_secret(k, v) if k in SEALED_KEYS else v
                v = (secret_shown(plain or '', last=True) or secret_shown('x', last=False)) if v else ''
            got[k] = v
    if args.json:
        print(json.dumps(got, indent=2, default=str, ensure_ascii=False))
        return 0

    def shown(v):
        if isinstance(v, bool):
            return '1' if v else '0'
        if v is None:
            return ''
        if isinstance(v, (list, dict)):
            return json.dumps(v, ensure_ascii=False)
        return str(v)
    if len(keys) == 1:
        print(shown(got[keys[0]]))
    else:
        for k in keys:
            print('%s=%s' % (k, shown(got[k])))
    return 0


def cli_guard_status(args, pal):
    """acme --guard-status (1.0.40, otp 1.0.236): the guard against writes to the database on
    this node, and every row that reaches root not as acme wrote it."""
    store = cli_store()
    on = bool(CONFIG.get('db_guard'))
    bad = []
    if on:
        for r in store.db.rows('SELECT k, v FROM meta'):
            if dbguard_meta_kept(r['k']) and not dbguard_ok(store.db, 'm', r['k'], r['v'], quiet=True):
                bad.append(('meta', r['k']))
        for r in store.db.rows('SELECT k, v FROM settings'):
            if dbguard_setting_kept(r['k']) and not dbguard_ok(store.db, 's', r['k'], r['v'], quiet=True):
                bad.append(('setting', r['k']))
        for r in store.db.rows('SELECT * FROM accounts'):
            if not dbguard_account_ok(store.db, r):
                bad.append(('account', r['name']))
        for r in store.db.rows('SELECT * FROM directories'):
            if not dbguard_directory_ok(store.db, r['name']):
                bad.append(('directory', r['name']))
    if args.json:
        print(json.dumps({'on': on, 'not_acmes': [{'kind': k, 'what': w} for k, w in bad]}))
        return 0
    print(pal.ok_line('the guard against writes to the database is %s on %s' % (
        'ON' if on else 'off', node_name())))
    if on:
        print(('  %d row(s) that reach root are not as acme wrote them - not acted on:' % len(bad))
              if bad else '  every row that reaches root is as acme wrote it')
        for k, w in bad[:200]:
            print('    %-9s %s' % (k, w))
    return 0


def _follow_local(pal, drawn, pr=None, tty=False):
    """Without pr: whether this node's own upgrade is the one to follow (root's file says it
    runs and no plan of the cluster's does). With it: drawn in place, the lines drawn
    returned (0 where nothing is drawn over)."""
    if pr is None:
        got = upgrade_progress()
        return got.get('state') == 'running'
    parts = int(pr.get('parts') or 0)
    pc = int(round(100.0 * int(pr.get('part') or 0) / parts)) if parts else 0
    if pr.get('state') != 'running':
        pc = 100
    lines = [pal.head(('going back to %s' if pr.get('downgrade') else 'upgrade to %s')
                      % (pr.get('version') or '?')) + pal.dim(
        '  on %s (this node, install.sh --upgrade) · %s' % (pr.get('node') or node_name(),
                                                            pr.get('state')))]
    words = pr.get('said') if pr.get('state') == 'failed' else pr.get('words')
    lines.append('  %-16s %3d %%  %s%s' % (
        (pr.get('node') or node_name())[:16], pc, str(words or '')[:60],
        (' · step %d of %d' % (int(pr.get('part') or 0), parts)) if parts else ''))
    raw = getattr(sys.stdout, 's', sys.stdout)
    sys.stdout.flush()
    if tty and drawn:
        raw.write('\x1b[%dA' % drawn)
    for ln in lines:
        raw.write(('\x1b[2K' if tty else '') + term_safe(ln) + '\n')
    raw.flush()
    if pr.get('state') != 'running':
        ok = pr.get('state') == 'done'
        print((pal.ok_line if ok else pal.bad_line)(
            'this node %s' % ('runs %s' % pr.get('version') if ok
                              else 'was not upgraded: %s' % (pr.get('said') or 'failed'))))
    return len(lines) if tty else 0


def cli_upgrade_follow(store, pal):
    """An upgrade followed on the terminal: a bar for the whole and one for each
    node, drawn again in place every second, until it ends. Ctrl+C stops the
    following, not the upgrade."""
    tty = sys.stdout.isatty()
    drawn = 0
    last = None
    local = False
    try:
        while True:
            try:
                plan = upgrade_plan(store)
            except Exception as e:                      # noqa: BLE001 - a node restarting
                plan = last
                if plan is None:
                    raise SystemExit('acme: %s' % e)
            if not plan or (plan.get('state') != 'running' and (local or _follow_local(pal, drawn))):
                # install.sh --upgrade typed in on this node (1.0.120): root's own word, step N
                # of M, followed until it ends - no plan of the cluster's says anything of it.
                pr = upgrade_progress()
                if pr.get('state') == 'running' or (local and pr):
                    local = True
                    drawn = _follow_local(pal, drawn, pr, tty)
                    if pr.get('state') != 'running':
                        return 0 if pr.get('state') == 'done' else 1
                    time.sleep(1 if tty else 5)
                    continue
                if not plan:
                    print('no upgrade going on')
                    return 0
            last = plan
            steps = plan.get('steps') or []
            whole = round(sum(upgrade_percent(x, plan) for x in steps) / len(steps)) if steps else 0
            try:
                width = max(20, min(50, shutil.get_terminal_size((100, 24)).columns - 60))
            except Exception:                           # noqa: BLE001
                width = 30

            def bar(pc, bad=False, good=False):
                n = int(round(width * pc / 100.0))
                fill = '█' * n + '░' * (width - n)
                paint = pal.bad if bad else (pal.good if good else pal.info)
                return paint(fill) + ' %3d %%' % pc
            lines = [pal.head(('going back to %s' if plan.get('downgrade') else 'upgrade to %s')
                              % plan.get('version')) + pal.dim(
                '  started by %s · %s' % (plan.get('by') or '?', plan.get('state')))]
            lines.append('  %-16s %s  %d of %d node(s) done' % (
                'all', bar(whole, plan.get('state') == 'failed', plan.get('state') == 'done'),
                sum(1 for x in steps if x.get('state') == 'done'), len(steps)))
            for x in steps:
                pc = upgrade_percent(x, plan)
                words = x.get('said') or x.get('state') or 'waiting'
                if x.get('state') == 'installing' and x.get('part_words'):
                    words = x['part_words']
                    if x.get('parts'):
                        words = '%s · step %d of %d' % (words, int(x.get('part') or 0),
                                                        int(x['parts']))
                lines.append('  %-16s %s  %s' % (x['name'][:16], bar(
                    pc, x.get('state') == 'failed', x.get('state') == 'done'),
                    str(words)[:60]))
            # Past ColourOut (1.0.146): it shows any escape that is not a
            # colour as text - the frame was drawn again below, never over.
            sys.stdout.flush()
            raw = getattr(sys.stdout, 's', sys.stdout)
            if tty and drawn:
                raw.write('\x1b[%dA' % drawn)
            for ln in lines:
                raw.write(('\x1b[2K' if tty else '') + term_safe(ln) + '\n')
            raw.flush()
            drawn = len(lines)
            if plan.get('state') != 'running':
                ok = plan.get('state') == 'done'
                print((pal.ok_line if ok else pal.bad_line)(
                    '%s %s' % ('going back' if plan.get('downgrade') else 'the upgrade',
                               'is done - every node runs %s' % plan.get('version')
                               if ok else 'ended: %s' % plan.get('state'))))
                return 0 if ok else 1
            if not tty:
                drawn = 0
            time.sleep(1 if tty else 5)
    except KeyboardInterrupt:
        print('\n' + pal.dim('no longer followed here - it goes on; acme --upgrade-follow '
                             'follows it again'))
        return 0


def cli_dir_caps(args, pal, store, who):
    """acme --dir-caps, --dir-cap, --dir-policy (as otp 1.0.236)."""
    by = who if who != 'command line' else 'root on %s' % node_name()
    if args.dir_cap:
        want = {}
        for spec in args.dir_cap:
            name, _, rule = spec.partition('=')
            rule = rule.strip().lower()
            if rule == 'setting':
                want[name.strip()] = {'tries': None, 'window_min': None}
            elif rule == 'none':
                want[name.strip()] = {'tries': 0}
            else:
                m = re.match(r'^(\d+)(?:/(\d+))?$', rule)
                if not m or int(m.group(1)) < 1:
                    raise SystemExit('acme: --dir-cap NAME=3/30, NAME=setting or NAME=none')
                want[name.strip()] = {'tries': int(m.group(1)),
                                      'window_min': int(m.group(2)) if m.group(2) else None}
        try:
            said = dir_pw_caps_set(store, want, by)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        print(pal.ok_line('saved: %s' % '; '.join(said)) if said else 'nothing changed')
        return 0
    if args.dir_sample:
        name = args.dir_sample[0]
        row = next((d for d in store.directories(with_secret=True)
                    if d['name'].lower() == str(name).lower()), None)
        if not row:
            raise SystemExit('acme: there is no directory called %s' % name)
        ad = Directory(row)
        try:
            got = dir_sample_of(ad, args.dir_sample[1])
        except (LdapError, LookupError) as e:
            raise SystemExit('acme: %s' % e)
        store.add_event('directories', '%s looked at every attribute of %s in %s' % (by, got['dn'], ad.name), who=by)
        if args.json:
            print(json.dumps(got))
            return 0
        print(pal.ok_line('%s%s' % (got['dn'], ' (more than one answers to that name)' if got.get('many') else '')))
        for x in got['attrs']:
            mark = 'mail ' if x['mail'] else ('phone' if x['phone'] else '     ')
            print('  %s %-32s %s' % (mark, x['name'], '(binary)' if x['binary'] else
                                     ' | '.join(x['values'])[:120]))
        print('  used now: mail %s; mobile %s' % (row.get('mail_attr') or got['defaults']['mail'],
                                                   row.get('mobile_attr') or got['defaults']['mobile']))
        return 0
    if args.dir_policy:
        name = args.dir_policy
        row = next((d for d in store.directories(with_secret=True)
                    if d['name'].lower() == str(name).lower()), None)
        if not row:
            raise SystemExit('acme: there is no directory called %s' % name)
        ad = Directory(row)
        try:
            pol = dir_policy_read(store, ad)
        except LdapError as e:
            raise SystemExit('acme: %s' % e)
        if args.json:
            print(json.dumps(pol))
            return 0
        lo, pw = pol.get('lockout') or {}, pol.get('password') or {}
        print(pal.ok_line('%s - %s' % (ad.name, pol.get('name') or ad.base)))
        print('  lockout: %s wrong passwords, counted over %s s, locked %s' % (
            lo.get('threshold') or 'never', lo.get('window_s'), lo.get('duration_s')))
        print('  passwords: at least %s characters, complex %s, %s remembered' % (
            pw.get('min_length'), 'yes' if pw.get('complex') else 'no', pw.get('history')))
        for p in pol.get('psos') or []:
            print('  fine-grained %s: locks after %s' % (p.get('name'), p.get('threshold') or 'never'))
        rec = pol.get('recommend') or {}
        print(pal.ok_line('recommended: %s wrong passwords in %s min - %s' % (
            rec.get('tries'), rec.get('window_min'), rec.get('why'))))
        print('  acme --dir-cap %s=%s/%s   puts it in' % (ad.name, rec.get('tries'), rec.get('window_min')))
        return 0
    got = dir_pw_caps_list(store)
    if args.json:
        print(json.dumps(got))
        return 0
    st = got['setting']
    print(pal.ok_line('the setting: %s' % ('no cap' if not st['tries'] else
                                           '%d wrong passwords in %d min' % (st['tries'], st['window_min']))))
    for d in got['directories']:
        own = 'as the setting' if d['tries'] is None else ('no cap' if d['tries'] == 0 else
                                                          '%d in %s min' % (d['tries'], d['window_min'] or st['window_min']))
        pol = d.get('policy') or {}
        lo = pol.get('lockout') or {}
        print('  %-20s %-18s %s%s' % (d['name'], own, ('domain locks after %s' % (lo.get('threshold') or 'never'))
                                      if pol else 'policy not read (acme --dir-policy %s)' % d['name'],
                                      '' if d['enabled'] else '  (switched off)'))
    return 0


def cli_sso(args, pal, store):
    """acme --sso-status, --sso-key (otp 1.0.239): the sign-in by a load balancer or WAF."""
    if args.sso_key:
        # as every step that cannot be taken back (1.0.52): without a terminal it went on
        cli_sure(args, 'a new key: the one the balancer sends now is no longer taken')
        tok = secrets.token_urlsafe(32)
        d = Daemon(store, serve=False)
        try:
            d.save_settings({'portal_sso_key': tok}, by='root on %s' % node_name())
        except (BadSetting, OSError) as e:
            raise SystemExit('acme: %s' % e)
        store.add_event('settings', 'root on %s made a new key for the sign-in by the load '
                        'balancer - the one before is no longer taken' % node_name(), 'warn')
        if args.json:
            print(json.dumps({'key': tok}))
        else:
            print(pal.ok_line('the new key - shown only now; the balancer sends it in %s:'
                              % SSO_KEY_HEADER))
            print(tok)
        return 0
    v = sso_view(store)
    if args.json:
        print(json.dumps(v))
        return 0
    print(pal.ok_line('signed in by the load balancer on the enrolment pages: %s'
                      % ('ON' if v['on'] else 'off')))
    print('  the balancers:   %s' % (', '.join(v['from']) or '(none named)'))
    print('  the header:      %s   (with the key in %s: %s)'
          % (v['header'], v['key_header'], 'set' if v['key_set'] else 'NOT SET - acme --sso-key'))
    print('  signing out:     %s' % (v['logout'] or '(the sign-in of these pages)'))
    if v['on'] and not v['web_proxy']:
        print('  note: "Behind a load balancer or WAF" is off - every client is the balancer\'s '
              'address (acme --set web_proxy_from=ADDR --set web_proxy=1)')
    for x in v['last']:
        print('  last on %-10s %s  %-9s %s <- %s%s' % (
            x.get('node') or '?', time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(float(x.get('at') or 0))),
            'signed in' if x.get('ok') else 'REFUSED', x.get('name') or '?', x.get('peer') or '?',
            ('  (%s)' % x['why']) if x.get('why') else ''))
    if not v['last']:
        print('  no sign-in by the balancer seen yet')
    return 0


class _CliHere(object):
    """What the card's view asks of a request, for the command line (1.0.99)."""

    def __init__(self, store, d):
        self.store, self.d, self.headers = store, d, {}


def cli_kerberos(args, pal, store):
    """acme --kerberos, --kerberos-keytab FILE, --kerberos-keytab-off (1.0.99)."""
    by = 'root on %s' % node_name()
    if args.kerberos_keytab:
        try:
            with open(args.kerberos_keytab, 'rb') as f:
                raw = f.read(KRB_KEYTAB_MAX + 1)
            view = krb_keytab_put(store, raw, by, args.kerberos_keytab)
        except (OSError, ValueError) as e:
            raise SystemExit('acme: %s' % e)
        if args.json:
            print(json.dumps(view))
            return 0
        print(pal.ok_line('the keytab is put in - every node writes it out within seconds'))
        for e in view['entries']:
            print('  %-50s kvno %-4s %s%s' % (e['principal'], e['kvno'], e['kind'],
                                               '  (weak)' if e.get('weak') else ''))
        for e in view.get('dropped') or []:
            print(pal.warn_line('left out: %s kvno %s %s - %s' % (e['principal'], e['kvno'],
                                                                  e['kind'], e['why'])))
        return 0
    if args.kerberos_keytab_off:
        cli_sure(args, 'the keytab taken away: nobody signs in with Windows until another is put in')
        try:
            had = krb_keytab_drop(store, by)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        if not had:
            raise SystemExit('acme: there is no keytab to take away')
        print(pal.ok_line('the keytab is taken away - on every node within seconds'))
        return 0
    d = Daemon(store, serve=False)
    d.reload_directories()
    v = krb_view(_CliHere(store, d))
    if args.json:
        print(json.dumps(v, default=str))
        return 0
    for part, words in (('admin', 'the administration'), ('portal', 'the enrolment pages')):
        p = v['parts'][part]
        print(pal.ok_line('signing in with Windows to %s: %s' % (words, 'ON' if p['on'] else 'off')))
        print('  realm %s (%s), directory %s, by itself %s, no password at all %s%s' % (
            p['realm'] or '-', {'set': 'set', 'directory': 'from the directory'}.get(p['realm_from'], '-'),
            p['directory'] or '-', 'yes' if p['auto'] else 'no',
            'ON' if p['only_in_effect'] else ('set, not in effect' if p['password_off'] else 'no'),
            ('  (the way back: acme --set %s_password_off=0)' % part) if p['password_off'] else ''))
        if p.get('realm_warn'):
            print(pal.warn_line('  ' + p['realm_warn']))
        nb = p.get('names') or {}
        if p['directory']:
            line = '  the domain (NetBIOS) %s%s' % (nb.get('netbios') or '-', {
                'directory': ', read from the directory', 'kept': ', as last read from the directory',
                'guessed': ' - guessed, could not read it from the directory'}.get(nb.get('from'), ''))
            print(pal.warn_line(line) if nb.get('from') == 'guessed' else line)
        print('  ' + sso_signin_line(p.get('signin')))
    kt = v['keytab']
    if not kt:
        print(pal.warn_line('no keytab is put in (acme --kerberos-keytab FILE)'))
    else:
        print('  the keytab: put in %s by %s' % (stamp(kt['at']), kt['by'] or '?'))
        for e in kt['entries']:
            print('    %-50s kvno %-4s %s%s' % (e['principal'], e['kvno'], e['kind'],
                                                 '  (weak)' if e.get('weak') else ''))
        for e in kt.get('dropped') or []:
            print('    left out: %s kvno %s %s - %s' % (e['principal'], e['kvno'], e['kind'],
                                                       e['why']))
    for n in v['names']:
        print('  name %-40s %-10s %s  %s' % (n['name'], n['of'], n['spn'],
                                            {'name': 'in the keytab', 'key': 'by the account\'s key?',
                                             '': 'no keytab'}[n['in_keytab']]))
    for n in v['nodes']:
        print('  node %-12s %s, keytab %s, Kerberos library %s%s' % (
            n['node'], 'heard from' if n['heard'] else 'NOT heard from',
            'written' if n['written'] else 'not written', 'there' if n['lib'] else 'MISSING',
            ('  (%s)' % n['error']) if n['error'] else ''))
    return 0


def sso_signin_line(m):
    """The sign-in page of a part in one line (1.0.100), as the cards' summary says it."""
    m = m or {}
    words = {'off': 'off', 'button': 'a button', 'auto': 'at once'}
    return 'the sign-in page: a password %s, Windows %s, a certificate %s%s' % (
        'yes' if m.get('password', True) else 'no', words.get(m.get('windows'), '-'),
        words.get(m.get('certificate'), '-'),
        ' (when it opens: %s)' % ' then '.join(m['order']) if len(m.get('order') or []) > 1 else '')


def cli_cert_login(args, pal, store):
    """acme --cert-login, --cert-login-ca FILE, --cert-login-ca-off SHA256 (1.0.100)."""
    by = 'root on %s' % node_name()
    if args.cert_login_ca:
        try:
            with open(args.cert_login_ca, 'rb') as f:
                raw = f.read(CL_CA_FILE_MOST + 1)
            added, cas = cl_cas_put(store, raw, by, args.cert_login_ca)
        except (OSError, ValueError) as e:
            raise SystemExit('acme: %s' % e)
        if args.json:
            print(json.dumps({'added': added, 'cas': cas}))
            return 0
        print(pal.ok_line('%d authorit%s put in - every node writes them out within seconds'
                          % (len(added), 'y' if len(added) == 1 else 'ies') if added else
                          'those authorities are put in already'))
        for c in cas:
            print('  %-60s %s  to %s' % (c['subject'][:60], c['sha256'][:16], c['not_after']))
        return 0
    if args.cert_login_ca_off:
        cli_sure(args, 'the authority taken away from the sign-in with a certificate')
        try:
            gone = cl_cas_drop(store, args.cert_login_ca_off, by)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        if not gone:
            raise SystemExit('acme: there is no one authority of that SHA-256 (acme --cert-login '
                             'shows them)')
        print(pal.ok_line('%s taken away - on every node within seconds' % gone['subject']))
        return 0
    d = Daemon(store, serve=False)
    d.reload_directories()
    v = cl_view(_CliHere(store, d))
    if args.json:
        print(json.dumps(v, default=str))
        return 0
    for part, words in (('admin', 'the administration'), ('portal', 'the enrolment pages')):
        p = v['parts'][part]
        print(pal.ok_line('signing in with a certificate to %s: %s' % (
            words, 'ON' if p['usable'] else ('on, no authority yet' if p['on'] else 'off'))))
        print('  directory %s, which account: %s, revocation (CRL) %s, no password at all %s%s'
              % (p['directory'] or '-', p['match'], 'checked' if p['crl'] else 'NOT checked',
                 'ON' if p['only_in_effect'] else ('set, not in effect' if p['password_off']
                                                   else 'no'),
                 ('  (the way back: acme --set %s_password_off=0)' % part)
                 if p['password_off'] else ''))
        print('  ' + sso_signin_line(p.get('signin')))
    print('  the port: %d (nginx asks for a certificate there and nowhere else)' % v['port'])
    if not v['cas']:
        print(pal.warn_line('no authority is put in (acme --cert-login-ca FILE)'))
    for c in v['cas']:
        print('  authority %-55s issued by %-40s to %s  %s' % (
            c['subject'][:55], (c['issuer'] or '')[:40], c['not_after'], c['sha256'][:16]))
    for c in v['crls']:
        print('  CRL %-60s %s%s' % (c['url'][:60], 'good, next update %s' % stamp(c['next'])
                                    if c.get('ok') else 'NOT HAD', ('  (%s)' % c['err'])
                                    if c.get('err') else ''))
    for n in v['nodes']:
        print('  node %-12s %s, authorities %s, nginx on %s %s%s' % (
            n['node'], 'heard from' if n['heard'] else 'NOT heard from',
            'written' if n['written'] else 'not written', n['port'],
            'listening' if n['listening'] else 'not listening',
            ('  (%s)' % n['error']) if n['error'] else ''))
    return 0


def cli_cert_login_lookup(args, pal, store):
    """acme --cert-login-lookup NAME [--part admin|portal] [--json] (1.0.110): as the card's
    "Look a person up for a certificate"."""
    d = Daemon(store, serve=False)
    d.reload_directories()
    try:
        v = cl_lookup(_CliHere(store, d), args.cert_login_lookup, args.part,
                      'root on %s' % node_name())
    except CertLookupError as e:
        raise SystemExit('acme: %s' % e)
    if args.json:
        print(json.dumps(v, default=str))
        return 0 if v['found'] == 'one' else 1
    if v['found'] == 'none':
        print(pal.warn_line('the directory %s has nobody called %s' % (v['directory'], v['asked'])))
        return 1
    if v['found'] == 'many':
        print(pal.warn_line('more than one account of the directory %s answers to %s - type the '
                            'whole UPN or the sAMAccountName' % (v['directory'], v['asked'])))
        return 1
    state = v['unusable'] or 'in use'
    print((pal.warn_line if v['unusable'] else pal.ok_line)('%s (%s): %s' % (
        v['display'] or v['cn'], v['directory'], state)))
    for k, words in (('cn', 'CN (the subject)'), ('san_upn', 'SAN UPN (otherName msUPN)'),
                     ('san_url', 'SAN URL (strong mapping)'), ('sid', 'SID'),
                     ('sam', 'sAMAccountName'), ('dn', 'DN'), ('mail', 'Mail')):
        print('  %-27s %s' % (words, v.get(k) or '-'))
    if args.part == 'admin':
        print('  %-27s %s (%d group(s))' % ('Role here', v.get('role') or 'none',
                                            v['groups_count']))
    else:
        print('  %-27s %d' % ('Groups', v['groups_count']))
    for kind, words in (('sid_extension', 'with the SID extension (AD CS)'),
                        ('san_url', 'with the SAN URL only'), ('none', 'with the UPN only')):
        w = (v.get('would') or {}).get(kind)
        if w:
            print('  %-27s %s' % (words, ('signs in (%s)' % w['role']) if w['ok'] else
                                  'refused: %s' % w['why']))
    print('  which account (%s_certlogin_match) is %s; these values are taken by: %s' % (
        args.part, v['match'], '; '.join('%s - %s' % (k, ', '.join(m))
                                         for k, m in sorted(v['accepts'].items()))))
    if not v['upn']:
        print(pal.warn_line('the account has no userPrincipalName: no certificate of it signs in'))
    print('\nopenssl:\n' + v['snippets']['openssl'])
    print('\ncertreq (INF):\n' + v['snippets']['certreq_inf'])
    return 0


def cli_cert_login_crl(args, pal, store):
    """acme --cert-login-crl, --cert-login-crl-fetch [URL], --cert-login-crl-clear [URL]
    (1.0.104): as the card's table of the CRLs, its Fetch now and Clear."""
    by = 'root on %s' % node_name()
    d = Daemon(store, serve=False)
    act = 'fetch' if args.cert_login_crl_fetch is not None else (
        'clear' if args.cert_login_crl_clear is not None else '')
    if act:
        url = (args.cert_login_crl_fetch if act == 'fetch' else args.cert_login_crl_clear) or ''
        if act == 'clear' and not url:
            cli_sure(args, 'every CRL kept forgotten on every node - while an address does not '
                           'answer, nobody signs in with a certificate of it')
        try:
            asked = cl_crl_ask(d, act, url, by)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        got = cli_ask_wait(store, 'crl_' + act, asked, 60)
        if args.json:
            print(json.dumps({'nodes': got}, default=str))
            return 0 if all(v and v.get('ok') for v in got.values()) else 1
        bad = False
        for n, v in sorted(got.items()):
            if not v:
                bad = True
                print(pal.warn_line('%s: no answer in a minute - is acme running there?' % n))
                continue
            rows = v.get('crls') or []
            if v.get('error'):
                bad = True
                print(pal.warn_line('%s: %s' % (n, v['error'])))
            elif act == 'clear':
                print(pal.ok_line('%s: %d CRL%s cleared' % (n, len(rows), '' if len(rows) == 1
                                                                else 's')))
            else:
                print((pal.ok_line if v.get('ok') else pal.warn_line)(
                    '%s: %d of %d CRL%s fetched' % (n, sum(1 for r in rows if r.get('ok')),
                                                    len(rows), '' if len(rows) == 1 else 's')))
                bad = bad or not v.get('ok')
            for r in rows:
                print('  %-64s %s' % (r['url'][:64], ('number %s' % r['number'] if r.get('number')
                                                     else 'ok') if r.get('ok') else
                                      'NOT FETCHED: %s' % r.get('err')))
        return 1 if bad else 0
    v = cl_view(_CliHere(store, d))
    if args.json:
        print(json.dumps({'crls': v['crls']}, default=str))
        return 0
    if not v['crls']:
        print(pal.ok_line('no CRL kept or named yet - a CRL is fetched at the first sign-in of a '
                          'certificate naming it (or acme --cert-login-crl-fetch)'))
        return 0
    now = time.time()
    for c in v['crls']:
        if not c['fetched']:
            state = 'not fetched yet'
        elif not c['ok']:
            state = 'NOT HAD'
        elif float(c.get('next') or 0) - now < 86400:
            state = 'good, its next update within a day'
        else:
            state = 'good'
        line = '%s %s  %s' % ('delta CRL' if c['delta'] else 'CRL', c['url'], state)
        print(pal.ok_line(line) if c['ok'] and state == 'good' else pal.warn_line(line))
        if c.get('issuer'):
            print('  issued by     %s' % c['issuer'])
        elif c.get('of'):
            print('  named by      %s' % '; '.join(c['of']))
        if c['fetched'] and c.get('this'):
            print('  number %s, this update %s, next update %s' % (
                c.get('number') or '-', stamp(c['this']), stamp(c.get('next'))))
            print('  %s revoked, %s bytes, signature %s' % (
                '-' if c.get('revoked') is None else c['revoked'], c.get('size') or '-',
                {'ok': 'good (openssl, by the authorities put in)', 'bad': 'NOT GOOD',
                 'unknown': 'not checked - its authority is not put in'}.get(c.get('sig'), '-')))
        for n in c.get('nodes') or []:
            print('  node %-12s %s%s' % (
                n['node'], 'fetched %s' % stamp(n.get('at')) if n.get('ok') else 'not had',
                ('  (%s, %s)' % (n['err'], stamp(n.get('err_at')))) if n.get('err') else ''))
    return 0


def cli_cert_login_ocsp(args, pal, store):
    """acme --cert-login-ocsp, --cert-login-ocsp-fetch [KEY], --cert-login-ocsp-clear [KEY]
    (1.0.105): as the card's table "Online status (OCSP)", its Ask again and Clear."""
    by = 'root on %s' % node_name()
    d = Daemon(store, serve=False)
    act = 'fetch' if args.cert_login_ocsp_fetch is not None else (
        'clear' if args.cert_login_ocsp_clear is not None else '')
    if act:
        key = (args.cert_login_ocsp_fetch if act == 'fetch' else args.cert_login_ocsp_clear) or ''
        if act == 'clear' and not key:
            cli_sure(args, 'every OCSP answer kept forgotten on every node - while a responder '
                           'does not answer then, its last good answer is gone too')
        try:
            asked = cl_ocsp_ask_all(d, act, key, by)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        got = cli_ask_wait(store, 'ocsp_' + act, asked, 60)
        if args.json:
            print(json.dumps({'nodes': got}, default=str))
            return 0 if all(v and v.get('ok') for v in got.values()) else 1
        bad = False
        for n, v in sorted(got.items()):
            if not v:
                bad = True
                print(pal.warn_line('%s: no answer in a minute - is acme running there?' % n))
                continue
            rows = v.get('crls') or []
            if v.get('error'):
                bad = True
                print(pal.warn_line('%s: %s' % (n, v['error'])))
            elif act == 'clear':
                print(pal.ok_line('%s: %d OCSP answer%s cleared' % (
                    n, len(rows), '' if len(rows) == 1 else 's')))
            else:
                print((pal.ok_line if v.get('ok') else pal.warn_line)(
                    '%s: %d of %d answered' % (n, sum(1 for r in rows if r.get('ok')), len(rows))))
                bad = bad or not v.get('ok')
            for r in rows:
                print('  %-40s %s' % (r['url'][:40], (r.get('status') or 'ok') if r.get('ok')
                                      else 'NO ANSWER: %s' % r.get('err')))
        return 1 if bad else 0
    v = cl_view(_CliHere(store, d))
    if args.json:
        print(json.dumps({'ocsp': {p: v['parts'][p]['ocsp'] for p in CL_PARTS},
                          'answers': v['ocsp_answers']}, default=str))
        return 0
    for part, words in (('admin', 'the administration'), ('portal', 'the enrolment pages')):
        p = v['parts'][part]
        print('  OCSP for %s: %s%s' % (words, p['ocsp'], ('  (one responder for all: %s%s)' % (
            p['ocsp_url'], '' if p['ocsp_url_ok'] else ' - NOT an address acme asks'))
            if p['ocsp_url'] else ''))
    if not v['ocsp_answers']:
        print(pal.ok_line('no OCSP answer kept - a responder is asked at the first sign-in'))
        return 0
    now = time.time()
    for c in v['ocsp_answers']:
        if not c.get('status'):
            state = 'NO ANSWER'
        elif c['status'] != 'good':
            state = c['status'].upper()
        elif c.get('next') and float(c['next']) <= now:
            state = 'RUN OUT'
        elif c.get('err'):
            state = 'good (the last answer kept)'
        else:
            state = 'good'
        line = '%s  %s' % (c.get('subject') or '?', state)
        print(pal.ok_line(line) if state == 'good' else pal.warn_line(line))
        print('  issued by     %s, serial %s' % (c.get('issuer') or '-', c.get('serial') or '-'))
        print('  responder     %s%s' % (c['url'], ('  signed by %s' % c['responder'])
                                         if c.get('responder') else ''))
        if c.get('status'):
            print('  this update %s, next update %s, asked %s' % (
                stamp(c.get('this')), stamp(c.get('next')), stamp(c.get('at'))))
        if c.get('status') == 'revoked':
            print('  revoked       %s%s' % (stamp(c.get('revoked_at')),
                                          ' (%s)' % c['reason'] if c.get('reason') else ''))
        if c.get('err'):
            print('  last error    %s (%s)' % (c['err'], stamp(c.get('err_at'))))
        for n in c.get('nodes') or []:
            print('  node %-12s %s' % (n['node'], n.get('status') or 'no answer'))
    return 0


def cli_main(argv=None):
    global _LOG_TO_STDERR
    if CLI_STARTED_ROOT[0] is None:
        CLI_STARTED_ROOT[0] = os.geteuid() == 0
    said = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    pal = Palette(colour_wanted(any(x in ('--no-color', '--no-colour') for x in said))
                  and '--json' not in said)
    parser.palette = pal
    global TABLE_PAL
    TABLE_PAL = pal
    args = parser.parse_args(argv)
    # a limit of rows within what a database takes (1.0.80: 10**20 raised)
    lim_ = getattr(args, 'limit', None)
    if isinstance(lim_, int) and lim_ > 1000000:
        raise SystemExit('acme: --limit: 1000000 at most')
    # numbers outside their range said, not taken (1.0.79): -1 was "off", nan hours went by
    if getattr(args, 'tls_hsts', None) is not None and not 0 <= args.tls_hsts <= 63072000:
        raise SystemExit('acme: --tls-hsts: 0 (none) to 63072000 seconds (two years)')
    h_ = getattr(args, 'hours', None)
    if h_ is not None and not (h_ == h_ and 0 < h_ <= 24 * 3660):
        raise SystemExit('acme: --hours: a number of hours above 0, at most %d' % (24 * 3660))
    # An option that names something given an empty name (1.0.77): it fell through to the help
    # with exit 2, nothing said about why.
    for dest in ('hand_done', 'mail_test', 'sms_test', 'del_user', 'disable_user', 'reset_2fa',
                 'acme_order', 'ha_forget', 'ha_renamed', 'export_config', 'restart_nodes',
                 'power_off_nodes'):
        v = getattr(args, dest, None)
        if isinstance(v, str) and not v.strip():
            raise SystemExit('acme: --%s needs a value, not an empty one' % dest.replace('_', '-'))
    # ...and every other one (1.0.79): an empty value typed ("" or --x=) is refused, but for
    # the few where empty means "take it away"
    may_be_empty = {'--note', '--tags', '--owner', '--description', '--contact', '--mail',
                    '--mobile', '--set', '--get', '--suffix', '--proxy-test', '--node'}
    # (the first option only - the one that says what is asked; after it an empty one may
    # mean "none", as the console sends --issuer '')
    for i, tok in enumerate(said):
        if tok == '--':
            break
        if not tok.startswith('--') or tok.partition('=')[0] in (
                '--no-color', '--no-colour', '--json', '--debug', '--yes'):
            continue
        opt, eq, val = tok.partition('=')
        empty = (eq and not val.strip()) or (not eq and i + 1 < len(said) and
                                               not said[i + 1].strip())
        if empty and opt not in may_be_empty and opt in parser._option_string_actions:
            act = parser._option_string_actions[opt]
            if act.nargs != 0 and not isinstance(act.const, str):
                raise SystemExit('acme: %s needs a value, not an empty one' % opt)
        break
    # Every line coloured (1.0.132) - not the console's own screen, nor JSON.
    # On a terminal always: what is printed is made safe there (1.0.139).
    if (pal.on or sys.stdout.isatty()) and not args.console and not args.json and \
            not args.daemon and not isinstance(sys.stdout, ColourOut):
        sys.stdout = ColourOut(sys.stdout, pal)
    if args.help:
        sys.stdout.write(parser.format_help())
        return 0
    if args.version and args.json:
        print(json.dumps({'version': __version__}))
        return 0
    if args.version:
        print('%s %s%s' % (pal.head('acme'), pal.bold(__version__), '' if HAVE_COLORAMA
                           else pal.dim('  (colorama is not installed; colour is written by '
                                        'hand)')))
        return 0
    global CONFIG_FILE
    if args.config:
        # A file that is not there was the defaults (1.0.207): a mistyped path ran
        # on SQLite and an empty local database.
        if not Path(args.config).is_file():
            raise SystemExit('acme: there is no config file %s' % args.config)
        CONFIG_FILE = Path(args.config)
    if args.debug:
        FROM_ARGV['debug'] = True
    # 0 is an answer (1.0.94): --tls-hsts 0 is "none", and 0 == False made it
    # "nothing asked" - the daemon started in the foreground from a script.
    # Anything not its default is asked (1.0.207) - --proxy-test alone is '' -,
    # and a default is not: --reboot, --db-tls-ca and --days have one, and
    # `acme` alone printed the help, not the status.
    acted = any((v != parser.get_default(k) and v != []) or (k == 'web_access' and v is not None)
                for k, v in vars(args).items()
                if k not in ('no_color', 'json', 'debug', 'config', 'limit', 'hours', 'search',
                             'role', 'note', 'yes', 'replace', 'invert', 'pending', 'no_qr',
                             'suffix'))
    if args.daemon:
        return run_daemon()
    # --set with another option (1.0.79): the other ran and the settings were dropped, exit 0
    try:
        from acmelib.certs.cli import asked as _certs_asked
    except Exception:                                   # noqa: BLE001
        _certs_asked = None
    if args.set and not (_certs_asked and _certs_asked(args)):
        others = [k for k, v in vars(args).items()
                  if k not in ('set', 'node', 'yes', 'json', 'debug', 'no_color', 'config')
                  and v != parser.get_default(k) and v != []]
        if others:
            raise SystemExit('acme: --set goes on its own - not with --%s (nothing was done)'
                             % others[0].replace('_', '-'))
    # The files for the monitoring (1.0.108): made here, nothing asked of the daemon.
    if args.snmp_mib or args.snmp_zabbix_template:
        return cli_snmp_file('mib' if args.snmp_mib else 'zabbix', getattr(args, 'out', None))
    for fn in HOOKS['cli_run']:
        got = fn(args)
        if got is not None:
            return got
    if args.dump_copy:
        return cli_dump_copy()
    if args.read_copy:
        # copy_read_through in a process of its own (1.0.186); the key of the
        # secrets on stdin, never on the command line.
        key = sys.stdin.readline().strip()
        try:
            got = copy_read_through(args.read_copy, bytes.fromhex(key) if key else None,
                                    child=True)
        except (RbError, OSError, ValueError) as e:
            sys.stdout.write(json.dumps({'error': str(e)}) + '\n')
            return 1
        sys.stdout.write(json.dumps(got, default=str) + '\n')
        return 0
    if not acted and args.json:
        # --json alone (1.0.103): the state as JSON, asked by a script - never
        # the daemon in the foreground because stdin is not a terminal.
        args.status = True
        acted = True
    mods = [k for k in ('limit', 'hours', 'search', 'role', 'note', 'yes', 'replace', 'invert',
                        'pending', 'no_qr', 'suffix')
            if k in vars(args) and getattr(args, k) not in (parser.get_default(k), [])]
    if not acted and mods:
        # A modifier alone (1.0.45): "acme --role readonly" from cron or ssh ran the daemon in
        # the foreground, as "nothing asked".
        raise SystemExit('acme: --%s alone asks for nothing - it goes with another option '
                         '(acme --help)' % mods[0].replace('_', '-'))
    typed = [t.partition('=')[0] for t in said if t.startswith('--') and t.partition('=')[0]
             not in ('--no-color', '--no-colour', '--json', '--debug', '--config')]
    # ...and these alone, from a script (1.0.80): "acme --debug" from cron started the daemon -
    # only nothing at all is the daemon (and --daemon itself)
    if not acted and not typed and said and not args.json and \
            (os.environ.get('INVOCATION_ID') or not sys.stdin.isatty()):
        raise SystemExit('acme: %s alone asks for nothing - the daemon is acme --daemon '
                         '(acme --help)' % ' '.join(x for x in said if x.startswith('--'))[:80])
    if not acted and typed:
        # Given at its default value (1.0.79): "--limit 40", "--reboot ask" from a script were
        # "nothing asked" - the daemon in the foreground
        raise SystemExit('acme: %s alone asks for nothing - it goes with another option '
                         '(acme --help)' % typed[0])
    if not acted:
        # Nothing asked for. Under systemd (or anything else that is not a
        # person at a terminal) that is the daemon, as it always was; typed by
        # somebody, it is the question they meant - what is it doing - and
        # never a second daemon beside the one that is running.
        if os.environ.get('INVOCATION_ID') or not sys.stdin.isatty():
            return run_daemon()
        args.status = True
        acted = True
        if not args.json:
            print(pal.dim('(acme --help for everything it does; the daemon itself is '
                          'systemctl status acme)'))
    _LOG_TO_STDERR = False
    if args.rename_from_opt:
        return rename_from_opt(lambda words: print(pal.ok_line(words)))
    if args.ha_setup or args.ha_join or args.ha_bundle or args.trusted_proxy or args.ha_resync \
            or args.ha_standalone:
        return cli_ha(args, pal)
    if getattr(args, 'pg_checksums', None):
        return cli_pg_checksums(args, pal)          # 1.0.197
    # Read as whoever typed it, before the service's account takes over
    # (1.0.47): a certificate in root's folder is not the acme account's to read.
    args.tls_files = []
    for f in args.tls_import or []:
        try:
            args.tls_files.append(Path(f).read_bytes())
        except OSError as e:
            raise SystemExit('acme: %s' % e)
    if args.selinux_want:
        # What acme needs of SELinux here, for --selinux-check: read as the service.
        print(json.dumps(selinux_want(cli_store())))
        return 0
    if args.selinux_after:
        # After a step of SELinux on the command line (1.0.120): this node looks again, so that the
        # card shows it at once, and what root did is written in Events - read as the service.
        try:
            said = json.loads(sys.stdin.read(262144) or '[]')
        except ValueError:
            said = []
        store = cli_store()
        for line in [str(x)[:400] for x in said if isinstance(x, str)][:30]:
            store.add_event('settings', 'SELinux on %s: %s' % (node_name(), line), 'warn', who=cli_who())
        try:
            selinux_ask(store, node_name(), 'check', cli_who())
        except ValueError:
            pass
        return 0
    if args.selinux_check or args.selinux or args.selinux_report is not None:
        return cli_selinux(args, pal)
    if args.local_policy or args.local_policy_set:
        return cli_local_policy(args, pal)
    if args.local_users or args.local_user:
        return cli_osusers(args, pal)
    if args.console_at_login or args.console_users is not None:
        try:
            users = (console_users_parse(args.console_users) if args.console_users is not None
                     else None)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        if args.console_at_login in ('on', 'off') or users is not None:
            on = (args.console_at_login == 'on') if args.console_at_login in ('on', 'off') \
                else console_at_login()
            said = console_at_login_set(on, users)
            if args.json:                           # JSON with --json, as status (1.0.119)
                print(json.dumps({'on': bool(console_at_login()), 'users': console_users(),
                                  'profile': CONSOLE_PROFILE.exists(), 'said': said},
                                 default=str))
                return 0
            print(pal.ok_line(said))
        elif args.json:                             # 1.0.80: text with --json
            print(json.dumps({'on': bool(console_at_login()), 'users': console_users(),
                              'profile': CONSOLE_PROFILE.exists()}, default=str))
            return 0
        else:
            print(pal.ok_line('the console at login is %s' % ('ON' if console_at_login()
                                                                else 'off')))
            print('  for normal users too (through sudo): %s' % console_users_words(console_users()))
        if not CONSOLE_PROFILE.exists():
            print(pal.warn_line('%s is not there - install.sh puts it in' % CONSOLE_PROFILE))
        return 0

    if args.console:
        return console_main(pal)

    cli_stage_files(args)
    store = cli_store()
    if args.os_roots or args.os_roots_add or args.os_roots_remove:
        return cli_os_roots(args, pal, store)
    if args.ha_compare:
        return cli_ha_compare(store, pal, args.json)
    if args.sso_status or args.sso_key:
        return cli_sso(args, pal, store)
    if args.kerberos or args.kerberos_keytab or args.kerberos_keytab_off:
        return cli_kerberos(args, pal, store)
    if args.cert_login_lookup is not None:
        return cli_cert_login_lookup(args, pal, store)
    if args.cert_login or args.cert_login_ca or args.cert_login_ca_off:
        return cli_cert_login(args, pal, store)
    if args.cert_login_crl or args.cert_login_crl_fetch is not None or \
            args.cert_login_crl_clear is not None:
        return cli_cert_login_crl(args, pal, store)
    if args.cert_login_ocsp or args.cert_login_ocsp_fetch is not None or \
            args.cert_login_ocsp_clear is not None:
        return cli_cert_login_ocsp(args, pal, store)
    if args.web_status or args.tls_import or args.tls_preset or args.tls_dh or \
            args.tls_hsts is not None or args.vip_set or args.vip or args.vip_move or args.vip_return or \
            args.web_retry:
        try:
            return cli_web(args, pal, store)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
    if args.ha_tls or args.ha_tls_repair or args.ha_tls_off:
        if args.ha_tls_off:
            if not args.yes:
                raise SystemExit('acme: --ha-tls-off switches off what stops somebody between the '
                                 'nodes from reading and writing the rows going over: add --yes')
            got = hatls_off(store, 'command line', here=False)
            if not args.json:               # JSON alone (1.0.48)
                print(pal.warn_line(got['message']))
                print('the daemons of both nodes go through the steps; follow them with  acme --ha-tls')
        if args.ha_tls_repair:
            try:
                got = hatls_start(store, 'command line', here=False)
            except ValueError as e:
                raise SystemExit('acme: %s' % e)
            if not args.json:
                print(pal.ok_line(got['message']))
                print('the daemons of both nodes go through the steps; follow them with  acme --ha-tls')
        v = hatls_view(store)
        if args.json:
            print(json.dumps(v, indent=2, default=str, ensure_ascii=False))
            return 0
        print('the link between the databases: %s%s' % (v['mode'] or 'not encrypted',
                                                       ' (its own setting, ha_tls)' if v['own'] else ''))
        for n in v['nodes']:
            end = n.get('cert_end')
            print('  %-14s %-8s %s%s' % (n['name'], n.get('step') or '?',
                                        (n.get('error') or n.get('said') or '')[:160],
                                        ('  - certificate ends %s' % datetime.fromtimestamp(
                                            float(end)).strftime('%Y-%m-%d')) if end else ''))
        if v['authority_end']:
            print('  the authority ends %s' % datetime.fromtimestamp(
                v['authority_end'][0]).strftime('%Y-%m-%d'))
        return 0
    if args.web_access is not None:
        return cli_web_access(args, pal, store)
    if args.change_keep or args.change_back:
        kind = args.change_keep or args.change_back
        act = 'keep' if args.change_keep else 'back'
        trials = trials_view(store)
        if kind == 'net':
            node = args.node or (next((x['node'] for x in trials if x['kind'] == 'net'), None)
                                 or node_name())
            try:
                said = net_trial_answer(store, node, act, 'command line')
            except ValueError as e:
                raise SystemExit('acme: %s' % e)
        else:
            try:
                said = fw_trial_answer(store, act, 'command line')
            except ValueError as e:
                raise SystemExit('acme: %s' % e)
        print(pal.ok_line(said))
        return 0

    if args.ha_readdress:
        if not args.ha_address and not args.ha_peer:
            v = readdress_view(store)
            print('this node (%s) is reached at  %s%s' % (node_name(), v['mine'] or '(not set: %s)'
                                                         % v['detected'],
                                                         '' if v['mine_here'] else
                                                         '  - NOT an address of this machine'))
            print('the other node is at          %s' % (v['peer'] or '?'))
            print('this machine has              %s' % (', '.join(v['addresses']) or '?'))
            print('change with  acme --ha-readdress --ha-address NEW  and/or  --ha-peer NEW')
            return 0
        try:
            # pg_hba.conf by the root helper (acme-web.path), as for the pages.
            got = ha_readdress(store, args.ha_address or '', args.ha_peer or '', by='command line')
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        for x in got['done']:
            print(pal.ok_line(x))
        for x in got['left']:
            print(pal.warn_line(x))
        if not got['done'] and not got['left']:
            print(got['message'])
        # The daemon reads config.json again (SIGHUP, as systemctl reload).
        try:
            pid = int((STATE_DIR / 'acme.lock').read_text().strip() or 0)
            if pid > 1:
                os.kill(pid, signal.SIGHUP)
        except (OSError, ValueError):
            print('restart the service so that it reads config.json again:  systemctl '
                  'restart acme')
        return 0 if not got['left'] else 2
    if args.ha_renamed is not None:
        old = args.ha_renamed.strip()
        # Only a name this node had, and not one alive (1.0.77): any name was taken - another
        # node's settings, maintenance and rows moved to this one.
        if not old:
            raise SystemExit('acme: --ha-renamed needs the old name of this node')
        if old == node_name():
            raise SystemExit('acme: that is this node\'s name now')
        if any(n['name'] == old and n.get('alive') for n in ha_nodes(store)):
            raise SystemExit('acme: %s is alive - it is another node, not an old name of this one'
                             % old)
        if not store.get_meta('node:' + old) and not any(
                str(r['k']).endswith('@' + old) for r in store.db.rows('SELECT k FROM settings')):
            raise SystemExit('acme: nothing is kept under the name %s' % old)
        cli_sure(args, 'what belongs to %s is carried to %s, and %s taken off the list of nodes'
                 % (old, node_name(), old))
        said = node_carry(store, old, node_name(), by='command line')
        try:
            NODE_NAME_FILE.write_text(node_name() + '\n')
        except OSError:
            pass
        print(pal.ok_line('%s is now %s; carried over: %s' % (
            args.ha_renamed, node_name(), ', '.join(said) or 'nothing (it had nothing of its own)')))
        return 0
    if args.ha_forget:
        if args.ha_forget == node_name():
            raise SystemExit('acme: that is this node')
        if not store.get_meta('node:' + args.ha_forget):
            raise SystemExit('acme: there is no node called %s in the list' % args.ha_forget)
        cli_sure(args, '%s is taken out of the cluster\'s list, its rows with it' % args.ha_forget)
        ha_forget(store, args.ha_forget)        # maint:/upgrade:node: rows if gone (1.0.56)
        store.add_event('settings', '%s was taken off the list of nodes on the command line'
                        % args.ha_forget, 'warn', who='command line')
        print(pal.ok_line('%s is off the list (if it still runs, it writes itself back within '
                          'fifteen seconds)' % args.ha_forget))
        return 0
    if args.ha_pause or args.ha_resume or args.ha_stop:
        if args.ha_stop and not args.yes:
            raise SystemExit('acme: this takes replication away; the nodes then go their own '
                             'ways - again with --yes')
        act = 'stop' if args.ha_stop else ('pause' if args.ha_pause else 'resume')
        which = args.ha_pause or args.ha_resume
        if which in ('in', 'out'):
            act += '_' + which
        try:
            print(pal.ok_line(ha_control(store, act)['message']))
        except Exception as e:                          # noqa: BLE001
            raise SystemExit('acme: %s' % str(e).split('\n')[0])
        return 0
    if args.maintenance:
        name = args.node or node_name()
        if args.maintenance == 'status':
            row = maintenance_row(store, name)
            if args.json:
                print(json.dumps(dict(row, node=name), default=str))
            else:
                print(('%s: in maintenance since %s%s' % (
                    name, datetime.fromtimestamp(float(row.get('at') or 0)).strftime(
                        '%d-%m-%Y %H:%M:%S'), (' - ' + row['why']) if row.get('why') else ''))
                      if row.get('on') else '%s: in service' % name)
            return 0 if not row.get('on') else 3
        if args.maintenance == 'on' and not args.node:
            maintenance_ensure(store)
        try:
            maintenance_set(store, args.maintenance == 'on', args.why or 'on the command line',
                            'command line', name)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        cli_ok(args, pal, '%s: %s' % (name, 'in maintenance - no work of its own, and '
                                      '/healthz says 503' if args.maintenance == 'on'
                                      else 'back in service'))
        return 0
    if args.upgrade_cancel:
        try:
            upgrade_cancel(store, 'command line')
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        cli_ok(args, pal, ('the upgrade is stopped; the nodes not begun stay as they are'))
        return 0
    if args.upgrade_check:
        row = online_look(store, 'command line')
        if args.json:
            print(json.dumps(row, indent=2, default=str))
            return 0 if not row.get('error') else 1
        print(pal.head('looked at %s' % row.get('url')))
        if row.get('error'):
            print(pal.bad_line(row['error']))
            return 1
        for pk in row.get('packages') or []:
            mark = pal.good('newer') if _ver_tuple(pk['version']) > _ver_tuple(__version__) \
                else pal.dim('not newer')
            print('  %-24s %s  %s' % (pk['name'], mark, pal.dim(pk['url'])))
        n = row.get('newest')
        if not n:
            print(pal.warn_line('no acme package there'))
        elif row.get('newer'):
            print(pal.ok_line('acme %s is there - this server runs %s: acme --upgrade-online'
                              % (n['version'], __version__)))
        else:
            print(pal.ok_line('nothing newer than %s' % __version__))
        return 0

    if args.upgrade_online:
        plan = upgrade_plan(store)
        if plan and plan['state'] == 'running':
            raise SystemExit('acme: an upgrade is going on - acme --upgrade-follow')
        row = online_look(store, 'command line')
        if row.get('error'):
            raise SystemExit('acme: %s: %s' % (row.get('url'), row['error']))
        want = args.upgrade_online
        pk = row.get('newest') if want == 'newest' else next(
            (x for x in row.get('packages') or [] if x['version'] == want), None)
        if not pk:
            raise SystemExit('acme: %s is not at %s' % (want, row.get('url')))
        if _ver_tuple(pk['version']) <= _ver_tuple(__version__):
            print(pal.ok_line('nothing newer than %s at %s' % (__version__, row.get('url'))))
            return 0
        nodes = [n['name'] for n in ha_nodes(store)] or [node_name()]
        print(pal.head('acme %s → %s' % (__version__, pk['version'])) + pal.dim('  from %s'
                                                                            % pk['url']))
        print('  ' + ('the nodes %s, one at a time - each in maintenance while it is upgraded'
                      % ', '.join(nodes) if len(nodes) > 1 else
                      'this server - for a minute nothing is renewed or deployed'))
        if not args.yes:
            try:
                ok = input('  go on? (y/N) ').strip().lower() in ('y', 'yes', 'a', 'ano')
            except (EOFError, KeyboardInterrupt):
                ok = False
            if not ok:
                print('  nothing done')
                return 1
        print(pal.dim('  fetching it and checking its signature…'))
        try:
            meta = online_fetch(store, pk['version'], 'command line')
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        print(pal.ok_line('acme %s fetched, signed by %s' % (meta['version'],
                                                             meta.get('signed_by'))))
        try:
            upgrade_start(store, 'command line')
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        return cli_upgrade_follow(store, pal)

    if args.upgrade_follow:
        return cli_upgrade_follow(store, pal)

    if args.downgrade_check:
        try:
            got = downgrade_list(store)
        except Exception as e:                          # noqa: BLE001
            raise SystemExit('acme: %s' % e)
        if args.json:
            print(json.dumps(got, indent=2, default=str))
            return 0
        print(pal.head('going back from %s - looked at %s' % (__version__, got['url'])))
        print(pal.dim('  it may go back to %s or newer (set by acme %s; this machine allows %s)'
                      % (got['floor'], got['floor_by'], got['root_floor'] or 'nothing yet')))
        if not got['versions']:
            print(pal.ok_line('no version older than %s is there' % __version__))
        for v in got['versions']:
            if v['why']:
                print(pal.bad_line('%-10s %s' % (v['version'], '; '.join(v['why']))))
            else:
                print(pal.ok_line('%-10s may be gone back to: acme --downgrade %s'
                                  % (v['version'], v['version'])))
        return 0

    if args.downgrade:
        plan = upgrade_plan(store)
        if plan and plan['state'] == 'running':
            raise SystemExit('acme: an upgrade is going on - acme --upgrade-follow')
        want = args.downgrade
        is_file = want.endswith(('.tar.gz', '.tgz')) or os.path.sep in want
        if is_file and not os.path.isfile(want):       # before "go back?" (1.0.79)
            raise SystemExit('acme: there is no file %s' % want)
        if not is_file:
            why = downgrade_why_not(store, want)
            if why:
                raise SystemExit('acme: acme %s cannot be gone back to: %s' % (want, '; '.join(why)))
        nodes = [n['name'] for n in ha_nodes(store)] or [node_name()]
        print(pal.head('acme %s → %s (going back)' % (__version__, os.path.basename(want))))
        print('  ' + ('the nodes %s, one at a time - each in maintenance while it is done'
                      % ', '.join(nodes) if len(nodes) > 1 else
                      'this server - for a minute nothing is renewed or deployed'))
        print('  ' + pal.dim('the database stays as it is; what came in the newer versions is '
                             'gone until you upgrade again'))
        if not args.yes:
            try:
                ok = input('  go back? (y/N) ').strip().lower() in ('y', 'yes', 'a', 'ano')
            except (EOFError, KeyboardInterrupt):
                ok = False
            if not ok:
                print('  nothing done')
                return 1
        print(pal.dim('  checking it: its signature, how far back this may go, the tables…'))
        try:
            if is_file:
                if not os.path.isfile(want):
                    raise ValueError('%s is not a file' % want)
                meta = downgrade_file(store, want, 'command line')
            else:
                meta = downgrade_fetch(store, want, 'command line')
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        print(pal.ok_line('acme %s checked (signed by %s) - the database can take it'
                          % (meta['version'], meta.get('signed_by'))))
        try:
            upgrade_start(store, 'command line')
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        return cli_upgrade_follow(store, pal)

    if args.upgrade_status:
        meta = json.loads(store.get_meta('upgrade:pkg') or 'null')
        plan = upgrade_plan(store)
        if args.json:
            print(json.dumps({'package': meta, 'plan': plan}, indent=2, default=str))
            return 0
        print('package: %s' % ('acme %s (%s bytes, signed by %s, sent by %s)' % (
            meta['version'], meta['bytes'], meta.get('signed_by'), meta.get('by'))
            if meta else 'none sent'))
        if not plan:
            print('no upgrade started on the pages')
            return 0
        print('upgrade to %s, started by %s: %s' % (plan['version'], plan.get('by'),
                                                     plan['state']))
        for st in plan['steps']:
            print('  %-20s %-11s %s' % (st['name'], st.get('state') or 'waiting',
                                        st.get('said') or ''))
        return 0
    if args.ha_status:
        rows = ha_nodes(store)
        if args.json:
            out = lambda data: print(json.dumps(data, indent=2, default=str))
            out({'node': node_name(), 'nodes': rows})
            return 0
        print(pal.head('the cluster') + pal.dim('  (this node: %s, database %s)'
                                              % (node_name(), store.db.where())))
        if not rows:
            print('  ' + pal.dim('no node has written a heartbeat yet - is the daemon running?'))
        for n in rows:
            mark = pal.ok_line if n['alive'] else pal.bad_line
            print(mark('%-16s %-15s %s  heard %s ago%s' % (
                n['name'], n.get('address') or '', n.get('version') or '?',
                human_span(n["age"]), '  (this one)' if n['me'] else '')))
        mine = [n for n in rows if n['me']]
        if mine and mine[0].get('mid') and mine[0]['mid'] != machine_id() and mine[0]['alive']:
            print(pal.bad_line('another machine (%s, %s) writes as %s too: two machines call '
                               'themselves %s - give one its own name (acme --set node_name=NAME '
                               'on it, then systemctl restart acme)' % (
                                   mine[0].get('address') or '?', mine[0].get('host') or '?',
                                   node_name(), node_name())))
        if store.db.engine != 'postgres':
            print(pal.dim('  one node: a cluster needs PostgreSQL - see acme --ha-setup'))
        if CONFIG.get('ha_mode') == 'replicated' and store.db.engine == 'postgres':
            try:
                repl_slot_probe(store, force=True)  # a slot here PostgreSQL cannot read (1.0.197)
            except Exception:                           # noqa: BLE001
                pass
            try:
                repl_broken_known(store, far=True)  # ...and what the other node found there
            except Exception:                           # noqa: BLE001
                pass
        rep = ha_repl_state(store)
        if rep['mode'] == 'replicated':
            print(pal.head('replication') + pal.dim('  (this node is %d of 2; the other: %s)'
                                                    % (int(rep['slot']), rep['peer'])))
            for r in rep['incoming']:
                # Errors counted so far do not make a running one bad (1.0.47):
                # every time the other node was away is one, for good.
                ok = r['enabled'] and r['running']
                line = 'in  <- %-12s %s, last heard %s%s' % (
                    rep['peer'], 'running' if r['running'] else
                    ('PAUSED' if not r['enabled'] else 'NOT RUNNING'),
                    human_span(time.time() - float(r['last_msg'])) + ' ago' if r.get('last_msg')
                    else 'never', ', %d error(s) counted so far (each time the other was away '
                    'is one)' % r['apply_errors'] if r['apply_errors'] else '')
                print((pal.ok_line if ok else pal.bad_line)(line))
            if not rep['incoming']:
                print(pal.bad_line('in  <- nothing is taken from the other node'))
            for r in rep['outgoing']:
                ok = r['active'] and r['wal_status'] != 'lost'
                print((pal.ok_line if ok else pal.bad_line)(
                    'out -> %-12s %s, %s behind, WAL %s' % (
                        rep['peer'], 'taken' if r['active'] else 'NOT TAKEN (the other is away '
                        'or paused)', bytes_words(r['behind']), r['wal_status'])))
            if not rep['outgoing']:
                print(pal.bad_line('out -> nothing is taken from this node'))
            if rep.get('lost'):
                print(pal.bad_line('the other node was away too long: rebuild it from this one '
                                   '(acme --ha-resync --yes, there)'))
            # Broken (1.0.197): what was 'not taken' for a day, said with what to do.
            for x in rep.get('broken') or []:
                other = rep.get('peer_name') or rep['peer']
                pub, sub_ = ((node_name(), other) if x.get('dir') == 'out'
                             else (other, node_name()))
                print(pal.bad_line('the replication from %s to %s is BROKEN: %s' % (
                    pub, sub_, x.get('words') or '')))
                print(pal.dim('  nothing comes over until %s is rebuilt from %s: on %s, '
                              'acme --ha-resync --yes - or Settings → High availability → '
                              'Rebuild' % (sub_, pub, sub_)))
            # A node put back to an older copy of its disk (1.0.185).
            said = snap_findings(store)
            print(pal.head('snapshots and disk backups') + pal.dim(
                '  (when a node finds it went back: %s)' % snap_mode()))
            if not said:
                print(pal.ok_line('neither node went back to an older copy of its disk'))
            for _k, f in sorted(said.items()):
                print(pal.bad_line(snap_words(f)))
        return 0
    out = lambda data: print(json.dumps(data, indent=2, default=str, ensure_ascii=False))
    who = cli_who()

    if args.hand or args.hand_done or args.hand_clear:       # To be done by hand (1.0.55)
        d = Daemon(store, serve=False)
        if args.hand_clear:
            n = hand_done_clear(store, None, who)
            cli_ok(args, pal, ('done lately cleared (%d) - what is still to be done stays' % n))
            return 0
        if args.hand_done:
            iid, _, node = args.hand_done.partition('@')
            try:
                cli_api(d, who, 'POST', '/api/attention',
                        {'action': 'done', 'id': iid, 'node': node or node_name()})
            except ApiError as e:
                print(pal.bad_line(str(e)))
                return 1
            cli_ok(args, pal, ('written down as done: %s on %s' % (iid, node or node_name())))
            return 0
        HAND['cache_at'] = 0.0
        got = {'items': hand_all(store), 'done': hand_done_lately(store)}
        if args.json:
            out(got)
            return 0
        print(pal.head('to be done by hand'))
        if not got['items']:
            cli_ok(args, pal, ('nothing is to be done by hand'))
        for i in got['items']:
            print((pal.bad_line if i.get('level') == 'bad' else pal.warn_line)(
                '%s on %s: %s' % (i.get('id'), i.get('node'), i.get('title'))))
            if i.get('cmd'):
                print('      run as root: %s' % i['cmd'])
            if i.get('kind') == 'manual':
                print('      once done: acme --hand-done %s@%s' % (i.get('id'), i.get('node')))
        if got['done']:
            print(pal.head('done lately'))
            for x in got['done']:
                print('  %s  %-14s %-12s %s  %s' % (time.strftime('%d.%m.%Y %H:%M', time.localtime(
                    float(x.get('at') or 0))), x.get('how'), x.get('node'), x.get('who') or '-', x.get('what')))
        return 0

    if args.status or args.check:
        d = Daemon(store, serve=False)
        s = d.status()
        # the port it runs on (1.0.79): a new api_port is taken at its next start only
        try:
            port_now = int((RUN_DIR / 'api-port').read_text().strip())
        except (OSError, ValueError):
            port_now = int(CONFIG.get('api_port') or 9861)
        try:
            import urllib.request
            req = urllib.request.Request('http://127.0.0.1:%d/api/health' % port_now)
            with url_open(req, timeout=3) as r:
                alive = json.loads(r.read().decode()).get('ok')
        except Exception:
            alive = False
        s['daemon_alive'] = alive
        if args.json and args.check:
            # --check --json (1.0.103): the checks run as without --json, their
            # lines and their verdict in the JSON - and the same exit code. It
            # printed the state and said 0 whatever was wrong.
            words = [x for x in (sys.argv[1:] if argv is None else list(argv)) if x != '--json']
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(words + ['--no-color'])
            lines = [re.sub(r'\x1b\[[0-9;]*m', '', x).rstrip() for x in buf.getvalue().split('\n')
                     if x.strip()]
            out(dict(s, ok=not rc, check={'ok': not rc, 'exit': rc or 0, 'lines': lines}))
            return rc or 0
        if args.json:
            # The same exit code as the text (1.0.207): 0 with the daemon down - and "ok" the
            # same as it (1.0.79), not true beside exit 1
            rc = 0 if alive and not s['problems'] else 1
            out(dict(s, ok=not rc))
            return rc
        print(pal.head('acme %s on %s' % (__version__, s['host'])) + '  ' +
              pal.dim('- ' + ACME_WHAT))
        print((pal.ok_line if alive else pal.bad_line)(
            'the daemon %s' % ('answers on 127.0.0.1:%s' % port_now if alive
                               else 'is not answering - systemctl status acme')))
        print(pal.ok_line('the database: %s (%s)' % (store.db.where(), store.db.version())))
        # The cluster, in one line: the nodes heard from, the replication.
        nodes = s.get('nodes') or []
        rep_ = s.get('replication') or {}
        if CONFIG.get('ha_mode') or len(nodes) > 1:
            up = [n['name'] for n in nodes if n.get('alive')]
            down = [n['name'] for n in nodes if not n.get('alive')]
            fine = not down and (rep_.get('mode') != 'replicated' or rep_.get('healthy'))
            print((pal.ok_line if fine else pal.bad_line)('the cluster (%s): %s%s%s' % (
                CONFIG.get('ha_mode') or 'one database', ', '.join(up) or 'no node',
                ' - not heard from: %s' % ', '.join(down) if down else '',
                (', replication %s' % ('running' if rep_.get('healthy') else
                                       'NOT running%s' % (' (%s)' % rep_['trouble']
                                                          if rep_.get('trouble') else '')))
                if rep_.get('mode') == 'replicated' else '')))
        else:
            print(pal.ok_line('one server, node %s' % s.get('node')))
        m = s.get('maintenance') or {}
        if m.get('on'):
            print(pal.warn_line('this node is in maintenance%s' % (
                ' (%s)' % m['why'] if m.get('why') else '')))
        # The rest is the modules' to say (the certificates, their jobs).
        for fn in HOOKS['status']:
            try:
                for line in fn(store, pal) or []:
                    print(line)
            except Exception as e:                      # noqa: BLE001
                print(pal.bad_line('%s: %s' % (getattr(fn, '__qualname__', fn), e)))
        print('  isemon: %s' % (('sending to %s as "%s"' % (
            CONFIG.get('isemon_targets') or '(nowhere!)', str(CONFIG.get('isemon_hostname')
                                                              or short_host())))
                                if CONFIG.get('isemon') else 'not sent'))
        for p in s['problems']:
            print(pal.bad_line(p))
        for p in trial_problem_words(s.get('trials') or []):
            print(pal.warn_line(p))
        for i in s.get('attention') or []:          # what waits for a person (1.0.54)
            print((pal.bad_line if i.get('level') == 'bad' else pal.warn_line)(
                'waits for you on %s: %s' % (i.get('node'), i.get('title'))))
            if i.get('cmd'):
                print('      run as root: %s' % i['cmd'])
        bad = 0
        if args.check:
            print(pal.head('checking every part of it'))
            def said(ok, text, hint=''):
                print((pal.ok_line if ok else pal.bad_line)(text))
                if hint and not ok:
                    print(pal.dim('    ' + hint))
                return 0 if ok else 1
            key = sealing_key_path()
            bad += said(key.is_file(), 'the key of the sealed secrets: %s' % key,
                        'without it no private key or password kept can be opened - put back '
                        'the .key beside the latest copy in %s' % BACKUP_DIR)
            copies = backups()
            try:                        # the nightly dumps as well (1.0.59)
                copies = sorted(copies + kept_dumps(CONFIG.get('db_engine') or 'sqlite'),
                                key=lambda c: -float(c.get('at') or 0))
            except Exception:                           # noqa: BLE001
                pass
            if copies:
                age = (time.time() - copies[0]['at']) / 3600.0
                bad += said(age < 26 or not CONFIG.get('backup_daily'),
                            'the latest copy of the database: %s, %.0f h ago'
                            % (copies[0]['name'], age), 'acme --backup makes one now')
            else:
                print(pal.dim('  no copy of the database yet (the first is made at %s; '
                              'acme --backup makes one now)' % CONFIG.get('backup_at')))
            ph = php_state()
            if ph.get('version'):
                bad += said(bool(ph.get('fixed')), 'PHP %s %s' % (
                    ph['version'], 'has the php2shell fix' if ph.get('fixed')
                    else 'does NOT have the php2shell fix (CVE-2026-109618/109619)'),
                    './install.sh --upgrade puts it right')
            dirs = {d['name']: d for d in store.directories(with_secret=True)}
            if not dirs:
                print(pal.dim('  no directory to check (Settings -> Active Directory)'))
            for one in dirs.values():
                c = Directory(one).check()
                for srv in c['servers']:
                    line = 'directory %s, %s: %s' % (one['name'], srv['host'], '; '.join(
                        '%s%s' % (st['what'], (' (%s)' % st['said']) if st['said'] else '')
                        for st in srv['steps']))
                    bad += said(srv['ok'], line)
            if CONFIG.get('isemon'):
                targets = syslog_targets(CONFIG.get('isemon_targets') or '')
                bad += said(bool(targets), 'isemon: %s' % (', '.join(
                    '%s:%s/%s' % t[:3] for t in targets) or 'switched on, but sent nowhere'),
                    'Settings -> isemon: where to send them')
        return 0 if alive and not s['problems'] and not bad else 1

    if args.events:
        # --hours when given (1.0.207): every event of any age was listed.
        given = any(w == '--hours' or w.startswith('--hours=')
                    for w in (sys.argv[1:] if argv is None else list(argv)))
        if args.limit < 1:
            # 1.0.19: -5 was every event on SQLite and an error of the database's on
            # PostgreSQL and MariaDB.
            raise SystemExit('acme: --limit is 1 or more')
        rows, total = store.events(args.limit, 0, args.search, extra=(
            'ts >= ?', [time.time() - float(args.hours) * 3600]) if given else None)
        if args.json:
            out({'rows': rows, 'total': total})
            return 0
        print(table([(stamp(r['ts']), r['kind'], r['who'] or '', r['words']) for r in rows],
                    ['when', 'kind', 'who', 'what'], [19, 22, 18, 90]))
        return 0

    if args.dir_caps or args.dir_cap or args.dir_policy or args.dir_sample:
        return cli_dir_caps(args, pal, store, who)

    if args.directories:
        rows = store.directories()
        if args.json:
            out(rows)
            return 0
        print(table([(d['name'], d['hosts'], '%s/%s' % (d['tls'], d['port']), d['base'],
                      d['bind_dn'], 'checked' if d['verify'] else 'NOT checked')
                     for d in rows], ['name', 'servers', 'how', 'base', 'reads as',
                                      'certificate']))
        return 0

    if args.add_directory:
        old = store.directory(args.add_directory) or {}
        ca = None
        if args.ca:
            ca = Path(args.ca).read_text()
        not_on_command_line('the password of the directory', args.bind_pw,
                            '--bind-pw - asks for it (or ACME_BIND_PW)')
        pw = args.bind_pw if args.bind_pw is not None else os.environ.get('ACME_BIND_PW')
        if pw == '-':
            pw = ask_password('the password of %s' % (args.bind_dn or 'the binding account'),
                              twice=False, env='ACME_BIND_PW')
        data = {'id': old.get('id'), 'name': args.add_directory,
                'hosts': args.hosts or old.get('hosts'), 'base': args.base or old.get('base'),
                'bind_dn': args.bind_dn if args.bind_dn is not None else old.get('bind_dn', ''),
                'bind_pw': pw if pw is not None else (None if old else ''),
                'tls': args.tls or old.get('tls') or 'ldaps',
                'port': args.port or (old.get('port') if not args.tls else None),
                'verify': 0 if args.no_verify else ((args.verify_cert == 'on') if args.verify_cert
                                                    else old.get('verify', 1)),
                'weak': (args.weak_certs == 'on') if args.weak_certs else old.get('weak', 0),
                'nested': old.get('nested', 1), 'enabled': old.get('enabled', 1),
                'timeout_s': old.get('timeout_s') or 10,
                'user_attr': old.get('user_attr') or 'sAMAccountName',
                'note': args.note or old.get('note', '')}
        if ca is not None:
            data['ca'] = ca
        store.directory_save(data, who)
        store.add_event('directories', 'command line saved the directory %s'
                        % args.add_directory, who='command line')
        bump(store)
        cli_ok(args, pal, ('the directory %s is saved' % args.add_directory))
        return 0

    if args.del_directory:
        one = store.directory(args.del_directory)
        if not one:
            raise SystemExit('there is no directory called %s' % args.del_directory)
        cli_sure(args, 'the directory %s is taken away' % one['name'])
        try:
            store.directory_drop(one['id'])
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        store.add_event('directories', 'command line took away the directory %s' % one['name'],
                        who='command line')
        bump(store)
        print(pal.ok_line('gone'))
        return 0

    if args.directory_test or args.directory_user:
        name = args.directory_test or args.directory_user[0]
        one = store.directory(name, with_secret=True)
        if not one:
            raise SystemExit('there is no directory called %s' % name)
        ad = Directory(one)
        if args.directory_test:
            c = ad.check()
            if args.json:
                out(c)
                return 0 if c.get('ok') else 1          # as without --json (1.0.205)
            for srv in c['servers']:
                print(pal.bold('  %s:%d' % (srv['host'], srv['port'])))
                for st in srv['steps']:
                    print('    ' + (pal.ok_line if st['ok'] else pal.bad_line)(
                        st['what'] + ((' - ' + st['said']) if st['said'] else '')))
            return 0 if c['ok'] else 1
        user = args.directory_user[1]
        entry = ad.find_user(user, 'upn' if '@' in user else 'sam')
        if not entry:
            print(pal.bad_line('the directory has nobody called %s' % user))
            return 1
        groups = ad.groups_of(entry, True)
        if args.json:
            out({'entry': entry, 'groups': groups})
            return 0
        for k in ('dn', 'upn', 'sam', 'display', 'mail', 'disabled', 'expires'):
            print('  %-10s %s' % (k, entry.get(k)))
        print('  groups:   %s' % ', '.join(sorted(cn for _, cn in groups)))
        return 0

    if args.get:
        return cli_get(store, args)

    if args.settings:
        d = Daemon(store, serve=False)
        rows = d.settings_state(True)
        if args.search:
            # --search, as it says it does everywhere (1.0.187): it was every setting.
            q = args.search.lower()
            rows = [r for r in rows if q in ' '.join(str(r.get(k) or '') for k in
                                                     ('key', 'name', 'short', 'says')).lower()]
        if args.json:
            out(rows)
            return 0
        for s in rows:
            print('  %-28s %-34s %s' % (s['key'], json.dumps(s['value'], ensure_ascii=False)[:34],
                                       pal.dim(s['source_says'])))
        return 0

    if args.export_config:
        conf = config_export(store, bool(args.with_secrets))
        made_phrase = ''
        if args.with_secrets:
            # Locked as the pages lock it (1.0.207): with the secrets it was plain JSON
            # here - every password, the TLS keys.
            if getattr(args, 'passphrase_file', None):
                phrase = Path(args.passphrase_file).read_text().strip()
            else:
                phrase = os.environ.get('ACME_PASSPHRASE') or ''
            if not phrase:
                phrase = made_phrase = ha_passphrase()
            if len(phrase) < 10:
                raise SystemExit('acme: a passphrase of 10 characters at least locks the secrets')
            text = json.dumps(bundle_lock({'config': conf}, phrase, kind=CONFIG_BUNDLE_KIND),
                              indent=1, ensure_ascii=False, default=str)
        else:
            text = json.dumps({'config': conf}, indent=1, ensure_ascii=False, default=str)
        if args.export_config == '-':
            print(text)
        else:
            fd = getattr(args, 'export_fd', None)
            if fd is None:
                try:                        # never through a link (1.0.80)
                    fd = os.open(args.export_config, os.O_WRONLY | os.O_CREAT | os.O_TRUNC |
                                 getattr(os, 'O_NOFOLLOW', 0), 0o600 if args.with_secrets else 0o640)
                except OSError as e:
                    raise SystemExit('acme: %s: %s' % (args.export_config, e))
            # The mode of a file there already too (1.0.94): O_CREAT's mode is
            # only a new file's, and secrets went into a 0644 one.
            os.fchmod(fd, 0o600 if args.with_secrets else 0o640)
            os.ftruncate(fd, 0)
            with os.fdopen(fd, 'w') as f:
                f.write(text + '\n')
            print(pal.ok_line('%s: the configuration%s' % (
                args.export_config, ', with its secrets, locked with the passphrase'
                if args.with_secrets else ' (without the secrets)')))
        if made_phrase:
            # Said once, where the file is not (stdout may be the file itself).
            sys.stderr.write('the passphrase, written down now - it is not kept anywhere: %s\n'
                             % made_phrase)
        if args.with_secrets:
            store.add_event('settings', 'the configuration was exported with the secrets in it, '
                            'locked, on the command line', 'warn', who=who)
        return 0

    if args.import_config:
        try:
            raw = json.loads(Path(args.import_config).read_text())
        except OSError as e:
            raise SystemExit('acme: %s' % e)
        except ValueError as e:
            # it said only "Expecting value: line 1 column 1 (char 0)" (hunt w2)
            raise SystemExit('acme: %s is not a configuration of acme (a JSON file of acme '
                             '--export-config or of the pages\' export): %s'
                             % (args.import_config, e))
        if not isinstance(raw, dict):
            raise SystemExit('acme: %s is not a configuration of acme (a JSON file of acme '
                             '--export-config or of the pages\' export)' % args.import_config)
        if isinstance(raw, dict) and raw.get('kind') == CONFIG_BUNDLE_KIND:
            # Exported from the pages with the secrets: locked (1.0.136).
            try:
                if args.passphrase_file:
                    phrase = Path(args.passphrase_file).read_text().strip()
                else:
                    phrase = os.environ.get('ACME_PASSPHRASE') or getpass.getpass(
                        'the passphrase it was exported with: ')
                raw = bundle_open(raw, phrase, kinds=(CONFIG_BUNDLE_KIND,))
            except (OSError, ValueError) as e:
                raise SystemExit('acme: %s' % e)
        conf = raw.get('config', raw) if isinstance(raw, dict) else raw
        if not args.yes:
            raise SystemExit('this puts the configuration of %s in here, over what is set up; '
                             'again with --yes' % args.import_config)
        d = Daemon(store, serve=False)
        try:
            said = config_import(store, d, conf, who, replace=bool(args.replace))
        except ApiError as e:
            raise SystemExit('acme: %s' % e)
        except (ValueError, BadSetting) as e:
            raise SystemExit('acme: %s' % e)
        print(pal.ok_line('imported: %s' % ', '.join('%s %d' % kv for kv in sorted(said.items()))))
        return 0

    if args.set:
        d = Daemon(store, serve=False)
        want = {}
        for one in args.set:
            if '=' not in one:
                raise SystemExit('--set takes KEY=VALUE')
            k, v = one.split('=', 1)
            if v == '@env':
                # A secret not on the command line (1.0.136): from
                # ACME_VALUE_<KEY>, as the console passes it.
                if ('ACME_VALUE_' + k.strip().upper()) not in os.environ:
                    raise SystemExit('acme: %s=@env, and ACME_VALUE_%s is not set - nothing saved'
                                     % (k.strip(), k.strip().upper()))
                v = os.environ['ACME_VALUE_' + k.strip().upper()]
            elif v == '-' and k.strip() in SECRET_KEYS:
                v = ask_secret_value(k.strip())
            elif k.strip() in SECRET_KEYS:
                not_on_command_line(k.strip(), v, '--set %s=- asks for it (or reads one line of stdin, '
                                    'or ACME_VALUE_%s)' % (k.strip(), k.strip().upper()))
            want[k.strip()] = v
        # As the pages refuse them (1.0.136): the cluster has its own steps,
        # and a database named here opens empty at the next restart.
        def differs(k):
            return str(want[k]) != str(CONFIG.get(k) if CONFIG.get(k) is not None else '')
        ha = [k for k in want if k in ('ha_mode', 'ha_slot', 'ha_peer', 'ha_peer_port',
                                       'ha_address', 'ha_tls', 'ha_tls_ca') and differs(k)]
        if ha:
            raise SystemExit('acme: the cluster is changed with acme --ha-setup / --ha-join / '
                             '--ha-standalone (or on Settings - High availability); %s not saved'
                             % ', '.join(ha))
        moved = [k for k in want if k in ('db_engine', 'db_host', 'db_port', 'db_name',
                                          'db_user', 'db_password') and differs(k)]
        if moved and not args.yes:
            raise SystemExit('acme: %s names another database: at the next restart acme opens '
                             'it as it is - nothing is carried into it (Settings - The database '
                             'does that). Only to point at the same data somewhere new (a moved '
                             'server, a new password): again with --yes' % ', '.join(moved))
        try:
            # A node's own setting for another node, or the cluster's own value
            # with --node '*' (1.0.187), as the pages can: it was this node's only.
            said = d.save_settings(want, by=who, node=args.node or None)
        except (BadSetting, OSError) as e:
            # how to do it here (1.0.79): the secret in the same command
            pair = [sk for sk, where in SECRET_GOES_TO.items()
                    if sk not in want and any(k in want for k in where)]
            if pair and 'again' in str(e):
                raise SystemExit('acme: %s - in the same command: --set %s=- (asks for it, '
                                 'or reads it from stdin)' % (e, pair[0]))
            raise SystemExit('acme: %s' % e)
        if args.json:
            print(json.dumps({'ok': True, 'message': said['message'], 'saved': sorted(want)}))
            return 0
        print(pal.ok_line(said['message']))
        return 0

    if args.admin_2fa:
        if args.admin_2fa != 'status':
            d = Daemon(store, serve=False)
            try:
                d.save_settings({'admin_2fa': '1' if args.admin_2fa == 'on' else '0'}, by=who)
            except (BadSetting, OSError) as e:
                raise SystemExit('acme: %s' % e)
            CONFIG['admin_2fa'] = 1 if args.admin_2fa == 'on' else 0
        on = bool(CONFIG.get('admin_2fa'))
        mfa = mfa_all(store)
        rows = store.accounts()
        have = [a['name'] for a in rows if str(a['name']).lower() in mfa]
        if args.json:
            out({'admin_2fa': on, 'ways': mfa_methods(), 'set_up': have,
                 'not_yet': [a['name'] for a in rows if a['name'] not in have]})
            return 0
        print(pal.ok_line('the second step of signing in to these pages is %s%s' % (
            'ON' if on else 'off', (' - offered: %s' % ', '.join(mfa_methods())) if on else '')))
        print('set up: %s' % (', '.join('%s (%s)' % (n, mfa[n.lower()]['kind']) for n in have)
                              or 'nobody'))
        left = [a['name'] for a in rows if a['name'] not in have and not a['disabled']]
        if on and left:
            print('set up at their next sign-in: %s' % ', '.join(left))
        if args.admin_2fa != 'status':
            print('the running service takes it within seconds' + (
                '; every sign-in to the pages already open is ended' if on else ''))
        return 0

    if args.users:
        rows = store.accounts()
        mfa = mfa_all(store)
        for a in rows:
            a['mfa'] = mfa.get(str(a['name']).lower())
        if args.json:
            out({'users': rows, 'mfa_on': bool(CONFIG.get('admin_2fa'))})
            return 0
        print(table([(a['name'], ROLE_WORDS.get(a['role'], a['role']), a['source'] or 'local',
                      'off' if a['disabled'] else 'on',
                      ('%s %s' % (a['mfa']['kind'], a['mfa'].get('dest') or '')).strip()
                      if a['mfa'] else '-',
                      ' '.join(x for x in (a.get('mail'), a.get('mobile')) if x) or '-',
                      stamp(a['last_in']) if a['last_in']
                      else 'never', a['note'] or '') for a in rows],
                    ['name', 'role', 'from', 'state', 'second step', 'e-mail / mobile',
                     'last signed in', 'note']))
        if CONFIG.get('admin_2fa'):
            print('the second step is asked for (admin_2fa); acme --reset-2fa NAME takes one away')
        return 0

    if args.sessions or args.session_end:
        # As the pages' list (hunt w5): the ones that sat too long tidied first.
        store.sessions_tidy(int(CONFIG.get('session_idle_min') or 120) * 60,
                            int(CONFIG.get('portal_session_min') or 15) * 60)
        rows = store.sessions()
        if args.session_end:
            asked = str(args.session_end).strip()
            if asked.isdigit():
                hit = [r for r in rows if int(r['id']) == int(asked)]
                if not hit:
                    raise SystemExit('acme: that sign-in has ended already')
            else:
                hit = [r for r in rows if str(r['name']).lower() == asked.lower()]
                if not hit:
                    raise SystemExit('acme: %s is not signed in' % asked)
            for r in hit:
                store.session_drop(r['id'])
                store.add_event('sign-ins', '%s ended the sign-in of %s%s on the command line' % (
                    who, r['name'], (' from %s' % r['ip']) if r.get('ip') else ''), 'warn', who=who)
            if args.json:
                out({'ok': True, 'ended': [r['id'] for r in hit]})
                return 0
            print(pal.ok_line('%d sign-in(s) ended' % len(hit) if len(hit) != 1 else
                              'the sign-in of %s is ended' % hit[0]['name']))
            return 0
        if args.json:
            out({'sessions': rows})
            return 0
        if not rows:
            print(pal.dim('  nobody is signed in'))
            return 0
        print(table([(r['id'], r['name'], 'these pages' if r['kind'] == 'admin' else 'the portal',
                      r.get('ip') or '', stamp(r['created']) if r.get('created') else '',
                      stamp(r['last']) if r.get('last') else '') for r in rows],
                    ['id', 'name', 'where', 'from', 'since', 'last asked']))
        return 0

    def acct_said(args, pal, words, **extra):
        """An account changed: said in a line, or with --json as JSON (the account options
        printed text with --json, hunt w2)."""
        if args.json:
            out(dict(extra, ok=True, said=words))
        else:
            print(pal.ok_line(words))
        return 0

    if args.user_contact:
        acc = store.account(args.user_contact)
        if not acc:
            raise SystemExit('acme: there is no account called %s' % args.user_contact)
        if acc.get('source') == 'directory':
            raise SystemExit('acme: the e-mail address and the mobile number of %s are the '
                             'directory\'s' % acc['name'])
        if args.mail is None and args.mobile is None:
            raise SystemExit('acme: --user-contact %s --mail ADDRESS --mobile NUMBER (empty: none)'
                             % acc['name'])
        try:
            mail = dest_checked('mail', args.mail) if args.mail else ''
            mobile = dest_checked('sms', args.mobile) if args.mobile else ''
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        mail = mail if args.mail is not None else (acc.get('mail') or '')
        mobile = mobile if args.mobile is not None else (acc.get('mobile') or '')
        store.set_account(acc['name'], mail=mail, mobile=mobile)
        store.add_event('accounts', 'the e-mail address (%s) and the mobile number (%s) of %s set '
                        'on the command line' % (mail or 'none', mobile or 'none', acc['name']),
                        who=who)
        return acct_said(args, pal, 'the e-mail address of %s: %s, its mobile number: %s'
                         % (acc['name'], mail or 'none', mobile or 'none'),
                         name=acc['name'], mail=mail, mobile=mobile)

    if args.add_user:
        try:
            mail = dest_checked('mail', args.mail) if args.mail else ''
            mobile = dest_checked('sms', args.mobile) if args.mobile else ''
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        pw = ask_password('a password for %s' % args.add_user)
        try:
            store.add_account(args.add_user, args.role or 'readonly', pw, note=args.note)
            if mail or mobile:
                store.set_account(args.add_user, mail=mail, mobile=mobile)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        store.add_event('accounts', 'the account %s was made on the command line, as %s'
                        % (args.add_user, args.role or 'readonly'), who=who)
        return acct_said(args, pal, '%s may now sign in, as %s'
                         % (args.add_user, args.role or 'readonly'),
                         name=args.add_user, role=args.role or 'readonly')

    if args.passwd:
        acc = store.account(args.passwd)
        if acc and acc.get('source') == 'directory':
            # As the pages (hunt w5): "the password is set" said of one never asked.
            raise SystemExit('acme: the password of %s is the directory\'s - it is changed in the '
                             'directory' % acc['name'])
        pw = ask_password('a new password for %s' % args.passwd)
        try:
            store.set_account(args.passwd, password=pw, must_change=0)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        # As the pages do (1.0.44): a new password ends the old sign-ins.
        store.db.run('DELETE FROM sessions WHERE kind = ? AND LOWER(name) = ?',
                     ('admin', args.passwd.lower()))
        account_portal_end(store, args.passwd)
        # ...and its calendar link, as the pages take it back (hunt w10: kept here)
        account_calendar_end(store, args.passwd, by=who)
        store.add_event('accounts', 'the password of %s was set on the command line'
                        % args.passwd, who=who)
        return acct_said(args, pal, 'the password of %s is set' % args.passwd,
                         name=args.passwd)

    if args.reset_2fa:
        acc = store.account(args.reset_2fa)
        if not acc:
            raise SystemExit('acme: there is no account called %s' % args.reset_2fa)
        had = mfa_reset(store, acc['name'], who)
        store.db.run('DELETE FROM sessions WHERE kind = ? AND LOWER(name) = ?',
                     ('admin', acc['name'].lower()))
        account_portal_end(store, acc['name'])
        account_calendar_end(store, acc['name'], by=who)     # as the pages (hunt w10)
        return acct_said(args, pal, 'the second step of %s is reset - set up again at the next '
                         'sign-in' % acc['name'] if had else '%s had no second step set up'
                         % acc['name'], name=acc['name'], reset=bool(had))

    for flag in ('set_role', 'del_user', 'disable_user', 'enable_user'):
        name = getattr(args, flag)
        if not name:
            continue
        try:
            acc = store.account(name)
            if not acc:
                raise ValueError('there is no account called %s' % name)
            if flag == 'set_role' and not args.role:
                raise ValueError('which role? --set-role %s --role %s' % (name, '|'.join(ROLES_ALL)))
            if (flag in ('del_user', 'disable_user') or (flag == 'set_role' and args.role != 'fulladmin')) \
                    and acc.get('role') == 'fulladmin' and not store.fulladmins_left(but=name):
                raise ValueError('that is the last full administrator who can sign in')
            if flag == 'set_role':
                store.set_account(name, role=args.role)
            elif flag == 'del_user':
                cli_sure(args, 'the account %s is removed' % acc['name'])
                store.drop_account(name)
            else:
                store.set_account(name, disabled=1 if flag == 'disable_user' else 0)
            if flag in ('set_role', 'disable_user'):
                # Signed out, as on the pages (1.0.187): its role decided again
                # at its next sign-in; one switched off not left signed in.
                store.db.run('DELETE FROM sessions WHERE kind = ? AND LOWER(name) = ?',
                             ('admin', name.lower()))
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        store.add_event('accounts', '%s: %s on the command line' % (name, flag.replace('_', ' ')),
                        who=who)
        # what was done, said (it said only "done"), and JSON with --json (hunt w2)
        return acct_said(args, pal, {
            'set_role': 'the role of %s is %s now' % (acc['name'], args.role),
            'del_user': 'the account %s is removed' % acc['name'],
            'disable_user': '%s can no longer sign in' % acc['name'],
            'enable_user': '%s may sign in again' % acc['name']}[flag], name=acc['name'])

    if args.backup:
        got = make_backup(store, 'on the command line')
        if args.json:                   # --json kept (1.0.207)
            out({'file': str(got)})
            return 0
        print(pal.ok_line('%s, and the key beside it' % got))
        return 0

    # The database with its key the pages download (.with-key.tar, 1.0.96): opened here too -
    # the console offered it, and the command line said it was no copy made by acme
    bundle_key = None
    for attr in ('restore', 'backup_info'):
        f = getattr(args, attr, None)
        if not f or not Path(f).is_file() or not dbkey_is_bundle(f):
            continue
        pw = os.environ.get('ACME_KEY_PASSPHRASE', '')
        if getattr(args, 'passphrase_file', None):
            try:
                pw = Path(args.passphrase_file).read_text().split('\n')[0]
            except OSError as e:
                raise SystemExit('acme: %s' % e)
        if not pw and attr == 'restore' and args.yes and sys.stdin.isatty():
            pw = getpass.getpass('the passphrase of the key in the file (empty: the key that is '
                                 'here now is kept): ')
        work = tempfile.mkdtemp(prefix='acme-bundle-', dir=str(STATE_DIR))
        atexit.register(shutil.rmtree, work, True)
        try:
            inner, keyf, _head = dbkey_open(f, work, pw or None)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        setattr(args, attr, str(inner))
        bundle_key = keyf

    if args.backup_info or (args.restore and not args.yes):
        # What a copy holds and where it was made (1.0.63), before anything
        # is put back.
        f = args.backup_info or args.restore
        if not Path(f).is_file():
            raise SystemExit('acme: there is no file %s' % f)
        said, why = db_file_peek(f, store.db.engine, need_admin=False)
        if said is None:
            raise SystemExit('acme: %s' % why)
        if args.json:
            out(said)
        else:
            m = said.get('machine') or {}
            use = m.get('in_use') or {}
            print(pal.head('%s - %s' % (f, DUMP_WORDS.get(said['kind'], said['kind']))))
            if said.get('version'):
                print('  made by acme %s%s' % (said['version'], ', ' + stamp(said['made'])
                                              if said.get('made') else ''))
            for k, v in sorted((said.get('counts') or {}).items()):
                print('  %-12s %s' % (k, v))
            if m:
                print('  made on      %s (%s)' % (m.get('node') or '?', m.get('host') or '?'))
                print('  database     %s %s' % (use.get('db_engine') or '?', '' if use.get(
                    'db_engine') == 'sqlite' else '%s:%s/%s' % (use.get('db_host'), use.get(
                        'db_port'), use.get('db_name'))))
                if use.get('ha_mode'):
                    print('  cluster      %s, slot %s, the other node %s' % (
                        use['ha_mode'], use.get('ha_slot'), use.get('ha_peer')))
                print('  its %s (only to read - it is never put back):' % m.get('config_file'))
                for line in json.dumps(m.get('config') or {}, indent=1).split('\n'):
                    print('    ' + line)
            elif said['kind'] == 'copy':
                print(pal.dim('  (made before 1.0.63: where it was made is not in it)'))
        if args.restore:
            raise SystemExit('this replaces everything in %s with the copy; again with --yes'
                             % store.db.where())
        return 0

    if args.rbackup_status:
        v = rb_page(store)
        if args.json:
            out(v)
            return 0
        print('backups to the destinations: %s%s; %s' % (
            'on a schedule, next %s' % v['next'] if CONFIG.get('rbackup') else 'by hand only',
            '', 'locked with the password' if v['locked'] else 'NOT LOCKED (no password set)'))
        for t in v['targets']:
            last = t.get('last') or {}
            print('  %-24s %-6s %-3s %s' % (t['name'][:24], t['kind'], 'on' if t.get('enabled')
                                             else 'off', ('last %s: %s' % (
                datetime.fromtimestamp(last['at']).strftime('%Y-%m-%d %H:%M'),
                'sent' if last.get('ok') else last.get('error'))) if last else 'never sent'))
        for r in v['runs'][:10]:
            print('  %s  %-10s %-9s %s' % (datetime.fromtimestamp(r['at']).strftime(
                '%Y-%m-%d %H:%M'), r.get('node'), human_bytes(r.get('bytes') or 0),
                '; '.join('%s %s' % (x['name'], 'ok' if x['ok'] else 'FAILED: %s' % x.get('error'))
                          for x in r.get('targets') or []) or r.get('error') or ''))
        return 0

    if args.rbackup_now:
        try:
            run = rb_run(store, 'command line')
        except (RbError, ValueError) as e:
            raise SystemExit('acme: %s' % e)
        if run.get('error'):
            raise SystemExit('acme: %s' % run['error'])
        if args.json:                       # JSON alone (1.0.48): it printed text with --json
            out(run)
            return 0 if run['ok'] else 2
        print(pal.ok_line('%s (%s, %s)' % (run.get('file'), human_bytes(run.get('bytes') or 0),
                                           'locked' if run.get('encrypted') else 'NOT locked')))
        for x in run['targets']:
            print((pal.ok_line if x['ok'] else pal.bad_line)('%s: %s' % (
                x['name'], 'sent' + (' - taken away: %s' % ', '.join(x['taken_away'])
                                     if x.get('taken_away') else '') if x['ok'] else x.get('error'))))
        return 0 if run['ok'] else 2

    if args.restore_bundle:
        path = args.restore_bundle
        if not Path(path).is_file():
            raise SystemExit('acme: there is no file %s' % path)
        password = os.environ.get('ACME_BACKUP_PASSWORD', '')
        if args.passphrase_file:
            try:
                password = Path(args.passphrase_file).read_text().split('\n')[0]
            except OSError as e:
                raise SystemExit('acme: %s' % e)
        with open(path, 'rb') as f:
            locked = f.read(8).startswith(b'Salted__')
        if locked and not password:
            password = rb_password()
            if not password:
                if not sys.stdin.isatty():
                    raise SystemExit('acme: the backup is locked: --passphrase-file FILE, or '
                                     'ACME_BACKUP_PASSWORD')
                password = getpass.getpass('the password of the backups: ')
        if not args.yes:
            work = tempfile.mkdtemp(prefix='acme-peek-', dir=str(STATE_DIR))
            try:
                _top, m = rb_open(path, password, work)
            except RbError as e:
                raise SystemExit('acme: %s' % e)
            finally:
                shutil.rmtree(work, ignore_errors=True)
            print('%s - every file checked against its checksum' % os.path.basename(path))
            for k, words in (('made_words', 'made'), ('site', 'installation'), ('node', 'node'),
                             ('host', 'machine'), ('acme', 'acme'), ('engine_words', 'database'),
                             ('ha_mode', 'cluster')):
                print('  %-13s %s' % (words, m.get(k) if m.get(k) not in (None, '') else '-'))
            if m.get('counts'):
                print('  %-13s %s' % ('rows', ', '.join('%s %s' % (t, n) for t, n in
                                                       sorted(m['counts'].items()) if n)))
            print('it would replace everything in %s, put its key of the secrets in place%s; '
                  'again with --yes' % (store.db.where(), '' if args.keep_node_name else
                                        ' and make this machine node %s' % m.get('node')))
            return 0
        try:
            got = rb_restore(store, path, password, 'command line',
                             keep_node_name=args.keep_node_name, need_admin=False)
        except (RbError, ValueError, OSError) as e:
            raise SystemExit('acme: %s' % e)
        m = got['manifest']
        print(pal.ok_line('put back: %s, made %s on %s (acme %s); what this machine had is kept '
                          'as %s' % (os.path.basename(path), m.get('made_words'), m.get('node'),
                                     m.get('acme'), got.get('safety'))))
        for x in got['said']:
            print(pal.ok_line(x))
        print('now:  systemctl restart acme')
        if m.get('ha_mode') in ('replicated', 'shared'):
            print('it came from a cluster: this machine is one server now with everything in it.')
            print('make it two again (RESTORE.md, section 4):')
            if m.get('ha_mode') == 'replicated':
                print('  1. move it to PostgreSQL:  Settings -> The database -> Move to another '
                      'database (PostgreSQL 16+)')
            print('  2. here:        acme --ha-setup --ha-peer %s --node-name %s'
                  % (m.get('ha_peer') or 'ADDRESS-OF-THE-SECOND', m.get('node') or node_name()))
            print('  3. on the second, a clean install:  ./install.sh --with-db postgres --yes  '
                  'and  acme --ha-join FILE  (the file step 2 makes)')
            print('     the VIP address, the firewall, the certificates of the pages and the '
                  'encrypted link come back by themselves from the database')
        return 0

    if args.restore:
        # The same restore as the pages (1.0.44): every kind of copy, a copy
        # of what is replaced made first, the key beside it or in it.
        if not Path(args.restore).is_file():
            raise SystemExit('acme: there is no file %s' % args.restore)
        try:
            got = db_file_restore(store, args.restore, 'command line',
                                  key_file=bundle_key or _key_beside(args.restore),
                                  need_admin=False)
        except (ValueError, OSError) as e:
            raise SystemExit('acme: %s' % e)
        # the node, the guard, the settings of config.json - as a backup put back (1.0.80)
        try:
            got['said'] = restore_copy_machine(store, args.restore, 'command line',
                                               keep_node_name=args.keep_node_name)
        except Exception as e:                          # noqa: BLE001
            got['said'] = ['the machine of the copy could not be followed: %s' % e]
        if args.json:                       # JSON alone (1.0.48)
            out(dict(got, admins=int(store.db.value(
                "SELECT COUNT(*) FROM accounts WHERE role = 'fulladmin' AND "
                "COALESCE(disabled, 0) = 0") or 0)))
            return 0
        print(pal.ok_line('put back (%s); what it replaced is kept as %s; %s'
                          % (DUMP_WORDS.get(got['kind'], got['kind']), got['safety'], got['key'])))
        for x in got.get('said') or []:
            print('  ' + x)
        if not store.db.value("SELECT COUNT(*) FROM accounts WHERE role = 'fulladmin' AND "
                              "COALESCE(disabled, 0) = 0"):
            print(pal.bad_line('nobody can sign in to the pages as a full administrator now: '
                               'acme --add-user NAME --role fulladmin'))
        return 0

    if args.tidy:
        got = store.tidy()
        if args.json:                               # 1.0.79: it was a Python dict printed
            out(got if isinstance(got, dict) else {'tidied': got})
            return 0
        print(pal.ok_line('tidied: %s' % (', '.join('%s %s' % kv for kv in sorted(
            got.items())) if isinstance(got, dict) else got)))
        return 0

    # ---- what the pages do, here too (1.0.187) -------------------------------------------
    if args.acme:
        v = acme_view(store)
        if args.json:
            out(v)
            return 0
        print(pal.head('certificates by ACME: %s - %s, %s' % (
            'on' if v['on'] else 'off (acme --set acme=1)', v['directory'] or '-', v['challenge'])))
        rows = []
        for t in v['targets']:
            st_ = t.get('state') or {}
            left = (float(t['not_after']) - time.time()) / 86400 if t.get('not_after') else None
            rows.append((t['target'], t.get('name') or '(no name)', '%.0f days' % left if left is not None
                         else '-', 'ACME' if t.get('care') else 'by hand', (
                             ('ok ' if st_.get('ok') else 'failed ') + stamp(st_.get('at')) +
                             ('' if st_.get('ok') else ': %s' % (st_.get('said') or st_.get('error') or '')))
                         if st_.get('at') else 'never ordered'))
        print(table(rows, ['for', 'name', 'left', 'looked after', 'last order'], [10, 30, 9, 12, 60]))
        if v.get('account', {}).get('kid'):
            print('  account: %s, made %s' % (v['account'].get('email') or '(no mail)', stamp(v['account'].get('at'))))
        return 0

    if args.acme_order:
        if not CONFIG.get('acme'):
            raise SystemExit('acme: certificates by ACME are off - acme --set acme=1 (and acme_* ) first')
        if args.acme_order == 'all':
            which = acme_targets(store)
            if not which:
                raise SystemExit('acme: this node looks after no certificate by ACME (acme --acme)')
        else:
            t = args.acme_order
            if t not in tls_targets(store) or (t == 'vip' and not vip_conf(store).get('address')):
                raise SystemExit('acme: there is no such certificate: %s' % ', '.join(tls_targets(store)))
            name = acme_name_of(store, t)
            if not name:
                raise SystemExit('acme: the name of this certificate is not known - give it on the pages '
                                 '(Its name...) or acme --set acme_node_name=NAME --node %s' % t)
            # Ordered by hand, ACME looks after it from now on - as on the pages.
            acme_care_set(store, t, True, who, 'ordered by hand')
            which = [(t, name)]
        bad = 0
        for t, name in which:
            print(pal.head('%s: %s' % (t, name)))
            try:
                acme_order(store, t, name, who, lambda w: print('  ' + str(w)))
                print(pal.ok_line('the certificate of %s is made; the nodes put it in within a few '
                                  'seconds' % name))
            except (AcmeError, ValueError, OSError) as e:
                bad += 1
                print(pal.bad_line(str(e)))
        return 1 if bad else 0

    if args.updates:
        if args.updates == 'status':
            v = osup_view(store)
            if args.json:
                out(v)
                return 0
            plan = v.get('plan') or {}
            print(pal.head('updates of the operating system: %s' % (
                '%s, %s, by %s, %s' % (plan.get('state'), ', '.join(plan.get('order') or []),
                                        plan.get('by') or '-', stamp(plan.get('at')))
                if plan else 'none going on')))
            rows = []
            for n in v['nodes']:
                chk, row = n.get('check') or {}, n.get('row') or {}
                rows.append((n['name'] + (' (this)' if n['me'] else ''), 'up' if n['alive'] else 'not heard',
                             '%s, %s' % (chk.get('state') or '-', ('%s waiting' % chk['count']) if
                                         chk.get('count') is not None else '') if chk else 'not looked',
                             row.get('state') or '-', 'needed' if n.get('reboot') else '-'))
            print(table(rows, ['node', 'state', 'last look', 'this update', 'restart'], [22, 10, 26, 14, 8]))
            return 0
        nodes = [x.strip() for x in (args.node or '').split(',') if x.strip()] or None
        try:
            if args.updates == 'check':
                got = osup_check_ask(store, nodes or host_nodes(store), who)
                cli_ok(args, pal, 'looking for updates on %s - acme --updates status in a minute'
                       % ', '.join(got))
            elif args.updates == 'start':
                cli_sure(args, 'the updates are put in on %s, one node at a time%s' % (
                    ', '.join(nodes or host_nodes(store)), {'auto': ', each restarted by itself '
                                                            'where an update needs it',
                                                            'never': ', none restarted'}.get(args.reboot, '')))
                plan = osup_start(store, nodes, args.reboot, who)
                cli_ok(args, pal, 'the update starts: %s, one at a time - acme --updates status'
                       % ', '.join(plan['order']))
            else:
                osup_cancel(store, who)
                cli_ok(args, pal, ('stopped - a node being updated finishes'))
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        return 0

    if args.restart_nodes:
        alln = host_nodes(store)
        nodes = alln if args.restart_nodes == 'all' else \
            [x.strip() for x in args.restart_nodes.split(',') if x.strip()]
        wrong = [n for n in nodes if n not in alln]
        if wrong:
            raise SystemExit('acme: there is no node %s (%s)' % (', '.join(wrong), ', '.join(alln)))
        cli_sure(args, 'the machines %s are restarted now, one at a time' % ', '.join(nodes))
        try:
            plan = power_ask(store, 'reboot', nodes, 'rolling' if len(nodes) > 1 else 'one', who)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        cli_ok(args, pal, ('asked (%s) - acme --restarts says how it goes' % plan.get('id')))
        return 0

    if args.power_off_nodes:
        alln = host_nodes(store)
        nodes = alln if args.power_off_nodes == 'all' else \
            [x.strip() for x in args.power_off_nodes.split(',') if x.strip()]
        wrong = [n for n in nodes if n not in alln]
        if wrong:
            raise SystemExit('acme: there is no node %s (%s)' % (', '.join(wrong), ', '.join(alln)))
        rest = [n for n in alln if n not in nodes]
        cli_sure(args, 'the machines %s are switched off now and stay off until somebody '
                 'switches them on at the machines%s' % (', '.join(nodes), (
                     ' - %s goes on' % ', '.join(rest)) if rest else
                     ' - nothing answers (the pages, the renewals) until then'))
        try:
            plan = power_ask(store, 'poweroff', nodes, 'one' if len(nodes) == 1 else 'together', who)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        cli_ok(args, pal, ('asked (%s) - acme --restarts says how it goes' % plan.get('id')))
        return 0

    if args.restarts:
        v = power_view(store)
        if args.json:
            out(v)
            return 0
        plan = v.get('plan') or {}
        print(pal.head('restarts: %s' % ('%s %s, %s, by %s, %s' % (
            plan.get('how'), ', '.join(plan.get('targets') or []), plan.get('order'),
            plan.get('by') or '-', stamp(plan.get('at'))) if plan else 'none of late')))
        print(table([(n['name'] + (' (this)' if n['me'] else ''), 'up' if n['alive'] else 'not heard',
                      stamp(n.get('booted')) if n.get('booted') else '-',
                      stamp(n.get('started')) if n.get('started') else '-', (n.get('row') or {}).get('state') or '-',
                      (n.get('row') or {}).get('said') or '') for n in v['nodes']],
                    ['node', 'state', 'machine up since', 'acme started', 'restart', 'said'],
                    [22, 10, 20, 20, 12, 60]))
        return 0

    if args.mail_test:
        to = args.mail_test.strip()
        if not re.match(r'^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+\Z', to):
            raise SystemExit('acme: a mail address to send it to')
        try:
            steps = mail_send(store, test_mail(to, code_lang()), [to])
        except MailError as e:
            store.add_event('mail', 'a test mail to %s failed: %s' % (to, e), 'warn', who=who)
            for st_ in getattr(e, 'steps', None) or []:
                print('  ' + (st_ if isinstance(st_, str) else json.dumps(st_, ensure_ascii=False)))
            print(pal.bad_line('not sent: %s' % e))
            return 1
        store.add_event('mail', '%s sent a test mail to %s' % (who, to), who=who)
        if args.json:                       # the steps in the JSON, not before it (1.0.88)
            print(json.dumps({'ok': True, 'message': 'sent to %s' % to, 'steps': [
                st_ if isinstance(st_, str) else st_ for st_ in (steps or [])]},
                ensure_ascii=False, default=str))
            return 0
        for st_ in steps or []:
            print('  ' + (st_ if isinstance(st_, str) else json.dumps(st_, ensure_ascii=False)))
        cli_ok(args, pal, ('sent to %s' % to))
        return 0

    if args.sms_test:
        try:
            to = phone_checked(args.sms_test)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        try:
            said = sms_send(to, code_message('sms', to, code_new(), 'verify'))
        except SmsError as e:
            store.add_event('settings', 'a test SMS to %s failed: %s' % (to, e), 'warn', who=who)
            print(pal.bad_line('not sent: %s' % e))
            return 1
        store.add_event('settings', '%s sent a test SMS to %s' % (who, to), who=who)
        cli_ok(args, pal, ('sent to %s%s' % (to, (': %s' % said) if said else '')))
        return 0

    if args.ssh_tokens:
        rows = sshotp_all(store)
        if args.json:
            out(rows)
            return 0
        print(table([(r['name'], {'app': 'the app'}.get(r['kind'], r['kind']) +
                      ((' to %s' % r['dest']) if r.get('dest') else ''), stamp(r.get('at')),
                      ('%s on %s' % (stamp(r['used_at']), r.get('used_on') or '?')) if r.get('used_at') else 'never',
                      r.get('note') or '') for r in rows],
                    ['account', 'codes from', 'made', 'last used', 'note'], [16, 30, 17, 28, 30]))
        return 0

    if args.ssh_token_add:
        had = sshotp_get(store, args.ssh_token_add)
        if had:
            cli_sure(args, 'the SSH token of %s in use is replaced, and stops working now'
                     % sshotp_name(args.ssh_token_add))
        else:
            known = sshotp_accounts(store)
            if known is not None and args.ssh_token_add.strip() not in known:
                raise SystemExit('acme: %s is not an account of the nodes (root, or a user who may '
                                 'sign in there)' % args.ssh_token_add[:40])
        try:
            got = sshotp_make(store, args.ssh_token_add, who, args.note or '', replace=bool(had),
                              kind=args.by or 'app', dest=args.to or '')
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        if args.json:                               # 1.0.80: text with --json
            print(json.dumps({k: got.get(k) for k in ('name', 'kind', 'dest', 'uri', 'secret')
                              if got.get(k) is not None}))
            return 0
        if got['kind'] != 'app':
            print(pal.ok_line('the SSH token of %s is made - its codes go to %s' % (got['name'], got['dest'])))
            return 0
        print(pal.head('the SSH token of %s - scan it now, it is not shown again' % got['name']))
        if not args.no_qr:
            print(QrCode(got['uri']).terminal(invert=args.invert))
        print('  key:      %s' % got['secret'])
        return 0

    if args.ssh_token_del:
        try:                                        # said before it is asked (1.0.79)
            if not sshotp_get(store, sshotp_name(args.ssh_token_del)):
                raise SystemExit('acme: %s has no SSH token' % args.ssh_token_del)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        cli_sure(args, 'the SSH token of %s is taken away' % args.ssh_token_del)
        try:
            sshotp_remove(store, args.ssh_token_del, who)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        print(pal.ok_line('removed'))
        return 0

    if args.lockouts or args.lockouts_clear:
        now = time.time()
        per = []
        for n in [node_name()] + [x['name'] for x in ha_nodes(store) if x['name'] != node_name()]:
            try:
                got = json.loads(store.get_meta('lockouts:' + n) or '{}')
            except ValueError:
                got = {}
            rows = [dict(r, node=n) for r in (got.get('rows') or []) if float(r.get('forgets') or 0) > now]
            for r in rows:
                if r.get('locked') and float(r.get('until') or 0) <= now:
                    r['locked'] = False
            per.append((n, got.get('at'), rows))
        shared = [dict(r, node='*') for r in lockouts_shared(store)]
        if args.lockouts_clear:
            asked = args.lockouts_clear
            if asked != 'all' and ':' not in asked:
                raise SystemExit('acme: --lockouts-clear all, or KIND:WHO as acme --lockouts shows them')
            kind, _, whom = asked.partition(':')
            n_done = 0
            for r in shared:
                if asked == 'all' or (r['kind'] == kind and r['who'].lower() == whom.lower()):
                    n_done += lockouts_shared_clear(store, r['kind'], r['who'], who) or 0
            # Each daemon clears its own within a few seconds (as the other node's pages ask).
            ask = {'all': 1, 'by': who} if asked == 'all' else {'key': [kind, whom], 'by': who}
            told = []
            for n, _at, rows in per:
                # As the shared ones, whatever the case (1.0.205); the node told
                # the name as it counts it.
                hit = [r for r in rows if r['kind'] == kind and r['who'].lower() == whom.lower()]
                if asked != 'all' and hit:
                    ask = {'key': [kind, hit[0]['who']], 'by': who}
                if asked == 'all' or hit:
                    try:
                        pending = json.loads(store.get_meta('lockouts:ask:' + n) or '[]')
                    except ValueError:
                        pending = []
                    store.set_meta('lockouts:ask:' + n, json.dumps(
                        (pending if isinstance(pending, list) else [])[-50:] + [ask]))
                    told.append(n)
            if not n_done and not told:
                raise SystemExit('acme: that is not counted any more')
            print(pal.ok_line('cleared%s' % ((' - %s within a few seconds' % ', '.join(told)) if told else '')))
            return 0
        allrows = shared + [r for _n, _a, rows in per for r in rows]
        if args.json:
            out(allrows)
            return 0
        print(table([(r['node'], '%s:%s' % (r['kind'], r['who']), r.get('what') or '',
                      '%d of %d' % (r.get('fails') or 0, r.get('limit') or 0),
                      ('locked until %s' % stamp(r['until'])) if r.get('locked') and r.get('until') else
                      ('locked' if r.get('locked') else 'counting')) for r in allrows],
                    ['node', 'kind:who', 'what', 'counted', 'state'], [10, 40, 30, 9, 30]))
        stale = [n for n, at, _r in per if not at or now - float(at) > 120]
        if stale:
            print(pal.dim('  not heard from of late: %s (its list may be old)' % ', '.join(stale)))
        return 0

    # ---- 1.0.188: the rest of what the pages do ----------------------------------------
    def api(method, path, body=None, qs=None):
        return cli_api(Daemon(store, serve=False), who, method, path, body, qs)

    def asked(kind, got, secs=90):
        if args.json:
            answers = cli_ask_wait(store, kind, got, secs)
            out(answers)
            # The same exit as the words (1.0.45): 0 with any node failed broke scripts.
            return 1 if any(not g or not g.get('ok', not g.get('error'))
                            for g in (answers or {}).values()) else 0
        print(pal.dim('  asked of %s - each answers within seconds' % ', '.join(got['nodes'])))
        return cli_ask_said(pal, cli_ask_wait(store, kind, got, secs))

    def shown(got):
        if args.json:
            out(got)
        else:
            if isinstance(got, dict) and got.get('message'):
                print(pal.ok_line(got['message']))
                got = {k: v for k, v in got.items() if k != 'message'}
            cli_show(got, pal)
        return 0

    if args.split or args.split_try or args.split_mode or args.split_prefer is not None or \
            args.split_after is not None or args.split_arbiter or any(
                getattr(args, 'split_' + k) for k in ('renew', 'halve', 'freeze', 'report')):
        return cli_split(args, pal, store, api, out)
    only = args.node or ''
    if args.siem_test:
        return asked('siem', api('POST', '/api/siem', {'action': 'test', 'node': only}))
    if args.proxy_test is not None:
        return asked('proxy', api('POST', '/api/proxy', {'action': 'try', 'url': args.proxy_test}), 60)
    if args.snmp_test or args.snmp_trap:
        return asked('snmp', api('POST', '/api/snmp', {'action': 'trap' if args.snmp_trap else 'test',
                                                      'node': only}))
    if args.alerts:
        if args.alerts == 'forget':
            cli_sure(args, 'what the alerts sent is forgotten - what is wrong now is mailed again')
        got = api('GET', '/api/alerts') if args.alerts == 'show' else \
            api('POST', '/api/alerts', {'action': args.alerts})
        if args.json:
            out(got)
            return 0
        if got.get('message'):
            print(pal.ok_line(got['message']))
        probs = got.get('problems') or []
        if probs:
            print(table([((p.get('level') or ''), p.get('key') or '', p.get('node') or '',
                          p.get('title') or '', stamp(p['since']) if p.get('since') else '',
                          'mailed' if p.get('sent') else '') for p in probs],
                        ['level', 'key', 'node', 'what', 'since', ''], [5, 28, 10, 50, 19, 6]))
        else:
            print(pal.ok_line('nothing is wrong now'))
        print(pal.dim('  %s · %s' % ('this node sends the alerts' if got.get('lead') else
                                      'the other node sends the alerts',
                                      ('to ' + ', '.join(got['to'])) if got.get('to') else
                                      'no address to send them to')))
        return 0
    if args.metrics_preview:
        got = api('POST', '/api/metrics', {'action': 'preview'})
        if args.json:
            out(got)
        else:
            sys.stdout.write(str(got.get('text') or ''))
        return 0
    ca_pem = Path(args.ca).read_text() if args.ca else ''
    if args.db_tls:
        return shown(api('GET', '/api/dbtls'))
    if args.db_tls_probe:
        return asked('dbtls_probe', api('POST', '/api/dbtls', {
            'action': 'probe', 'mode': args.db_tls_probe, 'ca_source': args.db_tls_ca,
            'ca_pem': ca_pem, 'node': only}), 120)
    if args.db_tls_apply:
        mode = args.db_tls_mode if args.db_tls_mode is not None else 'verify-full'
        cli_sure(args, 'encryption to the database server, on %s: %s' % (only or 'every node', {
            'server': 'acme\'s certificates put into the PostgreSQLs (each reloaded)',
            'connect': 'each node\'s connection to its database made again with %s' % (mode or 'no TLS'),
            'server_off': 'acme\'s certificates taken out of the PostgreSQLs'}[args.db_tls_apply]))
        return asked('dbtls_apply', api('POST', '/api/dbtls', {
            'action': 'apply', 'phase': args.db_tls_apply, 'mode': mode, 'ca_source': args.db_tls_ca,
            'ca_pem': ca_pem, 'node': only}), 300)

    def host_port(v):
        host, _, port = str(v).rpartition(':') if re.match(r'^[^:]+:\d+$', str(v)) else (v, '', '')
        return {'host': host, 'port': int(port) if port else 6514}

    isemon_src = args.db_tls_ca if args.db_tls_ca in ('acme', 'system', 'given') else 'acme'
    if args.isemon_tls:
        got = api('GET', '/api/isemon')
        return shown(got.get('tls') or {})
    if args.isemon_tls_probe:
        return asked('isemon_tls', api('POST', '/api/isemon', dict(
            host_port(args.isemon_tls_probe), action='tls_probe', ca_source=isemon_src,
            ca_pem=ca_pem, verify=not args.no_verify, mtls=args.mtls)), 60)
    if args.isemon_tls_apply:
        cli_sure(args, 'every node sends to isemon at %s over TLS from now on' % args.isemon_tls_apply)
        return shown(api('POST', '/api/isemon', dict(
            host_port(args.isemon_tls_apply), action='tls_apply', ca_source=isemon_src,
            ca_pem=ca_pem, verify=not args.no_verify, mtls=args.mtls)))
    if args.isemon_tls_off is not None:
        cli_sure(args, 'isemon is sent to over plain TCP (514) again - not encrypted')
        return shown(api('POST', '/api/isemon', {'action': 'tls_off', 'host': args.isemon_tls_off}))
    if args.isemon_tls_bundle:
        phrase = os.environ.get('ACME_PASSPHRASE') or ask_password(
            'a passphrase to lock the zip with (12 characters or more)', twice=True, env=None)
        got = api('POST', '/api/isemon', {'action': 'tls_bundle', 'port': 6514, 'mtls': args.mtls,
                                          'names': args.names or '', 'passphrase': phrase})
        fd = os.open(args.isemon_tls_bundle, os.O_WRONLY | os.O_CREAT | os.O_TRUNC |
                     getattr(os, 'O_NOFOLLOW', 0), 0o600)
        os.fchmod(fd, 0o600)            # the mode on a file that was there too (1.0.52)
        with os.fdopen(fd, 'wb') as f:
            f.write(base64.b64decode(got['file']))
        print(pal.ok_line('%s: isemon\'s certificate and key, locked with the passphrase given'
                          % args.isemon_tls_bundle))
        return 0
    target = args.tls_for or node_name()
    if args.tls_csr:
        got = api('POST', '/api/web', {'action': 'tls_csr', 'target': target, 'cn': args.tls_csr,
                                       'names': args.names or '', 'org': args.org})
        if args.json:
            out(got)
            return 0
        print(pal.ok_line(got.get('message') or 'made'))
        print(got.get('csr') or '')
        return 0
    if args.tls_selfsigned:
        cli_sure(args, 'a certificate of its own, made here, for %s - in place of the one it has' % target)
        return shown(api('POST', '/api/web', {'action': 'tls_selfsigned', 'target': target,
                                              'cn': args.tls_selfsigned, 'names': args.names or '',
                                              'days': 825 if args.days is None else args.days,
                                              'org': args.org}))
    if args.tls_chain or args.tls_chain_add:
        body = {'action': 'tls_chain', 'target': target}
        if args.tls_chain_add:
            raw = Path(args.tls_chain_add).read_bytes()[:262145]
            if b'-----BEGIN' in raw:
                text = raw.decode('utf-8', 'replace')
            else:
                text = '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' % \
                    base64.encodebytes(raw).decode('ascii').strip()
            body = {'action': 'tls_chain_add', 'target': target, 'text': text}
        got = api('POST', '/api/web', body)
        if args.json:
            out(got)
        else:
            print((pal.ok_line if got.get('complete') else pal.warn_line)(got.get('message') or ''))
        return 0 if got.get('complete') else 4
    if args.tls_export:
        kind, path = args.tls_export
        if kind not in TLS_EXPORT_KINDS:
            raise SystemExit('acme: --tls-export %s FILE' % '|'.join(TLS_EXPORT_KINDS))
        body = {'action': 'tls_export', 'target': target, 'kind': kind, 'legacy': args.legacy}
        if TLS_EXPORT_KINDS[kind][2]:
            body['passphrase'] = os.environ.get('ACME_PASSPHRASE') or ask_password(
                'a password for the file (10 characters or more)', twice=True, env=None)
        got = api('POST', '/api/web', body)
        mode = 0o600 if TLS_EXPORT_KINDS[kind][2] else 0o644
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC |
                     (0 if str(path).startswith('/dev/') else getattr(os, 'O_NOFOLLOW', 0)), mode)
        import stat as _st
        if _st.S_ISREG(os.fstat(fd).st_mode):
            os.fchmod(fd, mode)         # the mode on a file that was there too (1.0.52)
        with os.fdopen(fd, 'wb') as f:
            f.write(base64.b64decode(got['file']))
        print(pal.ok_line('%s: %s' % (path, TLS_EXPORT_KINDS[kind][0])))
        return 0
    if args.tls_forget:
        cli_sure(args, 'acme no longer looks after the TLS of %s; nginx keeps the files it has' % target)
        return shown(api('POST', '/api/web', {'action': 'tls_forget', 'target': target}))
    if args.ntp:
        return shown(api('GET', '/api/ntp'))
    if args.ntp_sync:
        return shown(api('POST', '/api/ntp', {'action': 'sync', 'node': only or node_name()}))
    if args.net:
        return shown(api('GET', '/api/net'))
    if args.guard_status:
        return cli_guard_status(args, pal)
    if args.hisec:
        got = api('GET', '/api/hisec')
        if args.json:
            out(got)
            return 0
        print(pal.head('high security: %s' % ('on' if got.get('on') else 'off (acme --set high_security=1)')))
        for part, words in (('block', 'not kept'), ('waived', 'exceptions'), ('warn', 'to look at')):
            rows = got.get(part) or []
            if rows:
                print(pal.head('  %s (%d)' % (words, len(rows))))
                print(table([(r.get('rule'), r.get('title') or r.get('what'), r.get('fix') or '')
                             for r in rows], ['rule', 'what', 'put right by'], [18, 70, 40]))
        if not any(got.get(p) for p in ('block', 'waived', 'warn')):
            print(pal.ok_line('every rule kept'))
        return 0
    if args.hisec_waive:
        rule, on = args.hisec_waive
        if on not in ('on', 'off'):
            raise SystemExit('acme: --hisec-waive RULE on|off')
        return shown(api('POST', '/api/hisec', {'action': 'waive', 'rule': rule, 'on': on == 'on'}))
    if args.api:
        method = args.api[0].upper()
        if method not in ('GET', 'POST') or len(args.api) < 2:
            raise SystemExit('acme: --api GET|POST /api/... [BODY]')
        path, _, query = args.api[1].partition('?')
        body = None
        if len(args.api) > 2:
            raw = sys.stdin.read() if args.api[2] == '-' else args.api[2]
            try:
                body = json.loads(raw)
            except ValueError:
                raise SystemExit('acme: the body is JSON: {"action": "..."}')
            if not isinstance(body, dict):
                raise SystemExit('acme: the body is a JSON object')
            def keys(o):
                if isinstance(o, dict):
                    for k, v in o.items():
                        yield str(k)
                        yield from keys(v)
                elif isinstance(o, list):
                    for v in o:
                        yield from keys(v)
            # A setting known not to be one is not taken for a secret (1.0.207):
            # acme_key, acme_account_key were refused.
            # ...and every field a module or a directory keeps sealed (1.0.79): bind_pw,
            # eab_hmac, service_account, sas, pat... went through by their names
            try:
                from acmelib.certs.store import registry as _registry
                sealed = {f['key'] for fam in _registry().all().values()
                          for c in fam.values() for f in (
                    list(getattr(c, 'fields', None) or []) +
                    list(getattr(c, 'deploy_fields', None) or []))
                    if isinstance(f, dict) and (f.get('type') == 'secret' or f.get('secret'))}
            except Exception:                           # noqa: BLE001
                sealed = set()
            sealed |= {'bind_pw', 'given_hmac', 'pair_code', 'hmac', 'enroll_code'}
            # a private key in any field (1.0.80): pem, data_b64 of a PEM with its key...
            def values(o):
                if isinstance(o, dict):
                    for v in o.values():
                        yield from values(v)
                elif isinstance(o, list):
                    for v in o:
                        yield from values(v)
                elif isinstance(o, str):
                    yield o
            for v in values(body):
                txt = v
                if 'PRIVATE KEY' not in txt and len(txt) > 40 and re.match(r'^[A-Za-z0-9+/=\s]+$', txt):
                    try:
                        txt = base64.b64decode(re.sub(r'\s', '', txt) + '==', validate=False) \
                            .decode('latin-1')
                    except (ValueError, TypeError):
                        txt = ''
                if 'PRIVATE KEY' in txt and args.api[2] != '-':
                    raise SystemExit('acme: a private key is not taken written out on the command '
                                     'line: give the body through stdin (--api POST PATH -)')
            secretish = [k for k in keys(body) if k in SECRET_KEYS or k in sealed or (re.search(
                r'pass|secret|token|key|pin', k, re.I) and not (k in DEFAULTS and k not in
                                                                SECRET_KEYS))]
            if args.api[2] != '-' and secretish:
                raise SystemExit('acme: %s - a secret is not taken written out on the command '
                                 'line: give the body through stdin (--api POST PATH -)'
                                 % ', '.join(sorted(set(secretish))))
        qs = dict(x.split('=', 1) if '=' in x else (x, '') for x in query.split('&') if x)
        got = cli_api(Daemon(store, serve=False), who, method, path,
                      body if method == 'POST' else None, qs, printed=True)
        print(json.dumps(got, indent=1, ensure_ascii=False, default=str))
        return 0

    def daemon_here():
        try:
            os.kill(int((Path(STATE_DIR) / 'acme.lock').read_text().strip() or 0), 0)
            return True
        except (OSError, ValueError):
            return False

    if getattr(args, 'isemon_sync', None) is not None:
        # The first full sync (1.0.71, acmelib/certs/isemonsync.py), sent from here.
        if not CONFIG.get('isemon') or not CONFIG.get('isemon_targets'):
            raise SystemExit('sending to isemon is off: acme --set isemon=1 --set isemon_targets=HOST:514/tcp')
        if not 0 <= args.isemon_sync <= 3650:
            raise SystemExit('--isemon-sync: 0 to 3650 days')
        from acmelib.certs import isemonsync as _isy
        sh = Shipper()
        sh.configure()
        job = _isy.Sync(store, cli_who(), args.isemon_sync, sh)
        _isy.STATE.update(running=True, id=job.id)
        job.run()
        sh.flush(120)
        time.sleep(0.5)
        st = sh.state()
        print(pal.ok_line('full sync %s: %d line(s) - %d event(s), %d job(s) of history' % (
            job.id, job.lines, _isy.STATE.get('events') or 0, _isy.STATE.get('jobs') or 0))
              if _isy.STATE.get('phase') == 'done' else pal.bad_line('the full sync failed: %s' % _isy.STATE.get('error')))
        unsent = 0
        for t in st['targets']:
            if t in st['trouble']:
                print(pal.bad_line('%s: %s' % (t, st['trouble'][t])))
            elif not st['sent'].get(t, 0):
                # nothing said and nothing sent (1.0.77): it still waits for the receiver - a
                # receiver that never answers was "sent (0)" and a success
                unsent += 1
                print(pal.bad_line('%s: nothing sent yet - it does not answer (still waiting)' % t))
            else:
                print(pal.ok_line('%s: sent (%d)' % (t, st['sent'].get(t, 0))))
        return 1 if st['trouble'] or unsent or _isy.STATE.get('phase') != 'done' else 0
    if args.isemon_test and CONFIG.get('isemon') and daemon_here():
        # From every node, by each daemon's own sender (1.0.188), as the pages do.
        return asked('isemon', api('POST', '/api/isemon', {'action': 'test', 'node': only}), 60)
    if args.isemon_test:
        if not CONFIG.get('isemon_targets'):
            raise SystemExit('nothing to send to: acme --set isemon_targets=HOST:514')
        sh = Shipper()
        CONFIG['isemon'] = 1
        sh.configure()
        sh.put('acme', 'daemon', 'a test from acme %s on the command line - isemon reads nothing '
               'from this line' % __version__)
        sh.flush(8)
        time.sleep(0.2)
        st = sh.state()
        unsent = 0
        for t in st['targets']:
            if t in st['trouble']:
                print(pal.bad_line('%s: %s' % (t, st['trouble'][t])))
            elif not st['sent'].get(t, 0):
                # nothing said and nothing sent (1.0.77): it still waits for the receiver - a
                # receiver that never answers was "sent (0)" and a success
                unsent += 1
                print(pal.bad_line('%s: nothing sent yet - it does not answer (still waiting)' % t))
            else:
                print(pal.ok_line('%s: sent (%d)' % (t, st['sent'].get(t, 0))))
        return 1 if st['trouble'] or unsent else 0     # trouble said is a failure (1.0.205)

    # Something given that no branch took (1.0.79): an option that goes with another, given
    # alone - the whole help (700 lines) was printed with no word of why.
    parser = build_parser()
    given = ['--' + k.replace('_', '-') for k, v in sorted(vars(args).items())
             if k not in ('no_color', 'json', 'debug', 'config')
             and v != parser.get_default(k) and v != []]
    if given:
        sys.stderr.write('acme: %s asks for nothing alone - it goes with another option '
                         '(acme --help)\n' % ' '.join(given[:4]))
        return 2
    parser.print_help()
    return 2


_DAEMON_LOCK = None


def daemon_lock():
    """One daemon at a time. A second one - started by hand beside the
    service - would share nothing and answer half the requests."""
    global _DAEMON_LOCK
    import fcntl
    path = Path(STATE_DIR) / 'acme.lock'
    try:
        fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o644)
    except OSError:
        fd = os.open(str(path), os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        try:
            pid = os.read(os.open(str(path), os.O_RDONLY), 32).decode().strip()
        except OSError:
            pid = ''
        raise SystemExit('acme is running already%s - this one stops here.\n'
                         '  what it is doing:  acme --status\n'
                         '  the service:       systemctl status acme'
                         % (' (pid %s)' % pid if pid else ''))
    try:
        os.ftruncate(fd, 0)
        os.write(fd, str(os.getpid()).encode())
    except OSError:
        pass
    _DAEMON_LOCK = fd


def cli_dump_copy():
    """The daemon's copy of every table, written to stdout (1.0.150): made in
    this process, its work no longer took the daemon's own time - a copy of
    a big database is minutes of Python."""
    load_config(saved=None)
    try:
        db = open_db()
    except DbError as e:
        sys.stderr.write('acme: %s\n' % e)
        return 1
    try:
        dump_tables(db, sys.stdout.buffer, child=True)
        sys.stdout.buffer.flush()
    finally:
        db.close()
    return 0


def _early_hup(*_):
    try:
        run_dir_keep()          # systemctl reload while it starts (1.0.232)
    except Exception:           # noqa: BLE001
        pass
    HUP_ASKED.set()


def run_daemon():
    signal.signal(signal.SIGHUP, _early_hup)
    become_service_user()
    load_config()
    daemon_lock()
    log_open()
    try:
        db = open_db()
        store = Storage(db)
        DAEMON_DB[0] = db
    except Exception as e:
        log('the database %s could not be opened: %s' % (CONFIG.get('db_engine'), e), 'error')
        raise SystemExit(1)
    load_config(saved=store.settings_saved())
    log_open()
    if not store.accounts():
        pw = secrets.token_urlsafe(12)
        store.add_account('admin', 'fulladmin', pw, note='made on the first start',
                          must_change=1)
        try:
            write_replacing(STATE_DIR / 'first-login.txt', 'name: admin\npassword: %s\n' % pw,
                            0o600)
        except OSError:
            pass
        store.add_event('accounts', 'there was no account, so admin was made; its password '
                        'is in %s' % (STATE_DIR / 'first-login.txt'), 'warn')
    Daemon(store).run()
    return 0


ERRNO_SAID = re.compile(r"\[Errno -?\d+\] ([^:'\n]+)(?:: '([^'\n]*)')?")


def errno_said(text):
    """Python's "[Errno 2] No such file or directory: '/x'" said as "/x: no such file or
    directory" (hunt w6): `acme --import /x` said only Python's words, the number first."""
    said = ERRNO_SAID.sub(lambda m: '%s: %s' % (m.group(2), m.group(1).strip().lower())
                          if m.group(2) else m.group(1).strip().lower(), text)
    # "/x: /x: no such file..." - the file named before the words already
    return re.sub(r"(?<![^\s])(\S+): \1: ", r"\1: ", said) if said != text else said


def entry():
    """The command: run as a script, or imported by /usr/local/bin/acme so its
    compiled form is kept (1.0.136) - a run no longer compiles 1.6 MB first."""
    try:
        sys.exit(cli_main())
    except KeyboardInterrupt:
        sys.exit(130)
    except EOFError:
        # asked for something with no terminal to type it on (1.0.80): a trace before
        if '--daemon' in sys.argv:
            raise
        sys.stderr.write('acme: this asks for something typed - there is no terminal here '
                         '(give it through the environment or a file: acme --help)\n')
        sys.exit(1)
    except (ValueError, OSError, LdapError, DbError) as e:
        # Said as one line, not a trace (1.0.44): a missing file, a name
        # with a comma, a directory that is not there.
        if isinstance(e, BrokenPipeError):
            sys.exit(0)
        if '--daemon' in sys.argv:
            raise                       # the service keeps its whole trace
        sys.stderr.write('acme: %s\n' % errno_said(str(e)))
        sys.exit(1)
    except SystemExit as e:
        if isinstance(e.code, str) and '[Errno' in e.code and '--daemon' not in sys.argv:
            sys.stderr.write(errno_said(e.code) + '\n')
            sys.exit(1)
        raise
    except BrokenPipeError:
        sys.exit(0)


def _selinux_helper(extra, want, timeout=600):
    """The root helper of this machine run for SELinux, what acme needs given on stdin."""
    helper = Path(__file__).resolve().parent / 'acme_web.py'
    if not helper.exists():
        helper = Path('/usr/local/lib/acme/acme_web.py')
    if not helper.exists():
        raise SystemExit('acme: the root helper (acme_web.py) is not installed')
    return subprocess.run(['/usr/bin/python3', '-I', str(helper)] + extra, input=want or '{}',
                          capture_output=True, text=True, timeout=timeout)


def cli_selinux(args, pal):
    """acme --selinux-check, --selinux STEP, --selinux-report (as otp 1.0.233, 1.0.236): as
    root - the root helper does it, what acme needs read first as the service."""
    if os.geteuid() != 0:
        raise SystemExit('acme: SELinux is root\'s - run it as root')
    try:
        want = subprocess.run(acme_argv() + ['--selinux-want'],
                              capture_output=True, text=True, timeout=120).stdout.strip()
        json.loads(want or '{}')
    except (OSError, subprocess.SubprocessError, ValueError):
        want = '{}'
    more = list(getattr(args, 'selinux_more', None) or [])
    if args.selinux == 'report' and args.selinux_report is None:
        args.selinux_report = more[0] if more else ''
    if args.selinux in ('look', 'fix', 'rules'):
        return cli_selinux_found(args, pal, want, more)
    if args.selinux_report is not None:
        node = re.sub(r'[^A-Za-z0-9._-]', '', node_name())[:60] or 'node'
        out = args.selinux_report or '/root/acme-selinux-report-%s-%s.tar.gz' % (
            node, time.strftime('%Y%m%d-%H%M'))
        print(pal.dim('gathering what SELinux says here - a minute or two (ausearch, semanage)...'))
        got = _selinux_helper(['--selinux-report', out], want, 1200)
        sys.stderr.write(got.stderr)
        if got.returncode != 0:
            return got.returncode
        print(pal.ok_line('the report is in %s (%d kB)' % (out, os.path.getsize(out) >> 10)))
        print('  look through avc*.txt in it before sending it on: the audit log holds the command '
              'lines of the programs SELinux refused something to')
        return 0
    step = args.selinux or 'check'
    if step == 'check':
        got = _selinux_helper(['--selinux-check', '--want-stdin'] + (['--json'] if args.json else []),
                              want)
    else:
        if step == 'permissive':
            # Refused under high security from here too (1.0.59, as otp 1.0.252), as on the pages:
            # the service's own reading of it, given with what acme needs, or this one's.
            try:
                hs = bool((json.loads(want or '{}').get('facts') or {}).get('high_security'))
            except (ValueError, AttributeError):
                hs = False
            if hs or _hs_on():
                raise SystemExit('acme: high security is on: SELinux is not switched to permissive - '
                                 'switch high security off first')
        words = {'prepare': 'SELinux permissive at the next start of this machine, every file '
                            'labelled then (the machine is not restarted now)',
                 'apply': 'acme\'s module, the labels of its files, the booleans and ports it needs '
                          'put in (still permissive)',
                 'enforce': 'SELinux ENFORCING on this machine, now and after a restart',
                 'permissive': 'SELinux permissive on this machine, now and after a restart'}[step]
        if not args.yes:
            if not sys.stdin.isatty():
                raise SystemExit('acme: %s - add --yes to do it without a terminal' % words)
            if input('%s. Go on? [y/N] ' % words).strip().lower() not in ('y', 'yes'):
                print('nothing done')
                return 1
        got = _selinux_helper(['--selinux-do', step] + (['--json'] if args.json else []), want)
        if got.returncode == 0:
            _selinux_after([x[6:] for x in got.stdout.splitlines() if x.startswith('done: ')] or
                           ['%s (the command line)' % step])
    sys.stdout.write(got.stdout)
    sys.stderr.write(got.stderr)
    return got.returncode


SE_KIND_WORDS = {'fixed': 'Put right just now', 'boolean': 'A boolean', 'label': 'A label', 'port': 'A port',
                 'rule': 'A rule of acme\'s', 'nobutton': 'Not for a button', 'other': 'Not acme\'s'}


def _selinux_after(said):
    """Events of what root did, and this node's card looked at again - as the service; quietly."""
    try:
        subprocess.run(acme_argv() + ['--selinux-after'], input=json.dumps(said), capture_output=True,
                       text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        pass


def _selinux_look(want):
    got = _selinux_helper(['--selinux-check', '--want-stdin', '--json'], want, 900)
    try:
        c = json.loads(got.stdout or '{}')
    except ValueError:
        c = None
    if not isinstance(c, dict):
        sys.stderr.write(got.stderr)
        raise SystemExit('acme: the root helper said nothing readable about SELinux')
    return c


def _selinux_print(c, pal):
    """The findings as the card shows them: grouped by kind, coloured, each with its id and fix."""
    print(pal.head('SELinux on %s: %s' % (node_name(), c.get('mode'))))
    fs = c.get('findings') or []
    if c.get('mode') not in ('Enforcing', 'Permissive'):
        print('  nothing is refused while SELinux is %s' % str(c.get('mode') or '?').lower())
        return
    if not fs:
        print(pal.ok_line('SELinux refused nothing on this machine since it started'))
    colour = {'fixed': pal.good, 'boolean': pal.good, 'label': pal.good, 'port': pal.good, 'rule': pal.warn,
              'nobutton': pal.bad, 'other': pal.dim}
    for kind in ('fixed', 'boolean', 'label', 'port', 'rule', 'nobutton', 'other'):
        these = [f for f in fs if f.get('kind') == kind]
        if not these:
            continue
        print('')
        print(colour[kind]('%s (%d)' % (SE_KIND_WORDS[kind], len(these))))
        for f in these:
            print('  %s  %s %s -> %s %s { %s }  %dx' % (
                pal.bold(f['id']), pal.bold(f.get('program') or '?'), f['source'], f['target'], f['class'],
                f['perms'], f.get('count') or 0))
            if f.get('where'):
                print('      %s' % pal.dim(f['where']))
            if f.get('fix'):
                print('      -> %s' % pal.info(f['fix']))
            print('      %s' % colour[kind](f.get('why') or ''))
    loc = (c.get('local') or {}).get('rules') or []
    if loc:
        print('')
        print(pal.head('acme\'s local rules (acme_local): %d' % len(loc)))
        for r in loc:
            print('  %s  %s' % (pal.bold(r['id']), r['rule']))
    n = sum(1 for f in fs if f.get('fixable'))
    nb = sum(1 for f in fs if f.get('kind') == 'nobutton')
    print('')
    if n:
        print(pal.warn_line('%d can be put right: acme --selinux fix ID... or acme --selinux fix --all' % n))
    if nb:
        print(pal.bad_line('%d not for a button - each says why; acme --selinux report is for whoever looks '
                           'after acme\'s module' % nb))


def cli_selinux_found(args, pal, want, more):
    """acme --selinux look | fix ID... | fix --all | rules [--take-away ID] (1.0.120): what SELinux
    refuses on this machine, sorted, put right by its ids - root works every fix out itself."""
    if args.selinux == 'look':
        c = _selinux_look(want)
        if args.json:
            print(json.dumps({k: c.get(k) for k in ('mode', 'findings', 'found', 'local')}, indent=1))
        else:
            _selinux_print(c, pal)
        return 0
    if args.selinux == 'rules' and not args.take_away:
        c = _selinux_look(want)
        loc = (c.get('local') or {}).get('rules') or []
        if args.json:
            print(json.dumps(loc, indent=1))
            return 0
        if not loc:
            print('acme\'s local module has no rule on this machine')
        for r in loc:
            print('%s  %s\n    %s - put in %s by %s' % (pal.bold(r['id']), r['rule'], r.get('program') or '?',
                                                       time.strftime('%Y-%m-%d %H:%M', time.localtime(float(r.get('at') or 0))),
                                                       r.get('by') or '?'))
        return 0
    if args.selinux == 'rules':
        rid = str(args.take_away).strip().lower()
        if not re.match(r'^[0-9a-f]{12}$', rid):
            raise SystemExit('acme: --take-away ID: the id of one of acme\'s local rules (12 of 0-9 a-f)')
        c = _selinux_look(want)
        r = [x for x in (c.get('local') or {}).get('rules') or [] if x.get('id') == rid]
        if not r:
            raise SystemExit('acme: acme\'s local module has no rule %s on this machine' % rid)
        words = 'The rule %s %s is taken out of acme\'s local module (semodule)' % (rid, r[0]['rule'])
        plan_ids, do = [rid], 'rule_drop'
    else:
        # With --json (1.0.124) what root will do goes to stderr: stdout is the JSON alone.
        say = (lambda line: sys.stderr.write(line + '\n')) if args.json else print
        c = _selinux_look(want)
        fs = c.get('findings') or []
        if args.all:
            plan = [f for f in fs if f.get('fixable')]
        else:
            ids = [x.strip().lower() for x in more]
            if not ids:
                raise SystemExit('acme: fix ID... (the ids acme --selinux look shows) or fix --all')
            bad = [i for i in ids if not re.match(r'^[0-9a-f]{12}$', i)]
            if bad:
                raise SystemExit('acme: not an id: %s' % ', '.join(bad))
            by = {f['id']: f for f in fs}
            plan = []
            for i in ids:
                f = by.get(i)
                if f is None:
                    raise SystemExit('acme: %s is not something SELinux refused here (acme --selinux look)' % i)
                if not f.get('fixable'):
                    raise SystemExit('acme: %s is %s - not put right from here: %s' % (
                        i, SE_KIND_WORDS.get(f.get('kind'), f.get('kind')).lower(), f.get('why')))
                plan.append(f)
        if not plan:
            say('nothing SELinux refused here can be put right from here')
            if args.json:
                print(json.dumps({'said': []}, indent=1))
            return 0
        say(pal.head('Root does exactly this on %s - nothing else - and looks again at once:' % node_name()))
        for f in plan:
            say('  %-8s %s' % (f['kind'], pal.info(f['fix'])))
            say('           %s: %s -> %s %s { %s }' % (f.get('program'), f['source'], f['target'], f['class'],
                                                      f['perms']))
        if any(f['kind'] == 'rule' for f in plan):
            say('  the rules go into acme\'s own local module acme_local - each can be taken away again '
                  '(acme --selinux rules --take-away ID)')
        words = 'Put these right'
        plan_ids, do = [f['id'] for f in plan], 'fix'
    if not args.yes:
        if not sys.stdin.isatty():
            raise SystemExit('acme: %s - add --yes to do it without a terminal' % words)
        if input('%s. Go on? [y/N] ' % words).strip().lower() not in ('y', 'yes'):
            print('nothing done')
            return 1
    got = _selinux_helper(['--selinux-do', do, '--json'], json.dumps({'ids': plan_ids, 'by': cli_who()}), 900)
    sys.stderr.write(got.stderr)
    if got.returncode != 0:
        return got.returncode
    try:
        c = json.loads(got.stdout or '{}')
    except ValueError:
        c = {}
    said = c.get('said') or []
    if not args.json:
        for line in said:
            print(pal.ok_line(line))
    _selinux_after(said)
    if args.json:
        print(json.dumps({k: c.get(k) for k in ('mode', 'findings', 'found', 'local', 'said')}, indent=1))
    return 0


def cli_os_roots(args, pal, store):
    """acme --os-roots, --os-roots-add FILE, --os-roots-remove FINGERPRINT (1.0.59, as otp
    1.0.265): Settings -> Certificates and TLS -> Trusted roots of the system, on the command
    line - asked as the pages ask it; each node's daemon has its root helper put it in. The file
    is read by whoever typed it, before the service's account took over (cli_stage_files)."""
    who = cli_who()

    def api(method, path, body=None):
        return cli_api(Daemon(store, serve=False), who, method, path, body)

    def out(v):
        print(json.dumps(v, indent=2, default=str))
    if args.os_roots_add:
        try:
            with open(args.os_roots_add, 'rb') as f:
                raw = f.read(OSR_MAX * OSR_PEM_MAX + 1)
        except OSError as e:
            raise SystemExit('acme: %s' % e)
        try:
            text = osr_text(raw)
        except ValueError as e:
            raise SystemExit('acme: %s: %s' % (args.os_roots_add, e))
        got = api('POST', '/api/osroots', {'action': 'check', 'text': text})['certs']
        if not args.json:
            for c in got:
                print('  %s  %s  %s' % (pal.head(c['cn'] or '?'), c['kind'], pal.dim('SHA-256 ' + c['fp'])))
                print(pal.dim('    issued by %s; valid %s - %s; %s' % (
                    c['issuer'], stamp(c['not_before']) if c['not_before'] else '?',
                    stamp(c['not_after']) if c['not_after'] else '?', c['key'])))
                for w in c['refused']:
                    print(pal.bad_line('    not taken: %s' % w))
                for w in c['warn']:
                    print(pal.warn_line('    %s' % w))
                if c['already']:
                    print(pal.dim('    there already'))
        if not any(not c['refused'] and not c['already'] for c in got):
            raise SystemExit('acme: nothing to add')
        cli_sure(args, 'every program of every node will trust what these sign')
        r = api('POST', '/api/osroots', {'action': 'add', 'text': text})
        if args.json:
            out(r)
        else:
            print(pal.ok_line(r['message']))
        return 0
    if args.os_roots_remove:
        # one acme added, before it is asked (1.0.80)
        want = re.sub(r'[^0-9a-f]', '', str(args.os_roots_remove).lower())
        have = [str(c.get('fp') or '').lower().replace(':', '')
                for c in api('GET', '/api/osroots').get('certs') or []]
        if len(want) < 12 or not any(h.startswith(want) for h in have):
            raise SystemExit('acme: acme added no root of SHA-256 %s (acme --os-roots lists them; '
                             'twelve characters at least)' % args.os_roots_remove)
        cli_sure(args, 'what %s signs is no longer trusted by the system of any node' % args.os_roots_remove)
        r = api('POST', '/api/osroots', {'action': 'remove', 'fp': args.os_roots_remove})
        if args.json:
            out(r)
        else:
            print(pal.ok_line(r['message']))
        return 0
    v = api('GET', '/api/osroots')
    if args.json:
        out(v)
        return 0
    print(pal.head('the system\'s trusted roots - acme\'s additions (%d of %d at most)' % (len(v['certs']), v['max'])))
    names = [n['name'] for n in v['nodes']]
    many = len(names) > 1
    if v['certs']:
        print(table([[c['cn'] or '?', c['kind'] or '?', c['fp'][:16],
                      stamp(c['not_after']) if c.get('not_after') else '?', c.get('key') or '?'] +
                     (['yes' if c['on'].get(n) else 'no' for n in names] if many else [])
                     for c in v['certs']],
                    ['name', 'kind', 'sha-256', 'valid until', 'key'] + (names if many else [])))
    else:
        print('  acme has added none - every node trusts its system\'s own list alone')
    for c in v['certs']:
        for w in c.get('warn') or []:
            print(pal.warn_line('  %s: %s' % (c['cn'], w)))
    for n in v['nodes']:
        s = n['system'] or {}
        print(pal.head('%s%s' % (n['name'], ' (this one)' if n['me'] else '')))
        say = {'applied': pal.ok_line, 'failed': pal.bad_line}.get(n['status'], pal.warn_line)
        print(say('  %s%s' % ({'applied': 'as wanted', 'waiting': 'waiting', 'failed': 'failed',
                               'none': 'nothing added by acme'}.get(n['status'], n['status']),
                              (': ' + n['why']) if n['why'] else '')))
        if n.get('dir'):
            print(pal.dim('  local additions in %s, made into the system\'s list by %s' % (n['dir'], n['tool'])))
        if s:
            print(pal.dim('  the system\'s own list: %s certificates in %s%s' % (
                s.get('count', '?'), s.get('path', '?'),
                ('; package %s' % s['package']) if s.get('package') else '')))
        others = list(n.get('others') or [])
        if others:
            print(pal.dim('  added by somebody else (acme leaves them as they are):'))
            for o in others:
                cs = o.get('certs') or []
                print('    %s  %s' % (o.get('file'), ', '.join('%s (%s)' % (c.get('cn'), c.get('kind')) for c in cs)
                                      or ('a link to %s' % o['link'] if o.get('link') else 'no certificate read')))
        py = n.get('python') or {}
        if py and not py.get('system'):
            print(pal.warn_line('  acme\'s own connections trust %s - not the system\'s list' % (
                py.get('cafile') or py.get('capath') or '?')))
    return 0


def acme_argv(here=None):
    """How this program runs itself again (the console's commands): imported,
    so its compiled form is used."""
    here = os.path.dirname(os.path.abspath(here or __file__))
    return [sys.executable, '-I', '-c', 'import sys; sys.path.insert(0, %r); sys.argv[0] = "acme"; '
            'import acme; acme.entry()' % here]


