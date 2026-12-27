"""Synology DSM with acme-agent (1.0.281, docs/agent-synology.md): the package acme agent on a
Synology NAS (DSM 7) - acme holds none of DSM's credentials. A deployment writes the certificate
into the package's folder (/var/packages/acmeagent/var/certs); its command `dsm import` - the
unit dsm, the verb import, allowed by the agent's policy as any unit - imports it into DSM
through DSM's own API on the NAS (the account kept in the agent's window), replaced in place or
a new one each time, and given to DSM's services. The files are put back and imported again
when the import fails."""
import copy

from acmelib.plugins.base import PluginError, field
from acmelib.plugins.targets import agent as AG
from acmelib.plugins.targets._common import label_of, text
from acmelib.plugins.targets import synology as SY

import shlex

CERTS = '/var/packages/acmeagent/var/certs'
OWNER = 'acmeagent:acmeagent'          # the package's account (DSM 7 run-as package)
UNIT = 'dsm'
VERB = 'import'


def syno_cmd_ops(line):
    """`dsm import` - the unit dsm with the verb import; anything else as on a Linux server
    (which the agent on a NAS refuses: it has no other unit)."""
    try:
        argv = shlex.split(str(line or ''))
    except ValueError:
        argv = []
    if [a.lower() for a in argv] in (['dsm', 'import'], ['synology', 'import']):
        return [{'unit': UNIT, 'verb': VERB, 'syno': True}]
    return AG.cmd_ops(line)


def _outputs(name, owner=OWNER):
    return ['cert-pem %s/%s.crt 0600 %s' % (CERTS, name, owner),
            'key-pem %s/%s.key 0600 %s' % (CERTS, name, owner),
            'chain-pem %s/%s.chain.pem 0600 %s' % (CERTS, name, owner)]


def _deploy_fields():
    """The fields of the agentless DSM target (the same words and defaults: one certificate
    replaced in place, its name automatic) - the services the same - and the files' name."""
    out = []
    for f in SY.SynologyTarget.deploy_fields:
        k = f.get('key')
        if k in ('cert_mode', 'bind', 'services', 'default', 'keep'):
            f = copy.deepcopy(f)
            out.append(f)
        elif k == 'desc':
            f = copy.deepcopy(f)
            f['catalog'] = 'nas_certs'
            f['help'] = ('its description in Control Panel → Security → Certificate - found on '
                         'the NAS by its agent or typed by hand; empty: acme-<certificate name>, '
                         'made by the first deployment and kept after it')
            out.append(f)
    out.append(field('advanced_files', 'The files on the NAS', 'text', default='',
                     advanced=True, placeholder='empty: the certificate\'s name',
                     help='their name in %s (NAME.crt, NAME.key, NAME.chain.pem) - the agent '
                          'imports them into DSM; only the package\'s folder is ever written'
                          % CERTS))
    return out


class AgentSynologyTarget(AG.AgentTarget):
    kind = 'agent_synology'
    discovery = False
    # 1.0.293: the files (NAME.crt / .key / .chain.pem in the package's folder) and what runs
    # after them (dsm import) are the agent's own - the form's files part is not shown, and
    # a deployment without rows is not refused ("no file is written")
    files_ui = dict(AG.AgentTarget.files_ui, fixed_files=True)
    title = 'Synology NAS with acme-agent'
    vendor = 'Synology'
    description = ('acme holds none of DSM\'s credentials: the package acme agent on the NAS '
                   'writes the certificate into its own folder and imports it into DSM through '
                   'DSM\'s API on the NAS - replaced in place, given to DSM\'s services - only '
                   'what its own policy allows. Its window in DSM holds the DSM account, the '
                   'join and the policy.')
    doc = 'agent-synology.md'
    dual = False
    device_key_optional = False      # the key goes to DSM: made in acme, sealed to the agent
    deploy_fields = _deploy_fields()

    @staticmethod
    def cmd_ops(line):
        return syno_cmd_ops(line)

    # -- what a deployment is made of ------------------------------------------------------
    def _owner(self):
        """The package's account as its agent said it (its facts), else acmeagent."""
        try:
            info = self.ctx.agent_info() if hasattr(self.ctx, 'agent_info') else {}
        except Exception:                               # noqa: BLE001
            info = {}
        acct = text(((info or {}).get('system') or {}).get('account') or '')
        if acct and ':' in acct and len(acct) <= 70 and ' ' not in acct:
            return acct
        return OWNER

    def _files_name(self, bundle, options):
        n = text((options or {}).get('advanced_files') or '').strip()
        n = ''.join(ch if ch.isalnum() or ch in '._-' else '-' for ch in n)[:80].strip('.')
        return n or label_of(bundle, options, 60)

    def _syno_options(self, bundle, options):
        o = dict(options or {})
        o['preset'] = 'custom'
        o['outputs'] = _outputs(self._files_name(bundle, o), self._owner())
        o['reload_cmd'] = ['dsm import']
        for k in ('test_cmd', 'pre_cmd', 'post_cmd', 'script', 'script_mode'):
            o.pop(k, None)
        return o

    def resolved(self, bundle, options, partial=False):
        return super(AgentSynologyTarget, self).resolved(bundle, self._syno_options(
            bundle, options), partial=partial)

    def _env(self, bundle, options):
        o = options or {}
        mode = o.get('cert_mode') or 'keep'
        mode = mode if mode in ('keep', 'new') else 'keep'
        if mode == 'keep':
            name = text(o.get('desc')).strip() or 'acme-' + label_of(bundle, o, 60)
            services = o.get('bind') or ''
        else:
            name = 'acme-%s-%s' % (label_of(bundle, o, 40), _stamp(bundle))
            services = o.get('services') if o.get('services') is not None else 'System default'
        if isinstance(services, (list, tuple)):
            services = '\n'.join(text(s) for s in services)
        env = {'ACME_DSM_NAME': name[:120], 'ACME_DSM_MODE': mode,
               'ACME_DSM_SERVICES': text(services)[:4000],
               'ACME_DSM_DEFAULT': '1' if o.get('default') else '0'}
        if mode == 'new':
            env['ACME_DSM_PREFIX'] = 'acme-%s-' % label_of(bundle, o, 40)
            try:
                env['ACME_DSM_KEEP'] = str(int(o.get('keep', 1)))
            except (TypeError, ValueError):
                env['ACME_DSM_KEEP'] = '1'
        return env

    def plan(self, bundle, options, r, datas, sealed=True, agent_key=False):
        args = super(AgentSynologyTarget, self).plan(bundle, options, r, datas, sealed=sealed,
                                                     agent_key=agent_key)
        env = dict(args.get('env') or {})
        env.update(self._env(bundle, options))
        args['env'] = env
        return args

    def deploy(self, bundle, options):
        return super(AgentSynologyTarget, self).deploy(bundle, self._syno_options(bundle,
                                                                                  options))

    def dry_run(self, bundle, options, run_script=True):
        return super(AgentSynologyTarget, self).dry_run(bundle, self._syno_options(
            bundle, options), run_script=run_script)

    def preview(self, bundle, options):
        return super(AgentSynologyTarget, self).preview(bundle, self._syno_options(bundle,
                                                                                    options))

    def needs(self, bundle, options):
        return super(AgentSynologyTarget, self).needs(bundle, self._syno_options(bundle,
                                                                                 options))

    # -- DSM's certificates, as the agent reads them ---------------------------------------
    def catalog(self, key):
        if key != 'nas_certs':
            raise PluginError('there is no list called %s here' % key, retry=False)
        got = self._call('discover', {'kinds': ['dsm']}, timeout=120)
        if not got.get('ok'):
            raise PluginError(got.get('said') or 'the agent refused - its policy needs '
                              '`acme-agent allow discover dsm`', retry=False)
        d = got.get('discover') or {}
        for s in d.get('skipped') or []:
            if s.get('kind') == 'dsm':
                raise PluginError('the NAS: %s' % text(s.get('why')), retry=False)
        opts, sets = [], {}
        for f in d.get('found') or []:
            if f.get('kind') != 'dsm':
                continue
            desc = text(f.get('dsm_desc') or '')
            c = f.get('cert') or {}
            svc = [text(x) for x in f.get('dsm_services') or []]
            cn = text(c.get('subject') or '').replace('CN=', '') or '?'
            label = '%s - %s%s%s' % (desc or '(no description)', cn,
                                     ', the default' if f.get('dsm_default') else '',
                                     (', used by ' + ', '.join(svc[:4]) + (' …' if len(svc) > 4
                                                                          else '')) if svc else '')
            opts.append([desc, label])
            # 1.0.292: chosen, the form shows what uses it now and whether it is the default
            sets[desc] = {'bind': '\n'.join(svc), 'default': bool(f.get('dsm_default'))}
        return {'options': opts, 'sets': sets}


def _stamp(bundle):
    """The date of the certificate's start (YYYYMMDD) - a new one each renewal."""
    import datetime
    nb = getattr(bundle, 'not_before', None)
    try:
        if isinstance(nb, (int, float)):
            return datetime.datetime.utcfromtimestamp(nb).strftime('%Y%m%d')
        if hasattr(nb, 'strftime'):
            return nb.strftime('%Y%m%d')
    except (ValueError, OverflowError, OSError):
        pass
    return datetime.datetime.utcnow().strftime('%Y%m%d')
