"""Home Assistant with acme-agent (1.0.222, docs/agent-homeassistant.md): the app acme agent in
Home Assistant OS / Supervised - the agent of a Linux server with Home Assistant's units (core,
addon:SLUG). Its deployments are those of the agent target, with Home Assistant's presets."""
import copy

from acmelib.plugins.targets import agent as AG
from acmelib.plugins.targets import ssh as SSH

import re
import shlex

HA_PRESETS = ('ha-ssl', 'homeassistant', 'ha-nginx', 'custom')
SLUG_RE = re.compile(r'[a-z0-9_]{1,64}\Z')


def ha_cmd_ops(line):
    """A deployment's command line as the agent in Home Assistant runs it: `ha core
    restart|reload` and `ha apps|addons restart|reload SLUG` its units core and addon:SLUG -
    anything else as on a Linux server."""
    try:
        argv = shlex.split(str(line or ''))
    except ValueError:
        argv = []
    if argv[:1] in (['ha'], ['/usr/bin/ha']):
        rest = argv[1:]
        if len(rest) == 2 and rest[0] in ('core', 'homeassistant') and \
                rest[1] in ('restart', 'reload'):
            return [{'unit': 'core', 'verb': rest[1], 'ha': True}]
        if len(rest) == 2 and rest[0] == 'ssl' and rest[1] in ('restart', 'reload'):
            return [{'unit': 'ssl', 'verb': rest[1], 'ha': True}]   # 1.0.225: what serves /ssl now
        if len(rest) == 3 and rest[0] in ('apps', 'addons', 'app', 'addon') and \
                rest[1] in ('restart', 'reload') and SLUG_RE.match(rest[2].lower()):
            return [{'unit': 'addon:' + rest[2].lower(), 'verb': rest[1], 'ha': True}]
    return AG.cmd_ops(line)


def _deploy_fields():
    out = []
    for f in SSH.SshTarget.deploy_fields:
        f = copy.deepcopy(f)
        if f.get('key') == 'preset':
            opts = [o for o in f.get('options') or [] if (o[0] if isinstance(o, (list, tuple))
                                                         else o) in HA_PRESETS]
            opts.sort(key=lambda o: HA_PRESETS.index(o[0] if isinstance(o, (list, tuple))
                                                     else o))
            f['options'] = opts
            f['default'] = 'ha-ssl'
            if isinstance(f.get('fills'), dict):
                f['fills'] = {k: v for k, v in f['fills'].items() if k in HA_PRESETS}
            f['help'] = ('Whatever serves /ssl: /ssl/fullchain.pem and /ssl/privkey.pem, then '
                         'only what reads them now restarted - Home Assistant (its configuration '
                         'checked first) or the NGINX SSL proxy app; on http nothing. Home '
                         'Assistant and the NGINX SSL proxy app: the same files, always that one '
                         'restarted.')
        out.append(f)
    return out


class AgentHomeAssistantTarget(AG.AgentTarget):
    kind = 'agent_homeassistant'
    discovery = False
    title = 'Home Assistant with acme-agent'
    vendor = 'Home Assistant'
    description = ('acme holds none of Home Assistant\'s credentials: its app acme agent writes '
                   'the certificate to /ssl, checks Home Assistant\'s configuration and restarts '
                   'it (or the NGINX SSL proxy app) - only what its own policy allows. Its panel '
                   'in Home Assistant switches it to https on 443.')
    doc = 'agent-homeassistant.md'
    dual = False
    deploy_fields = _deploy_fields()

    @staticmethod
    def cmd_ops(line):
        return ha_cmd_ops(line)
