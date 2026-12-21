"""Home Assistant with acme-agent (1.0.222, docs/agent-homeassistant.md): the app acme agent in
Home Assistant OS / Supervised - the agent of a Linux server with Home Assistant's units (core,
addon:SLUG). Its deployments are those of the agent target, with Home Assistant's presets."""
import copy

from acmelib.plugins.targets import agent as AG
from acmelib.plugins.targets import ssh as SSH

HA_PRESETS = ('homeassistant', 'ha-nginx', 'custom')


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
            f['default'] = 'homeassistant'
            if isinstance(f.get('fills'), dict):
                f['fills'] = {k: v for k, v in f['fills'].items() if k in HA_PRESETS}
            f['help'] = ('Home Assistant: /ssl/fullchain.pem and /ssl/privkey.pem, then Home '
                         'Assistant restarted (its configuration checked first). The NGINX SSL '
                         'proxy app: the same files, only the app restarted.')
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
