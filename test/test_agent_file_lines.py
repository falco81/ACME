"""Lines allowing files: one folder and owner, one mode for all of them (1.0.278).

Allowing a folder replaces the agent's entry of the same folder and owner, so the two lines
of a certificate (0644) and its key (0600) in one folder kept only the last one: the key's
0600, and the certificate was refused again. Each line of a folder and owner now carries the
modes together, on acme's side and in what the agent itself says it needs.
"""
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from acmelib.plugins.targets import agent as AT      # noqa: E402


def agent_module():
    spec = importlib.util.spec_from_file_location(
        'acme_agent_lines', os.path.join(ROOT, 'deploy', 'agent', 'acme_agent.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class FileLines(unittest.TestCase):
    def test_acme_side(self):
        items = [{'allow': 'acme-agent allow file /etc/app/tls --owner root:root --mode 0644'},
                 {'allow': 'acme-agent allow file /etc/app/tls --owner root:root --mode 0600'},
                 {'allow': 'acme-agent allow file /etc/app/tls --owner www:www --mode 0640'},
                 {'allow': 'acme-agent allow test -- nginx -t'},
                 {'any': [{'allow': "acme-agent allow file '/etc/a b' --owner root:root "
                                    "--mode 0600"}]}]
        AT.merge_file_allows(items)
        self.assertEqual([i.get('allow') for i in items[:4]], [
            'acme-agent allow file /etc/app/tls --owner root:root --mode 0644',
            'acme-agent allow file /etc/app/tls --owner root:root --mode 0644',
            'acme-agent allow file /etc/app/tls --owner www:www --mode 0640',
            'acme-agent allow test -- nginx -t'])
        self.assertEqual(items[4]['any'][0]['allow'],
                         "acme-agent allow file '/etc/a b' --owner root:root --mode 0600")

    def test_agent_side(self):
        m = agent_module()
        needs = [{'allow': m.allow_file_words('/etc/app/tls', 'root', 'root', 0o644)},
                 {'allow': m.allow_file_words('/etc/app/tls', 'root', 'root', 0o600)}]
        m._merge_file_needs(needs)
        self.assertEqual({n['allow'] for n in needs},
                         {'acme-agent allow file /etc/app/tls --owner root:root --mode 0644'})


if __name__ == '__main__':
    unittest.main()
