"""A join or call that fails names the addresses the agent's name gave (1.0.202).

A connection tries each address in turn and says only the last one's error, so an IPv6 address
acme has no route to ("Network is unreachable") hid what happened on the IPv4 one.
"""
import os
import socket
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from acmelib.certs import agents as G  # noqa: E402
from acmelib.certs import dnssets  # noqa: E402

dnssets.install()        # once, as the daemon does - not inside a test's mocked getaddrinfo


def gai(addrs):
    def f(host, port, *a, **k):
        return [(socket.AF_INET6 if ':' in x else socket.AF_INET, socket.SOCK_STREAM, 6, '',
                 (x, port)) for x in addrs]
    return f


class Addresses(unittest.TestCase):

    def test_two_addresses(self):
        with mock.patch('socket.getaddrinfo', gai(['192.0.2.7', '2001:db8::7'])):
            got = G._addresses_of('agent.example.test', 8446)
        self.assertEqual(got, ' (agent.example.test is 192.0.2.7, 2001:db8::7 - each was '
                              'tried, the error is the last one\'s)')

    def test_one_address(self):
        with mock.patch('socket.getaddrinfo', gai(['192.0.2.7', '192.0.2.7'])):
            self.assertEqual(G._addresses_of('agent.example.test', 8446),
                             ' (agent.example.test is 192.0.2.7)')

    def test_an_address_says_nothing(self):
        self.assertEqual(G._addresses_of('192.0.2.7', 8446), '')
        self.assertEqual(G._addresses_of('2001:db8::7', 8446), '')

    def test_unknown_name_says_nothing(self):
        def bad(*a, **k):
            raise socket.gaierror(-2, 'Name or service not known')
        with mock.patch('socket.getaddrinfo', bad):
            self.assertEqual(G._addresses_of('agent.example.test', 8446), '')


    def test_targets_set_is_asked(self):
        # with a set chosen for "Targets", the agent's name is asked of it, not the system
        class FakeSet(object):
            system = False

            def __len__(self):
                return 1

            def addresses(self, h, family=0):
                return ['192.0.2.99'] if h == 'agent.example.test' else []

            def label(self):
                return "'Inside'"
        from acmelib.certs import dnssets
        with mock.patch.object(dnssets, 'resolver', lambda purpose, store=None:
                               FakeSet() if purpose == 'targets' else None):
            self.assertEqual(G._addresses_of('agent.example.test', 8446, object()),
                             ' (agent.example.test is 192.0.2.99)')
            with G._targets_dns(object()):
                got = socket.getaddrinfo('agent.example.test', 8446, 0, socket.SOCK_STREAM)
            self.assertEqual(got[0][4][0], '192.0.2.99')


if __name__ == '__main__':
    unittest.main()
