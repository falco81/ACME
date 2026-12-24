# -*- coding: utf-8 -*-
"""MikroTik RouterOS: the API over TLS (api-ssl, 1.0.258) - the certificate bound to it in
/ip service. Made by itself with a MikroTik deployment that lists api-ssl."""
from __future__ import annotations

from acmelib.plugins.checks import _tls
from acmelib.plugins.checks.tls import TlsCheck


class MikroTikApiSslCheck(TlsCheck):
    kind = 'mikrotik-api-ssl'
    title = 'MikroTik API (api-ssl)'
    protocol = 'MikroTik API over TLS'
    default_port = 8729
    description = ('The RouterOS API over TLS (api-ssl) on port 8729 - the certificate Winbox, '
                   'scripts and management tools get. Without a certificate bound api-ssl '
                   'talks anonymously: the test then says that no certificate is served.')
    fields = _tls.fields(8729)
