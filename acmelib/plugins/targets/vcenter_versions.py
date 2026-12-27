# -*- coding: utf-8 -*-
"""
VMware vCenter machine SSL certificate - the versions of the "vcenter" target besides the
plain one. The calls and the order are those of the plain one (vcenter.py): the plain one
finds vCenter's version itself (1.0.292); these are for one line of vCenter each, and refuse
a vCenter that says another one before anything is changed.

  '7'       vCenter 7.x (1.0.292): /rest for 7.0 GA and U1 ({"spec"} / {"value"}), /api from
            7.0 U2; its services restart after the change - the API asked again for 20 min
  '8'       vCenter 8.x (1.0.292): /api; 8.0 GA / U1 restart their services, 8.0 U2 and
            later do not
  '9'       vCenter 9.x (1.0.292): /api, no restart
  '8.0.2'   vCenter 8.0 U2 - 9.1 (1.0.94, kept for the deployments made with it): /api, no
            restart; refused on a vCenter older than 8.0 U2

All: each CA of the chain vCenter does not trust yet added to its trusted roots on its own
(compared by the certificate, never removed), the leaf with its intermediates PUT, a PUT
whose answer did not come never sent again, then vCenter's API asked (signed in again) until
it says the new certificate. RSA keys only.

Sources: see vcenter.py.
"""
from __future__ import annotations

from acmelib.plugins.targets._common import PluginError
from acmelib.plugins.targets.vcenter import VCenterTarget
from acmelib.plugins.targets import _vmware as V


class VCenter7Target(VCenterTarget):
    """vCenter 7.x: /rest (7.0 GA, U1) or /api (7.0 U2+), its services restarted."""
    module_version = '7'
    version_label = 'vCenter 7.x'
    vc_major = 7
    description = ('vCenter 7.x: replaces the machine SSL certificate through the REST API - '
                   '/rest on 7.0 GA and U1, /api from 7.0 U2 -, each CA vCenter does not trust '
                   'yet added to its trusted roots first; vCenter restarts its services, acme '
                   'asks its API until it says the new certificate. RSA keys only. Refused on '
                   'a vCenter that says another version.')


class VCenter8Target(VCenterTarget):
    """vCenter 8.x: /api; a restart before 8.0 U2, none from it."""
    module_version = '8'
    version_label = 'vCenter 8.x'
    vc_major = 8
    description = ('vCenter 8.x: replaces the machine SSL certificate through the REST API '
                   '(/api), each CA vCenter does not trust yet added to its trusted roots '
                   'first; 8.0 GA and U1 restart their services, 8.0 U2 and later do not - '
                   'acme asks the API until it says the new certificate. RSA keys only. '
                   'Refused on a vCenter that says another version.')


class VCenter9Target(VCenterTarget):
    """vCenter 9.x: /api, no restart."""
    module_version = '9'
    version_label = 'vCenter 9.x'
    vc_major = 9
    description = ('vCenter 9.x (VCF 9): replaces the machine SSL certificate through the REST '
                   'API (/api), each CA vCenter does not trust yet added to its trusted roots '
                   'first - no restart, new connections get it; acme asks the API until it '
                   'says the new certificate. RSA keys only. Refused on a vCenter that says '
                   'another version.')


class VCenter802Target(VCenterTarget):
    """vCenter 8.0 U2 - 9.1: the certificate replaced without a restart of the services."""
    module_version = '8.0.2'
    version_label = 'vCenter 8.0 U2 - 9.1'
    description = ('vCenter 8.0 U2 - 9.1: replaces the machine SSL certificate through the '
                   'REST API (the CAs of the chain added to the trusted roots first) - vCenter '
                   'keeps its services and sessions running, the certificate is checked at '
                   'once. RSA keys only. Refused on a vCenter that says another version.')
    vc_min = (8, 0, 2)
    vc_checked_to = (9, 1)
    served_wait = (6, 10)

    def restarts(self):
        return False

    def check_version(self):
        ver = self.vc_version()
        if ver is None:
            self.ctx.step('the vCenter version cannot be read - going on as for 8.0 U2 and later',
                          'warn')
            return
        if ver < self.vc_min:
            raise PluginError(
                'this vCenter runs %s - the module version "%s" is for vCenter 8.0 U2 - 9.1 (no '
                'restart); choose the plain version of the target ("VMware vCenter Server"), '
                'which finds the version itself' % (V.version_words(ver), self.version_label),
                retry=False)
        if ver[:2] > self.vc_checked_to:
            self.ctx.step('vCenter %s is newer than the documents this module version was '
                          'checked against (9.1)' % V.version_words(ver), 'warn')
        else:
            self.ctx.step('vCenter %s - 8.0 U2 or later: replaced without a restart'
                          % V.version_words(ver))
