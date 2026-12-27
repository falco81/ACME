# -*- coding: utf-8 -*-
"""
The command line of the certificate manager (docs/command-line.md). What the
pages can do, it can do: each option runs the page's own API route here (as
'command line', a full administrator), so the checks, the events and the
words are the same; renewals, deployments, tests and actions run in this
process, their steps printed as they come. --json answers JSON.

    certificates   --certs --cert --cert-add --cert-edit --cert-del --renew --deploy
                   --revoke --csr --csr-answer --import --export --selfsigned
                   --jobs --job --job-stop --acme-contact
    before one     --check-names N1,N2 --cert-check NAME --dry-run NAME|N1,N2
    modules        --sources --validations --targets (lists), --source NAME ...,
                   --source-add/-edit/-del/-test/-action/-default (and validation-,
                   target-), --validation-check NAME HOST,
                   --plugins, --plugin NAME
    deployments    --deploys [CERT] --deploy-add CERT TARGET --deploy-edit ID
                   --deploy-del ID --deploy-run ID
    authorities    --cas --ca-show --ca-create --ca-sub --ca-import --ca-revoke --ca-crl
                   --ca-unrevoke --ca-export --ca-sign --ca-del --ca-default --ca-publish
                   --ca-pki-urls --ca-pki-check --ca-edit --ca-renew --ca-versions
                   --ca-install-cert --ca-request
    DNS server     --dns-records --dns-add --dns-del

A module's settings are --set KEY=VALUE (again for more), checked against the
module's own fields (their type, whether needed, the choices of a select):
KEY=- asks for a secret (or reads one line of stdin, or ACME_VALUE_KEY) and it
is never shown; KEY=@env reads ACME_VALUE_KEY; KEY=@file:PATH reads a file (a
PEM); KEY+=V adds V to a list, KEY-=V takes it away.

Only argparse is imported here at first: `acme --version` stays fast.
"""
from __future__ import annotations

import base64
import json
import os
import re
import sys
import time

MINE = ('certs', 'cert', 'cert_add', 'cert_edit', 'cert_del', 'renew', 'deploy', 'deploy_hold', 'revoke',
        'cert_keep', 'approve', 'decline',
        'csr', 'csr_answer', 'import_file', 'export', 'selfsigned', 'cas', 'ca_show',
        'ca_create', 'ca_sub', 'ca_import', 'ca_revoke', 'ca_crl', 'ca_export', 'ca_sign',
        'ca_unrevoke',
        'ca_del', 'sources', 'validations', 'targets', 'target_test', 'jobs', 'job', 'job_stop',
        'plugins', 'plugin', 'plugins_sync', 'module_mark', 'module_marks_export', 'checks',
        'check_run', 'check_attach', 'check_detach', 'check_after', 'check_switch', 'tests', 'check_show', 'check_add',
        'check_edit', 'check_del', 'check_test', 'check_action', 'check_discover',
        'check_default', 'check_key', 'dns_records', 'dns_add', 'dns_del', 'deploys', 'deploy_add',
        'deploy_edit', 'deploy_del', 'deploy_run', 'acme_contact',
        'source_show', 'source_add', 'source_edit', 'source_del', 'source_test', 'source_action',
        'source_discover', 'validation_discover', 'target_discover',
        'validation_show', 'validation_add', 'validation_edit', 'validation_del',
        'validation_test', 'validation_action',
        'target_show', 'target_add', 'target_edit', 'target_del', 'target_action',
        'source_list', 'validation_list', 'target_list',
        'source_default', 'validation_default', 'target_default', 'ca_default',
        'ca_publish', 'ca_pki_urls', 'ca_pki_check', 'validation_check',
        'ca_edit', 'ca_renew', 'ca_versions', 'ca_install_cert', 'ca_request',
        'check_names', 'cert_check', 'dry_run', 'target_key', 'validation_key',
        # 1.0.141: read-only views of the pages (What happens, Show a certificate, a
        # deployment's preview and test)
        'run_plan', 'inspect', 'deploy_preview', 'deploy_dry_run',
        'dns_sets', 'dns_set_add', 'dns_set_edit', 'dns_set_del', 'dns_set_test', 'dns_assign',
        'teams', 'team_add', 'team_edit', 'team_del', 'tag_add', 'tag_del', 'teams_adopt',
        'roles', 'role_add', 'role_del', 'team_access', 'team_activity', 'teams_from_groups',
        'team_show', 'target_agent',
        # 1.0.140 (cli_ui.py): search, the expiry calendar, request profiles from a template
        'find', 'calendar', 'calendar_ics', 'calendar_feeds', 'calendar_feed_revoke',
        'profile_templates', 'profile_from_template',
        # 1.0.140 (api_agentkeys.py): what target agents deploy, where their keys are made
        'agent_keys', 'agent_keys_switch', 'agent_keys_cancel', 'agent_guard', 'agent_cas')

# Options that only go with these (hunt R t10): beside any other, they were silently left out
WITH_ONLY = {
    'owner': ('cert_add', 'cert_edit', 'import_file', 'certs', 'target_add', 'target_edit',
              'target_agent', 'check_add', 'check_edit'),
    # (a source's, a validation's, a test's: refused by Cli._owner in words of their own)
    'team_kind': ('team_add', 'team_edit', 'teams_from_groups'),
    'members': ('team_add', 'team_edit'),
    'contact_mail': ('team_add', 'team_edit'),
    'policy': ('team_add', 'team_edit'),
    'description': ('team_add', 'team_edit', 'role_add'),
    'reassign': ('team_del',),
    'colour': ('tag_add',),
    'strip': ('tag_del', 'role_del'),
    'caps': ('role_add',),
    'below': ('team_activity',),
    'member_role': ('teams_from_groups',),
    'group': ('teams_from_groups',),
    'parent': ('ca_sub', 'team_add', 'team_edit', 'team_del', 'teams_from_groups'),
}

# family: (the word of the options, the API's path, the words of one)
FAMILIES = {'issuer': ('source', 'sources', 'source'),
            'challenge': ('validation', 'validations', 'validation'),
            'target': ('target', 'targets', 'target'),
            'check': ('check', 'tests', 'test')}
CA_FORMATS = ('cert', 'cert-der', 'chain', 'crl', 'crl-der', 'p7b', 'bundle', 'csr', 'key',
              'p12', 'pfx')
CERT_SETS = ('names', 'issuer', 'challenge', 'key_type', 'key_type_alt', 'csr_from', 'auto_renew',
             'renew_days', 'reuse_key', 'tags', 'note', 'owner', 'enabled', 'challenge_map.NAME',
             'profile.KEY')


def add_args(p):
    g = p.add_argument_group('CERTIFICATES', 'Certificates kept, renewed and deployed by acme. '
                             'What the pages do, these do (docs/command-line.md); with --json '
                             'each answers JSON.')
    g.add_argument('--certs', action='store_true', help='every certificate (--search TEXT, --owner TEAM, '
                   '--issuer SOURCE)')
    g.add_argument('--cert', metavar='NAME', help='one certificate: its versions, deployments '
                   'and jobs')
    g.add_argument('--cert-add', metavar='NAME', help='a certificate to keep: --names, and '
                   '--issuer and --challenge (Let\'s Encrypt and this server\'s HTTP-01 when not '
                   'said); --set for more; issued by the next look, or --renew')
    g.add_argument('--cert-edit', metavar='NAME', help='change one: --names, --issuer, '
                   '--challenge, --key-type, --name NEW, --note, and --set KEY=VALUE for '
                   'auto_renew renew_days reuse_key tags owner enabled challenge_map.NAME '
                   'profile.KEY')
    g.add_argument('--cert-del', metavar='NAME', help='delete it, its versions and deployments '
                   '(--yes); with --revoke-first revoked at its CA first (--reason)')
    g.add_argument('--revoke-first', dest='revoke_first', action='store_true',
                   help='with --cert-del: revoked where it was issued, then deleted - a '
                   'revocation that fails keeps it (--cert-keep, or --cert-del again)')
    g.add_argument('--cert-keep', dest='cert_keep', metavar='NAME', help='keep one whose '
                   'revocation (to delete it) failed: back to valid, as before')
    g.add_argument('--approve', metavar='NAME', help='approve a certificate asked for on the '
                   'portal: it is issued now, the person who asked is told (--why)')
    g.add_argument('--decline', metavar='NAME', help='decline one asked for on the portal: '
                   '--why says why (the person who asked is told)')
    g.add_argument('--issuer', metavar='NAME', help='with --cert-add, --cert-edit: where it '
                   'comes from (acme --sources); with --certs: only those from it')
    g.add_argument('--challenge', metavar='NAME', help='with --cert-add, --cert-edit: how its '
                   'names are proved (acme --validations)')
    g.add_argument('--key-type', metavar='TYPE', help='with --cert-add, --cert-edit, '
                   '--selfsigned, --ca-create, --ca-sub, --ca-request: ec-256 ec-384 rsa-2048 '
                   'rsa-3072 '
                   'rsa-4096 ed25519')
    g.add_argument('--key-type-alt', metavar='TYPE|none', help='with --cert-add, --cert-edit: '
                   'a dual certificate - a twin of the same names with this key type too '
                   '(rsa-2048 beside ec-256, or ec-256 beside rsa-*), for clients that cannot '
                   'use ECDSA; none: no twin')
    g.add_argument('--csr-from', metavar='TARGET|none', help='with --cert-add, --cert-edit: the '
                   'key is made by that target\'s device (Lenovo XCC...): at every issue it is '
                   'asked for a new key and CSR, and the certificate goes there alone - acme '
                   'holds no key; none: acme makes the key again')
    g.add_argument('--renew', metavar='NAME|all', help='renew it now (all: every one due; with '
                   '--force every one acme can renew)')
    g.add_argument('--force', action='store_true', help='with --renew all: not only those due; '
                   'with --csr: a new request; with --acme-contact: on every ACME source; '
                   'with a target\'s or a test\'s delete: taken off everywhere first; with '
                   '--import --into, --csr-answer: a certificate of other names')
    g.add_argument('--deploy', metavar='NAME', help='run its deployments now')
    g.add_argument('--deploy-hold', nargs=2, metavar=('NAME', 'on|off'),
                   help='on: a new certificate of it is issued and kept, not deployed until '
                   '--deploy NAME (or Deploy now); off: deployed by itself again')
    g.add_argument('--revoke', metavar='NAME', help='revoke it where it was issued (--reason; '
                   '--reissue: a new one at once)')
    g.add_argument('--reissue', action='store_true', help='with --revoke: a new one issued at '
                   'once in its place (a new key), deployed where the revoked one is')
    g.add_argument('--reason', metavar='WHY', default=None, help='with --revoke, '
                   '--ca-revoke, --cert-del --revoke-first: unspecified keyCompromise '
                   'cACompromise affiliationChanged superseded cessationOfOperation '
                   'certificateHold privilegeWithdrawn (not with --ca-revoke) [unspecified; '
                   'cessationOfOperation with --cert-del]')
    g.add_argument('--csr', metavar='NAME|FILE', help='a request (CSR) for a certificate, for '
                   'an authority acme does not speak to: printed (or --out); with --ca-sign: '
                   'the CSR file to sign')
    g.add_argument('--csr-answer', nargs=2, metavar=('NAME', 'FILE'), help='the certificate '
                   'the authority sent back for that CSR')
    g.add_argument('--import', dest='import_file', metavar='FILE', help='a certificate from a '
                   'file (PEM, DER, PFX/P12, P7B, JKS...) - --name, --password, --owner, --note')
    g.add_argument('--into', metavar='CERT', help='with --import: a new version of this '
                   'certificate kept here (its names, its deployments), not a new one')
    g.add_argument('--name', metavar='NAME', help='with --import, --ca-import: the name it is '
                   'kept under; with --*-edit: its new name')
    g.add_argument('--password', action='store_true', help='with --import, --export, '
                   '--ca-import, --ca-export, --inspect: ask for the file\'s password (or '
                   'ACME_FILE_PASSWORD)')
    g.add_argument('--export', metavar='NAME', help='a certificate into a file: --format, --out')
    g.add_argument('--format', metavar='F', default='fullchain-pem', help='with --export: '
                   'cert-pem cert-der chain-pem fullchain-pem p7b key-pem key-rsa key-der '
                   'combined-pem pfx p12 p12-legacy jks [fullchain-pem]')
    g.add_argument('--variant', metavar='main|alt', default='main', help='with --export: of a '
                   'dual certificate the main one or its twin (alt; or ec, rsa) [main]')
    g.add_argument('--out', metavar='FILE', help='with --export, --csr, --ca-export, --ca-crl, '
                   '--ca-sign, --ca-request: where it goes (- for stdout)')
    g.add_argument('--selfsigned', metavar='NAME', help='a self-signed certificate for --names, '
                   'made now')
    g.add_argument('--jobs', action='store_true', help='the jobs, newest first (--limit)')
    g.add_argument('--job', metavar='ID', type=int, help='one job, every step (followed while it '
                   'runs)')
    g.add_argument('--job-stop', metavar='ID', type=int, help='stop a job that runs')
    g.add_argument('--acme-contact', metavar='MAIL', help='the contact e-mail of the ACME '
                   'sources that have none (Let\'s Encrypt mails about expiry and policy there)')
    g.add_argument('--check-names', metavar='N1,N2', help='before a certificate: what its names '
                   'need for validation and where (grouped by domain), each step checked now, '
                   'the exact records to create - nothing is changed (--issuer, --challenge)')
    g.add_argument('--cert-check', metavar='NAME', help='the same for a certificate acme keeps')
    g.add_argument('--dry-run', metavar='NAME|N1,N2', help='its validation tried for real '
                   'without a CA: a test record or file put in place, looked for from outside, '
                   'taken away (a job, followed; --issuer, --challenge for names)')
    g.add_argument('--run-plan', dest='run_plan', metavar='NAME', help='what happens: '
                   'everything a renewal of it would do, step by step - the key, the source, '
                   'each name\'s validation, each deployment, the tests - worked out without '
                   'doing any of it (nothing is changed or contacted)')
    g.add_argument('--inspect', metavar='FILE|-', help='show what a file holds - a '
                   'certificate, a chain, a CSR, a CRL, a key (never shown), PFX/P12, P7B, '
                   'JKS: each piece, and how the chain links (--password); nothing is kept')

    g = p.add_argument_group('CERTIFICATES: SOURCES, VALIDATIONS AND TARGETS',
                             'Where certificates come from (sources: issuers), how names are '
                             'proved (validations: challenges), where they go (targets). Each '
                             'is a module (acme --plugins); its settings are --set KEY=VALUE '
                             '(acme --plugin KIND lists them; a secret as KEY=- is asked for, '
                             'never shown).')
    g.add_argument('--sources', action='store_true', help='where certificates come from')
    g.add_argument('--validations', action='store_true', help='how names are proved')
    g.add_argument('--targets', action='store_true', help='where certificates go')
    g.add_argument('--tests', action='store_true', help='the tests of what the servers serve '
                   '(defined as targets are; --check-add NAME --kind https --set ...)')
    for fam, (word, _path, _one) in FAMILIES.items():
        g.add_argument('--%s-show' % word, dest='%s_show' % word, metavar='NAME',
                       help='one %s: its settings (secrets: eight dots and their last two)%s' % (
                           word, ' and its deployments' if fam == 'target' else ''))
        g.add_argument('--%s-add' % word, dest='%s_add' % word, metavar='NAME',
                       help='a new %s: --kind and --set KEY=VALUE' % word)
        g.add_argument('--%s-edit' % word, dest='%s_edit' % word, metavar='NAME',
                       help='change one: --set KEY=VALUE (the others kept), --name NEW, '
                            '--enabled on|off, --kind (its settings then from nothing)')
        g.add_argument('--%s-del' % word, dest='%s_del' % word, metavar='NAME',
                       help='delete one nothing uses (--yes)')
        if fam != 'target':
            g.add_argument('--%s-test' % word, dest='%s_test' % word, metavar='NAME',
                           help='try it, changing nothing (--set: with these over its own)')
        g.add_argument('--%s-action' % word, dest='%s_action' % word, nargs=2,
                       metavar=('NAME', 'ACTION'), help='one of its module\'s actions (acme '
                       '--plugin KIND says which), e.g. --validation-action web prepare')
        if fam != 'check':
            g.add_argument('--%s-list' % word, dest='%s_list' % word, nargs=2,
                           metavar=('NAME', 'FIELD'),
                           help='the list a field of its form picks from (the page\'s "Load '
                                'the list"), read-only; --set KEY=VALUE: the form\'s other '
                                'values (a deployment\'s options) over the saved ones')
        g.add_argument('--%s-discover' % word, dest='%s_discover' % word, metavar='NAME',
                       help='find its settings from the account (read-only): what the module '
                            'reads there, shown; --fill puts it into the settings left empty '
                            '(--set: sign-in over its own; NAME - with --kind: one not saved)')
        g.add_argument('--%s-default' % word, dest='%s_default' % word, metavar='NAME',
                       help='make it the default %s (%s); none: no default' % (
                           word, {'issuer': 'a new certificate comes from it',
                                  'challenge': 'a new ACME certificate is proved by it',
                                  'target': 'offered first for a new deployment',
                                  'check': 'offered first when a test is attached'}[fam]))
    g.add_argument('--fill', action='store_true',
                   help='with --*-discover: save what was found into the settings left empty '
                        '(a choice: the one picked); nothing set is replaced')
    g.add_argument('--validation-check', nargs=2, metavar=('NAME', 'HOST'),
                   help='HTTP-01 answered by acme: a probe token put in place and fetched at '
                        'http://HOST/.well-known/acme-challenge/ from here, step by step')
    g.add_argument('--target-test', metavar='NAME', help='try a target: reach it, sign in, '
                   'change nothing')
    g.add_argument('--target-agent', nargs='+', metavar='ARG',
                   help='NAME WHAT - the agent of a target "Server with acme-agent" '
                        '(docs/target-agent.md): show, code (a one-time join code), confirm FP '
                        '(the fingerprint `acme-agent join` printed), look (reach a passive one '
                        'now), policy (what it allows, as it last said), system (what it '
                        'told of its server: OS, addresses, memory, disks, uptime, clock; '
                        '--json), renew (its '
                        'certificate), update (to the signed agent this acme ships, where its '
                        'policy allows it; "all update": every agent it can), forget (--yes), '
                        'design show|text|forget (the policy designed in acme), adcs-templates '
                        '[HOST\\CA] (the Microsoft CAs and templates a Windows server\'s agent '
                        'reads; --json), discover [--kind K,K] (what services of the server use '
                        'certificates and which ones, read by its agent where its policy allows '
                        'it - allow discover; --json; "discover cached": the last one, not '
                        'asked again); '
                        '"enroll new" '
                        '(a company enrollment code: --title, --mode passive|active, --port, '
                        '--days, --most, --auto-confirm), "enroll list", "enroll revoke ID"; '
                        '"waiting" (every agent asking to join); 1.0.138: watch (its audit '
                        'chain, anomalies, what it serves, its keys), watch-set audit=on|off '
                        'anomaly=on|off health=on|off rotate=on|off rotate_days=N, audit-verify, '
                        'ack audit|anomaly, rotate [command|seal|both] (--yes), served; "all '
                        'keys" (every key\'s age), "all keys-rotate" (a new command key; --yes)')
    g.add_argument('--title', metavar='TEXT', default=None,
                   help='with --target-agent enroll new: what the enrollment code is called')
    g.add_argument('--mode', choices=('passive', 'active'), default=None,
                   help='with --target-agent enroll new: the mode of the servers joining with it '
                        '[passive]')
    g.add_argument('--most', type=int, metavar='N', default=None,
                   help='with --target-agent enroll new: how many servers may join with it [10]')
    g.add_argument('--auto-confirm', dest='auto_confirm', action='store_true',
                   help='with --target-agent enroll new: each server that joins with it is '
                        'confirmed at once, nobody comparing its fingerprint (off by default)')
    # 1.0.126: a team's devices and agents (docs/teams.md) - the pages could, the CLI could not
    g.add_argument('--owner', metavar='TEAM', default=None,
                   help='with --target-add, --target-edit: the team whose device it is (- or '
                        '"": acme\'s own); with --check-add, --check-edit: the team whose test it '
                        'is; with --cert-add, --cert-edit: the team it belongs '
                        'to (as --set owner=TEAM), with --import: the new one\'s; with --certs: '
                        'only the team\'s; with --target-agent enroll new: the servers '
                        'enrolling become that team\'s targets')
    for word in ('target', 'validation', 'check'):
        g.add_argument('--%s-key' % word, dest='%s_key' % word, nargs='+', metavar='ARG',
                       help='NAME WHAT - the SSH key of a %s, as the key card of the page: '
                            'make [ed25519|rsa4096], show, public (its public half; --out), '
                            'own FILE (a private key of your own; its passphrase from '
                            'ACME_KEY_PASSWORD), private (the private half; --out), forget '
                            '(--yes), try (a sign-in that changes nothing)' % word)
    g.add_argument('--kind', metavar='KIND', help='with --*-add, --*-edit: the module '
                   '(acme --plugins)')
    g.add_argument('--enabled', choices=('on', 'off'), help='with --*-edit, --deploy-edit, '
                   '--cert-edit: switched on or off')
    g.add_argument('--plugins', action='store_true', help='the modules: issuers, challenges, '
                   'targets (and those that did not load)')
    g.add_argument('--plugins-sync', dest='plugins_sync', metavar='NODE',
                   help='modules of your own: write the files NODE keeps in the database '
                        '(every node keeps what it has) into this node\'s ACME_PLUGINS folder - '
                        'after a copy was put back, or to make a second node the same; '
                        '--remove also takes away files here NODE does not have (root, --yes)')
    g.add_argument('--remove', action='store_true', help='with --plugins-sync')
    g.add_argument('--checks', nargs='?', const='*', metavar='CERT',
                   help='the tests attached to the certificates (to one): how each went last')
    g.add_argument('--check-run', dest='check_run', metavar='WHAT',
                   help='run attached tests now: an ID, cert:NAME, test:NAME or all - each '
                        'result said (a test switched off, or of a certificate switched off, '
                        'only when named by its ID); --report-to ADDR[,ADDR] / --sms-to NUM '
                        'send the report of them as Run the tests does')
    g.add_argument('--report-to', dest='report_to', metavar='ADDR',
                   help='with --check-run: mail the report to these addresses ("alerts": to '
                        'those of the alerts)')
    g.add_argument('--sms-to', dest='sms_to', metavar='NUM',
                   help='with --check-run: one line of the report by SMS to these numbers')
    g.add_argument('--check-after', dest='check_after', nargs=2, metavar=('ID', 'TARGETS'),
                   help='after which deployments an attached test runs: any, - (none: by its '
                        'schedule only), or targets of its certificate, comma separated')
    g.add_argument('--check-switch', dest='check_switch', nargs=2, metavar=('ID', 'on|off'),
                   help='switch an attached test off (or on) for its certificate only')
    g.add_argument('--check-attach', dest='check_attach', nargs='+', metavar=('CERT', 'TEST'),
                   help='attach tests (Certificates → Tests) to a certificate')
    g.add_argument('--check-detach', dest='check_detach', metavar='ID',
                   help='take an attached test off its certificate (acme --checks says the ID)')
    g.add_argument('--module-mark', dest='module_mark', nargs=2, metavar=('MODULE', 'STATE'),
                   help='mark a module: family/kind[@version] tested|works|problem|none '
                        '(--note WORDS) - e.g. target/netscaler@14.1 works')
    g.add_argument('--module-marks-export', dest='module_marks_export', action='store_true',
                   help='the marks set here as acmelib/plugins/verified.json takes them - '
                        'what a release ships as checked')
    g.add_argument('--plugin', metavar='KIND', help='one module: its fields (what --set takes), '
                   'those of a deployment, its actions and help (family/kind where two '
                   'families have the kind)')

    g = p.add_argument_group('CERTIFICATES: DEPLOYMENTS', 'One certificate on one target, with '
                             'the options there (--set: the target module\'s deploy fields).')
    g.add_argument('--deploys', nargs='?', const='*', metavar='CERT', help='the deployments '
                   '(of one certificate)')
    g.add_argument('--deploy-add', nargs=2, metavar=('CERT', 'TARGET'), help='put CERT on '
                   'TARGET from now on: --set KEY=VALUE, --enabled')
    g.add_argument('--deploy-edit', metavar='ID', type=int, help='change one: --set, --enabled')
    g.add_argument('--deploy-del', metavar='ID', type=int, help='take one away (the device keeps '
                   'what it has; --yes)')
    g.add_argument('--deploy-run', metavar='ID', type=int, help='run one now (forced)')
    g.add_argument('--deploy-preview', dest='deploy_preview', metavar='ID', type=int,
                   help='what it would write - each file with its path, size and mode - and '
                   'the ACME_* variables its script is given, worked out by its module '
                   '(nothing is sent; --set KEY=VALUE: with these options over its own)')
    g.add_argument('--deploy-dry-run', dest='deploy_dry_run', metavar='ID', type=int,
                   help='test it: the files written into a temporary folder on the target, '
                   'the script run there with ACME_DRY_RUN=1, the folder deleted - nothing is '
                   'put in place, reloaded or restarted (--set: with these options)')

    g = p.add_argument_group('CERTIFICATES: AUTHORITIES OF ACME\'S OWN')
    g.add_argument('--cas', action='store_true', help='acme\'s own certificate authorities')
    g.add_argument('--ca-show', metavar='CA', help='one authority and what it signed')
    g.add_argument('--ca-create', metavar='NAME', help='a new root authority: --subject, '
                   '--key-type, --days; --set crl_days crl_url aia_url ocsp_url path_len '
                   'name_constraints')
    g.add_argument('--ca-sub', metavar='NAME', help='a new intermediate under --parent (as '
                   '--ca-create)')
    g.add_argument('--parent', metavar='CA', help='with --ca-sub: the authority that signs it; '
                   'with --team-add/-edit: the team it is under (- the top level), with '
                   '--team-del: where the teams below it go')
    g.add_argument('--subject', metavar='DN', help='with --ca-create, --ca-sub, --ca-request: '
                   '"CN=Example '
                   'Root,O=Example"')
    g.add_argument('--ca-import', metavar='FILE', help='an authority from a file (PEM or PFX, '
                   'with its key; --key FILE, --name, --password)')
    g.add_argument('--key', metavar='FILE', help='with --ca-import: its key, in a file of its '
                   'own (password: ACME_KEY_PASSWORD)')
    g.add_argument('--ca-revoke', nargs=2, metavar=('CA', 'SERIAL'), help='revoke what it signed '
                   '(--reason); its CRL is made anew with it')
    g.add_argument('--ca-unrevoke', nargs=2, metavar=('CA', 'SERIAL'), help='release a '
                   'certificate it put on hold (--ca-revoke --reason certificateHold); out of '
                   'its CRL again')
    g.add_argument('--ca-crl', metavar='CA', help='a new CRL, printed (or --out)')
    g.add_argument('--ca-export', metavar='CA', help='into a file: --what, --out [--password]')
    g.add_argument('--what', metavar='FORMAT', default='cert', help='with --ca-export: %s '
                   '[cert]' % ' '.join(CA_FORMATS))
    g.add_argument('--ca-sign', metavar='CA', help='sign a CSR from elsewhere: --csr FILE '
                   '[--days] [--set eku=serverAuth,clientAuth] [--out]')
    g.add_argument('--ca-del', metavar='CA', help='delete an authority no source uses (--yes)')
    g.add_argument('--ca-default', metavar='CA', help='make it the default authority (offered '
                   'first for an own-CA source and for signing a CSR); none: no default')
    g.add_argument('--ca-publish', nargs=2, metavar=('CA', 'on|off'), help='its CRL and '
                   'certificate published on acme at /pki/ (port 80), or not')
    g.add_argument('--ca-pki-urls', metavar='CA', help='acme\'s own /pki/ addresses put into '
                   'what it signs from now on (CRL and CA certificate)')
    g.add_argument('--ca-pki-check', metavar='CA', help='its published CRL and certificate '
                   'fetched over HTTP from here and checked with openssl')
    g.add_argument('--ca-edit', metavar='CA', help='change what is not in its certificate: '
                   '--set name= days_default= crl_days= crl_url= aia_url= ocsp_url= (own: '
                   'acme\'s own; for what it signs from now on) note= disabled=yes|no eku=')
    g.add_argument('--ca-renew', metavar='CA', help='its certificate made again with the same '
                   'key and subject: [--days N] [--path-len N|none] [--name-constraints '
                   'LIST|none]; what it signed stays valid')
    g.add_argument('--path-len', metavar='N', help='with --ca-renew: its new path length '
                   '(none: no limit; left out: as it is)')
    g.add_argument('--name-constraints', metavar='LIST', help='with --ca-renew: e.g. '
                   '"corp.example,IP:10.0.0.0/8,!DNS:bad.corp.example" (none: none; left out: '
                   'as they are)')
    g.add_argument('--ca-versions', metavar='CA', help='every certificate it has had')
    g.add_argument('--ca-install-cert', nargs=2, metavar=('CA', 'FILE'), help='the certificate '
                   'a CA elsewhere signed for it (its first, or a renewal\'s answer)')
    g.add_argument('--ca-request', metavar='NAME', help='a new intermediate whose certificate a '
                   'CA elsewhere signs (AD CS: the SubCA template): its key made here, its '
                   'request printed (or --out); --subject, --key-type, --set as --ca-create; '
                   'then --ca-install-cert')

    g = p.add_argument_group('CERTIFICATES: ACME\'S OWN DNS SERVER')
    g.add_argument('--dns-records', action='store_true', help='what acme\'s own DNS server '
                   'answers')
    g.add_argument('--dns-add', nargs=3, metavar=('NAME', 'TYPE', 'VALUE'), help='a record of '
                   'your own (@ for the zone; --ttl, --note)')
    g.add_argument('--ttl', type=int, metavar='S', help='with --dns-add: its TTL')
    g.add_argument('--dns-del', nargs='+', metavar='ID|NAME', help='take a record away: its id, '
                   'or NAME [TYPE [VALUE]] (--yes for more than one)')

    # Settings → DNS (acmelib/certs/api_dnssets.py, docs/dns-sets.md)
    g = p.add_argument_group('DNS SETS', 'Named sets of DNS servers, and which of them each '
                             'function of acme asks (Settings → DNS).')
    g.add_argument('--dns-sets', action='store_true', help='every set, and the set of each '
                   'function')
    g.add_argument('--dns-set-add', metavar='NAME', help='a new set: --servers ADDR,ADDR '
                   '(ADDR:PORT, [IPv6]:PORT), --protocol udp|tcp|dot, --tls-name, '
                   '--dns-timeout S, --note')
    g.add_argument('--dns-set-edit', metavar='NAME', help='change one: the same, --name NEW')
    g.add_argument('--dns-set-del', metavar='NAME', help='delete one (the functions it was '
                   'chosen for go back to their default)')
    g.add_argument('--dns-set-test', nargs='+', metavar='ARG', help='NAME QNAME [TYPE]: a name '
                   'looked up through a set (A AAAA TXT CNAME NS MX SOA ...), every server')
    g.add_argument('--dns-assign', nargs=2, metavar=('FUNCTION', 'SET'), help='a function '
                   '(validation public apis targets acme mail) asks SET; SET default: its default')
    g.add_argument('--servers', metavar='ADDR,ADDR', help='with --dns-set-add/-edit')
    g.add_argument('--protocol', choices=('udp', 'tcp', 'dot'), help='with --dns-set-add/-edit')
    g.add_argument('--tls-name', metavar='NAME', help='with --protocol dot: the server\'s name')
    g.add_argument('--dns-timeout', metavar='S', type=float, help='with --dns-set-add/-edit')

    # Settings → Owners and teams (acmelib/certs/api_teams.py, docs/teams.md)
    from acmelib.certs import api_teams
    api_teams.add_args(p)
    # Search, the expiry calendar, request profiles from a template (1.0.140, cli_ui.py)
    from acmelib.certs import cli_ui
    cli_ui.add_args(p)
    # What target agents deploy, where their keys are made (1.0.140, api_agentkeys.py)
    from acmelib.certs import api_agentkeys
    api_agentkeys.add_args(p)


def asked(args):
    return any(getattr(args, k, None) not in (None, False, '') for k in MINE)


# ---------------------------------------------------------------------------
class _Daemon(object):
    """What a route asks of the daemon: the store (and the reader)."""
    def __init__(self, store):
        self.store = store
        self.stop_flag = __import__('threading').Event()

    def reader(self):
        return self.store


def _when(ts, fmt='%Y-%m-%d %H:%M'):
    if not ts:
        return '-'
    try:
        return time.strftime(fmt, time.localtime(float(ts)))
    except (TypeError, ValueError):
        return str(ts)


def _onoff(v):
    return 'on' if v not in (0, '0', False, None) else 'off'


# every verb, said alike whether none or a wrong one was given (hunt w2: the first left out
# watch, watch-set, audit-verify, ack, rotate, served and "all keys")
TARGET_AGENT_USAGE = ('acme: --target-agent NAME show|code|confirm FP|look|policy|system|renew|'
                      'update|forget|design|adcs-templates|discover|watch|watch-set|'
                      'audit-verify|ack|rotate|served (or: all update|keys|keys-rotate; '
                      'enroll new|list|revoke; waiting)')

def _short(v, most=60):
    if isinstance(v, (list, tuple)):
        v = ', '.join(str(x) for x in v)
    elif isinstance(v, dict):
        v = json.dumps(v, ensure_ascii=False)
    v = str(v if v is not None else '')
    v = v.replace('\n', ' ')
    return v if len(v) <= most else v[:most - 1] + '…'


TRUE = ('1', 'true', 'yes', 'on', 'y')
FALSE = ('0', 'false', 'no', 'off', 'n', '')


def shown(f, cfg):
    """Is the field asked for, with these settings (its show_if)?"""
    cond = f.get('show_if') or {}
    for k, want in cond.items():
        v = cfg.get(k)
        if isinstance(v, bool):
            v = '1' if v else '0'
        if str(v if v is not None else '') not in [str(x) for x in (want or [])]:
            return False
    return True


def field_value(f, raw, cur=None):
    """One --set value made what the field's type wants - or SystemExit saying why."""
    t = f.get('type') or 'text'
    k = f['key']
    if t == 'number':
        try:
            n = float(raw)
        except ValueError:
            raise SystemExit('acme: %s is a number, not %r' % (k, raw))
        if n != n or n in (float('inf'), float('-inf')):
            # nan and inf (1.0.119): a traceback, or "cannot convert float NaN to integer"
            raise SystemExit('acme: %s is a number, not %r' % (k, raw))
        if 'min' in f and f['min'] is not None and n < float(f['min']):
            raise SystemExit('acme: %s: at least %s' % (k, f['min']))
        if 'max' in f and f['max'] is not None and n > float(f['max']):
            raise SystemExit('acme: %s: at most %s' % (k, f['max']))
        return int(n) if n == int(n) else n
    if t == 'bool':
        low = str(raw).strip().lower()
        if low in TRUE:
            return True
        if low in FALSE:
            return False
        raise SystemExit('acme: %s is on or off (yes/no, 1/0), not %r' % (k, raw))
    if t == 'select':
        opts = [str(o[0]) for o in (f.get('options') or [])]
        if opts and str(raw) not in opts and not (raw == '' and not f.get('required')):
            raise SystemExit('acme: %s is one of: %s' % (k, ', '.join(opts)))
        return str(raw)
    if t == 'list':
        s = str(raw)
        parts = s.split('\n') if '\n' in s else s.split(',')
        return [x.strip() for x in parts if x.strip()]
    return str(raw)


def as_list(v):
    if v in (None, ''):
        return []
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v]
    return [x.strip() for x in re.split(r'[\n,]+', str(v)) if x.strip()]


class Cli(object):
    WHO = 'command line'

    def __init__(self, args):
        from acmelib import engine as E
        self.E = E
        self.args = args
        self.pal = E.TABLE_PAL or E.Palette(False)
        self.json = bool(getattr(args, 'json', False))
        self.files = {}

    def open(self):
        E = self.E
        self.store = E.cli_store()
        from acmelib.certs import api  # noqa: F401  (the routes)
        from acmelib.certs import defaults, jobs, notices, renewer
        notices.install(renewer)
        defaults.ensure(self.store)
        self.d = _Daemon(self.store)
        jobs.CLI_PROCESS = True         # its pool's jobs marked as this process's (1.0.102)

    def api(self, method, path, body=None, args=None):
        return self.E.cli_api(self.d, self.WHO, method, path, body=body, args=args)

    def out(self, data):
        print(json.dumps(data, indent=2, default=str, ensure_ascii=False))

    def table(self, rows, heads):
        print(self.E.table(rows, heads))

    def done(self, words, data=None, ok=True):
        if self.json:
            self.out(data if data is not None else {'ok': ok, 'message': words})
        else:
            print(self.pal.ok_line(words) if ok else self.pal.bad_line(words))
        return 0 if ok else 1

    def kv(self, pairs, width=16):
        for k, v in pairs:
            if v in (None, '', [], {}):
                continue
            print('  %s %s' % (self.pal.info(('%-' + str(width) + 's') % k), _short(v, 200)))

    def echo(self, step):
        t, level, words = step
        p = self.pal
        tone = {'ok': p.good, 'warn': p.warn, 'bad': p.bad, 'debug': p.dim}.get(level, str)
        mark = {'ok': '✔', 'warn': '!', 'bad': '✘', 'debug': '·'}.get(level, ' ') if p.on else \
            {'ok': '[ ok ]', 'warn': '[warn]', 'bad': '[fail]', 'debug': '[ .. ]'}.get(level,
                                                                                       '      ')
        print('  %s %s %s' % (p.dim(time.strftime('%H:%M:%S', time.localtime(t))), tone(mark),
                              tone(words) if level in ('bad', 'warn') else words))
        sys.stdout.flush()

    def cert_ref(self, name):
        from acmelib.certs import store as S
        row = S.cert_get(self.store, name)
        if not row:
            raise SystemExit('acme: there is no certificate %s (acme --certs)' % name)
        return row

    def sure(self, what):
        self.E.cli_sure(self.args, what)

    # ---- files: read as whoever typed it, before the service's account takes over ----------
    def _read(self, path, most=20 << 20):
        try:
            with open(path, 'rb') as f:
                data = f.read(most + 1)
        except OSError as e:
            raise SystemExit('acme: %s' % e)
        if len(data) > most:
            raise SystemExit('acme: %s is far bigger than a certificate file' % path)
        return data

    def read_files(self):
        a = self.args
        for one in a.set or []:
            k, _, v = one.partition('=')
            if v.startswith('@file:'):
                self.files[v[6:]] = self._read(v[6:]).decode('utf-8', 'replace')
        for path in (a.import_file, a.ca_import, a.key, (a.csr_answer or [None, None])[1],
                     a.csr if a.ca_sign else None,
                     a.inspect if getattr(a, 'inspect', None) not in (None, '-') else None,
                     (getattr(a, 'ca_install_cert', None) or [None, None])[1]):
            if path:
                self.files[path] = self._read(path)

    # ---- --set KEY=VALUE against a module's fields ----------------------------------------
    def sets(self):
        """[(key, op, value)] of --set: op '=' '+=' '-='."""
        self.sets_used = True
        out = []
        for one in self.args.set or []:
            m = re.match(r'^([A-Za-z0-9_.-]{1,80}?)([+-]?=)(.*)\Z', one, re.S)
            if not m:
                raise SystemExit('acme: --set takes KEY=VALUE (KEY+=VALUE adds to a list)')
            out.append((m.group(1), m.group(2), m.group(3)))
        return out

    def secret(self, key, v):
        E = self.E
        if v == '-':
            return E.ask_secret_value(key)
        if v == '@env':
            env = 'ACME_VALUE_' + re.sub(r'[^A-Za-z0-9]', '_', key).upper()
            if env not in os.environ:
                raise SystemExit('acme: %s=@env, and %s is not set - nothing saved' % (key, env))
            return os.environ[env]
        if v.startswith('@file:'):
            return self.files.get(v[6:], '')
        if v == '':
            return ''
        E.not_on_command_line(key, v, '--set %s=- asks for it (or reads one line of stdin, or '
                              'ACME_VALUE_%s)' % (key, key.upper()))
        return v

    def module_config(self, fields, cur=None, adding=False, what='', sets=None, need=True):
        """The settings of a module (or a deployment's options): what is set now
        (`cur`, secrets "" = kept) with --set over it, each checked against the
        module's fields. SystemExit says what is wrong."""
        fields = list(fields or [])
        by_key = {f['key']: f for f in fields}
        cfg = dict(cur or {})
        given = set()
        for k, op, v in (self.sets() if sets is None else sets):
            f = by_key.get(k)
            if f is None:
                raise SystemExit('acme: %s has no setting %s - it has: %s' % (
                    what or 'that module', k, ', '.join(by_key) or 'none'))
            if f.get('type') == 'secret' or (f.get('secret') and not v.startswith('@file:')):
                if op != '=':
                    raise SystemExit('acme: %s is a secret: %s=- asks for it' % (k, k))
                cfg[k] = self.secret(k, v)
            else:
                if v.startswith('@file:'):
                    v = self.files.get(v[6:], '')
                elif v in ('-', '@env') and f.get('type') in ('pem', 'textarea', 'text'):
                    v = self.secret(k, v)
                if op == '=':
                    cfg[k] = field_value(f, v)
                else:
                    if f.get('type') != 'list':
                        raise SystemExit('acme: %s is not a list: %s=VALUE' % (k, k))
                    have = as_list(cfg.get(k))
                    add = field_value(f, v)
                    cfg[k] = have + [x for x in add if x not in have] if op == '+=' else \
                        [x for x in have if x not in add]
            given.add(k)
        if adding:
            # A choice that fills others in (`fills`), as the page does.
            for f in fields:
                fills = f.get('fills') or {}
                if f['key'] in given and fills.get(str(cfg.get(f['key']))):
                    for k, v in fills[str(cfg[f['key']])].items():
                        if k not in given:
                            cfg[k] = v
        missing = []
        for f in fields if need else ():
            if not f.get('required') or not shown(f, cfg):
                continue
            v = cfg.get(f['key'])
            if (f.get('type') == 'secret' or f.get('secret')) and (
                    v == '' or self.E.is_masked(v)) and f['key'] in (cur or {}).get(
                    '__secret_set__', ()):
                continue
            if v in (None, '', []) and f.get('default') in (None, '', []):
                missing.append(f['key'])
        if missing:
            raise SystemExit('acme: %s needs %s (--set %s=...)' % (
                what or 'it', ', '.join(missing), missing[0]))
        cfg.pop('__secret_set__', None)
        return cfg

    def noted(self, path):
        """What an option that saves without a route changes, written down as a route's change
        is - the history and the trash (1.0.140: --team-del, --tag-del, --role-del and
        --dns-set-del were gone for good, and no change of them was in the history)."""
        from acmelib.certs import history as H
        h = self.E.CliApiHandler(self.d, self.WHO, {}, {}, path)
        return H.acting(h, h.me(), 'POST', path)

    # ---- the options -------------------------------------------------------------------
    def run(self):
        a = self.args
        self.read_files()
        self.open()
        if any(getattr(a, k, None) not in (None, False, '') for k in (
                'dns_sets', 'dns_set_add', 'dns_set_edit', 'dns_set_del', 'dns_set_test',
                'dns_assign')):
            from acmelib.certs import api_dnssets
            with self.noted('/api/dnssets/save'):
                return api_dnssets.cli(self)
        if any(getattr(a, k, None) not in (None, False, '') for k in (
                'teams', 'team_add', 'team_edit', 'team_del', 'tag_add', 'tag_del',
                'teams_adopt', 'roles', 'role_add', 'role_del', 'team_access',
                'team_activity', 'teams_from_groups', 'team_show')):
            from acmelib.certs import api_teams
            with self.noted('/api/teams/save'):
                return api_teams.cli(self)
        from acmelib.certs import cli_ui
        if any(getattr(a, k, None) not in (None, False, '') for k in cli_ui.KEYS):
            return cli_ui.cli(self)
        from acmelib.certs import api_agentkeys
        if any(getattr(a, k, None) not in (None, False, '') for k in api_agentkeys.KEYS):
            return api_agentkeys.cli(self)
        if getattr(a, 'target_agent', None):
            return self.target_agent(a.target_agent)
        for fam, word in (('target', 'target'), ('challenge', 'validation'), ('check', 'check')):
            if getattr(a, '%s_key' % word, None):
                from acmelib.certs import api_sshkeys
                return api_sshkeys.cli(self, fam, getattr(a, '%s_key' % word))
        for fam, (word, _p, _o) in FAMILIES.items():
            if getattr(a, '%s_add' % word, None):
                return self.fam_add(fam, getattr(a, '%s_add' % word))
            if getattr(a, '%s_edit' % word, None):
                return self.fam_edit(fam, getattr(a, '%s_edit' % word))
            if getattr(a, '%s_del' % word, None):
                return self.fam_del(fam, getattr(a, '%s_del' % word))
            if getattr(a, '%s_action' % word, None):
                return self.fam_action(fam, *getattr(a, '%s_action' % word))
            if getattr(a, '%s_list' % word, None):
                return self.fam_list(fam, *getattr(a, '%s_list' % word))
            if getattr(a, '%s_discover' % word, None):
                return self.fam_discover(fam, getattr(a, '%s_discover' % word))
            if fam != 'target' and getattr(a, '%s_test' % word, None):
                return self.fam_test(fam, getattr(a, '%s_test' % word))
            if getattr(a, '%s_default' % word, None) is not None:
                return self.fam_default(fam, getattr(a, '%s_default' % word))
            if getattr(a, '%s_show' % word, None):
                return self.fam_show(fam, getattr(a, '%s_show' % word))
        if getattr(a, 'checks', None):
            return self.checks_list()
        if getattr(a, 'validation_check', None):
            return self.validation_check(*a.validation_check)
        if getattr(a, 'ca_default', None) is not None:
            return self.ca_default()
        for key in ('ca_edit', 'ca_renew', 'ca_versions', 'ca_install_cert'):
            if getattr(a, key, None):
                from acmelib.certs import api_cas
                ref = getattr(a, key)
                if key == 'ca_install_cert':
                    return api_cas.cli_install(self, ref[0], ref[1])
                return getattr(api_cas, 'cli_' + key[3:])(self, ref)
        steps = [('cert_add', self.cert_add), ('cert_edit', self.cert_edit),
                 ('cert_del', self.cert_del), ('selfsigned', self.selfsigned),
                 ('ca_create', self.ca_create), ('ca_sub', self.ca_create),
                 ('ca_import', self.ca_import), ('ca_revoke', self.ca_revoke),
                 ('ca_unrevoke', self.ca_unrevoke),
                 ('ca_crl', self.ca_crl), ('ca_export', self.ca_export),
                 ('ca_sign', self.ca_sign), ('ca_del', self.ca_del), ('ca_show', self.ca_show),
                 ('ca_publish', self.ca_publish), ('ca_pki_urls', self.ca_pki_urls),
                 ('ca_pki_check', self.ca_pki_check), ('ca_request', self.ca_request),
                 ('import_file', self.do_import), ('renew', self.renew),
                 ('revoke', self.revoke), ('csr_answer', self.csr_answer), ('csr', self.csr),
                 ('cert_keep', self.cert_keep), ('approve', self.approve),
                 ('decline', self.decline),
                 ('run_plan', self.run_plan), ('inspect', self.inspect),
                 ('deploy_preview', self.deploy_preview),
                 ('deploy_dry_run', self.deploy_dry_run),
                 ('deploy_add', self.deploy_add), ('deploy_edit', self.deploy_edit),
                 ('deploy_del', self.deploy_del), ('deploy_run', self.deploy_run),
                 ('deploy', self.deploy), ('deploy_hold', self.deploy_hold), ('deploys', self.deploys), ('export', self.export),
                 ('target_test', self.target_test), ('job_stop', self.job_stop),
                 ('job', self.job), ('cert', self.cert), ('certs', self.certs),
                 ('cas', self.cas), ('jobs', self.jobs), ('plugin', self.plugin),
                 ('plugins', self.plugins), ('plugins_sync', self.plugins_sync),
                 ('module_mark', self.module_mark), ('check_run', self.check_run),
                 ('check_attach', self.check_attach), ('check_detach', self.check_detach),
                 ('check_after', self.check_after), ('check_switch', self.check_switch),
                 ('module_marks_export', self.module_marks_export), ('dns_add', self.dns_add), ('dns_del', self.dns_del),
                 ('dns_records', self.dns), ('acme_contact', self.acme_contact),
                 ('check_names', self.check_names), ('cert_check', self.cert_check),
                 ('dry_run', self.dry_run)]
        for key, fn in steps:
            if getattr(a, key, None) not in (None, False, ''):
                return fn()
        if a.sources or a.validations or a.targets or getattr(a, 'tests', False):
            return self.family('issuer' if a.sources else 'challenge' if a.validations
                               else 'check' if getattr(a, 'tests', False) else 'target')
        return None

    # ---- certificates ----------------------------------------------------------------------
    def certs(self):
        # --owner TEAM and --issuer SOURCE: the list's own filters, as the page's (hunt R t10:
        # both were taken and every certificate listed)
        got = self.api('GET', '/api/certs', args={'search': self.args.search or '',
                                                  'owner': (self.args.owner or '').strip(),
                                                  'issuer': (self.args.issuer or '').strip(),
                                                  'per': '1000'})
        if self.json:
            self.out(got)
            return 0
        rows = []
        for r in got['rows']:
            dl = r.get('days_left')
            rows.append([r['name'], r.get('state') or '', '-' if dl is None else '%d d' % dl,
                         _when(r.get('not_after'), '%Y-%m-%d'), r.get('issuer') or '-',
                         'auto' if r.get('auto_renew') else 'by hand',
                         ('%d (%d failed)' % (r['deploys'], r['deploys_failed'])
                          if r.get('deploys_failed') else str(r.get('deploys') or 0)),
                         ', '.join(r.get('names') or [])[:60]])
        self.table(rows, ['certificate', 'state', 'left', 'ends', 'issuer', 'renewed',
                          'deploys', 'names'])
        print(self.pal.dim('  %d certificate(s)' % got['total']))
        self.contact_hint()
        return 0

    def contact_hint(self):
        from acmelib.certs import defaults
        miss = defaults.contact_missing(self.store)
        if miss and not self.json:
            print(self.pal.dim('  %s %s no contact e-mail: acme --acme-contact you@example.com '
                               '(the CA mails about expiry and policy there)' % (
                                   ', '.join(miss), 'has' if len(miss) == 1 else 'have')))

    def cert(self):
        row = self.cert_ref(self.args.cert)
        got = self.api('GET', '/api/certs/one', args={'id': str(row['id'])})
        if self.json:
            self.out(got)
            return 0
        c = got['cert']
        p = self.pal
        print(p.head(c['name']) + '  ' + self.E.tone_cell(str(c.get('state') or ''), p))
        for k, v in (('names', ', '.join(c.get('names') or [])), ('key type', c.get('key_type')),
                     ('issuer', c.get('issuer') or '(none: imported)'),
                     ('challenge', c.get('challenge') or '-'),
                     ('challenge map', json.dumps(c.get('challenge_map') or {}) if c.get(
                         'challenge_map') else ''),
                     ('renewed', 'by itself, %s days before the end' % (
                         c.get('renew_days') or self.E.CONFIG.get('certs_renew_days'))
                      if c.get('auto_renew') else 'by hand'),
                     ('reuse key', 'yes' if c.get('reuse_key') else ''),
                     ('key made by', 'the device of %s (acme holds no key)' % c['csr_from']
                      if c.get('csr_from') else ''),
                     ('profile', json.dumps(c.get('profile')) if c.get('profile') else ''),
                     ('subject', c.get('subject_dn')), ('issued by', c.get('issuer_dn')),
                     ('serial', c.get('serial')), ('sha-256', c.get('fingerprint')),
                     ('valid', '%s - %s' % (_when(c.get('not_before')), _when(c.get('not_after')))
                      if c.get('not_after') else ''),
                     ('days left', c.get('days_left')), ('version', c.get('version')),
                     ('twin', self._twin_words(c)),
                     ('last error', c.get('last_error')),
                     ('next try', _when(c.get('next_try')) if c.get('next_try') else ''),
                     ('due', c.get('due')), ('owner', c.get('owner')), ('note', c.get('note')),
                     ('tags', ', '.join(c.get('tags') or [])),
                     ('switched', 'off' if not c.get('enabled', 1) else ''),
                     ('deploy hold', ('the new one waits for --deploy' if (c.get('deploy_hold') or
                                                                          {}).get('now') else
                                      'on: a new one waits for --deploy')
                      if c.get('deploy_hold') else '')):
            if v not in (None, '', []):
                print('  %s %s' % (p.info('%-14s' % k), v))
        if got['versions']:
            print(p.head('\nversions'))
            self.table([[v['version'], _when(v['created']), v.get('why') or '',
                         v.get('serial') or '', _when(v.get('not_after'), '%Y-%m-%d'),
                         ('twin ' if v.get('variant') == 'alt' else '') +
                         ('revoked' if v.get('revoked') else '')] for v in got['versions']],
                       ['v', 'made', 'why', 'serial', 'ends', ''])
        if got['deploys']:
            print(p.head('\ndeployments'))
            self._deploy_table(got['deploys'], cert=False)
        if got['jobs']:
            print(p.head('\njobs'))
            self._job_table(got['jobs'][:10])
        return 0

    @staticmethod
    def _twin_words(c):
        """The twin of a dual certificate, in one line."""
        if not c.get('key_type_alt'):
            return ''
        alt = [v for v in c.get('variants') or [] if v.get('variant') == 'alt']
        alt = alt[0] if alt else {}
        if not alt.get('issued'):
            return '%s - not issued yet%s' % (c['key_type_alt'], (': ' + alt['error'])
                                              if alt.get('error') else '')
        return '%s, version %s, serial %s, until %s%s%s' % (
            c['key_type_alt'], alt.get('version'), alt.get('serial') or '?',
            _when(alt.get('not_after'), '%Y-%m-%d'),
            ', sha-256 %s' % alt['fingerprint'] if alt.get('fingerprint') else '',
            ' - FAILED: %s' % alt['error'] if alt.get('state') == 'failed' else '')

    def _cert_body(self, row=None):
        """--names, --issuer, --challenge, --key-type, --name, --note, --enabled
        and --set KEY=VALUE as the fields of /api/certs/save."""
        a = self.args
        b = {}
        if a.names:
            b['names'] = [n.strip() for n in a.names.split(',') if n.strip()]
        if a.issuer is not None:
            b['issuer'] = a.issuer
        if a.challenge is not None:
            b['challenge'] = a.challenge
        if a.key_type:
            b['key_type'] = a.key_type
        if getattr(a, 'key_type_alt', None) is not None:
            b['key_type_alt'] = '' if a.key_type_alt.strip().lower() in ('none', '-', '') \
                else a.key_type_alt.strip()
        if getattr(a, 'csr_from', None) is not None:
            b['csr_from'] = '' if a.csr_from.strip().lower() in ('none', '-', '') \
                else a.csr_from.strip()
        if row is not None and a.name:
            b['name'] = a.name
        if a.note or (row is not None and any(x == '--note' or x.startswith('--note=')
                                              for x in sys.argv[1:])):
            b['note'] = a.note or ''            # "" takes it away (1.0.80)
        if a.enabled:
            b['enabled'] = 1 if a.enabled == 'on' else 0
        if getattr(a, 'owner', None) is not None:
            # --owner TEAM of a certificate, as of a target (hunt R t7: taken since 1.0.126 for
            # targets and silently left out here - "added" with no owner, or "nothing to change")
            b['owner'] = '' if a.owner.strip() in ('', '-') else a.owner.strip()
        cur = None
        if row is not None:
            cur = self.api('GET', '/api/certs/one', args={'id': str(row['id'])})['cert']
        for k, op, v in self.sets():
            if k in ('auto_renew', 'reuse_key', 'enabled'):
                low = v.strip().lower()
                if low not in TRUE + FALSE:
                    raise SystemExit('acme: %s is on or off' % k)
                b[k] = 1 if low in TRUE else 0
            elif k == 'renew_days':
                if v.strip() in ('', '0'):
                    b[k] = None
                elif not v.strip().isdigit():
                    raise SystemExit('acme: renew_days is a number of days (0: the setting\'s)')
                else:
                    b[k] = int(v)
            elif k in ('names', 'tags'):
                have = list((cur or {}).get(k) or []) if op != '=' else []
                vals = as_list(v)
                b[k] = have + [x for x in vals if x not in have] if op != '-=' else \
                    [x for x in list((cur or {}).get(k) or []) if x not in vals]
            elif k in ('issuer', 'challenge', 'key_type', 'note', 'owner'):
                b[k] = v
            elif k in ('key_type_alt', 'csr_from'):
                b[k] = '' if v.strip().lower() in ('none', '-', '') else v.strip()
            elif k.startswith('challenge_map.') and len(k) > 14:
                cmap = b.setdefault('challenge_map', dict((cur or {}).get('challenge_map') or {}))
                if v:
                    cmap[k[14:]] = v
                else:
                    cmap.pop(k[14:], None)
            elif k.startswith('profile.') and len(k) > 8:
                prof = b.setdefault('profile', dict((cur or {}).get('profile') or {}))
                path = k[8:].split('.')
                at = prof
                for part in path[:-1]:
                    at = at.setdefault(part, {}) if isinstance(at.get(part, {}), dict) else {}
                last = path[-1]
                if v == '':
                    at.pop(last, None)
                elif last in ('eku',) or op != '=':
                    at[last] = as_list(v)
                elif last in ('must_staple',):
                    at[last] = v.strip().lower() in TRUE
                elif last == 'days' and v.strip().isdigit():
                    at[last] = int(v)
                else:
                    at[last] = v
            else:
                raise SystemExit('acme: a certificate has no %s - --set takes %s' % (
                    k, ' '.join(CERT_SETS)))
        return b

    def cert_add(self):
        a = self.args
        b = self._cert_body()
        b['name'] = a.cert_add
        b.setdefault('names', [])
        b.setdefault('key_type', 'ec-256')
        b.setdefault('auto_renew', 1)
        got = self.api('POST', '/api/certs/save', body=b)
        from acmelib.certs import store as S
        row = S.cert_get(self.store, got['id']) or {}
        if self.json:
            self.out(dict(got, issuer=row.get('issuer'), challenge=row.get('challenge')))
        else:
            print(self.pal.ok_line('%s added (id %s, from %s%s) - acme --renew %s issues it now'
                                   % (a.cert_add, got['id'], row.get('issuer') or 'nowhere yet',
                                      ', proved by %s' % row['challenge'] if row.get('challenge')
                                      else '', a.cert_add)))
            self.contact_hint()
        return 0

    def cert_edit(self):
        row = self.cert_ref(self.args.cert_edit)
        b = self._cert_body(row)
        if not b:
            raise SystemExit('acme: nothing to change - --names, --issuer, --challenge, '
                             '--key-type, --key-type-alt, --csr-from, --name, --note, --enabled, '
                             '--owner, --set %s' % ' '.join(
                                 CERT_SETS))
        b['id'] = row['id']
        got = self.api('POST', '/api/certs/save', body=b)
        rc = self.done('%s changed: %s' % (b.get('name') or row['name'], ', '.join(
            sorted(k for k in b if k != 'id'))), got)
        # new names are on it only once it is issued again (1.0.79): it stayed "ok" without them
        if any(k in b for k in ('names', 'key_type', 'key_type_alt', 'csr_from')) and not self.json \
                and row.get('cert_pem'):
            print(self.pal.dim('  the certificate it has keeps what it was issued with - '
                               'acme --renew %s issues it now' % (b.get('name') or row['name'])))
        return rc

    def cert_del(self):
        a = self.args
        row = self.cert_ref(a.cert_del)
        if getattr(a, 'revoke_first', False):
            # revoked at its CA first, then deleted - as Delete with "revoke it first" (1.0.102)
            from acmelib.certs import api
            reason = a.reason or 'cessationOfOperation'
            if reason not in api.REVOKE_REASONS:
                raise SystemExit('acme: the reason is one of %s' % ', '.join(api.REVOKE_REASONS))
            self.sure('the certificate %s is revoked at %s (%s) - it cannot be taken back - then '
                      'deleted, with its versions and deployments' % (
                          row['name'], row.get('issuer') or '?', reason))
            got = self.api('POST', '/api/certs/delete', body={'id': row['id'], 'revoke': True,
                                                               'reason': reason})
            if not self.json:
                print(self.pal.dim('  revoke, then delete: job %s' % got['job_id']))
            v = self._follow(got['job_id'])
            ok = bool(v.get('ok'))
            return self.done('job %s: %s' % (got['job_id'], v.get('said') or v.get('state')),
                             dict(got, ok=ok, said=v.get('said')), ok)
        self.sure('the certificate %s is deleted, with its versions and deployments' %
                  row['name'])
        got = self.api('POST', '/api/certs/delete', body={'id': row['id']})
        return self.done(got.get('message') or 'deleted', got)

    def cert_keep(self):
        row = self.cert_ref(self.args.cert_keep)
        got = self.api('POST', '/api/certs/keep', body={'id': row['id']})
        return self.done(got.get('message') or 'kept', got)

    def approve(self):
        return self._approve(self.args.approve, True)

    def decline(self):
        return self._approve(self.args.decline, False)

    def _approve(self, name, ok):
        # a portal's request approved or declined, as on the pages (1.0.102)
        row = self.cert_ref(name)
        why = str(getattr(self.args, 'why', None) or '').strip()
        if not ok and not why:
            raise SystemExit('acme: say why it is declined (--why TEXT) - the person who asked '
                             'is told')
        got = self.api('POST', '/api/certs/approve', body={'id': row['id'], 'ok': ok,
                                                            'why': why})
        if ok and got.get('job_id'):
            if not self.json:
                print(self.pal.dim('  issued: job %s' % got['job_id']))
            v = self._follow(got['job_id'])
            got['issue'] = {'ok': bool(v.get('ok')), 'said': v.get('said')}
            return self.done('%s - job %s: %s' % (got.get('message') or 'approved',
                                                  got['job_id'], v.get('said') or v.get('state')),
                             got, bool(v.get('ok')))
        return self.done(got.get('message') or ('approved' if ok else 'declined'), got)

    def _run_job(self, kind, fn, cert_id, said, target=None):
        from acmelib.certs import jobs
        if not self.json:
            print(self.pal.dim('  %s: %s' % (kind, said)))
        try:
            job = jobs.run_now(self.store, kind, fn, cert_id=cert_id, target=target, by=self.WHO,
                               said=said, echo=None if self.json else self.echo)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        if self.json:
            one = {'job_id': job.id, 'ok': job.ok, 'said': job.said, 'steps': job.steps}
            if getattr(self, '_jobs_json', None) is not None:
                self._jobs_json.append(one)     # one document for them all (1.0.45)
            else:
                self.out(one)
        else:
            line = 'job %d: %s' % (job.id, job.said or job.state)
            print(self.pal.ok_line(line) if job.ok else self.pal.bad_line(line))
        return job

    def _follow(self, job_id):
        """A job started in this process's pool, waited for (steps as they come)."""
        from acmelib.certs import jobs
        seen = 0
        while True:
            v = jobs.job_view(self.store, job_id)
            if not self.json:
                for st in v['steps'][seen:]:
                    self.echo(st)
            seen = len(v['steps'])
            if v.get('state') not in ('queued', 'running'):
                return v
            time.sleep(0.3)

    def renew(self):
        from acmelib.certs import renewer, store as S
        a = self.args
        if a.renew == 'all':
            rows = self.store.db.rows("SELECT * FROM certs WHERE COALESCE(issuer, '') <> '' AND "
                                      "COALESCE(enabled, 1) <> 0 ORDER BY name")
            # the twin only where its source gives one (hunt w1: a paid source with the twin not
            # allowed had it "not issued yet" - a job that did nothing at every --renew all)
            duals = {}

            def due(r):
                if r['id'] not in duals:
                    duals[r['id']] = bool(r.get('key_type_alt')) and \
                        S.issuer_dual(self.store, r.get('issuer'), r)
                return renewer.due_why(r, dual=duals[r['id']])
            todo = [r for r in rows if a.force or due(r)]
            if not todo:
                if self.json:
                    self.out({'jobs': []})
                else:
                    print('nothing is due (--force renews every one)')
                return 0
            bad = 0
            # Those waiting for their approval said, not passed over in silence (1.0.119):
            # with every one due waiting, nothing was printed and it ended 0.
            waiting = [(r, S.unapproved_why(self.store, r)) for r in todo]
            waiting = [(r, why) for r, why in waiting if why]
            if waiting and len(waiting) == len(todo):
                if self.json:
                    self.out({'jobs': [], 'waiting': [{'cert': r['name'], 'said': why}
                                                      for r, why in waiting]})
                else:
                    for r, why in waiting:
                        print('%s (--approve %s)' % (why, r['name']))
                    print('nothing renewed: every one due waits for its approval')
                return 0
            for r, why in waiting:
                if not self.json:
                    print('%s - not renewed (--approve %s)' % (why, r['name']), file=sys.stderr)
            self._jobs_json = [] if self.json else None
            for r in todo:
                if S.unapproved_why(self.store, r):
                    continue                    # never past the approval (1.0.45, 1.0.106)
                only = 'alt' if not a.force and not renewer.main_due(r) else None
                try:
                    # the first one is an issue, as the pages say it (1.0.102)
                    job = self._run_job('renew' if r.get('cert_pem') else 'issue',
                                        renewer.renew_job(r['id'], a.force, self.WHO, only),
                                        r['id'], '%s: %s' % (r['name'], due(r) or
                                                             'forced'))
                except SystemExit as e:
                    # One busy (a job on it already): said, and the others go on (1.0.45).
                    bad += 1
                    if self._jobs_json is not None:
                        self._jobs_json.append({'cert': r['name'], 'ok': False, 'said': str(e)})
                    else:
                        print(str(e), file=sys.stderr)
                    continue
                bad += 0 if job.ok else 1
            if self._jobs_json is not None:
                self.out({'jobs': self._jobs_json})
                self._jobs_json = None
            return 1 if bad else 0
        row = self.cert_ref(a.renew)
        if not row.get('issuer'):
            raise SystemExit('acme: %s has no issuer (imported?) - import the new one instead'
                             % row['name'])
        # the first one is an issue, as the pages say it (1.0.102: logged as a renewal)
        job = self._run_job('renew' if row.get('cert_pem') else 'issue',
                            renewer.renew_job(row['id'], a.force, self.WHO), row['id'],
                            '%s, asked on the command line' % S.cert_get(self.store,
                                                                         row['id'])['name'])
        return 0 if job.ok else 1

    # ---- before a certificate: what its validation needs ------------------------------------
    def _names_arg(self, text):
        names = [x.strip() for x in re.split(r'[\s,;]+', str(text or '')) if x.strip()]
        if not names:
            raise SystemExit('acme: no names (N1,N2,...)')
        return names

    def _plan_ref(self):
        from acmelib.certs import store as S
        a = self.args
        if a.issuer and not S.plugin_row(self.store, 'issuer', a.issuer):
            raise SystemExit('acme: there is no source %s (acme --sources)' % a.issuer)
        if a.challenge and not S.plugin_row(self.store, 'challenge', a.challenge):
            raise SystemExit('acme: there is no validation %s (acme --validations)' % a.challenge)
        return a.issuer or None, a.challenge or None

    def check_names(self):
        from acmelib.certs import readiness
        issuer, challenge = self._plan_ref()
        got = readiness.plan(self.store, self._names_arg(self.args.check_names), issuer=issuer,
                             challenge=challenge)
        return self.show_plan(got)

    def cert_check(self):
        from acmelib.certs import readiness
        row = self.cert_ref(self.args.cert_check)
        names, issuer, _challenge, _cmap = readiness.cert_args(row)
        got = readiness.plan(self.store, names, issuer=issuer, cert=row)
        return self.show_plan(got, row['name'])

    def show_plan(self, got, title=None):
        from acmelib.certs import readiness
        if self.json:
            self.out(got)
            return 0 if got.get('ok') else 1
        p = self.pal
        mark = {True: p.good('✔' if p.on else '[ ok ]'), False: p.bad('✘' if p.on else '[fail]'),
                None: p.dim('?' if p.on else '[ ?? ]')}
        print(p.info('%s - source %s%s' % (title or 'these names', got.get('issuer') or '(none)',
                                          '' if got.get('issuer_needs_validation') else
                                          ' (no validation needed)')))
        for st in (got.get('head') or {}).get('steps') or []:
            print('  %s %s' % (mark[st['done']], readiness.step_line(st)))
        for g in got.get('groups') or []:
            print('')
            print('%s  %s' % (p.info(g['domain']), ', '.join(g['names'])))
            print('  %s %s' % (p.dim('validation'), ('%s (%s)' % (g['validation'], g['kind']))
                               if g['validation'] else '-'))
            for st in (g.get('guide') or {}).get('steps') or []:
                done = st['done']
                tone = (lambda x: x) if done is not False else (p.bad if st['blocking'] else p.warn)
                where = ('  [%s]' % st['where']) if st.get('where') else ''
                line = st['what'] + (': ' + st['said'] if st.get('said') else '')
                print('  %s %s%s' % (mark[done], tone(line), p.dim(where)))
                if done is not True and st.get('fix'):
                    print('      %s %s' % (p.dim('->'), st['fix']))
                if st.get('record') and done is not True and \
                        not str(st['record'].get('value') or '').startswith('('):
                    print('      %s %s' % (p.dim('record'), readiness.record_text(st['record'])))
            for s in g.get('suggested') or []:
                print('  %s %s - %s' % (p.dim('could be'), s['validation'] or
                                        '(new) ' + s['kind'], s['why']))
        print('')
        if not got.get('complete', True):
            print(p.warn('not every check finished in time'))
        if got.get('ok'):
            print(p.ok_line('nothing that blocks was found - a dry run tries it for real '
                            '(acme --dry-run)'))
            return 0
        print(p.bad_line('%d thing(s) to set up first: %s' % (len(got.get('blocking') or []),
                                                               readiness.fixes(got))))
        return 1

    def dry_run(self):
        from acmelib.certs import readiness, store as S
        a = self.args
        row = S.cert_get(self.store, a.dry_run) if ',' not in a.dry_run else None
        try:
            if row:
                names = readiness.cert_args(row)[0]
                jid = readiness.dry_run(self.store, names, cert=row, by=self.WHO,
                                        cert_id=row['id'])
            else:
                issuer, challenge = self._plan_ref()
                jid = readiness.dry_run(self.store, self._names_arg(a.dry_run), issuer=issuer,
                                        challenge=challenge, by=self.WHO)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        if not self.json:
            print(self.pal.dim('  dry run: job %d' % jid))
        v = self._follow(jid)
        if self.json:
            self.out({'job_id': jid, 'ok': bool(v.get('ok')), 'said': v.get('said'),
                      'result': readiness.dry_run_result(self.store, jid),
                      'steps': v.get('steps')})
        else:
            line = 'job %d: %s' % (jid, v.get('said') or v.get('state'))
            print(self.pal.ok_line(line) if v.get('ok') else self.pal.bad_line(line))
        return 0 if v.get('ok') else 1

    # ---- read-only views of the pages (1.0.141): What happens, Show a certificate ----------
    def run_plan(self):
        """What happens (the run plan): GET /api/certs/run_plan, as the page's tab draws it."""
        row = self.cert_ref(self.args.run_plan)
        got = self.api('GET', '/api/certs/run_plan', args={'id': str(row['id'])})
        if self.json:
            self.out(got)
            return 0
        p = self.pal
        plan = got.get('plan') or {}
        head = plan.get('head') or {}
        src = head.get('source') or {}
        print(p.head(row['name']) + '  ' + p.dim('what a renewal of it would do - nothing of it '
                                                 'was done'))
        self.kv([('names', ', '.join((plan.get('cert') or {}).get('names') or [])),
                 ('source', ('%s (%s)' % (src.get('name'), src.get('title') or src.get('kind')))
                  if src else '(none)'),
                 ('deployments', head.get('deploys')), ('tests', head.get('tests'))], 12)

        def step(st, indent):
            tags = [t for t in (st.get('branch'), 'the answer decides' if st.get('invented')
                                else '', 'holds the private key' if st.get('secret') else '')
                    if t]
            words = str(st.get('words') or '')
            if st.get('kind') == 'head':
                print('%s%s' % (indent, p.info(words)))
                return
            mark = '-' if st.get('said') else '·'
            print('%s%s %s%s' % (indent, mark, words, p.dim(' [%s]' % ', '.join(tags))
                                 if tags else ''))
            d = st.get('detail') if isinstance(st.get('detail'), dict) else {}
            more = ''
            if d.get('method') or d.get('url'):
                more = '%s %s' % (d.get('method') or '', d.get('url') or '')
            elif d.get('command'):
                more = '$ %s' % d['command']
            elif d.get('record'):
                more = _short(d['record'], 100)
            elif d.get('files'):
                more = ', '.join('%s (%s)' % (f.get('full') or f.get('path'), f.get('format'))
                                 for f in d['files'] if isinstance(f, dict))
            elif d.get('path'):
                more = d['path']
            if more:
                print('%s    %s' % (indent, p.dim(_short(more.strip(), 110))))
            if st.get('note'):
                print('%s    %s' % (indent, p.dim(_short(st['note'], 160))))
        for ph in plan.get('phases') or []:
            print('')
            print(p.head(ph.get('title') or ph.get('key') or ''))
            for st in ph.get('steps') or []:
                step(st, '  ')
            for g in ph.get('groups') or []:
                mod = g.get('module') or {}
                print('  %s%s%s' % (p.info(g.get('title') or ''), p.dim(' (%s)' % (
                    mod.get('title') or mod.get('kind'))) if mod else '', '' if g.get(
                    'enabled', True) else p.warn(' - switched off')))
                if g.get('names'):
                    print('    %s %s' % (p.dim('names'), ', '.join(g['names'])))
                for st in g.get('steps') or []:
                    step(st, '    ')
        return 0

    def inspect(self):
        """Show a certificate (the viewer of the pages): POST /api/certs/inspect - nothing kept."""
        a = self.args
        if a.inspect == '-':
            data = sys.stdin.buffer.read(20 << 20)
            fname = ''
        else:
            data = self.files.get(a.inspect)
            if data is None:
                data = self._read(a.inspect)
            fname = os.path.basename(a.inspect)
        pw = self._password(False)
        body = {'data_b64': base64.b64encode(data).decode('ascii'), 'filename': fname,
                'password': pw, 'key_password': os.environ.get('ACME_KEY_PASSWORD') or ''}
        got = self.api('POST', '/api/certs/inspect', body=body)
        pwi = got.get('password') or {}
        locked = bool(pwi.get('needed') and (pwi.get('wrong') or not pw))
        if self.json:
            self.out(got)
            return 1 if locked else 0
        p = self.pal
        print('%s  %s%s' % (p.head(fname or 'stdin'), ', '.join(
            str(x) for x in (got.get('formats') or [got.get('format')]) if x),
            p.dim(' (%s bytes)' % got.get('size')) if got.get('size') is not None else ''))
        for w in list(pwi.get('words') or []) + list(got.get('notes') or []):
            print('  %s' % p.warn(str(w)))
        names = {}
        for t in got.get('things') or []:
            k = t.get('kind')
            key = t.get('key') or {}
            names[t.get('id')] = t.get('cn') or t.get('issuer_cn') or t.get('id')
            print('')
            print(p.info('%s %s' % (t.get('id'), {'cert': 'certificate', 'csr': 'request (CSR)',
                                                  'crl': 'CRL', 'key': 'private key',
                                                  'pubkey': 'public key'}.get(k, k))) +
                  (p.dim(' (%s)' % t['alias']) if t.get('alias') else ''))
            if k == 'cert':
                self.kv([('subject', t.get('subject_dn')), ('issuer', t.get('issuer_dn')),
                         ('names', ', '.join('%s:%s' % (x[0], x[1]) if isinstance(x, (list, tuple))
                                             else str(x) for x in t.get('names') or [])),
                         ('valid', '%s - %s' % (_when(t.get('not_before')),
                                                _when(t.get('not_after')))),
                         ('key', key.get('type')), ('serial', t.get('serial')),
                         ('sha-256', t.get('sha256')),
                         ('what', '%s%s' % (t.get('role') or '', (', a CA%s' % (
                             '' if t.get('path_len') is None else
                             ' (path length %s)' % t['path_len'])) if t.get('is_ca') else '')),
                         ('usages', ', '.join(t.get('eku') or [])),
                         ('signature', t.get('sig_alg'))], 12)
            elif k == 'csr':
                self.kv([('subject', t.get('subject_dn')),
                         ('names', ', '.join('%s:%s' % (x[0], x[1]) if isinstance(x, (list, tuple))
                                             else str(x) for x in t.get('names') or [])),
                         ('key', key.get('type')), ('usages', ', '.join(t.get('eku') or [])),
                         ('signature', '%s%s' % (t.get('sig_alg') or '', '' if t.get(
                             'signature_ok') in (None, True) else ' - does not verify'))], 12)
            elif k == 'crl':
                self.kv([('issuer', t.get('issuer_dn')),
                         ('this update', _when(t.get('this_update'))),
                         ('next update', _when(t.get('next_update'))),
                         ('number', t.get('number')), ('revoked', t.get('count'))], 12)
            elif k == 'key':
                self.kv([('key', (key or {}).get('type') or ('not read: %s' % (
                    t.get('error') or t.get('locked') or 'locked'))),
                         ('encrypted', ('yes, %s' % t.get('cipher') if t.get('cipher') else 'yes')
                          if t.get('encrypted') else 'no'),
                         ('belongs to', ', '.join(t.get('matches') or []) or '-')], 12)
            else:
                self.kv([('key', key.get('type')),
                         ('belongs to', ', '.join(t.get('matches') or []) or '-')], 12)
        for ch in got.get('chains') or []:
            items = ch.get('items') or []
            if len(items) < 2 and not (ch.get('top') or {}).get('missing'):
                continue
            print('')
            print(p.info('chain: %s' % ' → '.join(str(names.get(i, i)) for i in items)))
            for ln in ch.get('links') or []:
                words = '%s → %s: %s' % (ln.get('child'), ln.get('parent'), ln.get('words') or '')
                print('  %s' % (p.ok_line(words) if ln.get('ok') else p.bad_line(words)))
            top = ch.get('top') or {}
            if top.get('missing'):
                print('  %s' % p.warn('missing: %s' % top['missing']))
        if locked:
            print(p.bad_line('it is locked: %s' % ('the password is wrong' if pwi.get('wrong')
                                                  else 'add --password')))
            return 1
        return 0

    def revoke(self):
        from acmelib.certs import api
        a = self.args
        row = self.cert_ref(a.revoke)
        reason = a.reason or 'unspecified'
        if reason not in api.REVOKE_REASONS:
            raise SystemExit('acme: the reason is one of %s' % ', '.join(api.REVOKE_REASONS))
        again = bool(getattr(a, 'reissue', False))
        try:
            # what the pages refuse, refused here too (1.0.102: imported, moved, self-signed,
            # being revoked now)
            api.revoke_check(self.store, row, again)
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        self.sure('%s is revoked at %s (%s) - it cannot be taken back%s' % (
            row['name'], row.get('issuer') or '?', reason,
            '; a new one is issued at once' if again else ''))
        job = self._run_job('revoke', api.revoke_job(row, reason, self.WHO, again), row['id'],
                            'reason: %s%s' % (reason, ', a new one at once' if again else ''))
        return 0 if job.ok else 1

    def csr(self):
        a = self.args
        row = self.cert_ref(a.csr)
        got = self.api('POST', '/api/certs/csr', body={'id': row['id'], 'again': bool(a.force)})
        if a.out and a.out != '-':
            self._write(a.out, got['csr_pem'].encode('ascii'), 0o644)
            return self.done('%s written: the request of %s - give it to the authority, then acme '
                             '--csr-answer %s FILE' % (a.out, row['name'], row['name']),
                             dict(got, file=a.out))
        if self.json:
            self.out(got)
        else:
            sys.stdout.write(got['csr_pem'] if got['csr_pem'].endswith('\n') else
                             got['csr_pem'] + '\n')
        return 0

    def csr_answer(self):
        name, path = self.args.csr_answer
        row = self.cert_ref(name)
        got = self.api('POST', '/api/certs/csr_answer', body={
            'id': row['id'], 'data_b64': base64.b64encode(self.files[path]).decode('ascii'),
            'filename': os.path.basename(path), 'force': bool(self.args.force)})
        ok = True
        if got.get('job_id'):
            if not self.json:
                print(self.pal.dim('  its deployments: job %s' % got['job_id']))
            v = self._follow(got['job_id'])
            ok = bool(v.get('ok'))
            got['deploy'] = {'ok': ok, 'said': v.get('said')}
        return self.done('the answer of %s is version %s%s' % (
            row['name'], got.get('version'), (' - deployed: %s' % got['deploy']['said'])
            if got.get('deploy') else ''), got, ok)

    def deploy(self):
        from acmelib.certs import deployer
        row = self.cert_ref(self.args.deploy)
        if not row.get('cert_pem'):
            raise SystemExit('acme: %s has not been issued yet' % row['name'])
        job = self._run_job('deploy', deployer.deploy_job(row['id'], force=True), row['id'],
                            'the deployments of %s' % row['name'])
        return 0 if job.ok else 1

    def deploy_hold(self):
        name, state = self.args.deploy_hold
        if state not in ('on', 'off'):
            raise SystemExit('acme: --deploy-hold NAME on|off')
        row = self.cert_ref(name)
        got = self.api('POST', '/api/certs/hold', body={'id': row['id'], 'hold': state == 'on'})
        return self.done('%s: %s' % (row['name'], 'a new certificate waits for --deploy'
                                     if state == 'on' else 'deployed by itself again'), got)

    def _password(self, twice):
        if not self.args.password:
            return ''
        return self.E.ask_password('the file\'s password', twice=twice, env='ACME_FILE_PASSWORD')

    def do_import(self):
        a = self.args
        data = self.files[a.import_file]
        pw = self._password(False)
        body = {'data_b64': base64.b64encode(data).decode('ascii'),
                'filename': os.path.basename(a.import_file), 'password': pw}
        if a.name:
            body['name'] = a.name
        # its owner and note, as the page's Import (hunt R t10: taken and left out)
        if getattr(a, 'owner', None) is not None:
            body['owner'] = '' if a.owner.strip() in ('', '-') else a.owner.strip()
        if a.note:
            body['note'] = a.note
        if getattr(a, 'into', None):                    # a new version of one kept (1.0.80)
            if 'owner' in body or 'note' in body:
                raise SystemExit('acme: --owner and --note are of a new certificate - a new '
                                 'version keeps those of %s (acme --cert-edit %s --owner TEAM)'
                                 % (a.into, a.into))
            body['id'] = self.cert_ref(a.into)['id']
            body.pop('name', None)
            if getattr(a, 'force', False):
                body['force'] = True        # another certificate's names into it, knowingly
        parsed = self.api('POST', '/api/certs/parse', body=dict(body))
        if parsed.get('needs_password') and not pw:
            raise SystemExit('acme: %s is locked - add --password' % a.import_file)
        got = self.api('POST', '/api/certs/import', body=body)
        if self.json:
            self.out(dict(got, parsed=parsed))
        else:
            print(self.pal.ok_line('imported as %s (id %s)%s' % (
                self.store.db.value('SELECT name FROM certs WHERE id = ?', (got['id'],)),
                got['id'], '' if parsed.get('has_key') else ' - without a private key')))
        return 0

    def _write(self, path, data, mode=0o600):
        try:
            # never through a link, and the mode set on a file that was there already (1.0.51):
            # a key written over a 0644 file stayed readable by anyone
            special = str(path).startswith('/dev/')     # /dev/stdout, /dev/fd/N, /dev/null
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC |
                         (0 if special else getattr(os, 'O_NOFOLLOW', 0)), mode)
            try:
                import stat as _st
                if _st.S_ISREG(os.fstat(fd).st_mode):
                    os.fchmod(fd, mode)
            except OSError:
                pass
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
        except OSError as e:
            raise SystemExit('acme: %s: %s' % (path, e))

    def _stdout(self, data):
        sys.stdout.flush()
        out = getattr(sys.stdout, 's', sys.stdout)
        out = getattr(out, 'buffer', None)
        if out is None:
            sys.stdout.write(data.decode('utf-8', 'replace'))
        else:
            out.write(data)
            out.flush()

    def export(self):
        a = self.args
        row = self.cert_ref(a.export)
        # A format there is not said as that, before a missing --out (1.0.119).
        from acmelib.certs.api import FORMAT_FILES
        if str(a.format or '') not in FORMAT_FILES:
            raise SystemExit('acme: --format %s is not a format of --export: %s'
                             % (a.format, ' '.join(FORMAT_FILES)))
        if not a.out:
            raise SystemExit('acme: --export needs --out FILE (or --out - for stdout)')
        keyish = 'key' in str(a.format or '') or str(a.format or '').startswith(
            ('p12', 'pfx', 'jks', 'combined', 'haproxy'))
        if a.out == '-' and keyish and sys.stdout.isatty():
            # into a pipe, yes; onto a screen, no (1.0.88)
            raise SystemExit('acme: %s holds the private key - not onto the screen: --out FILE, '
                             'or --out - into a pipe' % a.format)
        pw = self._password(True)
        if a.format in ('pfx', 'p12', 'p12-legacy', 'jks') and not pw:
            pw = os.environ.get('ACME_FILE_PASSWORD') or ''
            if not pw:
                raise SystemExit('acme: a %s is locked with a password: add --password'
                                 % a.format)
        got = self.api('POST', '/api/certs/export', body={'id': row['id'], 'format': a.format,
                                                          'password': pw,
                                                          'variant': a.variant or 'main'})
        data = base64.b64decode(got['data_b64'])
        if a.out == '-':
            self._stdout(data)
            return 0
        self._write(a.out, data)
        if self.json:
            self.out({'file': a.out, 'format': a.format, 'bytes': len(data)})
        else:
            print(self.pal.ok_line('%s written (%s%s, %d bytes)' % (
                a.out, a.format, ', the twin (%s)' % got.get('key_type')
                if got.get('variant') == 'alt' else '', len(data))))
        return 0

    def selfsigned(self):
        from acmelib.certs import renewer, store as S
        a = self.args
        iss = self.store.db.row("SELECT * FROM cert_issuers WHERE kind = 'selfsigned' "
                                "ORDER BY id LIMIT 1")
        if not iss:
            if not S.plugin_class('issuer', 'selfsigned'):
                raise SystemExit('acme: there is no self-signed module (acme --plugins)')
            self.api('POST', '/api/sources/save', body={'name': 'self-signed', 'kind':
                                                        'selfsigned', 'config': {},
                                                        'enabled': 1})
            iss = self.store.db.row("SELECT * FROM cert_issuers WHERE kind = 'selfsigned' "
                                    "ORDER BY id LIMIT 1")
        names = [n for n in (a.names or a.selfsigned).split(',') if n.strip()]
        row = S.cert_get(self.store, a.selfsigned)
        body = {'name': a.selfsigned, 'names': names, 'issuer': iss['name'], 'challenge': '',
                'key_type': a.key_type or 'ec-256', 'auto_renew': 1}
        if row:
            # Asked first (1.0.45): a certificate of that name - one of Let's Encrypt's - was
            # made self-signed, issued and deployed without a word.
            if row.get('issuer') != iss['name'] or json.dumps(sorted(S.jload(row.get('names'), []) or [])) \
                    != json.dumps(sorted(names)):
                self.sure('%s is there already (from %s): it becomes a self-signed certificate '
                          'for %s, issued and deployed now' % (row['name'], row.get('issuer') or '-',
                                                                ', '.join(names)))
            body['id'] = row['id']
        if a.days is not None:
            if a.days < 1 or a.days > 36500:
                raise SystemExit('acme: --days is 1 to 36500')
            body['profile'] = {'days': a.days}
        got = self.api('POST', '/api/certs/save', body=body)
        job = self._run_job('renew', renewer.renew_job(got['id'], True, self.WHO), got['id'],
                            'a self-signed certificate for %s' % ', '.join(names))
        return 0 if job.ok else 1

    def acme_contact(self):
        from acmelib.certs import api
        try:
            done = api.acme_contact(self.store, self.args.acme_contact, self.WHO,
                                    every=bool(self.args.force))
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        return self.done(('the contact e-mail of %s is %s' % (', '.join(done),
                                                               self.args.acme_contact))
                         if done else 'every ACME source has a contact e-mail already (--force '
                         'sets it on all)', {'sources': done})

    # ---- jobs --------------------------------------------------------------------------------
    def _job_table(self, rows):
        self.table([[r['id'], _when(r['ts'], '%m-%d %H:%M:%S'), r['kind'], r.get('cert_name') or
                     r.get('target') or '-', r.get('state') or '', r.get('node') or '',
                     '%.1f s' % ((r.get('took_ms') or 0) / 1000.0) if r.get('took_ms') else '-',
                     (r.get('said') or '')[:70]] for r in rows],
                   ['job', 'when', 'kind', 'of', 'state', 'node', 'took', 'said'])

    def jobs(self):
        if self.args.limit is not None and int(self.args.limit) < 1:
            raise SystemExit('acme: --limit is 1 or more')          # as --events (1.0.88)
        got = self.api('GET', '/api/certs/jobs', args={'per': str(self.args.limit or 40)})
        if self.json:
            self.out(got)
            return 0
        self._job_table(got['rows'])
        return 0

    def job(self):
        from acmelib.certs import jobs
        ident = self.args.job
        try:
            v = jobs.job_view(self.store, ident)
        except LookupError as e:
            raise SystemExit('acme: %s' % e)
        if self.json:
            self.out({'job': v})
            return 0 if v.get('ok') or v.get('state') in ('queued', 'running') else 1   # (1.0.52)
        p = self.pal
        print('%s %d  %s %s  %s on %s, by %s' % (p.head('job'), v['id'], v['kind'],
                                                 v.get('cert_name') or v.get('target') or '',
                                                 _when(v['ts']), v.get('node'), v.get('by_who')))
        seen = 0
        try:
            while True:
                for st in v['steps'][seen:]:
                    self.echo(st)
                seen = len(v['steps'])
                if not v.get('live'):
                    break
                time.sleep(1)
                v = jobs.job_view(self.store, ident)
        except KeyboardInterrupt:
            print('\n' + p.dim('no longer followed here - it goes on (acme --job-stop %d stops '
                               'it)' % ident))
            return 0
        line = '%s%s' % (v.get('state'), (': ' + v['said']) if v.get('said') else '')
        print(p.ok_line(line) if v.get('ok') else p.bad_line(line))
        return 0 if v.get('ok') else 1

    def job_stop(self):
        got = self.api('POST', '/api/certs/job_stop', body={'id': self.args.job_stop})
        return self.done(got.get('message') or 'asked to stop', got)

    # ---- sources, validations, targets ------------------------------------------------------
    def fam_row(self, fam, name):
        from acmelib.certs import store as S
        row = S.plugin_row(self.store, fam, name)
        if not row:
            word, path, _o = FAMILIES[fam]
            raise SystemExit('acme: there is no %s %s (acme --%s)' % (word, name, path))
        return row

    def fam_fields(self, fam, kind, attr='fields'):
        from acmelib.certs import api, store as S
        cls = S.plugin_class(fam, kind)
        if cls is None:
            word = FAMILIES[fam][0]
            have = sorted(S.registry().all(fam))
            raise SystemExit('acme: there is no %s module "%s" - there are: %s' % (
                word, kind, ', '.join(have)))
        return cls, api._resolve(self.store, getattr(cls, attr, None) or [])

    def family(self, fam):
        path = FAMILIES[fam][1]
        got = self.api('GET', '/api/%s' % path)
        if self.json:
            self.out(got)
            return 0
        self.table([[r['id'], r['name'] + (' *' if r.get('is_default') else ''),
                     r['kind'] + (' (module missing)' if r.get('module_missing') else ''),
                     _onoff(r.get('enabled', 1)), r.get('used_by'), _when(r.get('last_ok')),
                     (r.get('last_error') or '')[:50]] for r in got['rows']],
                   ['id', 'name', 'kind', '', 'used by', 'last ok', 'last error'])
        if any(r.get('is_default') for r in got['rows']):
            print(self.pal.dim('  * what a new certificate takes when none is said'))
        if fam == 'issuer':
            self.contact_hint()
        return 0

    def fam_show(self, fam, name):
        from acmelib.certs import store as S
        row = self.fam_row(fam, name)
        pub = S.plugin_public(self.store, fam, row, True)
        cls = S.row_class(fam, row)
        deps = []
        if fam == 'target':
            from acmelib.certs import api
            deps = api.deploy_rows(self.store, target=row['name'], full=True)
        if self.json:
            self.out(dict(pub, deploys=deps) if fam == 'target' else pub)
            return 0
        p = self.pal
        print('%s  %s (%s)%s' % (p.head(row['name']), row['kind'], pub.get('title'),
                                 '' if row.get('enabled', 1) else '  ' + p.bad('off')))
        cfg = pub.get('config') or {}
        rows = []
        for f in (cls.fields if cls else []) or []:
            k = f['key']
            if f.get('type') == 'secret' or f.get('secret'):
                # Dots and its last two (the command line is root on the box).
                v = cfg.get(k) or 'not set'
            else:
                v = cfg.get(k)
                v = _short(v, 70) if v not in (None, '', []) else (
                    p.dim('(%s)' % _short(f.get('default'), 40)) if f.get('default') not in
                    (None, '', []) else '-')
            rows.append([k, v, f.get('label') or ''])
        extra = [k for k in cfg if not any(f['key'] == k for f in (cls.fields if cls else []))]
        for k in extra:
            rows.append([k, _short(cfg[k], 70), p.dim('(not a field of the module)')])
        if rows:
            self.table(rows, ['setting', 'value', 'what'])
        self.kv([('used by', pub.get('used_by')), ('last ok', _when(pub.get('last_ok'))
                                                   if pub.get('last_ok') else ''),
                 ('last error', pub.get('last_error')),
                 # the team whose device (1.0.126) or test (1.0.128, hunt R u5: --check-add
                 # --owner was said in --json only) it is; acme's own: not said
                 ('owner', pub.get('owner') if fam in ('target', 'check') else ''),
                 ('note', pub.get('note')),
                 ('actions', ', '.join('%s (%s)' % (a['key'], a.get('label') or '')
                                       for a in pub.get('actions') or [])),
                 ('default', 'yes - a new certificate takes it' if pub.get('is_default') else '')])
        if fam == 'target':
            print(p.head('\ndeployments'))
            self._deploy_table(deps, target=False)
        if fam == 'challenge':
            self.http_info(row)
            if row.get('kind') == 'dns_persist':
                self.persist_info(row)
        return 0

    def persist_info(self, row):
        """dns-persist-01: the record for each ACME source, whether it is there, and
        whether each CA offers it yet (POST /api/validations/persist)."""
        got = (self.api('POST', '/api/validations/persist', body={'id': row['id']}) or {}).get(
            'persist') or {}
        p = self.pal
        print(p.head('\nthe record to set once (dns-persist-01)'))
        for c in got.get('cas') or []:
            print('  %s %s' % (p.good('✔') if c.get('offered') else p.dim('·'), c.get('words')))
        for r in got.get('records') or []:
            rec = r.get('record') or {}
            mark = p.good('✔') if r.get('ok') else p.bad('✘') if r.get('ok') is False else '?'
            print('  %s %s (%s)%s' % (mark, r.get('title') or r['source'], r['source'],
                                      (' ' + r['domain']) if r.get('domain') else ''))
            if rec.get('value'):
                print('      %s. TXT "%s"' % (rec['name'], rec['value']))
            if r.get('error') or r.get('said'):
                print('      ' + p.dim(r.get('error') or r.get('said')))
        if not got.get('domains'):
            print(p.dim('  set the domains of the validation to see the exact record'))
        print(p.dim('  acme --validation-action %s record   makes the ACME accounts where there '
                    'are none and prints the record' % row['name']))

    def http_info(self, row):
        """HTTP-01 answered by acme: how it works here (GET /api/validations/info)."""
        got = self.api('GET', '/api/validations/info', args={'id': str(row['id'])})
        if not got.get('applies'):
            return
        p = self.pal
        print(p.head('\nhow it works here'))
        print('  the CA fetches  http://NAME%s<token>  (port 80, plain HTTP - the path is '
              'fixed by the ACME standard, RFC 8555)' % got['path'])
        rows = [[n['name'] + (' (this one)' if n.get('me') else ''), n.get('dns') or '-',
                 n.get('address') or '-', 'alive' if n.get('alive') else p.bad('not heard'),
                 'holds the VIP' if n.get('vip_here') else ''] for n in got['nodes']]
        v = got.get('vip') or {}
        if v.get('on'):
            rows.append(['VIP', v.get('fqdn') or '-', ', '.join(x for x in (
                v.get('address'), v.get('address6')) if x) or '-', '',
                'on %s' % v['holder'] if v.get('holder') else ''])
        self.table(rows, ['answered by', 'name', 'address', '', ''])
        print(p.head('\nport 80'))
        self.table([[f['node'], ('open' if f.get('open') else p.bad('closed')) if
                     f.get('open') is not None else '?',
                     'from anywhere' if f.get('from_anywhere') else '', f.get('why') or '']
                    for f in got.get('firewall') or []], ['node', 'port 80', '', 'why'])
        print(p.head('\nnames proved by it'))
        if not got.get('names'):
            print('  ' + p.dim('no certificate uses it yet'))
        else:
            self.table([[n['name'], n.get('cert') or '', ', '.join(n.get('addresses') or [])
                         or '-', (p.good('✔') if n.get('ours') else p.bad('✘') if
                                  n.get('ours') is False else '?'), _short(n.get('words'), 90)]
                        for n in got['names']], ['name', 'certificate', 'resolves to', '',
                                                 'what that means'])
        if got.get('names_more'):
            print('  ' + p.dim('and %d more' % got['names_more']))
        print(p.dim('\n  acme --validation-check %s NAME   fetches a probe token at that name '
                    'from here' % row['name']))

    def validation_check(self, name, host):
        row = self.fam_row('challenge', name)
        got = self.api('POST', '/api/validations/check', body={'id': row['id'], 'host': host})
        if self.json:
            self.out(got)
            return 0 if got.get('ok') else 1
        for st in got.get('steps') or []:
            self.echo(st)
        return self.done(got.get('said') or '', got, ok=bool(got.get('ok')))

    def fam_default(self, fam, name):
        word, path, _o = FAMILIES[fam]
        name = '' if str(name).strip().lower() in ('', 'none', '-') else name
        if name:
            name = self.fam_row(fam, name)['name']
        got = self.api('POST', '/api/%s/default' % path, body={'name': name})
        return self.done(got.get('message') or 'done', got)

    def _enabled(self):
        e = self.args.enabled
        return None if not e else (1 if e == 'on' else 0)

    def _owner(self, fam, body):
        """--owner TEAM of a target (1.0.126): the team whose device it is, as the page's
        Owner sets it (- or "": acme's own) - the API checks the team."""
        owner = getattr(self.args, 'owner', None)
        if owner is None:
            return
        if fam not in ('target', 'check'):
            raise SystemExit('acme: --owner goes with --target-add, --target-edit, --check-add, '
                             '--check-edit (a %s has no owner)' % FAMILIES[fam][0])
        body['owner'] = '' if owner.strip() in ('', '-') else owner.strip()

    def fam_add(self, fam, name):
        a = self.args
        word, path, _o = FAMILIES[fam]
        if not a.kind:
            from acmelib.certs import store as S
            raise SystemExit('acme: which module? --kind (one of: %s)' % ', '.join(
                sorted(S.registry().all(fam))))
        cls, fields = self.fam_fields(fam, a.kind)
        cfg = self.module_config(fields, {}, adding=True, what='%s (%s)' % (name, a.kind))
        body = {'name': name, 'kind': a.kind, 'config': cfg, 'note': a.note or ''}
        if self._enabled() is not None:
            body['enabled'] = self._enabled()
        self._owner(fam, body)
        got = self.api('POST', '/api/%s/save' % path, body=body)
        return self.done('%s %s added (id %s, %s)%s' % (
            word, name, got['id'], a.kind, ' - acme --%s-test %s tries it' % (word, name)
            if fam != 'target' else ' - acme --target-test %s tries it' % name), got)

    def fam_edit(self, fam, name):
        from acmelib.certs import store as S
        a = self.args
        word, path, _o = FAMILIES[fam]
        row = self.fam_row(fam, name)
        kind = a.kind or row['kind']
        cls, fields = self.fam_fields(fam, kind)
        pub = S.plugin_public(self.store, fam, row, True)
        cur = dict(pub.get('config') or {}) if kind == row['kind'] else {}
        if kind == row['kind']:
            cur['__secret_set__'] = list(pub.get('secret_set') or [])
        body = {'id': row['id'], 'kind': kind}
        if self.sets() or kind != row['kind']:
            body['config'] = self.module_config(fields, cur, adding=kind != row['kind'],
                                                what='%s (%s)' % (row['name'], kind))
        if a.name:
            body['name'] = a.name
        if a.note:
            body['note'] = a.note
        if self._enabled() is not None:
            body['enabled'] = self._enabled()
        self._owner(fam, body)
        if len(body) == 2 and kind == row['kind']:
            raise SystemExit('acme: nothing to change - --set KEY=VALUE, --name, --note, '
                             '--enabled, --kind%s' % (', --owner' if fam in ('target', 'check')
                                                      else ''))
        got = self.api('POST', '/api/%s/save' % path, body=body)
        return self.done('%s %s changed' % (word, a.name or row['name']), got)

    def fam_del(self, fam, name):
        word, path, _o = FAMILIES[fam]
        row = self.fam_row(fam, name)
        force = bool(getattr(self.args, 'force', False))
        uses = self.api('GET', '/api/%s/uses' % path, args={'id': row['id']}).get('uses') or []
        if uses and not self.json:
            print('%s is used:' % row['name'])
            for u in uses:
                print('  %-15s %-40s %s%s' % (u.get('where'), u.get('name'), u.get('said'),
                                             '' if u.get('free') else '  (change it there first)'))
        if uses and (not force or not all(u.get('free') for u in uses)):
            # refused before the question (1.0.88: asked "--yes", then refused)
            held = [u for u in uses if not u.get('free')]
            raise SystemExit('acme: %s is in use (%d place(s), above) - %s' % (
                row['name'], len(uses), 'change those marked "change it there first" first'
                if held else 'take it off there first, or add --force to take it off everywhere '
                'first'))
        self.sure('the %s %s is deleted, with its settings and secrets%s' % (
            word, row['name'], ' - taken off everywhere above first' if uses and force else ''))
        got = self.api('POST', '/api/%s/delete' % path, body={'id': row['id'], 'force': force})
        return self.done(got.get('message') or 'deleted', got)

    def fam_test(self, fam, name):
        from acmelib.certs import api
        row = self.fam_row(fam, name)
        body = {'id': row['id']}
        if self.sets():
            _cls, fields = self.fam_fields(fam, row['kind'])
            body['config'] = self.module_config(fields, {}, what=row['name'], need=False)
        got = api.family_test(self.store, fam, body, self.WHO,
                              echo=None if self.json else self.echo)
        if self.json:
            self.out(got)
        else:
            print(self.pal.ok_line(got['said']) if got['ok'] else self.pal.bad_line(got['said']))
        return 0 if got['ok'] else 1

    def fam_list(self, fam, name, field):
        """--source-list NAME FIELD (--validation-, --target-): the list a field of the type
        "catalog" picks from - the page's "Load the list" (POST /api/<family>/catalog, the
        same rights, read-only); --set KEY=VALUE: the form's other values over the saved ones
        (a deployment's options: the gateway whose listeners are listed)."""
        word, path, _o = FAMILIES[fam]
        row = self.fam_row(fam, name)
        cfg = {}
        for k, op, v in self.sets():
            if op != '=':
                raise SystemExit('acme: --%s-list takes --set KEY=VALUE only' % word)
            cfg[k] = v
        body = {'id': row['id'], 'field': field}
        if cfg:
            body['config'] = cfg
        got = self.api('POST', '/api/%s/catalog' % path, body)
        if self.json:
            self.out(got)
            return 0
        for st in got.get('steps') or []:
            print('  ' + self.pal.dim(str(st)))
        rows = [[('* ' if o[0] == got.get('pick') else '  ') + o[0], o[1]]
                for o in got.get('options') or []]
        if rows:
            self.table(rows, ['VALUE', 'WHAT'])
        print(self.pal.ok_line('%s: %s (%s)' % (field, got.get('said') or len(rows),
                                                '--set %s=VALUE' % field)))
        return 0

    def fam_discover(self, fam, name):
        """--source-discover NAME (--validation-, --target-): what discovery finds
        (api_discover.py, read-only), shown; --fill saves it into the empty settings."""
        from acmelib.certs import api_discover
        from acmelib.certs import store as S
        a = self.args
        word, path, _o = FAMILIES[fam]
        row = None if name == '-' else self.fam_row(fam, name)
        kind = (row or {}).get('kind') or a.kind
        if not kind:
            raise SystemExit('acme: --%s-discover - needs --kind' % word)
        cls, fields = self.fam_fields(fam, kind)
        if not cls.discover_offered():
            raise SystemExit('acme: %s finds no settings by itself - set them with --set'
                             % (cls.title or kind))
        body = {'kind': kind, 'name': (row or {}).get('name') or 'unsaved'}
        if row:
            body['id'] = row['id']
        if self.sets() or not row:
            body['config'] = self.module_config(fields, {}, what=kind, need=False)
        got = api_discover.discover(self.store, fam, body, self.WHO)
        found = got.get('found') or {}
        saved = S.plugin_config(fam, row) if row else dict(body.get('config') or {})
        label = {f['key']: f.get('label') or f['key'] for f in fields}

        def empty(k):
            v = saved.get(k)
            f = next((x for x in fields if x['key'] == k), {})
            return v in (None, '', []) or ('default' in f and v == f['default'])
        fill = {}
        for k, v in (found.get('sets') or {}).items():
            if empty(k) and v not in (None, ''):
                fill[k] = v
        for k, c in (found.get('choices') or {}).items():
            if empty(k) and c.get('pick') not in (None, ''):
                fill[k] = c['pick']
                fill.update({mk: mv for mk, mv in ((c.get('sets') or {}).get(c['pick']) or {})
                             .items() if empty(mk)})
        if self.json and not a.fill:
            got['would_fill'] = fill
            self.out(got)
            return 0 if got.get('ok') else 1
        p = self.pal
        print(p.ok_line(got.get('said') or '') if got.get('ok') else
              p.bad_line(got.get('said') or ''))
        if not got.get('ok'):
            return 1
        for f in found.get('facts') or []:
            print('  %s %s' % (p.info('%-28s' % f[0]), f[1]))
        for n in found.get('notes') or []:
            print('  ' + p.warn('! ' + n))
        rows = []
        for k, v in (found.get('sets') or {}).items():
            rows.append([label.get(k, k), _short(saved.get(k, ''), 40), _short(v, 60),
                         'fill' if k in fill else ('same' if str(saved.get(k)) == str(v)
                                                   else 'set otherwise - kept')])
        for k, c in (found.get('choices') or {}).items():
            opts = c.get('options') or []
            rows.append([label.get(k, k), _short(saved.get(k, ''), 40), '%d to choose%s' % (
                len(opts), (': ' + c['pick']) if c.get('pick') else ''),
                'fill' if k in fill else 'choose with --set %s=...' % k])
        if rows:
            self.table(rows, ['setting', 'now', 'from the account', ''])
        for k, c in (found.get('choices') or {}).items():
            print(p.head('\n%s (--set %s=VALUE)' % (label.get(k, k), k)))
            for o in (c.get('options') or [])[:60]:
                print('  %s  %s' % (p.info('%-30s' % (o[0] or "''")), o[1]))
        if not a.fill:
            if fill:
                print(p.dim('\n  acme --%s-discover %s --fill   saves the ones marked "fill"%s'
                            % (word, name, ' (with --kind and --set into a new one: '
                               '--%s-add NAME)' % word if not row else '')))
            return 0
        if not row:
            raise SystemExit('acme: --fill saves into a saved %s - add it first (--%s-add)'
                             % (word, word))
        if not fill:
            return self.done('nothing to fill in - the settings say it already', got)
        pub = S.plugin_public(self.store, fam, row, True)
        cur = dict(pub.get('config') or {})
        cur['__secret_set__'] = list(pub.get('secret_set') or [])
        sets = [(k, '=', '\n'.join(map(str, v)) if isinstance(v, list) else
                 ('on' if v is True else 'off' if v is False else str(v)))
                for k, v in fill.items()]
        body = {'id': row['id'], 'kind': kind,
                'config': self.module_config(fields, cur, what=row['name'], sets=sets)}
        saved_now = self.api('POST', '/api/%s/save' % path, body=body)
        return self.done('%s %s: filled in %s' % (word, row['name'], ', '.join(
            label.get(k, k) for k in fill)), saved_now)

    def target_test(self):
        return self.fam_test('target', self.args.target_test)

    def target_agents_update(self):
        """acme --target-agent all update (1.0.118): every agent a newer one is offered to and
        whose policy allows it, one by one - the others said with why not."""
        from acmelib.certs import agents as G
        from acmelib.plugins.base import PluginError
        rows = G.update_candidates(self.store)
        out, bad = [], 0
        for c in rows:
            c = G.fresh_candidate(self.store, c)
            if not c['ok']:
                out.append({'target': c['name'], 'updated': False, 'said': 'not updated: %s'
                            % c['why']})
                continue
            try:
                got = G.update_agent(self.store, G.target_row(self.store, c['id']), self.WHO)
                out.append({'target': c['name'], 'updated': True,
                            'said': got.get('said') or 'updated to %s' % c['offered']})
            except (PluginError, LookupError) as e:
                bad += 1
                out.append({'target': c['name'], 'updated': False, 'said': str(e)})
        if self.json:
            self.out({'rows': out})
            return 1 if bad else 0
        if not out:
            print('no agent runs an older version than the one this acme ships')
        for x in out:
            print('%s: %s' % (x['target'], x['said']))
        return 1 if bad else 0

    def target_agents_enroll(self, what, rest):
        """acme --target-agent enroll new|list|revoke ID (1.0.120): the company enrollment
        codes - one code for many servers, each its own target waiting to be confirmed."""
        from acmelib.certs import agents as G
        from acmelib.plugins.base import PluginError
        a = self.args
        if what == 'new':
            try:
                got = G.enroll_new(self.store, self.WHO, title=a.title or '',
                                   mode=a.mode or 'passive',
                                   port=a.port if getattr(a, 'port', None) else G.PASSIVE_PORT,
                                   days=a.days if a.days is not None else 7,
                                   most=a.most if a.most is not None else 10,
                                   auto=bool(a.auto_confirm),
                                   # a team's enrollment code (1.0.125 on the pages; 1.0.126)
                                   team=getattr(a, 'owner', None) or None)
            except PluginError as e:
                raise SystemExit('acme: %s' % e)
            if self.json:
                return self.out(got) or 0
            print(got['code'])
            sys.stderr.write(
                'the enrollment code "%s"%s (%s mode, until %s, at most %d server%s)%s - on each '
                'server, as root (Windows: an elevated prompt, or the MSI\'s JOINCODE=):\n'
                '  acme-agent join CODE\nIt is shown this once.\n' % (
                    got['title'], (' of the team %s' % got['team']) if got.get('team') else '',
                    got['mode'], _when(got['until']), got['most'],
                    '' if got['most'] == 1 else 's',
                    ' - CONFIRMED AUTOMATICALLY: no fingerprint is compared' if got['auto']
                    else ' - each server then waits for its fingerprint to be confirmed '
                         '(acme --target-agent waiting)'))
            return 0
        if what == 'revoke':
            if not rest:
                raise SystemExit('acme: --target-agent enroll revoke ID (enroll list says them)')
            try:
                got = G.enroll_revoke(self.store, rest[0], self.WHO)
            except LookupError as e:
                raise SystemExit('acme: %s' % e)
            return self._said('revoked: the enrollment code "%s" - no other server joins with it'
                              % got['title'])
        rows = G.enroll_list(self.store)
        if self.json:
            return self.out({'rows': rows}) or 0
        if not rows:
            print('no enrollment code (acme --target-agent enroll new makes one)')
            return 0
        print('%-12s  %-24s  %-8s  %-7s  %-9s  %-20s  %s' % (
            'id', 'title', 'state', 'mode', 'servers', 'until', 'made by'))
        for r in rows:
            print('%-12s  %-24s  %-8s  %-7s  %-9s  %-20s  %s%s' % (
                r['id'], r['title'][:24], r['state'], r['mode'],
                '%d of %d' % (r['uses'], r['most']), _when(r['until']), r['by'],
                '  (confirmed automatically)' if r['auto'] else '') +
                (('  (the team %s)' % r['team']) if r.get('team') else ''))
        return 0

    def target_agents_waiting(self, rest):
        """acme --target-agent waiting (1.0.120): every agent asking to join, not confirmed
        yet - confirm each with acme --target-agent NAME confirm FINGERPRINT."""
        from acmelib.certs import agents as G
        rows = G.waiting(self.store)
        if self.json:
            return self.out({'rows': rows}) or 0
        if not rows:
            print('no agent waits to be confirmed')
            return 0
        for r in rows:
            print('%s  (%s, %s)' % (r['name'], 'Windows' if r['platform'] == 'windows'
                                    else 'Linux', r['mode']))
            for k, v in (('server', r['fqdn'] or r['host'] or '-'), ('from', r['ip'] or '-'),
                         ('system', r['os'] or '-'),
                         ('joined with', ('the enrollment code "%s"' % r['enroll']['title'])
                          if r['enroll'] else 'the target\'s own join code'),
                         ('asked', _when(r['at'])), ('fingerprint', r['fp_words'])) + (
                             (('team', r['owner']),) if r.get('owner') else ()):
                print('  %-12s %s' % (k, v))
            print('  acme --target-agent %s confirm %s' % (r['name'], r['fp']))
        return 0

    def _said(self, words):
        """What was done: the line, or {ok, message} with --json (1.0.119: text with --json)."""
        if self.json:
            self.out({'ok': True, 'message': words})
        else:
            print(words)
        return 0

    def target_agent_design(self, row, rest):
        """acme --target-agent NAME design show|text|forget (1.0.118): the policy designed in
        acme for it - documentation only, acme never sends it."""
        from acmelib.certs import agents as G
        from acmelib.certs import agent_policy as P
        what = (rest or ['show'])[0]
        pol = G.info(self.store, row).get('policy')
        d = P.design_view(self.store, row, pol)
        if what == 'forget':
            if not d:
                raise SystemExit('acme: the agent of %s has no saved design' % row['name'])
            self.sure('the policy design of the agent of %s is deleted' % row['name'])
            P.design_forget(self.store, row, self.WHO)
            return self._said('deleted: the policy design of the agent of %s' % row['name'])
        if what not in ('show', 'text'):
            raise SystemExit('acme: --target-agent NAME design show|text|forget')
        if not d:
            if self.json:
                return self.out({'design': None}) or 0
            print('the agent of %s has no saved design (the builder on its card saves one)'
                  % row['name'])
            return 0
        if what == 'text' and self.json:
            return self.out({'text': d['text']}) or 0
        if what == 'text':
            sys.stdout.write(d['text'] if d['text'].endswith('\n') else d['text'] + '\n')
            return 0
        if self.json:
            return self.out({'design': d}) or 0
        c = d['compare']
        rows = [('target', row['name']), ('design', d.get('title') or '(no title)'),
                ('version', '%d (%d kept)' % (d['n'], len(d['history']))),
                ('saved', '%s by %s' % (_when(d.get('at')), d.get('by') or '?')),
                ('entries', str(d.get('entries'))),
                ('the server', {'matches': 'its policy matches the saved design',
                                'differs': 'its policy differs: %d line%s only in the design, %d '
                                           'only on the server' % (
                                               len(c['added']), '' if len(c['added']) == 1
                                               else 's', len(c['removed'])),
                                'unknown': 'its policy is not known yet (look asks it)'}[
                                    c['state']])]
        if d.get('note'):
            rows.insert(2, ('note', d['note']))
        w = max(len(k) for k, _v in rows)
        for k, v in rows:
            print('%s  %s' % (k.ljust(w), v))
        for x in c.get('diff') or []:
            if x.startswith(('+', '-')) and not x.startswith(('+++', '---')):
                print('  %s' % x)
        print('(acme never sends it: on the server, as root, acme-agent policy apply - '
              'acme --target-agent %s design text shows the file)' % row['name'])
        return 0

    def target_agent_adcs(self, row, rest):
        """acme --target-agent NAME adcs-templates [HOST\\CA] [--json] (1.0.125): the Microsoft
        CAs and the templates each offers, as the agent of a Windows server reads them - and
        the policy lines that allow them."""
        from acmelib.certs import agent_policy as P
        got = P.adcs_lists(self.store, row, ca=rest[0] if rest else '')
        # the agent refused (its policy, an agent older than 1.0.125, the CA not reached) ends
        # non-zero whether or not it named a policy line (1.0.126: 0 without one), as look does;
        # a domain with no CA ("0 CAs") is an answer; not one CA whose templates were read is not
        failed = 1 if not got['cas'] and (got.get('needs') or not re.match(
            r'^\d+ CAs?$', str(got.get('said') or ''))) or (
            got['cas'] and all(c.get('problem') for c in got['cas'])) else 0
        if self.json:
            return self.out(got) or failed
        if not got['cas']:
            print('the agent of %s lists no CA: %s' % (row['name'], got.get('said') or '-'))
            for n in got.get('needs') or []:
                print('  allow it on the server (an elevated prompt): %s' % n.get('allow'))
            return failed
        for c in got['cas']:
            print('%s%s' % (c['config'], ('   (%s)' % c['name']) if c.get('name') else ''))
            for t in c.get('templates') or []:
                print('    %-32s %-32s %s' % (t['name'], t.get('display') or '',
                                              'allowed' if t.get('allowed') else ''))
            if c.get('problem'):
                print('    ! %s' % c['problem'])
            names = ','.join(t['name'] for t in c.get('templates') or []) or '*'
            if re.search(r'[^A-Za-z0-9_.,*-]', names):
                names = '"%s"' % names      # a name with a space: one word for the policy
            print('    -> acme-agent allow adcs "%s" template=%s' % (c['config'], names))
        return failed

    def target_agent_discover(self, row, rest):
        """acme --target-agent NAME discover [cached] [--kind K,K] [--json] (1.0.125): what
        services of the server use certificates, where their files are and which certificate
        each serves now - read by its agent (only with `allow discover` in its policy) - and
        the policy lines a deployment of each needs."""
        from acmelib.certs import agent_discover as AD
        kinds = getattr(self.args, 'kind', None) or ''
        if '--kind' in rest:
            i = rest.index('--kind')
            if i + 1 >= len(rest):
                raise SystemExit('acme: --target-agent NAME discover [cached] [--kind K,K]')
            kinds = rest[i + 1]
        if 'cached' in rest or '--cached' in rest:
            got = AD.cached(self.store, row)
            if got is None:
                got = {'target': row['name'], 'found': [], 'certs': [],
                       'said': 'no discovery was asked on %s yet' % row['name']}
                if not self.json:
                    # 1.0.126: it printed "0 services found", as if one found nothing
                    print('%s (acme --target-agent %s discover asks its agent)' % (
                        got['said'], row['name']))
                    return 0
        else:
            try:
                got = AD.run(self.store, row, kinds or None, self.WHO)
            except ValueError as e:
                raise SystemExit('acme: %s' % e)
        if self.json:
            return self.out(got) or (1 if got.get('refused') else 0)
        if got.get('refused'):
            print('the agent of %s refused the discovery: %s' % (row['name'], got['said']))
            if got.get('allow'):
                print('  allow it on the server (%s): %s' % (
                    'an elevated prompt' if got.get('platform') == 'windows' else 'as root',
                    got['allow']))
            return 1
        for line in AD.lines(got):
            print(line)
        n = len(got.get('found') or [])
        print('# %d service%s found on %s, %d certificate%s (%d not managed by acme)' % (
            n, '' if n == 1 else 's', row['name'], len(got.get('certs') or []),
            '' if len(got.get('certs') or []) == 1 else 's', got.get('unmanaged') or 0))
        return 0

    def target_agent_system(self, row, info):
        """acme --target-agent NAME system [--json] (1.0.120): what the agent told of its
        server, as its card's "The server" shows it."""
        from acmelib.certs import agent_system as AS
        v = info.get('system') or AS.view({})
        if self.json:
            return self.out({'target': row['name'], 'platform': info.get('platform'),
                             'version': info.get('version') or '', 'system': v}) or 0
        rows = [('target', row['name'])] + AS.lines(v)
        w = max(len(k) for k, _v in rows)
        for k, val in rows:
            print('%s  %s' % (k.ljust(w), val))
        for x in v.get('warnings') or []:
            print('! %s' % x['words'])
        return 0

    def target_agent(self, words):
        """acme --target-agent NAME show|code|confirm FP|look|policy|renew|update|forget
        (1.0.116) | design show|text|forget (1.0.118); acme --target-agent all update."""
        from acmelib.certs import agents as G
        from acmelib.plugins.base import PluginError
        if words == ['waiting']:
            return self.target_agents_waiting([])
        if words == ['enroll']:
            return self.target_agents_enroll('list', [])
        if len(words) < 2:
            raise SystemExit(TARGET_AGENT_USAGE)
        name, what, rest = words[0], words[1], words[2:]
        if name == 'all' and what == 'update':
            return self.target_agents_update()
        if name == 'enroll' and what in ('new', 'list', 'revoke'):
            return self.target_agents_enroll(what, rest)
        from acmelib.certs import cli_138          # watched more closely (1.0.138)
        if name == 'all' and what in ('keys', 'keys-rotate'):
            return cli_138.agent_all(self, what)
        try:
            row = G.target_row(self.store, name)
        except LookupError as e:
            from acmelib.certs import store as S
            other = S.plugin_row(self.store, 'target', name)
            if other:
                # it said "there is no target with acme-agent of that name" of a target that
                # is there, of another kind (hunt w2)
                raise SystemExit('acme: the target %s is a %s one, not a "Server with '
                                 'acme-agent" (acme --targets)' % (other['name'], other['kind']))
            raise SystemExit('acme: %s (acme --targets)' % e)
        try:
            if what == 'code':
                got = G.code_new(self.store, row, self.WHO)
                if self.json:
                    return self.out(got) or 0
                print(got['code'])
                # a Windows server has no root (1.0.124): an elevated prompt, as its card says
                if G.platform_of(self.store, row) == 'windows':
                    sys.stderr.write('a join code for %s (%s mode) - on the server, in an elevated '
                                     'prompt (Run as administrator), within an hour:\n  acme-agent '
                                     'join CODE\n(or at the MSI\'s Join step, or msiexec /i ... /qn '
                                     'JOINCODE=CODE)\n' % (row['name'], got['mode']))
                else:
                    sys.stderr.write('a join code for %s (%s mode) - on the server, as root, within '
                                     'an hour:\n  acme-agent join CODE\n' % (row['name'], got['mode']))
                return 0
            if what == 'confirm':
                if not rest:
                    raise SystemExit('acme: --target-agent NAME confirm FINGERPRINT')
                G.confirm(self.store, row, ' '.join(rest), self.WHO)
                info = G.look(self.store, row, self.WHO) if G.mode_of(row) == 'passive' \
                    else G.info(self.store, row)
                return self._said('confirmed: the agent of %s has its certificate (%s)' % (
                    row['name'], info.get('state')))
            if what == 'look':
                info = G.look(self.store, row, self.WHO)
            elif what == 'renew':
                G.renew_cert(self.store, row, self.WHO)
                info = G.info(self.store, row)
            elif what == 'update':
                got = G.update_agent(self.store, row, self.WHO)
                return self._said(got.get('said') or 'updated')
            elif what == 'forget':
                self.sure('the agent of %s is no longer let in' % row['name'])
                G.forget(self.store, row, self.WHO)
                return self._said('forgotten: the agent of %s is no longer let in' % row['name'])
            elif what in ('show', 'policy', 'system'):
                info = G.info(self.store, row)
            elif what == 'design':
                return self.target_agent_design(row, rest)
            elif what == 'adcs-templates':
                return self.target_agent_adcs(row, rest)
            elif what == 'discover':
                return self.target_agent_discover(row, rest)
            elif what in cli_138.AGENT_VERBS:
                return cli_138.agent_verb(self, row, what, rest)
            else:
                raise SystemExit(TARGET_AGENT_USAGE)
        except PluginError as e:
            raise SystemExit('acme: %s' % e)
        if what == 'system':
            return self.target_agent_system(row, info)
        # look (1.0.124): an agent acme could not reach (or that refused) ends non-zero, as any
        # other failure - it ended 0 with the error only in "said"
        failed = 1 if what == 'look' and info.get('said') else 0
        if self.json:
            return self.out(info if what != 'policy' else (info.get('policy') or {})) or failed
        if what == 'policy':
            pol = info.get('policy')
            if not pol:
                print('the agent of %s has not said its policy yet' % row['name'])
                return 0
            m = G.agent_mod()
            print('# the policy of the agent of %s, as it said %s - sha256 %s' % (
                row['name'], _when(info.get('policy_at')), str(pol.get('hash'))[:16]))
            print('\n'.join(m.policy_lines(dict(m.parse_policy(''), **{
                k: pol.get(k) for k in ('files', 'units', 'tests', 'scripts', 'script_hashes',
                                        'from', 'self_update', 'connect', 'probe',
                                        'probe_local', 'limits')
                if pol.get(k) is not None}))) or '# nothing is allowed')
            return 0
        def many(n, one, more):
            return '%d %s' % (n, one if n == 1 else more)
        conf = G.target_conf(row)
        rows = [('target', row['name']), ('mode', info['mode']), ('state', info['state']),
                ('agent', info.get('agent_id') or '-'), ('version', info.get('version') or '-'),
                ('host', info.get('agent_host') or info.get('host') or '-')]
        # as the card on the page says it (1.0.116 parity): where acme reaches it, the system
        if info['mode'] == 'passive' and conf.get('host'):
            rows.append(('address', '%s:%s' % (conf['host'], conf.get('port') or G.PASSIVE_PORT)))
        if info.get('via'):
            rows.append(('reached through', info['via']))
        if info.get('os'):
            rows.append(('system', info['os']))
        # 1.0.120: what it told of its server, in short (acme --target-agent NAME system: all)
        from acmelib.certs import agent_system as AS
        sv = info.get('system') or {}
        if sv.get('state') == 'old':
            rows.append(('server', 'the agent is too old to tell (update it)'))
        elif sv.get('facts'):
            sf = sv['facts']
            bits = []
            if sv.get('uptime') is not None:
                bits.append('up %s' % AS.span(sv['uptime']))
            if sv.get('skew') is not None:
                bits.append('clock %+.1f s' % sv['skew'])
            if sf.get('reboot'):
                bits.append('a restart pending')
            rows.append(('server', '%s%s' % (sf.get('fqdn') or sf.get('hostname') or '-', (
                ' - ' + ', '.join(bits)) if bits else '')))
            for x in sv.get('warnings') or []:
                rows.append(('  look at', x['words']))
        rows += [('last heard', _when(info.get('last_seen'))),
                 ('certificate ends', _when(info.get('cert_end'))),
                 ('key', G.fp_words(info.get('key_fp')) if info.get('key_fp') else '-')]
        if info.get('pending'):
            rows.append(('to confirm', info['pending']['fp_words'] +
                         (' (confirmed)' if info['pending']['confirmed'] else '')))
        if info.get('code_until'):
            rows.append(('join code', 'waiting to be used, until %s' % _when(info['code_until'])))
        if info.get('policy_summary'):
            ps = info['policy_summary']
            words = [many(ps['files'], 'folder', 'folders'), many(ps['units'], 'unit', 'units'),
                     many(ps['tests'], 'test', 'tests'), many(ps['scripts'], 'script', 'scripts')]
            if ps.get('probes'):
                words.append(many(ps['probes'], 'test from there', 'tests from there'))
            if ps.get('connects'):
                words.append(many(ps['connects'], 'connection', 'connections'))
            if ps.get('self_update'):
                words.append('updates from acme')
            if ps.get('problems'):
                words.append(many(ps['problems'], 'line not read', 'lines not read'))
            rows.append(('policy', ', '.join(words)))
        elif info.get('joined'):
            rows.append(('policy', 'not said yet (look asks it)'))
        upd = info.get('update') or {}
        if upd.get('newer'):
            rows.append(('newer agent', '%s offered - %s' % (upd.get('offered'), (
                'acme --target-agent %s update' % row['name']) if upd.get('allowed') else
                'its policy does not let acme send it (acme-agent allow self-update)')))
        if info.get('blocked'):
            b = info['blocked']
            rows.append(('policy blocked', '%s (%s)' % (b.get('what') or '?', _when(b.get('at')))))
            for x in b.get('allow') or []:
                rows.append(('  allow it', 'sudo ' + x))
        if info.get('keys_of'):
            rows.append(('keys made there', ', '.join(info['keys_of'])))
        if info.get('last_error'):
            rows.append(('last error', info['last_error']))
        if info.get('said'):
            rows.append(('said', info['said']))
        for k, v in rows:
            print('%-18s %s' % (k, v))
        return failed

    def fam_action(self, fam, name, key):
        from acmelib.certs import api
        row = self.fam_row(fam, name)
        cls, _f = self.fam_fields(fam, row['kind'])
        act = next((x for x in cls.actions or [] if x.get('key') == key), None)
        if not act:
            raise SystemExit('acme: %s (%s) can do %s' % (row['name'], row['kind'], ', '.join(
                x['key'] for x in cls.actions or []) or 'nothing besides its work'))
        if act.get('confirm'):
            self.sure('%s: %s' % (row['name'], act['confirm'].rstrip('?')))
        try:
            got = api.family_action(self.store, fam, {'id': row['id'], 'action': key}, self.WHO,
                                    echo=None if (self.json or act.get('file')) else self.echo)
        except (ValueError, LookupError) as e:
            raise SystemExit('acme: %s' % e)
        if self.json:
            self.out(got)
        elif got.get('file'):
            # a file handed over (the nginx config): printed as it is, to redirect into a file
            sys.stdout.write(got['file']['text'])
        else:
            print(self.pal.ok_line(got['said'].split('\n')[0]) if got['ok']
                  else self.pal.bad_line(got['said']))
        return 0 if got['ok'] else 1

    # ---- the modules ---------------------------------------------------------------------------
    def plugins(self):
        from acmelib.certs import api
        got = api.plugins_view(self.store)
        if self.json:
            self.out(got)
            return 0
        for fam in ('issuer', 'challenge', 'target'):
            print(self.pal.head(fam + 's'))
            rows = []
            for d in got.get(fam, []):
                origin = {'builtin': ''}.get(d.get('origin'), 'OVERRIDE' if d.get('overrides')
                                             else 'own')
                vers = d.get('versions') or []
                if vers:
                    words = ', '.join('%s%s%s' % (v.get('version') or '(plain)',
                                                  '*' if v.get('default') else '',
                                                  '' if v.get('origin') == 'builtin' else
                                                  (' override' if v.get('overrides') else ' own'))
                                      for v in vers)
                else:
                    words = d.get('version') or ''
                rows.append([d['kind'], d['title'], d.get('vendor') or '', origin, words,
                             ', '.join(x['key'] for x in d.get('actions') or []) or '-',
                             d.get('module') if d.get('origin') == 'custom' else
                             os.path.basename(d.get('module') or '')])
            self.table(rows, ['kind', 'title', 'vendor', 'origin', 'versions (* default)',
                              'actions', 'file'])
        if got.get('broken'):
            print(self.pal.bad('did not load'))
            for b in got['broken']:
                print('  %s: %s' % (b['file'], b['words']))
        cm = got.get('custom') or {}
        if cm.get('files') or cm.get('others'):
            print(self.pal.head('\nmodules of your own on %s (%s)' % (cm.get('node'),
                                                                     cm.get('dir'))))
            for f in cm.get('files') or []:
                print('  %s  %s' % (f['path'], self.pal.dim(f['sha256'][:16])))
            for o in cm.get('others') or []:
                bad = o['missing_here'] or o['only_here'] or o['different']
                print('  %s %s' % (self.pal.warn('!') if bad else self.pal.good('✔'),
                                   'node %s: %s' % (o['node'], '; '.join(filter(None, [
                                       'not here: ' + ', '.join(o['missing_here'])
                                       if o['missing_here'] else '',
                                       'only here: ' + ', '.join(o['only_here'])
                                       if o['only_here'] else '',
                                       'different: ' + ', '.join(o['different'])
                                       if o['different'] else ''])) or 'the same')))
            if any(o['missing_here'] or o['different'] for o in cm.get('others') or []):
                print(self.pal.dim('  acme --plugins-sync NODE   writes that node\'s files here'))
        print(self.pal.dim('  acme --plugin KIND: what one of them takes'))
        return 0

    def checks_list(self):
        from acmelib.certs import checks as C
        want = None if self.args.checks in (None, '', '*') else self.args.checks
        rows = C.rows(self.store, cert_id=self.cert_ref(want)['id'] if want else None)
        if self.json:
            self.out({'checks': rows})
            return 0
        if not rows:
            print('  no test attached%s - acme --check-attach CERT TEST' % (
                ' to ' + want if want else ''))
            return 0
        p = self.pal
        tone = {'ok': p.good, 'warn': p.warn}
        self.table([[r['id'], r.get('cert') or '', r.get('test') or '', r.get('where') or '',
                     tone.get(r.get('last_state'), p.bad)(r.get('last_state') or '-')
                     if r.get('last_state') else '-', _short(r.get('last_said') or '', 70)]
                    for r in rows], ['ID', 'CERTIFICATE', 'TEST', 'WHAT', 'LAST', 'SAID'])
        return 0

    def check_run(self):
        from acmelib.certs import checks as C
        what = str(self.args.check_run or '').strip()
        if what.isdigit():
            ids = [int(what)]
            label = 'test %s' % what
        elif what.startswith('test:'):
            ids = C.runnable(self.store, [r['id'] for r in C.rows(self.store, test=what[5:])])
            label = 'the test %s on its certificates' % what[5:]
        elif what.startswith('cert:'):
            cert = self.cert_ref(what[5:])
            ids = C.runnable(self.store, [r['id'] for r in C.rows(self.store, cert_id=cert['id'])])
            label = 'the tests of %s' % cert['name']
        elif what == 'all':
            # As Run the tests on the page (1.0.77): those switched off are not run.
            ids = C.runnable(self.store, [r['id'] for r in C.rows(self.store)])
            label = 'every test'
        else:
            raise SystemExit('acme: --check-run ID, cert:NAME, test:NAME or all')
        if not ids:
            raise SystemExit('acme: there is no test to run (or every one is switched off)')
        to, sms_to = self._report_to()
        bad, out = 0, []
        for i in ids:
            got = C.run(self.store, i)
            out.append(dict(got, id=i))
            if not got['ok']:
                bad += 1
            if not self.json:
                line = '%s  %s' % (i, got['said'])
                print(self.pal.ok_line(line) if got['ok'] else self.pal.bad_line(line))
        sent = ''
        if to or sms_to:
            from acmelib.certs import checkreport as R
            sent = R.send(self.store, ids, label, to, sms_to, self.WHO)
            if not self.json:
                print('  ' + sent)
        if self.json:
            self.out({'results': out, 'report': sent})
        return 1 if bad else 0

    def _report_to(self):
        from acmelib.certs import checkreport as R
        a = self.args
        to, sms_to = [], []
        try:
            if a.report_to:
                to = R.addresses(self.E._alerts_to('report_to') if a.report_to == 'alerts'
                                 else a.report_to)
                if not to:
                    raise ValueError('no address to send the report to')
            if a.sms_to:
                sms_to = R.phones(a.sms_to)
                if (self.E.CONFIG.get('sms_mode') or 'off') == 'off':
                    raise ValueError('sending SMS is switched off - Settings → Codes by e-mail '
                                     'and SMS')
        except ValueError as e:
            raise SystemExit('acme: %s' % e)
        return to, sms_to

    def check_after(self):
        ident, targets = self.args.check_after
        t = '' if targets.strip().lower() in ('any', '*', '') else targets
        got = self.api('POST', '/api/checks/after', body={'id': ident, 'target': t})
        return self.done('it runs after %s' % ('no deployment (by its schedule only)' if t == '-'
                                               else ('a deployment on ' + t) if t
                                               else 'any deployment'), got)

    def check_switch(self):
        ident, state = self.args.check_switch
        if state not in ('on', 'off'):
            raise SystemExit('acme: --check-switch ID on|off')
        got = self.api('POST', '/api/checks/switch', body={'id': ident, 'enabled': state == 'on'})
        return self.done('switched %s' % state, got)

    def check_attach(self):
        args = self.args.check_attach
        if len(args) < 2:
            raise SystemExit('acme: --check-attach CERT TEST [TEST...]')
        cert = self.cert_ref(args[0])
        got = self.api('POST', '/api/checks/attach', body={'cert_id': cert['id'],
                                                           'tests': args[1:]})
        return self.done(got.get('message') or 'attached', got)

    def check_detach(self):
        got = self.api('POST', '/api/checks/detach', body={'id': self.args.check_detach})
        return self.done(got.get('message') or 'taken off', got)

    def module_mark(self):
        mod, state = self.args.module_mark
        m = re.match(r'^(source|validation|target|issuer|challenge)s?/([a-z0-9_]+)(?:@(.*))?\Z',
                     mod.strip())
        if not m:
            raise SystemExit('acme: the module as family/kind[@version], e.g. '
                             'target/netscaler@14.1')
        fam = {'source': 'issuer', 'validation': 'challenge'}.get(m.group(1), m.group(1))
        state = '' if state in ('none', '-', '') else state
        got = self.api('POST', '/api/modules/mark', body={
            'family': fam, 'kind': m.group(2), 'version': m.group(3) or '', 'state': state,
            'note': self.args.note or ''})
        return self.done(got.get('message') or 'done', got)

    def module_marks_export(self):
        from acmelib.certs import custom_modules as CM
        from acmelib import __version__
        self.out(CM.export_marks(self.store, __version__))
        return 0

    def plugins_sync(self):
        from acmelib.certs import custom_modules as CM
        node = self.args.plugins_sync
        a = self.args
        self.sure('the modules of your own that %s keeps in the database are written into %s%s'
                  % (node, CM.plugins_dir(), ' and the files it does not have taken away'
                     if a.remove else ''))
        try:
            done = CM.sync(self.store, node, remove=bool(a.remove),
                           say=lambda w: print('  ' + self.pal.warn(w)))
        except (ValueError, OSError) as e:
            raise SystemExit('acme: %s' % e)
        for what, rel in done:
            print('  %s %s' % (what, rel))
        CM.record(self.store)
        return self.done('%d file(s) changed - restart acme (systemctl restart acme) to load '
                         'them' % len(done) if done else 'nothing to change: the files are the '
                         'same', {'ok': True, 'changed': done})

    def _fields_table(self, fields):
        rows = []
        for f in fields:
            t = f.get('type') or 'text'
            if t == 'select' and f.get('options'):
                t = 'one of: ' + ' '.join(str(o[0]) for o in f['options'])
            cond = ' '.join('%s=%s' % (k, '|'.join(str(x) for x in v))
                            for k, v in (f.get('show_if') or {}).items())
            rows.append([f['key'], _short(t, 60), 'yes' if f.get('required') else '',
                         _short(f.get('default'), 24) if f.get('default') not in (None, '', [])
                         else '', ('when ' + cond) if cond else ('more' if f.get('advanced')
                                                                 else ''),
                         f.get('label') or ''])
        self.table(rows, ['key', 'type', 'needed', 'default', 'shown', 'what'])
        import textwrap
        for f in fields:
            if f.get('help'):
                for i, line in enumerate(textwrap.wrap(f['help'], max(40, self.pal.width - 26))):
                    print('  %s %s' % (self.pal.info('%-20s' % (f['key'] if i == 0 else '')),
                                       self.pal.dim(line)))

    def plugin(self):
        from acmelib.certs import api
        want = self.args.plugin
        fam_want = None
        if '/' in want:
            fam_want, want = want.split('/', 1)
            fam_want = {'source': 'issuer', 'sources': 'issuer', 'issuers': 'issuer',
                        'validation': 'challenge', 'validations': 'challenge',
                        'challenges': 'challenge', 'targets': 'target', 'test': 'check',
                        'tests': 'check', 'checks': 'check'}.get(fam_want, fam_want)
        got = api.plugins_view(self.store)
        found = [(fam, d) for fam in ('issuer', 'challenge', 'target', 'check')
                 for d in got.get(fam, [])
                 if d['kind'] == want and (not fam_want or fam == fam_want)]
        if not found:
            raise SystemExit('acme: there is no module %s (acme --plugins)' % self.args.plugin)
        if self.json:
            self.out({'modules': [dict(d, family=fam) for fam, d in found]})
            return 0
        p = self.pal
        for fam, d in found:
            word = FAMILIES[fam][0]
            print('%s  %s - %s (%s)' % (p.head(d['kind']), word, d['title'], d.get('vendor')))
            if d.get('description'):
                print('  ' + d['description'])
            if d.get('doc'):
                print(p.dim('  docs/%s' % os.path.basename(d['doc'])))
            print(p.head('\nits settings') + p.dim('   acme --%s-add NAME --kind %s --set '
                                                  'KEY=VALUE ...' % (word, d['kind'])))
            if d.get('fields'):
                self._fields_table(d['fields'])
            else:
                print('  (none)')
            if fam == 'target':
                print(p.head('\na deployment\'s options') + p.dim('   acme --deploy-add CERT '
                                                                  'TARGET --set KEY=VALUE ...'))
                if d.get('deploy_fields'):
                    self._fields_table(d['deploy_fields'])
                else:
                    print('  (none)')
            if d.get('discover'):
                print(p.head('\nfound from the account') + p.dim(
                    '   acme --%s-discover NAME (--fill)' % word))
                print('  asks only: %s' % ', '.join((d['discover'].get('keys') or [])))
            if d.get('actions'):
                print(p.head('\nwhat it can do besides') + p.dim('   acme --%s-action NAME '
                                                                 'ACTION' % word))
                for x in d['actions']:
                    print('  %s  %s' % (p.good('%-12s' % x['key']), x.get('label') or ''))
                    if x.get('help'):
                        print('  %s  %s' % (' ' * 12, p.dim(x['help'])))
            print()
        return 0

    # ---- deployments -------------------------------------------------------------------------
    def _deploy_table(self, rows, cert=True, target=True):
        heads = ['id'] + (['certificate'] if cert else []) + (['target'] if target else []) + \
            ['state', 'version', 'last ok', '', 'options', 'error']
        out = []
        for d in rows:
            opts = dict(d.get('options') or {})
            for k in d.get('secret_set') or []:
                opts[k] = opts.get(k) or '(set)'          # dots and its last two
            st = d.get('state') or ''
            if d.get('outdated') and st == 'ok':
                st = 'outdated'
            out.append([d['id']] + ([d.get('cert_name') or d.get('cert_id')] if cert else []) +
                       ([d['target']] if target else []) +
                       [st, d.get('deployed_version') or '-', _when(d.get('last_ok')),
                        _onoff(d.get('enabled', 1)),
                        _short(' '.join('%s=%s' % (k, _short(v, 30)) for k, v in
                                        sorted(opts.items()) if v not in (None, '', [])), 50),
                        (d.get('last_error') or '')[:50]])
        self.table(out, heads)

    def deploys(self):
        from acmelib.certs import api
        cert = '' if self.args.deploys == '*' else self.args.deploys
        if cert:
            self.cert_ref(cert)
        try:
            rows = api.deploy_rows(self.store, cert=cert, full=True)
        except LookupError as e:
            raise SystemExit('acme: %s' % e)
        if self.json:
            self.out({'rows': rows, 'total': len(rows)})
            return 0
        self._deploy_table(rows, cert=not cert)
        print(self.pal.dim('  %d deployment(s)' % len(rows)))
        return 0

    def _deploy_fields(self, target):
        row = self.fam_row('target', target)
        cls, fields = self.fam_fields('target', row['kind'], 'deploy_fields')
        return row, fields

    def deploy_add(self):
        cert, target = self.args.deploy_add
        c = self.cert_ref(cert)
        trow, fields = self._deploy_fields(target)
        opts = self.module_config(fields, {}, adding=True, what='a deployment to %s (%s)' % (
            trow['name'], trow['kind']))
        body = {'cert_id': c['id'], 'target': trow['name'], 'options': opts,
                'enabled': 1 if self._enabled() is None else self._enabled()}
        if self.args.note:
            body['note'] = self.args.note
        got = self.api('POST', '/api/deploys/save', body=body)
        return self.done('%s goes to %s from now on (deployment %s) - acme --deploy-run %s puts '
                         'it there now' % (c['name'], trow['name'], got['id'], got['id']), got)

    def _deploy_row(self, ident):
        row = self.store.db.row('SELECT * FROM cert_deploys WHERE id = ?', (ident,))
        if not row:
            raise SystemExit('acme: there is no deployment %s (acme --deploys)' % ident)
        return row

    def deploy_edit(self):
        from acmelib.certs import store as S
        row = self._deploy_row(self.args.deploy_edit)
        trow, fields = self._deploy_fields(row['target'])
        pub = S.deploy_public(self.store, row, True)
        cur = dict(pub.get('options') or {})
        cur['__secret_set__'] = list(pub.get('secret_set') or [])
        body = {'id': row['id']}
        if self.sets():
            body['options'] = self.module_config(fields, cur, what='the deployment to %s' %
                                                 trow['name'])
        if self._enabled() is not None:
            body['enabled'] = self._enabled()
        if self.args.note:
            body['note'] = self.args.note
        if len(body) == 1:
            raise SystemExit('acme: nothing to change - --set KEY=VALUE, --enabled, --note')
        got = self.api('POST', '/api/deploys/save', body=body)
        return self.done('deployment %s changed' % row['id'], got)

    def deploy_del(self):
        row = self._deploy_row(self.args.deploy_del)
        self.sure('the deployment %s (to %s) is taken away - the device keeps what it has' % (
            row['id'], row['target']))
        got = self.api('POST', '/api/deploys/delete', body={'id': row['id']})
        return self.done('deployment %s taken away' % row['id'], got)

    def deploy_run(self):
        from acmelib.certs import deployer, store as S
        row = self._deploy_row(self.args.deploy_run)
        c = S.cert_need(self.store, row['cert_id'])
        if not c.get('cert_pem'):
            raise SystemExit('acme: %s has not been issued yet' % c['name'])
        job = self._run_job('deploy', deployer.deploy_job(c['id'], [row['id']], force=True),
                            c['id'], '%s to %s' % (c['name'], row['target']))
        return 0 if job.ok else 1

    def _deploy_test_body(self, ident):
        """{id, target, options}: the saved deployment, --set over its options (nothing saved)."""
        from acmelib.certs import store as S
        row = self._deploy_row(ident)
        body = {'id': row['id'], 'target': row['target'], 'cert_id': row['cert_id']}
        if self.sets():
            trow, fields = self._deploy_fields(row['target'])
            pub = S.deploy_public(self.store, row, True)
            cur = dict(pub.get('options') or {})
            cur['__secret_set__'] = list(pub.get('secret_set') or [])
            body['options'] = self.module_config(fields, cur, what='the deployment to %s' %
                                                 trow['name'], need=False)
        return row, body

    def deploy_preview(self):
        """A deployment's files and the variables of its script (POST /api/deploys/preview)."""
        row, body = self._deploy_test_body(self.args.deploy_preview)
        got = self.api('POST', '/api/deploys/preview', body=body)
        if self.json:
            self.out(got)
            return 0
        p = self.pal
        cert = got.get('cert')
        if not cert:
            # a target that writes no files answers without the certificate's name: it said
            # "deployment 2: 2 to wh" and "acme --run-plan  says" (hunt w2)
            from acmelib.certs import store as S
            cert = (S.cert_get(self.store, row['cert_id']) or {}).get('name') or row['cert_id']
        print(p.head('deployment %s: %s to %s' % (row['id'], cert, row['target'])))
        if not got.get('supported'):
            print('  its target writes no files of its own to preview (acme --run-plan %s says '
                  'what it does)' % cert)
            return 0
        if not got.get('issued'):
            print(p.dim('  not issued yet: the sizes are guessed'))
        files = got.get('files') or []
        for f in files:
            print('  %s' % (f.get('full') or f.get('path')))
            print('      %s' % p.dim(', '.join(x for x in (
                f.get('format') or '', ('mode %s' % f['mode']) if f.get('mode') else '',
                ('owner %s' % f['owner']) if f.get('owner') else '',
                ('%s%s B' % ('' if f.get('exact') else '≈', f['size']))
                if f.get('size') is not None else '',
                'holds the private key' if f.get('key') else '') if x)))
        if not files:
            print('  no file is written')
        sc = got.get('script') or {}
        if sc:
            self.kv([('then runs', sc.get('words') or sc.get('command') or sc.get('path') or
                      _short(sc, 120))], 12)
        pw = got.get('password') or {}
        if pw.get('needed'):
            self.kv([('password', '%s%s' % (pw.get('mode'), '' if pw.get('set') or
                                            pw.get('mode') != 'fixed' else ' - none set'))], 12)
        env = got.get('env') or {}
        if env:
            print(p.info('  its script is given'))
            for k in sorted(env):
                print('    %s=%s' % (k, str(env[k]).replace('\n', ' ')))
        bad = 0
        for x in got.get('problems') or []:
            lv = x.get('level') if isinstance(x, dict) else 'warn'
            words = x.get('words') if isinstance(x, dict) else str(x)
            bad += lv == 'bad'
            print('  %s' % (p.bad_line(words) if lv == 'bad' else p.warn('! ' + str(words))))
        return 1 if bad else 0

    def deploy_dry_run(self):
        """The test of a deployment (POST /api/deploys/dry_run): nothing put in place."""
        row, body = self._deploy_test_body(self.args.deploy_dry_run)
        body['run_script'] = True
        got = self.api('POST', '/api/deploys/dry_run', body=body)
        ok = bool(got.get('ok'))
        if self.json:
            self.out(got)
            return 0 if ok else 1
        for st in got.get('steps') or []:
            if isinstance(st, (list, tuple)) and len(st) >= 3:
                self.echo(st)
        line = 'job %s: %s' % (got.get('job_id'), got.get('said') or ('passed' if ok else
                                                                      'failed'))
        print(self.pal.ok_line(line) if ok else self.pal.bad_line(line))
        return 0 if ok else 1

    # ---- the authorities ---------------------------------------------------------------------
    def cas(self):
        got = self.api('GET', '/api/cas')
        if self.json:
            self.out(got)
            return 0
        names = {r['id']: r['name'] for r in got['rows']}
        self.table([[r['id'], r['name'], names.get(r.get('parent_id')) or '(root)',
                     r.get('key_type') or '', _when(r.get('not_after'), '%Y-%m-%d'),
                     'yes' if r.get('has_key') else 'no', r.get('issued') or 0,
                     (r.get('subject_dn') or '')[:50]] for r in got['rows']],
                   ['id', 'authority', 'under', 'key', 'ends', 'can sign', 'signed', 'subject'])
        return 0

    def ca_default(self):
        ref = str(self.args.ca_default).strip()
        ident = '' if ref.lower() in ('', 'none', '-') else self.ca_ref(ref)['id']
        got = self.api('POST', '/api/cas/default', body={'id': ident})
        return self.done(got.get('message') or 'done', got)

    def ca_publish(self):
        ca, yes = self.args.ca_publish
        if yes.lower() not in ('on', 'off'):
            raise SystemExit('acme: --ca-publish CA on|off')
        r = self.ca_ref(ca)
        got = self.api('POST', '/api/cas/publish', body={'id': r['id'],
                                                         'published': yes.lower() == 'on'})
        pki = got.get('pki') or {}
        words = got.get('message') or ''
        if yes.lower() == 'on' and not pki.get('on'):
            words += ' - but publishing is switched off (pki_publish)'
        elif yes.lower() == 'on':
            words += ': %s' % (pki.get('urls') or {}).get('crl', '')
        return self.done(words, got)

    def ca_pki_urls(self):
        r = self.ca_ref(self.args.ca_pki_urls)
        got = self.api('POST', '/api/cas/pki_urls', body={'id': r['id']})
        return self.done('%s: CRL %s, CA certificate %s - for what it signs from now on' % (
            r['name'], got.get('crl_url'), got.get('aia_url')), got)

    def ca_pki_check(self):
        r = self.ca_ref(self.args.ca_pki_check)
        got = self.api('POST', '/api/cas/pki_check', body={'id': r['id']})
        if self.json:
            self.out(got)
            return 0 if got.get('ok') else 1
        p = self.pal
        for level, words in got.get('steps') or []:
            mark = {'ok': p.good('ok  '), 'bad': p.bad('bad '), 'warn': p.warn('warn')}.get(
                level, p.dim('    '))
            print('  %s %s' % (mark, words))
        return 0 if got.get('ok') else 1

    def ca_ref(self, ref):
        from acmelib.certs import api
        try:
            return api.ca_row(self.store, ref)
        except LookupError as e:
            raise SystemExit('acme: %s (acme --cas)' % str(e).strip('\'"'))

    def ca_show(self):
        r = self.ca_ref(self.args.ca_show)
        got = self.api('GET', '/api/cas/one', args={'id': str(r['id']),
                                                     'per': str(self.args.limit or 40)})
        if self.json:
            self.out(got)
            return 0
        ca = got['ca']
        p = self.pal
        print(p.head(ca.get('name') or r['name']))
        self.kv([('subject', ca.get('subject_dn') or r.get('subject_dn')),
                 ('key', r.get('key_type')), ('can sign', 'yes' if ca.get('has_key') else 'no'),
                 ('valid', '%s - %s' % (_when(r.get('not_before')), _when(r.get('not_after')))),
                 ('sha-256', r.get('fingerprint')), ('path length', r.get('path_len')),
                 ('CRL', 'every %s days, last %s' % (r.get('crl_days'), _when(r.get('crl_at')))),
                 ('CRL address', r.get('crl_url')), ('AIA address', r.get('aia_url')),
                 ('under it', ', '.join(got.get('children') or [])),
                 ('default', 'yes - offered first' if ca.get('is_default') else '')])
        pki = got.get('pki') or {}
        if pki.get('urls'):
            u = pki['urls']
            print(p.head('\npublished on acme'))
            self.kv([('published', 'yes' if pki.get('published') else (
                'no - publishing is off (pki_publish)' if not pki.get('on') else
                'no - its switch is off (acme --ca-publish %s on)' % r['name'])),
                ('CRL', u.get('crl')), ('CRL (PEM)', u.get('crl_pem')),
                ('certificate', u.get('cert')), ('certificate (PEM)', u.get('cert_pem')),
                ('last CRL', _when(pki.get('this_update'))),
                ('next update', _when(pki.get('next_update'))),
                ('made again', _when(pki.get('refresh_due'))),
                ('in what it signs', 'acme\'s own addresses' if pki.get('own_urls') else
                 'other addresses (acme --ca-pki-urls %s)' % r['name'])])
        print(p.head('\nwhat it signed'))
        self.table([[i.get('serial'), _short(i.get('subject_dn') or i.get('names'), 40),
                     _when(i.get('not_after'), '%Y-%m-%d'),
                     ('revoked %s' % (i.get('reason') or '')) if i.get('revoked') else 'valid',
                     i.get('by_who') or ''] for i in got.get('issued') or []],
                   ['serial', 'subject', 'ends', 'state', 'by'])
        return 0

    def _ca_extra(self, body):
        for k, op, v in self.sets():
            if k in ('crl_days', 'path_len', 'days'):
                if not v.strip().lstrip('-').isdigit():
                    raise SystemExit('acme: %s is a number' % k)
                body[k] = int(v)
            elif k in ('crl_url', 'aia_url', 'ocsp_url'):
                body[k] = v
            elif k == 'name_constraints':
                body[k] = as_list(v)
            else:
                raise SystemExit('acme: an authority takes --set crl_days crl_url aia_url '
                                 'ocsp_url path_len name_constraints, not %s' % k)
        return body

    def ca_create(self):
        a = self.args
        name = a.ca_create or a.ca_sub
        subj = {}
        for part in (a.subject or 'CN=%s' % name).split(','):
            if '=' in part:
                k, v = part.split('=', 1)
                subj[k.strip()] = v.strip()
        body = {'name': name, 'subject': subj,
                'key_type': a.key_type or ('ec-384' if a.ca_create else 'ec-256'),
                'days': a.days if a.days is not None else (3650 if a.ca_create else 1825)}
        if a.ca_sub:
            if not a.parent:
                raise SystemExit('acme: --ca-sub needs --parent CA (the authority that signs it)')
            body['parent_id'] = self.ca_ref(a.parent)['id']
        got = self.api('POST', '/api/cas/create', body=self._ca_extra(body))
        return self.done('authority %s made (id %s)%s' % (
            name, got.get('id'), (', under %s' % a.parent) if a.ca_sub else ''), got)

    def ca_request(self):
        """An intermediate for a CA elsewhere (w3): its key made here, its request given out."""
        a = self.args
        name = a.ca_request
        subj = {}
        for part in (a.subject or 'CN=%s' % name).split(','):
            if '=' in part:
                k, v = part.split('=', 1)
                subj[k.strip()] = v.strip()
        body = {'name': name, 'subject': subj, 'key_type': a.key_type or 'ec-384'}
        body = self._ca_extra(body)
        if 'days' in body:
            raise SystemExit('acme: the days of --ca-request are the CA\'s above it to give')
        got = self.api('POST', '/api/cas/request', body=body)
        then = 'have it signed there (AD CS: certreq -submit -attrib ' \
            '"CertificateTemplate:SubCA" FILE), then acme --ca-install-cert %s ANSWER' % name
        if a.out and a.out != '-':
            self._write(a.out, got['csr_pem'].encode('ascii'), 0o644)
            return self.done('%s written: the request of the authority %s - %s' % (
                a.out, name, then), dict(got, file=a.out))
        if self.json:
            self.out(got)
            return 0
        if a.out == '-':
            self._stdout(got['csr_pem'].encode('ascii'))
            return 0
        self.done('authority %s made (id %s), waiting for its certificate' % (name, got.get('id')))
        sys.stdout.write(got['csr_pem'] if got['csr_pem'].endswith('\n') else
                         got['csr_pem'] + '\n')
        print('  then: %s' % then)
        return 0

    def ca_import(self):
        a = self.args
        data = self.files[a.ca_import]
        body = {'data_b64': base64.b64encode(data).decode('ascii'),
                'filename': os.path.basename(a.ca_import), 'password': self._password(False)}
        if a.key:
            body['key_b64'] = base64.b64encode(self.files[a.key]).decode('ascii')
            body['key_password'] = os.environ.get('ACME_KEY_PASSWORD') or body['password']
        if a.name:
            body['name'] = a.name
        got = self.api('POST', '/api/cas/import', body=body)
        return self.done('authority imported (id %s)' % got.get('id'), got)

    def ca_revoke(self):
        from acmelib.certs import api
        ca, serial = self.args.ca_revoke
        r = self.ca_ref(ca)
        self.args.reason = self.args.reason or 'unspecified'
        if self.args.reason not in api.REVOKE_REASONS:
            raise SystemExit('acme: the reason is one of %s' % ', '.join(api.REVOKE_REASONS))
        from acmelib.certs import ca as CA
        from acmelib.certs.pki import PkiError
        try:                                # refused before it is asked, not after (v5)
            CA.norm_reason(self.args.reason)
        except PkiError as e:
            raise SystemExit('acme: %s' % e)
        # a serial before it is asked (1.0.80)
        if not re.match(r'^[0-9A-Fa-f:]{1,80}\Z', str(serial).strip()):
            raise SystemExit('acme: %s is not a serial number (hex, as --ca-show lists it)'
                             % serial)
        self.sure('serial %s of %s is revoked (%s)' % (serial, r['name'], self.args.reason))
        got = self.api('POST', '/api/cas/revoke', body={'id': r['id'], 'serial': serial,
                                                        'reason': self.args.reason})
        return self.done('%s - its CRL is made anew (acme --ca-crl %s prints it)' % (
            got.get('message') or 'revoked', r['name']), got)

    def ca_unrevoke(self):
        ca, serial = self.args.ca_unrevoke
        r = self.ca_ref(ca)
        if not re.match(r'^[0-9A-Fa-f:]{1,80}\Z', str(serial).strip()):
            raise SystemExit('acme: %s is not a serial number (hex, as --ca-show lists it)'
                             % serial)
        got = self.api('POST', '/api/cas/unrevoke', body={'id': r['id'], 'serial': serial})
        return self.done(got.get('message') or 'released', got)

    def _give(self, data, what, mode=0o644):
        """Into --out, or printed (text) / to stdout."""
        a = self.args
        if a.out and a.out != '-':
            self._write(a.out, data, mode)
            return self.done('%s written (%s, %d bytes)' % (a.out, what, len(data)),
                             {'file': a.out, 'bytes': len(data), 'what': what})
        if self.json:
            self.out({'what': what, 'data_b64': base64.b64encode(data).decode('ascii')})
            return 0
        if not a.out and (b'\x00' in data or not data.strip().startswith(b'-----')):
            raise SystemExit('acme: that is not text - --out FILE (or --out - for stdout)')
        self._stdout(data if data.endswith(b'\n') else data + b'\n')
        return 0

    def ca_crl(self):
        r = self.ca_ref(self.args.ca_crl)
        got = self.api('POST', '/api/cas/crl', body={'id': r['id']})
        return self._give(base64.b64decode(got['data_b64']), 'the CRL of %s' % r['name'])

    def ca_export(self):
        a = self.args
        r = self.ca_ref(a.ca_export)
        what = (a.what or 'cert').lower()
        if what not in CA_FORMATS:
            raise SystemExit('acme: --what is one of %s' % ' '.join(CA_FORMATS))
        pw = ''
        if what in ('p12', 'pfx') or a.password:
            pw = self.E.ask_password('the file\'s password', twice=True,
                                     env='ACME_FILE_PASSWORD')
        if what in ('key', 'p12', 'pfx') and (not a.out or a.out == '-'):   # not stdout (1.0.52)
            raise SystemExit('acme: the key goes into a file only: --out FILE')
        got = self.api('POST', '/api/cas/export', body={'id': r['id'], 'format': what,
                                                        'password': pw})
        return self._give(base64.b64decode(got['data_b64']), '%s of %s' % (what, r['name']),
                          0o600 if what in ('key', 'p12', 'pfx') else 0o644)

    def ca_sign(self):
        a = self.args
        r = self.ca_ref(a.ca_sign)
        if not a.csr:
            raise SystemExit('acme: --ca-sign needs --csr FILE (the request to sign)')
        csr = self.files[a.csr].decode('ascii', 'replace')
        body = {'id': r['id'], 'csr_pem': csr}
        if a.days is not None:
            body['days'] = a.days
        for k, op, v in self.sets():
            if k != 'eku':
                raise SystemExit('acme: --ca-sign takes --set eku=serverAuth,clientAuth only')
            body['eku'] = as_list(v)
        got = self.api('POST', '/api/cas/sign_csr', body=body)
        pem = (got['cert_pem'].rstrip('\n') + '\n' + got.get('chain_pem', '')).strip() + '\n'
        if self.json and not a.out:
            self.out(got)
            return 0
        return self._give(pem.encode('ascii'), 'the certificate %s signed' % r['name'])

    def ca_del(self):
        r = self.ca_ref(self.args.ca_del)
        self.sure('the authority %s is deleted, with its key' % r['name'])
        got = self.api('POST', '/api/cas/delete', body={'id': r['id']})
        return self.done(got.get('message') or 'deleted', got)

    # ---- acme's own DNS server -----------------------------------------------------------------
    def dns(self):
        got = self.api('GET', '/api/dns')
        if self.json:
            self.out(got)
            return 0
        s = got['settings']
        srv = got.get('server') or {}
        print('acme\'s DNS server: %s, zone %s, port %s%s' % (
            'on' if s.get('dns_server') else 'off', s.get('dns_zone') or '(none)',
            s.get('dns_port'), (', %s queries here' % srv['queries']) if srv.get('queries')
            else ''))
        self.table([[r['id'], r['name'], r['rtype'], (r.get('value') or '')[:60], r.get('ttl'),
                     _when(r.get('expires')) if r.get('expires') else 'never',
                     r.get('owner') or ''] for r in got['records']],
                   ['id', 'name', 'type', 'value', 'ttl', 'expires', 'by'])
        return 0

    def dns_add(self):
        name, rtype, value = self.args.dns_add
        body = {'name': name, 'rtype': rtype, 'value': value, 'note': self.args.note or ''}
        if self.args.ttl is not None:
            body['ttl'] = self.args.ttl
        got = self.api('POST', '/api/dns/record', body=body)
        return self.done('DNS record %s %s %s saved (id %s)' % (name, rtype.upper(), value,
                                                                got['id']), got)

    def dns_del(self):
        words = self.args.dns_del
        if len(words) == 1 and words[0].isdigit():
            rows = self.store.db.rows('SELECT * FROM dns_records WHERE id = ?', (int(words[0]),))
        else:
            name = words[0].strip().lower().rstrip('.')
            if name == '@':
                # the first of the zones, as a record at @ is saved (1.0.88)
                name = (re.split(r'[\s,;]+', str(self.E.CONFIG.get('dns_zone') or '').strip()
                                 .lower()) or [''])[0].rstrip('.')
            sql, args = 'SELECT * FROM dns_records WHERE name = ?', [name]
            if len(words) > 1:
                sql += ' AND rtype = ?'
                args.append(words[1].upper())
            if len(words) > 2:
                sql += ' AND value = ?'
                args.append(' '.join(words[2:]))
            rows = self.store.db.rows(sql, args)
        if not rows:
            raise SystemExit('acme: no such record (acme --dns-records)')
        if len(rows) > 1:
            self.sure('%d records go: %s' % (len(rows), ', '.join(
                '%s %s %s' % (r['name'], r['rtype'], r['value']) for r in rows[:5])))
        for r in rows:
            self.api('POST', '/api/dns/record_delete', body={'id': r['id']})
        return self.done('%d record(s) taken away' % len(rows), {'deleted': [r['id'] for r in
                                                                             rows]})


def _opt(k):
    """An option as it is typed (import_file is --import)."""
    return 'import' if k == 'import_file' else k.replace('_', '-')


def run(args):
    if not asked(args):
        return None
    # One at a time, and --set only beside what takes it - said before anything is done (1.0.88:
    # the first ran, the rest were dropped without a word; --set was refused after the change)
    given = [k for k in MINE if getattr(args, k, None) not in (None, False, '')]
    lists = {'certs', 'cas', 'sources', 'validations', 'targets', 'tests', 'checks', 'jobs',
             'deploys', 'plugins', 'dns_records', 'dns_sets'}
    acting = [k for k in given if k not in lists]
    if 'ca_sign' in acting:                 # --csr FILE is what --ca-sign signs, not an action
        acting = [k for k in acting if k != 'csr']
    if len(acting) > 1:
        raise SystemExit('acme: --%s - one of them at a time' % ', --'.join(
            k.replace('_', '-') for k in acting))
    # An option that only goes with some others, beside one that does not read it (hunt R t10:
    # `--certs --owner X` listed every certificate, `--selfsigned --owner X`, `--ca-create
    # --parent CA`, `--tag-add --description`, `--team-add --caps` did their thing without it)
    main = acting or given
    for k, goes in WITH_ONLY.items():
        if k == 'owner' and re.search(r'^(source|validation|check)_(add|edit)$', main[0]):
            continue
        if getattr(args, k, None) not in (None, False) and main and \
                not any(m in goes for m in main):
            raise SystemExit('acme: --%s goes with --%s - not with --%s (nothing was done)' % (
                _opt(k), ', --'.join(_opt(g) for g in goes), _opt(main[0])))
    # --set only where it is read (hunt R t10: --selfsigned, --import, --check-names,
    # --cert-check and --dry-run let it by - the certificate was made, imported or the job run,
    # and only then "nothing of it was saved", exit 2)
    if getattr(args, 'set', None) and acting and not re.search(
            r'(_add|_edit|_test|_discover|_list)$|^(ca_create|ca_sub|ca_request|ca_sign|ca_renew|'
            r'ca_edit|deploy_preview|deploy_dry_run)$', acting[0]):
        raise SystemExit('acme: --set does not go with --%s - nothing was done (the settings: '
                         'acme --set KEY=VALUE on its own)' % _opt(acting[0]))
    cli = Cli(args)
    rc = cli.run()
    if getattr(args, 'set', None) and not getattr(cli, 'sets_used', False):
        # --set beside an option that takes none (1.0.79): it was dropped without a word
        sys.stderr.write('acme: --set does not go with this option - nothing of it was saved '
                         '(the settings: acme --set KEY=VALUE on its own)\n')
        return 2
    return rc
