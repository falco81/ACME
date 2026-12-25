# Request profiles

Settings → **Request profiles** (in *Certificates*, under *Owners and teams*) holds kinds of certificates people may ask for on the
enrolment pages with everything but the names given beforehand. The person
picks a profile, gives its names (or sends their CSR) and what the profile
leaves to them; the rest is as it says. Profiles are added beside the portal's
free form (`portal_cert_suffixes`, `portal_cert_issuers`): with none defined,
nothing changes.

A full administrator adds, changes and deletes them, each in its own dialog
with its own Save; every other account of the administration sees them.
Deleting one leaves the certificates asked for from it as they are.

## What a profile holds

Everything is picked from its catalog - Certificates → Sources and
Validation, the key types, Owners and teams, the tags - never typed, except
the domains.

| | |
|---|---|
| Name, what it is for, offered | shown to people on the portal; off: kept, not shown |
| Source, names proved by | a source of Certificates → Sources; the validation only for one that proves names (ACME) |
| Under these domains, wildcards, names in one certificate | a name must be one of the domains or under it; `*.` only when wildcards are on (and the source gives them); at most this many names |
| Any domain (1.0.166) | instead of the list: any name may be asked for. The source and how its names are proved still decide what is given (an ACME CA proves each name, a Microsoft CA issues what its policy allows), the teams' limits (*names under*) still apply, and a certificate waits when *Approved first* is on. Off by default - every profile as before |
| The person types the common name (CN) (1.0.166) | off: the CN is the first name (as before). On: the portal shows *Common name (CN)* - empty takes the first name. The names are the SAN; a public CA takes as the CN only one of them, an authority of your own (or a Microsoft CA) any text, e.g. a person's name |
| E-mail and URI names in the SAN (1.0.166) | the person may add `email:...` and `uri:...` names beside the DNS names - for a person's certificate (S/MIME, signing in), where the source puts them in |
| Windows sign-in name (UPN) in the SAN (1.0.168) | the person may add `upn:user@domain` (otherName 1.3.6.1.4.1.311.20.2.3) - for a smart card or signing in to Windows with a certificate. Its own switch, off: such a certificate signs in as that person wherever the CA is trusted for it (NTAuth) - only for profiles of people who may. The domain after `@` must be one of the profile's (any, with *Any domain*). Not through acme-agent (it never asks for a Windows sign-in) |
| The person picks what it is for (1.0.166) | off: every use the profile gives (as before). On (with two or more uses): the portal shows *What it is for* with each ticked - the person leaves on what they need (a web server: TLS server; a person: TLS client and e-mail), at least one. *Ticked when the form opens* (1.0.168): which of them are ticked at first - for a web server profile only TLS server; the person ticks more when needed |
| acme makes the key / the person may send a CSR | either or both. A CSR is not offered by a source that signs only a key acme holds: self-signed, CMP, SCEP |
| Key types allowed, offered first | of a key made here, and of a CSR sent in; only those the source signs |
| The subject: O, OU, L, ST, C, e-mail | each *not used*, *fixed by the profile* (its value, whatever a CSR says) or *filled by the person* (what they type or what their CSR says, the value as the default). The common name is the first name |
| Renew by itself, days before the end, valid for, used for | renewal as a certificate's; the validity only where the source lets it be chosen; the extended key usages |
| Valid for | (where the source lets the validity be chosen) **no limit - the source decides** (the default, and what a profile with no days was before); **fixed** - every certificate the days set; **in a range** - the person types the days between the shortest and the longest (a slider on the portal), *Offered first* the default (empty: the longest); **some values** - the person picks one of the values ticked (30, 90, 365, or any other added), *Offered first* the default. A request with other days is refused; a team's limits see the days chosen |
| When asked for | issued at once, or waits for approval |
| Whose it is | the person who asks; a team they pick among those where they hold *request*; or a team of the profile |
| Tags | put on every certificate asked for from it, beside `portal` |
| Who may use it | teams of Owners and teams: their members with the right *request* (or *manage*). None: everybody who may sign in to the enrolment pages. An administrator of acme's own who sees everything there (`portal_admins_all`) may use every profile |
| PFX with the key | the person may download a PFX with the private key - only for a key acme made |

The profile is checked as it is saved: what does not fit together (the
source, the validation, a name under each domain, a wildcard, each key type)
is refused in words, as a certificate is (`compat.py`). A profile whose
source is gone or switched off, or whose team is gone, says so in the list and
is not offered on the portal.

Renaming an owner or a tag in Owners and teams renames it in the profiles; a
tag deleted is taken off them.

## From a template (1.0.140)

*From a template…* (beside *Add a profile*, a full administrator) starts a profile from a
ready start for a usual service. The templates are acme's own (shown in the page's language)
and change no profile there: each makes a **new, normal profile** - saved, checked and versioned as
every other (its first version says *made from the template …*), then changed as any.

| Template | What it sets |
|---|---|
| Web server | TLS server; EC P-256 (first) and RSA 2048; up to 10 names; acme makes the key or a CSR; issued at once; a public CA preferred |
| Mail server | TLS server and client (SMTP relays); RSA 2048 first, EC P-256; up to 8 names (mail., smtp., imap., autodiscover.); a PFX with the key |
| VPN gateway | TLS server and client; RSA 3072 first, EC P-384, RSA 2048; up to 3 names; a CSR from the device or a PFX to import |
| Internal service | TLS server and client; EC P-256, RSA 2048, RSA 3072; up to 20 names; 730 days where the source lets the validity be chosen; your own CA preferred |
| Load balancer / wildcard | TLS server; wildcards; up to 4 names; **waits for approval** |
| Code signing | code signing only; RSA 3072 first, RSA 4096, EC P-384; one name; the key stays with the person (a CSR); waits for approval - **only with an authority of acme's own** (it puts the profile's extended key usages into what it signs); with none it is not offered |

The picker shows each as a card - its icon, what it is for, what it sets, whether it complies
(*Within the CA/B Forum's limits* for a public source, *Complies*, *Complies, with warnings*, *Does
not comply* - the compliance check below, on the profile it would make), whether its source is a
public CA or your own, and which source. One chosen asks the **name**, the **domains**, the
**source** (only those that fit; the others say why) and, for a source that proves names, the
validation - and shows *The profile it will be* as it is typed (with what saving it would refuse:
a public CA and domains no public CA issues for, such as `.test` or `.local`, are *Does not
comply*, and why). *Make the profile* saves it and
opens it in its editor; *Open in the editor…* opens the editor filled in, nothing saved yet.

What a template sets is fitted, never forced:

- the key types only those the source signs; a wildcard only where it gives them; a CSR only
  where it takes one (else acme makes the key - said); a validity only where the source lets it
  be chosen (an authority of acme's own) - for a public one never above the CA/B Forum's limit of
  the day;
- **the company's own rules** (below) win: key types forbidden and RSA under the shortest are
  left out, the validity cut to the longest, no PFX where forbidden, a wildcard waits for approval
  where the rules say so, the names cut to the most;
- the source offered first is the default source when it is of the kind the template prefers
  (public or your own), else the first that fits; a validation is the default one.

The new profile's name and description are the template's words as the page showed them - in
Czech on the Czech page - and are the profile's own from then on (changed in its editor as any
other); the command line and the console keep the English ones unless `--note` says otherwise.

A name taken is refused (*a template never changes one*). On the command line: `acme
--profile-templates`, `acme --profile-from-template ID --name NAME --names DOMAIN,DOMAIN
[--issuer SOURCE] [--challenge VALIDATION] [--note DESCRIPTION]`; in the console *Certificates →
Request profiles from a template* (`p`).

## Versions

Every saved change of a profile is a new version (table
`cert_req_profile_versions`): who, when, what changed (the fields) and why - a
restore, a profile ending, its base deleted. A save that changes nothing makes
none. A profile made before 1.0.138 is version 1 as it is; its first change
writes it as it was (version 1, *as it was before versions were kept*), then
the change (version 2).

*History* on a profile's card shows the versions as a timeline - who, when,
the fields changed, how many certificates were asked for from each. *What
changed* compares one with the one before, *Compare … with …* any two (or one
with now): field by field side by side, a list's items taken away struck out
red and added green, the fields that are the same folded away. A full
administrator *restores* a version: the profile becomes as it said, written as
a new version (nothing is lost); its name, and whether it ends, stay as they
are now. The restore is checked as every save is.

A certificate asked for from a profile keeps the version it was asked for from
(and those of the profile's bases): the portal shows it beside the profile's
name (*Web servers · v3*); the history counts the certificates of each version.
Renamed, a profile keeps its versions; deleted, they go with it. The versions are
backed up, replicated and carried in the configuration's export with the
profiles (an imported version is matched by its `uid`, never doubled).

## A base profile

A profile may be *based on* another (*General → Based on*): each field is then
either **inherited** - it is the base's, read-only in the editor, and a change
of the base applies to it at once - or **overridden** - its own value. Each
field (each group: the source with its validation, the domains, wildcards, the
number of names, the key made here, the CSR, the key types with the one offered
first, renewal, days before the end, the validity, the extended key usages,
approval, whose it is with its team, the tags, who may use it, the PFX, and
each subject field) has its *inherited* / *overridden* toggle beside its label.
Chosen first, a base gives everything but the domains and the teams - "Company
web" as the base (the source, the key, the subject's O and C), the profiles
based on it change only their domains and teams. Name, description and
*offered* are always the profile's own.

Kept is only what a profile overrides (`config` holds `base` and `inherit`,
the list of inherited groups); what it inherits is read from its base when it
is used, so the portal, a CSR's check and a dry run always see the profile as
it works now. A base may have a base (8 at most); no circle - a profile is
never based on itself or on one based on it. A change of a base that would
make a profile based on it no longer fit together (its source taking no CSR
when the profile overrides *the person may send a CSR*, ...) is refused,
naming that profile.

**Deleting a base** is refused while profiles are based on it; the dialog
offers *Delete it* that first makes each of them stand alone - it takes what it
inherited as its own (a new version of it, *its base … was deleted: it stands
alone*) - so nothing they give changes. A base gone any other way (an import)
is said on the profile, which is then not offered.

A team or tag renamed or deleted follows into every profile as before; a
profile whose teams become none through its base is switched off, as one whose
own only team is deleted.

## The compliance check

*Compliance* (beside *Add a profile*) checks every profile, and every
certificate asked for from one, on any date (today by default):

- **The CA/Browser Forum's schedule** of the longest validity of a publicly
  trusted TLS certificate (Baseline Requirements 6.3.2, ballot SC-081v3):
  398 days, **200 days** from 15 March 2026, **100 days** from 15 March 2027,
  **47 days** from 15 March 2029. Only for a public source (an ACME CA such as
  Let's Encrypt, a commercial CA): a private CA - an authority of acme's own,
  AD CS - is not bound by it. A profile that sets its validity is checked
  against the step of each date; one that leaves it to the CA is said to (the
  CA keeps to the schedule itself). Its *days before the end* at least as long
  as a step's validity is a warning (it would be renewed again at once).
- **Keys and algorithms**: RSA below 2048 bits, an EC key below 256, a
  signature with SHA-1 (of a certificate issued), Ed25519 at a public CA.
- **The company's own rules** (*The company's own rules*, saved by a full
  administrator; none by default): the longest validity of any certificate of a
  profile (a private CA's too), the shortest RSA key (2048, 3072, 4096), key
  types forbidden, wildcards only with approval, no PFX with the key, the most
  names in one certificate.

Each finding says from when: now, or a date. The schedule is shown as steps
(today, 15 March 2027, 15 March 2029) with how many profiles / certificates
stop complying at each; a click on a step (or the date box) shows the report on
that date: each profile *complies*, *does not comply* (now) or *stops
complying* (complies today, not on that date), with its findings and its
certificates (their version of the profile, until when, theirs).

## A dry run

*Dry run* on a profile's card: names (or, where the profile takes one, a CSR),
the key type, the subject fields left to the person and the team - and *Try
it* shows what would be issued, without issuing, asking a CA or keeping
anything (no event either): would it be issued or refused (each reason), the
subject as it would be (CN and each field), the names, the key (made by acme or
the CSR's), the extended key usages, the validity (the profile's, the source's,
or what the CA gives; until about when; the public limit now), the source,
approval (at once, or waits - and for whom: the profile, a team's approval
rule, names held by another owner), whose it is, the tags, renewal, the PFX,
and what the compliance check says of it. The teams' limits are checked as a
request is.

## A profile that ends

*End it…* (a full administrator) marks a profile as ending, with its
**successor** (another profile that does not end) and a note. From then:

- the portal no longer offers it (a request from it is refused);
- each certificate asked for from it takes the successor's settings **at its
  next renewal** - the source and validation, the key type (where the
  certificate's is not among the successor's; never for a CSR's key), the
  subject (the successor's fixed fields, the person's own kept), the extended
  key usages, the validity, days before the end, the successor's tags added -
  and its request then says the successor (and its version). A certificate the
  successor cannot give (a name outside its domains, more names, a CSR it does
  not take, a CSR's key it does not take, a source gone) is renewed as it is,
  and the job says why. A successor that ends itself passes them on to its
  own.

The dialog shows **the impact** before anything is done: each certificate, when
it is renewed, whether it moves and what changes (from → to), or why it
cannot. Ending is **reversible**: *Offer it again* takes it back - the profile
is offered again and nothing more moves; certificates that moved already stay
with the successor. Ending and taking it back are versions of the profile. The
successor of an ending profile cannot be deleted.

## On the portal

*Ask for a certificate* shows the profiles the person may use as cards -
name, what it is for, what it gives - and *Something else* (the free form)
only when that is set up. A profile's form shows what the profile fixes,
read-only (*What this profile gives*), and asks only for the rest: the names
(checked as they are typed against the domains, wildcards and how many),
the key type among those allowed, the subject fields left to the person, the
team when the person picks it, a note.

The form (1.0.168) is laid out as cards: the profile at the top, *acme makes
the key* or *I send a CSR*, then *Its names* (the first is the common name,
another picked or typed where the profile lets them), *Names in the SAN by
kind* - DNS and IP go among the names, e-mail, URI and UPN are added as chips,
each kind only where the profile takes it - the key as tiles and the subject,
*What it is for* as tiles with presets (Web server, A person, A device or VPN,
Server and client), and *What it will say*: the CN, every SAN with its kind,
the uses and the key, as they will be in the certificate.

With a CSR allowed: *Send a CSR* - pasted (PEM) or a file (PEM or DER). It is
first decoded by the daemon and shown: the subject (each RDN), the names as
chips, the key type and size, the signature algorithm and whether the
signature is valid, key usage and extended key usage, must-staple - and each
check against the profile (every name allowed or not, how many, the key
type, what the source and the validation say) and, field by field, what the
CSR says beside what the certificate will say. Only a CSR that fits can be
asked for.

The limit of requests one person may make (`portal_cert_max`) counts these
too. Approval is as for the free form: the certificate administrators in the
administration, and on the portal the members of the owner team with the
right *approve* (or *manage*).

## A certificate from a CSR

acme never has its key. The CSR is kept with the certificate
(`certs.csr_given`) and sent again at every renewal - so the same key. To
change the key, a member with the right *manage* sends a new CSR from the
certificate's dialog (*Send a new CSR*): it is checked against the profile and
the certificate is issued again at once. With the profile deleted, a new CSR is
refused - ask for a new certificate from another profile. A revoked one is not issued again with the same CSR: a new CSR
is needed.

The subject is the one the profile says (an authority of acme's own puts it
in, whatever the CSR says; an ACME CA puts only the names). The certificate
issued must be for the CSR's key, or the renewal fails.

A PFX or any other file with the key is refused - on the portal and in the
administration - in words that say why. A deployment to a target that needs
the key fails with the same words; one that takes only the certificate works.
The sources that can sign it: an authority of acme's own, ACME, and every
other source that sends a CSR to its CA - not self-signed, CMP or SCEP.

## The command line and the console

`acme --profiles`, `--profile-show NAME`, `--profile-versions NAME`, `--profile-diff NAME A [B]`,
`--profile-restore NAME N [--yes]`, `--profile-compliance [YYYY-MM-DD]` (exit 1 when one does not
comply), `--profile-dry-run NAME --names D,D` (exit 1 when it would be refused), `--profile-end
NAME SUCCESSOR [--note TEXT] [--yes]` (the impact said first; `-` as the successor: it no longer
ends) and `--profile-del NAME [--yes]` (to the trash) - [command-line.md](command-line.md). A
profile is made from a template (above) or saved whole with `acme --api POST
/api/reqprofiles/save -` (the body on stdin, as the API below); the company's rules and a delete
with `detach` the same way. In the console: **h** → *Request profiles* (Enter: show, versions,
compare, restore, dry run, end or take it back, delete) and *the compliance check*.

## The API

| | |
|---|---|
| `GET /api/reqprofiles` | the profiles (`problems`, `used`) and `options` - what a profile picks from |
| `POST /api/reqprofiles/save` | `{name, old_name?, description, enabled, issuer, challenge, suffixes[], wildcards, max_names, make_key, csr, key_types[], key_default, subject{F: {mode, value}}, auto_renew, renew_days, days, eku[], approval, owner, owner_team, tags[], teams[], pfx}` (full administrator) |
| `POST /api/reqprofiles/save` (1.0.138) | also `base` (a profile's name, '' none) and `inherit[]` (the groups taken from it: `source`, `suffixes`, `wildcards`, `max_names`, `make_key`, `csr`, `key_types`, `auto_renew`, `renew_days`, `days`, `eku`, `approval`, `owner`, `tags`, `teams`, `pfx`, `subject.O` …); the list adds `base`, `inherit`, `children`, `version`, `ends` |
| `POST /api/reqprofiles/delete` | `{name, detach?}` (full administrator) - the base of others: 409 with `children`, unless `detach` |
| `GET /api/reqprofiles/versions?name=` | `{profile, current, versions[{version, at, by, why, changes[], certs, snapshot}]}` |
| `GET /api/reqprofiles/diff?name=&a=&b=` | two versions (`now`: as it is) - `rows[{key, a, b, same}]`, `changes[{key, a, b, added?, removed?}]` |
| `POST /api/reqprofiles/restore` | `{name, version}` (full administrator) - as a new version |
| `GET /api/reqprofiles/compliance?at=YYYY-MM-DD` | `{today, at, limit_now, limit_at, schedule, steps[], rules, profiles[{name, public, days, status, findings[{rule, level, said, from}]}], certs[...], count, cert_count}` |
| `POST /api/reqprofiles/rules` | `{max_days, min_rsa, forbid_keys[], wildcards_approval, no_pfx, max_names}` (full administrator) |
| `POST /api/reqprofiles/dryrun` | `{profile, names[] \| csr \| csr_b64, key_type, subject{F: value}, team, who}` → `{fits, refused[], subject, sans, eku, key, validity, issuer, approval{waits, why, approver}, owner, tags, renew, pfx, findings, version, chain}` - nothing kept |
| `GET /api/reqprofiles/impact?name=&successor=` | the certificates asked for from it: `{moves, why, changes[{field, from, to}], renews}` each |
| `POST /api/reqprofiles/ends` | `{name, successor, note}` or `{name, undo: true}` (full administrator) |
| `GET /api/portal/certs` | adds `profiles` (those the person may use), `free_form`, `may_ask`; each row `formats`, `req_profile`, `req_profile_version`, `from_csr` |
| `POST /api/portal/cert_request` | with `profile`: `{profile, names[], key_type, subject{F: value}, team, note}` or `{profile, csr \| csr_b64, team, note}` |
| `POST /api/portal/csr_decode` | `{profile, csr \| csr_b64}` → `{csr, names, cn, key_type, checks[{what, ok, said}], subject[{field, csr, cert, how}], will, eku, fits}` - nothing kept |
| `POST /api/portal/cert_csr` | `{id, csr \| csr_b64}` - a new CSR (right *manage*), issued again |
| `GET /api/reqprofiles/templates` (1.0.140) | `{templates[{id, title, icon, about, name, sets[], cfg, sources[{name, title, kind, public, fits, why}], available, status, source, public, findings}], can_change}` |
| `POST /api/reqprofiles/template_preview` | `{template, issuer?, challenge?, suffixes[]}` → `{body, source, public, findings, status, sets, notes}` - nothing kept |
| `POST /api/reqprofiles/from_template` | `{template, name, suffixes[], issuer?, challenge?, description?}` (full administrator) → `{profile, findings, notes, status}` |

The tables are `cert_req_profiles` (its own settings in `config`, JSON) and
`cert_req_profile_versions` (1.0.138) - backed up, replicated and carried in the
configuration's export as every other; the company's rules are kept in `meta`
(`certs:reqprofiles:rules`), the version a certificate was asked for from in its
request (`certs:portal:<id>`: `profile_version`, `base_versions`, and
`moved_from` once it moved to a successor). The code:
`acmelib/certs/reqprofiles.py` (with the base), `reqprofiles_templates.py` (the templates,
1.0.140; `web/assets/rptemplates.js` their picker), `reqprofiles_more.py` (versions,
compliance, dry run, ending - and `migrate_on_renew`, called by
`renewer.renew_cert`), `api_reqprofiles.py`, `web/assets/reqprofiles.js` (the
pane), `reqprofiles-more.js` (its history, compliance, dry run and ending
dialogs), `web/assets/certs-portal.js` (the portal).

## Issued without any approval

A certificate asked for from a profile is issued at once when all of these hold:

- the profile's *When asked for* is *issued at once* (Approval and owner);
- the team that will own it has no approval rule, or its rule is *none* (Owners and teams → the team → its limits → approval). A rule *always* makes every request wait, *outside* those outside its limits, *profile* does as the profile says;
- none of its names belongs to a certificate of another owner (such a request waits for that owner's approval, so that nobody takes over another's names) - **unless** Settings → The enrolment pages → *A name another owner holds waits for them* (`portal_cert_held`, 1.0.168) is off. Off, every certificate is its own, by its id: the same names in certificates of several teams, of a person or added by hand are no conflict - nobody else approves, and a team administrator may add a certificate for names another team's certificate has. Off is the default since 1.0.267 (it was on before); switch it on for the old protection.

Who approves is a membership's role *Approver* - it is not needed when nothing waits.

Nobody approves their own request - a full administrator included (four eyes): who asked for it,
or sent its CSR or names, is refused. A team that wants it otherwise switches on *Their own
request* in its approval rule (Owners and teams → the team → its limits → approval); unless the
team's separation of duties forbids it, the one who asked may then approve it too, on the portal
and in the administration alike. A full administrator who needs a certificate for themselves can
also add it in the administration (Certificates → Add a certificate) - nothing waits there.
