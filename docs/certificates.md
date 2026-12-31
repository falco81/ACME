# Certificates: how acme keeps, renews and deploys them

acme keeps a database of certificates. It renews each one by itself from
the place it came from (Let's Encrypt or another ACME CA, one of acme's own
authorities, self-signed, Microsoft AD CS, SCEP), then puts every new
certificate on the servers and appliances that use it. A certificate
imported from a file is kept and deployed too, but nothing renews it: acme
does not know where it came from.

The code is in `acmelib/certs/`. The engine part `acmelib/engine/900_certificates.py`
plugs it into the engine. The modules (issuers, challenges, targets) are in
`acmelib/plugins/` (see `acmelib/plugins/base.py`).

## The pieces

| | |
|---|---|
| **certificate** (`certs`) | its names, key type, issuer, challenge(s), renewal policy, the current certificate, its chain and its key (sealed), its state |
| **version** (`cert_versions`) | every certificate a row has had: each issue, renewal, import or CSR answer. `certs_keep_versions` of them are kept |
| **source / issuer** (`cert_issuers`) | where certificates come from: a module (`acme`, `internal_ca`, `selfsigned`, `ms_adcs`, `scep`, `sslmarket`, `sslmarket_acme`, `ssls`, ...) and its settings |
| **validation / challenge** (`cert_challenges`) | how a name is proved to an ACME CA: DNS-01 (acme's own DNS server, RFC 2136, Cloudflare, ...) or HTTP-01 (this server's port 80, web servers over SSH) |
| **target** (`cert_targets`) | a place certificates go: a Linux server over SSH, F5, NetScaler, MikroTik, FortiGate, ... and how acme signs in |
| **deployment** (`cert_deploys`) | one certificate on one target, with the options there (paths, formats, profile, commands after) |
| **job** (`cert_jobs`) | one piece of work (an issue or renewal, a deployment, a revocation, a test), with every step it took |

### Let's Encrypt first

A new installation starts ready for Let's Encrypt. The first time the daemon
starts (or the command line opens the database) with no source at all, it
makes the sources **LetsEncrypt** (production) and **LetsEncrypt
staging** (module `acme`); with no validation at all, **This server
HTTP-01** (`http_local`); and once `dns_zone` is set, **acme DNS server**
(`dns_builtin`). Each is made once: a flag in `meta` (`certs:default:sources`,
`:validations`, `:dns`) says so, and one an administrator deleted is never
made again.

A new certificate with no issuer said comes from the default source (`meta
certs:default_issuer`, "LetsEncrypt"), and one from an ACME CA with no
validation said is proved by the default validation (`certs:default_challenge`,
"This server HTTP-01"); the lists mark them (`is_default`, `*` on the
command line). The four names acme makes itself are shown on the pages in
their language (`own_name` in the lists' rows; the list says the name the row
is kept by under it) - the row keeps its name, the one commands and the other
rows use; renamed, or a row of the same name a person made, it is shown as it
is. A new source, validation, target or test is offered a name that reads
right ("ACME CA", "Files on this machine", "TLS") - made of its module's title
only where that one does. An ACME account works without a contact e-mail; where an ACME
source has none, the Sources page and `acme --certs` / `--sources` ask for one
(`acme --acme-contact MAIL`, `POST /api/sources/contact {email}`).

### The default of each list

Every list - **Sources**, **Validation**, **Targets**, **Authorities** - has
one entry a full administrator makes the default: the star in its row, or
*Make it the default* in its popup (pressed on the default: *No default*).
The list marks it with the green *default* tag (`is_default` on its row,
`*` on the command line and in the console). What it is used for:

| list | the default is | kept in `meta` |
|---|---|---|
| Sources | where a new certificate comes from when none is said; preselected in the new certificate's wizard | `certs:default_issuer` (a name) |
| Validation | how a new certificate from an ACME CA is proved when nothing else is said; preselected in the wizard | `certs:default_challenge` (a name) |
| Targets | offered first - and ticked - in the wizard's *Deployments* step, and preselected in a new deployment | `certs:default_target` (a name) |
| Authorities | preselected in a new source of the kind *own certificate authority* (every field with `options_from: 'cas'` gets it as its `default` in `GET /api/plugins`), as the parent of a new intermediate, and for *Sign a CSR* | `certs:default_ca` (an id) |

`POST /api/sources/default`, `/api/validations/default`, `/api/targets/default`
`{name}` and `POST /api/cas/default {id}` set it (`''`: no default),
`acme --source-default NAME` (`--validation-default`, `--target-default`,
`--ca-default`; `none` for no default) the same. One that is switched off,
an authority that cannot sign (no certificate yet, no key, off, run out),
and one that is not there are refused. Each change is an event. Renamed, it
stays the default; deleted, there is none (an event says so) - nothing is
taken in its place. An installation that never set one keeps "LetsEncrypt" and
"This server HTTP-01" where they are there.

### Taking away one that is in use

A source, validation, target or test that is used somewhere is not deleted
(1.0.83). *Take it away* shows **where it is used**, one row for each place - the
certificate (a click opens it), the test that runs it, the connection that goes
through it, the request profile or the portal setting - with what it does there
and whether it can go with it:

| it is | used by | taken off with it? |
|---|---|---|
| a target | a certificate's deployment there | yes - the deployment is deleted; what was put on the target stays |
| a test | a certificate it is attached to, the set of a test through SSH | yes - it is taken off |
| a source / validation | a certificate issued or validated by it, a request profile, the portal | no - change those first |
| an SSH connection | a target or test that goes through it | no - change those first |

When every place can go with it, the switch *Take it off everywhere first*
deletes the deployments and takes the test off (each an event), then the module;
off, *Delete* stays grey. `GET /api/<list>/uses?id=N` gives the same list
(`{uses: [{where, name, cert_id, id, said, free}], free}`), `POST
/api/<list>/delete {id, force: 1}` deletes with it taken off first; refused, the
message names the places. On the command line the places are printed before the
question, and `--force` takes them off (`acme --target-del NAME --force`).

### The buttons of every popup

Every popup has its buttons in one order (1.0.83): what takes something away
(*Delete*, *Take it off*, *Revoke*, *Forget*...) red and on the far left, asked
again ("Really? This cannot be taken back.") unless the popup is itself the
question; on the right *Close* first, then the rest, the main one last. What sets
something going at once - a deployment (*Deploy now*, *Save and deploy now*, the
row's *Deploy it there again now*), an issue, a restart, a switch-over, a move -
asks "It starts at once - go on?" first; a test and *Save* do not. *Esc* closes the
popup on top only, and what was under it is back as it was.

### Names

Every source, validation, target, authority and certificate has a name of
letters, digits, spaces and `. _ @ + -`, starting with a letter or a digit
(120 at most; `store.NAME_RE`) - names reach shell commands, files and
devices, so never a quote or a bracket. The pages say what a name box would
refuse as it is typed (and keep *Save* off meanwhile). Every name acme
suggests is made so (`store.safe_name`, `safeName` on the pages): a module's
`default_name`, else its title; a certificate's first name (a wildcard as
`wildcard.`); an authority's or an imported certificate's CN - letters with
accents as plain letters (`Šifrování` → `Sifrovani`), apostrophes and quotes
dropped, brackets, colons, commas and slashes as spaces, unique in its list
(`name 2`, `name 3`...).

An installation from before had names that are not safe ("Let's Encrypt",
"Let's Encrypt (staging)", "This server (HTTP-01)", "acme's DNS server", and
names taken from a CN). At its next start (`names.migrate`, before the first
start's defaults) each is renamed - the four to "LetsEncrypt", "LetsEncrypt
staging", "This server HTTP-01", "acme DNS server", the rest to their safe
name - in one transaction with every place that refers to it: the
certificates' source, validation and per-name validations, the deployments'
target, the defaults, the settings `portal_cert_issuers` and
`portal_cert_challenge`, the values a module keeps, and every module setting
that names it (an own-CA source's authority). One event says what was
renamed.
`GET /api/certs/overview` says all four (`defaults`).

### A certificate's names: the common name and the subjectAltNames

The wizard's *Names* step is an editor of the subjectAltNames, a row each:
its type (*DNS name*, *IP address*, *E-mail*, *URI*), its value, a button to
take it out; *Add a name*, and *Paste many…* (one a line: an address is an IP
address, with `@` an e-mail, with `://` a URI, anything else a DNS name). Each
row is checked as it is typed and the reason said under it (not a name of that
type, given twice, a type the source does not take, a name a public CA refuses
- `a`, `nas.lan`); a wildcard says that it covers one level of names. Beside
them the **common name (CN)**: empty, the first name; with *the CN is also a
SAN* on it is one of the names. A public CA (ACME, DigiCert, SSLmarket) needs
that (CA/B Forum: the CN is one of the SANs, 64 characters at most) - the
switch is on and cannot be turned off there; a source of your own (an
authority of acme's, self-signed, AD CS, SCEP, EST) may name the certificate
otherwise than every SAN (a device, a service).

Kept: `names` the DNS names and addresses (the ones a validation proves, as
before), `profile.san_other` the e-mail and URI ones (`['email:it@firma.cz',
'uri:https://firma.cz/id']`), `profile.subject.CN` the common name
(`store.clean_names`, `store.clean_sans`: IDNA for DNS names, IPv4/v6, an
e-mail of RFC 5322's plain form, an absolute URI). The request carries them
all (`pki.make_csr`), an authority of acme's and self-signed put them all in.
The certificate's page shows the CN apart and the SANs by their type. What a
source takes is said in [validation.md](validation.md#what-fits-a-source-and-a-validation).

### Always current

The pages keep what they asked of the daemon - the lists, the modules with
the choices of their fields (the authorities, sources, validations and
targets inside a select), the authorities - only until something changes:
after every request that changes something (a save, a delete, a default,
an import, an approval, an action) all of it is asked anew, and so is what a
tab shows when it is opened and what a popup that offers choices (the
wizard, the deployment editor, a module's form, the authority pickers) is
opened with. What is made in one tab is offered in every other at once,
without reloading the page (`test/fresh_lists_page.js`).

### HTTP-01 answered by acme ("This server")

A validation of the kind `http_local` says, in its popup and on its row,
how it works on this installation (`GET /api/validations/info?name=`,
`acme --validation-show NAME`): the URL the CA fetches -
`http://NAME/.well-known/acme-challenge/<token>`, port 80, plain HTTP; the
path and the port are fixed by the ACME standard (RFC 8555) -, which
machines answer it now (every node with its address, and the VIP address
with its name when it is on), port 80 in each node's firewall, and every
name of the certificates that use it with what it resolves to: ✔ one of
acme's addresses, or ✘ *points elsewhere* - then set its DNS to the VIP
address, or put a proxy there that forwards `/.well-known/acme-challenge/` to
acme. What can be set is the module's own: *Check the token from here first*
(acme fetches each token itself before the CA does - not the same as *Renewal
and notices → Check the validation before the CA is asked*, `certs_precheck`,
which checks every validation's DNS and addresses before an order) and the
address *Test* tries. *Check a name* (`POST /api/validations/check
{id, host}`, `acme --validation-check NAME HOST`) puts a probe token in place
(`meta acme:chal:<token>`, taken away after) and fetches it at that name from
the daemon, step by step in a job. Behind NAT a router may not loop back to
its own public address (hairpin NAT): the check fails here although the CA
from outside is answered.

While a validation of this kind is switched on, the firewall lets port 80
in from anywhere even when *Who may reach the pages* keeps the pages to
some networks (as for the engine's own ACME and for `/pki/`).

### States of a certificate

`new` (not issued yet) → `renewing` → `ok`. Then `failed` (the last renewal
failed, so it waits and tries again), `expired`, `pending` (a CSR was given
out and its answer is awaited), `revoked`, or `disabled` (switched off).

### Where from (1.0.171)

The list of certificates has a button **Where from** beside its filters; closed, it takes no
room and the button shows what is chosen. Open, it offers every certificate, those made in the
administration (by hand, the API or a command) and those asked for on the enrolment portal, and
under the portal its teams (the owners) and its people (who asked), each with how many it has.
API: `GET /api/certs?origin=admin|portal&who=team:NAME|person:NAME`, the counts
`GET /api/certs/origins` - only what the session sees.

### The filters kept (1.0.253)

What is set on the list - the search, the state, the source, the owner, the tag, Where from
(its team or person) and the rows a page - is kept with the account (`prefs.filters.certs`,
`POST /api/auth/prefs {"filters": {"certs": {...}}}`) and set again after F5, on another
computer and at the next sign-in, until it is changed. Where from stays closed: its button
shows what is chosen. **Clear** beside the filters puts every one back (every certificate, 50 a
page) and forgets them; it is yellow while anything hides part of the list. A tile that opens the
list (*2 waiting for approval*) still shows every certificate of what it counted, and that is kept
as the new filters. The kept filters travel in the file of one's own settings too.

### Key and CSR, Convert

*Key and CSR* makes a private key and its CSR, drawn as the portal's request form - its names,
names in the SAN by kind (DNS, IP, e-mail, URI, UPN), the key, the subject, what it is for - and
hands both over; nothing is kept. *Convert* reads any certificate, chain, key or keystore and
writes it as another format; a PFX may be written without a password, a JKS needs one.
PKCS#12 is offered with both endings - `.pfx` and `.p12` (the same file; macOS, Linux, Java
and phones expect `.p12`) - and as the legacy one (3DES) for old systems.

A certificate whose common name is not a DNS name of its own (an OCSP signing certificate called
`OSCP`, a device, a person) is called in acme by itself its common name and its first DNS name
(`OSCP ca2.example.cz`), so one CA's OSCP is told apart from another's everywhere it is named.
The name in acme is unique and may be changed at any time (Edit -> Names -> Name in acme): every
deployment, test and job keeps to the certificate, not to its name.

Convert takes several files at once (pick them together in the file dialog, or drop them
together): a certificate, its key, its intermediate and its root each in its own file - PEM or
DER, in any order - are read as one, as if they were one file. The key is matched to its
certificate and the chain is put in order, so `cert.pem` + `key.pem` + `inter.pem` + `ca.pem`
becomes one PFX with the whole chain. Up to 12 files, 6 MB together; a file that holds nothing
readable is said and left out. API: `POST /api/certs/convert` (and `/api/portal/convert`) with
`files: [{data_b64, filename}]` in place of `data_b64`.

## Secrets

A module's setting of type `secret` (a password, an API token, a key) is
sealed with the installation's key (`E.seal_secret`). It is bound to its
place, `<table>:<id>:<field>`, so a value copied to another row does not
open. A certificate's private key is bound to `certs:<id>:key_sealed:<version>`,
and a key waiting for a CSR's answer to `certs:<id>:csr_pending`.

A secret is never sent back to a page in clear - the rule of the whole
appliance (and of otp): a full administrator is shown eight dots and its
last two characters (`••••••••et`), so "the one I set" can be told from
another; a certificate administrator or a reader eight dots only; `""`
when none is set. `secret_set` lists which secrets are set. Saving `""`, or
the value as it was shown (anything that starts with a dot), keeps the one
that is set. The same goes for the secret options of a deployment
(`deploy_fields`), the command line (`--target-show` and the others: root
on the box, so dots and the last two) and the console.

A private key or another secret of several lines (an SSH key pasted into a
validation or a target - a `pem` field marked `secret=True`, or a `secret`
with `multiline=True` - the JSON of a service account, acme-dns accounts) is
sealed the same way. Its last two characters would be the dashes of
`-----END ... KEY-----`, which every key ends with alike: what is shown is
the last two characters of its body instead, the BEGIN/END lines, spaces,
`-` and `=` left out. A key kept in clear by a version before this one is
sealed the next time its row is saved.

In the configuration's export without the secrets, a module's secrets are
eight dots (put back, the ones kept here stay); with the secrets (locked with
the passphrase) they are opened, and sealed again for their row when imported.

## A certificate's own settings of its source and validations

One source serves certificates of different templates, products, zones...: no
second source is needed for each variant. *Add a certificate* (and *Change
names, key, source…*) has the step **Settings** whenever the source or a
validation its names use has settings a certificate may set itself. Each
module is a card, each setting a tile showing what the source (or the
validation) uses - its saved value, or the module's default. Switch **Own** on
and give it a value for this certificate only: the source and the validation
stay as they are for every other certificate. The settings follow what is
chosen: another source shows its own settings (what was set for the one
before is dropped), a validation shows up only when one of the names is
proved by it, and a setting shown only under a condition (show_if) follows
the values in effect. Lists the module loads (an AD CS template, a product)
load here too, and can be typed.

What a certificate may set (`store.over_fields`): every field of the module's
form except a secret, where or as whom it signs in (address, user, account,
API key ID, region...), what *Add a certificate* asks itself (validity, key
usages, the ACME profile) - and never what runs or is written where: a
command, a script, a path or file on a machine, sudo (those stay a full
administrator's). Where a file is written - a web root, a folder, a container
or a bucket of an HTTP-01 validation (`store.OVER_PLACES`, 1.0.26) - only a
**full administrator** sets for a certificate, as on the module itself: a
certificate administrator does not see it in *Settings*, and saving the
certificate keeps what a full administrator set, unchanged. A module can mark a
field `cert: False` (never) or `cert: True` (always). They are kept in the certificate's profile as `over`:
`{"source": {key: value}, "validation": {validation name: {key: value}}}`,
checked when saved (a choice one of its options, a number a number), and used
over the module's settings whenever the certificate is issued, renewed or
revoked, in *What happens* and in the check of what fits (an AD CS template
of its own that takes ECDSA keys, say). The job says them: *its own settings
of Windows CA: template=WebServerV3*.

A template set the earlier way (profile `template`, or a Vault `role`) is
shown as the source's setting it is and kept so from the next save.

## Renewing

The renewer is a thread of the daemon. Every `certs_check_min` minutes the
node that leads looks for what is due:

* `auto_renew` is on, and `not_after - renew_days × 86400 <= now`.
  `renew_days` is the certificate's own value, else `certs_renew_days` (30).
* Or the time is inside the renewal window the CA suggests (ACME ARI,
  RFC 9773, from the issuer's `renewal_window()`). This is asked at most
  every 6 hours. acme picks a moment at random inside the window and keeps
  it in `certs.ari`.
* Or it has never been issued (`new`).
* Or the last renewal failed and its wait is over. The wait is 5 minutes,
  then twice as long each time, at most `certs_retry_max_h` (6 h).

Each certificate that is due gets a job:

1. A new key of the certificate's key type, unless `reuse_key` is on and it
   has one already.
2. A CSR (`pki.make_csr`), with the profile's subject, `must_staple` and `eku`.
3. For an issuer that needs every name proved (ACME), each name gets a
   challenge. acme tries these in order:
   * the exact name in `challenge_map`
   * a `*.parent` pattern there
   * the longest suffix there
   * the certificate's own `challenge`

   What a challenge puts in place (DNS records in acme's own server, HTTP-01
   answers on port 80) is taken away at the end of the job, whether it
   worked or not.
   Before the first certificate, and after a renewal that failed on its
   validation, what those challenges need is checked first; the CA is not
   asked while something is missing (see *Before the first certificate*
   below, `certs_precheck`).
4. `Issuer.issue(CertRequest)` is called. The chain is put in order, and acme
   checks that the key fits the certificate.
5. The new certificate becomes the current version (the old one stays in
   `cert_versions`), and the certificate's state becomes `ok`.
6. Every enabled deployment of it is run (see below).

When a renewal fails, the certificate becomes `failed` with `last_error`
and `next_try` set. The failure is recorded as an event and sent as a
notification.

Asked by a person (the page, `acme --renew NAME`), a certificate is renewed
whether it is due or not.

A dual certificate (a twin with another kind of key, `key_type_alt`) is
renewed with its twin in the same job - see *Dual certificates* below.


## Changing the source of a certificate in use

A certificate's window → **Change the source…** (1.0.69) moves it to another source without
losing anything set around it. Its name and names, its deployments with their files and
commands, its tests (and after which deployments they run), its versions, owner, tags and note
all stay. The certificate in use stays in use until the new source gives it a new one.

* **An imported one to a source**, for example Let's Encrypt or acme's own authority. The
  wizard asks what a source needs: the key, how its names are proved (with the same checks as
  Add a certificate), the source's own settings and the renewal. Then you choose when the
  first certificate comes from it. **Now** asks for one at once and deploys it where this one
  is. **At its next renewal** asks for nothing until the renewal is due.
* **One from a source to another source**, the same steps.
* **To by hand**: nothing renews it by itself any more and nothing proves its names. Renew it
  by importing a new one (its window → Import a new one). Its deployments and tests take
  that one as they took this one. Its end is still watched and told.

**Then** (1.0.86, when it has deployments) chooses what happens to the new certificate:

* **Keep it - I deploy it myself** (the default): it is issued and kept here, and its
  targets keep the one in use. The certificate's window says so ("The new certificate is
  not deployed yet"). **Deploy now** there (or `acme --deploy NAME`) puts it on every
  target and ends the hold. Until then nothing deploys it by itself, not the regular look
  and not a renewal. A failed deployment of the version in use is still tried again.
  Running one deployment alone (its row) puts it there and keeps the hold for the rest.
  *Deploy by itself from now on* (or `acme --deploy-hold NAME off`) ends the hold without
  deploying: the next look deploys it. `acme --deploy-hold NAME on` holds by hand.
  `POST /api/certs/hold {id, hold}` is the same.
* **Deploy it everywhere at once**: put on the targets as soon as it is issued, as before.

With *At its next renewal* the choice holds for that renewal. *What happens* shows the hold.

The move is an event of its own ("certificate X moved from A to B by …"). The one in use was
imported and never issued by the new source, so that source is not offered to revoke it
(`revocable`). It can be revoked once the source has issued its own.

## Dual certificates (ECDSA + RSA)

One certificate in acme can hold **two variants of the same names**: the main
key type (`key_type`, e.g. `ec-256`) and a **twin** of the other kind
(`key_type_alt`, e.g. `rsa-2048` - or the other way round, an RSA main and an
ECDSA twin). A server that serves both gives each client the one it takes:
ECDSA (smaller, faster) to everything modern, RSA to the clients that cannot
use ECDSA - old Windows and Java, some appliances, payment terminals. This is
what Let's Encrypt advises for sites that still have such clients.

Set it in the wizard's *Key* step (*Also a twin*, offered only where the
source can give one), with `acme --cert-add NAME ... --key-type ec-256
--key-type-alt rsa-2048` or `acme --cert-edit NAME --key-type-alt none`, or
`key_type_alt` in `POST /api/certs/save` (`''` or `none`: no twin). The twin
must be of another kind than the main key (ECDSA beside RSA).

**Imported** (1.0.34): a file holding both halves - a PEM with the two
certificates and the two keys, a ZIP (two PFX files, `.crt` and `.key` of each,
folders), or the two files dropped together (`more: [{data_b64, filename}]` on
the API) - is imported as the certificate and its twin at
once (the window says *its twin*). The other half brought in later - *Import a
new one* in the certificate's window, `POST /api/certs/import` with `id` - is
kept as its twin when it has the same names and the other key type (*Kept as*:
*its twin*, guessed, or `"as": "alt"`); *its next version* (`"as": "main"`)
replaces the main one instead. A PFX holds one key: export the two halves
apart (Settings → Certificates and TLS → *Download* → *Which certificate*
gives either, or both in one PEM) and import the second into the first.

**Which sources** (`Issuer.dual`, shown as `dual` on each source):

| Source | Twin |
|---|---|
| ACME (Let's Encrypt, ZeroSSL, Google, Buypass, step-ca, ...) | yes - the second order reuses the names proved for the first |
| own authority (`internal_ca`), self-signed | yes |
| MS AD CS, EST, CMP, Vault PKI, EJBCA, step-ca, AWS Private CA, Google CAS, FreeIPA | yes, where the template / profile / role takes both kinds of key (else the twin fails and says why) |
| SCEP | no (SCEP needs an RSA key) |
| SSLmarket, DigiCert CertCentral, GlobalSign Atlas | only with *Allow a second (paid) order for a dual certificate* (`dual_order`) on: each variant is an order of its own, paid for |

**Issuing.** One job issues both: two keys, two CSRs, two `issue()` calls -
the main one first, then the twin. For ACME the second order finds every
name proved already (the CA keeps a valid authorization for a while), so no
challenge is put in place twice - the order is `ready` at once and only
finalized ("every name is proved already"); what the first order put in place
is cleaned up once, at the end of the job. A CA that does not reuse
authorizations validates the names again for the twin.

**When the twin fails**, the main certificate still counts: it is kept as the
new version and deployed (with the twin it had before, if any); the job ends
*failed* saying the twin failed, and the twin has its own retry -
`alt_state` `failed`, `alt_error`, `alt_fails`, `alt_next_try` (5 minutes,
doubling, at most `certs_retry_max_h`). A failure of the main one fails the
whole job as before (the twin is not tried).

**Due when either one is due.** The main one due (its days before the end,
its ARI window, failed and past its wait, never issued) renews both. The twin
alone due - not issued yet, its own end near, its own ARI window (asked for
each variant: `certs.alt_ari`), failed and past its wait - renews the twin
alone; the main one is left as it is. Changing `key_type_alt` drops the
current twin (its versions stay) and the next look issues the new one.

**Kept.** The twin lives in the same row of `certs`: `alt_cert_pem`,
`alt_chain_pem`, `alt_key_sealed` (sealed under
`certs:<id>:alt_key_sealed:<alt_version>`, registered in `SEAL_BINDS`, so
backups, the backup check, the configuration's export and replication open
it as the main key), `alt_serial`, `alt_fingerprint`, `alt_not_before`,
`alt_not_after`, `alt_issuer_dn`, `alt_ari`, `alt_version`, `alt_state`,
`alt_error`, `alt_fails`, `alt_next_try`. Its versions are rows of
`cert_versions` with `variant` `'alt'` (the main ones `''`), numbered in the
same sequence as the main ones - so a deployment is up to date when its
`deployed_version` is the newest of the two (`store.generation()`), and a
renewed twin alone deploys again.

**Seeing and exporting.** `GET /api/certs/one` gives `cert.variants`: the main
one and the twin side by side (key, serial, fingerprint, validity, state, the
error of the last try); the page's detail shows the twin beside the
certificate. `POST /api/certs/export` takes `variant` (`main`, `alt`, or
`ec` / `rsa` - whichever has that key); a version of the twin (`version`)
exports the twin. `acme --export NAME --variant alt --format fullchain-pem
--out site.rsa.crt`. The counts of the overview are counts of certificates,
a dual one counted once.

**Deploying.** `CertBundle.alt` is the twin (a bundle of its own, or None),
`b.variant('main' | 'alt' | 'ec' | 'rsa')` either one, and
`b.as_format('fullchain-pem@rsa')` a format of one. A target that can serve
both (`Target.dual = True`) is handed the whole and puts both in place:

* `ssh` / `local`: an output line names a variant with a suffix -
  `fullchain-pem@rsa`, `key-pem@ec`, `@main`, `@alt` (a line for a variant
  the certificate does not have is left out); the presets of the services
  that serve both write the twin's files by themselves - nginx, Apache,
  Postfix, Dovecot, Exim: `{name}.crt` / `{name}.key` and
  `{name}.rsa.crt` / `{name}.rsa.key` (`{alt}` in a path: the twin's kind);
  HAProxy: `{name}.ecdsa.pem` + `{name}.rsa.pem`, loaded by `crt
  /etc/haproxy/certs/` (the folder) or a crt-list - not the multi-certificate
  bundle, gone since HAProxy 2.3. When the set of files changes (a
  certificate becomes dual, or no longer is), the files acme wrote before for
  that deployment and does not write now are taken away - never another file.
* `f5`: both installed, two cert-key-chain entries in each client-ssl profile.
* `appliance`: the twin becomes the engine's second certificate of the pages
  (1.0.196) - nginx gives each client the one it takes.
* `kubernetes`, `vault`, `webhook`: both in what is sent.

Every other target holds one certificate at a time and gets the option
**Which certificate** (`variant`: `auto` - the RSA one, which every client can
use; `main`, `alt`, `rsa`, `ec`); its form shows it only for a dual
certificate. The check of what is served (`verify`) asks for each variant on
its own: a TLS 1.2 handshake offering only ECDSA cipher suites, then one
offering only RSA ones; a server that offers no TLS 1.2 is compared with
either. See [targets.md](targets.md) for each target.


## Key made by the device

Some devices take **only a certificate for a key they made themselves** - Lenovo XClarity
Controller, Dell OpenManage Enterprise, Cisco CUCM, Unisphere for PowerMax, SDDC Manager, HPE
Synergy, Fujitsu MMB...: they make a key and a CSR and import the certificate signed for it;
no private key can be put on them. acme automates them fully, renewal included, where the
target's module can ask the device for the CSR (its module says *device_key* - today
`lenovo_xcc`; docs/writing-a-module.md "The device makes the key").

A certificate says where its key is made - **`csr_from`**, the name of such a target:

- **Add a certificate → Key → Key made by the device**, and the target (only targets whose
  device makes keys are offered; the key types are those it can make). Or, in the target's
  window, **Make its certificate** - the form prefilled with the target and its address as the
  name. `acme --cert-add NAME --names ... --issuer SOURCE --csr-from TARGET`
  (`--cert-edit NAME --csr-from none` lets acme make the key again; `--set csr_from=TARGET`
  too), `csr_from` in `POST /api/certs/save`.
- **At every issue and renewal** the device is asked for a **new key and CSR** (the job says
  *the key and the CSR are made by the device of ...*). The CSR is used as one sent in is
  (request profiles): acme holds no key; every name of the certificate must be in it and no
  other; its key must be of the key type the certificate asks for (one the device's module
  lists) and not weak (RSA under 2048 bits) - otherwise the issue is refused in words; the
  subject is the profile's where the source sets it; the certificate issued must be for the
  CSR's key.
- **An issue not finished keeps its CSR.** The CSR is kept with the certificate until the
  version issued for it is saved: a source that holds the request between tries (a manager's
  approval at an AD CS, DigiCert, Sectigo, EST and other commercial orders) or a try that
  failed gets **the same CSR** again (*the CSR the device of ... made (...) is used again*),
  so the certificate that comes is for the key the device holds. Only the next issue after a
  certificate was saved - issued, or imported by hand - asks the device for a new key; a kept
  CSR that no longer fits (other names, another key type) is dropped and a new one asked.
  Renaming the target keeps the CSR with the certificate.
- Its deployment to that target is **made with it** and **runs right after the issue**, in the
  same job: the device gets the certificate (and the chain) for the key it made a moment ago,
  without a key. When its deployments are held (*Deploy now*), the device keeps its old
  certificate, and the next issue asks it for a new key and CSR - the certificate held then
  fits no key there.
- It goes to **that target only** - a deployment to another target is refused (no other can
  have its key) - and a target whose device makes the key takes **no other certificate**.
  **One certificate per device**: the device holds one pending key, so a second certificate
  whose key the same target makes is refused (*the device ... already makes the key of the
  certificate ...*) - give the one certificate every name instead. This is checked when *Key
  made by the device* is set or changed: two certificates on one device saved by an older acme
  can still be edited, and each renewal of one warns (job and event) that its new CSR replaces
  the key of the other - put their names into one certificate.
- **Switched after it was issued** (to *Key made by the device*, or back to acme): the
  version it holds fits no key where its key is made now, so the certificate is made **due
  for a new issue** at once (a CSR given out is dropped; switched off in the same save it stays
  off, and is made due when switched on again), and the old version is not deployed
  - a deployment of it is refused in words (*holds a key acme made* / *was issued for a key
  its device made*). *Renew now* issues it at once; renewed by itself, the next scan does.
  Which versions a device's key is in is recorded when they are issued (1.0.96) - not guessed
  from a key acme does not hold: an ordinary certificate whose key was not carried (a
  configuration put in without its secrets) is not "issued for a key its device made" and is
  not issued anew when switched on again. A version from before the record is a device's when
  a device makes the certificate's key and acme holds none of it.
- **A device that lost its key.** When its deployment to the device fails three times in a
  row (about 35 minutes with the retries) - the device rebooted, someone asked it for another
  CSR - the certificate is made due for a new issue: a new key and CSR, deployed right after.
  This happens once; if that deployment fails too, nothing is issued again by itself until a
  deployment there works - the *Deploying failed* notice says it, see to the device. A
  certificate not renewed by itself (*Renew automatically* off, switched off, no source) is not
  made due: the job and an event say *renew it by hand* (*Renew now*), once for the version
  (not at every try of the deployment).
- A target's module is not changed between one whose device makes the key and one that takes
  acme's while certificates use the target (its key made there, or deployed there) - take
  them away first; nor to another device module whose devices do not make the key type of a
  certificate whose key is made there - choose one of its key types first.
- **Refused with it**: a twin (`key_type_alt`), *Keep the key* (`reuse_key`), a CSR sent in,
  a source that cannot sign a CSR made elsewhere (*Self-signed*, CMP, SCEP and sources that
  make the key themselves), no source at all. There is no key to export, to download from the
  portal or to add later: an import into it takes the certificate alone (a key or a twin is
  refused), and the answer to a CSR acme gave out is refused.
- Renewal, ARI, retries, notices, events, isemon lines and *What happens* are as for any
  certificate. A certificate whose target is switched off, deleted, no longer of a module that
  makes keys, or whose deployment there is gone or switched off is not issued - the job says
  why. A target a certificate's key is made on is not deleted until the certificate is changed;
  renamed, the certificate follows it. `csr_from` travels with the certificate in the
  configuration file, the backups and to the other node.

The certificate's window says *key made by TARGET*. A revoked one is simply issued again: the
device makes a new key.


## Before the first certificate: what acme checks and tells you

Let's Encrypt counts failed validations (five an hour for one account and
name) and then refuses the name for a while. So acme does not try blindly:

* **Before the first certificate** of a certificate (it has no version yet),
  and **after a renewal that failed on its validation** (the CA did not
  accept the proof, it was not seen in time - kept in `meta
  certs:validation_failed:<id>` until a renewal works), the renewer first
  checks what each name's validation needs (`readiness.check()`, read-only:
  DNS asked at the zones' own name servers, a provider's API read, a probe
  acme answers fetched).
* While something **blocks** - the CNAME `_acme-challenge.www.firma.cz.
  CNAME www.firma.cz.acme.example.net.` is missing, the name points
  elsewhere, the zone is not at the DNS provider, the credentials are
  refused - **the CA is not asked**. The certificate becomes `failed`, its
  `last_error` says what to do (*the CA was not asked - the validation is not
  ready: Create in the DNS of firma.cz: _acme-challenge.shop.firma.cz. CNAME
  shop.firma.cz.acme.example.net.*), and the job's steps hold the whole guide:
  each step ✔/✘ with where, what was found, what to do and the exact record.
  It is tried again after the usual wait (5 minutes, doubled), checked again
  each time, so once the record is there the certificate comes by itself.
* What cannot be told from here (whether the internet reaches acme's DNS
  server, a step that did not finish in 45 s) does not block: the CA is asked.
* `certs_precheck` (on) switches this off; a renewal of a certificate that
  has one is not checked unless its last one failed on validation.

The same check, for any names, before a certificate is even made:
`acme --check-names a,b,c [--issuer X] [--challenge Y]`, `acme --cert-check
NAME` for one acme keeps, and `acme --dry-run NAME|names` to try the
validation for real with no CA (a job, kind `dry-run`). The names may come
from different domains: they are grouped by zone, each with its own
validation (`challenge_map`) and acme's suggestions of which validation would
do (a DNS provider holding the zone, acme's own DNS server, HTTP-01 here or
on the web servers). What each kind checks: [validation.md](validation.md#before-the-first-certificate-what-acme-checks-and-tells-you).

For the pages (and anything else) the functions are in
`acmelib/certs/readiness.py`:

| | |
|---|---|
| `plan(store, names, issuer=None, challenge=None, challenge_map=None, cert=None)` | `{groups: [{domain, names, validation, kind, suggested: [{validation, kind, why}], guide: {steps, ok}}], issuer, issuer_needs_validation, ok, blocking: [{domain, name, validation, key, what, said, fix, record}], complete, took_ms}` - at most 60 s |
| `check(...)` | the same, suggestions only for a group that blocks - at most 45 s (the renewer's) |
| `dry_run(store, names, ..., by='', cert_id=None)` | a job id; `dry_run_result(store, job_id)` what it found, in the same shape |

A step: `{key, what, where, record: {name, type, value, ttl} or null, done:
true|false|null, said, fix, blocking, name}`.

**On the pages.** The certificate's wizard shows, in its *Validation* step, the
plan grouped by domain: each group with the validation that proves it, the
guide of each name (✔ / ✘ / ?, where, what was found, what to do, the exact
record with *Copy*), and the validations that would do instead - *Use* one and
the group's names are written into `challenge_map` (or out of it, when it is
the one for every name). *Check again* asks anew; *Dry run* runs the job and
shows its steps in place, then what it found. It checks by itself when the
step opens and again at the end: when something blocks, the last step says
what is missing and offers *Create anyway (it will wait until this is in
place)* - the renewer then holds the CA back until it is - or *Back to the
validation*. A certificate's popup has a *Validation* section with the same
(checked by itself while it is new or failed), at the top when the last
renewal was held back by the precheck. A validation's popup lists *What to set
up* for every certificate that uses it.

## Import from a source

*Certificates → Import from a source* brings in the certificates an account
already has at a source whose API can list them - bought at www.ssls.cz, in
SSLmarket's or DigiCert's administration, at ZeroSSL, issued by Vault, EJBCA,
FreeIPA, Google CA Service, GlobalSign Atlas, Keyfactor Command, CyberArk
Certificate Manager (Venafi), Cloudflare's Origin CA, or signed by an authority of acme's own
outside acme (a CSR signed by hand). Pick the source: it is asked for the
list (only asked - nothing is ordered or changed there) and every certificate
is shown with its names, product, state, validity, the end of what was paid
and its id at the source; *already in acme* marks those acme has (by that id,
by the order acme made itself, by the serial or fingerprint). Tick the ones to
bring in, give them an owner, tags, a validation (optional now; a renewal of a
CA that checks domains by DNS or a file needs one) and *Renew by itself*, and
press *Import*: a job (kind `online-import`) fetches each certificate and its
chain and keeps it, bound to the source with its own id there
(`certs.issuer_ref`). The popup then says what was imported, skipped (acme has
it) or failed, and why.

**Set it up** (1.0.24): each certificate imported is then set up exactly as
*Add a certificate* sets up a new one - the same wizard, every step: source,
names, key, validation (one for all names or one per name), renewal, profile
(validity, usages, must-staple, template or ACME profile, the subject's O, OU,
C...) and deployments. It starts from what the certificate itself says (its
names, key type, subject, extended key usages and must-staple are read into
its profile at the import) and what the import set (owner, tags, validation).
One imported opens its set-up at once; several are offered *Set it up* each
and *Set up each one*, one after another. *Save the set-up* keeps the
certificate imported as it is - valid, in use, nothing is issued - creates
its deployments (those that need the key wait for it), and makes its next
renewal with what was set. Until then the list marks it *to set up*
(`certs.setup_due`) and its window offers *Set it up*.

A source holds no private key: an imported certificate has none at first. It
goes to targets that need only the certificate; a deployment that needs the key
is refused in words until it is there. *Add its private key* in the
certificate's window (also for any certificate imported from a file without
its key) takes it pasted as PEM or read from a .key, .pem, .pfx or .p12 file
(with its password), checks that it belongs to the certificate, and keeps it
sealed with the current version - a dual certificate's twin has its own box.

A renewal goes through the source's API with that id: SSLS.cz reissues that
SSLS ID (`quickReissue`), SSLmarket and DigiCert reissue that order - free
while the subscription or order runs; a new order is bought only with *Allow
new orders (paid)*, as always - and the certificate's own id wins over the
source's *Certificate/Order to reuse*. CyberArk Certificate Manager renews that
very object (Self-Hosted: `certificates/renew` of its DN; SaaS: a request with
`existingCertificateId`). When the source answers with another
order (a new one), that one is kept as the certificate's id. A private CA
(Vault, EJBCA, FreeIPA, CA Service, Atlas, Keyfactor Command, acme's own) and
ZeroSSL and Cloudflare's Origin CA simply issue a new one.
The key is made by acme at the first renewal (*keep the key* is off), so acme
holds the key from then on. Changing the certificate's source forgets the id.

Which sources can (`lists_existing`, docs/writing-a-module.md): `ssls`
(myCerts + getCert), `sslmarket` (/order/list + the download), `digicert`
(List orders + the download), `internal_ca` (what the authority signed - the
certificate itself is kept since 1.0.21), `vault_pki` (LIST certs + read),
`google_cas` (certificates.list), `globalsign_atlas` (/stats/issued + read),
`ejbca` (certificate/search), `freeipa` (cert_find + cert_show), `zerossl`
(GET /certificates + download/json), `venafi_tpp` (vedsdk/certificates/ +
retrieve), `venafi_cloud` (certificatesearch + contents), `keyfactor_command`
(GET Certificates + Certificates/Download), `cloudflare_origin_ca` (a zone's
GET /certificates), `sectigo_scm` (GET /api/ssl/v2 + collect), `certum`
(getOrdersByDateRange + getCertificate), `gogetssl` (orders/ssl/all +
orders/status), `namecheap_ssl` (namecheap.ssl.getList + getInfo), `sslcom`
(GET /certificates + GET /certificate/{ref}), `sslstore` (order/query +
order/certificate/download), `globalsign_mssl` (GetOrderByDateRange +
GetOrderByOrderID). Not: `acme`
and `sslmarket_acme` (ACME has no list of an account's certificates), `est`,
`cmp`, `scep` (the protocols have none), `ms_adcs` (Web Enrollment has none),
`step_ca` (its API has none), `aws_pca` (AWS Private CA lists issued
certificates only in an audit report written to S3), `selfsigned`.

## Deploying

A deployment can be switched off for its certificate alone (1.0.76): the certificate's window →
Deployments → the power button of the row. It is kept with its options, and the certificate is
not put on that target until it is on again. The target itself, and every other certificate
deployed on it, go on as before. Switching the whole target off (Targets) stops all of them.
*Deploy it there again now* still deploys a switched-off one, because it was asked for.

For each deployment, the target's module is handed a `Bundle` (the
certificate in every format a device may want: PEM, DER, PKCS#8/PKCS#1,
chain, fullchain, combined, P7B, PFX/P12, legacy P12, JKS) and the
deployment's options, with its secrets opened. The module:

1. puts the certificate in place;
2. makes the service take it (reload, profile update, ...);
3. what is served afterwards is checked by the **tests attached to the
   certificate** only (1.0.92): those run after a deployment on that target, a
   few times while the service restarts (longer where the module says it
   restarts for long - vCenter, a BMC), and a failing one fails the deployment
   there (tried again later, the wait doubling). A target whose module knows
   where it serves (an ESXi, a vCenter, a BMC, a FRITZ!Box, a domain
   controller's LDAPS on 636...) gets that test attached with a new deployment
   (1.0.93; once for the deployments made before).

**Chosen for a new deployment** (1.0.204): the form's *What it serves* asks how what it
serves is checked - **Make a test** (as before: acme makes that test, one like it already there
is taken), **Use a test of mine** (the tests ticked are attached and run after each deployment
there; acme makes none) or **None**. Kept while the deployment is: none of acme's is made for it
later either (its options changed). `POST /api/deploys/save` takes `served_tests`
(`auto` | `existing` | `none`, for a new deployment) and `tests` (the names, with `existing`).

**The tests acme made from a deployment** (1.0.96) follow it: where the deployment's
options or the target's own settings (its address, a CUCM unit, a VCF component) change
what is served, the test of the new place is attached and acme's test of the old one is
taken off - deleted once nothing has it. They go with the certificate, and with the target
when only acme left them there. What counts as acme's:

- a test acme made and nobody changed since. acme keeps what the test was when it made it
  (a mark in the database, carried in the configuration's file); a test changed in any way -
  its settings, its note, its name - is the person's and acme leaves it alone, whatever its
  note says. A test made before 1.0.96 is acme's while its note is acme's and it was never
  saved again;
- one place, one test: a person's test of the same address and port is used as it is (also
  when it asks for a key), unless it asks for the other key than the place (RSA / ECDSA);
  acme's test made before 1.0.96 with no key asked for is given the key (a CUCM's), not
  doubled. A test of the certificate's first name (no *Connect to*) is one per target;
- *Only by its schedule* ('-'): a person's stays as it is (also through the configuration's
  file); only a '-' acme left when the deployment went is tied to the target again by the
  next deployment there, or deleted with the target. *After any deployment* is never "left
  over". A test a person took off is not attached again (also under its name before
  1.0.96).

A number of a deployment's options outside its field's range (*Copies kept*, a Synergy bay)
is refused when it is set or changed; a deployment saved before with such a value can still
be changed otherwise (the module clamps it as before). A line of *Check what is served* may
write an IPv6 target address as `[{host}]:8443` or `{host}:8443`.

A deployment started by a person (the page, `acme --deploy`, the console)
passes `options['force'] = True`, so a target that skips an unchanged
fingerprint puts it in place anyway. The deployments run after a renewal,
and those the renewer tries again, are not forced.

A failed deployment gets `state = failed`, `fails` increased and `next_try`
set with the same doubling wait. The renewer tries it again then. The
renewer also runs a deployment that has never been given the current
version (one added after the renewal, or one whose options changed).


### A chain that does not fit the certificate (1.0.199)

A source can send a chain whose first certificate is not the one that signed the certificate -
SSLmarket's intermediate file held an older CA of the same brand ("AlpiroSSL RSA DV CA" for a
certificate of "Alpiro RSA DV SSL CA 2"). Browsers fetch the missing issuer themselves; mail
clients, other servers and acme's own mail check do not, and refuse the server ("unable to get
local issuer certificate").

When none of the chain issued the certificate, acme fetches the issuer from the address the
certificate names (Authority Information Access, caIssuers: DER, PEM or PKCS#7, at most 64 KB,
http/https only), checks that its key signed the certificate and builds the rest of the chain on
it from what the source gave. That is done on issue, on import from a source or a file, and on a
CSR's answer. Before every deployment the stored chain is checked too: one that does not fit is
mended the same way, kept so, and the job and the events say it; one that cannot be mended (the
address unreachable through the proxy, for one) goes out as it is, with a warning in the job.
A chain that fits is never changed and nothing is fetched for it.

**A missing chain (1.0.220).** A certificate with no chain at all (a file of the certificate
alone, a `.cer`) is completed the same way: on import - the import dialog says *No chain in the
file - fetched on import*, and after the import what was fetched (or why not) is said and kept
in the events - and before a deployment. The issuer is fetched, then the authorities above it
from their own addresses; the root is never added (clients have it; one the file brought stays
as it was). A certificate its root signed itself, or one that names no address, stays as it is.

**Known authorities first (1.0.220).** Before any address is asked, the issuer is looked for
among the authorities acme already knows: its own *Authorities* and the chains of the
certificates in the store. A private authority (AD CS, an internal CA) with no address at all is
completed this way, without the internet. Then the issuer's http(s) address (AIA) is asked - an
AD CS `CertEnroll` page over http works when acme reaches it; `ldap://` addresses are not
fetched. An authority neither known nor reachable cannot be completed - the events say so;
importing its chain once (or adding it as an authority) makes it known to every certificate. A
certificate of only itself and its key is completed the same way; the root is never added (the
clients have it in their own store), one already in the file stays.

**The *Chain…* button (1.0.220).** A certificate's page has *Chain…* next to *Export*: it checks
the chain now, completes and saves what is missing (also an intermediate missing above a chain
that otherwise fits), and shows the chain - each certificate, who issued it, how long it is valid,
whether acme's trust store trusts the whole of it, and what was done.

**The root (1.0.221).** A chain ends without its root - the server never sends it. The
*Chain…* window still shows it as the last row, apart: found among this system's trusted
authorities (or those acme knows), marked *in the clients' store - not sent*, with a download of
it by itself. The portal's *Root CA* and an export as `root-pem`/`root-der` give the same; the
chain, the full chain and every deployment stay without it.

**Several files at once (1.0.221).** In the import window, choose (or drop) the certificate and
its key together: the key is known by what is in it, whatever its name, and shown in *The key, if
it is in a file of its own* - nothing to drop twice.

**The store looked through (1.0.220).** The renewer looks through all the certificates at most
once an hour (in a thread of its own, at most 25 a time): one whose chain is missing or does not
fit is completed and kept so - the same as before a deployment, an event says it. Each version is
tried once while acme runs: a node that cannot reach the addresses (no internet, a proxy) does
not ask again and nothing is changed. Downloads (fullchain, chain, p7b, pfx) and every
deployment then carry the whole chain.

### SSH (for target modules)

`ctx.ssh(conn)` runs the `ssh` and `scp` programs of OpenSSH. The server's
host key is always checked:

* `conn['hostkey']` holds the key as known_hosts line(s). Any shape works:
  `host type key`, `[host]:port type key`, a hashed line, or a bare
  `type key`.
* With no host key and `trust_first` on, the first key the server shows
  (`ssh-keyscan`) is taken. acme writes it into the target's config
  (`hostkey`) and records it as a warning in the job and the events. From
  then on, that key is checked. A field that holds no usable key (only a
  comment, or only a `@cert-authority` line) counts as empty: the key seen
  is added beside what is there. A connector's first key is kept in the
  connector's own settings, never in the target's.
* With no host key and no `trust_first`, the connection is refused. The
  error shows the fingerprint the server presents, so it can be checked and
  pasted in.

A password or a key's passphrase goes through `SSH_ASKPASS`, never on a
command line. All commands of one session share one connection
(ControlMaster).

`s.put(data, path, mode, owner)` writes the file with `cat` into a
temporary file beside the target path, sets its mode and owner, then moves
it into place, so the file is replaced whole or not at all. With
`via='scp'` (for devices without a POSIX shell, such as MikroTik and
Windows), the file goes by scp straight to the path, with no temporary
file, chmod or chown.


### Switched off for a while

To stop a certificate going to some places for a time - a server being rebuilt, a service moved -
use **Switch off for a while…** on its right button (or the button in its Deployments section).
The window lists:

- **Renewal by itself** - leave it on for a wildcard that must keep renewing for the other places;
- one card per **chain**: a deployment and the tests run after it. Its switch turns both off or on
  together; each test has its own switch too. Where the chain is switched off, choose **This
  certificate only** (only this certificate's deployment there; other certificates deployed on
  the target go on) or **The whole target** (the target itself, for every certificate on it - full
  administrators only; the default where only this certificate is deployed there);
- **Tests of the certificate** not tied to one deployment.

**Save** switches what you changed, in one go, and acme remembers it. The list then shows an
**off for a while** tag beside the name. **Switch on again** (the right button, or the tag) turns
on exactly what was switched off for a while - a deployment or a test someone switched off by hand
stays off, and one switched on by hand in the meantime is simply forgotten. Every switch is an
event ("switched off for a while by ... - the deployment to X, the test Y").

API: `GET /api/certs/pause?id=` (the chains), `POST /api/certs/pause`
`{id, renew, deploys: {id: on}, checks: {id: on}, targets: {name: on}}`,
`POST /api/certs/resume {id}`.

## What happens (the plan of a certificate)

*What happens* in a certificate's window works out, without doing anything, every step
a renewal and its deployments would take: nothing is connected to, no DNS record or file
is written, no CA is asked - each module runs in a sandbox that records what it would
send. Passwords, keys and tokens are never shown. Six phases:

1. **Key and request** - the key made (or kept) and the CSR, its subject and names.
2. **The source** - every question to the CA or the source, as it goes on the wire.
3. **Validation, per name** - what is put where, waited for and taken away.
4. **Deployments**, in their order - per target how acme connects, every file
   written (path, what, mode, owner, size), every command and API call. Said too
   (1.0.85): a certificate switched off or holding a revoked one (nothing deployed),
   a target or a deployment switched off, which certificate of a dual one goes there
   (the option *variant*), a PKCS#12 / keystore password acme makes.
5. **Tests** - for each test attached its connection, TLS, request and comparison, and
   how it runs for this certificate (1.0.85): after every deployment, only after one
   on the targets ticked (where a failure fails that deployment), or by its schedule
   only; switched off here or as a test.
6. **After** - who is told and how: mail and SMS of the notices, the alerts (mail,
   SNMP traps, Prometheus), isemon, the events; the next renewal; a failed deployment
   tried again after 5 minutes, then twice as long each time, at most every
   `certs_retry_max_h` hours.

*Show debug details* adds how each connection is made (address, TLS, SNI, the
device's certificate, a proxy), every request as it goes on the wire (all its headers,
those acme adds too, and the body; *Copy the whole request*), the ssh command as it
runs, and each test's settings and comparison. It changes what is shown, not what is
worked out. *Work it out again* asks anew with the settings as they are now.

Since 1.0.98 the debug details show every call completely: the request line and every
header as a table (Host, Content-Length, User-Agent, Accept... the ones acme adds
dimmed), the body read as what it is - JSON, form fields, the parts of a multipart
upload (each its field name, file name, type, size), binary data as its size and
SHA-256, a certificate in PEM as a placeholder - and the answer the stand-in device
gave (status, headers, body). An SSH command shows what goes on its input and what it
printed; a file put over SSH the command that puts it there. A call for which no
answer of that device was prepared is marked *no answer was prepared for this call -
a stand-in answered*. Secrets are masked the same way everywhere: Authorization
(its scheme word kept: `Basic ••••`), cookies, token and key headers, secret names in
a query, a JSON body, form fields or multipart parts (password, secret, token, key,
passphrase, p12Password, client_secret...), passwords on a command line (`-p '…'`,
`--password=…`, `-Password …`, `pass:…`, `ConvertTo-SecureString '…'`) and private
keys. A module that goes around acme's connection layer (its own HTTP with
http.client or urllib, a socket, a program, a DNS lookup) is stopped there and shown
as an error step - nothing it does is ever left out unseen.

## Jobs

Jobs run in a pool of `certs_parallel` threads (4). At most one job works
on a certificate at a time. While a job runs, its steps
(`[[epoch, level, words], ...]`, where `level` is `info`, `ok`, `warn`,
`bad` or `debug`) are written into its row: at most a second late, and at
once for `ok`, `warn` and `bad`. So a job can be followed live from the
Jobs page or with `acme --job ID` on either node.

Stopping a job (`POST /api/certs/job_stop`, the page) sets a flag. The
module sees it through `ctx.cancelled()` and gives up at its next step. A
job that runs on the other node is asked to stop through `meta`
(`certs:stop:<id>`). Jobs left running when the daemon stopped are marked
failed at its next start. Jobs older than `certs_keep_jobs_days` (90) are
deleted.

## Who may do what

| role | may |
|---|---|
| `readonly` | look at everything: certificates, versions, deployments, jobs, authorities, sources, validations, targets, the DNS records, the modules |
| `certadmin` | also add, change, delete, import, renew, deploy, revoke and export certificates (without their private key), give out CSRs and take their answers, add and run deployments, try sources, validations and targets, stop jobs, make a CRL |
| `fulladmin` | everything: the authorities, the sources, the validations, the targets, acme's DNS server, the settings, and private keys out (key formats, PFX, JKS, combined PEM, an authority's key) |

The role `tokenadmin` (from the engine acme came from) counts as `certadmin`
until it is renamed.

## Two nodes (HA)

Both nodes serve the pages, the API and acme's DNS server from the same
database (shared or replicated). Only one node renews and deploys at a
time. A lease in `meta` (`certs:leader` = `{node, until, vip}`) says which:

* The leader renews the lease every 30 s. It runs out after 90 s.
* A node takes the lease when it is free or has run out.
* The node that holds the VIP address takes it over from a node that does
  not.

If the leader dies, the other node takes over within about 90 seconds.
`acme --status` shows which node leads (the `renewed by` line), and so does
`GET /api/certs/overview` (`leader`).

## Telling people

Every issue, renewal, deployment, failure and expiry is an event (kind
`certificates`), so it also goes to syslog, the SIEM and isemon - with fields
of their own beside the words: `action` (`issued`, `renewed`, `renew`,
`deployed`, `deploy`, `expired`, `expiring`, `revoked`, ...), `result` (`ok`,
`failed`, `expired`, `warn`), `cert`, `names`, `serial`, `not_after` (ISO
8601, UTC), `issuer`, and for a deployment `target`, `target_kind` and
`version`. isemon gets them as `key=value` before `msg=` on the `acme-certs`
line; the SIEM as fields of its JSON, CEF or RFC 5424 structured data.

A failed renewal, a failed deployment, an expired certificate, and one that
ends within `certs_notify_days` without being renewed by itself (or whose
renewal keeps failing) all send a mail to `certs_notify_mail` and an SMS to
`certs_notify_sms`, each at most every 6 hours. With `certs_notify_ok` on, a
renewal and a deployment that went well are told too. The words are those of
**Settings → Message texts** (group *Certificates*, in Czech and English,
the language of `alerts_lang`, else `mail_lang`), edited there as every other
text; the placeholders are `{cert}` `{names}` `{left}` `{not_after}`
`{issuer}` `{serial}` `{version}` `{error}` `{retry}` `{target}` `{node}`
`{site}`:

A certificate **put aside** (1.0.300) is not told: renewed by hand (*Renew automatically* off)
and every deployment of it (switched on) on a target switched off. Its end, and its expiry,
are no alert, no warning and no mail - an event says it expired. One of its targets switched
on, a deployment to a target that is on, or renewing by itself switched on, and it is told as
before. A certificate with no deployment at all is not put aside: told as before.

Switching a target on again wakes the renewer at once (1.0.300): what was not put on it while
it was off (a certificate renewed meanwhile) is deployed then, not at the next look. Switching
*Renew automatically* on does the same: a certificate inside its renewal window, or expired, is
renewed at once - also while its targets are off; it is put on them when they are on again.

| message | sent when |
|---|---|
| `cert_expiring` (+ `_sms`) | it ends within `certs_notify_days` and nothing renews it |
| `cert_expired` (+ `_sms`) | it has run out (once) |
| `cert_renew_failed` (+ `_sms`) | a renewal failed |
| `cert_deploy_failed` (+ `_sms`) | a deployment failed |
| `cert_renewed` (+ `_sms`) | it was renewed (with `certs_notify_ok`) |
| `cert_deployed` (+ `_sms`) | a deployment went well (with `certs_notify_ok`) |
| `cert_portal_issued`, `cert_portal_declined` | to the person who asked on the enrolment pages (`{name}`, `{reason}`) |

The same things are alerts (the `alerts` hook) and lines in the weekly
report.

### Monitoring

Prometheus (`https://NODE/metrics`, the `metrics` hook) gets
`acme_certs{state}`, `acme_cert_state{name,state}`,
`acme_cert_not_after_timestamp_seconds{name,cn,issuer}`,
`acme_cert_expiry_seconds{name}`, `acme_cert_expiring`,
`acme_cert_renewals_total{result}` and `acme_cert_deployments_total{result}`
(of the jobs kept), `acme_cert_jobs_24h{kind,result}`,
`acme_cert_jobs_failed_24h`, `acme_cert_deploys{state}`,
`acme_cert_deploys_failed`, `acme_cert_last_job_timestamp_seconds{kind,result}`,
`acme_cert_last_scan_timestamp_seconds{node}`, `acme_cert_leader{node}` (this
node: 1 or 0), `acme_cert_leader_info{node}` (who leads) and, with acme's DNS
server on, `acme_dns_up`, `acme_dns_queries_total{proto}`,
`acme_dns_answers_total{rcode}` and `acme_dns_records`.

SNMP (ACME-MIB, `deploy/ACME-MIB.txt`; the `snmp` hook) has
`acmeManagedCertTable` (`acmeCertificates.2`: index = the certificate's id,
name, CN, notAfter, daysLeft, state, issuer, state as a number, renewed by
itself, deployments failed) and `acmeManagedCounts` (`acmeCertificates.3`:
total, ok, failed, expired, expiring, deployments failed, this node leads,
jobs failed in 24 h, DNS queries, waiting). Every Prometheus sample is in
`acmeMetricTable` as well.

## The certificate of acme's own pages

The target module `appliance` - *This acme server (its pages)* - makes a
certificate of the manager the certificate of acme's own pages, as
**Settings → Certificates and TLS** would take one uploaded: the profile of a
node or of the VIP address (`meta web:tls:<node|vip>`), its TLS settings
kept, the engine's own ACME (*Automatic certificates*) told to leave it.
Every node puts its own into nginx within seconds; the VIP's is served by the
node that holds the address. A deployment says which pages (`where`):
`auto` (every node, and the VIP address in a cluster that has one), `nodes`,
`this`, `vip`, or the ones named (`names`); the certificate has to hold the
VIP address's name. As every deployment it runs again after each renewal -
so the pages of every node are renewed with it.

```
acme --target-add pages --kind appliance
acme --cert-add pages --names acme.example.com,acme1.example.com,acme2.example.com
acme --deploy-add pages pages --set where=auto
```

## A module's actions

A module may offer things to do besides its work (`actions` in
`acmelib/plugins/base.py`): a button on its row on the pages, an item in the
console, `acme --validation-action NAME KEY` (and `--source-action`,
`--target-action`), `POST /api/validations/action {id, action}` (and
`/api/sources/action`, `/api/targets/action`). Each runs in a job of its own,
its steps written down. One that changes something elsewhere (`changes`, the
default) is for a full administrator. `http_ssh` has **prepare** (*Prepare
the hosts*, docs/validation.md).

## acme's own DNS server

With `dns_server` on, every node answers DNS for `dns_zone`. It serves the
`_acme-challenge` TXT records that DNS-01 challenges put in `dns_records`,
plus your own records (`dns_static`, or the DNS page). It is started again
when one of the `dns_*` settings changes. Delegate `_acme-challenge.<name>`
(or a whole zone) to the nodes with NS records.

## The certificate portal

With `portal_cert` on, people signed in on the enrolment pages:

* see the certificates whose `owner` is them, or a team they are a member of
  ([teams.md](teams.md));
* can download the certificate, its chain or both (never the key);
* can ask for a certificate for names under `portal_cert_suffixes`, from
  one of `portal_cert_issuers`, up to `portal_cert_max` requests each.
  acme issues it at once (`portal_cert_auto`) or after an administrator
  approves it (state `pending-approval`; `POST /api/certs/approve`), and
  renews it by itself.

The whole of it - group ownership, PFX downloads (`portal_cert_keys`), the
approval and the mails - is in [certificate-portal.md](certificate-portal.md).

A certificate's owner and tags are picked from Settings → Owners and teams, and
changed in its detail (Details, the pencil) without a new certificate; who sees
and manages which certificate is said there too - [teams.md](teams.md).

## Settings

| key | default | |
|---|---|---|
| `certs_renew_days` | 30 | renew this many days before the end |
| `certs_check_min` | 5 | look for what is due every N minutes |
| `certs_parallel` | 4 | jobs at once |
| `certs_retry_max_h` | 6 | the longest wait before trying again |
| `certs_notify_days` | 14 | warn this many days before the end |
| `certs_notify_mail`, `certs_notify_sms` | | who is told |
| `certs_notify_ok` | 0 | tell renewals and deployments that went well too |
| `certs_keep_versions` | 10 | old certificates kept, each |
| `certs_keep_jobs_days` | 90 | jobs kept |
| `certs_precheck` | 1 | before the first certificate (and after a failed validation) check the validation first; the CA is not asked while something blocks |
| `certs_dry_run_s` | 120 | how long a dry run waits for its test value to be seen |
| `pki_publish` | 1 | the CRLs and certificates of acme's own authorities served at `/pki/` on port 80 (docs/own-ca.md) |
| `pki_base_url` | '' | where: `http://NAME/pki/`; empty: the VIP address's name when it is on, else this server's |
| `portal_cert`, `portal_cert_suffixes`, `portal_cert_issuers`, `portal_cert_challenge`, `portal_cert_max`, `portal_cert_auto`, `portal_cert_held`, `portal_cert_keys` | 0, '', '', '', 10, 0, 0, 0 | the certificate portal (`portal_cert_held` off - the default since 1.0.267: a name another owner's certificate has makes no request wait; on, it waits for that owner) |
| `dns_server`, `dns_listen`, `dns_port`, `dns_zone`, `dns_ns_names`, `dns_ns_addresses`, `dns_soa_mail`, `dns_ttl`, `dns_static` | 0, `0.0.0.0,::`, 53, ..., 60 | acme's own DNS server |

On the settings pages these are in the panes `certs` and `dnssrv`; the
`portal_cert*` ones are on the portal's pane (`portal`).
