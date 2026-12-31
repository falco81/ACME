# Tests of what the servers serve

A deployment puts a certificate on a target; a **test** looks whether the
server really serves it. acme connects as a client of the server's protocol
would - a browser, a mail client, a Remote Desktop client - and compares the
certificate chain it is sent with the certificate acme keeps.

Tests are **defined as targets are**: Certificates → **Tests** lists them,
*Add a test* picks the kind (HTTPS, SMTP, RDP…, or a connector over SSH) and
its settings, *Test* tries it, *Try it on a certificate* compares what is served
with a certificate before anything is kept. They are **attached to
certificates as targets are**: the certificate's window → **Tests** → *Attach
a test* ticks the tests defined; each attached test shows how it went last and
what the server sent (*Run it now*, *Switch it off here*, *Take it off*). A
test may be attached to many certificates. *What happens* shows the tests as a
phase of their own, one at a time or side by side, as the deployments.

Empty *Connect to*: the test connects to the first name of the certificate it
is attached to - one HTTPS test serves every web certificate.

## Switched on and off (1.0.309)

A test has one switch. Switch it off or on in **Tests**, and the certificates it is attached to
follow. Switch it off or on on its certificate (the power button in the certificate's **Tests**),
and the test in **Tests** follows - when it is attached to that certificate only. Then the
certificate shows one **off** tag. A test attached to several certificates can be switched off for
one of them only: it shows **off here** there and goes on for the others.

## What a test says

| | |
|---|---|
| **serves it** | the current version (or the twin of a dual certificate) |
| **serves it - but** | the right one, but: it ends within `certs_checks_warn_days`, the name checked is not one of its names, the server sends no intermediate (unless *Check the chain sent* is off), or it is not trusted by this machine's CAs (failing only with *Fail when not trusted here*) |
| **an old version** | an earlier version of the same certificate: the renewal did not reach the server - a service not restarted, another node behind the balancer |
| **another certificate** | one acme did not deploy there. The other half of a dual certificate acme does not keep (the same names, the other key type - ECDSA where acme has only the RSA one) is said as that: import it into the certificate as its twin, or set *Key asked for* |
| **wrong answer** | HTTPS asked over HTTP: the status or the words are not as set |
| **not reached** | no connection, no STARTTLS, no TLS |

**Side by side** (1.0.34): a test's result - *Try it*, the eye in a
certificate's Tests - draws what acme keeps (both halves of a dual
certificate) beside what the server sent, each line ticked where they agree and
red where not: names, issuer, validity, key, SHA-256. A test that fails says
the same in the job's log (`✗ key: acme RSA 4096 | sent EC 384`, `= names:
...`), in the event, and in the mail it sends (a table *In acme / The server
sent*).

*What the server served* shows the subject, issuer, validity, names, SHA-256,
the TLS version and cipher, the chain length, whether it is trusted here,
where it connected and the HTTP answer.

## When they run

- **After the deployments** (`certs_checks_after_deploy`, on): the
  certificate's tests, once its deployments are done, tried three times over
  half a minute while the services restart. A failed test makes the job say so;
  the deployments themselves went as they say.
  Which deployments run a test is chosen when it is attached, as a deployment's
  options are (the certificate's window → Tests → **Attach a test** → *Options on this
  certificate*, or the gear of an attached one; 1.0.65): **The targets chosen** - one
  target, the default (a test is mostly of one server), or several - or **Every
  deployment**, as every test attached before 1.0.65 is - or **No deployment** (1.0.66):
  only the runs *by themselves* below (and *Run it now*) run it, alerting as every test.
  Deploying on rpki1 then tests rpki1, not rpki2.
- **By themselves** (`certs_checks_auto`, off; `certs_checks_every_min`, 360):
  every test, on the node that leads.
- **Asked**: the certificate's window, or the command line.
- **Run the tests…** (1.0.73): on the certificates' list - the button above it runs the tests
  of every certificate, the ▶ of a row the tests of that one. The popup lists the tests that
  will run with how each went last, then: **Only run them**, or **Run them and send a
  report**. The report is a mail with every result grouped by certificate (test, where, state,
  what it said, when) and a subject that says how many are fine, warned and failed. It goes to
  the addresses given, by default the report's (Settings → Alerts and reports). With SMS on it
  can also send one line - how many are fine, warned and failed, and which ones fail - to the
  numbers given. The report goes once the tests are done, as a step of the same job; a report
  that cannot go (no mail set up) is said there and in the events. `POST /api/checks/run
  {cert_id | all, report: {mail, to, sms, sms_to}}`.

A test that starts failing is an event and a notification - mail and SMS to the
addresses of Settings → Certificates (`certs_checks_alert`), in the words of
Settings → Message texts (*A test of a server failed*); one that works again is
said too (*A test of a server works again*). A test that keeps failing is said
once, not at every run.

## The tests there are

| Kind | Protocol | Port |
|---|---|---|
| `https` | HTTPS - with an HTTP request when asked | 443 |
| `tls` | TLS at once, any port | 443 |
| `smtp` / `smtps` | SMTP with STARTTLS (587 for submission) / at once | 25 / 465 |
| `imap` / `imaps` | IMAP with STARTTLS / at once | 143 / 993 |
| `pop3` / `pop3s` | POP3 with STLS / at once | 110 / 995 |
| `ftp` / `ftps` | FTP with AUTH TLS / at once | 21 / 990 |
| `ldap` / `ldaps` | LDAP StartTLS (extended operation) / at once | 389 / 636 |
| `rdp` | Remote Desktop: X.224 negotiation, then TLS | 3389 |
| `postgres` | PostgreSQL SSLRequest | 5432 |
| `mysql` | MySQL / MariaDB SSLRequest | 3306 |
| `mssql` | Microsoft SQL Server: PRELOGIN, TLS inside TDS | 1433 |
| `xmpp` | XMPP STARTTLS | 5222 |
| `mqtts`, `sips`, `dot` | MQTT, SIP, DNS over TLS | 8883, 5061, 853 |
| `eap` | EAP over RADIUS (802.1X, 1.0.215): the certificate a Wi-Fi (WPA-Enterprise) or wired 802.1X client gets in PEAP, EAP-TTLS or EAP-TLS - acme asks as a RADIUS client | 1812 (UDP) |
| `radsec` | RADIUS over TLS (RadSec, 1.0.214): the server's certificate read even when it asks for a client certificate and refuses the handshake without one | 2083 |
| `mikrotik-api-ssl` | MikroTik API (api-ssl, 1.0.258): the certificate the RouterOS API over TLS serves; made by itself with a MikroTik deployment listing api-ssl. Without a certificate bound api-ssl talks anonymously - the test says no certificate is served | 8729 |
| `ocsp` | an OCSP responder (the Online Responder of Windows): asked about the certificate tested, the answer's signing certificate compared | 80 |
| `scep` | a SCEP service (NDES of Windows): GetCACert, its RA certificate compared | 80 |
| `ssh_relay` | a connector: tests of the above, run from a Linux server over SSH | 22 |

### One deployment of several on a target (1.0.180)

A certificate deployed twice on one target - its IIS site and its RDP listener on one Windows
server, say - offers each deployment in a test's "After a deployment on…", the target's name
with what the deployment does beneath. A test ticked on one of them runs after that deployment
only, and failing fails that deployment only (stored as `target#deployment id`). A target with
one deployment is offered by its name, as before; a test tied to the whole target runs after
any deployment there. A deployment taken away is taken out of its tests.

### EAP over RADIUS - 802.1X (1.0.215)

The certificate of a RADIUS server's EAP is the one every Wi-Fi (WPA-Enterprise) and wired
802.1X client checks before it sends a password. It is not served on a TCP port of its own: it
travels inside RADIUS (UDP 1812), in the TLS of PEAP, EAP-TTLS or EAP-TLS. The `eap` test does
what a client's access point does: it sends Access-Requests (signed with Message-Authenticator)
with an outer identity, asks for the method chosen (a Nak when the server offers another first),
and runs the TLS handshake in EAP fragments until it has the server's certificate - TLS 1.2 or
1.3. No user and no password is needed: the certificate comes before any inner authentication,
and the test stops there (an Access-Reject after the certificate - EAP-TLS without a client
certificate - is fine and said). Every answer is checked to be signed with the shared secret.

It runs from acme itself (not through a connector: SSH carries TCP only) - acme must be a client
of the RADIUS server.

**What to set on the RADIUS server**

*FreeRADIUS 3* (`/etc/raddb` on RHEL, `/etc/freeradius/3.0` on Debian):

1. A client for acme in `clients.conf` - acme's address (each node of an acme cluster, or the
   network they are in) and a secret of its own, long and random:

   ```
   client acme-check {
       ipaddr    = 192.0.2.10        # acme (a second node: a second client, or 192.0.2.0/28)
       secret    = a-long-random-secret
       shortname = acme-check
       require_message_authenticator = yes
   }
   ```

2. Check the configuration and restart: `radiusd -C && systemctl restart radiusd`
   (Debian: `freeradius -C && systemctl restart freeradius`).
3. The firewall lets acme in on UDP 1812 (`firewall-cmd --permanent --add-rich-rule='rule
   family=ipv4 source address=192.0.2.10 port port=1812 protocol=udp accept' && firewall-cmd
   --reload`).
4. Nothing else: no user is made for it. The method asked for must be allowed -
   `default_eap_type` of `mods-enabled/eap` need not be it (the test asks for its own), but a
   method left out of `eap { }` cannot be tested. A test every few hours shows in `radius.log`
   as an unfinished conversation of the outer identity (`anonymous` - set the test's *Outer
   identity* to `acme-check` to tell it apart).

*Windows NPS*: a RADIUS client (NPS → RADIUS Clients and Servers → RADIUS Clients → New) with
acme's address and the shared secret; a network policy whose constraints allow the method (PEAP
or Smart Card / other certificate for EAP-TLS) for the conditions the test meets (no NAS-Port-Type
condition other than Wireless - IEEE 802.11, which the test sends).

**In acme.** Tests → add → *EAP over RADIUS (802.1X)*: the RADIUS server's address, port 1812,
the shared secret (kept sealed, as every secret), the method (PEAP, EAP-TTLS, EAP-TLS) and the
outer identity. A FreeRADIUS EAP card of an agent's discovery offers it with *Watch it* (the
secret is filled in by hand). After each renewal the test shows that clients are now handed the
new certificate - the one point where a Wi-Fi client with the old certificate pinned (Windows'
"Connect to these servers", a phone's profile) would stop trusting it: the new one must be
issued by an authority the clients trust and hold the name they check.

### RadSec (1.0.214)

A RadSec server (FreeRADIUS' `listen` with `proto = tcp` and a `tls` block, radsecproxy, a
RADIUS proxy of a roaming service) usually wants a client certificate, and refuses the handshake
without one. The test reads the certificate the server sent before that: with TLS 1.2 from the
handshake's Certificate message; with TLS 1.3 the server's certificate comes encrypted, so the
handshake has to get that far, which it does - the refusal comes after it. The result says when
the server refused, and that the certificate was read before that. EAP (802.1X: PEAP, EAP-TLS,
EAP-TTLS) is inside RADIUS and is not tested this way - its deployment checks the configuration
(`radiusd -C`).

### OCSP and SCEP (1.0.175)

These two speak HTTP, not TLS: what is "served" is a certificate the service uses, not the one
of its connection.

- **OCSP**: attach it to the certificate the responder signs with (the *OCSP Signing* one of an
  Online Responder). The test asks the responder about that certificate - an OCSP request
  (POST, `application/ocsp-request`) for its serial under its issuer, so the certificate needs
  its chain kept - and compares the signing certificate in the answer with the one acme keeps
  (the current version: ok; an old one: the responder still signs with it). The answer is
  judged too: signed by that certificate and it the CA's, *good*, not stale (its next update not
  passed). Otherwise the result is "answer": the right certificate, a wrong answer (revoked,
  unknown, a stale CRL, a bad signature). The responder refusing (`unauthorized`: no revocation
  configuration of that CA; `internalError`: its signing key cannot be read - "Keyset does not
  exist") is said in words. *Path*: `/ocsp` (Windows); *Over HTTPS* only as the way there.
- **SCEP**: `GET …?operation=GetCACert&message=CA` as a device asks (NDES: path
  `/certsrv/mscep/mscep.dll/pkiclient.exe`); among the CA and RA certificates it hands out, the
  one acme keeps is looked for (the Exchange Enrollment Agent or CEP Encryption certificate);
  GetCACaps is said beside it. Its *Test* lists what GetCACert gives.

Neither looks for the place's name among the certificate's names (a signing or RA certificate
holds none) unless *Name the certificate must hold* is set. Both go every way a test goes:
from acme, through a connector over SSH, or through the agent of a server with acme-agent - the
agent then makes the one HTTP request (GET or POST, a path, an OCSP request of 16 KiB at most;
the answer 2 MiB at most) to a place its policy allows a test of (`allow probe HOST:PORT`), and
acme judges the answer. An agent older than 1.0.175 cannot: it is said.

*Watch it* on a server's discovery picks the test of what was found: an Online Responder an
OCSP test (port 80, `/ocsp`), NDES a SCEP test, Dovecot IMAP over TLS (993), OpenLDAP LDAP with
StartTLS (389), LDAPS 636, SQL Server, RDP, WinRM 5986, Skype for Business SIP over TLS (5061),
the web consoles their own ports (Proxmox 8006, PBS 8007, Cockpit 9090, Webmin 10000, Grafana
3000, Tomcat 8443); the IIS Central Certificate Store none (nothing listens for its files).

## Settings of every test

| Setting | |
|---|---|
| *Connect to* | the name or IP connected to - one node behind a load balancer, say. Empty: the target's address |
| *Port* | |
| *Name asked for (SNI)* | sent in TLS, whatever address was connected to. Empty: the certificate's first name; `-`: none |
| *Name the certificate must hold* | looked for among the names served. Empty: the SNI |
| *The certificate expected* | the version deployed now (or its twin), the main one only, the twin only, any version |
| *Key asked for* | whichever the server picks, RSA, ECDSA, or both - a server with a dual certificate sends the one asked for. RSA or ECDSA is TLS 1.2 with ciphers of that key only (Python cannot ask for a key type in TLS 1.3), so the server must still speak TLS 1.2. Both: connected twice, once for each; it passes when each half is the right one (with *The certificate expected* as set), and the worse of the two is the result |
| *TLS at least / at most* | TLS 1.0 - 1.3 - at most 1.2 to see what an older client gets |
| *Ciphers* | OpenSSL's list (TLS 1.2 and older): RSA ones only to get the RSA one of a dual certificate |
| *ALPN* | `h2, http/1.1` |
| *Address family*, *From the address* | IPv4 / IPv6 only; the local address connected from |
| *Time limit*, *Fail when not trusted here* | |

HTTPS also: *Ask over HTTP too*, *Method* (HEAD, GET, OPTIONS), *Path*, *Host
header* (a virtual host other than the SNI), *More headers* (one `Name: value` a line; kept
sealed as a secret since 1.0.143 - an `Authorization` or a cookie may be there - and shown as
dots in What happens), *Status expected* (`200,301-302`), *The answer holds* (GET).

## Through an SSH server

A **connector** (*Connector over SSH*, `ssh_relay`) is a Linux server of yours (AlmaLinux,
RHEL, Rocky… - any with OpenSSH) that acme signs in to with its address, port, user and key or
password. It has the same key card as a Linux / Unix (SSH) target: *Make a key*, *Use my own*,
*Try reaching it*, *How to set it up on the server*.

**Since 1.0.76 each test chooses its connector itself**, as a target does: *More → Through a
connector*. The test is then connected from that server through `ssh -W host:port`. Nothing is
installed there and nothing is left behind (`AllowTcpForwarding` must not be `no`), and the
result is judged as any other. A connector that is not there or is switched off is said in
words; it never quietly goes direct.

**The tests' connectors and the targets' are separate** (Targets → Connector over SSH): they
may be different servers. The Tests and Targets tables each have a switch above them - *Tests |
Connectors*, *Targets | Connectors* - and a connector's row counts the tests (targets) that go
through it. *Add a test* shows the connector in a group of its own, first.

**The older way:** a connector with *Tests run from there* ticked (now under More),
attached to a certificate, runs those tests and gives the worst of them as the result, every one
shown under it. It still works. *Attach a test* offers only such a connector; one without
ticked tests is only a way through.

The same connector can carry the deployments too (1.0.74): a target that signs in over SSH,
with *More → Through a connector* set to it, is reached from that server. See
[targets.md](targets.md), *Through a connector*.

## Your own tests

A test is a module like a source or a target: see
[writing-a-module.md](writing-a-module.md#a-test-of-a-server). It appears on the
page Modules, can be overridden, have versions and be uploaded.
