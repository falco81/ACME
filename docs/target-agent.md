# Target agents (acme-agent)

A target of the kind **Server with acme-agent** (`agent`) takes its certificates from acme
**without acme holding any of its credentials** - no SSH key, no password, no sudo. A small
agent on the server does the work, and only what the server's own policy allows.

> acme proposes, the target decides.

* Whoever steals acme's database or a backup gets nothing of the server: there is no secret of
  it to get. The private keys acme sends are sealed to the agent's own key.
* Whoever controls a running acme can do on the server only what its policy allows - write
  certificate files into the folders it names, with the owners and modes it names, reload the
  units it names, run the tests and scripts it lists by their hash.
* The deployments work as they do on a [Linux / Unix server over SSH](targets.md#ssh---linux--unix-server): the same
  files and formats, the presets, before / test / script / reload / after, templates, the copies
  kept, the same certificate again changes nothing, the previous files back when the test or the
  reload fails.

Phases 1 and 2 brought the agent (Linux; the protocol, the policy, both modes, the join);
phases 3 and 4 the keys made on the server, tests and connections through the agent, What
happens for every step, signed self-update and the monitoring (all in 1.0.116, below).

## Threat model

| Who | What they have | What they get of a server with acme-agent |
|---|---|---|
| Somebody with acme's **database or a backup** (stolen, a replica, a dump) | the agent authority's and the command key's sealed keys, without the sealing key; the agents' public keys and certificates; jobs waiting for an active agent (their keys sealed to the agent) | nothing: no credential of the server is in acme. With the sealing key too (a whole machine stolen) they can sign jobs - which the agent's policy still bounds, as below |
| Somebody **controlling a running acme** (its root, a full administrator, a bug) | acme's command key and agent authority | what each server's policy allows, and nothing else: files in its allowed folders with its owners and modes, its allowed units' verbs, its tests and scripts by hash. They cannot change the policy, read files, run a shell, open another port, or reach another server through it - and, however broad the policy, never write the agent's own places, the places that give root, a file the policy runs, or an executable (below) |
| Somebody **controlling the target** | that server | that server's certificates (they had them anyway). Not acme: the agent's reports are untrusted input (sizes and shapes checked, shown as text), its certificate lets it in only as itself, and it can only ask for its own jobs |
| Somebody **on the network between** | the traffic | nothing: TLS 1.3 with certificates both ways, pinned; every job signed (Ed25519) with a nonce, its time and the agent's id - a replay or a job for another agent is refused; private keys sealed (X25519 + HKDF-SHA256 + AES-256-GCM) on top. The join, before anything is pinned, is proven both ways by the code's secret - acme's addresses an active agent is given too |
| The agent's **network side** taken over (a bug in TLS, in Python's HTTP) | the account `acme-agent`: no privileges, no capabilities, a read-only system, its own state folder | its TLS key (it can pose as the agent towards acme) - not root: the root side checks acme's signature on every job itself, and the policy |
| Somebody who **may write the policy's folder** or `agent.json` (a mistake of the server's) | - | nothing: a policy or `agent.json` that somebody but root may change (the file or its folder), or a link, is not believed - nothing is allowed, no job is taken |

### What holds whatever the policy says (1.0.116 review)

The policy is the server's word, but some places are never written nor taken away by a job, and
some things are never done, however broad an entry is:

* **the agent's own places**: `/etc/acme-agent` (the policy, `agent.json` - the command key root
  pinned and the `systemctl` it runs -, `ca.pem`), `/var/lib/acme-agent`,
  `/var/lib/acme-agent-root`, `/run/acme-agent`, the program's folder. `allow file /etc` does not
  let acme rewrite the policy;
* **places whose files give root**: sudoers (`/etc/sudoers`, `.d`), cron (`/etc/crontab`,
  `/etc/cron.*`, `/var/spool/cron`), systemd (`/etc/systemd`, `/usr/lib/systemd`, `/run/systemd`),
  `/etc/init.d`, `/etc/rc.d`, PAM and `/etc/security`, `ld.so` (`.preload`, `.conf`, `.conf.d`),
  the shells' profiles, `/etc/environment`, `passwd` / `shadow` / `group`, `/etc/ssh`, `/root`, any
  `.ssh` folder, polkit, udev, modprobe, sysctl, SELinux, audit, the package sources, logrotate,
  `/boot`, `/proc`, `/sys`, `/dev`, `/etc/tmpfiles.d`, `/etc/binfmt.d`, `/etc/sudo.conf`,
  `/etc/ld.so.cache`, D-Bus (`/etc/dbus-1`, `/usr/share/dbus-1`), `/usr/share/polkit-1`, Python's
  `/etc/python*` (Debian's `sitecustomize.py`), and the programs' folders (`/bin`, `/sbin`,
  `/lib*`, `/usr/bin`, `/usr/sbin`, `/usr/lib*`, `/usr/libexec`, `/usr/local/bin`,
  `/usr/local/sbin`, `/usr/local/lib`);
* **a file the policy runs**: a script it allows by path, and every absolute path in a test's
  command line (`allow test -- /bin/sh /opt/app/check.sh` - `check.sh` is never written, even
  when `/opt/app` is allowed);
* **no file is executable**, no setuid / setgid / sticky bit; the copy kept of a replaced file
  carries none either;
* every folder walked from `/` without following a link; a job's time a finite number within five
  minutes; an update's package 4 MiB and 256 entries at most, read in memory.

What the policy still decides - allow the **narrowest** folder that holds only certificates:

* a folder of **configuration** (`/etc/nginx`, `/etc/httpd`) lets acme write the configuration a
  service then reads as root (`load_module`, `include`): allow its `ssl` or `certs` sub-folder;
* a script allowed (by path or by hash) runs with the **arguments acme gives** it: write it to
  take them as untrusted (or to take none);
* `allow probe local` lets acme learn which ports of 127.0.0.1 / ::1 answer (each probe says how
  long it took and why it failed); `allow probe HOST:PORT` and `allow connect HOST:PORT` with a
  **name** go where DNS says that name is when they run - name an address where that matters;
* whoever holds a **join code** (an hour, once) can join their own agent as the target - it is in
  force only once a full administrator confirms its fingerprint, which they compare with the one
  the server printed; somebody who sees the code's id on the network can use up its five tries
  (a new code is made).

### What the agent's answers can do in acme

What an agent sends is untrusted (`clean_result`, `clean_policy`): known keys of known shapes, cut
to size, one line wherever it goes - Events, the SIEM, the log, the alerts (a host name or an answer
with a line break cannot make an event of its own); the steps of a deployment keep their lines
and are shown as text; `Infinity`, `NaN`, a malformed answer are refusals, not errors. An agent's
certificate is signed with acme's own subject (`CN=acme-agent:<id>`, no extension of its CSR),
only for the key pinned at the join; an agent asking for its renewal is heard once an hour. A
key made on the server is issued only for the names and the key type of the certificate (the
device's CSR checked as any device's). An active agent gets only its own jobs and can answer only
those; acme's addresses it pins are those of the code or those acme proved with the code's
secret.

## How it is built

```
  acme (every node)                                    the server
  ──────────────────────────────────────               ───────────────────────────────────────────
  targets/agent.py  ─┐                                  acme-agent.service     (user acme-agent)
  certs/agents.py    │  passive: acme → :8446 ───TLS──▶  network side: TLS 1.3, mTLS, the protocol
  (CA, command key,  │  active:  agent → :8444 ──TLS──▶     │ Unix socket (its uid checked)
   sealing, queue)   │     nginx (acme_agents.conf)         ▼
                     │     → web/agent.php → daemon     acme-agent-root.service (root, no network)
                     └── jobs in meta (either node)      checks signature, nonce, time, policy;
                                                         stage, install, test, reload, rollback
```

* **acme** (`acmelib/certs/agents.py`, `acmelib/certs/api_agents.py`,
  `acmelib/plugins/targets/agent.py`) keeps, in `meta` (so in every backup, on every node, put
  back by a restore as everything else):
  * **the agent authority** (`agents:ca`, ECDSA P-256, ten years, key sealed): it signs each
    agent's certificate (CN `acme-agent:<agent id>`, 30 days) and acme's own (`agents:ctl`, CN
    `acme-agents`, two years, made again 60 days before its end) - the client certificate of a
    passive call and the server certificate of the agents' port;
  * **the command key** (`agents:cmd`, Ed25519, sealed): every job is signed with it;
    1.0.138: the earlier ones an agent still pins (`agents:cmdkey:<fp>`) - *Watching an agent*;
  * **each target's agent** (`agents:t:<id>`): its mode, agent id, the fingerprints of its key and
    certificate, its X25519 public key, its version, when it was last heard from, the policy it
    last said; `agents:id:<agent>` says which target an agent id is;
  * **jobs for an active agent** (`agentq:<target>:<job>`) until it takes them, and their results
    (`agentr:<job>`) - in the database, so a job queued by one node is handed over by whichever
    node the agent reaches.
* **The agent** (`deploy/agent/acme_agent.py`, one file, the Python 3 standard library; the
  `cryptography` module is used when it is there; `openssl` for its key and requests) runs as two
  processes:
  * **the network side** (`acme-agent serve`, `acme-agent.service`): the account `acme-agent`,
    never root (it refuses), `NoNewPrivileges`, an empty `CapabilityBoundingSet`,
    `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`,
    `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `SystemCallFilter=@system-service`,
    `MemoryDenyWriteExecute`; it writes only `/var/lib/acme-agent`. It holds its TLS key (made on
    the server, never leaving it) and speaks TLS and the protocol;
  * **the root side** (`acme-agent root`, `acme-agent-root.service`): a Unix socket
    (`/run/acme-agent/root.sock`, root:acme-agent 0660, the peer's uid checked) and a closed set
    of operations. It never opens a network connection. It checks **every** job again - acme's
    signature with the command key pinned at the join, the agent's id, a nonce never seen (kept
    across restarts), the job's time (five minutes), at most 60 jobs a minute - and then every
    file, owner, mode, unit, command and script against the policy, read anew for each job.

Every operation, refusals too, goes to the journal (`journalctl -t acme-agent`) and to
`/var/lib/acme-agent-root/audit.log` - names, paths and hashes, never what a file holds.

## The policy

`/etc/acme-agent/policy`, root:root 0644. acme can never change it; a policy file that somebody
but root may write - the file or its folder -, or a link, is not read at all (nothing is allowed).
The default allows **nothing**. A line with a word its entry does not know (`mod=0600`) or one
said twice is not read (said by `acme-agent policy show`).
Change it with the command line (as root) or by hand, one entry a line:

| Entry | Command | What it allows |
|---|---|---|
| `allow file DIR owner=U:G mode=0640` | `acme-agent allow file DIR --owner U:G --mode 0640` | files in DIR and its sub-folders (made when missing), owned by U:G, at most that mode (never executable, no setuid, setgid or sticky bit ever; never the places above). DIR is kept as its real path. From 1.0.212 one folder may have an entry for each owner (Apache's certificate `apache:apache`, its key `root:root`): allowing the same folder and owner again replaces that entry only, `deny file DIR` takes every entry of the folder |
| `allow unit NAME reload,restart` | `acme-agent allow unit nginx reload,restart` | `systemctl VERB NAME` for those verbs (reload, restart, try-reload-or-restart, reload-or-restart, try-restart); after it, `systemctl is-active` is said |
| `allow test -- ARGV...` | `acme-agent allow test -- nginx -t` | that command line, exactly, as a test, a reload or a command before / after - never through a shell |
| `allow script PATH sha256=HEX` | `acme-agent allow script /usr/local/bin/x.sh` (pins its SHA-256 now) | that script; its hash is checked when it runs, and it runs from a copy root keeps (changed meanwhile: refused) |
| `allow script-hash HEX` | `acme-agent allow script-hash HEX` | a script written in acme (the deployment's "After the files"), by its SHA-256 |
| `allow from ADDR[/BITS]` | `acme-agent allow from 192.0.2.10` | passive: acme only from there (else from anywhere with acme's certificate); anybody else is turned away before the TLS handshake |
| `allow probe HOST:PORT` | `acme-agent allow probe www.example.cz:443` | a test of what HOST:PORT serves, connected from this server (the tests "through the agent") |
| `allow probe local` | `acme-agent allow probe local` | the same for anything on 127.0.0.1, ::1 or localhost (any port) |
| `allow connect HOST:PORT` | `acme-agent allow connect 10.0.5.21:22` | acme reaches HOST:PORT through this agent (a passive one): the agent as the connector of SSH targets |
| `allow self-update` | `acme-agent allow self-update` | acme may send a newer agent - only a package signed by a release key this agent was installed with, only a newer version |
| `allow discover [KIND,KIND]` | `acme-agent allow discover nginx,apache` | acme may list the services here that take certificates and the certificates there - read-only (1.0.125, *Discovery* below); no KIND: every kind |
| `limit files N` / `limit size BYTES` | `acme-agent limit files 30` (`deny limit files`: back to the default) | files in one deployment (20), bytes of one file (1 MiB) |
| `audit chain` | `acme-agent audit on` (`off` takes it away) | nothing more for acme: every operation is also written into the hash-chained audit log and its head told acme (1.0.138, *Watching an agent* below). Without the line the policy's hash is what it was |
| `allow issuer sha256=HEX` | `acme-agent allow issuer CA.pem` (or `sha256=HEX`) | nothing more for acme - it narrows: every certificate a deployment writes must chain to one of these CAs (1.0.140, *What the agent deploys* below); repeatable |
| `allow names NAME [NAME...]` | `acme-agent allow names *.example.com www.example.net` | narrows: every name of every end certificate deployed must be one of these (`*.example.com` takes one label more); repeatable |
| `require key local` | `acme-agent require key local` (`require key any` takes it away) | narrows: the key must be one this agent made (*Keys made by the agent*) - acme's key is refused |

`acme-agent deny ...` takes an entry away (the same words); `acme-agent policy show [--json]`
says what is allowed, and which lines could not be read.

The whole policy at once (1.0.118): `acme-agent policy check FILE|- [--json]` reads a policy file
as `apply` does and says, line by line, what it would not take (an error: exit 1) and what to
look at twice (a warning); `sudo acme-agent policy apply FILE|-` writes it in place of the one
there - see *Designing the policy* below.

**acme says what a deployment needs before it runs.** The agent reports its policy (and its
hash) with every answer; the deployment's form shows, for each file, command and script, whether
the policy allows it (green), does not (red - with the `acme-agent allow ...` line to copy), or is
not known yet (amber). A deployment the policy does not allow is refused whole by the agent,
before anything is written, with the same lines in the job.

### The commands of a deployment

The agent runs no shell. Each line of before / test / reload / after is read as what it asks for:

| The line | Run as | Allowed by |
|---|---|---|
| `systemctl reload nginx` (`restart`, `try-reload-or-restart`, ...) | that verb of `nginx.service` | `allow unit nginx reload` |
| `service nginx reload` | the same | the same |
| `nginx -t`, `postfix check`, `doveconf -n >/dev/null` | that argv exactly (`>/dev/null`, `2>/dev/null` dropped) | `allow test -- nginx -t` |
| `/usr/local/bin/x.sh ARGS` | that script with those arguments | `allow script /usr/local/bin/x.sh` |
| `A || B` | A, else B (each one of the above) | each its own |

Anything else (a pipe, `;`, `$`, a redirection into a file - the Kubernetes preset, say) is
refused before anything is sent: put it into a script and allow the script.

## Designing the policy (1.0.118)

**Design its policy…** - on the agent's card (beside *Join again… / Ask it now / Renew /
Forget*), on each tile of Settings → Target agents and on what a deployment needs of the
policy - opens the **policy builder**: the whole policy clicked together, checked live as the
agent checks it, and copied to the server. acme never sends a policy: root writes it there.

* **It starts from** the agent's policy as it last said it (or, when one is kept, from the saved
  design - with a choice of the server's policy, or nothing).
* **Templates**, one click each, a coherent set: the folder with its owner, group and mode as
  the deployment presets write it (`plugins/targets/ssh.py` PRESETS - the same paths), the units
  with their verbs and the tests of *After the files → From a template* (`deployfiles.js`), a
  test of what it serves (`allow probe local`): nginx, Apache httpd (RHEL) and apache2 (Debian),
  lighttpd, Caddy, HAProxy, Traefik, Squid, Postfix, Dovecot, Exim, Zimbra (its script, pinned on
  the server), OpenLDAP, PostgreSQL, MySQL, MariaDB, Grafana, Cockpit, Webmin, Proxmox VE and
  Backup Server, GitLab, Mosquitto, Tomcat, vsftpd, Pure-FTPd, ProFTPD, a Docker container, any systemd
  service, a folder for certificates (`acmelib/certs/agent_policy.py`).
* **What the deployments need**: each deployment to the target, item by item (its files with
  their modes and owners, units, commands, scripts, the hash of a script written in acme, the
  tests through the agent) - in the policy (green), missing (*Add*), never allowed (red, with
  why: a protected place); *Add all that the deployments need*.
* **Sections**: folders (path, `owner:group`, the mode as an rwx grid), units (verb chips),
  tests and commands (a command line shown as its words - no shell; `sh -c`, `bash -c`,
  `python3 -c` said), scripts (path and SHA-256; left empty, the hash is pinned on the server by
  `sudo acme-agent allow script PATH`), script hashes (the deployments' own offered), allow from
  (acme's nodes' addresses offered), tests from here, connections for acme (off unless switched
  on, with a warning), updates from acme, limits.
* **Checked as the agent checks** (the agent's own lists - `policy_facts()` - handed by acme):
  a line it would not read and a folder no job ever writes (its own places, the places that give
  root, `.ssh`) are red and left out of the file; a folder above those places, a folder of a
  service's configuration (`/etc/NAME`), x bits in a mode, a file the policy runs inside an
  allowed folder, a shell given a command, a connection are amber - in the agent's words.
* **The output**, live: the policy file in the agent's own format (its head, then the lines as
  `acme-agent policy show` writes them), the same as `sudo acme-agent allow ...` lines (each adds
  to what is there), **one block to paste** into a root shell, and what changes against the
  server's policy (+ / -). Copy, Download policy file; **with sudo** (Linux, on by default, kept
  in the browser) - off, the lines and the block are as typed in a root shell, without `sudo`.
  Shown in a terminal window (1.0.148): its title says what it is (the policy file's path, bash
  with sudo or as root, PowerShell), numbered lines coloured as the shell reads them, wrapped
  between words under themselves - no scrollbar across; *As allow lines* copies each command on
  its own (the button at the line's end).

```
sudo acme-agent policy apply - <<'EOF'
# /etc/acme-agent/policy - ...
allow file /etc/nginx/ssl owner=root:root mode=0644
allow unit nginx.service reload
allow test -- nginx -t
allow probe local
EOF
```

`acme-agent policy apply` (as root only) checks the text first - any line the agent would not
read, a folder no job may write, a folder that is a link on the way (write its real path), a
script that is not there with the SHA-256 its line says: nothing is written, exit 1 - so it never
lets through what `acme-agent allow` would refuse. Then it writes `/etc/acme-agent/policy`
root:root 0644 atomically (a file beside it, renamed over), keeps the one before as
`policy.YYYYMMDD-HHMMSS` (root 0600, the last ten), says what changed (a diff) and writes it to
the audit log. The root side reads the policy anew for each job; *Ask it now* on the card shows
it, and the builder opened again starts from it.

**The design kept in acme**: *Save as this agent's design* (a full administrator; a title and a
note) keeps the builder's state and the policy text with the target (`meta`
`agents:design:<target id>` - in every backup, on both nodes; the last ten versions, who and
when; its text read as the agent reads a policy, its state only of the builder's shapes). It is
documentation only: acme never sends it. The card shows it - *the server's policy matches the
saved design* (green), *differs* (amber, with the lines only in the design and only on the
server), *not asked yet* - with *Open in the builder*, *Copy policy*, *Download*, *Delete
design…* and its earlier versions (each opened in the builder). A read-only administrator sees
it and opens the builder, but does not save. Saving and deleting are Events
(`action=agent_design_saved | agent_design_deleted`). Forgetting the agent keeps the design;
deleting the target takes it away. `acme --target-agent NAME design show | text | forget`;
`GET /api/agents/builder?id=`, `GET /api/agents/design?id=`, `POST /api/agents/design`,
`POST /api/agents/design/forget`.

**The policy shown is the one there** (1.0.118): the agent sends its policy's hash with every
poll (active) and every answer (passive); when it is another than the one acme holds, acme asks
for the policy at once. Passive agents are asked every five minutes by the node that leads; the
card asks again by itself when the policy it has is older than a minute, and *Ask it now* asks
an active agent too (a job its next poll takes).

## Modes and ports

Chosen per target (`mode`). The protocol is the same; only who opens the connection differs.

| | passive (default) | active |
|---|---|---|
| who connects | acme → the agent | the agent → acme |
| open on the server | TCP 8446 (to acme only: your firewall, and `allow from`; 64 connections at once at most) | nothing |
| open on acme | nothing (it connects out) | TCP 8444 on every node (Settings → Target agents) |
| TLS | TLS 1.3; the agent shows its certificate of the agent authority (acme checks its fingerprint is the one it pinned); acme shows its own (CN `acme-agents`), the agent lets in only certificates of the authority it pinned with that name | TLS 1.3; nginx asks for a client certificate of the agent authority alone (`ssl_verify_client optional` - the join comes without one - and the poll is refused by nginx without one that passed); acme checks the fingerprint and the agent id against what it pinned on every request; the agent checks acme's certificate is of its authority with CN `acme-agents` |
| jobs | posted to the agent, answered at once | queued in the database; the agent long-polls (20 s held at most, three polls held at once a node, the rest told to come back in 8 s) and posts the results with its next poll |

**Active mode is off by default** (Settings → Target agents → *Agents may connect to acme*).
While it is off nothing of it exists: no port, no server of nginx, no rule in acme's firewall,
`request.json` to the root helper as before - an installation that never uses it is byte for
byte as before. Switched on, every node's root helper writes `acme_agents.conf` (a server on the
port with TLS 1.3, the agent authority as its only client CA, acme's certificate of it,
`/agent/v1/join`, `/agent/v1/join/status`, `/agent/v1/enroll` and `/agent/v1/poll` only, relayed by `web/agent.php`
to the daemon's `/api/agent-wire/*`, which the pages' relay does not reach), SELinux is told the
port is nginx's, and acme's firewall lets the port in on every node (a card of its own under
"What acme lets in by itself"). Switched off again, all of it is taken away. An active target
cannot be saved while it is off.

**High availability**: an active agent is given every address in *Addresses the agents connect
to* (by default the VIP address, then each node's) and tries the next one when one does not
answer, backing off up to a minute. Its jobs are in the database, so either node hands them over;
the authority and the keys are the same on both.

## Enrollment (the join)

1. Make the target (Targets → Add → Server with acme-agent: its address for a passive one), open
   its card → **Join the agent…**. The wizard shows the package to install and makes a **one-time
   join code** (an hour, once): `ACAG1.` and base64 of the target, the mode, acme's addresses (active)
   or the port (passive), the code's id and secret, **the fingerprint of the agent authority** and
   **of the command key**.
2. On the server, as root: `acme-agent join CODE` (or `./install.sh --join CODE`). The agent makes
   its own TLS key (ECDSA P-256, never leaving the server) and an X25519 key for secrets, and
   prints the fingerprint of its TLS key (SHA-256 of its public key, in sixteen groups of four).
   Root keeps the two fingerprints of the code: it pins acme's authority and command key itself,
   only if they are the ones the code names.
3. The join: the agent (active) or acme (passive, it reaches the agent at its address) sends the
   request: the CSR, the X25519 public key, an HMAC of the code's secret over them; acme answers
   with the authority, the command key and the agent's id, with an HMAC of its own - each end
   proves it has the code, and nobody in between can put another key in. Passive: acme also
   checks the TLS key the agent answers with is the one in the CSR. The code is used up.
4. acme shows the same fingerprint on the target's card. **A full administrator confirms it**
   only when it is the same as the one on the server. Only then does acme sign the agent's
   certificate (30 days) and hand it over (active: at the agent's next question; passive: acme
   posts it to the agent).

A code run out, used, or tried five times with a wrong proof is refused; a fingerprint that is
not the agent's is refused (and said in Events). **Join again** replaces the agent: the new
agent id and key are in force once confirmed, the old certificate no longer let in.
**Forget** (the card, or `acme --target-agent NAME forget`) refuses the agent at once;
`acme-agent forget` on the server takes its side away (its keys, certificate and pins; the policy
stays). A target switched off or deleted is refused on the next request.

**Its certificate** is renewed over the channel 10 days before its end (by the node that leads,
or at once on the card): the agent makes a CSR of its own key, acme signs it, the agent puts it in
use; the one before is let in a while yet.

## Enrolling many servers (company enrollment code)

One code for many servers (1.0.120): each server that joins with it becomes **a target of its
own**, waiting for an administrator to confirm its fingerprint - one by one, or many at once.
For a company rollout: the MSI by Group Policy, Intune or SCCM, `install.sh --join` by Ansible.

1. **Settings → Target agents → Enrollment codes → Make an enrollment code…** (a full
   administrator; the agents' port - *Agents may connect to acme* - must be on: an enrolling
   agent always asks acme there): its title, the servers' mode (passive: their port; active),
   valid for 1-365 days, at most N servers, and **Confirm automatically** - off by default; on, a
   red warning says it: anybody holding the code joins a server without anyone comparing its
   fingerprint. The code is shown **once**: `ACAE1.` and base64url of `{v, e (its id), s (its
   secret), ca, ck (the fingerprints the agent pins), a (acme's agents' addresses), m, p, u
   (until), n (the title)}`. Its secret is kept sealed in acme (`agents:enroll:<id>`).
2. On each server the same command as for a join code: `sudo acme-agent join CODE`, `sudo
   ./install.sh --join CODE`; on Windows the MSI's Join step (by hand), `msiexec /i
   acme-agent-X.Y.Z-windows-x64.msi /qn JOINCODE=CODE` (silently), or `acme-agent join CODE` in an
   elevated prompt. The agent makes its keys and prints its fingerprint as for any join.
3. The agent POSTs `/agent/v1/enroll` on the agents' port: `{e, nonce, csr, enc_pub, host, fqdn,
   os, platform (windows | linux), version, code, port, proof}` with `proof = HMAC(s, "enroll",
   e, sha256(csr), enc_pub, nonce, fqdn)`. acme makes the target - kind `agent` (Linux) or
   `agent_windows` (Windows), named after the host name (made unique: `web1`, `web1-2`...), its
   address the FQDN (else the address it came from), the code's mode and port - and a **join code
   of the target's own** `i` whose secret is `HMAC(s, "target", e, i)` (never sent). It takes the
   join as `/agent/v1/join` does and answers as it does, plus `{i, target}`. The agent derives the
   same secret, checks acme's proof with it, and goes on exactly as an active join of `i`
   (`/agent/v1/join/status`) - acme's answers proved by the code's secret, its authority and
   command key pinned only when they are the ones the code names.
4. The target waits in **Settings → Target agents → Waiting for confirmation** (also on its card):
   the target, host, address, system (a Windows / Linux badge), its fingerprint in groups, the
   enrollment code it came with (or the target's own join code), when. **Confirm…** one, or tick
   several → **Confirm selected…**, or **Confirm all of this code…** - each asked first, listing
   every fingerprint; each is confirmed by the fingerprint it asks with (`POST
   /api/agents/confirm-many`).
5. Confirmed, the agent takes its certificate at its next question and takes the code's mode:
   active, it polls; **passive, it then listens** on the code's port and acme marks it joined at
   its first answer (acme asks it at once, then as every passive agent).

The same server asking again (its answer lost: the same FQDN and the same key) gets its target,
not a second one, and is not counted twice. Refused: a code revoked, run out or used by as many
servers as it allows, a request that does not prove the code (said in Events, once a minute at
most), anything while the agents' port is off. **Revoke…** stops new servers joining with it; the
servers that joined stay, those waiting still wait. A code that ended is listed for 30 days.
Events: a code made (with "CONFIRMED AUTOMATICALLY" when so), revoked, a server enrolled (target,
host, address, platform, key), refused, each confirmation (automatic ones say so).

* Command line: `acme --target-agent enroll new [--title T] [--mode passive|active] [--port N]
  [--days N] [--most N] [--auto-confirm] [--owner TEAM]` (prints the code; `--json`; `--owner`:
  a team's code), `acme --target-agent enroll
  list [--json]`, `acme --target-agent enroll revoke ID`, `acme --target-agent waiting [--json]`
  (each with the line that confirms it: `acme --target-agent NAME confirm FP`). The console:
  Certificates → *Target agents: enrollment codes, agents waiting for confirmation*.
* API: `GET /api/agents/enroll` (the codes and the agents waiting), `POST /api/agents/enroll
  {title, mode, port, days, most, auto, team}` (`team`: a team's code, docs/teams.md), `POST /api/agents/enroll/revoke {id}`, `GET
  /api/agents/waiting`, `POST /api/agents/confirm-many {items: [{id, fp}]}` (changes: a full
  administrator); `GET /api/agents` carries `enroll` and `waiting` too. nginx's server of the
  agents' port and `web/agent.php` relay `/agent/v1/enroll` (no client certificate - the code
  proves it) to `/api/agent-wire/enroll`.

## The protocol

A job (from acme, JSON, canonical):

```
{"v":1, "agent":"ag-…", "job":"<24 hex>", "ts":<unix>, "nonce":"<32 hex>", "op":"…", "args":{…}}
sig = Ed25519(command key, "acme-agent/1 job\n" + the JSON as sent)
sent as {"job": "<the JSON>", "sig": "<base64>"}
```

Operations: `hello` / `policy` (version, the policy and its hash, the host), `fingerprints`
(SHA-256 of files in allowed folders), `check` (a deployment against the policy - the test,
nothing written), `deploy`, `csr` and `cert` (the agent's certificate renewed - the network
side's, checked by root first), `keygen` (a key made by root for a deployment, its CSR answered),
`probe` and `connect` (checked by root against `allow probe` / `allow connect`, done by the
network side - root never opens a network connection), `update` (root: signed, newer, allowed);
1.0.138: `audit` (the entries of the audit chain from an entry on - only with `audit chain`),
`cmdkey` (acme's new command key, signed by the one pinned, proven by itself), `enckey` (the
agent's key for secrets made anew) - *Watching an agent* below. An agent before 1.0.138 refuses
the three ("not an operation of this agent") and acme says it is too old for them.

`deploy` carries the files (each with its path, mode, owner; a file holding a key **sealed**:
X25519 + HKDF-SHA256 + AES-256-GCM to the agent's key, as acme push's section 7, its aad binding
the agent's id and the file's path), the stale files acme wrote before, the commands as operations,
the script (inline with its interpreter, or a path), the `ACME_*` variables (`ACME_PASSWORD`
sealed), the copies (dated / daily / bak / folder / none, how many kept), whether to leave the
same file alone, whether the last one did not finish. The root side: checks it all against the
policy (refused whole otherwise, with what is missing); compares each file with the one there
(the same bytes, owner and mode: left alone; all the same and nothing pending: nothing run); runs
"before"; writes each file under a random name in its folder (`O_EXCL|O_NOFOLLOW`, 0600, owner and
mode set, synced) and renames it over, a copy of the old one kept as asked; takes the stale ones
away; runs the test, the script, the reload - any failing puts every file back (and runs the
reload again); runs "after" (a warning only); prunes the dated copies. Every folder is opened
from `/` without following a link, so a link anywhere on the way, or where the file goes, is
refused. The answer says each step and the SHA-256 of each file - acme checks they are what it
sent.

What the agent sends is untrusted in acme: at most 4 MiB, only the keys and shapes acme knows
(`clean_result`, `clean_policy`), every word of it shown as text.

## Install

The package is on Settings → Target agents (and with every release in `release/`):
`acme-agent-X.Y.Z.tar.gz`, signed by acme's release key (MANIFEST and MANIFEST.sig inside, as
acme's own package; one made from a source tree is said to be unsigned). The pane shows its
SHA-256 and the lines:

```
sha256sum acme-agent-X.Y.Z.tar.gz
tar xzf acme-agent-X.Y.Z.tar.gz
cd acme-agent-X.Y.Z && sudo ./install.sh          # checks the signature, allows nothing
sudo acme-agent join CODE
```

Red Hat Enterprise Linux 8-10 and its rebuilds, Debian 11+, Ubuntu 20.04+; Python 3.7 or later
(RHEL 8: `dnf install python39` - install.sh picks it), systemd, openssl. `install.sh --uninstall`
takes it away (the policy stays - its keys and the record of having joined go, so it joins
again; `--purge` takes the policy and the account too).

The signature is checked with `openssl pkeyutl -rawin`. OpenSSL 1.1.1 (RHEL 8, Ubuntu 20.04) has
no `-rawin`, so up to 1.0.200 install.sh refused every signed package there ("the package's
signature is not acme's release key"). Since 1.0.201 it then checks it with the agent's own
Ed25519 code (RFC 8032, the same that checks an update sent by acme): nothing else to install.

| Where | What |
|---|---|
| `/usr/local/lib/acme-agent/acme_agent.py`, `/usr/local/sbin/acme-agent` | the program |
| `/etc/acme-agent/policy` | the policy (root:root 0644) |
| `/etc/acme-agent/agent.json`, `ca.pem` | what root pinned at the join: the agent id, the mode, acme's addresses, the authority, the command key |
| `/var/lib/acme-agent/` (acme-agent 0700) | the TLS key and certificate |
| `/var/lib/acme-agent-root/` (root 0700) | the X25519 key, the nonces seen, the audit log, the scripts' copies while they run |
| `/run/acme-agent/root.sock` | the two sides' socket |

### Downloaded straight on the server (1.0.200)

Under every package (Settings → Target agents, Linux and Windows, and a target's *Join the
agent…* dialog) the card **Download it straight on the server** has two buttons. Each puts one
line on the clipboard to paste on the server: curl on Linux, PowerShell on Windows. The line
downloads the file and checks its SHA-256 before it says it is fine (on Windows a file that does
not match is removed).

- **Copy from acme** - a link of acme's own, `https://ACME/agent-dl/acme-agent-X.Y.Z.tar.gz?t=…`,
  signed by acme (a key kept in the database, the same on both nodes) and good for an hour, for
  that one file of this version. It needs no sign-in; nginx sends `/agent-dl/` to
  `agent-dl.php` and logs none of it (the link is in the request line). The server must reach
  acme's address and trust its certificate.
- **Copy from GitHub** - the release's file in the folder Settings → Upgrades takes its upgrades
  from (`raw.githubusercontent.com`). Only for a release's signed package; acme says so when its
  upgrades do not come from GitHub or the package was made from the source tree.

An existing nginx configuration gets the `/agent-dl/` place on the upgrade (install.sh adds it).

## Install in Home Assistant (1.0.222)

Home Assistant OS has its own app **acme agent** - installed from Home Assistant's pages, joined
in its panel, the same agent otherwise: [agent-homeassistant.md](agent-homeassistant.md).

## Install on a Synology NAS (1.0.281)

DSM 7 has its own package **acme agent** (`acme-agent-X.Y.Z-synology.spk`) - installed in
Package Center, joined and given its policy in its window in DSM, the same agent otherwise:
[agent-synology.md](agent-synology.md).

## Install on Windows (1.0.120)

Every release carries `acme-agent-X.Y.Z-windows-x64.msi` (in `release/` and inside acme's own
package as `deploy/agent/`), so Settings → Target agents offers it beside the Linux package with
its SHA-256 and product code. A source tree has none - the pages say it comes with a release.
Windows Server 2016 / Windows 10 and later, x64. It holds everything it needs: the agent, its
own Python (CPython 3.13 from NuGet, trimmed to what the agent imports, isolated by
`python313._pth` and `-I`) and its own OpenSSL (conda-forge), so nothing has to be installed
first. About 14 MB to download, about 36 MB installed.

**By hand** - compare the SHA-256 (`Get-FileHash .\acme-agent-X.Y.Z-windows-x64.msi`), then
double-click it: *Welcome* → *Join* (paste a code, or leave it empty) → *Ready* → *Install* →
*Finish*, which says what next (`acme-agent status`, `acme-agent policy show`). The code is either
a target's **join code** (`ACAG1.…`, made on the target's card - an hour, once) or a company
**enrollment code** (`ACAE1.…`, Settings → Target agents → Enrollment codes: one code for many
servers, each appears in acme as its own target waiting for an administrator's confirmation).
Left empty: `acme-agent join CODE` later in an elevated prompt ("Run as administrator" is the
analogue of sudo). The service finishes the join in the background - no network is needed while
installing; `acme-agent status` says how it goes.

**Silently** (a company):

```
msiexec /i acme-agent-X.Y.Z-windows-x64.msi /qn JOINCODE=ACAE1.…
msiexec /i acme-agent-X.Y.Z-windows-x64.msi /qn /l*v C:\Windows\Temp\acme-agent.log
```

* **Group Policy** software installation (Computer Configuration → Policies → Software Settings →
  Software installation, *Assigned*, from a share every computer reads): a GPO passes no
  properties - install without `JOINCODE` and join with a startup script, or give it a transform
  (`.mst`) that sets `JOINCODE`.
* **Intune** (Win32 app): install `msiexec /i acme-agent-X.Y.Z-windows-x64.msi /qn
  JOINCODE=ACAE1.…`, uninstall `msiexec /x {ProductCode} /qn`, detection by the MSI product code,
  install behaviour *System*.
* **Configuration Manager** (SCCM / MECM): an application with a Windows Installer deployment
  type, the same line, run as System.

The enrollment code is a secret while it is valid: the MSI keeps `JOINCODE` out of its logs
(`MsiHiddenProperties`, and the custom action that joins hides its command line - HideTarget,
1.0.124), it is a secure property (it reaches the elevated part of the install),
and an administrator still confirms each server in acme unless the code was made to confirm by
itself.

**Upgrade**: a newer MSI replaces an older one in place (one UpgradeCode for every version: the
older is removed first, its services stopped with `windows-uninstall --upgrade`; the policy and
the identity in `C:\ProgramData\acme-agent` stay). An older MSI is refused over a newer one.
`allow self-update` updates the agent's own files from acme as on Linux.

**Uninstall**: Settings → Apps → Installed apps → acme-agent, or `msiexec /x {ProductCode} /qn`
- the policy and identity stay (`install.sh --uninstall` on Linux keeps the policy only); `msiexec /x {ProductCode} /qn
PURGE=1`, or the box on the wizard's *Remove* page, takes them too. Each version has its own
product code (made from the version: acme shows it with the package; `index.json` lists it).

What the MSI does: it copies the program into `C:\Program Files\acme-agent` and then runs, as
LocalSystem, the installed `runtime\python.exe -I -B acme_agent.py windows-install [--join CODE]`
(the ProgramData folders and their ACLs, both services, the program folder on the system PATH,
the event log source; a failure rolls the install back) - and at uninstall `windows-uninstall
[--purge]` before its files are removed (never failing an uninstall). A silent install
(`/qn`) shows no wizard by design.

| Where | What |
|---|---|
| `C:\Program Files\acme-agent\` | `acme_agent.py`, `acme_agent_win.py`, `acme_agent_wincert.py`, `acme_agent_winroles.py`, `acme-agent.cmd` (the CLI, on PATH), `README.txt`, `release`, `release-keys\*.pub`, `MANIFEST` + `MANIFEST.sig` (every installed file, signed by the release key) |
| `C:\Program Files\acme-agent\runtime\` | `python.exe`, `python313.dll`, `python313._pth`, `Lib\` (the standard library the agent imports, with its `.pyc`), `DLLs\` (`_ssl`, `_hashlib`, `_ctypes`, `_socket`, `select`, ... and their DLLs) |
| `C:\Program Files\acme-agent\openssl\` | `openssl.exe`, `libcrypto-3-x64.dll`, `libssl-3-x64.dll`, `vcruntime140.dll`, `openssl.cnf` |
| `C:\ProgramData\acme-agent\etc\` | `policy`, `agent.json`, `ca.pem` (SYSTEM, Administrators; Users read) |
| `C:\ProgramData\acme-agent\root\`, `net\` | the root side's and the network side's state |

The MSI is built by `tools/agent_windows.py` (used by `tools/release.py`): the pinned CPython
NuGet package and OpenSSL conda package (URL + SHA-256, cached in `~/.cache/acme-agent-windows`),
the standard library trimmed by `modulefinder` over the agent's files, wixl (msitools) for the
files, components and custom actions, and the wizard's Windows Installer tables imported with
`msibuild` (wixl has no `<UI>`) and checked for their references before the MSI is kept. It is not
Authenticode-signed: its integrity is the SHA-256 acme shows and the signed MANIFEST inside.

### Build the Windows agent yourself

Everything that goes into the MSI is in this repository: the agent's sources
(`deploy/agent/acme_agent.py`, `acme_agent_win.py`, `acme_agent_wincert.py`,
`acme_agent_winroles.py`), the CLI and the readme of the installed folder (`deploy/agent/windows/`),
and the build script `tools/agent_windows.py`. `acme_agent_winroles.py` is generated from
`acmelib/plugins/targets/_win_roles.py` by `tools/gen_agent_winroles.py` - after a change there run
it again (a test fails while the two differ). The only things downloaded are CPython and OpenSSL for
Windows, at pinned versions checked by SHA-256.

The build runs on **Linux** (Debian/Ubuntu shown; Fedora/EL: `dnf install msitools zstd`). Windows
itself is not needed.

1. The tools - Python 3, msitools (`wixl`, `msibuild`, `msiinfo`), zstd, openssl:

   ```bash
   sudo apt-get install -y python3 msitools zstd openssl git
   ```

2. The sources:

   ```bash
   git clone https://github.com/falco81/ACME.git && cd ACME
   ```

   For exactly a released version, check out its release commit (`git log --grep "Release 1.0.120"`).

3. Are the tools there, and the two downloads?

   ```bash
   python3 tools/agent_windows.py check
   ```

4. Download CPython (NuGet `python`) and OpenSSL (conda-forge `openssl`) into the cache
   (`~/.cache/acme-agent-windows`, or `$ACME_AGENT_WINDOWS_CACHE`). Each is checked against the
   SHA-256 pinned in the script; a different file is refused. With no network on the build machine,
   copy the two files named by `check` into the cache by hand.

   ```bash
   python3 tools/agent_windows.py fetch
   ```

5. Build the MSI (a few seconds); the version is `acmelib/__init__.py`'s unless given:

   ```bash
   python3 tools/agent_windows.py msi --out dist --version 1.0.120
   ```

   It prints the file, its size, SHA-256, the number of files and the product code:
   `dist/acme-agent-1.0.120-windows-x64.msi`. Same sources, same version - the same product code,
   so it upgrades and is upgraded like the released one.

Optional:

* `--key FILE` signs the `MANIFEST` inside with a release key (Ed25519, as `tools/release.py`
  does). Without it the MSI holds an unsigned `MANIFEST` and says *not signed*; it installs and works
  the same - the key only proves the files came from the holder of that key. An agent updated by
  acme later gets acme's signed package as usual.
* `python3 tools/agent_windows.py runtime DIR` - only the trimmed runtime (`runtime\` and
  `openssl\`) into a folder, to look at what goes in.
* `--agent-dir DIR` - the agent's files from another folder than `deploy/agent`.
* Authenticode (so that SmartScreen does not warn): sign the finished MSI with your own code-signing
  certificate, e.g. `osslsigncode sign -pkcs12 cert.pfx -pass ... -t http://timestamp.digicert.com
  -in acme-agent.msi -out acme-agent-signed.msi`, or `signtool sign /fd SHA256 /tr ... /td SHA256` on
  Windows. Nothing inside the MSI changes.

Check it before handing it out: `python3 test/test_agent_windows_package.py` builds the MSI and
checks its tables, its wizard, its files and the MANIFEST. Installing is then as above: double-click
(Next, Next) or `msiexec /i acme-agent-1.0.120-windows-x64.msi /qn JOINCODE=ACAE1.…`.

## In acme

* **Settings → Target agents**: active mode and its port, what the agents are given; the agents
  waiting for confirmation (one by one or many at once) and the enrollment codes (1.0.120); the agents
  of every target with their state (answers · N s ago / not heard from / refused / joining), mode,
  version, when heard from, their certificate's end (amber under 14 days), their policy in short;
  the package with its SHA-256 and the install lines; the agent authority's fingerprint.
* **The target's card**: the same of its agent, its policy in full, Join the agent… / Join again…
  (the three-step wizard), Ask it now, Renew its certificate, Forget….
* **Events** for every code made, join asked, confirmation, refusal, renewal, policy changed on
  the server, agent not heard from and heard from again; **alerts** for an agent not heard from
  for ten minutes and its certificate ending within seven days.
* **Command line**: `acme --target-agent NAME show | system [--json] | code | confirm FP | look |
  policy | renew | update | forget | design show|text|forget | adcs-templates [HOST\CA] [--json] |
  discover [cached] [--kind K,K] [--json]`,
  `acme --target-agent all update`, `acme
  --target-agent enroll new|list|revoke ID`, `acme --target-agent waiting` - `show` says what the
  card says; the console (`acme`): Targets → the target → *Its acme-agent*, Certificates →
  *Target agents*.
* **API**: `GET /api/agents`, `GET /api/agents/one?id=`, `POST /api/agents/{code,look,confirm,
  renew,update,forget}`, `GET|POST /api/agents/enroll`, `POST /api/agents/enroll/revoke`, `GET
  /api/agents/waiting`, `POST /api/agents/confirm-many`, `GET /api/agents/package` (`package.windows`: the Windows MSI's name,
  version, SHA-256, size, product code - or null and `windows_why`), `GET /api/agents/package
  ?platform=windows` (the MSI itself). Each agent's row (`GET /api/agents` `rows[]`, `GET
  /api/agents/one`) carries `system` (1.0.120: what the agent tells about its server, below).
* To an account kept to its teams (Owners and teams, its settings off) these routes - the list, the
  card, the policy builder, a discovery, the deploy guard - name only the certificates of its
  teams deployed to the server; the others are "another owner's certificate", and the builder's
  *Allowed names* holds only the names of its own (1.0.141, as the Targets list and the portal).
  So do *Look at the agent* (`POST /api/agents/look`) and what the services serve (the card's
  *Watching this agent*, `GET /api/agents/guard`, and each agent's summary): of another team's
  certificate only its state, never its names or subject (1.0.143).

## What the agent tells about its server (1.0.120)

Every agent tells acme basic facts of its machine - nothing of it is a secret: no file's content,
no account, no key, no MAC address, no process list. The root side collects them (it never shells
out per fact where a file or a registry value says it), keeps them a minute, and bounds them: each
text one line of at most 200 characters, the lists cut (16 addresses, 8 disks, 40 services), the
whole at most 12 kB; a fact that fails or takes longer than 3 s (all of them at most 6 s) is left
out - never the hello. They go whole with every hello (`system: {...}`), and with every active
poll only their hash (`system_hash`, as the policy's: acme asks the hello again when it changed,
at most every two minutes) and the agent's clock (`clock`). An acme before 1.0.120 ignores both;
an agent before it says none - its card says *the agent is too old to tell (update it)*.

| Fact | Linux (from) | Windows (from) |
|---|---|---|
| `os`, `os_id`, `os_version`, `os_like` | `/etc/os-release` | `ProductName`, `DisplayVersion` (HKLM\...\Windows NT\CurrentVersion; Windows 11 by its build) |
| `edition`, `build`, `install` | - | `EditionID`, `CurrentBuild`.`UBR`, `InstallationType` |
| `kernel`, `arch`, `machine` | `/proc/sys/kernel/osrelease`, `uname`, `/sys/class/dmi/id` | the build, `PROCESSOR_ARCHITECTURE`, HKLM\HARDWARE\...\BIOS |
| `hostname`, `fqdn`, `domain` | `/proc/sys/kernel/hostname`, `getfqdn` (3 s at most) | Tcpip\Parameters `Hostname`, `Domain` |
| `ad_domain` / `workgroup` | - | `NetGetJoinInformation` |
| `addrs` (interface, address/prefix) | `SIOCGIFADDR` per interface, `/proc/net/if_inet6` - no loopback, no link-local | the host name's addresses |
| `cpu`, `cores`, `load` | `/proc/cpuinfo`, `/proc/loadavg` | CentralProcessor\0 `ProcessorNameString`, the CPU count |
| `mem_total`, `mem_avail` | `/proc/meminfo` | `GlobalMemoryStatusEx` |
| `disks` (path, size, free, fs) | `statvfs` of `/` and of the policy's folders (one per file system) | the system drive and the policy's folders' drives |
| `boot`, `uptime` | `/proc/stat` `btime` | `GetTickCount64` |
| `tz`, `tz_offset` | `/etc/timezone` or `/etc/localtime`'s link | TimeZoneInformation `TimeZoneKeyName` |
| `clock` | the time when it answers - acme works out the skew | the same |
| `selinux`, `apparmor`, `init` | `/sys/fs/selinux/enforce`, `/etc/selinux/config`, `/sys/module/apparmor`, `/proc/1/comm` | - |
| `reboot`, `reboot_why` | `/run/reboot-required` (and its `.pkgs`), a newer kernel in `/lib/modules` than the one running | the registry: CBS `RebootPending`, Windows Update `RebootRequired`, `PendingFileRenameOperations`, a computer renamed |
| `services` (name, active / present, detail) | the unit files of the services a certificate goes to (nginx, httpd, apache2, haproxy, postfix, dovecot, exim4, ...), one `systemctl is-active` for those there | the roles by their services (one connection to the service manager): IIS, IIS FTP, SMTP, AD CS, AD DS, AD FS, Web Application Proxy, RD Gateway, RD Connection Broker, RD Licensing, Exchange, SQL Server (and its named instances), SQL Reporting, NPS, WSUS, RRAS and WinRM (while running; WinRM with its HTTPS listener), Remote Desktop (allowed) - never `Get-WindowsFeature` |
| `python`, `openssl`, `openssl_cli` | the agent's Python and its OpenSSL; `openssl version` (once an hour) | the bundled runtime's |

acme takes them as the agent's word (`acmelib/certs/agent_system.py`): known keys of known types,
one line each, cut, numbers finite and in range, addresses parsed, a disk with more free than its
size left out - and keeps them in the target's state with when they were said. **The clock**: acme
compares the agent's with its own - the middle of a passive hello that took under 4 s, and every
active poll - and keeps the skew: amber above 60 s, red and an **alert** above 120 s (the agent
refuses a job beyond 300 s). A passive agent tells it with every hello (every 5 minutes), an active
one when its hash changes and every half hour.

Where it is shown:

* **the agent's card** (a target "Server with acme-agent"): *The server* - the system large (its
  Windows or Linux mark), version and build or kernel, edition, architecture, machine; the host,
  FQDN, domain or AD domain and the addresses as chips; the CPU and its load; a memory bar; a bar
  per disk (amber above 85 %, red above 95 %); the uptime and when it started; the time zone and
  the clock pill (green / amber / red); SELinux, a restart pending; the services or roles as chips
  (green running, grey installed); Python and OpenSSL; *said N s ago* and *Ask it now*;
* **Settings → Target agents**: each tile's line (the system, the uptime, the clock off, a disk
  full, a restart pending) and the **Servers** overview: system, version, uptime, memory, disk,
  clock, agent - sorted by a click on a heading, filtered by platform;
* **command line**: `acme --target-agent NAME system [--json]` (all of it), `show` (in short, and
  what is worth a look); the console: the target → *Its acme-agent* → *Its server*;
* **API**: `system` of each row of `GET /api/agents` and of `GET /api/agents/one`: `{state: ok |
  old | unknown, at, facts, skew, skew_at, skew_level, uptime, warnings: [{key, level, words}]}`;
* **monitoring**: below.

## Keys made by the agent (phase 3)

A certificate used only on one server can have its key **made there**: the certificate's *Key*
step offers *Key made by the agent, on the server* (`csr_from` = the target, as "The device makes
the key" - `docs/writing-a-module.md`; the agent target's module says `device_key_optional`: it is
chosen per certificate, and the target takes certificates with acme's key too). The card of an
agent target has **Make a certificate with its key made here**, which opens the wizard with it
chosen. A certificate deployed to several targets keeps acme's key, sealed to each agent.

* **At every issue** acme sends the job `keygen` (the deployment's id as its *slot*, the key type,
  the names, the files that will hold the key). The root side checks those files against the
  policy first (no key is made for a deployment that may not run), makes the key with openssl
  (`/var/lib/acme-agent-root/keys/<slot>.pending`, root 0600) and answers **only its CSR**. acme
  checks the CSR as any device's (every name, no other; the key type) and issues for it.
* **The deployment right after it** carries the certificate (and its chain) and, for each file of a
  key format, only the mark `agent_key`. Root takes the key whose public half is the certificate's
  (the pending one, or the one in use) - any other certificate is refused - and writes the file
  itself: `key-pem`, `key-traditional`, `key-rsa`, `key-der`, `combined-pem` (the key with the
  certificate files acme sent), `pfx`/`p12` (openssl pkcs12, the password sealed to the agent).
  `jks`, `p12-legacy` and `key-pem-enc` are made by acme only. Once in place the pending key is the
  key in use (`<slot>.key`); until then the service keeps its old key and certificate.
* **Renewal**: a new key each time; with *Keep the key* the agent makes a CSR of the key in use.
* acme never holds the key: not in its database, its backups, its logs or its jobs.

## What the agent deploys (1.0.140)

Whoever controls a running acme holds its command key - and with it everything the policies of
its agents allow: a folder for certificates is a folder for *any* certificate. Three optional
lines of the policy (root's, as every line; acme can never add them) let the agent check **what**
it deploys, itself, before it writes anything:

```
allow issuer sha256=<hex>        # every certificate must chain to one of these CAs (repeatable)
allow names *.example.com www.example.net   # every name of it must be one of these (repeatable)
require key local                # its key must be one this agent made - acme's key is refused
```

* **allow issuer**: the SHA-256 of a CA's certificate (its fingerprint, colons allowed;
  `acme-agent allow issuer CA.pem` takes it from the file). Every certificate the job writes - in
  a PEM file, a DER file, a PKCS#7, a PKCS#12, the machine store's PKCS#12 on Windows, a
  Kubernetes Secret - must chain to one of them. The **root side verifies it itself** with
  openssl (`openssl verify -partial_chain -no_check_time`: every signature, every CA a CA): the
  chain the job carries is untrusted input - only what the path is built from; a CA certificate
  counts as the allowed one only when its SHA-256 is the one written (a cross-signed copy of an
  allowed CA - the same key - counts too). The CA may be the root or an intermediate. acme sends,
  besides, the certificates of the allowed CAs it knows (the top of a path the chain leaves out).
* **allow names**: every name of every end certificate (its DNS and IP subjectAltNames, a common
  name that is a name - every one of them, a second common name too) must match one of the
  patterns - the same name, or `*.example.com` for exactly one label more (`www.example.com`;
  not `example.com`, not `a.b.example.com`); a wildcard certificate only by the same wildcard.
  A CA certificate counts as one of the chain (its names not judged) only when it signed another
  certificate written (its signature checked), has no subjectAltName and its key is not written
  with it - a self-signed `CA:TRUE` certificate for a name is an end certificate. A pattern over a whole top-level domain
  (`*.com`) is not read. `allow names` without `allow issuer` is a warning of `policy check`:
  name the CAs too.
* **require key local**: every private key written - in a key file, a combined PEM, a PKCS#12 -
  and the key of every end certificate must be one this agent made (`keygen`: its pending or
  current key, *Keys made by the agent* above). A certificate with acme's key is refused; let its
  key be made on the server (*Where keys are made* below). The Kubernetes agent makes no key: it
  does not take the line.
* The agent deploys only what it can look into: with any of the lines, a file it cannot read (a
  Java keystore, a PKCS#12 it cannot open) is refused. acme's PKCS#12 is opened with its password,
  sealed to the agent (`guard.pass_sealed`); one the agent builds itself (its own key) it knows.
* **A refusal**: the job is refused whole before anything is written - the words say which line
  and which certificate ("refused by the policy of this machine (allow names): the certificate
  www.example.com in /etc/nginx/ssl/site.crt holds the name evil.example.org - the policy allows
  *.example.com"), the agent's audit log (and its audit chain, when kept) has the entry, the
  deployment fails with those words. Allowed: a step says what was checked.
* **acme checks it first.** With the policy the agent last said, acme checks the certificate of a
  deployment against the lines **before it sends the job** (the agent's own check, run in acme)
  and does not send what would be refused - the deployment's error and *What happens* say why
  ("not sent: the policy of the agent on web1 refuses it (allow issuer): ..."); the needs card of
  the deployment's form has an item for each line (the issuer, the names, the key).
* **Older agents**: an agent before 1.0.140 does not know the lines (they are lines it would not
  read). acme sends the new part of a job (`guard`) only to an agent whose hello says the feature
  `deploy-guard`. Without the lines nothing of this runs: the behaviour, the policy's hash and its
  report are what they were.
* **The card** of an agent whose policy has any of the lines shows the pill *Guards what it
  deploys: 2 issuers, 3 names, own key* (and Settings → Target agents its tile).
* **The policy builder** offers them in *What it deploys*: **Allowed issuers** - the CAs acme
  knows (its own authorities, every CA in the chains of its certificates, the ones of the
  certificates deployed to this target first and ticked when switched on), their fingerprints
  filled in, or one by its SHA-256; **Allowed names** - filled with the names of the certificates
  deployed to this target, *Deployed here, not allowed* offering the missing ones; **Key only from
  this server** - with how many certificates deployed here have acme's key (they would be
  refused) and *Switch to a key made on the server…*. Fleet templates ([agent-fleet.md](agent-fleet.md))
  hold them as any line.
* The command line: `acme --agent-guard TARGET [--json]` (the lines, whether the agent knows them,
  each deployment there judged; exit 1 when one would be refused), `acme --agent-cas [TARGET]
  [--json]` (the CAs acme knows with their SHA-256); the console: the agent's menu *What it
  checks of what it deploys*, Target agents → *The CAs acme knows*.
* The route: `GET /api/agents/deployguard?id=` (the same as `--agent-guard`, and the CAs).

## Where keys are made (1.0.140)

Settings → Target agents, the card **Where keys are made**: for every target with an agent, how
many of the certificates deployed there have the key **made on the server** (the agent's own,
*Keys made by the agent*) and how many **acme's key**, a bar of both, and each certificate: made
on the server, acme's key - *could switch* (deployed to that server alone and nothing else in
the way: the very check of the certificate's form, `devicekey.save_problem` - a twin, *Keep the
key*, a CSR sent in, a source that signs no CSR, another target) or why it stays with acme -,
*switches at its next renewal*. A target whose policy says `require key local` is marked, and its
certificates with acme's key are said **refused by its policy**. Only the certificates the
session may see are listed (the others counted).

**Switch to a key made on the server…** (a certificate administrator - each certificate checked
against what the session may: change it, and renew it for *now*): pick one or many that could
switch; the dialog says what happens and offers

* **At its next renewal** (the default): nothing changes now - the certificate is marked
  (`agentkeys:switch:<id>`, in meta: in every backup, on every node, and with the certificate in
  an export of the configuration and in the trash - gone when it is deleted); a day before it would be
  renewed acme switches where its key is made (as the certificate's form does: *Key made by the
  device* = the target) and the renewal makes the key on the server. *Take back* removes the mark.
* **Now - and renew it now**: switched at once, and renewed now.

Until the new certificate is deployed the one there stays, with acme's key. An event says each
switch. Nothing happens until a switch is asked.

The command line: `acme --agent-keys [TARGET] [--json]`, `acme --agent-keys-switch CERT...
[--now] [--yes]`, `acme --agent-keys-cancel CERT...`; the console: Target agents → *Where keys are
made* (Enter on one: switch it, at its next renewal or now; take a switch back). The routes:
`GET /api/agents/keyplace`, `POST /api/agents/keyplace/switch {ids, when: next|now}`
(certificate administrator), `POST /api/agents/keyplace/cancel {ids}`.

## Tests through the agent (phase 3)

A test (Certificates → Tests) can go *Through a connector* = a server with acme-agent: the
agent's network side runs `openssl s_client` to HOST:PORT (TLS at once, or the protocol's STARTTLS:
SMTP, IMAP, POP3, FTP, XMPP, LDAP, PostgreSQL, MySQL) and sends back the chain it was given; acme
judges it as any test's (the version, the names, the chain; trust with acme's own roots). RDP and
TDS are refused in words. Root checks the job and the policy first: only `allow probe HOST:PORT`
or `allow probe local` - nothing else is ever probed. **The tests made from a deployment on an
agent target go through its agent by default**, at `127.0.0.1` on the preset's port (with the
certificate's name as SNI) - `allow probe local` is all they need.

## The agent as a connector (phase 3)

Off unless the policy says `allow connect HOST:PORT`. *Through a connector* of an SSH target
offers passive agents too, marked *(through its acme-agent)*. ssh's ProxyCommand talks to a Unix
socket of the session (a 0700 folder of its own); each connection becomes a TLS connection to the
agent (its certificate pinned), the signed job `connect` on `/v1/tunnel`, root's yes (the policy
names exactly that host and port), then the bytes both ways (ten idle minutes at most). The host
key is read the same way (ssh with `accept-new` into a file of the session, no authentication).
An active agent cannot be a connector (nothing connects to it).

**A passive agent behind an SSH connector**: the agent target's *Through a connector* (advanced)
names a Connector over SSH; acme reaches the agent's port from there (`ssh -W`), the join too.

## What happens (phase 3)

The run plan shows every step of an agent target: the signed job and how it gets there (passive:
the address; active: queued for the poll), the key made there (keygen) with the files it will go
to, each file with its path, format, owner and mode (keys sealed / made there marked), each
command as the operation it becomes, the script, the copies, the stale files - and for **each item
the verdict of the policy the agent last said**: allowed, not allowed (with the
`acme-agent allow ...` line), or not known yet; then a summary (all allowed / the agent refuses the
job). The tests through the agent show the probe and its verdict. An SSH target through an agent
says so.

1.0.123: the steps stand in the order the agent takes them - before, the files, the machine store,
the bindings, the PowerShell after the import, the test, the script, the restarts, the read on the
key and the Windows roles, after; a PKCS#12, JKS or encrypted key says how it is protected (the
password of the deployment, a new one each time, none) and a JKS its alias - never the password;
the machine store says its PKCS#12 format (legacy 3DES/SHA-1 or AES-256); the Central Certificate
Store whether its PFX files have a password; and with *Leave a file alone when it is the same* off
the plan says every file is written again and the commands run.

## Updates of the agent (phase 4)

1.0.118: the card's *A newer agent is offered* has **Update the agent now** where its policy
allows it (asked first; the progress, then the new version once it answers again); Settings →
Target agents has **Update all agents…** - who will be updated (a newer version offered and
`allow self-update`), who not and why (no `allow self-update`, not answering, acme cannot reach
it, no signed package) - one by one, each tile saying how it goes, and an *Update* on each tile;
`acme --target-agent all update`, `GET /api/agents/updates`. The package is always acme's own
signed agent, never one from the internet. *Another program than the one this acme ships* is
said only of the same version with another code - an older one has the newer agent offered.

acme offers the agent of its own version. A target's card and the pane say **a newer agent is
offered** when the agent runs an older version. With `allow self-update` in the policy a full
administrator can **Update the agent** (`POST /api/agents/update`, `acme --target-agent NAME
update`): acme sends its **signed** package (a release; a source tree's package is never sent).
The root side reads it in memory (one folder, plain files, 4 MiB), checks every file against
MANIFEST and MANIFEST.sig (Ed25519) against the release keys **installed with the agent**
(`/usr/local/lib/acme-agent/release-keys/`, put there by install.sh - never taken from the package
being installed), and that its version is **newer** than its own; then replaces the program and
`release` atomically and restarts both services. Without the entry the agent refuses with the line
that would allow it, and the card shows how to install the package by hand.

## Monitoring (phase 4)

* **SNMP**: `acmeAgentTable` (`acmeCertificates 9`): index (the target's id), name, mode, state,
  last seen, the days its certificate has left, version, state as a number (`AcmeAgentCondition`),
  newer offered, policy blocks a deployment; 1.0.120: `acmeAgentClockSkew` (s, + ahead) and
  `acmeAgentRebootPending`. ACME-MIB REVISION 202611170000Z.
* **Prometheus**: `acme_agent_up`, `acme_agent_state`, `acme_agent_last_seen_timestamp_seconds`,
  `acme_agent_cert_not_after_timestamp_seconds`, `acme_agent_info`, `acme_agent_update_available`,
  `acme_agent_policy_blocks`, `acme_agent_clock_skew_seconds`, `acme_agent_pending_reboot`
  (1.0.120) - only where there is an agent target.
* **Zabbix template**: the discovery *Target agents* with its items and triggers (not heard from,
  refused, its certificate ending, the policy blocking, a newer agent offered; 1.0.120: the
  server's clock off by more than 120 s, a restart pending).
* **isemon / SIEM**: the agents' events carry `action=agent_policy_blocks | agent_policy_changed |
  agent_quiet | agent_back | agent_updated | agent_update | agent_cert_renewed | agent_joined |
  agent_forgotten`, `target`, `target_kind=agent` (and `version`, `blocked`).
* **Alerts**: not heard from for ten minutes, its certificate ending within seven days, and (phase 4)
  **its policy blocks a deployment** - until a deployment there goes through; (1.0.120) **the
  server's clock more than 120 s from acme's**. 1.0.138, as chosen on the card: its **audit chain not
  agreeing**, its **anomalies**; and a deployment whose service **still serves the old
  certificate** (switched on, where `allow probe local` is there).

## Watching an agent (1.0.138)

The card of every agent target has **Watching this agent**: four things acme can do to watch it
more closely. Each is chosen **for that agent alone** (a full administrator switches it; anybody
who sees the card sees it) and all four are **off by default** - an agent after the upgrade too;
with them off, acme and the
agent talk exactly as before: no job more, no key more in a job or an answer. An agent before
1.0.138 keeps working with this acme; a new agent with an acme before it is as before too.

### The audit chain (A6)

Root decides: the policy line `audit chain` (`sudo acme-agent audit on`; on Windows in an
elevated prompt). With it, every operation the root side audits - each job taken, done or refused,
the policy applied, the pins - is also an entry of `/var/lib/acme-agent-root/audit.chain`
(Windows: `C:\ProgramData\acme-agent\root\audit.chain`), appended and synced, one JSON line each:

```
{"h":"<sha256>","job":"<job id>","n":42,"ok":true,"op":"deploy","prev":"<the entry before's h>","said":"3 files written, reloaded","ts":1795290000.123}
```

`h` is the SHA-256 of the entry without `h` (canonical JSON: sorted keys, no spaces, ASCII);
`prev` is the `h` of the entry before (64 zeros for the first). Each chained entry also goes to the
journal (`journalctl -t acme-agent`, the line starts `chain `) - on Windows to the Application event
log - so the file cannot be written anew unseen. Names, paths, hashes and results only, never a
file's content or a secret (as the audit log). `acme-agent audit show [--last N] [--json]` shows
it, `acme-agent audit verify` checks every hash and link (exit 1 when broken). Never truncate the
file: a chain that starts again is said in acme.

With the line, every answer of the root side carries the chain's head (`audit: {n, h}`); acme
switched on for the target (**Audit chain** on the card) keeps its own record (`meta`
`agents:audit:<target id>`) and every job it sends to that agent (`agentsent:<target>:<job>`, 30
days). It reads the entries it has not seen (op `audit` - the job's own entry is the last one
read) after a deployment, when twenty or more are waiting and at least every half hour; from the
last entry it read (still the same?), and once a day - or **Verify now** - from the oldest one it
keeps. Each entry is checked: its hash, its link to the one before, its number. What does not
agree is kept, an **event** (`action=agent_audit_mismatch`, `what=unknown|gap|rewritten|changed|
shorter|unreadable|broken`) and an **alert** (bad) until a full administrator presses *I have
looked at it…*:

* **an entry of a job acme never sent** - signed with acme's command key by somebody else (a job
  done between the moment a backup was made and its restore is not one: its record of being sent
  went with the database replaced - such entries are marked *between a backup and its restore*);
* **a gap** (entries missing), **a chain written anew** (an entry acme read is another now, or
  does not follow the one before), **an entry changed** (not what its hash says), **a chain
  shorter** than acme read.

The first head acme hears is taken as known (`base`); entries before it are not compared (the
server keeps them). Jobs signed in the seconds before it was switched on, and those queued for an
active agent then, are acme's. The card shows the **audit timeline**: each entry with its number,
time, operation, what it said, its job and hash (shortened, whole on hover) and whose it is -
*acme's job* (verified), *on the server*, *refused*, *not sent by acme* - filtered by those.

The card says when the server keeps no chain (the line to add) or the agent is too old.

### Anomaly alerts (A7)

Switched on (**Anomaly alerts**), what the agent is now is taken as its usual (`agents:anom:<id>`:
its policy item by item, its limits, its networks). Then, each said once as an event
(`action=agent_anomaly`, `what=...`) and an alert until a full administrator presses *Take it as
its usual…* (which makes what is there now its usual):

* **its policy widened** (red): a folder, unit verb, test, script, script hash, connection, probe,
  discovery kind, self-update, Windows store / site / role / read on the key more than its usual;
  a limit raised; `allow from` taken away;
* **its policy changed** otherwise (amber, with what is no longer there);
* **a new network**: an active agent polling from an address outside the /24 (IPv4) or /64 (IPv6)
  networks it came from.

And while they are so (amber; red where said): its **clock** more than 60 s off (the alert of
every agent says it beyond 120 s); **silent** (not heard from for ten minutes - also the alert of
every agent); its **version behind** the agent acme offers; its policy **differs from the design**
saved in acme, or from the **fleet template** assigned to it or its group (`fleet.drift`,
docs/agent-fleet.md); **a command key acme does not have** pinned by the agent (red - said for
every agent where key rotation or anomalies are on). The tiles of Settings → Target agents carry a
badge of them.

### Keys and their age (A8)

**acme's command key** can be changed. The new key is made (`agents:cmd`, sealed as before); the
one before is kept sealed (`agents:cmdkey:<fp>`; `agents:cmdbase` names the key every agent joined
before the first change pins) while any agent pins it - acme signs each agent's jobs with the key
**that agent** pins (`cmd_fp` of its state), so nothing stops working. An agent is moved to the
new key by the job `cmdkey`, signed with the key it pins: `{pub, fp, overlap_s, proof}`, `proof`
= Ed25519 by the new key over `acme-agent/1 cmdkey\n<agent id>\n<new public key>\n<old key's
fingerprint>`. The root side takes it only from a job signed by the key in use, only proven by the
new key, at most once an hour; it pins the new key and **still takes the old one for the overlap**
(3 days, 30 at most - queued jobs, the other node), then only the new one. New joins pin the new
key. An earlier key no agent pins any more is **retired** a day after its overlap (its seed taken
away; the record of it stays).

**The agent's key for secrets** (X25519) is made anew by the job `enckey` (at most once an hour):
the agent answers its new public key, acme seals to it from then on; the old key still opens what
was sealed to it for the overlap (`enc.prev`).

On the card (**Key rotation**): the age of the command key the agent pins (and whether it is the
current one), of its key for secrets, the end of its certificate; **Change on a schedule** (off by
default) every 30-365 days (a key older than that is changed by the node that leads: a new command
key when the current one is that old, the agent moved to it, its key for secrets made anew);
**Rotate now…** (a full administrator: both keys, the command key or the key for secrets).
An agent that refuses the new command key (changed less than an hour ago, busy) shows why on
the card, and the schedule tries it again a day later; an agent too old to change keys waits for
its update.
Settings → Target agents → **Keys and their age**: the authority, acme's own certificate, every
command key with the agents that pin it, and each agent's keys; **Change acme's command key…** (a
full administrator) makes a new one and moves the agents whose keys change on a schedule.

**HA and backups**: every key is a row of `meta`, sealed - on both nodes, in every backup, put back
by a restore. A backup made **before** a change still signs with the old key: the agents take it
during the overlap, not after (restore a newer backup, or join them again).

Events: `agent_cmdkey_new`, `agent_cmdkey_moved`, `agent_enckey_new`, `agent_cmdkey_retired`.

**Check again** (1.0.204): on a deployment's card *The agent's policy*, once the lines are
allowed on the server - acme asks the agent for the policy it has now and judges the deployment
again; the form being written stays open. **Watch it** (discovery) first lists the tests that
check that place already (the same port, its host or name): open one, or make another.

**An agent switched off for a long time** (its server off, say, for a year): acme's command key it
pins is kept while it pins it (never retired under it) and the schedule moves it to the current
key once it answers again. Its own certificate (30 days, renewed 10 days before its end) has
ended, though: acme renews it only over a working channel, and an ended one no longer opens it.
The card and the alerts say so (red, *join it again*). Join it again: **Join again…** on its card,
`acme-agent join CODE` on the server - its policy stays, its keys are made anew.


### The server's clock

acme makes the agent's certificate valid from the minute it is made. A server whose clock is
behind acme's sees it as *not yet valid*; from 1.0.208 the agent takes it anyway when its start
is at most a day ahead (the authority and its signature are checked as always) and writes in its
audit how far behind it is - set the clock right (`chronyc tracking`, `timedatectl`). An older
agent refused it: "the certificate is not one of the authority this agent pinned".

### What the service serves (B6)

Switched on on the card (*What the service serves*; off by default) and only where the agent's
policy **already** allows `allow probe local` (nothing else is ever asked - no permission is
taken; the card says the line when it is not there), acme asks the agent, after a deployment (20 s after it) and every six hours,
what the service on the server itself serves: the job `probe` at 127.0.0.1 on the deployment's
port (its preset's - as the tests of a deployment do), the certificate's name as SNI. The leaf
served against the deployed certificate (`checks.expected`): **as deployed**; **the old one** (a
version before - *deployed, but the service still serves the old certificate*: a reload forgotten -
an event `action=agent_serves_old` and an alert, amber); **another certificate**; **does not
answer**. Shown on the card (*What the service serves*, *Ask it now*), on the deployment's row of
the certificate and the target (`served` of each deployment of `GET /api/deploys`,
`/api/certs/one`), and as a badge on the tile. Switched off, nothing is asked, kept or shown (what
was kept is taken away). Up to ten deployments are asked at a time.

### Its routes

`GET /api/agents/guard?id=` (everything of the four for the card), `POST /api/agents/guard {id,
audit?, anomaly?, rotate?, rotate_days?, health: on|off}` (a full administrator), `POST
/api/agents/guard/verify {id}` (the chain read and checked now - a certificate administrator),
`POST /api/agents/guard/ack {id, what: audit|anomaly}` (a full administrator), `POST
/api/agents/guard/rotate {id, what: command|seal|both}` (a full administrator), `POST
/api/agents/guard/served {id}` (asked now - a certificate administrator), `GET /api/agents/keys`,
`POST /api/agents/keys/rotate` (a full administrator). Each row of `GET /api/agents` carries
`guard` (the choices, the chain's state, the anomalies, what is served, the keys' age in short).
The code: `acmelib/certs/agent_guard.py`.
The command line (as root, a full administrator): `acme --target-agent NAME watch` (all four),
`watch-set audit=on|off anomaly=on|off health=on|off rotate=on|off rotate_days=N`,
`audit-verify` (exit 1 when the chain does not agree), `ack audit|anomaly`, `rotate
[command|seal|both] [--yes]`, `served` (exit 1 when a service still serves the old certificate),
`acme --target-agent all keys` and `all keys-rotate [--yes]`; the console: the agent's menu
(*Watching it*, *switch each on or off*, *Read and check its audit chain now*, *Ask what its
services serve now*, *Looked at*, *Change its keys now*) and **h** → *The keys of the agents*.

### Windows

The same on Windows: the policy line, the chain file under `root\`, each chained entry in the
Application event log (source `acme-agent`), the jobs `audit`, `cmdkey`, `enckey`. Nothing of it is
Linux-only.

## Backup, restore and HA

The agent authority, the command key, acme's certificate of the authority, each agent's state and
the jobs queued are rows of `meta` - in every backup, sealed with the node's sealing key that the
backup carries. A backup put back on a clean installation (or the other node of a cluster) is the
same acme to the agents: it signs with the same command key and shows the same certificate
(`test_target_agent.py BackupAndSecondNode`).

## Windows: the machine store, IIS, Remote Desktop (1.0.120)

The target **Windows server with acme-agent** (`agent_windows`, vendor Microsoft) is the agent's
target with the deployment of Windows: the same join, modes, ports, connector, tests through the
agent, keys made by the agent and What happens; the deployment is the one of *Windows server
(OpenSSH + PowerShell)* - all of it, Exchange and every Windows role included (see *Windows: what
the OpenSSH target does, the agent does* below).

| Field | What the agent does | The policy |
|---|---|---|
| Machine store (on by default) | the certificate imported into `Cert:\LocalMachine\My` (the key not exportable unless *Key exportable*); the older ones **this agent** imported for the deployment removed beyond *Previous versions to keep* (0-10) - never one it did not import (their thumbprints are kept in `root\store.json`), never one still bound | `allow store` |
| IIS bindings | `site \| host name \| port [\| ip]` a line: the https binding set to the certificate (SNI by the host name; without one the port for all names), made when it is not there | `allow iis SITE` (or `allow iis *`) |
| Remote Desktop listener | `Win32_TSGeneralSetting` (RDP-tcp) `SSLCertificateSHA1Hash`; NETWORK SERVICE may read the key | `allow rdp` |
| Files | besides the store: `C:\` paths, the same formats as on Linux - **no owner, no mode** (who reads them: `readers=` of the folder's entry) | `allow file C:\certs [readers=...]` |
| The script after | the script after the files (written in acme: `allow script-hash`; on the server: `allow script`) | |
| PowerShell after | lines run after the import and the bindings (`$thumb`, `$store`, `$cert` of the new certificate) - failing puts everything back | `allow script-hash HASH` |
| Exchange services | `Enable-ExchangeCertificate -Services ...` (run as the Exchange role) | `allow role exchange` |
| Roles, Read on the key for | as the OpenSSH target (below) | `allow role NAME`, `allow key-read ACCOUNT` |
| PKCS#12 kind | 3DES (any Windows, the default) or AES-256 (Windows Server 2019 and later) | |

The commands of a Windows deployment (no shell, as on Linux):

| The line | Run as | Allowed by |
|---|---|---|
| `Restart-Service W3SVC` (`-Name W3SVC`, `-Force`, `W3SVC,WAS`) | the service restarted, its state said after | `allow service W3SVC restart` |
| `Start-Service NAME` | the service started | `allow service NAME start` |
| `iisreset`, `C:\tools\x.exe ARGS` | that command line exactly (CreateProcess, never cmd.exe) | `allow test -- iisreset` |
| `C:\scripts\x.ps1 ARGS` | that PowerShell script (`-File`), its SHA-256 checked when it runs | `allow script C:\scripts\x.ps1` |

`net stop` / `net start` are not read (use `Restart-Service`); a `.bat` / `.cmd`, `cmd /c`,
`powershell -Command` and anything with ``| ; & $ ` ( ) { } < >`` are refused before anything is
sent - put it into a PowerShell script the policy allows.

**The job.** The deployment's `win` part:

```
win = {store: {pfx_index, password_sealed, cert_pem, friendly, exportable, keep, slot, legacy},
       iis: [{site, host, port, ip}], rdp: true|false}
```

The PKCS#12 for the store is a file of the job without a path (`path: ''`, sealed to the agent,
its random password sealed apart) - never written as a file on the server: root stages it in its
own stage folder under a random name for the import and deletes it after. With the key made by
the agent (*Key made by the device*) acme sends no PKCS#12 at all: root makes it with openssl from
its own key. Every change is made by `powershell.exe` run by the root side (SYSTEM) with **fixed
scripts** (`deploy/agent/acme_agent_wincert.py`): what they act on comes only from a JSON file in
root's stage folder and the password from an environment variable - nothing of a job is ever put
into the text of a script.

**The order** on the server: before → files → the store → the bindings (IIS, RDP) → test →
script → restarts → after. Anything failing after the store puts the bindings back to the
certificate each had (a binding made is removed again), the listener to its old thumbprint,
takes the new certificate out of the store again (only when this job put it there) and puts the
files back. The same certificate again changes nothing: in the store already, every binding and
the listener on it, every file the same - nothing imported, nothing run.

**Refused whole, before anything runs**, with the lines to run on the server (an elevated
PowerShell): `acme-agent allow store`, `acme-agent allow iis "Default Web Site"`,
`acme-agent allow rdp`, `acme-agent allow service W3SVC restart`. The deployment's form says it
before (each item green / red with its line / amber when the policy is not known), and so does
What happens (the store, each binding, the listener as steps of the agent's job).

**Tests through the agent**: IIS's ports on the server itself (`127.0.0.1:443`, `allow probe
local`); the Remote Desktop listener (3389) is not tested - the agent does not speak RDP.

**The policy builder** of a Windows agent (the agent said `platform: windows`, or the target is
`agent_windows`) has Windows templates (IIS site, IIS every site, Remote Desktop, the machine
store only, a folder for certificates `C:\certs`, any Windows service), the sections *Folders*
(with their readers instead of the owner and mode grid), *Services* (restart, try-restart,
start), *Machine store*, *IIS sites* and *Remote Desktop*, the checks with the Windows facts of
the agent (its protected places), and one block to paste into an **elevated PowerShell**:

```
@'
# C:\ProgramData\acme-agent\etc\policy - ...
allow store
allow iis "Default Web Site"
'@ | acme-agent policy apply -
```

## Windows: what the OpenSSH target does, the agent does (1.0.120)

Every deploy field of *Windows server (OpenSSH + PowerShell)* (`windows_ssh`) is a field of
*Windows server with acme-agent* (`agent_windows`) - the same key, type, default and choices
(`test/test_agent_windows_parity.py` checks it field by field):

| windows_ssh | The agent | The policy | Note |
|---|---|---|---|
| IIS bindings | the same (SNI, IP, port; a missing binding made) | `allow iis SITE` | put back when anything after fails |
| Remote Desktop listener | the same, NETWORK SERVICE read on the key - the same lines (`_win_roles.RDP_KEY_READ`) | `allow rdp` | |
| Exchange services | the Exchange role with those services | `allow role exchange` | after the restarts |
| PKCS#12 kind, Key exportable | the same | `allow store` | |
| PowerShell after (`post_ps`) | the same lines with `$thumb`, `$store`, `$cert` | `allow script-hash HASH` | after the bindings; failing puts back |
| Previous versions to keep | the same, never one still used (IIS, http.sys, RDP, SQL Server, WinRM - `_win_roles.USED`, the same lines) | `allow store` | only certificates **this agent** imported are removed (`root\store.json`) - one imported by the OpenSSH target before stays: remove it once by hand |
| Files (any format, any place, `{name} {cn} {service} {date}`), password, JKS alias, Service name, Leave the same, copies | the same | `allow file C:\FOLDER [readers=]` | no owner, no mode |
| The script after (written here / on the server) | the same, by its hash / pinned | `allow script-hash HASH` / `allow script C:\x.ps1` | |
| Read on the key for | the same (before the roles; failing stops them) | `allow key-read ACCOUNT` | |
| Role: Remote Desktop Services (Connection Broker) and its fields | the same PowerShell | `allow role rds` | the PKCS#12 staged in root's folder |
| Role: RD Gateway | the same | `allow role rdgw` | |
| Role: AD FS | the same | `allow role adfs` | |
| Role: Web Application Proxy | the same | `allow role wap` | |
| Role: SQL Server | the same | `allow role sql` | |
| Role: LDAPS | the same; checked on 636 after | `allow role ldaps` (+ `allow probe local`) | |
| Role: WinRM HTTPS listener | the same | `allow role winrm` | |
| Role: RRAS SSTP VPN | the same | `allow role sstp` | |
| Role: IIS Central Certificate Store | the same | `allow role ccs path=FOLDER` | the agent writes only into the folder its policy names |
| Role: IIS FTP over TLS | the same | `allow role ftp` | |
| Role: Online Responder (OCSP) signing | the same | `allow role ocsp` | |
| Role: NDES (SCEP) RA certificate | the same | `allow role ndes` | |
| Role: Exchange (extended) | the same | `allow role exchange` | |
| Role: Skype for Business / Lync | the same | `allow role lync` | |
| Role: SharePoint Server (beta) | the same | `allow role sharepoint` | |
| Role: Windows Admin Center | the same | `allow role wac` (`msi=FILE` for a version before 2410) | the agent runs only the installer its policy names |
| Test the connection: the roles of the server | the same lines (`_win_roles.DETECT`) through `check` | - | |
| Test (dry run): are the roles installed, their PowerShell | the same | - | a role not installed: bad |
| What happens: the roles' script | the agent's script and the values it gets | - | |
| a role failing: said, the others run, the deployment fails, the old certificates kept | the same - nothing is put back (a role that took the new certificate uses it) | - | |

**One logic, two renderings.** The roles' PowerShell is written once, as templates in
`acmelib/plugins/targets/_win_roles.py`. `windows_ssh` renders them with the values in the text
(what it sent before - byte for byte, but for the fixes below); the agent's copy
`deploy/agent/acme_agent_winroles.py` is **generated** by `tools/gen_agent_winroles.py` with every
value read from `$o` - a JSON file root writes into its own stage folder after checking each value
against the role's schema (a password only in an environment variable). acme never sends code to
run: the agent runs its fixed scripts, each role only when its policy says `allow role NAME`. A
test fails when the generated file is not what the tool makes, and another puts a job's values
into the agent's text and compares it with windows_ssh's, every role, every switch.

**Checked against Microsoft's documentation (1.0.120)** - and changed in both targets:

* WinRM: a listener's `CertificateThumbprint` is set with `New-Item` only on the `WSMan:` drive
  (about_WSMan_Provider): an existing listener now changes with `Set-WSManInstance -ResourceURI
  winrm/config/Listener -SelectorSet @{Address; Transport='HTTPS'} -ValueSet
  @{CertificateThumbprint}` (and its `Hostname` when WinRM refuses a name the certificate does not
  hold).
* Windows Admin Center 2410+: `Set-WACCertificateSubjectName` by `-Thumbprint` *or*
  `-SubjectName`, not both; NETWORK SERVICE read on this very key (acme keeps older certificates of
  the same subject, which `Set-WACCertificateAcl -SubjectName` may pick - its failure is now a
  warning).
* Read on a key for NETWORK SERVICE / LOCAL SERVICE by their well-known SIDs (S-1-5-20, S-1-5-19):
  a Windows not in English calls them otherwise. The Remote Desktop listener's key read also for a
  CryptoAPI key (`RSA\MachineKeys`, what a 3DES PKCS#12 is imported as) and ECDSA.
* IIS: `AddSslCertificate` on a binding whose ip:port has a certificate in http.sys fails (error
  183): taken away and added again, as the agent did.

The policy entries (Windows only - a Linux policy and its hash are as they were):

```
allow role adfs                      a role of the deployments (rds, rdgw, adfs, wap, sql, ldaps,
                                     winrm, sstp, ccs, ftp, exchange, lync, sharepoint, wac)
allow role ccs path=\\fileserver\ccs   the Central Certificate Store's folder (needed)
allow role wac msi=C:\Install\WindowsAdminCenter.msi   the installer of a WAC before 2410
allow key-read "NT SERVICE\MyService"  an account given read on the private key
```

The policy builder has templates for each role and the sections *Windows roles* and *Read on the
key*; the agent tells acme which roles it knows (`roles_known`) - acme sends no role to an agent
that does not.

## Windows: a Microsoft CA asked through the agent (1.0.125)

A Windows member server's agent can also be the way acme gets certificates from a Microsoft CA
without its web service - the source *Microsoft AD CS (through acme-agent)*,
[ms-adcs-agent.md](ms-adcs-agent.md): op `adcs` (actions `submit`, `retrieve`, `templates`,
`cas`), run by the root side (LocalSystem: Kerberos as the computer account) through the CA's own
request interface from fixed PowerShell. Its entries (Windows only; an agent on Linux refuses the
op):

```
allow adcs "HOST\CA Name" template=WebServer,WebServer2   that CA, those templates (template=*: any)
allow adcs-read                                           every CA of the domain and its templates listed
```

`acme-agent adcs cas` and `acme-agent adcs templates --config "HOST\CA Name"` (`--json`) list
them on the server; acme lists them through the agent (`GET /api/agents/adcs?target=NAME`, `acme
--target-agent NAME adcs-templates`, the builder's section *Microsoft CA (AD CS)*).

## Discovery (1.0.125)

What a server runs that takes certificates, read by its agent and offered in acme - **off unless
the server's policy says so**:

```
allow discover                      every kind this agent knows
allow discover nginx,apache,files   only those kinds (Linux)
allow discover iis,rdp,sql          only those kinds (Windows)
```

(`acme-agent allow discover [KIND,KIND]` adds kinds to the line, `deny discover [KIND]` takes them
away.) Without the line the agent refuses op `discover` and says the line that allows it; with
kinds named, a discovery of another kind is refused with the line that adds it.

**Linux kinds:** `nginx` (server blocks through `include`, conf.d, sites-enabled; server_name,
listen, ssl_certificate / _key), `apache` (VirtualHost through Include / IncludeOptional;
SSLCertificateFile, KeyFile, ChainFile), `haproxy` (bind ... crt FILE or folder, crt-base),
`postfix` (smtpd_tls_cert_file / key_file / chain_files, $variables), `dovecot` (ssl_cert,
ssl_key, !include, local_name blocks), `exim` (tls_certificate / MAIN_TLS_* of Debian's split
configuration), `tomcat` (server.xml connectors: keystores - never their passwords - and PEM
files), `proxmox` (pveproxy-ssl.pem), `pbs` (proxy.pem), `openldap`, `grafana`, `cockpit`,
`webmin`, `vsftpd`, `pureftpd` (1.0.212: Pure-FTPd's `pure-ftpd.conf` - `TLS`, `CertFile`, `CertFileAndKey` - or Debian's `/etc/pure-ftpd/conf/`; TLS on and no file named: `/etc/ssl/private/pure-ftpd.pem`), `mariadb`, `pihole` (1.0.213: Pi-hole 6's `/etc/pihole/pihole.toml` - a TLS port in
`[webserver] port` (a port with `s` among its letters, `443os`) and the file `[webserver.tls]
cert` names, the certificate and its key in one PEM, `/etc/pihole/tls.pem` when not set; FTL is
restarted. Pi-hole renews only a certificate it made itself, so its `validity` does not touch
acme's), `freeradius` (1.0.214: FreeRADIUS 3 - `/etc/raddb` or Debian's `/etc/freeradius/3.0`;
each `tls-config` block of `mods-enabled/eap` with its `certificate_file` and
`private_key_file`, a card *EAP (name)*; each `listen` of `sites-enabled` with `proto = tcp` and
a `tls` block, a card *RadSec (file)* with its port; `${certdir}`, `${cadir}`, `${confdir}` and
`${raddbdir}` put in. `ca_file` - the authority clients are checked with - is left as it is, and
`private_key_password` is never read out. radiusd is restarted, `radiusd -C` checks the
configuration first; a RadSec card is watched with the `radsec` test), `files` (certificate files in the folders the policy's `allow
file` lines name; from 1.0.213 not an authority's own certificate - a root or an intermediate
that names no server (CA:TRUE, or its own issuer) lying there gets no card, and is not counted
among the certificates acme does not manage unless a service serves it). **Windows kinds:** `iis` (sites and their https bindings, the bound
thumbprint), `rdp` (the listener), `store` (LocalMachine\My: every certificate, whether acme
imported it; a certificate a binding or the listener takes from another store of the machine -
IIS' Web Hosting, the listener's own Remote Desktop store - is read there, not said missing) and the roles of acme_agent_winroles (`sql` with each instance's certificate, `winrm`
HTTPS listeners, `ldaps`, `ftp`, `adfs`, `rdgw` with theirs; `exchange`, `wap`, `sstp`, `ccs`,
`rds`, `sharepoint`, `wac`, `lync` found by the roles' own detection).

**One certificate, several services (1.0.214).** When services on a Linux server serve the same
certificate (the same thumbprint) from files of their own - a RADIUS server whose web interface
(Apache) and FreeRADIUS both have it, a mail server's Postfix and Dovecot - they are one card:
*A + B*, a badge *N services, one certificate*, and a row for each service with its files, what
restarts it and its test. *Make a deployment* makes one deployment that writes the files of each
of them and runs each one's restart (`systemctl reload httpd`, then `systemctl restart radiusd`)
and each one's configuration test first. *Own deployment…* at a service splits it off later - its
own certificate or the same on its own schedule: (1) its deployment made with its files and its
restart, (2) its lines taken out of the shared deployment (the window lists them and opens it),
(3) its test. In that order the service is never without a deployment writing its files. Windows
and a service alone are as before.

**Read-only, bounded, no secrets.** Nothing is changed. Configuration files are read by the root
side (1 MiB each, 400 at most, includes 8 deep, 40 s in all); of each certificate only its subject,
names, issuer, end, SHA-1 thumbprint and serial are said; a key file is never opened (only whether
it is there, its owner and mode); a file holding key and certificate (HAProxy) is read for its
certificate alone; the answer is 512 KiB at most (200 services, 300 certificates). acme refuses an
answer holding a private key.

Each service found says its unit, names, listen addresses, files (role, format, path, owner,
mode), the certificate there now, the preset of acme that fits (`plugins/targets/ssh.py PRESETS`,
the same names) and the test and reload that preset would run (the unit found).

On the server: `acme-agent discover [--kind K,K] [--json]` (as root / an elevated prompt) shows
what such a discovery finds - every kind, whatever the policy.

In acme:

* `GET /api/agents/discover?target=NAME[&kind=K,K][&cached=1]` (certificate administrator): a
  signed job, its answer kept with the target and its time (`cached=1`: the last one, the agent
  not asked); refused: `{refused, said, allow}` with the line.
* `acme --target-agent NAME discover [cached] [--kind K,K] [--json]`; the console's agent menu
  has the item.
* The target's card, *Found on this server* (only where the policy allows it - else the line that
  allows it and *Allow it in the policy designer…*): a card per service with its names, files and
  the certificate it serves (days left, issuer, acme's or not), and **Make a deployment** (the
  deployment dialog prefilled: the preset, the files at the paths found with their owners and
  modes, the test and reload; Windows: the machine store and the site's IIS bindings, the
  listener, the role and its instance; acme's certificate chosen when it is the one served),
  **Add to the policy** (the designer opened with the lines that deployment needs ticked) and
  **Watch it** (a test of what it serves, its form filled in). From 1.0.207 a deployment on this
  target that writes the same files already (Windows: puts the same certificate in the same role)
  turns the first button into **Edit the deployment**, and a test that checks the same port and
  name into **Edit the test** (*Edit the tests…* lists several) - nothing is made twice.
  From 1.0.211 the sites that take **the same certificate files** (Apache's or nginx's virtual
  hosts pointing at one `server.pem` and `server.key`) are **one card** - *N sites, one
  certificate*, each site listed with its names and configuration file - and *Make a deployment*
  makes one deployment that writes the files for all of them (its certificate needs every site's
  name). Each site has **Test** (a test of what the server serves for that name) and **Own
  certificate…**: its own files beside the shared ones (`<its name>.pem`, `.key` in the same
  folder), *Make its deployment* (the deployment dialog filled in with those files), the lines of
  its configuration to change (`SSLCertificateFile`, `SSLCertificateKeyFile`; nginx
  `ssl_certificate`, `ssl_certificate_key`; shown and copied - acme never edits a configuration)
  and its test. Until root changes the lines the site keeps the shared certificate; once changed,
  the next discovery shows it as a card of its own. *Certificates found that acme does
  not manage*: Watch it, Import… (the import dialog; the file stays on the server: acme never
  fetches it).
* The designer: the section *Discovery* (every kind, or kinds one by one - the agent's own line)
  and, after a discovery, *From discovery*: each service with its lines to add.

### iRedMail (1.0.218)

An iRedMail server gives **one** certificate to its mail and web services: Postfix
(`smtpd_tls_cert_file`), Dovecot (`ssl_cert`), nginx (`ssl_certificate` in
`/etc/nginx/templates/ssl.tmpl`) and MariaDB (`ssl-cert` in `/etc/my.cnf`) all take
`/etc/pki/tls/certs/iRedMail.crt` and `/etc/pki/tls/private/iRedMail.key` (on Debian and Ubuntu
`/etc/ssl/certs/iRedMail.crt`, `/etc/ssl/private/iRedMail.key`). The agent finds each of them and
says the suite (`/etc/iredmail-release`); acme shows **one card**, *iRedMail 1.3.2 - nginx + Postfix
+ Dovecot + MySQL / MariaDB*, and *Make a deployment* fills in one deployment that:

1. writes the two files once - their mode and owner as they are on the server (MariaDB reads the
   key as `mysql`: a key made `0600 root:root` would leave it without TLS);
2. writes the certificate **in iRedMail's order: the certificate, then the intermediates, no root**
   (*The root in the chain: Leave the root out*; its guide "Use a bought SSL certificate" - acme
   completes a missing intermediate from the certificate's Authority Information Access itself);
3. tests every service's configuration - `postfix check`, `doveconf -n`, `nginx -t` - and only
   when all pass reloads every service: `postfix reload`, `systemctl reload dovecot`,
   `systemctl reload nginx`, `systemctl restart mariadb` (MariaDB reads its certificate only when
   it starts: a restart of a few seconds); a failure puts the old files back and reloads again.

Each service keeps its own *Watch it*: Postfix where mail is given to it (587 submission with
STARTTLS; 465 with TLS at once when `master.cf` has `smtps`/`submissions` on; 25 otherwise - read
from `master.cf`), Dovecot IMAPS 993, nginx HTTPS 443, MariaDB 3306. *Its own deployment…* splits
one service off later, as for any shared certificate.

The agent's policy (the card's *Add to the policy*):

```
acme-agent allow file /etc/pki/tls/certs --owner root:root --mode 0644
acme-agent allow file /etc/pki/tls/private --owner root:root --mode 0644
acme-agent allow test -- nginx -t
acme-agent allow unit nginx.service reload
acme-agent allow test -- postfix check
acme-agent allow test -- postfix reload
acme-agent allow test -- doveconf -n
acme-agent allow unit dovecot.service reload
acme-agent allow unit mariadb.service restart
```

(the card gives the exact lines of the server - its files' owner and mode as found).

#### iRedMail 1.8 (AlmaLinux 9) and an upgrade from 1.3

The agent reads what the server has, not the version: in **iRedMail 1.8** MariaDB has no TLS
(`ssl-cert` commented out in `/etc/my.cnf`), the key is `0600 root:root`, Postfix's
`smtpd_tls_CAfile` is the system's `ca-bundle.crt` (never a file of the deployment) and nginx's
sites are linked from `sites-available`. The card is then *iRedMail 1.8.11 - nginx + Postfix +
Dovecot*: the same two files (the key `0600`), the same three tests, the reloads of Postfix,
Dovecot and nginx - no MariaDB restart. An iRedMail 1.3 server is found and deployed as before.

A server upgraded from 1.3 keeps the deployment made for it. Once acme has looked on the server
again, the card says how that deployment differs from what the server needs now - *Its deployment
differs from what the server needs now*: `systemctl restart mariadb` nothing needs any more, the key
written `0644` where the server has it `0600` - and **Make the deployment match** (a full
administrator: its commands run on the server) saves it with the card's tests, reloads and the
files' mode and owner as on the server; its certificate, files, chain and schedule stay as they
are. The policy's `allow unit mariadb.service restart` can then be taken away (`acme-agent deny
unit mariadb.service restart`).

**The root in the chain** (any deployment of files, *advanced*): *As the authority gives it* (the
default, as before) or *Leave the root out* - the files with a chain (fullchain-pem, combined-pem,
pfx) hold the certificate and the intermediates only.

For other callers (the teams portal): `acmelib/certs/agent_discover.py` - `run(store, row, kinds,
by)`, `cached(store, row)`, `prefill(finding, platform)`, `items(finding, platform)`,
`allowed_kinds(policy, platform)`, `allow_line(kinds)`. What happens (a renewal's plan) is
unchanged: discovery is no part of a renewal.

## Windows: the agent on the server (1.0.120)

The same agent, the same CLI and the same policy file on Windows: `acme_agent.py` holds all of the
logic; at its end (the platform hook) it loads `acme_agent_win.py` beside it on Windows, which puts
its own in place of what is POSIX - paths, folders and ACLs, the two sides as Windows services, the
named pipe between them, the event log. Every Win32 call goes through one object (`W`: ctypes,
the standard API); the tests run all of it on Linux with `ACME_AGENT_FAKE_WINDOWS=1`
(`test/test_agent_windows_core.py`: `C:\...` mapped into a folder, ACLs, services, the event
log, the registry and the firewall kept as JSON, the pipe a Unix socket). On Linux the Windows
files ride along in the package (the program's hash covers them) and are never loaded.

**Where things are**

| What | Where |
|---|---|
| the program | `C:\Program Files\acme-agent\` (`acme_agent.py`, `acme_agent_win.py`, `acme_agent_wincert.py`, `acme_agent_winroles.py`, `runtime\`, `openssl\`), on the system PATH (`acme-agent.cmd`) |
| policy, `agent.json`, `ca.pem` | `C:\ProgramData\acme-agent\etc` - SYSTEM and the Administrators full control, Users and the network side read (protected DACL) |
| the root side's state | `C:\ProgramData\acme-agent\root` - SYSTEM and the Administrators only (`enc.key`, `keys\`, `stage\`, `seen.json`, `store.json`, `audit.log`) |
| the network side's state | `C:\ProgramData\acme-agent\net` - ...and `NT SERVICE\acme-agent` modify (`tls.key`, `tls.crt`, `join.json`, `join-status.json`) |
| the link | the named pipe `\\.\pipe\acme-agent-root`: its DACL SYSTEM, the Administrators, `NT SERVICE\acme-agent`; remote clients refused; the first instance made by the root side alone (`FILE_FLAG_FIRST_PIPE_INSTANCE`). The root side checks the client's token: SYSTEM, the acme-agent service, or an elevated administrator - the analogue of uid 0 / uid acme-agent |
| the log | the Application event log, source `acme-agent` (`Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='acme-agent'}`), and `root\audit.log` - names, paths, hashes and results, never what a file holds |

**The services** (`Get-Service acme-agent*`):

* `acme-agent-root` - LocalSystem, `acme_agent.py winservice root`: never the network; automatic.
* `acme-agent` - the virtual account `NT SERVICE\acme-agent`, a restricted service SID (it writes
  only where it is named: its `net` folder), SeChangeNotifyPrivilege its only privilege, depends
  on acme-agent-root, automatic (delayed start); it refuses to run as SYSTEM or an administrator.

Both restart 5 s after a failure. A stop (or the machine's shutdown) ends them as SIGTERM does on
Linux: no new connection, an operation under way finishes (its files put in place or back).
`allow self-update` replaces all three program files and restarts both services.

**The policy's Windows meanings** - the same words (`acme-agent allow ...` in an elevated prompt):

* `allow file C:\certs [readers=IIS_IUSRS,"NT SERVICE\W3SVC"]` - files in that folder and below
  (folders made when missing). `C:/certs` is taken as `C:\certs`; paths are compared without
  regard to case. Without `readers=` a file gets its folder's inherited ACL; with it a protected
  DACL: SYSTEM and the Administrators full control, each reader read (accounts of the machine or
  the domain, checked when the line is written). `owner=` and `mode=` are refused on Windows.
* `allow service NAME restart,try-restart,start` (`allow unit` is the same) - Restart-Service,
  Restart-Service only when it runs, Start-Service; the state it is in is said after.
* `allow test -- C:\tools\check.exe ARGS` - that command line exactly by CreateProcess, never a
  shell; a `.bat` / `.cmd` is refused (cmd.exe would read its arguments as commands); `cmd /c`,
  `powershell -Command`, `pwsh -c`, `wscript`, `mshta` ... are warned of as shells.
* `allow script C:\scripts\after.ps1` - a PowerShell script pinned by its SHA-256; it runs from
  root's copy: `powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File
  COPY ARGS`. `allow script-hash HEX`: a PowerShell script written in acme.
* `allow store`, `allow iis SITE` / `allow iis *`, `allow rdp` - above (the machine store, IIS,
  Remote Desktop). They are in the policy's hash only when written: a Linux policy keeps its hash.
* `allow from`, `allow probe`, `allow connect`, `allow self-update`, `limit` - as on Linux.

**Never written by a job, whatever the policy says**: the agent's own places (its program folder,
`C:\ProgramData\acme-agent`), `C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`,
`C:\ProgramData\Microsoft` (the Start Menu's StartUp is there), `C:\ProgramData\ssh` (OpenSSH's
`administrators_authorized_keys`), `C:\Users\*\AppData`, any `.ssh` folder, `X:\$Recycle.Bin`,
`X:\System Volume Information`, `C:\Boot`, `C:\Recovery`, a drive's root. Refused as paths: UNC,
`\\?\` and `\\.\` paths, alternate data streams (a `:` after the drive), device names (`NUL`,
`COM1` ...), short 8.3 names (`PROGRA~1`), names ending in a dot or a space, `..`. A reparse point
(symbolic link, junction, mount point) anywhere on the way is refused - the analogue of walking
with O_NOFOLLOW; the folders on the way are held open without FILE_SHARE_DELETE while a job works
in them (nothing renamed or swapped meanwhile). No executable file is ever written - `.exe .dll
.sys .com .bat .cmd .ps1 .psm1 .psd1 .vbs .vbe .js .jse .wsf .wsh .msi .msp .scr .cpl .hta .lnk .pif
.reg .inf .jar .py .pyw .pth .ps1xml .psc1 .msc .ocx .drv .url .scf` (the analogue of "no x bit").
A file is written as on Linux: a new file under a random name in the same folder (CREATE_NEW, its
ACL set at its creation), flushed, moved over the old one (MoveFileExW, replace, write-through);
the dated copies and the putting back keep each file's own ACL.

**Only the administrators' word**: the policy and `agent.json` are believed only when their owner
is SYSTEM, the Administrators or TrustedInstaller and nobody else may change them or their folder
(read on the open file, no reparse point) - otherwise nothing is allowed and no job is taken.
`acme-agent init` sets them right again.

**The CLI** - the same commands as on Linux, in an elevated prompt where Linux needs root
(`acme-agent: ... - run it in an elevated prompt (Run as administrator)`): `join CODE`,
`status` (with the two services' states), `fingerprint`, `forget`, `policy show|check|apply`,
`allow`, `deny`, `limit`, `version`, `init`. And what the MSI runs:

* `acme-agent windows-install [--join CODE]` - the folders and their DACLs, an empty policy (one
  there kept), the event source, both services made (or set again) and started, the program folder
  on the system PATH; with a code the join is started and the services finish it (nothing needs
  the network while installing; a code not taken is said in `acme-agent status`). Run again it
  changes nothing (a repair). An agent joined already keeps its identity: a code given again (an
  upgrade or repair from Intune, SCCM or a GPO transform that always passes `JOINCODE`) is left
  aside with a message (1.0.124) - to join anew, `acme-agent join CODE`.
* `acme-agent windows-uninstall [--purge]` - the services stopped and taken away, the firewall
  rule, the PATH entry, the event source; `C:\ProgramData\acme-agent` stays unless `--purge`.
  `--upgrade` (a newer MSI replacing this one): only the services stopped.
* `acme-agent winservice root|serve` - the services' entry points.

**The firewall** (passive): the inbound rule `acme-agent (passive, TCP 8446)` for the agent's
program, made at the join, limited to the `allow from` addresses when there are any (set again
when `allow from` changes and when the root side starts), taken away at `forget` and at the
uninstall. An active agent has none (nothing listens).

## The fleet, templates, Kubernetes (1.0.138)

Settings → **Agent fleet** ([agent-fleet.md](agent-fleet.md)): every agent's health, groups
with actions on all their agents (ask now, update, compare with the template), **policy
templates** (built-in - nginx web, Apache, HAProxy, Postfix + Dovecot, IIS, Remote Desktop ... -
and your own, saved from the builder with *Save as a fleet template*; the builder's *Templates*
offers them as *Fleet templates*), the **drift** of each agent's policy from its template, the
versions and **updates in rings** (the canary ring first), and the certificates discovery found
that acme does not manage, each **taken over** with a preview. **acme-agent for Kubernetes**
(`deploy/agent/k8s`) writes `kubernetes.io/tls` Secrets only where its policy allows.

## Later

* Nothing planned.

## The settings by key

Settings → Target agents - also `acme --set KEY=VALUE`:

| Setting | Default | |
|---------|---------|--|
| Agents may connect to acme (active mode) (`certs_agents_active`) | `0` | Off (the default): nothing listens for agents here - no port, no server of nginx, nothing opened in the firewall; only passive agents, which acme connects to. On: each node listens on the port below (TLS 1.3, only certificates of acme's agent authority) and acme's firewall lets it in - an agent then connects to acme and nothing needs to be open on its server. |
| The agents' port (`certs_agents_port`) | `8444` | Where the agents connect to (TCP, on every node). 8444 unless it is taken. |
| Addresses the agents connect to (`certs_agents_names`) | *empty* | Names or addresses (host or host:port) an active agent is given to connect to, in this order - it tries the next when one does not answer. Empty: the VIP address and each node's. |
