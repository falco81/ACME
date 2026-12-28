# Two servers, both answering (high availability, active/active)

Two acme servers can run side by side, both answering. A load balancer in front
of them can send any request to either one, round robin and without sticky
sessions. There are two ways to lay the database out:

- **Replicated (from 1.0.14, the usual way)** - each node has **its own
  PostgreSQL** (16 or later) and the two replicate to each other both ways.
  Either node goes on alone while the other is down, and catches up by itself
  when it is back. A node that was away too long, or was reinstalled, is
  rebuilt from the live one with one command.
- **Shared (1.0.13)** - both nodes open **one PostgreSQL**: on node 1, on its
  own server, or a PostgreSQL cluster's address.

```
              ┌─────────────── load balancer ───────────────┐
 HTTPS :443   │  round robin, no stickiness, GET /healthz   │
              └──────────────┬──────────────────┬───────────┘
                             │                  │
                       ┌─────┴─────┐      ┌─────┴─────┐
  CAs, targets ◄────── │  node 1   │      │  node 2   │  (the one that leads
  (the leader only)    │ PostgreSQL│ ◄──► │ PostgreSQL│   renews and deploys)
                       └───────────┘      └───────────┘
                     logical replication, both ways (replicated)
```

## Why either node can answer any request

- **Settings, directories, certificates, issuers, challenges, targets and
  deployments** are kept in the database. A change made on one node is picked up by the other within five
  seconds.
- **A sign-in to the pages** is a row in the database. So is the "Edit the
  columns" switch that belongs to it. The next page can therefore come from
  the other node.
- **The renewals and deployments** are done by one node at a time, the
  leader - see [Who renews and deploys](#who-renews-and-deploys). A job's
  steps are in the database, so either node's pages show it.
- **acme's DNS server** answers from the database on both nodes: a DNS-01
  record put in by the leader is answered by both (each reads the records
  again at most every `dns_cache` seconds). Name both nodes in the NS
  records that delegate `_acme-challenge` (or the zone) to acme.
- **A code of the administration's second step is used up** by a single
  conditional `UPDATE`. If both nodes are asked for the same code at the same
  moment, only one of them accepts it.
- **The nightly dump** is made by one node only: whichever claims the day
  first.
- **A job's progress** (a move, an erase, giving the disk back) is kept in the
  database, so its bar keeps moving whichever node the page asks.
- **The key that seals the secrets** (the private keys, the passwords) is the
  same file on both nodes. It is
  carried to the second node once, inside a bundle locked with a passphrase.

Each node writes a heartbeat every fifteen seconds. *Settings → High
availability* and `acme --ha-status` list the nodes and when each was last heard
from. In a cluster, the page header shows which node answered it.

## Building it - replicated (each node its own PostgreSQL)

1. **On the first node, move the database to PostgreSQL** if it is not there
   yet: *Settings → The database → Move to another database…* (or
   `acme --db-move postgres`). It has to be PostgreSQL 16 or later on this
   machine.
2. **On the first node**, as root:

   ```
   acme --ha-setup --ha-peer 192.0.2.12 --node-name acme1
   ```

   This:
   - sets `wal_level = logical`, `listen_addresses = '*'` and
     `max_slot_wal_keep_size = 16GB`, and restarts PostgreSQL after asking,
   - adds a `pg_hba.conf` line for the second node (this database, this
     account, `scram-sha-256`) and opens TCP 5432 in firewalld for that one
     address,
   - publishes every table (`acme_pub`) and gives the database account the
     right to replicate,
   - numbers this node's new rows odd (the second node's will be even, so the
     two never hand out the same id),
   - writes `/root/acme-join-acme1.json` and prints the passphrase, once.
3. **On the second node**, as root:

   ```
   ./install.sh --with-db postgres --yes
   scp root@acme1:/root/acme-join-acme1.json /root/
   acme --ha-join /root/acme-join-acme1.json --node-name acme2
   ```

   It installs PostgreSQL there if it is missing, prepares it the same way,
   copies every row from the first node, and sets both directions up. The
   bundle also carries the key that opens the sealed secrets. The pages of a fresh
   node cannot do this step, because it needs root.
4. **On both nodes**, give the load balancer's address (see below):
   `acme --trusted-proxy 192.0.2.10/32`.

`acme --ha-status` (or *Settings → High availability*) then shows both nodes and
both directions of the replication.

## Watching it and stepping in

*Settings → High availability → Replication* and `acme --ha-status` show, for
each direction (coming in, going out): whether it runs, when the other side was
last heard from, how much is waiting to go over, and any errors.

| Pages                               | Command line                   | What it does |
|-------------------------------------|--------------------------------|--------------|
| *Pause it…*                         | `acme --ha-pause [both\|in\|out]` | Stops sending. Both nodes keep answering from their own database. What is written meanwhile waits (up to 16 GB) and goes over after resuming. |
| *Resume it*                         | `acme --ha-resume [both\|in\|out]`| Carries on from where it stopped. |
| *Read the tables again*             | -                              | Re-reads the list of published tables (after an upgrade that added one). |
| *Rebuild this node from the other…* | `acme --ha-resync`              | Makes a copy of this node's database, empties it, copies every row from the other node and sets both directions up afresh. |
| *Switch it off…*                    | `acme --ha-stop`                | Removes both subscriptions and their slots. Each node goes on alone; joining them again is a rebuild. |

The same guide, with the commands, is on the pages: *Settings → High
availability → Making it two, step by step* and *Looking after it from the
command line*.

## The link between the two databases: encrypted and checked (1.0.104)

Replication and every question one node asks the other's PostgreSQL go over
the network. *Settings → High availability → Replication* says how that link
is protected; when it is not encrypted and checked, the bar has a **Repair**
button. It works on a running cluster, without stopping anything:

1. The cluster gets an authority of its own (kept in the database, its key
   sealed with the cluster's key) and each node a certificate from it, for
   every name and address the other node reaches it by.
2. Each node's root helper puts the certificate into its PostgreSQL (data
   folder, `acme-ha.key` / `acme-ha.crt`), the authority into
   `/etc/pki/acme/ha-ca.pem`, switches `ssl` on with `ALTER SYSTEM` and reloads -
   PostgreSQL is not restarted. It then asks the server over TLS whether it
   answers with that certificate.
3. When both servers do, each node tries the other with `sslmode=verify-full`
   and only then moves its link over: `ha_tls` and `ha_tls_ca` in its
   config.json, and its subscription's connection (`ALTER SUBSCRIPTION ...
   CONNECTION`). Replication carries on from where it was.
4. When both links are on it, each PostgreSQL lets the other node in over TLS
   only: its line in pg_hba.conf goes from `host` to `hostssl` (the file as it
   was is kept beside it as `pg_hba.conf.acme-before-tls`).

The bar shows each node's step. A step that does not work stops there and
says why; nothing in use was changed by it - press *Repair again* once it is
put right. The daemon's own connection to its local PostgreSQL (127.0.0.1) is
left as it is; *Database → TLS* is about a database on another machine.

**It looks after itself.** Each node renews its certificate 45 days before it
ends (they last two years); the authority (twenty years) is replaced two years
before it ends, the old one trusted beside the new one until it runs out. Every
ten minutes, at start and after a copy of the database is put back, each node
checks that its PostgreSQL answers with a certificate of the cluster's
authority, that `/etc/pki/acme/ha-ca.pem` is there and that its link is on
verify-full, and goes through the steps again by itself when not - a node
reinstalled or joined again, a PostgreSQL set up anew, a certificate that ran
out while the machine was off. If a certificate did run out and replication
stopped, *Repair* still works: the other node is told over an encrypted but
unchecked connection, only to start the same steps.

Both nodes must run 1.0.104 or later, with `acme-web.path` (the root helper)
running - `install.sh --upgrade` puts it in.

**Switching it off.** *Switch TLS off…* in the green bar, or
`acme --ha-tls-off --yes`: the same steps the other way round - both
databases let the other node in without TLS too, both links go back to
*Database → TLS*, then the cluster's certificates leave both PostgreSQLs
(`ALTER SYSTEM RESET ssl, ssl_cert_file, ssl_key_file`, so `ssl` is again
what postgresql.conf says) and `/etc/pki/acme/ha-ca.pem` is removed. Nothing
is put back by itself until *Repair* is pressed again.

On the command line: `acme --ha-tls` shows how the link is protected, each
node's step and when its certificate ends; `acme --ha-tls-repair` does what
the button does (and starts stuck steps again). A node renamed or given a new
address: [renaming-and-readdressing.md](renaming-and-readdressing.md).

## Tuning PostgreSQL on every node (1.0.301, the window of 1.0.304)

Each node has a PostgreSQL of its own, and its settings (`ALTER SYSTEM`, kept in that server's
`postgresql.auto.conf`) are not replicated - logical replication carries the rows of the tables,
not the servers' own settings. *Settings → The database → Tuning* therefore shows every node:
each works out the settings for **its own machine** (its memory, processors and disk - two nodes
with different memory get different values) and publishes them every 10 minutes.

The window (as otp 1.0.377):

* **Both nodes, one after the other** - the order, the node holding the VIP address last (the
  address moves once, to a node already done), and **Put it in on both nodes**. What it will do
  is said in the window first (**Yes, put it in** / **No, leave it**).
* A card for each node: its machine, how many settings would change, what makes PostgreSQL
  restart, and **Only node** for that node alone. *The machines are not alike* when their memory
  differs by more than 15 % or their processors do.
* A tab for each node with its table: setting, now, for this machine, when it takes, why.
* While a node is tuned, its run in six steps - **Settings put in · Out of service · VIP address
  moved · PostgreSQL restarted · Replication back · Back in service** (two, when nothing needs a
  start), what it says, and *Next: node* once it is done. When this page's own database restarts,
  the window says so and carries on by itself.
* **This node only, with a password…** - the window of a single server, with Undo.

What each node does (asked through the database, one node at a time, never two at once):

1. its settings put in (with acme's own account, or the administrator given in the window -
   to the other node sealed with the cluster's key and taken out once it has answered);
2. where a setting takes only at a start, in a cluster: **maintenance on**; **waiting for the
   VIP address to move** to the other node (60 s at most - if it does not move, nothing is
   restarted, the node is back in service and the settings wait for the next start); 10 s for
   what was under way; **PostgreSQL restarted**; whether anything still waits for a start;
   **the replication both ways again** (5 minutes at most - otherwise the node **stays in
   maintenance**, and the next one is not asked); **maintenance off**;
3. 20 s back in service, then it asks the next node itself.

**Read again** (1.0.306, the look of otp 1.0.379 since 1.0.307) asks every node at once to work its
settings out anew: *Asking every node for its settings* with a chip for each node - *asking*, then
*answered* - and the card of a node not answered yet *Reading again - it works its settings out
now*; nothing is offered meanwhile. It ends by itself (*Every node read again just now*); a node
silent for 30 s is named, and its card keeps what it said last. Each card says when its node last
worked its settings out (*worked out 12 s ago*). The ask is in the events.

After a run (1.0.305, as otp 1.0.378) the window reads every node again until each has worked its
settings out anew - *Reading every node again after the run*, the node's card *Reading again* and
no button meanwhile (for ten minutes after the run at most). A node publishes its plan again at once
when its PostgreSQL started again or was tuned. `wal_buffers` left to PostgreSQL (`-1`, a 32nd of
`shared_buffers`, 64 kB to 16 MB) is written together with a changed `shared_buffers` - tagged
*with shared_buffers* - so that one restart is enough; set by hand in a configuration file, it stays.

Refused (and said by the button, HTTP 409 by the API) while another node is being tuned, while
an upgrade, a system update, a restart or a rebuild is under way, while the node is not heard
from, and - where it restarts - while no other node is in service, the replication is broken or
does not go both ways. Every step is in the events: who asked, from which node, how it ended.

## Who renews and deploys

Both nodes answer the pages, the API and DNS, but only one renews and deploys
the certificates at a time: the **leader**. `acme --status` (the `renewed by`
line), `GET /api/certs/overview` (`leader`) and the Prometheus gauge
`acme_cert_leader` say which, and an event says when a node took over. A
renewal or a deployment asked by hand runs on the node it was asked of.

- **Shared** (one database): the lease row `certs:leader` in `meta`
  (`{node, until, vip}`) decides. The leader renews it every 30 s; it runs out
  90 s after it was last renewed. It is taken and kept with one conditional
  statement (`INSERT` of a key that is not there, `UPDATE … WHERE v = <what
  was read>`), so of two nodes asking at the same moment exactly one wins. The
  node holding the VIP address takes the lease over from one that does not;
  any node takes it once it ran out. If the leader dies, the other leads
  within about two minutes (90 s for the lease, up to 30 s for its next look).
- **Replicated** (a database each): a lease row cannot decide, because each
  node reads its own copy of it, and a copy may be late or - while replication
  is paused or broken - not come at all: both would see the other's lease run
  out and both would lead, renewing the same certificate twice (two orders at
  the CA, and the same version made on both). So each node decides by a rule
  both reach on their own:
  1. the node that holds the VIP address leads;
  2. else the first by name of the nodes alive. A node is alive while its
     heartbeat (every 15 s) is younger than 45 s - and a node that sorts first
     but looks stale here is asked in **its own** PostgreSQL before it is
     given up (alive there while its heartbeat is younger than 120 s). So a
     paused or broken replication does not make two leaders: the second node
     still reaches the first one's database and sees it alive.

  Only the leader writes the lease row, which then only says who leads. A
  node that should lead waits while the row names another node and has not
  run out (that one lets it go at its next look and removes the row), so the
  two do not overlap when the first node comes back. If the leader dies (its
  daemon or its machine), the other leads within three to four minutes: 120 s
  until its heartbeat is stale in its own database, its lease run out in the
  copy here, up to 30 s for the next look.
- **On either**, a node trusts its own lead for 60 s after it last renewed it,
  so one that cannot reach its database stops before another may start.

It needs **the clocks of both nodes to agree** (chrony/NTP): the lease's end
and the heartbeats are times written by one node and read by the other.

## When a node is lost

- **Down for a while** (a reboot, a network cut, hours or days): nothing to do.
  The live node keeps what the other one misses in its replication slot, up to
  16 GB of changes. When the node is back, it catches up by itself.
- **Down for longer than that**, its slot is dropped by PostgreSQL. The status
  then says *lost - rebuild the other node*. Rebuild the node that came back:
  `acme --ha-resync` on it (or the button on its pages).
- **Reinstalled from scratch**: install acme, then `acme --ha-join` with a new
  bundle made on the live node (`acme --ha-bundle FILE`, or *Make the bundle…*
  on its pages). It joins the same way the second node did the first time,
  and takes the same slot number.

**Rebuild the node that was away, never the one that kept working.** A
rebuild replaces everything on the node where it runs. What was written there
and never reached the other node survives only in the safety copy the rebuild
makes first.

## A replication that is broken, or waits (1.0.197)

Replication is retried by PostgreSQL every 5 s for ever. Most of what stops it
goes by itself (a restart, a network cut). One thing does not:

- **Broken.** The storage of a node lost a write PostgreSQL had been told was
  safe - a host or a disk array switched off with its write cache not yet
  written, even after a clean shutdown of the machine. The log of that node then
  has a hole exactly where the other node stands, and its PostgreSQL says, every
  5 s: `could not find record while sending logically-decoded data: invalid
  record length at …: expected at least 24, got 0` (the other node: `could not
  receive data from WAL stream: ERROR: …`). Nothing comes over in that
  direction until the node that reads is rebuilt; the other direction goes on,
  so the node that writes has everything.
- **Waiting.** What a node writes has not been taken by the other for 3 min
  (`ACME_REPL_IDLE_GRACE_S`): it is kept for it and goes over once it is taken
  again.

How it is found: a slot not taken for 3 min, with the other node alive, is read
through (peeked - nothing is moved on) up to 64 MB from where the other node
stands, at most every 10 min (`ACME_REPL_PROBE_EVERY_S`). PostgreSQL refusing it
with one of the words above makes it broken; read again, or taken again, makes
it well. The node that reads learns it from the other node's health row, read
from that node's database.

What it says:

- Settings → High availability: a red card *Nothing comes over from A to B* -
  both directions drawn, what PostgreSQL said, and **Rebuild B from A…**. On A's
  pages that button asks B to rebuild itself (written straight into B's
  database: replication is what does not go). B does it only when what comes
  into it really does not go - otherwise it refuses, and says so. Its progress
  shows on A's card. On B's pages it is the usual *Rebuild this node from A*.
- The replication rows say *broken - rebuild …* or *not taken for 12 min*;
  *Errors - what?* says BROKEN for these words, no longer "nothing to do".
- `acme --ha-status` on either node: `the replication from A to B is BROKEN`, and
  the commands to run on B.
- One event and one alert (and, if the Jira helpdesk is on, one ticket for
  the replication) - not a line every 5 s. The errors coming in are
  said once, then at most every 30 min with their count
  (`ACME_REPL_ERR_EVENT_EVERY_S`).
- Replication counts as not healthy while broken or waiting: an upgrade is not
  started over it, the alerts and the monitoring say it.

By hand, on the node that reads (B):

```bash
acme --maintenance on --why "rebuild from the other node"
acme --ha-resync --yes
acme --maintenance off
```

Then `acme --ha-status` on both (`taken`, a few bytes behind) and `acme
--ha-compare` (*both nodes hold the same rows*). And look at the storage: the
battery of a RAID controller, a disk array or NAS that may say written before it
is. Data checksums ([the-database.md](the-database.md)) tell you if a table was
hit too.

Before 1.0.197 the rebuild's last step tried the other node's subscription to
this node from this node, over this node's own address - refused by a
`pg_hba.conf` that lets only the other node in (`no pg_hba.conf entry for host
"<this node>"`), and the rebuild stopped there with one direction missing. It
is tried over 127.0.0.1 now, where only the account's password and the
database count. A line added to `pg_hba.conf` for this node's own address as a
way round can be taken out again.

## Building it - shared (both nodes open one PostgreSQL)

1. **Move the database to PostgreSQL first**, as in step 1 above.
2. **On the first node**, as root:

   ```
   acme --ha-setup --ha-shared --ha-peer 192.0.2.12 --node-name acme1
   ```

   If PostgreSQL runs on this machine, this command:
   - makes it listen on the network,
   - adds a `pg_hba.conf` line for the second node (this database, this
     account, `scram-sha-256`),
   - opens TCP 5432 in firewalld for that one address,
   - and restarts PostgreSQL after asking.

   It then writes `/root/acme-join-acme1.json` and prints the passphrase, once,
   and `"ha_mode": "shared"` into this node's config.json. For a PostgreSQL
   elsewhere, give its address as the second node will reach it:
   `--ha-db-host`.
3. **On the second node**: install acme, copy the bundle over and run
   `acme --ha-join /root/acme-join-acme1.json --node-name acme2`. Instead of the
   last command you can press *Join a cluster…* on the second node's own
   pages. It writes the database, `"ha_mode": "shared"` and the node's name
   into its config.json. From then on, sign in with the cluster's accounts.
4. **On both nodes**: `acme --trusted-proxy 192.0.2.10/32`.

## When the nodes lose each other (split brain, 1.0.14)

Two replicating nodes that cannot reach each other each take the other for gone:
both lead (a certificate renewed twice, an own authority signing on both halves),
the wrong passwords are counted on each half apart, and what is changed on each
half goes its own way. The card *When the nodes lose each other* on this pane
(the same card as otp's) chooses who goes on while they are apart - both (as
before, the default), the node that still reaches its arbiter (its default
gateway, or addresses given - tried from every node before it is saved), or the
preferred node alone - and what holds meanwhile: renewals only on the preferred
node, half the tries, changes only on the preferred node, an alert and a report.
A node that steps aside does not lead, its DNS server goes quiet, the VIP address
and the load balancer's /healthz go to the other node; its pages stay. With the
defaults nothing of it runs - no question to the other node, no ping, nothing
written. `acme --split` shows it on the command line. All of it:
[split-brain.md](split-brain.md).

A node **put back to a snapshot** of its virtual machine (VMware, Hyper-V, Veeam without
an agent) or to a disk backup comes back behind what the other node already took from it,
and the databases drift apart quietly. Since 1.0.185 each heartbeat is a link of a chain the
other node checks: both nodes find it within a minute and say it everywhere (Settings → High
availability → *Snapshots and disk backups*, the problem on every page, an event, the alerts,
`acme --ha-status`, `/healthz?check=all`); the node is then rebuilt from the other. All of it,
and what a snapshot is worth on one server: [snapshots.md](snapshots.md).

Since 1.0.21 (as otp 1.0.224-1.0.227): the report waits for the other node's
rows to come over (its state row written after it found this one again, 10 min
at most) and counts only this time apart; with *Only the preferred node*, the
preferred node's database refusing (PostgreSQL shutting down or starting up, or
refusing while its machine answers on 443, 22 or 80), its maintenance, or its
clock's step aside (while its row is fresh) let the other node go on; a node
that steps aside is silent at once; and in every mode the question before a
code, held off after the other database did not answer, is asked again every
2 s and its hold lifted the moment it answers.

## The clocks of the nodes (gray failures, 1.0.21)

A node whose clock is off answers, and wrongly: codes of the second step that
are right are refused, its heartbeat and its lease look dead or alive for ever
on the other node, the pauses after wrong tries are off with it - and it keeps
the VIP address. *Settings → Time → The clocks of the nodes* (otp's card):
each node measures itself against the time servers (SNTP, apart from chrony)
and the other node's database server clock, warns, and - chosen - steps aside
while the other node is well (never both), corrects the codes, the heartbeats
and lease, and the pauses. By default nothing of it runs. All of it:
[clock-guard.md](clock-guard.md).

## The load balancer

Two ways for the pages: the built-in **VIP address** (one address,
active/standby, keepalived - [tls-and-vip.md](tls-and-vip.md)), or a **load
balancer of your own** - HAProxy, nginx, Apache, F5, NetScaler, LVS, with
health checks that really look at each node: [load-balancers.md](load-balancers.md).
Step-by-step procedures for every situation (a node down, lost, rebuilt,
leaving the cluster): [operations.md](operations.md).

- **HTTPS**: round robin to both nodes on 443. No stickiness is needed. For the
  health check use `GET /healthz`: it answers `200 ok up` while the node and
  its database work, and `503` when they do not.

  The nodes must see the address of whoever is signing in, not the
  balancer's: every sign-in limit and allow list is per address, and behind
  a balancer that hides it everybody shares one - five wrong passwords from
  anybody lock out everybody for a quarter of an hour. So either end TLS on
  the balancer and pass `X-Forwarded-For` (`mode http`, `option forwardfor`),
  or pass TLS through with the PROXY protocol. `mode tcp` alone carries no
  address at all, and `acme --trusted-proxy` then has nothing to read.

  Ending TLS on the balancer (the nodes keep their own certificate behind it):

  ```
  frontend acme_https
      bind :443 ssl crt /etc/haproxy/acme.pem
      mode http
      option forwardfor
      default_backend acme_nodes

  backend acme_nodes
      mode http
      balance roundrobin
      option httpchk GET /healthz
      http-check expect status 200
      server acme1 192.0.2.11:443 check ssl verify none
      server acme2 192.0.2.12:443 check ssl verify none
  ```

  Passing TLS through, with the PROXY protocol:

  ```
  frontend acme_https
      bind :443
      mode tcp
      default_backend acme_nodes

  backend acme_nodes
      mode tcp
      balance roundrobin
      option httpchk GET /healthz
      http-check expect status 200
      server acme1 192.0.2.11:443 send-proxy-v2 check check-ssl verify none
      server acme2 192.0.2.12:443 send-proxy-v2 check check-ssl verify none
  ```

  and the nodes told so - acme writes the PROXY-protocol lines into nginx itself
  (1.0.128), each node's root helper on its own (this node's server and the VIP
  address's, IPv4 and IPv6; `nginx -t`, put back when refused; port 80 never):
  `acme --set web_proxy_from=192.0.2.10/32 --set web_proxy_header=proxy_protocol
  --set web_proxy=1`, once for both nodes (or *Settings → Firewall and access*).
  With send-proxy the health check needs `check-send-proxy` as well, or it is
  refused by nginx. The nodes' own checks keep working without it: 127.0.0.1 and
  ::1 get a 443 line of their own without the PROXY protocol, and the look at the
  other node's `/healthz` while the nodes are apart sends `PROXY UNKNOWN` first.

  **Passed through, the balancer publishes the administration too** - it cannot
  see the paths. What keeps `/admin/` from the internet is then *who may reach the
  administration pages* on the nodes, judged by the client's address from the
  PROXY protocol; without the PROXY protocol it is judged by the balancer's
  address, and a balancer in your own networks lets everybody in. Details, and the
  certificate sign-in's own port (passed through, with
  `certlogin_proxy_protocol=1` when 443 is ended on the balancer):
  [load-balancers.md](load-balancers.md#is-the-administration-published-through-the-balancer).

## SELinux in a cluster (1.0.120)

SELinux is each machine's own: every node has its own mode, its own module (`acme_server`, and
`acme_local` with what was put right on it), its own refusals and fixes. *Settings → SELinux* shows
one node at a time (a pill for each node) and asks only the node shown - a fix names the ids that
node found, and its own root helper works out what to do; an id of one node is refused on the other,
and nothing of it is a setting that goes to the other node. Under enforcing, what the cluster needs
is covered by acme's module and shows on the card when it is refused: keepalived's check
(`/usr/libexec/keepalived/acme-vip-check`, `keepalived_unconfined_script_exec_t`), PostgreSQL's
replication (the other node's port as `postgresql_port_t` when it is not 5432; reading
`/etc/pki/acme/ha-ca.pem` for the encrypted link). **One node at a time**: a step of SELinux is
refused while the other node is in the middle of one - make one node ready or enforcing, look at
this page (both nodes answer, the replication runs, the VIP address holds), then the other. See
[selinux.md](selinux.md).

## What it does not do

- **Replicated: a code is used up on one node, and the other learns of it a
  moment later** - normally well under a second. An administrator's code asked
  on both nodes in that moment, or on both halves of a split network, can be
  accepted twice. An app code lives 30 seconds at most, so the risk is small,
  but it is there. The shared layout does not have it.
- **Replicated: cut in two, both nodes may lead.** With the network between
  them cut (each answering, neither reaching the other's PostgreSQL), each
  takes the other for dead and leads, and a certificate may be renewed and
  deployed twice - a CA's rate limits count both. Without a third machine a
  cut cannot be told from a dead node; the VIP address (keepalived) has the
  same limit. A paused or broken replication alone does not do this.
  What the nodes do then - which one goes on, renewals only on one of them, the
  tries, changes, a report - is chosen on *Settings → High availability → When
  the nodes lose each other* (1.0.14): see [split-brain.md](split-brain.md). By
  default nothing of it runs, as before.
- **Replicated: a renewal by hand on the node that does not lead**, while
  the leader renews the same certificate, makes the same version on both;
  the same one of the two is kept on both, the other node's certificate
  lost. Renew a certificate by hand on the leader, or one node at a time.
- **Replicated: the same row changed on both nodes at the same moment.** A row
  made on both nodes under the same name (a certificate, a target, a source,
  an account, a meta key, a setting) or the same key of several columns (a
  certificate's version, an authority's serial) does not stop the
  replication: the same one of the two is kept on both. A setting changed on
  both keeps the later change on both. Anything else (a certificate's
  options, a target's address) ends up as whichever change arrived last on
  each node - change those on one node at a time. New rows never collide on
  their numbers: one node numbers odd, the other even.
- **Replicated: send a person's requests to one node** where the balancer
  can (sticky by source address): a sign-in or a certificate added on one node
  reaches the other a moment later, and the next page asked of the other
  node in that moment does not know it yet.
- **Shared: it does not make PostgreSQL highly available.** If the database runs
  on node 1, node 1 is the one machine that must stay up. Use the replicated
  layout, or a PostgreSQL cluster (Patroni, or a managed one) given with
  `--ha-db-host`.
- **Copies and dumps stay on the node that made them.** Each node lists the
  ones on its own disk. In the replicated layout each node makes its own
  nightly dump. Restoring a dump is refused while replication runs: switch it
  off, restore on one node, rebuild the other from it.
- **Upgrade both nodes to the same version** - one at a time, each taken out
  of service first: *Settings → Upgrades* does it by itself, or by hand with
  `acme --maintenance on` and `install.sh --upgrade` on each node in turn.
  [upgrades.md](upgrades.md) says how, and how to upgrade the operating
  system. The node list shows any mismatch. While it runs every page shows
  the cluster's upgrade in a band, a row for each node, whichever node answers
  (1.0.120 - [the pages during an upgrade](upgrades.md#the-pages-during-an-upgrade)).

## Tested

`test/test_ha.py` sets both layouts up on one machine with the wizards above
(two daemons with their own folders, ports and names; the VIP address off):
one PostgreSQL for *shared*, two PostgreSQL clusters (5432 and 5433, two nodes
on one machine: the second's `db_port` set before the join, the first given
`--ha-peer-port 5433 --ha-address 127.0.0.1`) for *replicated*. It checks
that one node leads and both say so, that four certificates made on either
node are renewed once each, by the leader, and seen on both, that both DNS
servers answer the same TXT record, that one node numbers odd and the other
even, that with replication paused both ways the second node still does not
lead (a certificate made there waits for the first), and that the other node
takes over when the leader is killed. Each part is skipped when its
PostgreSQL is not there.
