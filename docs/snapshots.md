# Snapshots and disk backups of the virtual machine

Veeam (agentless), VMware snapshots, Hyper-V checkpoints, Proxmox/KVM snapshots, a SAN snapshot of the
volume - anything that copies a whole disk of a running machine at one moment. What becomes of acme when
the machine is put back to such a copy, on one server and in a cluster, and what acme does about it
(1.0.185).

## In short

| | One server | A cluster of two nodes |
|---|---|---|
| A snapshot as a backup | **Yes** - consistent after a restore | Yes, for losing a whole machine - see below |
| Putting one machine back | Fine: it is as it was at that moment | **That node must be rebuilt** from the other one |
| Found by acme | - (nothing to find) | **Yes, by itself**, within a minute of the node coming back |
| Needed in the backup tool | Nothing: no pre-freeze script, no application-aware mode | The same |

## One server

A snapshot of all the machine's disks taken at one instant is **crash-consistent**: to the database it is
the same as the power going off at that instant. Every engine acme uses comes back from that whole:

- **SQLite** (the default, `/var/lib/acme/acme.db`): written in WAL mode. A transaction is in the copy
  entirely or not at all; the first open after the restore takes what was whole and drops what was
  half-written.
- **PostgreSQL** and **MariaDB** on the same machine: their own crash recovery (the write-ahead log, the
  redo log) at the first start, as after a power cut. acme never switches their safety off (no
  `fsync=off`).
- **The key** that opens the sealed secrets and private keys (`/var/lib/acme/secrets.key`) is on the same
  disk, so it is in the same snapshot - a restored machine opens its own keys. The settings
  (`/etc/acme/config.json`) are written beside themselves and renamed over, flushed to the disk first: a
  snapshot never holds half of the file.
- **The guard against writes to the database** keeps its counter on the same disk: a whole machine put
  back is consistent with it.

What the restored machine does **not** have is what happened after the snapshot. For a certificate
manager that means:

- **Certificates renewed after the snapshot** are gone from the database, though they were already
  deployed to the servers. The tests of those certificates show a mismatch (the server sends a newer one
  than acme knows) until the certificate is renewed and deployed again - *Renew now* puts it right at
  once. Nothing is lost on the servers.
- **Revocations** made by acme's own authorities after the snapshot, and the CRL numbers since, are gone:
  revoke those certificates again (*Events* say which). Serial numbers are random, so a certificate issued
  again never collides with one issued before.
- Settings saved, accounts changed and sign-ins since: as they were at the snapshot.

Tested on this release (`test/test_snapshots.py`): a copy of the disk made at one instant while the
database was being written, more written after it, the writer killed, the copy opened - the database's own
integrity check passes and its contents are exactly those of the moment of the copy, with no half of a
transaction. PostgreSQL and MariaDB rely on their own crash recovery, which is what they are made for.

If the database is **on another machine** (an external PostgreSQL or MariaDB,
[external-database.md](external-database.md)), a snapshot of the acme machine does not contain it. Back
the database up on its own, and keep the key file: without it the private keys in a restored database
cannot be opened ([backup-and-recovery.md](backup-and-recovery.md)).

## A cluster of two nodes

Each node has its own PostgreSQL, and the two keep each other up to date by logical replication: each node
sends what is written on it, and remembers how far the other node has **confirmed** it
([high-availability.md](high-availability.md)).

When one node is put back to an older copy of its disk, its database is older than what the other node has
already confirmed. Nothing sends the gap again:

- what was written on that node after the snapshot is gone from it, though the other node has it;
- what the other node writes from now on partly fails to come over (rows it changes that the old copy does
  not have, keys that collide with rows written again since);
- the two databases **drift apart quietly** - replication itself reports nothing wrong.

**The only repair is to rebuild that node from the other one**: its tables emptied and every row copied
over, both directions of replication made afresh. That is one button (or command) and takes seconds to
minutes, depending on the number of rows.

### acme finds it by itself (1.0.185)

Every node writes a heartbeat every 15 seconds, which replication carries to the other node. Since 1.0.185
each heartbeat is also a link of a **chain**:

- a count that only ever goes up, and a short hash made from the previous link's hash and a fresh random
  value - so no two machines, and no two runs of the same machine, ever make the same chain;
- the last 40 links;
- what this node last saw of the other node's chain, and what it found of it.

A node put back to a snapshot comes back with an old link. It cannot know that by itself - its disk says
all is well - but the other node can, and the other node's own heartbeat tells it so:

- **Behind**: the other node has already seen a higher count from it than it has now.
- **Another branch**: the other node saw the same count from it with a different hash (the snapshot's
  machine went on and wrote other links than the ones seen).
- The other node sees the count go **down**, or a link that does not follow from the ones it saw.

A finding is held for 35 seconds before anything is said, then said until the node is rebuilt. A node
also reads the other node's heartbeat **straight from the other node's database** (once a minute), so that
it does not depend on replication alone - which a node put back breaks - to hear about itself.

What is **never** taken for a snapshot - each of these is in the tests:

- a restart of the daemon, of the database, of the machine (the chain is on the disk and goes on);
- replication paused or broken in either direction or both, for any time - and resumed;
- the other node away for hours;
- a rebuild of a node (the pages' button, `acme --ha-resync`, joining a node), and a copy restored with
  acme's own **Restore** (`acme --restore`): both start a new chain on purpose, and the other node takes
  it as one;
- a node of a version before 1.0.185 (it has no chain, and is not judged);
- one server, or two nodes sharing one database: nothing of this runs.

### What you see

- **Settings → High availability → Snapshots and disk backups**: a card with both nodes' chains as the
  other node checks them. Green while all is well. When a node went back: what was found, the heartbeat
  counts, how much at least is missing, and the steps, with the button **Rebuild this node from …** on the
  node that went back.
- The problem on top of every page, an event (kind `ha`, level `error` - sent on to the SIEM like every
  event), and the mail of the alerts (with *The nodes* switched on).
- `acme --ha-status` on either node says it, with the command to run.
- `/healthz?check=all` answers `503 degraded: this node went back to an older copy of its disk` (or *the
  other node …*), for a load balancer or a monitor that reads it.

### When a node finds it went back

Chosen on the card, for both nodes at once (`snap_mode`):

- **Warn** (`warn`, the default, and what every earlier version did): all of the above; both nodes go on
  renewing and answering.
- **Step aside until rebuilt** (`step`): also takes the node that went back out of service - no renewals
  or deployments there, acme's DNS server silent there, the VIP address and `/healthz` to the other node -
  **only while the other node answers**, so never both. It ends by itself once the node is rebuilt.

### What to do

On the node that went back, either on the card (**Rebuild this node from …**) or:

```bash
acme --maintenance on --why "put back to a snapshot"
```

```bash
acme --ha-resync --yes
```

```bash
acme --maintenance off
```

Then `acme --ha-compare` on either node says the same (differences only in the events and the logs,
which grow all the time, are fine), and the card turns green.

If you know better - the node was rebuilt by other means, or it was not put back at all - the card has
**It was not put back…** (asked twice), which starts both chains afresh and writes it down as an event.

### Restoring both nodes from snapshots (disaster recovery)

The two snapshots are from different moments. **Never start both restored machines at the same time.**

1. Restore the node with the **newer** snapshot and start it alone. It works as a cluster of one.
2. Restore (or install) the other node with its network off, start it, and rebuild it from the first one:
   `acme --maintenance on`, `acme --ha-resync --yes`, `acme --maintenance off`.
3. `acme --ha-compare` - the same.

Watch for **Veeam Instant Recovery** and similar: it starts the machine by itself, network and all. Start
such a restore with the network disconnected, or do the rebuild of step 2 right after.

### What to use the snapshots for

- In a cluster, a snapshot of each machine is a good backup **for losing a whole machine**: restore it,
  then rebuild it from the other node as above.
- For getting data back (a certificate taken away by mistake, a setting), use acme's own copies - on each
  node, in *Settings → The database*: they are restored without breaking the cluster
  ([backup-and-recovery.md](backup-and-recovery.md)).
- For one server, a snapshot is a full backup by itself. Keep acme's own copies too: they are small, they
  can go off the machine ([remote-backups.md](remote-backups.md)), and they restore single things.
