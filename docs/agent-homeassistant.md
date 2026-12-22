# The agent in Home Assistant (1.0.222)

Home Assistant OS (and Supervised) runs everything as apps; there is no console to install a
package on. acme's agent comes there as the app **acme agent** - the same `acme_agent.py` as on a
Linux server (its two sides, its policy, its signed jobs, its self-update), with a hook for Home
Assistant (`acme_agent_ha.py`) and a panel in Home Assistant's side bar.

In acme it is an agent like any other, with a target kind of its own - **Home Assistant with
acme-agent** (`agent_homeassistant`), beside *Server with acme-agent* (Linux) and *Windows server
with acme-agent*. Its badge says **Home Assistant**; its deployments, tests, discovery, policy
designer, fleet, alerts, anomalies and updates are the ones of every agent. A company enrollment
code makes a Home Assistant that enrolls this kind of target (a team that takes Linux agents and
not this kind: a Linux agent's target, as before).

## Updates

* **From acme** - Agents → *Update* (or *Update all agents*), as on Linux: the signed agent package
  is sent, checked against the release key and written to the app's data (`/data/lib`); both
  sides start again. It needs `allow self-update`.
* **From Home Assistant** - a new release of acme is a new version of the app: Home Assistant
  offers its update under Settings → Apps. The app takes the newer of its own program and the one
  acme sent.

## Install

1. **Settings → Apps → Install app → ⋮ → Repositories**: add
   `https://github.com/falco81/ACME#ha-addon`.
2. Install **acme agent**, start it, and open **acme** in the sidebar.

## Join acme

In acme: **Agents → Add an agent** (or a target's card) gives a join code. Paste it into the
panel's *Connection to acme* and press **Join acme**. The panel shows the agent's fingerprint:
confirm the same in acme. The agent connects out to acme (nothing listens here for it).

## The policy

The panel's *Policy* is the same file as on every other server. **Add the lines for Home
Assistant** puts in what the certificates of Home Assistant need:

```
allow file /ssl owner=root:root mode=0600
allow unit ssl restart
allow unit core restart
allow unit addon:core_nginx_proxy restart
allow discover
allow probe local
allow self-update
```

Lines acme asks for (`acme-agent allow ...`) can be pasted as they are. The panel's policy has
three views: **Entries** (each entry with *Take away*, and *Add an entry* - a menu of the kinds of
entries with their fields), **Commands** (paste `sudo acme-agent allow ...`, `deny ...`,
`audit on` ... and run them) and **Text** (the whole file).

Everything acme shows for a Home Assistant agent - the lines a deployment needs, discovery,
*Watching this agent*, the Fleet's commands and drift, the policy designer's output, its
templates *Home Assistant* and *NGINX SSL proxy app* - is written the same way as for any server
(`sudo acme-agent ...`) with a note that it goes here: the panel's *Commands* or the terminal.
Both also take the designer's *One block to paste* (`sudo acme-agent policy apply - <<'EOF'` ...
`EOF` - it puts the whole policy in place) and `allow file DIR --owner U:G --mode M`.
Units are `core` and `addon:SLUG` as they are (no `.service`), and two files of one folder need
one line.

### In Home Assistant's terminal

The terminal (the app *Terminal & SSH*) is a container of its own. The app puts
`/config/acme-agent` there (and `/config/.acme-agent`, its address and token - root's alone).
Once after the terminal starts:

```
/config/acme-agent setup
```

Then `acme-agent ...` and `sudo acme-agent ...` work there as on any server: `allow`, `deny`,
`limit`, `require`, `audit on|off|show|verify`, `policy show|check`, `policy apply -` (the
policy on its input, as acme's *One block to paste* gives it), `status`, `version`,
`fingerprint`. The app takes them only from Home Assistant's own network (172.30.32.0/23) with
that token. Joining, leaving acme and the https switch are in the panel.

- `unit core` is Home Assistant itself: restarted only when its configuration passes its own
  check.
- `unit addon:SLUG` is an app (the NGINX Home Assistant SSL proxy is `core_nginx_proxy`).

## HTTPS for Home Assistant

Once acme has deployed the certificate to `/ssl` (`fullchain.pem`, `privkey.pem`), the panel's
*HTTPS for Home Assistant* sets how Home Assistant is reached. The card shows what is in place
now, and three choices, each with what it puts on ports 443, 80 and 8123:

- **http on port 8123**: no https, Home Assistant as it came; the NGINX app stopped and left off
  at the next start of the machine.
- **https through the NGINX proxy app** (recommended): the app is installed and set up (port 443,
  port 80 sent on to https), Home Assistant trusts it. A renewal restarts only the proxy. Port
  8123 stays open on Home Assistant 2026.8 and later; on an older one it can be closed (the
  card offers it only there).
- **https by Home Assistant itself**: Home Assistant on port 443, port 80 sent on to https by
  this app, port 8123 closed. A renewal restarts Home Assistant.

The domain is asked only for https. One button does what is chosen ("Switch to https through
NGINX", "Back to http on port 8123", ...); it reads "This is how it runs now" when nothing would
change. Home Assistant restarts once (about half a minute); when it does not come back as
chosen, everything is put back by itself. The last switch is shown with its steps and their
times.

The domain must be one the certificate in `/ssl` holds - another is refused before anything
changes. Only another name on the proxy restarts just the NGINX app. Between the two https
choices the ports are handed over in order: to *Home Assistant itself* the NGINX app is stopped
before Home Assistant starts on 443, to *NGINX* it starts after Home Assistant has left 443. When
the panel loses Home Assistant during a switch (it restarts, or answers on another address
afterwards) it says so and offers the new address.

Home Assistant 2026.8 and later keep this setup in `.storage/http` (the `http:` block of
`configuration.yaml` is read once and then left unread - `yaml_migration_done`). On such a Home
Assistant the agent writes it there: the file changed (the one before kept) and Home Assistant
restarted once - never while the Supervisor runs another job on it; its restart is watched for
up to 10 minutes and the file put back when it does not come back or does not answer on https.
`configuration.yaml` is not touched then; an `http:` block written there before (1.0.231) does
nothing and may be deleted.
Only the proxy's own settings are changed there, the rest is kept; *close port 8123* is not
done on such a Home Assistant (it does not start its http with a listening address written
there), port 8123 stays open.
An `http:` block the agent wrote into `configuration.yaml` before (marked `# acme-agent`, only its
keys) is taken out when the agent starts on such a Home Assistant - the repair *HTTP YAML
configuration is ignored after migration* then goes away.

The address in the Companion app and in Settings → System → Network then is `https://NAME`.

## Deployments

Two presets of a deployment are for Home Assistant:

| Preset | Files | After the files |
|---|---|---|
| **Home Assistant - whatever serves /ssl** (the default) | `/ssl/fullchain.pem`, `/ssl/privkey.pem` (0600) | `ha ssl restart`: only what reads the files now - Home Assistant (checked first) when it serves https itself, the NGINX proxy app when it runs, nothing while Home Assistant is on http |
| **Home Assistant** | `/ssl/fullchain.pem`, `/ssl/privkey.pem` (0600) | `ha core restart` - checked first |
| **Home Assistant - NGINX SSL proxy app** | the same | `ha apps restart core_nginx_proxy` |

The agent reads `ha core restart|reload` and `ha apps restart|reload SLUG` as its units `core` and
`addon:SLUG` (no shell runs). A restart of Home Assistant waits until its API answers again; an
app's until it is *started*. Discovery finds Home Assistant (its `http:` settings, its port, its
files) and the NGINX proxy app (its domain, its files, whether it runs) and offers the matching
deployment and an https test on 443.

Home Assistant and its NGINX proxy app read the same two files in `/ssl`, and only one of them
serves https at a time - so discovery shows them as **one card** with one deployment (*whatever
serves /ssl*), each service marked *serves /ssl now* or *does not read /ssl now*. There is no
*Own deployment* for either: two deployments of the same files would overwrite each other. A
switch in the panel (http → the proxy → Home Assistant itself and back) needs no change in acme:
the next renewal restarts whatever serves then, and a stopped proxy app is never started by it.
If Home Assistant's own https reads other files than the proxy (`ssl_certificate` elsewhere),
they are two cards as before. The policy line is `allow unit ssl restart`.

## How the app is built

* `deploy/ha-addon/` holds the app's templates (`repository.yaml`, `config.yaml`, `build.yaml`,
  `Dockerfile`, its icon and logo); `tools/ha_addon.py build OUT` fills in the release's version
  and the SHA-256 of its signed agent package.
* Home Assistant builds the app on itself (Alpine base image of Home Assistant, Python 3): the
  Dockerfile downloads `release/acme-agent-VERSION.tar.gz` from GitHub and checks its SHA-256
  before it unpacks it.
* The app keeps its program in its own data (`/data/lib`): a self-update from acme survives a
  restart of the app. Its configuration, keys and state are in `/data` too (a backup of Home
  Assistant takes them).
* One process (`acme-agent ha run`) starts the root side, the network side (as the account
  `acme-agent`, without Home Assistant's token), the panel (only from Home Assistant's ingress,
  POST with its own header) and the redirect of port 80, and starts again any of them that ends.
* The app needs `hassio_role: manager` (to restart Home Assistant and apps, install the NGINX
  app), `host_network` (ports 80 and 8446) and `/ssl` and Home Assistant's configuration mapped.

The app's repository is the branch `ha-addon` of acme's repository: Home Assistant clones it,
and the main branch (with every release) is too big for that.

## Tested how

`test/test_agent_ha.py` runs the agent with the hook against a stand-in Supervisor (its API as
Home Assistant documents it) and a TLS server in place of Home Assistant: units, policy lines,
configuration.yaml edits (a block, an `!include`), the https switch both ways with the rollback,
NGINX installed and set up, discovery, the panel, the redirect and the whole app process (root
side, network side under its own account, restarts). It has not run on a real Home Assistant
OS, and the app's image was not built here.

## How the switch knows Home Assistant runs

The agent asks Home Assistant's own http on this machine (the app runs on the host's network,
as Home Assistant does): `GET /manifest.json` on its port, then 8123 and 443. It never asks
through the Supervisor (`/core/api/`): the Supervisor refuses that to an app without
`homeassistant_api` whether Home Assistant runs or not. An answer of the NGINX proxy app
(`Server: nginx`) does not count. A switch stops Home Assistant, writes `.storage/http`, starts
it and waits until it answers - about 20 seconds.

A switch back to http stops the NGINX proxy app and sets it not to start with the machine
(`boot: manual`); a switch to the proxy sets it back (`boot: auto`).

## When a switch hangs

`acme-agent debug` in Home Assistant's terminal shows what the https switch does now: its
steps with their times, the line of the agent its thread waits on, the Supervisor's jobs on
Home Assistant, whether Home Assistant's API answers, the NGINX app, the http setup
(`.storage/http`) and how port 443 answers. It changes nothing and shows no secrets.
