# The fleet of target agents (1.0.138)

**Settings → Agent fleet** shows every server with acme-agent at once: how healthy each is, the
**policy templates** they should follow and how far each has drifted from its template, the
**versions** and **updates in rings**, and the **certificates found on the servers that acme does
not manage yet** - each taken over with a preview of what happens. And acme-agent comes as a
**pod for Kubernetes** that writes `kubernetes.io/tls` Secrets.

Nothing of it changes what an agent may do: a template, like a design
([target-agent.md](target-agent.md), *Designing the policy*), is documentation - acme never sends
a policy, root writes it on the server. An installation that uses none of it is as before: no
group, no template followed, no rollout, the pages of Target agents unchanged.

## The page

* **The hero**: the fleet's health as a ring (green answers and nothing to look at, amber to
  look at - its policy blocks a deployment, its certificate ends within 14 days, its server needs
  a look, it drifted from its template -, red not heard from or refused, grey not joined yet),
  what needs a look as tiles (a click opens the view), the agents by kind (Linux, Windows,
  Kubernetes) and the **versions** as a chart: the one acme offers green, older ones amber, with
  their share.
* **Groups** - a card a group: its health ring, its members as avatars (a click opens the
  agent's target), the template its agents follow and how many drifted, its versions, and the
  actions on all its agents: **Ask now**, **Update** (only where a newer agent is offered),
  **Compare** (the drift view). The agents in no group have a card of their own. *New group* and
  the pencil (a full administrator): name, colour, note, the template, the **canary ring** (one
  group at most), its members (found by name, host, version).
* **Agents** - every agent with its state, version (*newer offered*), groups and template
  (*matches*, *drifted*, *not asked yet*, *other platform*); filtered (in trouble, to look at,
  drifted, to update) and searched. Choose some (or all shown) for **Ask now**, **Update**,
  **Compare with the template**, **Template…** (the template each of them follows) and **Add to a
  group…**.
* **Templates** - the built-in ones and the administrators' own, each with its lines, how many
  agents follow it, **Copy** (the policy file), **Open in the builder…** and (own ones) *Delete*.
* **Updates** - the versions, and **an update in rings** (below).
* **Not managed** - the certificates discovery found (below), the most urgent first.

The page asks again every 30 seconds while it is shown; the view chosen is remembered in the
browser.

## Policy templates

A template is a whole policy for one kind of server. **Built-in** (made from the policy builder's
own templates - the same folders, owners, modes, units and tests as the deployment presets):

| Template | For | What it allows |
|---|---|---|
| nginx web | Linux | `/etc/nginx/ssl`, `nginx.service` reload, `nginx -t`, a test of what it serves |
| Apache (RHEL, Rocky, Alma) / Apache (Debian, Ubuntu) | Linux | the preset's folder, `httpd` / `apache2` reload, the config tests |
| HAProxy | Linux | `/etc/haproxy/certs`, reload, `haproxy -c` |
| Postfix + Dovecot | Linux | both folders, their checks and reloads |
| Exim, OpenLDAP, PostgreSQL | Linux | the preset's folder, unit and test |
| IIS | Windows | the machine store, every site's https bindings (`allow iis *`) |
| Remote Desktop | Windows | the machine store, the listener |
| IIS + Remote Desktop | Windows | both |

**Your own**: in the policy builder (the agent's card → *Design its policy…*), **Save as a fleet
template** (a full administrator) keeps the policy clicked together under the title given - the
same title again saves a new version of it (the last ten kept). Its text is read as the agent
reads a policy file: a line it would not read is refused. A template saved through the API
without the builder's state gets one made from its lines.

**In the builder** (1.0.148, a full administrator): **New template…** on the Templates view opens
the policy builder with no agent - every section (templates, folders, units, tests, scripts,
what it deploys, limits …; not *What the deployments need*, there is no server), its checks and
its output - with *Platform* Linux / Windows (the other platform starts again) and, in place of
the design card, the template's title and note and **Save the template**. **Edit…** on a template
of your own opens it there (the platform fixed); each save is a new version, a changed title
included. Saved, its text is read as the agent reads it: a line it would not read is refused.

**Policy lines / acme-agent commands** (1.0.147) above the cards: the cards' lines - and what
*Copy* copies - as the policy file, or as the commands that write the same entries on the server,
one each, without sudo (a root shell; an elevated prompt on Windows): `allow file DIR
owner=U:G mode=M` is `acme-agent allow file DIR --owner U:G --mode M` (Windows `readers=` is
`--readers`), a script `acme-agent allow script PATH` (its SHA-256 read there), `audit chain` is
`acme-agent audit on`, any other entry `acme-agent` and the line. The choice is kept in the
browser. The agent's saved design has **Copy as commands** the same way. Every line is shown
whole (1.0.148): coloured as the shell reads it, wrapped between words under itself, nothing cut
off.

**In the builder**, the section *Templates* starts with **Fleet templates** (those of the agent's
platform): one click adds all of one to what is there (nothing taken away); a template whose
lines are all there is ticked. *Open in the builder…* on the Templates view starts the builder
from that template (*Start from: the fleet template*) with an agent of its platform - the builder
checks as that agent checks; nothing is sent.

**What the agent deploys** (1.0.140, [target-agent.md](target-agent.md) *What the agent
deploys*): a template holds `allow issuer sha256=HEX`, `allow names ...` and `require key local`
as any line - clicked together in the builder's *What it deploys* (the CAs acme knows, the names)
or written in its text; the template's state carries them (`issuers`, `names`, `key_local`), and
an agent following it drifts when its policy lacks one of them. The built-in templates have none:
the CAs and names are yours. A Kubernetes agent takes `allow issuer` and `allow names`, never
`require key local` (it makes no key).

Kept in `meta` (`fleet:tpl:<id>`): in every backup, on both nodes of a cluster, put back by a
restore, as the agents' designs are. Deleting a template: the agents and groups that followed it
follow none.

## Groups and which template an agent follows

A group (`fleet:group:<id>`) has a name, a colour, a note, its members (targets with acme-agent),
the template its members follow and whether it is the canary ring. An agent follows **its own
template** (*Template…* on the Agents view - `fleet:assign:<target id>`) when it has one, else
the template of its first group (by name) that names one.

**The drift**: the template's lines against the policy the agent last said (as `acme-agent policy
show` writes them): *matches*; *drifted* - the lines **missing on the server** (green +) and those
**on the server besides the template** (red −); *not asked yet* (the agent has not said its
policy - Ask now); *other platform* (a Windows template for a Linux agent). **Copy the lines to
make it match** copies one block for a root shell (`sudo acme-agent policy apply - <<'EOF' …`;
on Windows the policy file, applied with `acme-agent policy apply FILE` in an elevated prompt).

For other code (the agents' drift alerts): `acmelib/certs/fleet.py`

    agent_template(store, agent_id) -> {ref, title, note, platform, builtin, text, lines, via:
                                        agent | group, group, target, target_id} | None
    drift(store, row, policy=None)  -> {state: matches | differs | unknown | other, missing,
                                        extra, template: {ref, title, via, group}} | None

`agent_id` is the target's id, its name or the agent's id (`ag-…`).

## A group's own template and each agent's add-on (1.0.210)

**Make a group template…** (on a group's card, full administrator) reads the policies its
members last said and shows what **every** member allows alike: the lines, from whom they were
read, and the members left out - those whose policy acme has not heard yet (Ask now) and those
on another platform than most of the group. *Save the template* keeps it as a template of your
own named *Group <name>*, linked to the group (`group` in the template), and gives it to the
group. Made again, it is a new version of the same template.

**Check** (on the group's card, and on the template's card under Templates) compares the group's
template with what its members allow alike **now**, and the window stays open:

- *New on every member* (green +): every member allows it now and the template lacks it;
- *Not on every member any more* (−): in the template, with the members that lack it - kept
  unless *Take these out of the template when updating* is ticked;
- *Up to date* when neither.

*Check again* asks once more in the same window; **Check and update** adds the new lines (and
takes out the ticked ones) as a new version of the template and says what it did. Nothing is
sent to the servers: acme never sends a policy - root writes it there.

**An agent's add-on** (the *add-on* / *+N* chip next to its template on the Agents view) keeps
the lines only that server needs, on top of its template (its own or its group's) - in
`fleet:addon:<target id>`. Its window shows the two layers and:

- *Only on this server, not kept yet* (+): the server allows it, neither its template nor its
  add-on has it - **Check and update** adds it;
- *In the add-on, not on the server any more* (−): taken out only when ticked;
- *Of the template, missing on the server*: its drift - the add-on does not change it.

*Write it by hand* edits the add-on as policy lines (checked as the agent reads them; nothing in
it: no add-on). The drift, *Compare* and *Copy the lines to make it match* use the template **and**
the add-on, so a server with its own extra lines kept in its add-on *matches*.

## What a group sets for its agents (1.0.193)

A group can set "Watching this agent" for all its members at once: *Audit chain*,
*Anomaly alerts*, *Key rotation* (with its interval) and *What the service serves*. In the
group's window (Settings → Agent fleet → a group → the pencil), *What the group sets for its
agents* has three choices for each: **Each its own** (the default - nothing changes),
**On** or **Off**. The group's card shows what it sets.

- **Nothing an agent has is overwritten.** What is set on an agent's card is kept as it was;
  the group's value is laid over it while the agent is in the group. Once the group lets go -
  the agent taken out, the group deleted, or *Each its own* chosen again - the agent's own
  choice counts again, exactly as before the group.
- On the agent's card a setting its group decides is locked, with the group's name, the
  group's value and the agent's own value. Changing it there is refused with the group named
  (the API too); the other settings stay the agent's own.
- **An agent in more groups:** the first group that sets a setting decides it - the canary
  ring first, then the groups by name. The card names the other groups that set it too.
- Switched on or off by a group, a setting does what it does from the card: the audit chain
  is compared from that moment (what the agent says first is taken as known), the anomalies
  are evaluated again, what is served is asked afresh. Each change is in Events with the
  group's name.
- A group with nothing set, an upgrade from before 1.0.193, and every agent in no group work
  as before.
- API: `POST /api/fleet/group_save {…, settings: {audit, anomaly, rotate, rotate_days,
  health}}` - a key left out or `null` is each agent's own.

## Actions on many agents

**Ask now** (a certificate administrator) and **Update** (a full administrator) run as one job
(kind *action*) whose steps say each agent: *answers (acme-agent 1.0.138)*, *not updated - its
policy has no allow self-update*, *updated to …*. The page shows the job and asks the fleet again
when it ends. An update is only ever acme's own signed package and only where the agent's policy
says `allow self-update` ([target-agent.md](target-agent.md), *Updates of the agent*).

## Versions (1.0.217)

The *Versions* card (in the summary and on the *Updates* tab) says first how many agents run the
version acme offers (*3 / 7 up to date*, green, or *0 / 7 on the newest*, amber), then one row per
version: a dot, the version, a chip *offered*, *older* or *newer*, how many agents run it and their
share - and on the *Updates* tab the names of those agents. The coloured bar is shown only when the
agents run more than one version: its parts are the versions' shares, green the offered one.

## Updates in rings

**Updates → An update in rings** (a full administrator):

1. **the canary ring** - the canary group, or without one 5 % of the agents (at least one) - is
   updated at once;
2. **the wait** (60 minutes by default, 0 to a week);
3. then, when every canary agent runs the new version and answers (*Go on only when the canary
   ring is healthy*, on by default), **the rest**. A canary agent not updated, still on its old
   version or not answering **holds** the rollout: the card says who and why - *Go on anyway* or
   *Stop*.

Before it starts the card shows who would be in the canary ring, who in the rest and who is not
updated and why (no `allow self-update`, not answering, no signed package). *Go on now* skips the
rest of the wait; *Stop* updates nobody else (the ones updated stay); *Start another* once it
has ended. The next step is taken by the node that leads, with the agents' own tick; the rollout
is kept in `meta` (`fleet:rollout`), so the other node of a cluster carries on. A ring left
unfinished - acme stopped in the middle of it, or the node updating it is gone - goes on at the
next tick (event *… was left unfinished … it goes on*); the agents it had updated (each one's
result is kept as it comes) are not updated again.

Events: *an update rollout of the agents to … was started*, *… is held*, *… was stopped*, *… is
done*.

## Certificates not managed - and their take-over

Every discovery kept for a server ([target-agent.md](target-agent.md), *Discovery*) is read for
certificates **acme does not manage** (not one of its certificates or their versions): each one a
service serves, and each loose certificate file. **Not managed** lists them across the fleet,
**by risk**: expired, ends this week, ends within 30 days, within 60 days, self-signed, fine for
now - with the server, the service and where (its configuration file), the issuer, the days
left; *Watch it* makes a test of what it serves.

**Take over…** (a certificate administrator who sees every certificate) - for a certificate a
service found serves:

* **the preview** (nothing is made yet): the certificate in acme (its name, **the same names** -
  editable -, the source it is issued from, renewed by itself), **what happens** step by step
  (the certificate made - nothing issued yet -, the deployment to the same server through its
  agent, each file with its path, mode and owner as found, the test and the reload), and **what
  the agent's policy needs**: each line green (allowed) or red, the missing ones as one block to
  copy (`sudo acme-agent allow …`);
* **Take over** makes the certificate and its deployment (the same paths, the deployment preset of
  the service). **Issue and deploy it now** is offered only when the agent's policy allows all of
  it; otherwise nothing is issued, and whenever it is, the agent refuses the deployment whole
  until root adds the lines - **nothing is written on the server** before that.

A certificate in a file no service uses (or a service acme cannot place by itself) is listed
without *Take over* (Import… or a deployment by hand, from the agent's card).

## The missing lines as commands (1.0.213)

Where an agent lacks lines of its template (*Compare*, the *drifted* pill) or a group template's
*Check* finds lines some members lack, a box shows them as the commands that add each one on the
server - `sudo acme-agent allow file DIR --owner U:G --mode M`, `sudo acme-agent allow
self-update`, … (no `sudo` on Windows: an elevated prompt). *Copy all the commands* puts them on
the clipboard at once, the icon at each line one of them; pasted on the server as they are, each
adds its line (nothing else of the policy changes). Ask now afterwards and the drift is gone.
*Copy the lines to make it match* still writes the whole template in place of the policy.

## All of an agent's policy as commands (1.0.214)

*commands* in an agent's row (on the *Agents* tab, by its template) copies every line its policy
should have - its template's (its own or its group's) and its add-on's, merged - as commands for
its command line, and shows them: tiles with how many come from the template and how many from
the add-on, each line with its own copy icon and an *add-on* chip where it is from the add-on.
Pasted on the server they give its policy every line; a line it already has stays as it is.

**What is missing first (1.0.217).** When the server lacks lines of its policy (a drift), the
window has a fourth tile *missing on the server*, the copy takes **only the missing lines** and
they are shown first; the whole policy is folded below (*All of its policy*). Without a drift the
copy takes the whole policy as before. In the *Anomalies* window a drift (or a changed template)
shows its missing lines as commands too, each with its copy icon and *Copy* for all of them.

**Asked again on the spot.** The refresh icon at an agent's state asks that one agent now (its
state, policy and drift checked again) and redraws the pane; *Ask and compare* in the comparison
window does the same for its agent and redraws its card there - after the commands were pasted on
the server it shows *matches* without the window being closed.

## Anomalies of a group or of chosen agents (1.0.213)

What *Watching this agent* finds on each agent's card (anomaly alerts, the audit chain) is seen
for many agents at once:

* **A group's card** has a line with a bell: how many anomalies its members have, on how many
  agents, how many wait to be approved (all usual: green; members that watch nothing are
  counted apart). Its **Anomalies** button opens the window for the whole group.
* **Agents**: a bell chip with the number in an agent's *State* opens the window for it alone;
  the filter **anomalies** shows only those with any; **Anomalies…** in the bar of the chosen
  agents opens it for them.
* **The window** says on top how many agents need a look, with four tiles - *to approve* (kept
  anomalies: a policy changed or widened, a new network), *audit chain* (what did not agree),
  *right now* (silence, the clock, an older agent, drift from the design or the template, a
  command key acme does not have) and *as usual*. A card for each agent that has any: what was
  kept (with the lines a policy gained or lost), what its audit chain said, and what is so right
  now. Below them the agents as usual, and those not watched.
* **Check** first asks the agents of the window (as the refresh icon of an agent's row; from
  1.0.219), then weighs each again against its usual (the window stays open) - a line allowed on
  the server meanwhile is seen at once, a drift gone without closing the window. **Approve** on a card, or **Approve all**, puts away what was kept and what did not
  agree in the audit chain - what each agent is now becomes its usual (the same as *Its usual
  from now* and *Put away* on its card; an event says who). What is so *right now* is not
  approved away: it goes once fixed on the server (Ask now, update the agent, set the clock).
  **Approve all** asks the agents first too, and approves what is still kept after that; when
  only what is so *right now* is left, it says so.

## Who may

| | read-only | certificate administrator | full administrator |
|---|---|---|---|
| see the fleet, the drift, the templates, what is not managed | yes | yes | yes |
| Ask now, Take over | - | yes | yes |
| templates, groups, *Template…*, Update, rollouts | - | - | yes |
| a group's template, Check and update, an add-on (made, updated, written) | - | - | yes |
| Check, an add-on's window | yes | yes | yes |
| the anomalies' window | yes (sees) | yes (sees, Check) | yes (Approve) |

Every route needs a session that sees every certificate: one limited to its teams' certificates
(*Certificate administrators manage every certificate* off) is refused.

## The command line and the console

`acme --fleet` (every agent, the groups, the rollout), `--fleet-templates`, `--fleet-assign
TEMPLATE|- AGENT...`, `--fleet-drift [AGENT...]` (exit 1 when one differs), `--fleet-group-save
NAME [--fleet-members A,B|-] [--fleet-template REF|-] [--fleet-canary yes|no]`,
`--fleet-group-del NAME`, `--fleet-ask AGENT...|all`, `--fleet-update AGENT...|all`,
`--fleet-rollout plan|start|continue|stop|forget [GROUP] [--rollout-wait MIN] [--yes]`,
`--fleet-unmanaged` and `--fleet-takeover TARGET SERVICE [--issuer SOURCE] [--yes]` (the preview
first) - each as the page, with the same rights ([command-line.md](command-line.md)). A template
of your own is saved with `acme --api POST /api/fleet/template_save -` (the body on stdin). In
the console: **h** → *The agent fleet*, *Certificates found on the servers that acme does not
manage* (Enter: take over), *Drift*, *An update in rings*, *The keys of the agents* and *Groups
of agents* (`g`: change, plan, delete, add one).

## API

`GET /api/fleet` (the whole view), `GET /api/fleet/templates[?platform=]`,
`GET /api/fleet/template?ref=`, `GET /api/fleet/builder?platform=` (the builder with no agent),
`POST /api/fleet/template_save {ref?, title, note, platform,
text, design_state}`, `POST /api/fleet/template_delete {ref}`, `POST /api/fleet/group_save {id?,
name, color, note, members, template, canary}`, `POST /api/fleet/group_delete {id}`,
`POST /api/fleet/assign {ids, template}`, `GET /api/fleet/drift?ids=`, `POST /api/fleet/act
{action: ask | update, ids}`, `GET /api/fleet/rollout_plan[?canary=]`, `POST /api/fleet/rollout
{canary, wait, healthy}`, `POST /api/fleet/rollout_step {do: continue | stop | forget}`,
`GET /api/fleet/group_common?id=`, `POST /api/fleet/group_template {id, title?}`,
`GET /api/fleet/template_check?ref=`, `POST /api/fleet/template_update {ref, drop}`,
`GET /api/fleet/addon?id=`, `GET /api/fleet/policy_of?id=` (1.0.214: every line its policy
should have, each `{line, from: template | addon}`), `POST /api/fleet/addon_save {id, text}`,
`POST /api/fleet/addon_update {id, drop}`, `GET /api/fleet/watch?ids=` (each agent's
anomalies and audit chain), `POST /api/fleet/watch_check {ids}` (weighed again first, a
certificate administrator), `POST /api/fleet/watch_ack {ids, what: anomaly | audit | both}`
(approved, a full administrator),
`GET /api/fleet/unmanaged`, `POST /api/fleet/takeover_preview {target, service, names?, name?,
issuer?}`, `POST /api/fleet/takeover {…, confirm: true, issue_now, auto_renew}`.

## Kubernetes: acme-agent in a pod

For a cluster without cert-manager: **acme-agent for Kubernetes** runs as a pod of its own and
writes `kubernetes.io/tls` Secrets - and restarts a Deployment that uses one - **only in the
namespaces and under the names its policy allows**. It is acme-agent itself
(`deploy/agent/acme_agent.py`, imported by `deploy/agent/k8s/acme_k8s_agent.py` - not a copy): the
same join (a join code, or a company enrollment code), the same signed jobs, the private key
sealed to the agent until it is in the Secret, passive or active mode. In acme it is a target
*Server with acme-agent* like any other; the fleet shows it as *Kubernetes*.

**Two walls, both the cluster's**: the ServiceAccount's RBAC says what the pod may do at all (one
Role per namespace: the Secrets named, `create`, the Deployments it may restart); the policy - a
ConfigMap mounted read-only - says what of that acme may ask for. acme can change neither; the pod
never runs as root (it refuses), on a read-only root file system, all capabilities dropped.

### Its policy

```
allow secret shop/web-tls       the Secret web-tls in the namespace shop
allow secret intranet/*         any Secret in intranet
allow restart shop/web          the Deployment web in shop, after its Secret changed
allow discover                  acme may list the TLS Secrets of those namespaces (read-only)
allow from 192.0.2.10           passive: acme only from there
allow issuer sha256=HEX         what goes into a Secret chains to this CA (1.0.140, repeatable)
allow names *.shop.example.com  every name of it is one of these (1.0.140, repeatable)
limit files 20                  as acme-agent's
```

`allow issuer` and `allow names` are checked as acme-agent checks them (*What the agent deploys*
in [target-agent.md](target-agent.md)) before any Secret is written; `require key local` is not
read here - the pod makes no key. A line it cannot read is left out and said (`acme-k8s-agent policy`). A policy file the agent
itself could write is not believed: nothing is allowed.

acme is told it as acme-agent's own policy - a folder `/k8s/NAMESPACE/NAME` per Secret
(`/k8s/NAMESPACE` for `NAMESPACE/*`) and a test line `kubectl rollout restart deployment/NAME -n
NAMESPACE` per Deployment - so a deployment's form says before it runs what is allowed (green)
and what not (red, with the line to add to the ConfigMap).

### Its deployments

In acme, a deployment to the target with the files where the Secret's keys go:

```
fullchain-pem /k8s/shop/web-tls/tls.crt 0644 root:root
key-pem       /k8s/shop/web-tls/tls.key 0600 root:root
chain-pem     /k8s/shop/web-tls/ca.crt  0644 root:root      (optional)
After the files: kubectl rollout restart deployment/web -n shop
```

The agent checks the whole job first - every Secret allowed, certificate and key together, PEM of
what each key holds, each restart allowed, no other command or script (refused: *the Kubernetes
agent restarts a Deployment only*) - and reads every Secret: one of another type than
`kubernetes.io/tls` is never changed. Nothing is written before all of it passes. Then each
Secret is made (labelled `app.kubernetes.io/managed-by: acme-agent`) or replaced (its other keys,
labels and annotations kept); the same certificate again changes nothing and restarts nothing.
Each Deployment is restarted as `kubectl rollout restart` does (its pod template annotated
`kubectl.kubernetes.io/restartedAt`, and `acme-agent/certificate-sha256`). When the cluster
refuses a step, the Secrets as they were are put back (one just made is deleted).

The key is acme's (sealed to the agent): *Key made by the agent* is refused. The agent is updated
with its image, never by acme (`allow self-update` does not exist here). **Discovery** lists the
TLS Secrets of the namespaces the policy names - each certificate's facts only (subject, names,
issuer, end), never a key; **Not managed** and its take-over work for them as for a server's
files.

### Install (guide)

[deploy/agent/k8s/README.md](../deploy/agent/k8s/README.md) - the image, the manifests, the join.
