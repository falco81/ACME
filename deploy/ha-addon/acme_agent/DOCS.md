# acme agent

acme's agent in Home Assistant: acme deploys certificates here, checks what Home Assistant serves
and renews them - without holding any password or key of this Home Assistant. acme proposes,
this Home Assistant decides: nothing is done that the agent's **policy** does not allow, and acme
can never change the policy.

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

Lines acme asks for (`acme-agent allow ...`) can be pasted as they are. So can acme's *One block to paste*
(`sudo acme-agent policy apply - <<'EOF'` ... `EOF`, the whole policy) and
`allow file DIR --owner U:G --mode M`. The panel's policy has
three views: **Entries** (each entry with *Take away*, and *Add an entry* - a menu of the kinds of
entries with their fields), **Commands** (paste `sudo acme-agent allow ...`, `deny ...`,
`audit on` ... and run them) and **Text** (the whole file).

### In Home Assistant's terminal

The terminal (the app *Terminal & SSH*) is a container of its own. The app puts
`/config/acme-agent` there (and `/config/.acme-agent`, its address and token - root's alone).
Once after the terminal starts:

```
/config/acme-agent setup
```

Then `acme-agent ...` and `sudo acme-agent ...` work there as on any server: `allow`, `deny`,
`limit`, `require`, `audit on|off|show|verify`, `policy show|check`, `policy apply -` (the policy on its input), `status`, `version`,
`fingerprint`. The app takes them only from Home Assistant's own network (172.30.32.0/23) with
that token. Joining, leaving acme and the https switch are in the panel.

- `unit core` is Home Assistant itself: restarted only when its configuration passes its own
  check.
- `unit addon:SLUG` is an app (the NGINX Home Assistant SSL proxy is `core_nginx_proxy`).

## HTTPS for Home Assistant

Once acme has deployed the certificate to `/ssl` (`fullchain.pem`, `privkey.pem`), the panel's
*HTTPS for Home Assistant* switches Home Assistant to `https://NAME`:

- **Through the NGINX proxy app** (recommended): the app is installed and set up (port 443, port 80
  sent on to https); Home Assistant answers only behind it - port 8123 is closed to the network.
  A renewal restarts only the proxy.
- **Home Assistant itself**: Home Assistant on port 443, port 80 sent on to https by this app,
  port 8123 no longer used. A renewal restarts Home Assistant.

`configuration.yaml` is kept before the change (in the app's data), Home Assistant's check runs
before the restart, and when Home Assistant does not answer on https afterwards everything is put
back by itself. **Back to http on 8123** undoes it.

The address in the Companion app and in Settings → System → Network then is `https://NAME`.
