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

The address in the Companion app and in Settings → System → Network then is `https://NAME`.
