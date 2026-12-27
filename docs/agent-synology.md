# acme agent on a Synology NAS (1.0.281)

The package **acme agent** runs acme's agent on a Synology NAS with DSM 7. It is the same agent
as on a Linux server: the join, the policy, signed jobs, updates from acme, the audit chain.
acme holds none of DSM's credentials. A deployment writes the certificate into the package's
own folder, and the agent imports it into DSM through DSM's API on the NAS.

In acme it is the target kind **Synology NAS with acme-agent** (`agent_synology`). The
agentless kind **Synology DSM** (`synology`, acme signs in to DSM itself) stays as it was.

## Install

1. In acme: **Settings → Target agents → The agent to install → Synology → Download**. This
   gives `acme-agent-X.Y.Z-synology.spk`. Every release also carries it in `release/`.
2. In DSM: **Package Center → Settings → General → Trust level**. Choose *Synology Inc. and
   trusted publishers* or *Any publisher* (the package is acme's, not Synology's).
3. **Package Center → Manual Install**, choose the `.spk`, then **Next → Done**. DSM shows
   that the package runs as its own account (`acmeagent`), not as root.
4. Open **acme agent** from DSM's main menu. It has its own icon.

DSM 7.0 or newer. Python 3 comes with DSM 7 (`/usr/bin/python3`). If it is missing, install
*Python 3* from Package Center.

## The window in DSM

Only an administrator signed in to DSM can use it.

- **Overview**: whether the agent runs and is joined, the NAS (model, DSM version), and how a
  certificate gets from acme into DSM.
- **Connection to acme**: paste the join code from acme and press **Join acme**. The agent
  makes its own key on the NAS and shows the fingerprint, and acme shows it to compare. Then
  confirm the agent in acme as for any other.
- **DSM account**: the account the agent uses for DSM's API on the NAS. It must be an
  administrator, ideally one made only for this. With 2-step verification, enter its secret
  (TOTP), or a one-time code once (the agent keeps the device token DSM gives it). The
  password is kept on the NAS only (0600, the package's account), never in acme.
- **Certificates**: DSM's certificates, with what uses each one and which is the default.
- **Policy**: the agent's policy. **Commands** takes the `sudo acme-agent allow …` lines acme
  shows (the deployment's needs, a fleet template, drift, an add-on), the same lines as on any
  server, `sudo` or not, and also a whole `acme-agent policy apply - <<'EOF'` block. Paste them
  and press **Send**: a NAS has no console to type them on. **The lines for this NAS** fills in
  what a certificate deployment needs.

## The policy

```
allow file /var/packages/acmeagent/var/certs owner=acmeagent:<group> mode=0600
allow unit dsm import
allow discover
allow probe local
allow self-update
```

`dsm import` is the NAS's one unit: the files the deployment wrote are imported into DSM. The
owner is the package's account, as the window shows it. Nothing outside the package's folder
can be written.

## Deployments

A deployment to a **Synology NAS with acme-agent** target has the fields of the agentless
Synology target:

- **Certificate on the NAS**: *one certificate kept across renewals* (the default) replaces the
  same certificate in place, so whatever uses it (DSM, FTPS, WebDAV, a reverse proxy entry …)
  keeps it. *A new one each time* imports `acme-<name>-<date>`, moves the services to it and
  deletes the older ones beyond *Previous versions to keep*.
- **The certificate on the NAS**: its description in DSM. **Find on the NAS** lists DSM's
  certificates (the agent reads them). Empty means `acme-<certificate name>`, made by the first
  deployment and kept after that.
- **Also use it for** / **Use it for**: DSM's services by the name *Control Panel → Security →
  Certificate → Settings* shows, one per line, or `*` for all. *System default* and *DSM
  Desktop Service* are the same service.
- **Make it the default certificate**.

When the import fails (DSM refuses it, a service is not found, the account cannot sign in),
the agent puts the previous files back and imports them again. DSM restarts its web server
after a change, and the agent waits that out.

**Discovery** (`allow discover`) shows each certificate in DSM with its services. **Make a
deployment** on one of them gives a deployment that replaces that certificate in place.

## Updates

They come from acme as on any server (`allow self-update`), and the package's signed
MANIFEST is checked first. An update is kept in `/var/packages/acmeagent/var/lib`, because the
package's own folder belongs to DSM. A newer `.spk` installed in Package Center replaces an
older update.

## Files on the NAS

| Path | What |
| --- | --- |
| `/var/packages/acmeagent/target/lib` | the program from the package |
| `/var/packages/acmeagent/var/lib` | an update from acme |
| `/var/packages/acmeagent/var/etc/policy` | the policy |
| `/var/packages/acmeagent/var/net`, `root` | the agent's state (its key, the join) |
| `/var/packages/acmeagent/var/certs` | the certificate files of deployments |
| `/var/packages/acmeagent/var/agent.log` | the log (Package Center → acme agent → Log) |

## Not tested on a real NAS

This release was tested against a DSM API in memory (the calls of the agentless target) and
the agent run as an ordinary account. These things are assumptions until a real DSM 7 confirms
them: that DSM runs the window's CGI as the package's account, that `authenticate.cgi` names
the signed-in user, and the exact group of the package's account. Please report what a real
NAS does differently.
