# GL.iNet KVM (Comet) - setup for acme

acme sets the certificate of the web interface (HTTPS) of a GL.iNet Comet KVM (GL-RM1,
GL-RM1PE, GL-RM4PE) over its API (`POST https://<kvm>/api/system/ssl_cert`) with the
`admin` password. The KVM saves it and **restarts its web server by itself** - about a
second, open connections (the video too) break and come back. acme then **waits until the
KVM serves the new certificate** and says so when it does not. What it serves is compared
first: the same certificate is not sent again. The root CA is left out of the chain. RSA
or ECDSA keys.

## What you need

- GLKVM firmware **1.8.0 or later** (the certificate came in 1.8.0). Checked against
  RM4PE 1.10.5.
- Network access from acme to the KVM over HTTPS: **TCP 443**.
- A **DNS name** for the KVM (e.g. `kvm.example.com`) pointing at its IP address - the
  certificate is for that name. acme gets it with **DNS-01** (or from your own CA): the
  KVM cannot answer an HTTP-01 challenge.
- SSH to the KVM reachable for the first deployment (`root`, the same password as the web
  interface) - the way back if its web server would not start.

## Set up the KVM

1. **Update the firmware**: *Settings → Firmware* - 1.8.0 or later, best the newest.
2. **Password**: the `admin` password of the web interface - acme sends it with each
   request (over HTTPS only).
3. **2-step verification** (optional): if it is on, keep its **secret** (the base32 text
   shown when it was set up) - acme makes the current code itself. A confirmation on the
   KVM's display is only for the sign-in page; acme does not need it.
4. **Time**: the KVM's time right (NTP), for 2-step verification too.

## Fill in acme

| acme field | What to put there |
|---|---|
| Address | The KVM's DNS name - the one in the certificate, e.g. `kvm.example.com` |
| HTTPS port | `443` |
| User | `admin` |
| Password | The KVM's password |
| 2-step verification secret | Only with 2-step verification on: its base32 secret |
| Check the device's certificate | **Off for the first deployment** (the KVM still serves its self-signed certificate), **on** after it |
| CA certificate (advanced) | The CA of the certificate, when it is from your own CA |
| Check what is served (deploy) | Empty: `<address>:443` |

Then a deployment of the certificate on this target. Give the KVM a certificate of 30-90
days; the whole request may have at most **32 KiB** (older firmware 8 KiB) - an **ECDSA
P-256** key keeps it small.

## Check it

- Press **Try** on the target: `GL-RM4PE 1.10.5 at kvm.example.com - serves ...`.
- After the first deployment open `https://kvm.example.com`: the padlock shows the new
  certificate. Then switch **Check the device's certificate** on.

## What acme guards against

- The KVM checks only the **first** certificate of the chain; a damaged second one would
  be taken and its web server would not start. acme reads every certificate first and
  sends nothing when one is damaged.
- An empty request puts the KVM's own certificate back - acme never sends an empty
  certificate or key.
- The KVM's `GET /api/system/ssl_cert` answers the private key too - acme never reads it.

## Common problems

| acme says | Fix |
|---|---|
| *the KVM refused the account (401/403)* | The password; with 2-step verification the secret and the KVM's time. |
| *locked sign-ins ... (429)* | 10 wrong passwords in 10 minutes: wait 10 minutes, fix the password. |
| *no such API (404)* | Update the firmware to 1.8.0 or later. |
| *too large (413)* / *over 32 KiB* | Use an ECDSA P-256 key; older firmware takes only 8 KiB. |
| *the key does not belong to the first certificate* | Another key, or the chain in the wrong order. |
| *did not take the key* | The key has a password. |
| *saved the certificate, but its HTTPS does not answer* | Over SSH: `/etc/init.d/S99kvmd-nginx restart`; the files are `/etc/kvmd/user/ssl/server.crt` and `server.key`. |
| *certificate verify failed* | First deployment: *Check the device's certificate* off once; own CA: put it in *CA certificate*. |

**Back to the KVM's own certificate**: send `{}` to `/api/system/ssl_cert` (with the
`X-KVMD-User` / `X-KVMD-Passwd` headers), or over SSH delete `server.crt` and `server.key`
in `/etc/kvmd/user/ssl/` and restart the web server - the KVM makes a new self-signed one.
After a firmware update or a factory reset check the certificate.
