# MikroTik RouterOS - setup for acme

acme puts the certificate (full chain) and its key on the router as files over **SSH** (SCP/SFTP), imports them (`/certificate import`), names the result `acme-<name>-<date>-<serial>`, deletes the uploaded files and binds it to the services you choose - `www-ssl`, `api-ssl`, `reverse-proxy` (RouterOS 7.22+), the SSTP server, the OpenVPN server and the hotspot server profiles (HTTPS login). Older acme certificates no service uses any more are removed. Two ways to talk to the router:

- **REST API (RouterOS 7) + SSH for the files** - the default; needs `www-ssl` with a certificate;
- **API: api-ssl / api (RouterOS 6 and 7)** - needs **no certificate on the router** (api-ssl talks without one when *Check the device's certificate* is off);
- **SSH only (RouterOS 6)** - the same with CLI commands, no certificate needed either.

With REST or the API the files can also be **written through REST / the API** (*The files put on the router*), so no SSH is needed at all.

**One name kept across renewals** (*Certificate on the router* in the deployment): the certificate keeps one name - empty: `acme-<certificate name>`, or one typed or found with **Find on the router**. At a renewal the new one is imported beside it, the old one renamed `<name>-old-<date>`, the new one given the name, and every use acme knows (IP services, hotspot profiles, IPsec identities, SSTP, OpenVPN) moved to it; then the old one is removed - or kept, and said, when something else still holds it. So bind a service to the name once (by hand too) and it stays working. This is the default for a new deployment, and acme then binds nothing itself (*Also bind it to* empty).

## What you need

- RouterOS 7 (REST) or RouterOS 6 (SSH only).
- From acme: SSH (port 22) to the router, and for REST also HTTPS (`www-ssl`, port 443).
- A RouterOS user in a group with the policies `read`, `write`, `api`, `rest-api`, `ssh`, `ftp` (`ftp` is what lets SCP/SFTP write files; `rest-api` exists only in RouterOS 7).

## Set up RouterOS

1. Create a group and a user for acme, allowed only from the acme server (`192.0.2.10` here):

```text
/user group add name=acme policy=read,write,api,rest-api,ssh,ftp
/user add name=acme group=acme password="a-strong-password" address=192.0.2.10/32
```

   (On RouterOS 6 leave out `rest-api`.)

2. Optional but recommended: sign in over SSH with a key. Upload the public key made in acme (e.g. as `acme.pub` via Winbox **Files**), then:

```text
/user ssh-keys import public-key-file=acme.pub user=acme
```

3. Make sure SSH is on and reachable from acme:

```text
/ip service set ssh disabled=no address=192.0.2.10/32,10.0.0.0/8
```

4. For REST (RouterOS 7): `www-ssl` must be on, with a certificate. A new router has none, and RouterOS 7 signs without `ca=` only a CA (*failure: CA not found* otherwise) - make a small CA and sign the first one with it (or skip this: choose the **API** or **SSH only**, which need no certificate, and let acme's first deployment give `www-ssl` its certificate):

```text
/certificate add name=local-ca common-name=router-local-ca key-usage=key-cert-sign,crl-sign
/certificate sign local-ca
/certificate add name=selfsigned common-name=router.example.local key-usage=digital-signature,key-encipherment,tls-server
/certificate sign selfsigned ca=local-ca
/ip service set www-ssl certificate=selfsigned disabled=no
```

   For the **API**: `/ip service set api-ssl disabled=no address=192.0.2.10/32` (8729; without a certificate it talks anonymously - *Check the device's certificate* off), or `api` (8728, unencrypted).

   Add the acme server to the `address` of `www-ssl` if you limit it. **Keep the plain `www` (HTTP) service off** - the password travels in every REST request.

5. For SSTP / OpenVPN: the servers must exist (`/interface sstp-server server`, `/interface ovpn-server server`); acme only changes their certificate.

## Fill in acme

| acme field | What to put there |
|---|---|
| Address | the router's address |
| Speak through | REST API (RouterOS 7) + SSH for the files, API: api-ssl / api, or SSH only (RouterOS 6) |
| api-ssl (TLS) / API port | API: on = api-ssl 8729, off = api 8728; the port when another |
| The files put on the router | REST / API: over SSH (scp), or written through REST / the API (no SSH) |
| User | `acme` |
| Password | its password (for REST, and for SSH when no key is given) |
| HTTPS port | 443 (the `www-ssl` port) |
| SSH port | 22 |
| The SSH key | the key made in acme (public half imported in step 2); empty: the password is used |
| SSH host key / Trust the first host key seen (advanced) | the router's host key, or trust the first one seen |
| Check the device's certificate | off for the first run while `www-ssl` is self-signed (or paste it as *CA certificate*); on afterwards |
| Certificate on the router (deployment) | a new one each time (as before), or **One name kept across renewals** |
| The certificate on the router (deployment) | one name: empty = `acme-<certificate name>`; **Find on the router** lists those with a key and what uses them |
| Use it for (deployment) | one a line: `www-ssl`, `api-ssl`, `reverse-proxy`, `sstp`, `ovpn`, `hotspot` (every hotspot server profile) or `hotspot:<profile>`; with one name kept it may be empty |
| Previous versions to keep | older acme certificates kept on the router |
| Check what is served | `router.example.com:443`, one a line |

## Check it

- **Test** in acme reads `/system/resource` (REST) or `/system resource print` (SSH) and shows the RouterOS version. The SSH key's *Try* runs `/system identity print`.
- On the router:

```text
/certificate print detail where name~"acme-"
/ip service print detail where name~"ssl"
```

## Common problems

| Problem | Fix |
|---|---|
| 401 on Test (REST) | wrong password, the group lacks `rest-api`/`read`, or the user's `address` excludes acme |
| SSH sign-in refused | `ssh` service off or limited by address, the group lacks `ssh`, or the key is not imported for the user |
| File upload fails | the group lacks `ftp` (needed for SCP/SFTP writes) |
| TLS error on the first REST run | `www-ssl` is self-signed: turn off *Check the device's certificate* once or give its certificate as CA |
| `the router took the certificate without its key` | the key upload failed or did not match; check the files and free space on the router |
| `not a service acme can bind on RouterOS` | use only `www-ssl`, `api-ssl`, `reverse-proxy`, `sstp`, `ovpn`, `hotspot`, `hotspot:<profile>` (the profile must exist on the router) |
| `the old … is still used: kept` | another service (e.g. IPsec, hotspot) uses it; switch that one by hand |
