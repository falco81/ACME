# VMware vCenter Server - setup for acme

For **vCenter 7.x, 8.x and 9.x**. acme finds vCenter's version itself, without signing in (the VI JSON API's *about* from 8.0 U1, else the SOAP service content), and does what that version needs:

| vCenter | API | After the change |
|---|---|---|
| 7.0 GA, 7.0 U1 | `/rest` (`{"spec"}` / `{"value"}`) | services restart (minutes) |
| 7.0 U2, U3 | `/api` | services restart |
| 8.0 GA, 8.0 U1 | `/api` | services restart |
| 8.0 U2 and later, 9.x | `/api` | no restart |

If the version cannot be read, acme uses `/api` (and `/rest` only when `/api` answers 404) and waits as for a restart. Choose a version of the module (7.x / 8.x / 9.x) when you want acme to refuse a vCenter of another line.

## What acme does

1. Reads the version (no sign-in) and signs in: `POST /api/session` (basic auth; 7.0 GA/U1:
   `POST /rest/com/vmware/cis/session`). A wrong password (401) is never tried again on the
   other API - an account could be locked.
2. Reads the machine SSL certificate there now (`GET .../certificate-management/vcenter/tls`);
   the same one: nothing is done.
3. Lists vCenter's **trusted roots** and adds **each CA of the chain it does not trust yet on
   its own** (the root first, then the intermediates) - compared by the certificate itself, not
   by an id. No CA is ever removed.
4. Replaces the certificate: `PUT .../tls` with `cert` (the certificate and its
   intermediates), `key` (PEM, not encrypted) and `root_cert`. If the answer does not come
   (vCenter restarting: a cut connection, 502 - 504), the change is **not sent again**.
5. Signs in again and asks until vCenter **says the new certificate** (with a restart up to
   20 minutes, without one about a minute); then the check of what port 443 serves.

## What you need

- Network access from acme to vCenter: **TCP 443**.
- An SSO user with **System.Read**, **CertificateManagement.Manage** and
  **CertificateManagement.Administer** (members of *Administrators* in `vsphere.local` have
  them).
- A certificate vCenter takes: **RSA key 2048 - 8192 bits** (no ECDSA), **vCenter's FQDN
  (PNID) in the SAN**, no wildcard, not RSASSA-PSS / SHA-1 / MD5; every CA of the chain with
  CA:TRUE and keyCertSign (checked from 8.0 U1). Let's Encrypt: the *classic* profile, DNS-01.
- The **root CA certificate** in PEM when the chain does not include it (ISRG Root X1 for
  Let's Encrypt) - acme puts it into the trusted roots.
- With a restart (7.x, 8.0 GA/U1): a maintenance window.

## Set up vCenter

1. **vSphere Client → Administration → Single Sign On → Users and Groups → Users** →
   `vsphere.local` → **Add**, e.g. `acme`.
2. **Administration → Access Control → Roles → New**: *System → Read*, *Certificate
   Management → Manage* and *Create/Delete (Admins priv)*; then **Global Permissions → Add**:
   `acme@vsphere.local`, that role, *Propagate to children* - or add the user to
   *Administrators*.
3. Download the root CA the chain ends in (for Let's Encrypt ISRG Root X1).
4. Check that vCenter is in a mode that takes a custom machine SSL certificate
   (**Administration → Certificates → Certificate Management**); the built-in renewal of
   8.0 U3h+ is off in custom mode.

## Fill in acme

| acme field | What to put there |
|---|---|
| Address | vCenter's FQDN, e.g. `vcenter.example.local` |
| HTTPS port | `443` |
| User | `acme@vsphere.local` (default `administrator@vsphere.local`) |
| Password | Its password |
| Check the device's certificate | On; put the VMCA root into *CA certificate* while vCenter still has a VMCA certificate |
| CA certificate (advanced) | VMCA root (`https://<vcenter>/certs/download.zip`) |
| Root CA certificate (deploy) | The root PEM; empty: the last certificate of the chain |
| Add the chain to the trusted roots (deploy) | On (default) |
| Check what is served | Empty: vCenter's own address |

```text
https://vcenter.example.local/api/vcenter/certificate-management/vcenter/tls
```

## Check it

- **Try** on the target: acme reads the version, signs in and reads the certificate.
- After a deployment: **Administration → Certificates → Certificate Management → Machine SSL
  Certificate**, or

  ```sh
  openssl s_client -connect vcenter.example.local:443 </dev/null 2>/dev/null | openssl x509 -noout -subject -enddate
  ```

## Common problems

| Problem | Fix |
|---|---|
| `401` on signing in | Wrong user/password; the `user@vsphere.local` form. |
| `403` | The rights above are missing; add the user to *Administrators*. |
| `404` on replacing | The key is missing or encrypted. |
| `400` about the chain | Give *Root CA certificate*, keep *Add the chain to the trusted roots* on. |
| `400` invalid certificate | Key not RSA, FQDN not in the SAN, a wildcard, PSS/SHA-1. |
| "does not say the new certificate" | Services did not come back: `/var/log/vmware/vmcad/certificate-manager.log`. |
| A version refused | Choose the module's version for that line, or the plain one (finds it). |

Other systems that pin vCenter's certificate (NSX, SRM, Aria, Horizon, VCD) may need it
again; VCHA has no replacement without an outage; in VCF use SDDC Manager.
