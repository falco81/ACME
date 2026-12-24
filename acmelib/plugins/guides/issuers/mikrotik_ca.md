# MikroTik RouterOS CA - setup for acme

acme gets certificates from a **certificate authority kept on a MikroTik router**
(System → Certificates). RouterOS cannot sign a request made elsewhere, so **the router
makes the key**: acme adds a template, has the CA sign it, exports the certificate and its
key (the key locked with a one-time passphrase), reads both and deletes the files from the
router at once. The key is then sealed in acme as every key.

**Import from a source** brings in what the CA already signed - **with the private key**
where the router holds it.

## What you need

- A RouterOS router with a CA that holds its key (flags `K` and `A` in
  `/certificate print`).
- A way in for acme - one of:
  - **REST API** (RouterOS 7): the `www-ssl` service on, TCP 443 from acme;
  - **API** (RouterOS 6 and 7): the `api-ssl` service (TCP 8729) or `api` (8728) on -
    no certificate needed on the router (*Check the device's certificate* off then);
  - **SSH** (RouterOS 6 and 7): the `ssh` service on, TCP 22 from acme.

## Set up the router

1. **The CA**, if there is none - or leave it to acme: **Make a CA on the router…** beside
   *The CA on the router* in the source's form makes it there (with its CRL address).
   By hand:

   ```
   /certificate add name=myCA common-name="Example Router CA" key-size=prime256v1 days-valid=3650 key-usage=key-cert-sign,crl-sign
   /certificate sign myCA
   ```

2. **A group and a user for acme** - policies **read, write, policy, sensitive**
   (*sensitive* lets it export keys), plus **rest-api** for REST, **api** for the API or **ssh, ftp** for SSH:

   ```
   /user group add name=acme policy=read,write,policy,sensitive,rest-api,api,ssh,ftp,!local,!telnet,!reboot,!winbox,!web,!sniff,!test,!romon,!password
   /user add name=acme group=acme password="<a long password>" address=<acme's IP>/32
   ```

3. **REST** is the `www-ssl` service (not `api`/`api-ssl` on 8728/8729 - a protocol of
   its own). It needs a certificate; with none on the router yet, sign one by the CA
   from step 1 (RouterOS 7 signs only a CA without `ca=` - *failure: CA not found*
   otherwise), on a port that is free (443 may be held by `reverse-proxy`):

   ```
   /certificate add name=www-router common-name=<the router's IP> subject-alt-name=IP:<the router's IP> days-valid=3650 key-usage=digital-signature,key-encipherment,tls-server
   /certificate sign www-router ca=myCA
   /ip service set www-ssl certificate=www-router port=8443 address=<acme's IP>/32 disabled=no
   ```

   *HTTPS port* in acme: `8443`; *Check the device's certificate* off, or its CA (myCA,
   exported) in *CA certificate*. Simpler: **API** (api-ssl) needs no certificate on the
   router - *Check the device's certificate* off then - or **SSH**.

4. **SSH with a key** (better than a password): in the source press **Make a key**,
   **Download it** (the public half), upload `acme.pub` to the router (Files, drag and
   drop) and import it:

   ```
   /user ssh-keys import public-key-file=acme.pub user=acme
   ```

   **How to set it up on the server…** in the source shows the same.

## Fill in acme

| acme field | What to put there |
|---|---|
| Address | The router's name or IP, e.g. `router.example.local` |
| Speak through | **REST API (RouterOS 7)** or **SSH (RouterOS 6 and 7)** |
| User / Password | The `acme` user; the password for REST, and for SSH without a key |
| HTTPS port | `443` (REST) |
| SSH port / The SSH key | `22`; the key made here (SSH) - **Try reaching it** signs in |
| The CA on the router | **Find on the router** lists the CAs that hold their key (the only one is chosen); **Make a CA on the router…** makes one; **Type it yourself…** for its name by hand, e.g. `myCA` |
| Validity (days) | `365`; a certificate's own days win |
| Keep the certificate on the router | On: the router keeps it and can revoke it |
| Check the device's certificate | REST: off while `www-ssl` has a self-signed certificate |

Key types: ECDSA P-256 / P-384, RSA 2048 / 4096 (RouterOS has no RSA 3072).

## The CRL

A CA made with a **CRL address** (`ca-crl-host`, by default the router's address) puts
`http://<address>/crl/...` into every certificate it signs, and the router serves that
CRL itself:

```
/ip service enable www                 # port 80: the clients fetch the CRL there
/ip service set www address=<the clients' networks>
/certificate settings set crl-use=yes  # the router checks CRLs itself too
```

A revocation from acme (Revoke on the certificate) goes into the CRL. **Test** on the
source fetches the CRL and says how many are revoked and until when it is valid. A CA
made by hand gets the address on signing: `/certificate sign myCA ca-crl-host=<address>`.

## Check it

- **Test** on the source: `RouterOS 7.x at ...: the CA myCA (...) can sign`.
- A certificate from this source: its job says *the router got the template ...*,
  *the CA myCA signed ...*, *the certificate came*.
- On the router: `/certificate print` shows `acme-<name>-<date>-...` (flags `K I`),
  and no `acme-x-*` files are left in `/file print`.
- **Certificates → Import from a source → this source** lists what the CA signed.

## Common problems

| Problem | Fix |
|---|---|
| `401` / the credentials are wrong | User or password; the group lacks `rest-api`. |
| *refused the sign-in* (API) | User or password; the group lacks `api`. |
| *TLS refused* (API) | api-ssl without a certificate: *Check the device's certificate* off. |
| *has no certificate called ...* | The CA's name in the source is not the one in `/certificate`. |
| *holds no private key of the CA* | The CA was imported without its key - it cannot sign. |
| *gave no contents ... choose SSH* | REST does not hand out that file - switch to SSH. |
| *failure: ... not enough permissions* | The group lacks `sensitive` (key export) or `write`/`policy`. |
| *the router did not finish signing in time* | A big RSA key on a slow router - try again, or use ECDSA. |
| SSH: the host key changed | The router was reinstalled - set *SSH host key* anew. |
| *Connection refused* (REST) | REST is the **www-ssl** service, not `api`/`api-ssl` (8728/8729, a protocol of its own). Enable www-ssl with a certificate (a port other than one taken, e.g. 8443 when `reverse-proxy` holds 443) and put its port as *HTTPS port* - or choose **SSH**. |
| *handshake failure* (REST) | `www-ssl` is on but has no certificate, or `reverse-proxy` answers on that port - step 3 above. |
| *no CA on the router can sign* | Make one: **Make a CA on the router…** |
| *its CRL ... answered HTTP ...* / *could not be fetched* | `/ip service enable www`, and its `address=` lets acme and the clients in. |

### Renewals and the router's copies

RouterOS keeps every certificate its CA issued while the CA has a CRL ("crl in use, issued
certificate can only be revoked") and signs no two certificates of one subject. On a renewal
acme therefore revokes its copy from the last time on the router (reason *superseded*) just
before the new one is signed; a revoked certificate stays on the router, marked R, for the
CRL. A certificate acme did not make is never touched - acme says so instead. A certificate
the router signed but acme could not fetch (a key export refused, a connection cut) stays on
the router and the next try fetches it.
