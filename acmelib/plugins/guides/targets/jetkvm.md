# JetKVM - setup for acme

acme sets the certificate of the JetKVM's web interface (HTTPS) over its JSON-RPC API
(`POST https://<kvm>/api/rpc`, `setTLSState`, the **custom** mode) with an API token of
the **Admin** role. The KVM takes it **at once for new connections - no restart**, the
video session keeps running. acme reads the HTTPS state before (the same certificate
already there: nothing is sent) and after (the KVM must show the new one). The root CA is
left out of the chain. RSA or ECDSA keys.

## What you need

- JetKVM firmware **0.5.12 or later** (older ones have no `/api/rpc`).
- Network access from acme to the KVM over HTTPS: **TCP 443**.
- A **DNS name** for the KVM (e.g. `kvm.example.com`) pointing at its IP address - the
  certificate is for that name. acme gets the certificate with **DNS-01** (or from your
  own CA): the KVM cannot answer an HTTP-01 challenge.
- The KVM's time right (NTP) - without it its HTTPS does not answer.

## Set up the JetKVM

1. **Update the firmware**: *Settings → General → Update* - 0.5.12 or later.
2. **Set a password**: *Settings → Access* (newer firmware: *Settings → Password and
   HTTPS*). Without a password a newer firmware refuses an unknown name (`421 Unknown
   host`); if you keep it without one, add the DNS name under **Other names for this
   JetKVM**.
3. **Switch HTTPS to Self-signed first**: *Settings → Access → HTTPS Mode: Self-signed*.
   The KVM then answers on `https://`, so even acme's first connection (with the token and
   the private key) is encrypted. Never let acme talk to it over `http://`.
4. **Allow the API and make a token**: *Settings → Agents and API* (on some firmware under
   *Access*):
   - switch on **Allow agents and API access**,
   - **Create token**: a name (e.g. `acme`), the role **Admin** (View or Control cannot set
     the certificate), best **without an expiry** - a token that expires stops the renewals,
   - **copy the token** (`jk_...`): it is shown only once.
5. Optional: in *Agents and API* you can later see when the token was last used, and
   revoke it.

**The Admin token gives full control of the KVM** (a root shell too): make one token for
each KVM, keep it only in acme, revoke it when the KVM leaves acme.

## Fill in acme

| acme field | What to put there |
|---|---|
| Address | The KVM's DNS name - the one in the certificate, e.g. `kvm.example.com` |
| HTTPS port | `443` |
| API token | The `jk_...` token (`Bearer jk_...` pasted is fine too) |
| Check the device's certificate | **Off for the first deployment** (the KVM still serves its self-signed certificate), **on** after it |
| CA certificate (advanced) | The CA of the certificate, when it is from your own CA |
| Check what is served (deploy) | Empty: `<address>:443` |

Then a deployment of the certificate on this target. Short certificates (24 hours) mean
renewals several times a day, and when one lapses the next deployment needs *Check the
device's certificate* off once more: give the KVM a certificate of 30-90 days.

## Check it

- Press **Try** on the target: `JetKVM 0.5.12 at kvm.example.com: HTTPS self-signed`
  before the first deployment, `HTTPS custom - certificate ...` after it.
- Open `https://kvm.example.com` in a browser: the padlock shows the new certificate.
- After the first deployment switch **Check the device's certificate** on.

## Common problems

| acme says | Fix |
|---|---|
| *the API token is not valid, revoked or expired* (401) | Make a new token in *Agents and API* and put it in the target. |
| *the API token's role is not enough* (403) | The token is View or Control - make one with the **Admin** role. |
| *API access is switched off* (403) | *Agents and API → Allow agents and API access* on. |
| *a person controls the KVM now* (409) | Someone is in a session - acme tries again later. |
| *the device has no /api/rpc (404)* | Update the firmware to 0.5.12 or later. |
| *does not know the name ... (421 Unknown host)* | Set a password, or add the name in *Other names for this JetKVM*. |
| *failed to parse certificate / key* | The key does not belong to the certificate, or has a password. |
| *certificate verify failed* | First deployment: *Check the device's certificate* off once; own CA: put it in *CA certificate*. |
| *getTLSState shows another certificate - it did not keep it* | The KVM could not store it - look at its log (*Settings → Advanced → Troubleshooting*). |

**Back to the KVM's own certificate**: in its web interface (`http://<IP>` works too) set
*HTTPS Mode* back to **Self-signed**. A factory reset deletes acme's certificate - set the
password, HTTPS and the token again, then deploy. Port 80 keeps answering in the custom
mode (no redirect to https).
