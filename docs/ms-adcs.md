# Certificates from a Microsoft CA (AD CS Web Enrollment)

The `ms_adcs` issuer gets certificates from an Active Directory Certificate
Services CA through its **Web Enrollment** pages (`/certsrv`), the way a browser
does: the CSR acme made is posted with the template, the certificate fetched.
Nothing is installed on the Windows side beyond the *Certification Authority
Web Enrollment* role service.

**A way without the web service** (1.0.125): the source *Microsoft AD CS (through
acme-agent)* - [ms-adcs-agent.md](ms-adcs-agent.md) - has the acme-agent of a Windows
member server submit the request to the CA natively (RPC, Kerberos as its computer
account): no Web Enrollment, no IIS, no password in acme, and the agent's policy names
the CA and the templates.

**Directly over RPC** (1.0.125): the source *Microsoft AD CS (RPC, as certreq)* -
[ms-adcs-rpc.md](ms-adcs-rpc.md) - asks the CA itself the way certreq.exe does (MS-ICPR
over DCE/RPC, TCP 135 and the CA's RPC port), signed in with Kerberos or NTLMv2 and
always encrypted (packet privacy): no IIS, no Web Enrollment, nothing installed on Windows.

## What it does

1. `POST /certsrv/certfnsh.asp` with `Mode=newreq`, the CSR (`CertRequest`) and
   `CertAttrib=CertificateTemplate:<template>` (plus any *More attributes* lines).
2. Issued at once: `certnew.cer?ReqID=N&Enc=b64` gives the certificate,
   `certnew.p7b?ReqID=N&Enc=b64` the chain (else the CA's own chain,
   `certnew.p7b?ReqID=CACert`).
3. **Pending** (the template needs a certificate manager's approval): the
   request id is kept in the module's state, under the request's public key. The
   job ends with *the CA holds the request N … acme asks for it again at the next
   try*; every later try asks `certnew.cer?ReqID=N` until it is issued (or
   denied). The request is kept by the certificate (not by its key), with its
   key and CSR sealed beside it (1.0.80): a renewal that makes a new key each
   time still finds it, and the certificate issued after the approval comes
   with the key of the request - *Keep the key* is not needed. No new request
   is filed while one waits; a denied one is let go and the next try files a
   new one.
4. The certificate is checked to be for the request's key before it is taken.

## A standalone CA (1.0.165)

A CA not in Active Directory - *Standalone* in `certutil -cainfo`, often on a server of no
domain - has no templates. Set **Kind of CA** to *Standalone CA*: the *Template* field goes
away and the request goes without the `CertificateTemplate` attribute (the lines of *More
attributes* are still sent).

- **Signing in**: an account of the CA server itself where it is in no domain -
  *User* `SERVER\acme` (or *Domain* the server's name), NTLM or Basic over HTTPS; its rights
  on the CA: *Request Certificates* (CA → Properties → Security).
- **Its requests wait for a certificate manager** unless the CA is set to issue at once
  (CA → Properties → Policy Module → Properties: *Follow the settings in the certificate
  template, if applicable. Otherwise, automatically issue the certificate*). Waiting ones are
  fetched at the later tries, as with a template that needs approval.
- **The names** come from the request: acme's CSR carries them in its subjectAltName
  extension, which a standalone CA takes as it is. A CA set to take names only from the
  attributes (`certutil -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2`) is sent
  them as an attribute too: a line `SAN:dns=www.example.com&dns=api.example.com` in *More attributes*.
- A certificate's own template (its profile) is not used - the job says so.

## Signing in

| Way | IIS (Default Web Site → CertSrv → Authentication) |
|---|---|
| **Windows (NTLM)** - default | *Windows Authentication* on (providers *Negotiate* and/or *NTLM*). acme speaks NTLMv2 (pure Python, MD4 included), with a MIC and, over HTTPS, the channel binding Extended Protection wants. Kerberos-only (`Negotiate:Kerberos`) servers are not supported |
| **Basic** | *Basic Authentication* on, HTTPS only. Through acme's HTTP proxy settings like any other call |
| **Client certificate** | *SSL Settings: Require*, and the certificate mapped to an AD account (IIS client certificate mapping) |

The user: `user`, `DOMAIN\user` or `user@domain.local`; *Domain* is the NetBIOS
name (empty: the one the server says). The account needs **Read** and **Enroll**
on the template, and *Request Certificates* on the CA.

NTLM authenticates a TCP connection, not a request, so this module keeps its
own HTTP connections for NTLM and client certificates (they do not go through
the proxy of Settings → Proxy); Basic uses acme's HTTP like every module.

## The template

* **Load the list** (1.0.24) beside *Template* - in the source's form and, for
  each certificate, in *Add a certificate → Settings* - reads the templates the
  CA offers the signed-in user from its *Advanced Certificate Request* page
  (`GET /certsrv/certrqxt.asp`, the list `lbCertTemplateID`: each option's
  value is `<flags>;<template name>;...`, its text the display name - the page
  as [Certipy](https://github.com/ly4k/Certipy/pull/143) reads it). Only read:
  nothing is requested. The page shows only the templates published on the CA
  that the user may enroll for and Web Enrollment can use - a template missing
  there (e.g. one of schema 3 with a Key Storage Provider) is still sent by
  its name: choose *Type it yourself…* and type it.
* A certificate's own template (*Settings → Own*, kept in its profile) wins over
  the source's; not set, the source's is used.
* Give the template's **name**, not its display name (*Web Server* is
  `WebServer`; a copy is usually `WebServer2` or what you named it).
* *Subject Name: Supply in the request* - acme's CSR carries the names; a
  template that builds the subject from AD refuses it (0x80094005 / 0x80094004).
* *Request Handling: Allow private key to be exported* is not needed (the key
  never leaves acme).
* The CA must offer it: CA → *Certificate Templates* → New → *Certificate
  Template to Issue*.

## When it fails

| The job says | Code | Do |
|---|---|---|
| the CA does not offer this template | 0x80094800 | publish the template on the CA, or use its name, not the display name |
| the user may not enroll for this template | 0x80094012 | template → Security: Read + Enroll for the user |
| the CA refused the request's names | 0x80094005 | template: Supply in the request |
| the request has a key smaller than the template wants | 0x80094009 | a bigger key type |
| the CA does not let the user in (401) | | user, password, domain; Windows Authentication on for /certsrv |
| the CA's TLS certificate is not trusted | | put your internal root under *CA certificate of the web server* |

CES/CEP (the SOAP enrollment web services) are not spoken.
