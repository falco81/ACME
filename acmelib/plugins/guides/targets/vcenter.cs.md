# VMware vCenter Server - nastavení pro acme

Pro **vCenter 7.x, 8.x a 9.x**. acme si verzi vCenteru zjistí sám, bez přihlášení (*about* z VI JSON API od 8.0 U1, jinak ze SOAP ServiceContent), a udělá, co ta verze potřebuje:

| vCenter | API | Po výměně |
|---|---|---|
| 7.0 GA, 7.0 U1 | `/rest` (`{"spec"}` / `{"value"}`) | restart služeb (minuty) |
| 7.0 U2, U3 | `/api` | restart služeb |
| 8.0 GA, 8.0 U1 | `/api` | restart služeb |
| 8.0 U2 a novější, 9.x | `/api` | bez restartu |

Když verzi nejde přečíst, použije `/api` (a `/rest`, jen když `/api` odpoví 404) a počká jako na restart. Verzi modulu (7.x / 8.x / 9.x) zvolte, když chcete, aby acme vCenter jiné řady odmítl.

## Co acme udělá

1. Přečte verzi (bez přihlášení) a přihlásí se: `POST /api/session` (základní autentizace;
   7.0 GA/U1: `POST /rest/com/vmware/cis/session`). Špatné heslo (401) se na druhém API
   nezkouší - účet by se mohl zablokovat.
2. Přečte nasazený certifikát machine SSL (`GET .../certificate-management/vcenter/tls`);
   je-li stejný, nic nedělá.
3. Vypíše **důvěryhodné kořeny** vCenteru a **každou CA řetězce, které ještě nevěří, přidá
   zvlášť** (nejdřív kořen, pak mezilehlé) - porovnává podle certifikátu, ne podle id. Žádnou
   CA nikdy neodebere.
4. Vymění certifikát: `PUT .../tls` s `cert` (certifikát a mezilehlé), `key` (PEM, nešifrovaný)
   a `root_cert`. Když odpověď nepřijde (vCenter restartuje: přerušené spojení, 502 - 504),
   změna se **znovu neposílá**.
5. Přihlásí se znovu a ptá se, dokud vCenter **neřekne nový certifikát** (s restartem až
   20 minut, bez něj zhruba minutu); pak kontrola toho, co posílá port 443.

## Co potřebujete

- Síťový přístup z acme na vCenter: **TCP 443**.
- Uživatele SSO s oprávněními **System.Read**, **CertificateManagement.Manage** a
  **CertificateManagement.Administer** (mají je členové *Administrators* ve `vsphere.local`).
- Certifikát, který vCenter přijme: **klíč RSA 2048 - 8192 bitů** (ne ECDSA), **FQDN vCenteru
  (PNID) v SAN**, žádný wildcard, ne RSASSA-PSS / SHA-1 / MD5; každá CA řetězce s CA:TRUE a
  keyCertSign (kontroluje se od 8.0 U1). Let's Encrypt: profil *classic*, DNS-01.
- **Kořenový certifikát CA** v PEM, když ho řetězec neobsahuje (pro Let's Encrypt ISRG Root
  X1) - acme ho vloží do důvěryhodných kořenů.
- S restartem (7.x, 8.0 GA/U1): servisní okno.

## Nastavení vCenteru

1. **vSphere Client → Administration → Single Sign On → Users and Groups → Users** →
   `vsphere.local` → **Add**, např. `acme`.
2. **Administration → Access Control → Roles → New**: *System → Read*, *Certificate
   Management → Manage* a *Create/Delete (Admins priv)*; pak **Global Permissions → Add**:
   `acme@vsphere.local`, tuto roli, *Propagate to children* - nebo uživatele přidejte do
   *Administrators*.
3. Stáhněte kořenovou CA, kterou řetězec končí (pro Let's Encrypt ISRG Root X1).
4. Ověřte, že vCenter je v režimu, který přijme vlastní certifikát machine SSL
   (**Administration → Certificates → Certificate Management**); vestavěná obnova od 8.0 U3h
   je ve vlastním režimu vypnutá.

## Vyplnění v acme

| Pole v acme | Co tam dát |
|---|---|
| Adresa | FQDN vCenteru, např. `vcenter.example.local` |
| HTTPS port | `443` |
| Uživatel | `acme@vsphere.local` (výchozí `administrator@vsphere.local`) |
| Heslo | Jeho heslo |
| Ověřovat certifikát zařízení | Zapnuto; dokud má vCenter certifikát VMCA, vložte kořen VMCA do *Certifikát CA* |
| Certifikát CA (pokročilé) | Kořen VMCA (`https://<vcenter>/certs/download.zip`) |
| Kořenový certifikát CA (nasazení) | Kořen v PEM; prázdné: poslední certifikát řetězce |
| Přidat řetězec do důvěryhodných kořenů (nasazení) | Zapnuto (výchozí) |
| Kontrolovat, co se posílá | Prázdné: adresa vCenteru |

```text
https://vcenter.example.local/api/vcenter/certificate-management/vcenter/tls
```

## Kontrola

- **Vyzkoušet** u cíle: acme přečte verzi, přihlásí se a přečte certifikát.
- Po nasazení: **Administration → Certificates → Certificate Management → Machine SSL
  Certificate**, nebo

  ```sh
  openssl s_client -connect vcenter.example.local:443 </dev/null 2>/dev/null | openssl x509 -noout -subject -enddate
  ```

## Časté problémy

| Problém | Řešení |
|---|---|
| `401` při přihlášení | Špatný uživatel/heslo; tvar `uživatel@vsphere.local`. |
| `403` | Chybí oprávnění výše; přidejte uživatele do *Administrators*. |
| `404` při výměně | Chybí klíč, nebo je šifrovaný. |
| `400` k řetězci | Vyplňte *Kořenový certifikát CA*, nechte zapnuté přidání řetězce. |
| `400` neplatný certifikát | Klíč není RSA, FQDN chybí v SAN, wildcard, PSS/SHA-1. |
| „does not say the new certificate“ | Služby nenaběhly: `/var/log/vmware/vmcad/certificate-manager.log`. |
| Odmítnutá verze | Zvolte verzi modulu pro tu řadu, nebo základní (verzi zjistí sám). |

Další systémy, které si certifikát vCenteru pamatují (NSX, SRM, Aria, Horizon, VCD), ho mohou
potřebovat znovu; VCHA nemá výměnu bez výpadku; ve VCF použijte SDDC Manager.
