# JetKVM - nastavení pro acme

acme nastavuje certifikát webového rozhraní JetKVM (HTTPS) přes jeho JSON-RPC API
(`POST https://<kvm>/api/rpc`, `setTLSState`, režim **custom**) s API tokenem role
**Admin**. KVM ho použije **hned pro nová spojení - bez restartu**, video relace běží dál.
acme stav HTTPS přečte předem (stejný certifikát už tam je: nic se neposílá) i potom (KVM
musí ukázat ten nový). Kořenová CA se z řetězu vynechává. Klíče RSA nebo ECDSA.

## Co je potřeba

- Firmware JetKVM **0.5.12 nebo novější** (starší nemají `/api/rpc`).
- Síťový přístup z acme na KVM přes HTTPS: **TCP 443**.
- **DNS jméno** pro KVM (např. `kvm.example.com`) směřující na jeho IP adresu - certifikát
  je na to jméno. acme certifikát získá přes **DNS-01** (nebo z vaší vlastní CA): KVM
  neumí odpovědět na výzvu HTTP-01.
- Správný čas na KVM (NTP) - bez něj jeho HTTPS neodpovídá.

## Nastavení JetKVM

1. **Aktualizujte firmware**: *Settings → General → Update* - 0.5.12 nebo novější.
2. **Nastavte heslo**: *Settings → Access* (novější firmware: *Settings → Password and
   HTTPS*). Bez hesla novější firmware odmítne neznámé jméno (`421 Unknown host`); pokud ho
   necháte bez hesla, přidejte DNS jméno do **Other names for this JetKVM**.
3. **Nejdřív přepněte HTTPS na Self-signed**: *Settings → Access → HTTPS Mode:
   Self-signed*. KVM pak odpovídá na `https://`, takže i první spojení acme (s tokenem a
   privátním klíčem) je šifrované. Nikdy nenechte acme mluvit s KVM přes `http://`.
4. **Povolte API a vytvořte token**: *Settings → Agents and API* (na některém firmwaru
   pod *Access*):
   - zapněte **Allow agents and API access**,
   - **Create token**: jméno (např. `acme`), role **Admin** (View ani Control certifikát
     nastavit neumí), nejlépe **bez expirace** - token, který vyprší, zastaví obnovy,
   - **zkopírujte token** (`jk_...`): zobrazí se jen jednou.
5. Volitelně: v *Agents and API* později uvidíte, kdy byl token naposledy použit, a můžete
   ho zrušit.

**Admin token dává plnou kontrolu nad KVM** (i root shell): pro každé KVM jeden token,
uložený jen v acme; zrušte ho, když KVM z acme odebíráte.

## Vyplnění v acme

| Pole v acme | Co tam dát |
|---|---|
| Adresa | DNS jméno KVM - to v certifikátu, např. `kvm.example.com` |
| Port HTTPS | `443` |
| API token | Token `jk_...` (vložené `Bearer jk_...` vadí taky ne) |
| Ověřovat certifikát zařízení | **Vypnuto pro první nasazení** (KVM ještě posílá svůj self-signed certifikát), potom **zapnuto** |
| Certifikát CA (pokročilé) | CA certifikátu, pokud je z vaší vlastní CA |
| Zkontrolovat, co se servíruje (nasazení) | Prázdné: `<adresa>:443` |

Pak nasazení certifikátu na tento target. Krátké certifikáty (24 hodin) znamenají obnovy
několikrát denně, a když jeden vyprší, další nasazení potřebuje *Kontrolovat certifikát
zařízení* znovu jednou vypnout: dejte KVM certifikát na 30-90 dní.

## Kontrola

- Stiskněte **Vyzkoušet** na targetu: před prvním nasazením `JetKVM 0.5.12 na
  kvm.example.com: HTTPS self-signed`, po něm `HTTPS custom - certificate ...`.
- Otevřete `https://kvm.example.com` v prohlížeči: zámek ukazuje nový certifikát.
- Po prvním nasazení zapněte **Ověřovat certifikát zařízení**.

## Časté problémy

| acme hlásí | Řešení |
|---|---|
| *API token je neplatný, zrušený nebo prošlý* (401) | Vytvořte nový token v *Agents and API* a vložte ho do targetu. |
| *role API tokenu nestačí* (403) | Token má roli View nebo Control - vytvořte token s rolí **Admin**. |
| *přístup k API je vypnutý* (403) | *Agents and API → Allow agents and API access* zapnout. |
| *KVM teď ovládá člověk* (409) | Někdo je v relaci - acme to zkusí později. |
| *zařízení nemá /api/rpc (404)* | Aktualizujte firmware na 0.5.12 nebo novější. |
| *zařízení nezná jméno ... (421 Unknown host)* | Nastavte heslo, nebo přidejte jméno do *Other names for this JetKVM*. |
| *failed to parse certificate / key* | Klíč nepatří k certifikátu, nebo má heslo. |
| *certificate verify failed* | První nasazení: *Ověřovat certifikát zařízení* jednou vypnout; vlastní CA: vložte ji do *Certifikát CA*. |
| *getTLSState ukazuje jiný certifikát - neuložil ho* | KVM ho nedokázalo uložit - podívejte se do jeho logu (*Settings → Advanced → Troubleshooting*). |

**Zpět na vlastní certifikát KVM**: v jeho webovém rozhraní (funguje i `http://<IP>`)
nastavte *HTTPS Mode* zpět na **Self-signed**. Tovární reset certifikát z acme smaže -
nastavte znovu heslo, HTTPS a token a pak nasaďte. Port 80 v režimu custom odpovídá dál
(bez přesměrování na https).
