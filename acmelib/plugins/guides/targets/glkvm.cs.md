# GL.iNet KVM (Comet) - nastavení pro acme

acme nastavuje certifikát webového rozhraní (HTTPS) GL.iNet Comet KVM (GL-RM1, GL-RM1PE,
GL-RM4PE) přes jeho API (`POST https://<kvm>/api/system/ssl_cert`) s heslem účtu `admin`.
KVM ho uloží a **sám restartuje svůj webový server** - asi sekundu, otevřená spojení
(i obraz) se přeruší a obnoví. acme pak **počká, až KVM začne posílat nový certifikát**,
a když ne, řekne to. Nejdřív porovná, co KVM posílá: stejný certifikát znovu neposílá.
Kořenová CA se z řetězce vynechává. Klíče RSA nebo ECDSA.

## Co je potřeba

- Firmware GLKVM **1.8.0 nebo novější** (výměna certifikátu přibyla v 1.8.0). Ověřeno
  podle RM4PE 1.10.5.
- Síťový přístup z acme na KVM přes HTTPS: **TCP 443**.
- **DNS jméno** pro KVM (např. `kvm.example.com`) směřující na jeho IP adresu -
  certifikát je na to jméno. acme ho získá přes **DNS-01** (nebo z vaší vlastní CA): KVM
  neumí odpovědět na výzvu HTTP-01.
- Pro první nasazení dostupné SSH na KVM (`root`, stejné heslo jako do webu) - cesta
  zpět, kdyby se webový server nespustil.

## Nastavení KVM

1. **Aktualizujte firmware**: *Settings → Firmware* - 1.8.0 nebo novější, nejlépe
   nejnovější.
2. **Heslo**: heslo účtu `admin` webového rozhraní - acme ho posílá v každém požadavku
   (jen přes HTTPS).
3. **Dvoufázové ověření** (nepovinné): je-li zapnuté, uschovejte jeho **tajný klíč**
   (base32 text zobrazený při nastavení) - acme si kód vytváří samo. Potvrzení na
   displeji KVM se týká jen přihlašovací stránky, acme ho nepotřebuje.
4. **Čas**: správný čas na KVM (NTP), i kvůli dvoufázovému ověření.

## Vyplnění v acme

| Pole v acme | Co tam patří |
|---|---|
| Adresa | DNS jméno KVM - to v certifikátu, např. `kvm.example.com` |
| Port HTTPS | `443` |
| Uživatel | `admin` |
| Heslo | Heslo KVM |
| Tajný klíč dvoufázového ověření | Jen při zapnutém dvoufázovém ověření: jeho base32 klíč |
| Ověřovat certifikát zařízení | **Vypnuto pro první nasazení** (KVM ještě posílá svůj self-signed certifikát), **zapnuto** potom |
| Certifikát CA (pokročilé) | CA certifikátu, pokud je z vaší vlastní CA |
| Kontrola toho, co se posílá (nasazení) | Prázdné: `<adresa>:443` |

Pak nasazení certifikátu na tento cíl. Dejte KVM certifikát na 30-90 dní; celý požadavek
smí mít nejvýš **32 KiB** (starší firmware 8 KiB) - malý ho udrží klíč **ECDSA P-256**.

## Kontrola

- Stiskněte **Vyzkoušet** u cíle: `GL-RM4PE 1.10.5 at kvm.example.com - serves ...`.
- Po prvním nasazení otevřete `https://kvm.example.com`: zámek ukáže nový certifikát.
  Pak zapněte **Ověřovat certifikát zařízení**.

## Čeho se acme vyvaruje

- KVM kontroluje jen **první** certifikát řetězce; poškozený druhý by přijal a webový
  server by se nespustil. acme přečte všechny certifikáty předem a při poškozeném nic
  nepošle.
- Prázdný požadavek vrátí vlastní certifikát KVM - acme nikdy neposílá prázdný certifikát
  ani klíč.
- `GET /api/system/ssl_cert` vrací i soukromý klíč - acme ho nikdy nečte.

## Časté problémy

| acme hlásí | Řešení |
|---|---|
| *the KVM refused the account (401/403)* | Heslo; při dvoufázovém ověření tajný klíč a čas na KVM. |
| *locked sign-ins ... (429)* | 10 chybných hesel za 10 minut: počkejte 10 minut a opravte heslo. |
| *no such API (404)* | Aktualizujte firmware na 1.8.0 nebo novější. |
| *too large (413)* / *over 32 KiB* | Použijte klíč ECDSA P-256; starší firmware bere jen 8 KiB. |
| *the key does not belong to the first certificate* | Jiný klíč, nebo řetězec ve špatném pořadí. |
| *did not take the key* | Klíč má heslo. |
| *saved the certificate, but its HTTPS does not answer* | Přes SSH: `/etc/init.d/S99kvmd-nginx restart`; soubory jsou `/etc/kvmd/user/ssl/server.crt` a `server.key`. |
| *certificate verify failed* | První nasazení: *Ověřovat certifikát zařízení* jednou vypnout; vlastní CA: vložte ji do *Certifikát CA*. |

**Návrat k vlastnímu certifikátu KVM**: pošlete `{}` na `/api/system/ssl_cert` (s
hlavičkami `X-KVMD-User` / `X-KVMD-Passwd`), nebo přes SSH smažte `server.crt` a
`server.key` v `/etc/kvmd/user/ssl/` a restartujte webový server - KVM si vytvoří nový
self-signed. Po aktualizaci firmwaru nebo továrním nastavení certifikát zkontrolujte.
