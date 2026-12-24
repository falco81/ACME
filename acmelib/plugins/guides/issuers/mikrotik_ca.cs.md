# MikroTik RouterOS CA - nastavení pro acme

acme získává certifikáty od **certifikační autority uložené na routeru MikroTik**
(System → Certificates). RouterOS neumí podepsat žádost vytvořenou jinde, proto **klíč
vyrábí router**: acme přidá šablonu, nechá ji CA podepsat, vyexportuje certifikát i klíč
(klíč zamčený jednorázovým heslem), oba přečte a soubory z routeru hned smaže. Klíč se pak
v acme zapečetí jako každý jiný.

**Import ze zdroje** převezme, co už CA podepsala - **i s privátním klíčem**, pokud ho
router má.

## Co je potřeba

- Router RouterOS s CA, která má svůj klíč (příznaky `K` a `A` v `/certificate print`).
- Přístup pro acme - jeden z:
  - **REST API** (RouterOS 7): zapnutá služba `www-ssl`, TCP 443 z acme;
  - **API** (RouterOS 6 i 7): zapnutá služba `api-ssl` (TCP 8729) nebo `api` (8728) -
    certifikát na routeru netřeba (pak vypněte *Ověřovat certifikát zařízení*);
  - **SSH** (RouterOS 6 i 7): zapnutá služba `ssh`, TCP 22 z acme.

## Nastavení routeru

1. **CA**, pokud žádná není - nebo to nechte na acme: **Založit CA na routeru…** vedle
   *CA na routeru* ve formuláři zdroje ji tam založí (i s adresou CRL). Ručně:

   ```
   /certificate add name=myCA common-name="Example Router CA" key-size=prime256v1 days-valid=3650 key-usage=key-cert-sign,crl-sign
   /certificate sign myCA
   ```

2. **Skupina a uživatel pro acme** - práva **read, write, policy, sensitive**
   (*sensitive* dovolí export klíčů), k tomu **rest-api** pro REST, **api** pro API, nebo **ssh, ftp**
   pro SSH:

   ```
   /user group add name=acme policy=read,write,policy,sensitive,rest-api,api,ssh,ftp,!local,!telnet,!reboot,!winbox,!web,!sniff,!test,!romon,!password
   /user add name=acme group=acme password="<dlouhé heslo>" address=<IP acme>/32
   ```

3. **REST** je služba `www-ssl` (ne `api`/`api-ssl` na 8728/8729 - to je vlastní
   protokol). Potřebuje certifikát; když na routeru žádný není, podepište ho CA z kroku 1
   (RouterOS 7 bez `ca=` podepíše jen CA - jinak *failure: CA not found*), na volném
   portu (443 může držet `reverse-proxy`):

   ```
   /certificate add name=www-router common-name=<IP routeru> subject-alt-name=IP:<IP routeru> days-valid=3650 key-usage=digital-signature,key-encipherment,tls-server
   /certificate sign www-router ca=myCA
   /ip service set www-ssl certificate=www-router port=8443 address=<IP acme>/32 disabled=no
   ```

   *Port HTTPS* v acme: `8443`; *Ověřovat certifikát zařízení* vypnuto, nebo její CA (myCA,
   exportovanou) do *Certifikát CA*. Jednodušší: **API** (api-ssl) žádný certifikát na
   routeru nepotřebuje - pak vypněte *Ověřovat certifikát zařízení* - nebo **SSH**.

4. **SSH s klíčem** (lepší než heslo): ve zdroji stiskněte **Vytvořit klíč**, **Stáhnout**
   (veřejnou část), nahrajte `acme.pub` na router (Files, přetažením) a importujte ho:

   ```
   /user ssh-keys import public-key-file=acme.pub user=acme
   ```

   Totéž ukazuje **Jak to nastavit na serveru…** ve zdroji.

## Vyplnění v acme

| Pole v acme | Co tam dát |
|---|---|
| Adresa | Jméno nebo IP routeru, např. `router.example.local` |
| Mluvit přes | **REST API (RouterOS 7)** nebo **SSH (RouterOS 6 i 7)** |
| Uživatel / Heslo | Uživatel `acme`; heslo pro REST a pro SSH bez klíče |
| Port HTTPS | `443` (REST) |
| SSH port / SSH klíč | `22`; klíč vytvořený zde (SSH) - **Zkusit spojení** se přihlásí |
| CA na routeru | **Najít na routeru** vypíše CA, které mají svůj klíč (jediná se vybere); **Založit CA na routeru…** ji založí; **Zadat ručně…** pro jméno ručně, např. `myCA` |
| Platnost (dny) | `365`; vlastní dny certifikátu mají přednost |
| Ponechat certifikát na routeru | Zapnuto: router ho drží a umí ho revokovat |
| Ověřovat certifikát zařízení | REST: vypnuto, dokud má `www-ssl` self-signed certifikát |

Typy klíčů: ECDSA P-256 / P-384, RSA 2048 / 4096 (RouterOS nemá RSA 3072).

## CRL

CA založená s **adresou CRL** (`ca-crl-host`, výchozí je adresa routeru) vloží
`http://<adresa>/crl/...` do každého certifikátu, který podepíše, a router ten CRL
sám poskytuje:

```
/ip service enable www                 # port 80: klienti si tam CRL stahují
/ip service set www address=<sítě klientů>
/certificate settings set crl-use=yes  # router sám CRL také kontroluje
```

Revokace z acme (Revokovat u certifikátu) se do CRL dostane. **Test** u zdroje CRL
stáhne a řekne, kolik je revokovaných a do kdy platí. Ručně založená CA dostane adresu
při podpisu: `/certificate sign myCA ca-crl-host=<adresa>`.

## Kontrola

- **Test** u zdroje: `RouterOS 7.x at ...: the CA myCA (...) can sign`.
- Certifikát z tohoto zdroje: jeho úloha píše *the router got the template ...*,
  *the CA myCA signed ...*, *the certificate came*.
- Na routeru: `/certificate print` ukazuje `acme-<jméno>-<datum>-...` (příznaky `K I`)
  a v `/file print` nezůstal žádný soubor `acme-x-*`.
- **Certifikáty → Import ze zdroje → tento zdroj** vypíše, co CA podepsala.

## Časté problémy

| Problém | Řešení |
|---|---|
| `401` / špatné přihlašovací údaje | Uživatel nebo heslo; skupině chybí `rest-api`. |
| *refused the sign-in* (API) | Uživatel nebo heslo; skupině chybí `api`. |
| *TLS refused* (API) | api-ssl bez certifikátu: vypněte *Ověřovat certifikát zařízení*. |
| *has no certificate called ...* | Jméno CA ve zdroji není to v `/certificate`. |
| *holds no private key of the CA* | CA byla importována bez klíče - neumí podepisovat. |
| *gave no contents ... choose SSH* | REST ten soubor nevydá - přepněte na SSH. |
| *failure: ... not enough permissions* | Skupině chybí `sensitive` (export klíče) nebo `write`/`policy`. |
| *the router did not finish signing in time* | Velký RSA klíč na pomalém routeru - zkuste znovu, nebo ECDSA. |
| SSH: změnil se klíč hostitele | Router byl přeinstalován - nastavte *SSH host key* znovu. |
| *Connection refused* (REST) | REST je služba **www-ssl**, ne `api`/`api-ssl` (8728/8729, vlastní protokol). Zapněte www-ssl s certifikátem (na volném portu, např. 8443, když 443 drží `reverse-proxy`) a jeho port dejte do *Port HTTPS* - nebo zvolte **SSH**. |
| *handshake failure* (REST) | `www-ssl` je zapnuté, ale bez certifikátu, nebo na tom portu odpovídá `reverse-proxy` - krok 3 výše. |
| *no CA on the router can sign* | Založte ji: **Založit CA na routeru…** |
| *its CRL ... answered HTTP ...* / *could not be fetched* | `/ip service enable www` a jeho `address=` pustí acme i klienty. |

### Obnovy a kopie na routeru

RouterOS ponechává každý certifikát vydaný svou CA, dokud má CA CRL („crl in use, issued
certificate can only be revoked“), a nepodepíše dva certifikáty se stejným subjektem. Při
obnově proto acme svou kopii z minula na routeru těsně před podpisem nového revokuje (důvod
*superseded*); revokovaný certifikát zůstává na routeru označený R kvůli CRL. Certifikátu,
který acme nevytvořilo, se nedotkne - jen to oznámí. Certifikát, který router podepsal, ale
acme ho nestáhlo (odmítnutý export klíče, přerušené spojení), zůstane na routeru a další
pokus ho stáhne.
