# MikroTik RouterOS - nastavení pro acme

acme nahraje certifikát (celý řetězec) a jeho klíč na router jako soubory přes **SSH** (SCP/SFTP), naimportuje je (`/certificate import`), výsledek pojmenuje `acme-<jméno>-<datum>-<sériové číslo>`, nahrané soubory smaže a certifikát přiřadí vybraným službám - `www-ssl`, `api-ssl`, `reverse-proxy` (RouterOS 7.22+), SSTP serveru, OpenVPN serveru a profilům hotspotu (přihlášení přes HTTPS). Starší certifikáty acme, které žádná služba nepoužívá, se odstraní. Dva způsoby komunikace s routerem:

- **REST API (RouterOS 7) + SSH pro soubory** - výchozí; potřebuje `www-ssl` s certifikátem;
- **API: api-ssl / api (RouterOS 6 i 7)** - **na routeru nepotřebuje žádný certifikát** (api-ssl funguje i bez něj, když je vypnuté *Ověřovat certifikát zařízení*);
- **jen SSH (RouterOS 6)** - totéž příkazy CLI, také bez certifikátu.

U REST nebo API lze soubory i **zapsat přes REST / API** (*Soubory na router*), takže SSH vůbec netřeba.

**Jedno jméno napříč obnovami** (*Certifikát na routeru* v nasazení): certifikát má stále stejné jméno - prázdné: `acme-<jméno certifikátu>`, nebo zadané či nalezené přes **Najít na routeru**. Při obnově se nový naimportuje vedle, starý se přejmenuje na `<jméno>-old-<datum>`, nový dostane jméno a vše, co acme zná (IP služby, hotspot profily, IPsec identity, SSTP, OpenVPN), se na něj přepne; starý se pak smaže - nebo zůstane (a acme to řekne), když ho drží ještě něco jiného. Službu tak stačí na jméno navázat jednou (i ručně) a funguje dál. Pro nové nasazení je to výchozí a acme pak samo nic nenavazuje (*Navíc navázat na* prázdné).

## Co potřebujete

- RouterOS 7 (REST) nebo RouterOS 6 (jen SSH).
- Z acme: SSH (port 22) na router, a pro REST také HTTPS (`www-ssl`, port 443).
- Uživatele RouterOS ve skupině s politikami `read`, `write`, `api`, `rest-api`, `ssh`, `ftp` (`ftp` umožňuje zápis souborů přes SCP/SFTP; `rest-api` existuje jen v RouterOS 7).

## Nastavení RouterOS

1. Vytvořte skupinu a uživatele pro acme, povoleného jen ze serveru acme (zde `192.0.2.10`):

```text
/user group add name=acme policy=read,write,api,rest-api,ssh,ftp
/user add name=acme group=acme password="a-strong-password" address=192.0.2.10/32
```

   (Na RouterOS 6 vynechte `rest-api`.)

2. Volitelné, ale doporučené: přihlašování přes SSH klíčem. Nahrajte veřejný klíč vytvořený v acme (např. jako `acme.pub` přes Winbox **Files**) a pak:

```text
/user ssh-keys import public-key-file=acme.pub user=acme
```

3. Ověřte, že je SSH zapnuté a dosažitelné z acme:

```text
/ip service set ssh disabled=no address=192.0.2.10/32,10.0.0.0/8
```

4. Pro REST (RouterOS 7): `www-ssl` musí být zapnuté, s certifikátem. Nový router žádný nemá a RouterOS 7 bez `ca=` podepíše jen CA (jinak *failure: CA not found*) - vytvořte malou CA a první certifikát podepište jí (nebo krok vynechte: zvolte **API** nebo **jen SSH**, které certifikát nepotřebují, a `www-ssl` dostane certifikát prvním nasazením acme):

```text
/certificate add name=local-ca common-name=router-local-ca key-usage=key-cert-sign,crl-sign
/certificate sign local-ca
/certificate add name=selfsigned common-name=router.example.local key-usage=digital-signature,key-encipherment,tls-server
/certificate sign selfsigned ca=local-ca
/ip service set www-ssl certificate=selfsigned disabled=no
```

   Pro **API**: `/ip service set api-ssl disabled=no address=192.0.2.10/32` (8729; bez certifikátu komunikuje anonymně - *Ověřovat certifikát zařízení* vypnout), nebo `api` (8728, nešifrovaně).

   Pokud `www-ssl` omezujete adresou, přidejte do jeho `address` server acme. **Nešifrovanou službu `www` (HTTP) nechte vypnutou** - heslo se posílá v každém požadavku REST.

5. Pro SSTP / OpenVPN: servery musí existovat (`/interface sstp-server server`, `/interface ovpn-server server`); acme mění jen jejich certifikát.

## Vyplnění v acme

| Pole v acme | Co do něj zadat |
|---|---|
| Address | adresa routeru |
| Speak through | REST API (RouterOS 7) + SSH for the files, API: api-ssl / api, nebo SSH only (RouterOS 6) |
| api-ssl (TLS) / Port API | API: zapnuto = api-ssl 8729, vypnuto = api 8728; port, když je jiný |
| Soubory na router | REST / API: přes SSH (scp), nebo zapsat přes REST / API (bez SSH) |
| User | `acme` |
| Password | jeho heslo (pro REST a pro SSH, když není zadán klíč) |
| HTTPS port | 443 (port `www-ssl`) |
| SSH port | 22 |
| The SSH key | klíč vytvořený v acme (veřejná část importovaná v kroku 2); prázdné: použije se heslo |
| SSH host key / Trust the first host key seen (pokročilé) | host key routeru, nebo důvěřovat prvnímu viděnému |
| Check the device's certificate | při prvním běhu vypnuto, dokud je `www-ssl` self-signed (nebo ho vložte jako *CA certificate*); potom zapnuto |
| Certifikát na routeru (nasazení) | pokaždé nový (jako dřív), nebo **Jedno jméno napříč obnovami** |
| Certifikát na routeru - jméno (nasazení) | jedno jméno: prázdné = `acme-<jméno certifikátu>`; **Najít na routeru** vypíše certifikáty s klíčem a co je používá |
| Use it for (nasazení) | jedno na řádek: `www-ssl`, `api-ssl`, `reverse-proxy`, `sstp`, `ovpn`, `hotspot` (všechny profily hotspot serveru) nebo `hotspot:<profil>`; s jedním jménem může být prázdné |
| Previous versions to keep | kolik starších certifikátů acme zůstane na routeru |
| Check what is served | `router.example.com:443`, jeden na řádek |

## Ověření

- **Test** v acme přečte `/system/resource` (REST) nebo `/system resource print` (SSH) a ukáže verzi RouterOS. Tlačítko *Try* u SSH klíče spustí `/system identity print`.
- Na routeru:

```text
/certificate print detail where name~"acme-"
/ip service print detail where name~"ssl"
```

## Časté problémy

| Problém | Řešení |
|---|---|
| 401 při Testu (REST) | špatné heslo, skupina nemá `rest-api`/`read`, nebo `address` uživatele nezahrnuje acme |
| Přihlášení přes SSH odmítnuto | služba `ssh` vypnutá nebo omezená adresou, skupina nemá `ssh`, nebo klíč není uživateli importován |
| Nahrání souboru selže | skupina nemá `ftp` (potřeba pro zápis přes SCP/SFTP) |
| Chyba TLS při prvním běhu REST | `www-ssl` je self-signed: jednou vypněte *Check the device's certificate* nebo zadejte jeho certifikát jako CA |
| `the router took the certificate without its key` | nahrání klíče selhalo nebo nesedí; zkontrolujte soubory a volné místo na routeru |
| `not a service acme can bind on RouterOS` | používejte jen `www-ssl`, `api-ssl`, `reverse-proxy`, `sstp`, `ovpn`, `hotspot`, `hotspot:<profil>` (profil musí na routeru existovat) |
| `the old … is still used: kept` | používá ho jiná služba (např. IPsec, hotspot); přepněte ji ručně |
