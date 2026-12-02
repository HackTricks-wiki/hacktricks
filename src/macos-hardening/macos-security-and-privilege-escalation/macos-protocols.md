# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>macOS-netwerkdienste en -protokolle

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="afstandtoegangdienste"></span><span class="translation-source-anchor" id="remote-access-services"></span>Dienste vir afstandtoegang

Dit is algemene dienste vir afstandtoegang tot macOS-stelsels.<sup>[[11]](#references)</sup>\
Jy kan hierdie dienste aktiveer of deaktiveer in `System Settings` --> `Sharing`<sup>[[1]](#references)</sup>

- **VNC**, bekend as “Screen Sharing” (tcp:5900)
- **SSH**, genaamd “Remote Login” (tcp:22)
- **Apple Remote Desktop** (ARD), of “Remote Management” (tcp:3283, tcp:5900)
- **AppleEvent**, bekend as “Remote Apple Event” (tcp:3031)

Kontroleer of enigeen geaktiveer is deur die volgende uit te voer:

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="deelkonfigurasie-plaaslik-enumereren"></span><span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>Lys delingskonfigurasie plaaslik

Wanneer jy reeds plaaslik kode op ’n Mac kan uitvoer, **kontroleer die gekonfigureerde toestand**, nie net die luisterende sokke nie. `systemsetup` en `launchctl` wys jou gewoonlik of die diens administratief geaktiveer is, terwyl `kickstart` en `system_profiler` help om die werklike ARD/Sharing-konfigurasie te bevestig:

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>Pentesting van ARD

Apple Remote Desktop (ARD) is ’n verbeterde weergawe van [Virtual Network Computing (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing) wat vir macOS aangepas is en bykomende funksies bied. ’n Opvallende kwesbaarheid in ARD is die verifikasiemetode vir die beheerskerm se wagwoord: dit gebruik slegs die eerste 8 karakters van die wagwoord. Dit maak ARD vatbaar vir [brute force-aanvalle](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) met hulpmiddels soos Hydra of [GoRedShell](https://github.com/ahhh/GoRedShell/), aangesien daar by verstek geen beperkings op die aantal pogings is nie.<sup>[[2]](#references)</sup>

Kwesbare instansies kan met **nmap** se `vnc-info`-skrip geïdentifiseer word. Dienste wat `VNC Authentication (2)` ondersteun, is veral vatbaar vir brute force-aanvalle omdat wagwoorde tot 8 karakters verkort word.

Gebruik die volgende opdrag om ARD vir verskeie administratiewe take, soos die verkryging van hoër voorregte, toegang tot die grafiese gebruikerskoppelvlak of die monitering van gebruikers, te aktiveer:

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD bied veelsydige vlakke van beheer, insluitend waarneming, gedeelde beheer en volle beheer, met sessies wat voortduur selfs nadat gebruikerswagwoorde verander is. Dit maak dit moontlik om Unix-opdragte direk te stuur en dit as root vir administratiewe gebruikers uit te voer. Taakskedulering en Remote Spotlight-soektogte is noemenswaardige funksies wat afgeleë soektogte na sensitiewe lêers op verskeie masjiene vergemaklik sonder om veel impak te hê.

Uit ’n operateur se oogpunt het **Monterey 12.1+ die werkvloeie vir afgeleë aktivering verander** in sentraal bestuurde toestelomgewings. As jy reeds die slagoffer se MDM beheer, is Apple se `EnableRemoteDesktop`-opdrag dikwels die netjiesste manier om afgeleë werkskermfunksionaliteit op nuwer stelsels te aktiveer. As jy reeds toegang tot die gasheer verkry het, is `kickstart` steeds nuttig om ARD-voorregte vanaf die opdragreël te ondersoek of te herkonfigureer.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Misbruik van lêerkopiëring vóór verifikasie in Apple Screen Sharing (RFB 003.889 / sekuriteitstipe 36)

Onlangse `screensharingd`-navorsing het getoon dat Apple Screen Sharing nie altyd net klassieke VNC-verifikasie gebruik nie: nuwer weergawes gebruik **RFB `003.889`** en adverteer **sekuriteitstipe `36`**, waar **SRP** eers verifieer en **ChaCha20-Poly1305** eers geïnstalleer word nadat `ccsrp_server_verify_session` slaag. Volgens die openbare uiteensetting is die fout in **macOS Tahoe 26.6** (**27 Julie 2026**) reggestel.<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

’n Nuttige patroon om te onthou, is die **omseiling van die ontleder deur ’n verouderde status**: ná ’n suksesvolle leesaksie van ’n lengte van 4 grepe moet elke tak vir ’n te groot waarde of fout ’n nuwe fout terugstuur. Op geaffekteerde weergawes veroorsaak ’n big-endian SRP-raamlengte van **`>= 32768`** dat die afkeurpad die vorige suksesstatus van `NetBufferRead` hergebruik (`0`), sodat die oproeper die sessie as geverifieer merk al is geen wagwoordbewys uitgevoer nie en geen vervoerenkripsie geïnstalleer nie. Omdat ongeleesde grepe in die gedeelde sokbuffer bly, kan ’n aanvaller **ongeldige SRP-data en RFB-boodskappe vir ná verifikasie in dieselfde TCP-sarsie agtereenvolgens stuur** en dit as **geverifieerde verkeer in skoonteks** laat ontleed.<sup>[[8]](#references)</sup>

Ná die omseiling word Apple se eie **lêerkopiëringsboodskap** **`0x22`** ’n **primitief om lêers as root te lees en te skryf**, omdat `screensharingd` as root loop:<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: lees van ’n willekeurige lêer
- `kind=2` / `StartFileReceive`: skryf na ’n willekeurige lêer
- Verskillende `sid`-waardes laat jou verskeie transaksies deur een verbinding stuur
- Stel in `kind=101` (`NewItem`) greep `14` / `arg[0]` op `0x01` vir ’n gewone lêer, die payload-verplasing by `+42` op ’n **nie-nul** big-endian-lêergrootte, en die payload-verplasing by `+0x5a` op die verlangde Unix-modus (`0600` as ’n crontab die teiken is)

Interessante moontlikhede ná ’n skryfoperasie op skryfbare paaie sluit **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`** en **`/var/root/.ssh/authorized_keys`** in. **SIP keer nie die omseiling van verifikasie of die lees van lêers as root nie**, maar dit blokkeer wel sommige skryfteikens soos **`/var/at`**; uitvoering via cron werk dus slegs wanneer SIP gedeaktiveer is. Op gashere waarop SIP by verstek geaktiveer is, dink eerder aan **“die skryf van lêers as root na bevoorregte lêers wat outomaties verwerk word”** as aan onmiddellike kode-uitvoering.<sup>[[8]](#references)</sup>

Nog ’n SRP-slaggat uit dieselfde navorsing: bedieners moet **`A mod N != 0`** valideer (volgens RFC 5054), nie net `A > 0` nie. As **`A = N`** aanvaar word, kan dit die gedeelde geheim na nul dwing en wagwoordverifikasie ondermyn.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**Idees vir opsporing**

- Slegs sessies van sekuriteitstipe `36` waar die lengte van die eerste SRP-raam **`>= 32768`** is
- Sessies wat begin om ongeënkripteerde **`0x22`**-lêerkopieerverkeer te verwerk voordat enige SRP-bewys suksesvol was of ’n syfer geïnstalleer is
- Herhaalde kortstondige herprobeerslae teen **TCP/5900**, saam met verskeie lêerkopieer-`sid`-waardes in een vlaag
- Onverwagte skepping van **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`** of **`/var/root/.ssh/authorized_keys`** nadat Screen Sharing blootgestel is

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Penetrasiestoetsing van Remote Apple Events (RAE / EPPC)

Apple noem hierdie funksie **Remote Application Scripting** in moderne System Settings. Onderliggend stel dit die **Apple Event Manager** op afstand via **EPPC** oor **TCP/3031** deur die `com.apple.AEServer`-diens beskikbaar. Palo Alto Unit 42 het dit weer uitgelig as ’n praktiese primitief vir **laterale beweging in macOS**, omdat geldige aanmeldbewyse saam met ’n geaktiveerde RAE-diens ’n operateur in staat stel om skripbeheerbare toepassings op ’n afgeleë Mac te beheer.<sup>[[6]](#references)</sup>

Nuttige kontroles:

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

As jy reeds admin/root op die teiken het en dit wil aktiveer:

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

Basiese verbindingstoets vanaf 'n ander Mac:

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

In die praktyk is die misbruik nie tot Finder beperk nie. Enige **skripbare toepassing** wat die vereiste Apple-gebeurtenisse aanvaar, word ’n aanvalsvlak op afstand. Dit maak RAE veral interessant ná die diefstal van aanmeldbewyse op interne macOS-netwerke.

#### <span class="translation-source-anchor" id="onlangse-screen-sharing--ard-vulnerabilities-2023-2025"></span><span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Onlangse kwesbaarhede in skermdeling / ARD (2023-2025)

| Jaar | CVE | Komponent | Impak | Reggestel in |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|Skermdeling|Verkeerde sessieweergawe kon veroorsaak dat die *verkeerde* werkskerm of venster oorgedra word, wat sensitiewe inligting kon uitlek|macOS Sonoma 14.2.1 (Des 2023) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|Skermdelingbediener|’n Gebruiker met toegang tot skermdeling kon moontlik **’n ander gebruiker se skerm** sien weens ’n probleem met toestandsbestuur|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (Okt-Des 2024) <sup>[[7]](#references)</sup>|

**Wenke vir verharding**

* Deaktiveer *Skermdeling*/*Afstandbestuur* wanneer dit nie streng noodsaaklik is nie.
* Hou macOS volledig bygewerk (Apple stel oor die algemeen sekuriteitsregstellings vir die laaste drie hoofweergawes vry).
* Gebruik ’n **sterk wagwoord** *en* sorg dat die opsie *“VNC-kykers mag die skerm met ’n wagwoord beheer”* waar moontlik **gedeaktiveer** is.
* Plaas die diens agter ’n VPN in plaas daarvan om TCP 5900/3283 aan die internet bloot te stel.
* Voeg ’n reël by die toepassingsfirewall om `ARDAgent` tot die plaaslike subnet te beperk:

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Bonjour-protokol

Bonjour, ’n tegnologie wat deur Apple ontwerp is, stel **toestelle op dieselfde netwerk in staat om die dienste wat mekaar aanbied, op te spoor**. Dit staan ook bekend as Rendezvous, **Zero Configuration** of Zeroconf en stel ’n toestel in staat om by ’n TCP/IP-netwerk aan te sluit, **outomaties ’n IP-adres te kies** en sy dienste aan ander toestelle op die netwerk bekend te maak.

Zero Configuration Networking, wat deur Bonjour verskaf word, verseker dat toestelle die volgende kan doen:

- **Outomaties ’n IP-adres verkry**, selfs wanneer daar geen DHCP-bediener is nie.
- **Name na adresse omskakel** sonder dat ’n DNS-bediener nodig is.
- **Dienste opspoor** wat op die netwerk beskikbaar is.

Toestelle wat Bonjour gebruik, ken aan hulself ’n **IP-adres uit die 169.254/16-reeks** toe en verifieer dat dit uniek op die netwerk is. Macs hou ’n inskrywing vir hierdie subnet in hul roeteringstabel by; dit kan met `netstat -rn | grep 169` nagegaan word.

Vir DNS gebruik Bonjour die **Multicast DNS (mDNS)-protokol**. mDNS werk oor **poort 5353/UDP** en gebruik **standaard-DNS-navrae**, maar rig dit aan die **multicast-adres 224.0.0.251**. Hierdie benadering verseker dat alle toestelle op die netwerk wat luister, die navrae kan ontvang en daarop kan reageer, sodat hul rekords bygewerk kan word.

Wanneer elke toestel by die netwerk aansluit, kies dit self ’n naam wat gewoonlik op **.local** eindig en wat van die gasheernaam afgelei of lukraak gegenereer kan word.

Die ontdekking van dienste binne die netwerk word deur **DNS Service Discovery (DNS-SD)** moontlik gemaak. DNS-SD gebruik die formaat van DNS SRV-rekords en gebruik **DNS PTR-rekords** om verskeie dienste te kan lys. ’n Kliënt wat ’n spesifieke diens soek, sal ’n PTR-rekord vir `<Service>.<Domain>` aanvra en, as die diens op verskeie gashere beskikbaar is, ’n lys PTR-rekords in die formaat `<Instance>.<Service>.<Domain>` terugkry.

Die `dns-sd`-nutsprogram kan gebruik word om **netwerkdienste op te spoor en bekend te maak**. Hier is ’n paar voorbeelde van hoe dit gebruik word:

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>Soek na SSH-dienste

Om na SSH-dienste op die netwerk te soek, word die volgende opdrag gebruik:

```bash
dns-sd -B _ssh._tcp
```

Hierdie opdrag begin soek na \_ssh.\_tcp-dienste en gee besonderhede soos die tydstempel, vlae, koppelvlak, domein, dienstipe en instansienaam weer.

### <span class="translation-source-anchor" id="advertering-van-n-http-diens"></span><span class="translation-source-anchor" id="advertising-an-http-service"></span>Adverteer ’n HTTP-diens

Om ’n HTTP-diens te adverteer, kan jy die volgende gebruik:

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

Hierdie opdrag registreer 'n HTTP-diens met die naam "Index" op poort 80 met 'n pad van `/index.html`.

Om daarna na HTTP-dienste op die netwerk te soek:

```bash
dns-sd -B _http._tcp
```

Wanneer ’n diens begin, kondig dit sy beskikbaarheid aan alle toestelle op die subnet aan deur sy teenwoordigheid via multicast uit te saai. Toestelle wat in hierdie dienste belangstel, hoef nie versoeke te stuur nie, maar luister bloot na hierdie aankondigings.

Vir ’n gebruikersvriendeliker koppelvlak kan die **Discovery - DNS-SD Browser**-toepassing, wat in die Apple App Store beskikbaar is, die dienste wat op jou plaaslike netwerk aangebied word, visueel vertoon.

Alternatiewelik kan pasgemaakte skripte geskryf word om dienste met die `python-zeroconf`-biblioteek te deurblaai en te ontdek. Die [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf)-skrip demonstreer hoe om ’n diensblaaier vir `_http._tcp.local.`-dienste te skep en druk dienste wat bygevoeg of verwyder word, uit:

```python
from zeroconf import ServiceBrowser, Zeroconf

class MyListener:

    def remove_service(self, zeroconf, type, name):
        print("Service %s removed" % (name,))

    def add_service(self, zeroconf, type, name):
        info = zeroconf.get_service_info(type, name)
        print("Service %s added, service info: %s" % (name, info))

zeroconf = Zeroconf()
listener = MyListener()
browser = ServiceBrowser(zeroconf, "_http._tcp.local.", listener)
try:
    input("Press enter to exit...\n\n")
finally:
    zeroconf.close()
```

### <span class="translation-source-anchor" id="macos-spesifieke-bonjour-opsporing"></span><span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>macOS-spesifieke Bonjour-verkenning

Op macOS-netwerke is Bonjour dikwels die maklikste manier om **oppervlakke vir afstandsadministrasie** te vind sonder om die teiken direk aan te raak. Apple Remote Desktop kan self kliënte deur Bonjour ontdek, dus is dieselfde ontdekkingsdata nuttig vir ’n aanvaller.

```bash
# Enumerate every advertised service type first
dns-sd -B _services._dns-sd._udp local

# Then look for common macOS admin surfaces
dns-sd -B _rfb._tcp local      # Screen Sharing / VNC
dns-sd -B _ssh._tcp local      # Remote Login
dns-sd -B _eppc._tcp local     # Remote Apple Events / EPPC

# Resolve a specific instance to hostname, port and TXT data
dns-sd -L "<Instance>" _rfb._tcp local
dns-sd -L "<Instance>" _eppc._tcp local
```

Vir meer omvattende tegnieke vir **mDNS-spoofing, nabootsing en ontdekking oor subnetgrense heen**, raadpleeg die toegewyde bladsy:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="bonjour-oor-die-netwerk-enumereren"></span><span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>Bonjour oor die netwerk opspoor

* **Nmap NSE** – ontdek dienste wat deur ’n enkele gasheer geadverteer word:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  Die `dns-service-discovery`-skrip stuur ’n `_services._dns-sd._udp.local`-navraag en lys dan elke geadverteerde dienstipe. 

* **mdns_recon** – Python-instrument wat hele adresreekse skandeer op soek na *verkeerd gekonfigureerde* mDNS-reageerders wat unicast-navrae beantwoord (nuttig om toestelle te vind wat oor subnetwerke/WAN bereikbaar is):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  Dit sal gashere teruggee wat SSH via Bonjour buite die plaaslike skakel beskikbaar stel. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>Sekuriteitsoorwegings en onlangse kwesbaarhede (2024-2025)

| Jaar | CVE | Erns | Probleem | Reggestel in |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|Medium|’n Logikafout in *mDNSResponder* het toegelaat dat ’n spesiaal saamgestelde pakkie ’n **diensweiering** veroorsaak|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (Sep 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|Hoog|’n Korrektheidsprobleem in *mDNSResponder* kon uitgebuit word vir **plaaslike voorregeskalasie**|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (Mei 2025) <sup>[[5]](#references)</sup>|

**Riglyne vir risikobeperking**

1. Beperk UDP 5353 tot *link-local*-omvang – blokkeer dit of beperk die tempo daarvan op draadlose beheerders, roeteerders en gasheergebaseerde brandmure.
2. Deaktiveer Bonjour heeltemal op stelsels wat nie diensontdekking benodig nie:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. Vir omgewings waar Bonjour intern vereis word, maar nooit netwerkgrense mag oorsteek nie, gebruik *AirPlay Receiver*-profielbeperkings (MDM) of ’n mDNS-proxy.
4. Aktiveer **System Integrity Protection (SIP)** en hou macOS op datum – albei bogenoemde kwesbaarhede is vinnig reggestel, maar volle beskerming het daarvan afgehang dat SIP geaktiveer is.

### <span class="translation-source-anchor" id="bonjour-deaktiveer"></span><span class="translation-source-anchor" id="disabling-bonjour"></span>Deaktiveer Bonjour

As daar kommer oor sekuriteit of ander redes is om Bonjour te deaktiveer, kan dit met die volgende opdrag afgeskakel word:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Die Mac-kraker se handboek](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - macOS Red Teaming 206: ARD (Apple se Remote Desktop-protokol)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - Laterale beweging op macOS: Unieke en gewilde tegnieke en voorbeelde uit die praktyk](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Apple-ondersteuning - Oor die sekuriteitsinhoud van macOS Sonoma 14.7.2](https://support.apple.com/en-us/121840)
- [8] [RCE voor verifikasie in Apple Screen Sharing](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Apple-ondersteuning - Oor die sekuriteitsinhoud van macOS Tahoe 26.6](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - Die gebruik van die Secure Remote Password-protokol (SRP) vir TLS-verifikasie](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [Die kuns van Mac-wanware, Deel I: Ontleding - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
