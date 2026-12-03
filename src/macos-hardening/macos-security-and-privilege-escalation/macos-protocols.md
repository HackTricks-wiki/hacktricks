# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>Mrežne usluge i protokoli macOS-a

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>Usluge udaljenog pristupa

Ovo su uobičajene usluge za udaljeni pristup macOS sistemima.<sup>[[11]](#references)</sup>\
Ove usluge možete da omogućite/onemogućite u `System Settings` --> `Sharing`<sup>[[1]](#references)</sup>

- **VNC**, poznat kao „Deljenje ekrana“ (tcp:5900)
- **SSH**, nazvan „Udaljena prijava“ (tcp:22)
- **Apple Remote Desktop** (ARD), odnosno „Udaljeno upravljanje“ (tcp:3283, tcp:5900)
- **AppleEvent**, poznat kao „Udaljeni Apple događaj“ (tcp:3031)

Proverite da li je neka od njih omogućena pokretanjem:

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>Lokalno nabrajanje konfiguracije deljenja

Kada već imate mogućnost lokalnog izvršavanja koda na Mac računaru, **proverite konfigurisano stanje**, a ne samo priključke koji osluškuju. `systemsetup` i `launchctl` obično pokazuju da li je usluga administrativno omogućena, dok `kickstart` i `system_profiler` pomažu da se potvrdi efektivna ARD/Sharing konfiguracija:

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>Testiranje ARD-a

Apple Remote Desktop (ARD) je unapređena verzija tehnologije [Virtual Network Computing (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing), prilagođena macOS-u i sa dodatnim funkcijama. Značajna ranjivost ARD-a odnosi se na metod autentifikacije lozinkom za upravljanje ekranom, koji koristi samo prvih 8 znakova lozinke, što ga čini podložnim [napadima grubom silom](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) pomoću alata kao što su Hydra ili [GoRedShell](https://github.com/ahhh/GoRedShell/), jer podrazumevano nema ograničenja broja pokušaja.<sup>[[2]](#references)</sup>

Ranjive instance mogu se identifikovati pomoću skripte `vnc-info` alata **nmap**. Usluge koje podržavaju `VNC Authentication (2)` naročito su podložne napadima grubom silom zbog skraćivanja lozinke na 8 znakova.

Da biste omogućili ARD za različite administrativne zadatke, kao što su eskalacija privilegija, pristup grafičkom interfejsu ili nadgledanje korisnika, upotrebite sledeću komandu:

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD pruža raznovrsne nivoe upravljanja, uključujući posmatranje, zajedničko upravljanje i potpuno upravljanje, a sesije ostaju aktivne čak i nakon promene korisničke lozinke. Omogućava direktno slanje Unix komandi, koje se za administrativne korisnike izvršavaju kao root. Planiranje zadataka i udaljena pretraga Spotlight-a značajne su funkcije koje omogućavaju udaljenu pretragu osetljivih datoteka na više računara uz malo opterećenje.

Iz ugla operatera, **Monterey 12.1+ promenio je tokove rada za omogućavanje udaljenog pristupa** u upravljanim flotama. Ako već kontrolišete žrtvin MDM, Apple-ova komanda `EnableRemoteDesktop` često je najjednostavniji način da aktivirate funkciju udaljene radne površine na novijim sistemima. Ako već imate uporište na hostu, `kickstart` je i dalje koristan za proveru ili ponovno podešavanje ARD privilegija iz komandne linije.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Zloupotreba kopiranja datoteka pre autentifikacije u Apple Screen Sharing-u (RFB 003.889 / tip bezbednosti 36)

Nedavna istraživanja procesa `screensharingd` pokazala su da Apple Screen Sharing ne koristi uvek samo klasičnu VNC autentifikaciju: novije verzije podržavaju **RFB `003.889`** i oglašavaju **tip bezbednosti `36`**, pri čemu se najpre obavlja autentifikacija pomoću **SRP** , a **ChaCha20-Poly1305** se aktivira tek nakon uspešnog poziva `ccsrp_server_verify_session`. У јавном извештају о исправци наводи се да је грешка отклоњена у **macOS Tahoe 26.6** (**27. јул 2026.**).<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Корисно је запамтити образац **заобилажења парсера због застарелог статуса**: након успешног читања дужине од 4 бајта, свака грана за прекорачење величине или грешку мора да врати нову грешку. На погођеним верзијама, дужина SRP оквира у big-endian формату **`>= 32768`** доводи до тога да путања одбијања поново користи претходни успех функције `NetBufferRead` (`0`), па позивалац поставља сесију као аутентификовану иако није извршена провера лозинке и није инсталирана криптографија транспорта. Пошто непрочитани бајтови остају у дељеном баферу сокета, нападач може да **у истом TCP налету пошаље неисправне SRP податке, а затим RFB поруке након аутентификације** , па ће оне бити обрађене као **нешифровани аутентификовани саобраћај**.<sup>[[8]](#references)</sup>

Након заобилажења, Apple-ова власничка порука за **копирање датотека** **`0x22`** постаје **примитив за читање и писање датотека као root** , јер се `screensharingd` извршава као root:<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: произвољно читање датотека
- `kind=2` / `StartFileReceive`: произвољно писање датотека
- Различите вредности `sid` омогућавају слање више трансакција у једној вези
- У `kind=101` (`NewItem`), поставите бајт `14` / `arg[0]` на `0x01` за обичну датотеку, помак корисног оптерећења `+42` на ненулту **величину датотеке** у big-endian формату, а помак корисног оптерећења `+0x5a` на жељени Unix режим (`0600` ако циљате crontab)

Занимљиве могућности за накнадно деловање путем путања у које може да се уписује укључују **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`** и **`/var/root/.ssh/authorized_keys`**. **SIP не спречава заобилажење аутентификације нити читање датотека као root**, али блокира неке одредишне путање за упис, као што је **`/var/at`**, па извршавање засновано на cron-у функционише само када је SIP онемогућен. На подразумевано конфигурисаним хостовима са укљученим SIP-ом, размишљајте о **„уписивању датотеке као root на привилеговану путању коју систем аутоматски користи“** , а не о непосредном извршавању кода.<sup>[[8]](#references)</sup>

Још једна замка SRP-а из истог истраживања: сервери морају да провере **`A mod N != 0`** (према RFC 5054), а не само `A > 0`. Прихватање **`A = N`** може да примора заједничку тајну да буде нула и да наруши проверу лозинке.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**Идеје за откривање**

- Сесије са безбедносним типом `36` у којима је дужина првог SRP оквира **`>= 32768`**
- Сесије које почињу да обрађују нешифровани саобраћај за копирање датотека **`0x22`** пре успешне SRP провере / инсталирања шифре
- Поновљени краткотрајни покушаји повезивања на **TCP/5900** , уз више вредности `sid` за копирање датотека у једном налету
- Неочекивано креирање датотека **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`**, или **`/var/root/.ssh/authorized_keys`** након излагања функције дељења екрана

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Тестирање безбедности удаљених Apple догађаја (RAE / EPPC)

Apple ову функцију у новијим верзијама назива **Remote Application Scripting** у системским подешавањима. Испод хаубе, она излаже **Apple Event Manager** на даљину преко **EPPC** протокола на порту **TCP/3031** , путем услуге `com.apple.AEServer`. Palo Alto Unit 42 је поново истакао ову могућност као практичан примитив за **латерално кретање у macOS-у** , јер важећи акредитиви и укључена RAE услуга омогућавају оператору да управља скриптабилним апликацијама на удаљеном Mac рачунару.<sup>[[6]](#references)</sup>

Korisne provere:

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

Ako već imate administratorski/root pristup ciljnom uređaju i želite da ga omogućite:

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

Osnovni test povezivosti sa drugog Mac računara:

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

U praksi, zloupotreba nije ograničena na Finder. Svaka **aplikacija koja podržava skriptovanje** i prihvata potrebne Apple događaje postaje površina za daljinski napad, zbog čega je RAE posebno zanimljiv nakon krađe akreditiva u internim macOS mrežama.

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Nedavne ranjivosti u deljenju ekrana / ARD-u (2023–2025)

| Godina | CVE | Komponenta | Утицај | Ispravljeno u |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|Deljenje ekrana|Neispravno prikazivanje sesije moglo je da dovede do prenosa *pogrešne* radne površine ili prozora, što je uzrokovalo otkrivanje osetljivih informacija|macOS Sonoma 14.2.1 (decembar 2023) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|Server za deljenje ekrana|Korisnik sa pristupom deljenju ekrana mogao je da vidi **ekran drugog korisnika** zbog problema sa upravljanjem stanjem|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (oktobar–decembar 2024) <sup>[[7]](#references)</sup>|

**Saveti za ojačavanje bezbednosti**

* Onemogućite *Deljenje ekrana*/*Udaljeno upravljanje* kada nije neophodno.
* Redovno ažurirajte macOS najnovijim zakrpama (Apple uglavnom objavljuje bezbednosne ispravke za poslednja tri glavna izdanja).
* Koristite **jaku lozinku** *i* po mogućstvu **onemogućite** opciju *„VNC prikazivači mogu da upravljaju ekranom pomoću lozinke“* .
* Postavite uslugu iza VPN-a umesto da TCP portove 5900/3283 izlažete internetu.
* Dodajte pravilo u zaštitni zid aplikacija kojim se ograničava `ARDAgent` na lokalnu podmrežu:

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Bonjour protokol

Bonjour, tehnologija koju je osmislio Apple, omogućava **uređajima na istoj mreži da otkrivaju usluge koje drugi uređaji nude**. Poznata i kao Rendezvous, **mreža bez konfiguracije** ili Zeroconf, omogućava uređaju da se poveže na TCP/IP mrežu, **automatski izabere IP adresu** i emituje svoje usluge drugim uređajima na mreži.

Umrežavanje bez konfiguracije koje omogućava Bonjour obezbeđuje da uređaji mogu da:

- **Automatski dobiju IP adresu** , čak i kada nema DHCP servera.
- Obavljaju **prevođenje imena u adresu** bez DNS servera.
- **Otkrivaju usluge** dostupne na mreži.

Uređaji koji koriste Bonjour dodeljuju sebi **IP adresu iz opsega 169.254/16** i proveravaju da li je jedinstvena na mreži. Mac računari održavaju unos u tabeli rutiranja za ovu podmrežu, što se može proveriti pomoću komande `netstat -rn | grep 169`.

Za DNS, Bonjour koristi **protokol Multicast DNS (mDNS)**. mDNS radi preko **porta 5353/UDP**, koristeći **standardne DNS upite** , ali usmerene ka **multicast adresi 224.0.0.251**. Ovaj pristup omogućava svim uređajima koji osluškuju na mreži da prime upite i odgovore na njih, čime se olakšava ažuriranje njihovih zapisa.

Po povezivanju na mrežu, svaki uređaj sam bira ime, koje se obično završava nastavkom **.local** i može biti izvedeno iz imena hosta ili nasumično generisano.

Otkrivanje usluga unutar mreže omogućava **DNS Service Discovery (DNS-SD)**. Koristeći format DNS SRV zapisa, DNS-SD upotrebljava **DNS PTR zapise** da omogući navođenje više usluga. Klijent koji traži određenu uslugu zatražiće PTR zapis za `<Service>.<Domain>`, a kao odgovor će dobiti listu PTR zapisa u formatu `<Instance>.<Service>.<Domain>`, ako je usluga dostupna na više hostova.

Alat `dns-sd` može se koristiti za **otkrivanje i oglašavanje mrežnih usluga**. Evo nekoliko primera upotrebe:

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>Traženje SSH usluga

Za traženje SSH usluga na mreži koristi se sledeća komanda:

```bash
dns-sd -B _ssh._tcp
```

Ova komanda pokreće pretraživanje usluga \_ssh.\_tcp i prikazuje detalje kao što su vremenska oznaka, zastavice, interfejs, domen, tip usluge i naziv instance.

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>Oglašavanje HTTP usluge

Za oglašavanje HTTP usluge možete upotrebiti:

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

Ova komanda registruje HTTP uslugu pod nazivom „Index“ na portu 80, sa putanjom `/index.html`.

Zatim, za traženje HTTP usluga na mreži:

```bash
dns-sd -B _http._tcp
```

Kada se usluga pokrene, ona multicastom objavljuje svoje prisustvo i time obaveštava sve uređaje na podmreži da je dostupna. Uređaji koje te usluge zanimaju ne moraju da šalju zahteve, već samo osluškuju ova obaveštenja.

Za korisnički jednostavniji interfejs, aplikacija **Discovery - DNS-SD Browser** , dostupna u Apple App Store-u, može da prikaže usluge koje se nude na vašoj lokalnoj mreži.

Алтернативно, могу се написати прилагођене скрипте за прегледање и откривање услуга помоћу библиотеке `python-zeroconf`. Скрипта [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) показује како да се направи прегледач услуга за услуге `_http._tcp.local.` и испишу додате или уклоњене услуге:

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

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>Bonjour претрага специфична за macOS

У мрежама macOS-а, Bonjour је често најлакши начин да се пронађу **површине за даљинско администрирање** без непосредног приступа циљном уређају. Apple Remote Desktop може сам да открива клијенте путем Bonjour-а, па су исти подаци о откривању корисни и нападачу.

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

За напредније технике **mDNS лажирања, имперсонације и откривања уређаја између подмрежа** , погледајте наменску страницу:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>Набрајање Bonjour услуга преко мреже

* **Nmap NSE** – откривање услуга које оглашава један хост:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  Скрипта `dns-service-discovery` шаље упит `_services._dns-sd._udp.local`, а затим набраја сваки оглашени тип услуге. 

* **mdns_recon** – Python алат који скенира читаве опсеге и тражи *погрешно конфигурисане* mDNS одговорнике који одговарају на једносмерне упите (корисно за проналажење уређаја доступних преко подмрежа/WAN-а):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  Ово ће приказати хостове који преко Bonjour-а изван локалне везе излажу SSH. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>Безбедносна разматрања и недавне рањивости (2024–2025)

| Godina | CVE | Озбиљност | Проблем | Исправљено у |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|Средња|Логичка грешка у *mDNSResponder* омогућавала је да посебно обликован пакет изазове **ускраћивање услуге**|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (септембар 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|Висока|Проблем са исправношћу у *mDNSResponder* могао је да се злоупотреби за **локално подизање привилегија**|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (мај 2025) <sup>[[5]](#references)</sup>|

**Смернице за ублажавање ризика**

1. Ograničite UDP 5353 na *link-local* opseg – blokirajte ga ili ograničite njegovu brzinu na bežičnim kontrolerima, ruterima i zaštitnim zidovima na hostovima.
2. Potpuno onemogućite Bonjour na sistemima kojima nije potrebno otkrivanje usluga:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. U okruženjima u kojima je Bonjour potreban interno, ali nikada ne sme da prelazi granice mreže, koristite ograničenja profila *AirPlay Receiver* (MDM) ili mDNS proksi.
4. Omogućite **zaštitu integriteta sistema (SIP)** i redovno ažurirajte macOS – obe ranjivosti navedene iznad brzo su zakrpljene, ali je za potpunu zaštitu bilo neophodno da SIP bude omogućen.

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Onemogućavanje Bonjoura

Ako postoje bezbednosne nedoumice ili drugi razlozi za onemogućavanje Bonjoura, to možete učiniti pomoću sledeće komande:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Priručnik za hakere za Mac](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx – Red teaming za macOS 206: ARD (Appleov protokol za udaljenu radnu površinu)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - Bočno kretanje na macOS-u: jedinstvene i popularne tehnike i primeri iz prakse](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Apple podrška - O bezbednosnom sadržaju macOS Sonoma 14.7.2](https://support.apple.com/en-us/121840)
- [8] [Apple Screen Sharing: RCE bez prethodne autentifikacije](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Apple podrška - O bezbednosnom sadržaju macOS Tahoe 26.6](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - Korišćenje protokola Secure Remote Password (SRP) za TLS autentifikaciju](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [Umetnost malvera za Mac, tom I: analiza - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
