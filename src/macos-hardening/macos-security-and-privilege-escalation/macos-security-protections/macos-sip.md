# macOS SIP

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**Osnovne informacije**

**Zaštita integriteta sistema (System Integrity Protection, SIP)** u macOS-u je mehanizam osmišljen da spreči čak i najprivilegovanije korisnike da neovlašćeno menjaju ključne sistemske fascikle. Ova funkcija ima ključnu ulogu u očuvanju integriteta sistema tako što ograničava radnje kao što su dodavanje, izmena ili brisanje datoteka u zaštićenim oblastima. Glavne fascikle koje SIP štiti obuhvataju:

- **/System**
- **/bin**
- **/sbin**
- **/usr**

Pravila koja uređuju ponašanje SIP-a definisana su u konfiguracionoj datoteci koja se nalazi na putanji **`/System/Library/Sandbox/rootless.conf`**. U ovoj datoteci, putanje ispred kojih stoji zvezdica (\*) označene su kao izuzeci od inače strogih SIP ograničenja.

Pogledajte primer u nastavku:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

Ovaj odlomak ukazuje na to da, iako SIP uglavnom štiti direktorijum **`/usr`**, postoje određeni poddirektorijumi (`/usr/libexec/cups`, `/usr/local` i `/usr/share/man`) u kojima su izmene dozvoljene, što je označeno zvezdicom (\*) ispred njihovih putanja.

Da biste proverili da li je direktorijum ili datoteka zaštićena pomoću SIP-a, možete da upotrebite komandu **`ls -lOd`** i proverite da li su prisutne oznake **`restricted`** ili **`sunlnk`**. Na primer:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

U ovom slučaju, zastavica **`sunlnk`** označava da sam direktorijum `/usr/libexec/cups` **ne može da se obriše**, iako datoteke unutar njega mogu da se kreiraju, menjaju ili brišu.

S druge strane:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

Ovde oznaka **`restricted`** ukazuje na to da je direktorijum `/usr/libexec` zaštićen pomoću SIP-a. U direktorijumu koji štiti SIP nije moguće kreirati, menjati niti brisati datoteke.

Pored toga, ako datoteka sadrži prošireni **atribut** **`com.apple.rootless`**, i ta datoteka će biti **zaštićena pomoću SIP-a**.

> [!TIP]
> Imajte na umu da **hook** **`hook_vnode_check_setextattr`** u **Sandbox-u** sprečava svaki pokušaj izmene proširenog atributa **`com.apple.rootless`.**

**SIP takođe ograničava i druge radnje root korisnika**, kao što su:

- Učitavanje nepouzdanih proširenja kernela
- Dobijanje task-port-ova za procese koje je potpisao Apple
- Menjanje promenljivih NVRAM-a
- Omogućavanje otklanjanja grešaka u kernelu

Opcije se čuvaju u promenljivoj nvram kao bit-flag (`csr-active-config` na Intelu, a `lp-sip0` se čita iz Device Tree-a pokrenutog sistema na ARM-u). Zastavice možete pronaći u izvornom kodu XNU-a, u datoteci `csr.sh`:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>Status SIP-a

Možete da proverite da li je SIP omogućen na vašem sistemu pomoću sledeće komande:

```bash
csrutil status
```

Ako morate da onemogućite SIP, morate ponovo pokrenuti računar u režimu oporavka (pritiskom na Command+R tokom pokretanja), a zatim izvršiti sledeću komandu:

```bash
csrutil disable
```

Ako želite da SIP ostane omogućen, ali da uklonite zaštitu od otklanjanja grešaka, to možete učiniti pomoću:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>Ostala ograničenja

- **Onemogućava učitavanje nepotpisanih ekstenzija kernela** (kexts), čime se osigurava da samo proverene ekstenzije stupaju u interakciju sa kernelom sistema.
- **Sprečava otklanjanje grešaka** u sistemskim procesima macOS-a, štiteći ključne komponente sistema od neovlašćenog pristupa i izmena.
- **Sprečava alate** poput dtrace-a da pregledaju sistemske procese, čime se dodatno štiti integritet rada sistema.

[**Saznajte više o SIP-u u ovom predavanju**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)**.**<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**Ovlašćenja povezana sa SIP-om**

- `com.apple.rootless.xpc.bootstrap`: Upravljanje launchd-om
- `com.apple.rootless.install[.heritable]`: Pristup sistemu datoteka
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: Upravljanje UF_DATAVAULT-om
- `com.apple.rootless.xpc.bootstrap`: Mogućnosti podešavanja XPC-a
- `com.apple.rootless.xpc.effective-root`: Root preko launchd XPC-a
- `com.apple.rootless.restricted-block-devices`: Pristup sirovim blok-uređajima
- `com.apple.rootless.internal.installer-equivalent`: Neograničen pristup sistemu datoteka
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: Potpun pristup NVRAM-u
- `com.apple.rootless.storage.label`: Izmena datoteka ograničenih xattr-om com.apple.rootless sa odgovarajućom oznakom
- `com.apple.rootless.volume.VM.label`: Održavanje VM swap-a na volumenu

## <span class="translation-source-anchor" id="sip-bypasses"></span>Zaobilaženje SIP-a

Zaobilaženje SIP-a omogućava napadaču da:

- **Pristupi korisničkim podacima**: Čita osetljive korisničke podatke, kao što su pošta, poruke i istorija pregledača Safari, sa svih korisničkih naloga.
- **Zaobiđe TCC**: Direktno manipuliše bazom podataka TCC-a (Transparency, Consent, and Control) kako bi odobrio neovlašćen pristup veb-kameri, mikrofonu i drugim resursima.
- **Uspostavi postojanost**: Postavi malver na lokacije zaštićene SIP-om, čineći ga otpornim na uklanjanje, čak i uz root privilegije. To obuhvata i mogućnost neovlašćenog menjanja alata za uklanjanje malvera (MRT).
- **Učita ekstenzije kernela**: Iako postoje dodatne zaštitne mere, zaobilaženje SIP-a pojednostavljuje učitavanje nepotpisanih ekstenzija kernela.

### <span class="translation-source-anchor" id="installer-packages"></span>Instalacioni paketi

**Instalacioni paketi potpisani Apple-ovim sertifikatom** mogu da zaobiđu njegove zaštite. To znači da će čak i paketi koje su potpisali standardni programeri biti blokirani ako pokušaju da izmene direktorijume zaštićene SIP-om.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>Nepostojeća SIP datoteka

Jedna moguća rupa je to što se **datoteka navedena u `rootless.conf`, ali koja trenutno ne postoji**, može kreirati. Malver bi to mogao da iskoristi za **uspostavljanje postojanosti** na sistemu. Na primer, zlonamerni program mogao bi da kreira .plist datoteku u `/System/Library/LaunchDaemons` ako je ona navedena u `rootless.conf`, ali ne postoji na toj lokaciji.

### com.apple.rootless.install.heritable

> [!CAUTION]
> Ovlašćenje **`com.apple.rootless.install.heritable`** omogućava zaobilaženje SIP-a

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

Otkriveno je da je bilo moguće **zameniti instalacioni paket nakon što je sistem proverio njegov potpis koda**, nakon čega bi sistem instalirao zlonamerni paket umesto originalnog. Pošto je te radnje obavljao **`system_installd`**, to bi omogućilo zaobilaženje SIP-a.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

Ako bi se paket instalirao sa montirane slike ili spoljnog diska, **instalacioni program** bi **izvršio** binarnu datoteku sa **tog sistema datoteka** (umesto sa lokacije zaštićene SIP-om), čime bi **`system_installd`** izvršio proizvoljnu binarnu datoteku.<sup>[[3]](#references)</sup>

#### CVE-2021-30892 - Shrootless

[**Istraživači koji stoje iza ovog blog posta**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/) otkrili su ranjivost u mehanizmu System Integrity Protection (SIP) u macOS-u, nazvanu ranjivost „Shrootless“. Ova ranjivost je povezana sa demonom **`system_installd`**, koji ima ovlašćenje **`com.apple.rootless.install.heritable`**, koje omogućava svim njegovim podređenim procesima da zaobiđu SIP ograničenja sistema datoteka.<sup>[[4]](#references)</sup>

Demon **`system_installd`** instaliraće pakete koje je potpisao **Apple**.

Istraživači su otkrili da tokom instalacije paketa koji je potpisao Apple (datoteke .pkg), **`system_installd`** **pokreće** sve skripte za **nakon instalacije** koje su uključene u paket. Te skripte izvršava podrazumevana ljuska **`zsh`**, koja automatski **pokreće** komande iz datoteke **`/etc/zshenv`**, ako ona postoji, čak i u neinteraktivnom režimu. Napadači bi mogli da iskoriste ovo ponašanje: kreiranjem zlonamerne datoteke `/etc/zshenv` i čekanjem da **`system_installd` pozove `zsh`**, mogli bi da obavljaju proizvoljne radnje na uređaju.<sup>[[4]](#references)</sup>

Pored toga, otkriveno je da bi se **`/etc/zshenv` mogla koristiti kao opšta tehnika napada**, a ne samo za zaobilaženje SIP-a. Svaki korisnički profil ima datoteku `~/.zshenv`, koja se ponaša isto kao `/etc/zshenv`, ali ne zahteva root dozvole. Ova datoteka bi mogla da se koristi kao mehanizam postojanosti, aktivirajući se svaki put kada se pokrene `zsh`, ili kao mehanizam za podizanje privilegija. Ako bi administratorski korisnik podigao privilegije na root pomoću `sudo -s` ili `sudo <command>`, aktivirala bi se datoteka `~/.zshenv`, čime bi se efektivno dobile root privilegije.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

U slučaju [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/) otkriveno je da se isti proces **`system_installd`** i dalje mogao zloupotrebiti jer je postavljao **skriptu za nakon instalacije u nasumično imenovanu fasciklu zaštićenu SIP-om unutar `/tmp`**. Problem je u tome što **sam `/tmp` nije zaštićen SIP-om**, pa je bilo moguće na njega **montirati** **virtuelnu sliku**. Zatim bi **instalacioni program** u nju smestio **skriptu za nakon instalacije**, **demontirao** virtuelnu sliku, **ponovo kreirao** sve **fascikle** i **dodao** skriptu za **nakon instalacije** sa **payload-om** koji treba izvršiti.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[Uslužni program fsck_cs](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

Otkrivena je ranjivost u kojoj je **`fsck_cs`** bio naveden na to da ošteti ključnu datoteku, zbog mogućnosti praćenja **simboličkih veza**. Konkretno, napadači su napravili vezu od _`/dev/diskX`_ do datoteke `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist`. Pokretanje **`fsck_cs`** nad _`/dev/diskX`_ dovelo je do oštećenja datoteke `Info.plist`. Integritet ove datoteke je od ključnog značaja za SIP (System Integrity Protection) operativnog sistema, koji kontroliše učitavanje ekstenzija kernela. Kada se datoteka ošteti, ugrožena je mogućnost SIP-a da upravlja izuzimanjima kernela.<sup>[[6]](#references)</sup>

Komande za iskorišćavanje ove ranjivosti su:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

Eksploatacija ove ranjivosti ima ozbiljne posledice. Datoteka `Info.plist`, koja je obično zadužena za upravljanje dozvolama za ekstenzije kernela, postaje neefikasna. To uključuje nemogućnost stavljanja određenih ekstenzija na crnu listu, kao što je `AppleHWAccess.kext`. Posledično, pošto je kontrolni mehanizam SIP-a van funkcije, ova ekstenzija može da se učita, čime se omogućava neovlašćen pristup za čitanje i upis u RAM sistema.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="montiranje-preko-sip-zaštićenih-fascikli"></span><span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[Montiranje preko direktorijuma zaštićenih SIP-om](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

Bilo je moguće montirati novi sistem datoteka preko **direktorijuma zaštićenih SIP-om i zaobići zaštitu**.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[Zaobilaženje programa za nadogradnju (2016)](https://objective-see.org/blog/blog_0x14.html)

Sistem je podešen da se pokreće sa ugrađene slike diska instalacionog programa unutar aplikacije `Install macOS Sierra.app` radi nadogradnje OS-a, koristeći uslužni program `bless`. Korišćena komanda je sledeća:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

Bezbednost ovog procesa može biti ugrožena ako napadač izmeni sliku za nadogradnju (`InstallESD.dmg`) pre pokretanja sistema. Strategija podrazumeva zamenu dinamičkog učitavača (dyld) zlonamernom verzijom (`libBaseIA.dylib`). Ova zamena dovodi do izvršavanja koda napadača kada se pokrene instalater.<sup>[[7]](#references)</sup>

Kod napadača preuzima kontrolu tokom procesa nadogradnje, iskorišćavajući poverenje sistema u instalater. Napad se sprovodi izmenom slike `InstallESD.dmg` pomoću tehnike method swizzling, pri čemu se posebno cilja metoda `extractBootBits`. To omogućava ubacivanje zlonamernog koda pre upotrebe slike diska.<sup>[[7]](#references)</sup>

Pored toga, u okviru slike `InstallESD.dmg` nalazi se `BaseSystem.dmg`, koja služi kao korenski sistem datoteka za kod nadogradnje. Ubacivanje dinamičke biblioteke u nju omogućava zlonamernom kodu da radi u procesu koji može da menja datoteke na nivou OS-a, čime se značajno povećava potencijal za kompromitovanje sistema.<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

U ovom predavanju sa konferencije [**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk) prikazano je kako **`systemmigrationd`** (koji može da zaobiđe SIP) izvršava skriptu **bash** i skriptu **perl**, što se može zloupotrebiti putem promenljivih okruženja **`BASH_ENV`** i **`PERL5OPT`**.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

Kao što je [**detaljno opisano u ovom blogu**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), paketi `InstallAssistant.pkg` dozvoljavali su izvršavanje skripte `postinstall`:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

i bilo je moguće napraviti simboličku vezu u `${SHARED_SUPPORT_PATH}/SharedSupport.dmg` koja bi korisniku omogućila da **ukloni ograničenja za bilo koju datoteku, zaobilazeći SIP zaštitu**.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> Pravo **`com.apple.rootless.install`** omogućava zaobilaženje SIP-a

Poznato je da pravo `com.apple.rootless.install` omogućava zaobilaženje zaštite System Integrity Protection (SIP) u macOS-u. Ovo je posebno pomenuto u vezi sa ranjivošću [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/).<sup>[[10]](#references)</sup>

U ovom konkretnom slučaju, sistemska XPC usluga koja se nalazi na putanji `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` poseduje ovo pravo. To omogućava povezanom procesu da zaobiđe ograničenja SIP-a. Pored toga, ova usluga naročito izlaže metod koji omogućava premeštanje datoteka bez primene ikakvih bezbednosnih mera.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="zapečaćeni-sistemski-snapshot-i"></span><span class="translation-source-anchor" id="sealed-system-snapshots"></span>Zapečaćeni snimci sistema

Zapečaćeni snimci sistema funkcija su koju je Apple uveo u **macOS Big Sur (macOS 11)** kao deo svog mehanizma **System Integrity Protection (SIP)**, kako bi obezbedio dodatni sloj bezbednosti i stabilnosti sistema. Oni su u suštini verzije sistemskog volumena koje su samo za čitanje.

Evo detaljnijeg pregleda:

1. **Nepromенljiv sistem**: Zapečaćeni snimci sistema čine macOS sistemski volumen „nepromenljivim“, što znači da se ne može menjati. Time se sprečavaju neovlašćene ili slučajne izmene sistema koje bi mogle da ugroze bezbednost ili stabilnost sistema.
2. **Ažuriranja sistemskog softvera**: Kada instalirate ažuriranja ili nadogradnje za macOS, macOS pravi novi snimak sistema. MacOS pokretački volumen zatim koristi **APFS (Apple File System)** da pređe na ovaj novi snimak. Ceo postupak primene ažuriranja postaje bezbedniji i pouzdaniji jer sistem uvek može da se vrati na prethodni snimak ako nešto pođe po zlu tokom ažuriranja.
3. **Razdvajanje podataka**: U skladu sa konceptom razdvajanja volumena podataka i sistemskog volumena, uvedenim u macOS Catalina, funkcija zapečaćenih snimaka sistema obezbeđuje da se svi vaši podaci i podešavanja čuvaju na zasebnom volumenu „**Data**“. Ovo razdvajanje čini vaše podatke nezavisnim od sistema, što pojednostavljuje postupak ažuriranja sistema i povećava njegovu bezbednost.

Imajte na umu da macOS automatski upravlja ovim snimcima i da oni ne zauzimaju dodatni prostor na disku, zahvaljujući mogućnostima deljenja prostora sistema APFS. Takođe je važno napomenuti da se ovi snimci razlikuju od **snimaka Time Machine-a**, koji su rezervne kopije celog sistema dostupne korisniku.

### <span class="translation-source-anchor" id="provera-snapshot-a"></span><span class="translation-source-anchor" id="check-snapshots"></span>Provera snimaka

Komanda **`diskutil apfs list`** prikazuje **detalje APFS volumena** i njihov raspored:

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

U prethodnom izlazu može se videti da su **lokacije dostupne korisniku** montirane pod `/System/Volumes/Data`.

Pored toga, **snimak sistemskog volumena macOS-a** montiran je u `/` i **zapečaćen** je (OS ga je kriptografski potpisao). Dakle, ako se SIP zaobiđe i izmeni ga, **OS se više neće pokretati**.

Takođe je moguće **proveriti da li je pečat omogućen** pokretanjem:

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

Štaviše, disk sa snimkom je takođe montiran kao **samo za čitanje**:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="reference"></span><span class="translation-source-anchor" id="references"></span>Literatura

- [1] [SyScan360 - Stefan Esser - OS X El Capitan potapa S\H/IP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Objective-See blog](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: „Unauthd“ (tri) logičke greške — pobeda! - Objective-See blog](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft otkriva novu ranjivost u macOS-u, Shrootless, koja može da zaobiđe System Integrity Protection](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [Tehnička analiza: CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [Apple-ova bezbednost rootless, koja ne daje ploda, probijena kodom koji staje u jedan tvit - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Zaobilaženje Apple-ove System Integrity Protection - Objective-See blog](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - Dobijanje migrene - Jedinstveno zaobilaženje SIP-a na MacOS-u - Or, Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple ublažava ranjivosti u instalacionim skriptama - Kandji blog](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: POC za zaobilaženje SIP-a može čak da stane u tvit](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
