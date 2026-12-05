# macOS SIP

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**Basiese inligting**

**System Integrity Protection (SIP)** in macOS is ’n meganisme wat ontwerp is om te voorkom dat selfs die gebruikers met die hoogste voorregte ongemagtigde veranderinge aan belangrike stelselvouers aanbring. Hierdie kenmerk speel ’n deurslaggewende rol om die integriteit van die stelsel te handhaaf deur aksies soos om lêers in beskermde areas by te voeg, te wysig of te verwyder, te beperk. Die belangrikste vouers wat deur SIP beskerm word, sluit in:

- **/System**
- **/bin**
- **/sbin**
- **/usr**

Die reëls wat SIP se gedrag beheer, word gedefinieer in die konfigurasielêer by **`/System/Library/Sandbox/rootless.conf`**. In hierdie lêer word paaie wat met ’n asterisk (\*) begin, as uitsonderings op die andersins streng SIP-beperkings aangedui.

Beskou die voorbeeld hieronder:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

Hierdie kodegreep impliseer dat hoewel SIP gewoonlik die **`/usr`** -gids beveilig, daar spesifieke subgidse (`/usr/libexec/cups`, `/usr/local` en `/usr/share/man`) is waar veranderinge toegelaat word, soos aangedui deur die asterisk (\*) voor hul paaie.

Om te verifieer of ’n gids of lêer deur SIP beskerm word, kan jy die opdrag **`ls -lOd`** gebruik om te kyk of die **`restricted`** - of **`sunlnk`** -vlag teenwoordig is. Byvoorbeeld:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

In hierdie geval beteken die **`sunlnk`** -vlag dat die `/usr/libexec/cups`-gids self **nie verwyder kan word nie**, hoewel lêers daarin geskep, gewysig of verwyder kan word.

Aan die ander kant:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

Hier dui die **`restricted`** -vlag aan dat die `/usr/libexec`-gids deur SIP beskerm word. In ’n SIP-beskermde gids kan lêers nie geskep, gewysig of verwyder word nie.

Verder sal ’n lêer ook **deur SIP beskerm word** as dit die uitgebreide **`com.apple.rootless`** -**kenmerk** bevat.

> [!TIP]
> Let daarop dat die **Sandbox** -haak **`hook_vnode_check_setextattr`** enige poging om die uitgebreide kenmerk **`com.apple.rootless`.** te wysig, verhoed.

**SIP beperk ook ander wortelaksies** , soos:

- Laai van onbetroubare kernuitbreidings
- Verkryging van taakpoorte vir prosesse wat deur Apple onderteken is
- Wysiging van NVRAM-veranderlikes
- Toelating van kernontfouting

Opsies word as ’n bitvlag in die nvram-veranderlike bygehou (`csr-active-config` op Intel; `lp-sip0` word vanaf die gelaaide Device Tree vir ARM gelees). Jy kan die vlae in die XNU-bronkode in `csr.sh` vind:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### SIP-status

Jy kan met die volgende opdrag nagaan of SIP op jou stelsel geaktiveer is:

```bash
csrutil status
```

As jy SIP moet deaktiveer, moet jy jou rekenaar in herstelmodus herbegin (deur Command+R tydens die opstartproses in te druk) en dan die volgende opdrag uitvoer:

```bash
csrutil disable
```

As jy SIP geaktiveer wil hou, maar beskerming teen ontfouting wil verwyder, kan jy dit met die volgende doen:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>Ander beperkings

- **Verhinder die laai van ongetekende kernuitbreidings** (kexts), om te verseker dat slegs geverifieerde uitbreidings met die stelselkern in wisselwerking tree.
- **Verhinder ontfouting** van macOS-stelselprosesse en beskerm kernstelselkomponente teen ongemagtigde toegang en wysiging.
- **Verhinder nutsgoed** soos dtrace om stelselprosesse te ondersoek en beskerm sodoende die integriteit van die stelsel se werking verder.

[**Kom meer te wete oor SIP-inligting in hierdie praatjie**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**SIP-verwante toestemmingsregte**

- `com.apple.rootless.xpc.bootstrap`: Beheer launchd
- `com.apple.rootless.install[.heritable]`: Kry toegang tot die lêerstelsel
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: Bestuur UF_DATAVAULT
- `com.apple.rootless.xpc.bootstrap`: XPC-opstellingsvermoëns
- `com.apple.rootless.xpc.effective-root`: Worteltoegang via launchd XPC
- `com.apple.rootless.restricted-block-devices`: Toegang tot rou bloktoestelle
- `com.apple.rootless.internal.installer-equivalent`: Onbeperkte toegang tot die lêerstelsel
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: Volle toegang tot NVRAM
- `com.apple.rootless.storage.label`: Wysig lêers wat deur die com.apple.rootless-xattr met die ooreenstemmende etiket beperk word
- `com.apple.rootless.volume.VM.label`: Behou VM-ruilruimte op die volume

## <span class="translation-source-anchor" id="sip-bypasses"></span>SIP-omseilings

Deur SIP te omseil, kan ’n aanvaller:

- **Toegang tot gebruikersdata**: Lees sensitiewe gebruikersdata soos e-pos, boodskappe en Safari-geskiedenis van alle gebruikersrekeninge.
- **Omseil TCC**: Manipuleer die TCC-databasis (Transparency, Consent, and Control) direk om ongemagtigde toegang tot die webkamera, mikrofoon en ander hulpbronne te verleen.
- **Volharding bewerkstellig**: Plaas wanware op SIP-beskermde plekke, sodat dit bestand is teen verwydering, selfs met root-voorregte. Dit sluit ook die moontlikheid in om met die Malware Removal Tool (MRT) te peuter.
- **Laai kernuitbreidings**: Hoewel daar bykomende voorsorgmaatreëls is, vereenvoudig die omseiling van SIP die proses om ongetekende kernuitbreidings te laai.

### <span class="translation-source-anchor" id="installer-packages"></span>Installeerderpakkette

**Installeerderpakkette wat met Apple se sertifikaat onderteken is** kan die beskerming omseil. Dit beteken dat selfs pakkette wat deur gewone ontwikkelaars onderteken is, geblokkeer sal word as hulle probeer om SIP-beskermde gidse te wysig.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>Nie-bestaande SIP-lêer

Een moontlike skuiwergat is dat **indien ’n lêer in `rootless.conf` gespesifiseer word maar tans nie bestaan nie**, dit geskep kan word. Wanware kan dit uitbuit om **volharding** op die stelsel te bewerkstellig. ’n Kwaadwillige program kan byvoorbeeld ’n .plist-lêer in `/System/Library/LaunchDaemons` skep as dit in `rootless.conf` gelys is, maar nie bestaan nie.

### com.apple.rootless.install.heritable

> [!CAUTION]
> Die toestemmingsreg **`com.apple.rootless.install.heritable`** laat toe dat SIP omseil word

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

Daar is ontdek dat dit moontlik was om **die installeerderpakket om te ruil nadat die stelsel die handtekening van die kode daarvan geverifieer het** , waarna die stelsel die kwaadwillige pakket in plaas van die oorspronklike sou installeer. Omdat hierdie handelinge deur **`system_installd`** uitgevoer is, kon dit SIP omseil.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

As ’n pakket vanaf ’n gemonteerde beeld of eksterne aandrywer geïnstalleer is, sou die **installeerder** die binêre lêer vanaf **daardie lêerstelsel** **uitvoer** (in plaas van vanaf ’n SIP-beskermde ligging), wat veroorsaak dat **`system_installd`** ’n arbitrêre binêre lêer uitvoer.<sup>[[3]](#references)</sup>

#### CVE-2021-30892 - Shrootless

[**Navorsers van hierdie blogplasing**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/) het ’n kwesbaarheid ontdek in macOS se Stelselintegriteitbeskermingsmeganisme (SIP), wat die ‘Shrootless’-kwesbaarheid genoem is. Hierdie kwesbaarheid draai om die **`system_installd`** -daemoon, wat ’n toestemmingsreg, **`com.apple.rootless.install.heritable`**, het wat enige van sy kinderprosesse toelaat om SIP se lêerstelselbeperkings te omseil.<sup>[[4]](#references)</sup>

Die **`system_installd`** -daemoon installeer pakkette wat deur **Apple** onderteken is.

Navorsers het bevind dat **`system_installd`** tydens die installering van ’n Apple-ondertekende pakket (.pkg-lêer) enige **na-installasie** -skrifte wat in die pakket ingesluit is, **uitvoer** . Hierdie skrifte word deur die verstekdop, **`zsh`**, uitgevoer. Dit **voer** outomaties opdragte uit die lêer **`/etc/zshenv`** uit, indien dié lêer bestaan, selfs in nie-interaktiewe modus. Aanvallers kon hierdie gedrag uitbuit: deur ’n kwaadwillige `/etc/zshenv`-lêer te skep en te wag dat **`system_installd` `zsh` aanroep**, kon hulle arbitrêre handelinge op die toestel uitvoer.<sup>[[4]](#references)</sup>

Daar is boonop ontdek dat **`/etc/zshenv` as ’n algemene aanvalstegniek gebruik kon word**, nie net om SIP te omseil nie. Elke gebruikersprofiel het ’n `~/.zshenv`-lêer, wat op dieselfde manier as `/etc/zshenv` werk, maar nie worteltoestemmings vereis nie. Hierdie lêer kan as ’n volhardingsmeganisme gebruik word, wat elke keer geaktiveer word wanneer `zsh` begin, of as ’n meganisme om voorregte te verhoog. As ’n administrateurgebruiker met `sudo -s` of `sudo <command>` na wortelvoorregte oorskakel, word die `~/.zshenv`-lêer geaktiveer, wat effektief wortelvoorregte verleen.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

In [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/) is ontdek dat dieselfde **`system_installd`** -proses steeds misbruik kon word omdat dit die **na-installasieskrip in ’n ewekansig benoemde vouer wat deur SIP beskerm word, binne `/tmp` geplaas het**. Die punt is dat **`/tmp` self nie deur SIP beskerm word nie**, dus was dit moontlik om ’n **virtuele skyfbeeld daarop** te **monteer** , waarna die **installeerder** die **na-installasieskrip** daarin sou plaas, die virtuele skyfbeeld **ontkoppel** , **herskep** al die **vouers** en **voeg** die **na-installasie** -skrip by met die **loonvrag** byvoeg om uit te voer.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[fsck_cs-nutsprogram](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

’n Kwetsbaarheid is geïdentifiseer waar **`fsck_cs`** mislei is om ’n kritieke lêer te beskadig, omdat dit **simboliese skakels** kon volg. Aanvallers het spesifiek ’n skakel van _`/dev/diskX`_ na die lêer `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist` geskep. Die uitvoering van **`fsck_cs`** op _`/dev/diskX`_ het `Info.plist` beskadig. Die integriteit van hierdie lêer is noodsaaklik vir die bedryfstelsel se SIP (System Integrity Protection), wat die laai van kernuitbreidings beheer. Sodra dit beskadig is, word SIP se vermoë om uitsluitings vir die kern te bestuur, ondermyn.<sup>[[6]](#references)</sup>

Die opdragte om hierdie kwesbaarheid uit te buit, is:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

Die uitbuiting van hierdie kwesbaarheid het ernstige gevolge. Die `Info.plist`-lêer, wat gewoonlik verantwoordelik is vir die bestuur van toestemmings vir kernuitbreidings, raak ondoeltreffend. Dit sluit in dat sekere uitbreidings, soos `AppleHWAccess.kext`, nie op ’n swartlys geplaas kan word nie. Gevolglik kan hierdie uitbreiding gelaai word wanneer SIP se beheermeganisme buite werking is, wat ongemagtigde lees- en skryftoegang tot die stelsel se RAM verleen.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[Montering oor vouers wat deur SIP beskerm word](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

Dit was moontlik om ’n nuwe lêerstelsel oor **vouers wat deur SIP beskerm word te monteer om die beskerming te omseil**.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[Omseiling van die opgraderingsproses (2016)](https://objective-see.org/blog/blog_0x14.html)

Die stelsel is ingestel om vanaf ’n ingebedde installeerderskyfbeeld binne `Install macOS Sierra.app` te begin om die bedryfstelsel op te gradeer, met die `bless`-nutsprogram. Die opdrag wat gebruik word, is soos volg:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

Die sekuriteit van hierdie proses kan in die gedrang kom as ’n aanvaller die opgraderingskyfbeeld (`InstallESD.dmg`) verander voordat die stelsel daarvan begin. Die strategie behels die vervanging van ’n dinamiese laaier (dyld) met ’n kwaadwillige weergawe (`libBaseIA.dylib`). Hierdie vervanging veroorsaak dat die aanvaller se kode uitgevoer word wanneer die installeerder begin.<sup>[[7]](#references)</sup>

Die aanvaller se kode verkry beheer tydens die opgraderingsproses deur die stelsel se vertroue in die installeerder uit te buit. Die aanval verloop deur die `InstallESD.dmg`-beeld met metode-swizzling te verander, met spesifieke fokus op die `extractBootBits`-metode. Dit maak dit moontlik om kwaadwillige kode in te spuit voordat die skyfbeeld gebruik word.<sup>[[7]](#references)</sup>

Daarbenewens bevat die `InstallESD.dmg` ’n `BaseSystem.dmg`, wat as die wortellêerstelsel vir die opgraderingskode dien. Deur ’n dinamiese biblioteek hierin in te spuit, kan die kwaadwillige kode werk binne ’n proses wat OS-vlak-lêers kan verander, wat die moontlikheid van stelselkompromittering aansienlik vergroot.<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

In hierdie praatjie van [**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk) word gewys hoe **`systemmigrationd`** (wat SIP kan omseil) ’n **bash** - en ’n **perl** -skrip uitvoer, wat deur die omgewingsveranderlikes **`BASH_ENV`** en **`PERL5OPT`** uitgebuit kan word.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

Soos [**in hierdie blogplasing uiteengesit**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), het ’n `postinstall`-skrip in toegelate `InstallAssistant.pkg`-pakkette die volgende uitgevoer:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

en dit was moontlik om ’n simboliese skakel in `${SHARED_SUPPORT_PATH}/SharedSupport.dmg` te skep wat ’n gebruiker sou toelaat om **enige lêer te ontsluit en SIP-beskerming te omseil**.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> Die aanspraak **`com.apple.rootless.install`** maak dit moontlik om SIP te omseil

Dit is bekend dat die aanspraak `com.apple.rootless.install` System Integrity Protection (SIP) op macOS omseil. Dit is veral genoem in verband met [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/).<sup>[[10]](#references)</sup>

In hierdie spesifieke geval het die stelsel se XPC-diens by `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` hierdie aanspraak. Dit stel die betrokke proses in staat om SIP-beperkings te omseil. Boonop bied hierdie diens ’n metode waarmee lêers geskuif kan word sonder dat enige sekuriteitsmaatreëls toegepas word.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>Verseëlde stelselkiekies

Verseëlde stelselkiekies is ’n kenmerk wat Apple in **macOS Big Sur (macOS 11)** bekendgestel het as deel van sy **System Integrity Protection (SIP)** -meganisme om ’n bykomende laag sekuriteit en stelselstabiliteit te bied. Dit is in wese leesalleen-weergawes van die stelselvolume.

Hier is ’n meer gedetailleerde oorsig:

1. **Onveranderlike stelsel**: Verseëlde stelselkiekies maak die macOS-stelselvolume “onveranderlik”, wat beteken dat dit nie gewysig kan word nie. Dit voorkom ongemagtigde of toevallige veranderinge aan die stelsel wat sekuriteit of stelselstabiliteit in gevaar kan stel.
2. **Stelselsagteware-opdaterings**: Wanneer jy macOS-opdaterings of -opgraderings installeer, skep macOS ’n nuwe stelselkiekie. Die macOS-opstartvolume gebruik dan **APFS (Apple-lêerstelsel)** om na hierdie nuwe kiekie oor te skakel. Die hele proses om opdaterings toe te pas, word veiliger en betroubaarder, aangesien die stelsel altyd na die vorige kiekie kan terugkeer as iets tydens die opdatering verkeerd loop.
3. **Dataskeiding**: In samehang met die konsep van dataskeiding van die stelselvolume wat in macOS Catalina bekendgestel is, sorg die Sealed System Snapshot-funksie dat al jou data en instellings op ’n aparte "**Data**"-volume gestoor word. Hierdie skeiding maak jou data onafhanklik van die stelsel, wat die proses van stelselopdaterings vereenvoudig en stelselsekuriteit verbeter.

Onthou dat macOS hierdie momentopnames outomaties bestuur en dat hulle nie ekstra skyfspasie gebruik nie, danksy APFS se vermoë om spasie te deel. Dit is ook belangrik om daarop te let dat hierdie momentopnames verskil van **Time Machine-momentopnames**, wat rugsteunkopieë van die hele stelsel is waartoe gebruikers toegang het.

### <span class="translation-source-anchor" id="check-snapshots"></span>Kontroleer momentopnames

Die opdrag **`diskutil apfs list`** lys die **besonderhede van die APFS-volumes** en hul uitleg:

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

In die vorige uitvoer is dit moontlik om te sien dat **liggings waartoe gebruikers toegang het** onder `/System/Volumes/Data` gemonteer is.

Daarbenewens is die **macOS-stelselvolumemomentopname** by `/` gemonteer en is dit **verseël** (kriptografies deur die bedryfstelsel onderteken). As SIP dus omseil word en dit gewysig word, sal die **bedryfstelsel nie meer selflaai nie**.

Dit is ook moontlik om **te verifieer dat die seël geaktiveer is** deur die volgende uit te voer:

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

Daarbenewens is die momentopnameskyf ook as **leesalleen** gemonteer:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [SyScan360 - Stefan Esser - OS X El Capitan sink die S\H/IP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Objective-See-blog](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: "Unauthd" (three) logic bugs ftw! - Objective-See-blog](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft ontdek nuwe macOS-kwesbaarheid, Shrootless, wat System Integrity Protection kan omseil](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [Tegniese ontleding: CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [Apple se vrugtelose rootless-sekuriteit gebreek deur kode wat in ’n twiet pas - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Omseiling van Apple se System Integrity Protection - Objective-See-blog](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - ’n Migraine kry - Unieke SIP-omseiling op MacOS - Of, Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple versag kwesbaarhede in installeerderskripte - Kandji-blog](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: Die POC vir SIP-omseiling kan selfs getwiet word](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
