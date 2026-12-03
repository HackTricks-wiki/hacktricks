# <span class="translation-source-anchor" id="macos-files-folders-binaries--memory"></span>macOS-lêers, vouers, binaries en geheue

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="file-hierarchy-layout"></span>Lêerhiërargie-uitleg

Apple beskryf die macOS-lêerstelsel as ’n hiërargie van stelsel-, plaaslike, netwerk- en gebruikersdomeine. Die presiese inhoud wissel volgens die OS-weergawe, en stelsel-liggings word toenemend beskerm of gesintetiseer. <sup>[[1]](#references)</sup>

- **/Applications**: Die geïnstalleerde programme behoort hier te wees. Alle gebruikers sal toegang daartoe hê.
- **/bin**: Opdragreël-binaries
- **/cores**: Indien dit bestaan, word dit gebruik om kernstortings te stoor
- **/dev**: Alles word as ’n lêer behandel, dus kan jy hardewaretoestelle sien wat hier gestoor is.
- **/etc**: Konfigurasielêers
- **/Library**: Hier is baie subgidse en lêers wat met voorkeure, kasgeheues en logboeke verband hou. ’n Library-vouer bestaan in die wortelgids en in elke gebruiker se gids.
- **/private**: Hoewel dit nie gedokumenteer is nie, is baie van die genoemde vouers simboliese skakels na die private-gids.
- **/sbin**: Noodsaaklike stelselbinaries (wat met administrasie verband hou)
- **/System**: Lêers wat macOS benodig; hierdie boom bevat hoofsaaklik komponente wat deur Apple verskaf word.
- **/tmp**: Tydelike lêers (’n simboliese skakel na `/private/tmp`). Histories het installasies ou tydelike lêers gewoonlik volgens ’n periodieke skedule opgeruim, soms beskryf as elke drie dae, maar die huidige opruimingstydsberekening hang af van die stelsel en beleid; moenie daarop staatmaak dat data daar behoue bly nie.
- **/Users**: Tuisgids vir gebruikers.
- **/usr**: Konfigurasie- en stelselbinaries
- **/var**: Loglêers
- **/Volumes**: Gekoppelde volumes verskyn hier.
- **/.vol**: Wanneer jy `stat a.txt` uitvoer, kry jy iets soos `16777223 7545753 -rw-r--r-- 1 username wheel ...`, waar die eerste getal die ID-nommer is van die volume waarop die lêer bestaan en die tweede die inode-nommer is. Jy kan toegang tot die inhoud van hierdie lêer kry deur met dié inligting `cat /.vol/16777223/7545753` in /.vol/ uit te voer

### <span class="translation-source-anchor" id="applications-folders"></span>Toepassingsvouers

- **Stelseltoepassings** is geleë onder `/System/Applications`
- **Geïnstalleerde** toepassings word gewoonlik geïnstalleer in `/Applications` of in `~/Applications`
- **Toepassingsdata** kan gevind word in `/Library/Application Support` vir toepassings wat as root loop, en in `~/Library/Application Support` vir toepassings wat as die gebruiker loop.
- Derdeparty-toepassings-**daemons** wat **as root moet loop** , is gewoonlik geleë in `/Library/PrivilegedHelperTools/`.
- **Sandbox-toepassings** word in die `~/Library/Containers`-gids geplaas. Elke toepassing het ’n gids wat volgens die toepassing se bondel-ID benoem is (`com.apple.Safari`).
- Die **kern** is in `/System/Library/Kernels/kernel` geleë
- **Apple se kerna uitbreidings** is in `/System/Library/Extensions` geleë
- **Derdeparty-kerna uitbreidings** word in `/Library/Extensions` gestoor

### <span class="translation-source-anchor" id="files-with-sensitive-information"></span>Lêers met sensitiewe inligting

macOS stoor sensitiewe inligting, insluitend aanmeldbesonderhede, op verskeie plekke:


{{#ref}}
macos-sensitive-locations.md
{{#endref}}

### <span class="translation-source-anchor" id="vulnerable-pkg-installers"></span>Kwetsbare pkg-installeerders


{{#ref}}
macos-installers-abuse.md
{{#endref}}

Vir die onderskeid tussen die skryfbare Data-volume en die verseëlde System-volume wat in hierdie hiërargie sigbaar is, sien [macOS Sealed System Volume & DataVault](../macos-security-protections/macos-sealed-system-volume-and-datavault.md).

## <span class="translation-source-anchor" id="os-x-specific-extensions"></span>OS X-spesifieke uitbreidings

- **`.dmg`**: Apple Disk Image-lêers word baie gereeld vir installeerders gebruik.
- **`.kext`**: Dit moet ’n spesifieke struktuur volg en is die OS X-weergawe van ’n drywer. (Dit is ’n bondel.)
- **`.plist`**: ’n Eiendomslys stoor gestruktureerde inligting in XML- of binêre formaat.
  - Dit kan XML of binêr wees. Binêre lêers kan met die volgende gelees word:
    - `defaults read config.plist`
    - `/usr/libexec/PlistBuddy -c print config.plist`
    - `plutil -p ~/Library/Preferences/com.apple.screensaver.plist`
    - `plutil -convert xml1 ~/Library/Preferences/com.apple.screensaver.plist -o -`
    - `plutil -convert json ~/Library/Preferences/com.apple.screensaver.plist -o -`
- **`.app`**: ’n Toepassingsbondel wat die standaard macOS-gidsstruktuur volg.
- **`.dylib`**: Dinamiese biblioteke (soos Windows-DLL-lêers)
- **`.pkg`**: Moderne plat installeerderpakkette is XAR-argiewe, maar `.pkg` is ’n installeerderformaat, nie ’n sinoniem vir XAR nie. Ouer installeerderpakkette in bondelstyl is gidse. Sien [macOS-installeerders](macos-installers-abuse.md) vir pakketstruktuur en inspeksie. <sup>[[9]](#references)[[12]](#references)</sup>
- **`.DS_Store`**: Hierdie lêer kom in elke gids voor; dit stoor die eienskappe en pasmaakinstellings van die gids.
- **`.Spotlight-V100`**: Hierdie gids verskyn in die wortelgids van elke volume op die stelsel.
- **`.metadata_never_index`**: As hierdie lêer in die wortel van ’n volume is, sal Spotlight nie daardie volume indekseer nie.
- **`.noindex`**: Lêers en gidse met hierdie uitbreiding sal nie deur Spotlight geïndekseer word nie.
- **`.sdef`**: ’n Skripdefinisielêer wat beskryf hoe AppleScript met ’n toepassing kan kommunikeer.

### <span class="translation-source-anchor" id="macos-bundles"></span>macOS-bondels

’n Bondel is ’n gids met ’n gestandaardiseerde hiërargie wat Finder as ’n enkele objek kan vertoon; toepassingsbondels gebruik die `.app`-uitbreiding. <sup>[[2]](#references)</sup>


{{#ref}}
macos-bundles.md
{{#endref}}

## <span class="translation-source-anchor" id="dyld-shared-library-cache-slc"></span>Gedeelde dyld-biblioteekkassie (SLC)

Op macOS en iOS word algemeen gebruikte stelselbiblioteke en raamwerke vooraf in die **dyld-gedeelde kas** gekoppel, wat die werkverrigting van toepassings se opstart verbeter. Hoewel dit as een logiese kas beskou word, kan huidige weergawes dit as ’n hoofkas plus verskeie subkaskêers stoor, eerder as letterlik een lêer. Die formaat en ligging daarvan is implementeringsbesonderhede wat tussen OS-weergawes verander. <sup>[[3]](#references)</sup>

In macOS is dit in `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/` geleë, en in ouer weergawes kan jy dalk die **gedeelde kas** in **`/System/Library/dyld/`** vind.\
In iOS kan jy dit in **`/System/Library/Caches/com.apple.dyld/`** vind.

Soortgelyk aan die dyld-gedeelde kas, word die kern en die ker uitbreiding ook in ’n kernkas saamgestel, wat tydens die selflaaiproses gelaai word.

Ouer weergawes kon met [dyld_shared_cache_util](https://www.mbsplugins.de/files/dyld_shared_cache_util-dyld-733.8.zip) onttrek word. Daardie bouweergawe ondersteun moontlik nie huidige kasformate nie; [**dyldextractor**](https://github.com/arandomdev/dyldextractor) is ’n ander opsie:

```bash
# dyld_shared_cache_util
dyld_shared_cache_util -extract ~/shared_cache/ /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e

# dyldextractor
dyldex -l [dyld_shared_cache_path] # List libraries
dyldex_all [dyld_shared_cache_path] # Extract all
# More options inside the readme
```

> [!TIP]
> Let daarop dat selfs al werk die `dyld_shared_cache_util`-nutsding nie, jy die **gedeelde dyld-binêre lêer aan Hopper kan gee** , en Hopper sal al die biblioteke kan identifiseer en jou laat **kies watter een** jy wil ondersoek:

<figure><img src="../../../images/image (1152).png" alt="" width="563"><figcaption></figcaption></figure>

Sommige onttrekkers werk nie, aangesien dylibs vooraf met hardgekodeerde adresse gekoppel word; daarom kan hulle na onbekende adresse spring

> [!TIP]
> Dit is ook moontlik om die gedeelde biblioteekkas van ander \*OS-toestelle in macOS af te laai deur ’n emulator in Xcode te gebruik. Hulle sal afgelaai word na: ls `$HOME/Library/Developer/Xcode/<*>OS\ DeviceSupport/<version>/Symbols/System/Library/Caches/com.apple.dyld/`, soos:`$HOME/Library/Developer/Xcode/iOS\ DeviceSupport/14.1\ (18A8395)/Symbols/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64`

### <span class="translation-source-anchor" id="mapping-slc"></span>SLC karteer

**`dyld`** gebruik die stelseloproep **`shared_region_check_np`** om te bepaal of die SLC gekarteer is (wat die adres teruggee), en **`shared_region_map_and_slide_np`** om die SLC te karteer.

Let daarop dat selfs al word die SLC met die eerste gebruik geskuif, alle **prosesse** dieselfde **kopie** gebruik, wat die **ASLR-beskerming uitgeskakel het** as die aanvaller prosesse op die stelsel kon laat loop. Dit is in die verlede inderdaad uitgebuit en met die gedeelde streekblaaier reggestel.

Vertakkingspoele is klein Mach-O-dylibs wat klein ruimtes tussen beeldkarterings skep, wat dit onmoontlik maak om funksies te onderskep.

### <span class="translation-source-anchor" id="shared-cache-environment-restrictions"></span>Beperkings op die gedeelde kas se omgewing

`DYLD_SHARED_CACHE_DIR` dui ’n kasgids aan, terwyl `DYLD_SHARED_REGION` ’n gedeelde streekmodus kies. Die vorige spelling `DYLD_DHARED_REGION` was ongeldig, en `avoid` is nie ’n waarde vir `DYLD_SHARED_CACHE_DIR` nie. Huidige dyld stel die `private`-modus afhanklik van AMFI-toestemming om pasgemaakte gedeelde kasgeheues te gebruik; die instel van omgewingsveranderlikes alleen bewys dus nie dat ’n proses ’n vervangende kas kan laai nie. <sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="special-file-permissions"></span>Spesiale lêertoestemmings

### <span class="translation-source-anchor" id="folder-permissions"></span>Gidsregte

Vir ’n gids laat **lees** toe dat inskrywings gelys word, laat **skryf** toe dat inskrywings geskep of verwyder word, en laat **uitvoer** toe dat daardeur beweeg word. ’n Gebruiker wat dus ’n lêer kan lees, maar nie deur ’n ouergids kan beweeg nie, kan nie daardie lêer via sy pad verkry nie. <sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="flag-modifiers"></span>Vlagwysigers

Lêers kan vlae hê wat hul gedrag verander. Inspekteer vlae in ’n gids met `ls -lO /path/directory`.

- **`uchg`**: Die sogenaamde **uchange** -vlag sal enige handeling **verhoed** wat die **lêer** verander of uitvee. Stel dit so: `chflags uchg file.txt`
  - Die lêereienaar of wortelgebruiker kan hierdie **gebruikers** vlag verwyder met `chflags nouchg file.txt`; dit bied dus nie beskerming teen een van hulle nie. Die afsonderlike onveranderlikheidsvlag vir die **stelsel** (`schg`) is slegs vir die wortelgebruiker beskikbaar. <sup>[[11]](#references)</sup>
- **`restricted`**: Hierdie vlag maak die lêer **deur SIP beskerm** (jy kan nie hierdie vlag by ’n lêer voeg nie).
- **`Sticky bit`**: In ’n gids met die sticky bit gestel, kan slegs die lêereienaar, gidseienaar of wortelgebruiker ’n inskrywing hernoem of uitvee. Dit word tipies op `/tmp` geaktiveer om te keer dat gebruikers ander gebruikers se lêers uitvee of verskuif.

Al die vlae kan in die lêer `sys/stat.h` gevind word (soek daarna met `mdfind stat.h | grep stat.h`) en is:

- `UF_SETTABLE` 0x0000ffff: Masker van vlae wat die eienaar kan verander.
- `UF_NODUMP` 0x00000001: Moenie die lêer stort nie.
- `UF_IMMUTABLE` 0x00000002: Die lêer mag nie verander word nie.
- `UF_APPEND` 0x00000004: Skrywes na die lêer mag slegs bygevoeg word.
- `UF_OPAQUE` 0x00000008: Gids is ondeursigtig met betrekking tot union.
- `UF_COMPRESSED` 0x00000020: Lêer is saamgepers (op sommige lêerstelsels).
- `UF_TRACKED` 0x00000040: Geen kennisgewings oor uitvee/hernoem vir lêers waarop dit gestel is nie.
- `UF_DATAVAULT` 0x00000080: ’n Regtebewys word vereis om te lees en te skryf.
- `UF_HIDDEN` 0x00008000: Dui aan dat hierdie item nie in ’n GUI vertoon behoort te word nie.
- `SF_SUPPORTED` 0x009f0000: Masker van vlae wat deur die supergebruiker ondersteun word.
- `SF_SETTABLE` 0x3fff0000: Masker van vlae wat die supergebruiker kan verander.
- `SF_SYNTHETIC` 0xc0000000: Masker van sintetiese stelselvlae wat slegs gelees kan word.
- `SF_ARCHIVED` 0x00010000: Lêer is geargiveer.
- `SF_IMMUTABLE` 0x00020000: Lêer mag nie verander word nie.
- `SF_APPEND` 0x00040000: Skrywes na die lêer mag slegs bygevoeg word.
- `SF_RESTRICTED` 0x00080000: ’n Regtebewys word vereis om te skryf.
- `SF_NOUNLINK` 0x00100000: Item mag nie verwyder, hernoem of op gemonteer word nie.
- `SF_FIRMLINK` 0x00800000: Lêer is ’n firmlink.
- `SF_DATALESS` 0x40000000: Lêer is ’n datalose objek.

### <span class="translation-source-anchor" id="file-acls"></span>**Lêer-ACL’s**

Lêer-**ACL’s** bevat **ACE’s** (toegangsbeheerinskrywings), waar **meer fynkorrelige toestemmings** aan verskillende gebruikers toegeken kan word.

Dit is moontlik om ’n **gids** hierdie toestemmings te gee: `list`, `search`, `add_file`, `add_subdirectory`, `delete_child`, `delete_child`.\
Vir ’n **lêer**: `read`, `write`, `append` en `execute`.

Wanneer die lêer ACL’s bevat, sal jy **’n "+" sien wanneer jy die toestemmings lys, soos in**:

```bash
ls -ld Movies
drwx------+   7 username  staff     224 15 Apr 19:42 Movies
```

Jy kan die lêer se **ACL’s lees** met:

```bash
ls -lde Movies
drwx------+ 7 username  staff  224 15 Apr 19:42 Movies
 0: group:everyone deny delete
```

Jy kan **alle lêers met ACL’s** vind met die volgende opdrag (dit is baie stadig):

```bash
ls -RAle / 2>/dev/null | grep -E -B1 "\d: "
```

### <span class="translation-source-anchor" id="extended-attributes"></span>Uitgebreide eienskappe

Uitgebreide eienskappe is benoemde metadat waardes wat apart van ’n lêer se gewone eienskappe gestoor word. Lys dit met `ls -l@` en bekyk of wysig dit met `xattr`. <sup>[[5]](#references)</sup> Enkele algemene uitgebreide eienskappe is:

- `com.apple.resourceFork`: Hulpbronvurkversoenbaarheid. Ook sigbaar as `filename/..namedfork/rsrc`
- `com.apple.quarantine`: macOS Gatekeeper-kwarantynmetadata
- `metadata:*`: macOS-metadata, soos `_backup_excludeItem` of `kMD*`
- `com.apple.lastuseddate` (#PS): Datum waarop die lêer laas gebruik is
- `com.apple.FinderInfo`: macOS Finder-inligting, soos kleuretikette
- `com.apple.TextEncoding`: Spesifiseer tekskodering van ASCII-tekslêers
- `com.apple.logd.metadata`: Word deur logd gebruik op lêers in `/var/db/diagnostics`
- `com.apple.genstore.*`: Generasieberging (`/.DocumentRevisions-V100` in die wortel van die lêerstelsel)
- `com.apple.rootless`: macOS-metadata wat met Stelselintegriteitsbeskerming geassosieer word
- `com.apple.uuidb.boot-uuid`: logd-merkers van selflaaitydperke met unieke UUID’s
- `com.apple.decmpfs`: macOS-metadata vir deursigtige lêerkompressie
- `com.apple.cprotect`: \*OS: Enkripsiedata per lêer (III/11)
- `com.apple.installd.*`: \*OS: Metadata wat deur installd gebruik word, bv. `installType`, `uniqueInstallID`

### <span class="translation-source-anchor" id="resource-forks--macos-ads"></span>Hulpbronvurke | macOS-ADS

Hulpbronvurke verskaf ’n alternatiewe datastroom op macOS. Inhoud kan in die uitgebreide kenmerk `com.apple.ResourceFork` gestoor en via `file/..namedfork/rsrc` verkry word.

```bash
echo "Hello" > a.txt
echo "Hello Mac ADS" > a.txt/..namedfork/rsrc

xattr -l a.txt #Read extended attributes
com.apple.ResourceFork: Hello Mac ADS

ls -l a.txt # The data-fork length is still 6 bytes
-rw-r--r--@ 1 username  wheel  6 17 Jul 01:15 a.txt
```

Jy kan **al die lêers vind wat hierdie uitgebreide kenmerk bevat** met:

```bash
find / -type f -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.ResourceFork"
```

### decmpfs

Die uitgebreide kenmerk `com.apple.decmpfs` stoor metadata vir deursigtige kompressie; dit dui nie op enkripsie nie. Afhangend van die kompressieformaat kan saamgeperste data in die kenmerk of in ’n hulpbronvurk gestoor word, en word dit deursigtig gedekomprimeer wanneer dit gelees word.

Die `UF_COMPRESSED`-vlag verskyn as `compressed` in `ls -lO`. Moenie dit handmatig uitvee nie: dit kan veroorsaak dat die stelsel die saamgeperste voorstelling verkeerd interpreteer.

Die opdrag wat die vlag uitvee, word hier gewys omdat dit nuttig is tydens forensiese ondersoek, maar as jy dit op ’n saamgeperste lêer uitvoer, kan die lêer leeg of ontoeganklik voorkom totdat die metadata herstel is:

```bash
chflags nocompressed /path/to/file
```

Die ingeboude `/usr/bin/afscexpand`-nutsprogram kan deursigtig saamgeperste lêers dwing om uit te brei. Die afsonderlike derdeparty-`afsctool`-nutsprogram kan ook Apple-lêerstelselkompressie ondersoek of dekomprimeer, maar moet nie met die ingeboude opdrag verwar word nie. <sup>[[8]](#references)</sup>


### <span class="translation-source-anchor" id="interesting-configuration-locations-macos"></span>Interessante konfigurasieliggings (macOS)

| Pad / ligging | Doel / wat dit konfigureer | Sekuriteit / aanvalspotensiaal |
|---|---|---|
| `/System/Library/FeatureFlags/Domain/` | Stoor Apple se kenmerkvlag-plist-lêers wat opsionele of eksperimentele gedrag in stelseldienste / raamwerke beheer | As ’n aanvaller SIP kan omseil of voorregte kan verkry, kan peuter hiermee versteekte kodepaaie aktiveer of beskermingsmaatreëls deaktiveer |
| `/System/Library/CoreServices/systemVersion.plist` | Bevat macOS-weergawe-metadata (ProductVersion, BuildVersion) wat deur programme / installeerders gebruik word om gedrag te beheer | Wysiging kan programme of installeerders mislei om nieondersteunde bedryfstelselweergawes te aanvaar of kenmerke te ontsluit |
| `/Library/Preferences/com.apple.*.plist` & `~/Library/Preferences/*.plist` | Toepassing- / stelselwye voorkeure | As dit skryfbaar is, kan aanvallers instellings invoeg om toepassingsgedrag te stuur, beskermingsmaatreëls te deaktiveer of verkeerde konfigurasie te veroorsaak |
| `/Library/LaunchDaemons/` / `/Library/LaunchAgents/` | Plist-definisies vir agtergronddienste en agente | Invoeging of manipulasie van kwaadwillige plist-lêers (indien toestemmings dit toelaat) maak volharding of voorregte-eskalasie moontlik |
| `/etc/hosts` | Gasheernaam ↔ IP-karterings wat deur die stelsel se DNS-resolver gebruik word | Herleiding van domeinname, onderskepping van verkeer, vervalsing van dienste onder plaaslike beheer |
| `/etc/sudoers` | Bepaal wie opdragte met `sudo` kan uitvoer en onder watter omstandighede | ’n Beskadigde sudoers-lêer kan wortel- of onbehoorlike voorregte aan aanvallerrekeninge verleen |
| `/private/var/db/dslocal/nodes/Default/users/` | Plist-definisies van plaaslike gebruikersrekeninge | Peut laat gebruikersrekeninge, wagwoordhashes of gebruikersmetadata skep of wysig |
| `/System/Library/Extensions/` / `/Library/Extensions/` | Kernel-uitbreidings / drywers | Die installering of wysiging van kexts kan op kernvlak beheer verleen; SIP- en handtekeningbeleide beskerm dit streng |
| `/private/var/db/SystemPolicyConfiguration/` | Stoor konfigurasie vir die afdwinging van stelselbeleide (bv. Gatekeeper, notarisering) | Peuterwerk hiermee kan omseiling van beleidskontroles of vertrouensreëls moontlik maak |
| `/usr/libexec/ssh-keysign`, `/etc/ssh/ssh_config`, `/etc/ssh/sshd_config` | SSH-hulpprogramme en konfigurasielêers | Verkeerde konfigurasie lei tot swak SSH-sekuriteit, ongemagtigde toegang of onveilige algoritmes |
| `/System/Library/Sandbox/Profiles` | Stelselsandbakprofiele (SBPL) wat gebruik word om prosesaksies te beperk | Die vervanging of verandering van profiele kan weë skep om uit die sandbak te ontsnap of die inperking verswak |

> **Let wel**: Baie van hierdie paaie val onder SIP-beskermde gidse (bv. `/System`) en is teen skryfaksies beskerm, tensy SIP gedeaktiveer of omseil word.  


## <span class="translation-source-anchor" id="universal-binaries-and-mach-o-format"></span>Universele binaries en Mach-O-formaat

Mach-O is die inheemse uitvoerbare formaat op macOS. ’n Universele, of vet, binêre lêer omvat verskeie argitektuurspesifieke Mach-O-skywe in een lêer; die toegewyde bladsy verduidelik albei formate:

{{#ref}}
universal-binaries-and-mach-o-format.md
{{#endref}}


## <span class="translation-source-anchor" id="macos-memory-dumping"></span>Geheuedumping op macOS

{{#ref}}
macos-memory-dumping.md
{{#endref}}

## <span class="translation-source-anchor" id="file-risk-and-handler-metadata"></span>Lêerrisiko- en hanteerdermetadata

LaunchServices, lêerkwarantyn en Gatekeeper beïnvloed gesamentlik hoe macOS afgelaaide lêers hanteer en toepassings vir lêeruitbreidings en URL-skemas kies. Hul databasisse en interne hulpbronlêers verander tussen vrystellings; gebruik eerder die toegewyde bladsye as om ’n private CoreTypes-pad as ’n stabiele beleidskoppelvlak te beskou:

Op vrystellings wat die verouderde CoreTypes-risikometadata onder `/System/Library/CoreServices/CoreTypes.bundle/Contents/Resources/System` blootstel, is die kategorieë wat die meeste voorkom:<sup>[[7]](#references)</sup>

- **`LSRiskCategorySafe`**: inhoud wat veilig genoeg geag word om outomaties oop te maak volgens die toepaslike toepassingsbeleid.
- **`LSRiskCategoryNeutral`**: inhoud wat gewoonlik nie ’n waarskuwing veroorsaak nie en nie outomaties oopgemaak word nie.
- **`LSRiskCategoryUnsafeExecutable`**: uitvoerbare inhoud waaroor die gebruiker ’n toepassingswaarskuwing behoort te ontvang.
- **`LSRiskCategoryMayContainUnsafeExecutable`**: houers soos argiewe wat uitvoerbare inhoud kan bevat en verdere inspeksie vereis.

Dit is implementeringsbesonderhede, nie ’n stabiele openbare beleids-API nie; bevestig die werklike metadata en Safari-/Gatekeeper-gedrag op die macOS-weergawe wat getoets word.

{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

{{#ref}}
../macos-security-protections/macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="log-files"></span>Loglêers

- **`$HOME/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`**: Bevat inligting oor afgelaaide lêers, soos die URL waarvandaan hulle afgelaai is.
- **Gekonsolideerde log**: Op huidige macOS-weergawes kan jy stelsel- en toepassinggebeurtenisse navraag doen met `log show` en `log stream`. <sup>[[6]](#references)</sup>
- **`/var/log/system.log`** en **`/private/var/log/asl/*.asl`**: Oorblyfsels van die ouer logstelsel wat moontlik steeds op ouer stelsels relevant is. Op daardie weergawes stel `/System/Library/LaunchDaemons/com.apple.syslogd.plist` `syslogd` op; `launchctl list | grep com.apple.syslogd` kan help bepaal of die diens gelaai is.
- **`$HOME/Library/Preferences/com.apple.recentitems.plist`**: Stoor onlangs geopende lêers en toepassings via “Finder”.
- **`$HOME/Library/Preferences/com.apple.loginitems.plist`**: Verouderde voorkeurpad wat met aanmelditems verband hou; moderne macOS-weergawes gebruik bykomende meganismes.
- **`$HOME/Library/Logs/DiskUtility.log`**: Verouderde Skyfhulpprogram-logboek wat inligting oor skywe, insluitend USB-toestelle, kan bevat.
- **`/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist`**: Data oor draadlose toegangspunte.
- **`/private/var/db/launchd.db/com.apple.launchd/overrides.plist`**: Verouderde launchd-oorheersingsdata.



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Apple – Gids vir lêerstelselprogrammering](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/)
- [2] [Apple – Gids vir bondelprogrammering](https://developer.apple.com/library/archive/documentation/CoreFoundation/Conceptual/CFBundles/AboutBundles/AboutBundles.html)
- [3] [Apple-ontwikkelaarforums – Oorsig van die dyld-gedeelde kas](https://developer.apple.com/forums/thread/692383)
- [4] [Apple – Gids vir lêerstelselprogrammering: Lêerstelselsekuriteit in macOS](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/FileSystemDetails/FileSystemDetails.html)
- [5] [`xattr(1)` – macOS-handleidingbladsy](https://manp.gs/mac/1/xattr)
- [6] [`log(1)` – macOS-handleidingbladsy](https://manp.gs/mac/1/log)
- [7] [Apple-ontwikkelaar – Launch Services](https://developer.apple.com/documentation/coreservices/launch_services)
- [8] [`afscexpand(1)` – macOS-handleidingbladsy](https://manp.gs/mac/1/afscexpand)
- [9] [Apple-ontwikkelaarforums – Uitpak van Apple-argiewe](https://developer.apple.com/forums/thread/133985)
- [10] [Apple dyld – DyldProcessConfig.cpp](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [11] [Apple – Sekuriteit van dopskrifte: spesiale lêertoestemmingvlae](https://developer.apple.com/library/archive/documentation/OpenSource/Conceptual/ShellScripting/ShellScriptSecurity/ShellScriptSecurity.html)
- [12] [Apple – Kodesigneringstake: installeerderpakkette](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html)
{{#include ../../../banners/hacktricks-training.md}}
