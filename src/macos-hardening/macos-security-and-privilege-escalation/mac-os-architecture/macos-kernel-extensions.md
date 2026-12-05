# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>macOS-kernelaansluitings en kernkasgeheues

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Basiese inligting

Kernelaansluitings (Kexts) is **pakkette** met ’n **`.kext`** -uitbreiding wat **direk in die macOS-kernruimte gelaai word** en bykomende funksionaliteit aan die hoofbedryfstelsel verskaf.

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>Verouderingstatus en DriverKit / stelseluitbreidings  
Met **macOS Catalina (10.15)** het Apple die meeste ouer KPI’s as *verouderd* gemerk en die **Stelseluitbreidings- en DriverKit-raamwerke** bekendgestel, wat in **gebruikersruimte** loop. Vanaf **macOS Big Sur (11)** sal die bedryfstelsel *weier om derdeparty-kexts te laai* wat op verouderde KPI’s staatmaak, tensy die masjien in **Verminderde sekuriteit** -modus begin is. Op Apple Silicon moet die gebruiker ook die volgende doen om kernelaansluitings te aktiveer:

1. Herbegin in **Herstel** → *Beginsekuriteitshulpmiddel*.
2. Kies **Verminderde sekuriteit** en merk **“Laat gebruikerbestuur van kernelaansluitings van geïdentifiseerde ontwikkelaars toe”**.
3. Herbegin en keur die kernelaansluiting goed by **Stelselinstellings → Privaatheid en sekuriteit**.

Gebruikersruimtebestuurders wat met DriverKit/Stelseluitbreidings geskryf is, **verminder die aanvalsvlak** aansienlik, omdat omvalle of geheuekorrupsie tot ’n sandbox-proses beperk word, eerder as die kernruimte.<sup>[[1]](#references)</sup>  

> 📝 Vanaf macOS Sequoia (15) het Apple verskeie ouer netwerk- en USB-KPI’s heeltemal verwyder – die enigste vorentoe-versoenbare oplossing vir verskaffers is om na Stelseluitbreidings oor te skakel.

### <span class="translation-source-anchor" id="requirements"></span>Vereistes

Dit is natuurlik so kragtig dat dit **ingewikkeld is om ’n kernelaansluiting te laai**. Dit is die **vereistes** waaraan ’n kernelaansluiting moet voldoen om gelaai te word:

- Wanneer **herstelmodus betree word**, moet dit toegelaat word dat **kernelaansluitings gelaai word** :

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- Die kernelaansluiting moet **met ’n kernkode-ondertekeningsertifikaat onderteken** wees, wat slegs deur Apple **toegeken kan word**. Apple sal die maatskappy en die redes waarom dit nodig is, deeglik beoordeel.
- Die kernelaansluiting moet ook **genotariseer** word, sodat Apple dit vir wanware kan nagaan.
- Dan is die **root** -gebruiker die een wat die **kernelaansluiting kan laai** , en die lêers in die pakket moet **aan root behoort**.
- Tydens die oplaaiproses moet die pakket in ’n **beskermde ligging buite root** voorberei word: `/Library/StagedExtensions` (vereis die `com.apple.rootless.storage.KernelExtensionManagement`-toestemming).
- Wanneer die gebruiker dit uiteindelik probeer laai, sal hy of sy [**’n bevestigingsversoek ontvang**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html) en, indien dit aanvaar word, moet die rekenaar **herbegin** word om dit te laai.

### <span class="translation-source-anchor" id="loading-process"></span>Laaiproses

In Catalina het dit so gewerk: Dit is interessant om daarop te let dat die **verifikasie** proses in **gebruikersruimte** plaasvind. Slegs toepassings met die **`com.apple.private.security.kext-management`** -toestemming kan egter die kern **versoek om ’n uitbreiding te laai**: `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. Die **`kextutil`** -CLI **begin** die **verifikasie** proses om ’n uitbreiding te laai
   - Dit sal met **`kextd`** kommunikeer deur ’n **Mach-diens** te gebruik.
2. **`kextd`** sal verskeie dinge nagaan, soos die **handtekening**
   - Dit sal met **`syspolicyd`** kommunikeer om na te **gaan** of die uitbreiding **gelaai** kan word.
3. **`syspolicyd`** sal die **gebruiker** **vra** as die uitbreiding nie voorheen gelaai is nie.
   - **`syspolicyd`** sal die resultaat aan **`kextd`** rapporteer
4. **`kextd`** sal uiteindelik die **kern kan sê om** die uitbreiding te laai

As **`kextd`** nie beskikbaar is nie, kan **`kextutil`** dieselfde kontroles uitvoer.

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>Enumerasie en bestuur (gelaaide kexts)

`kextstat` was die historiese nutsprogram, maar dit is **verouderd** in onlangse macOS-weergawes. Die moderne koppelvlak is **`kmutil`**:

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

Die ouer sintaksis is steeds ter verwysing beskikbaar:

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

`kmutil inspect` kan ook gebruik word om **die inhoud van ’n Kernel Collection (KC) uit te voer** of te verifieer dat ’n kext al die simboolafhanklikhede oplos:

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## <span class="translation-source-anchor" id="kernelcache"></span>Kernelkas

> [!CAUTION]
> Hoewel daar verwag word dat die kernuitbreidings in `/System/Library/Extensions/` is, sal jy **geen binêre lêer vind nie** as jy na hierdie gids gaan. Dit is weens die **kernelcache** , en om een `.kext` te reverse-engineer, moet jy ’n manier vind om dit te bekom.

Die **kernelcache** is ’n **vooraf saamgestelde en vooraf gekoppelde weergawe van die XNU-kern**, saam met noodsaaklike toestel**drywers** en **kernuitbreidings**. Dit word in ’n **saamgeperste** formaat gestoor en tydens die selflaaiproses in die geheue uitgepak. Die kernelcache maak ’n **vinniger selflaaityd** moontlik deur ’n gereed-vir-gebruik-weergawe van die kern en belangrike drywers beskikbaar te hê, wat die tyd en hulpbronne verminder wat andersins aan die dinamiese laai en koppeling van hierdie komponente tydens selflaai bestee sou word.

Die belangrikste voordele van die kernelcache is **laaispoed** en dat alle modules vooraf gekoppel is (geen vertraging tydens laai nie). En sodra alle modules vooraf gekoppel is, kan KXLD uit die geheue verwyder word, sodat **XNU nie nuwe KEXTs kan laai nie.**

> [!TIP]
> Die [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota)-nutsprogram dekripteer Apple se AEA (Apple Encrypted Archive / AEA asset)-houers — die geënkripteerde houerformaat wat Apple vir OTA-bates en sommige IPSW-onderdele gebruik — en kan die onderliggende .dmg-/bate-argief skep, wat jy dan met die verskafte aastuff-nutsprogramme kan uitpak.


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>Plaaslike kernelcache
  
In iOS is dit geleë in **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** ; in macOS kan jy dit hiermee vind: **`find / -name "kernelcache" 2>/dev/null`** \
In my geval het ek dit in macOS hier gevind:

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

Vind ook hier die [**kernelcache van weergawe 14 met simbole**](https://x.com/tihmstar/status/1295814618242318337?lang=en).

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>IMG4 / BVX2 (LZFSE)-saamgepers

Die IMG4-lêerformaat is ’n houerformaat wat Apple in sy iOS- en macOS-toestelle gebruik om firmwarekomponente (soos **kernelcache**) veilig **te stoor en te verifieer** . Die IMG4-formaat bevat ’n kopskrif en verskeie merkers wat verskillende stukke data omvat, insluitend die werklike loonvrag (soos ’n kern of selflaaiprogram), ’n handtekening en ’n stel manifes-eienskappe. Die formaat ondersteun kriptografiese verifikasie, wat die toestel in staat stel om die egtheid en integriteit van die firmwarekomponent te bevestig voordat dit uitgevoer word.

Dit bestaan gewoonlik uit die volgende komponente:

- **Loonvrag (IM4P)**:
  - Dikwels saamgepers (LZFSE4, LZSS, …)
  - Opsioneel geïnkripteer
- **Manifes (IM4M)**:
  - Bevat handtekening
  - Bykomende sleutel/waarde-woordeboek
- **Herstelinligting (IM4R)**:
  - Ook bekend as APNonce
  - Voorkom dat sommige opdaterings herhaal word
  - OPSIONEEL: Dit word gewoonlik nie aangetref nie

Dekomprimeer die Kernelcache:

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>Ontleed simbole vir die kern met Disarm

**`Disarm`** maak dit moontlik om funksies uit die kernelcache te simboliseer met behulp van pasmaatreëls. Hierdie pasmaatreëls is eenvoudige patroonreëls (teksreëls) wat vir Disarm sê hoe om funksies, argumente en paniek-/logboodskappe binne ’n binêre lêer te herken en outomaties te simboliseer.

Basies dui jy dus die string aan wat ’n funksie gebruik, en Disarm sal dit vind en **simboliseer**.

Jy kan sommige `xnu.matchers` in [https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html) in die **`Matchers`** -afdeling vind. Jy kan ook jou eie pasmaatreëls skep.

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>Laai af

’n **IPSW (iPhone/iPad-sagteware)** is Apple se firmwarepakketformaat wat vir toestelherstel, opdaterings en volledige firmwarebundels gebruik word. Dit bevat onder meer die **kernelcache**.

- [**KernelDebugKit Github**](https://github.com/dortania/KdkSupportPkg/releases)

In [https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases) is dit moontlik om al die kernontfoutingsstelle te vind. Jy kan dit aflaai, monteer, met die [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html)-nutsding oopmaak, toegang tot die **`.kext`** -vouer kry en dit **uitpak**.

Kyk vir simbole met:

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x), [**ipsw.me**](https://ipsw.me/), [**theiphonewiki.com**](https://www.theiphonewiki.com/)

Apple stel soms **kernelcache** met **simbole** vry. Jy kan sommige firmware met simbole aflaai deur die skakels op daardie bladsye te volg. Die firmware sal die **kernelcache** saam met ander lêers bevat.

Om die kernkas te **onttrek** , kan jy die volgende doen:

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

Nog ’n manier om die lêers te **onttrek** , begin deur die uitbreiding van `.ipsw` na `.zip` te verander en dit te **dekomprimeer** .

Nadat jy die firmware onttrek het, kry jy ’n lêer soos: **`kernelcache.release.iphone14`**. Dit is in **IMG4** -formaat; jy kan die interessante inligting met die volgende onttrek:

[**pyimg4**](https://github.com/m1stadev/PyIMG4):

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>Ondersoek die kernelcache

Kyk met die volgende of die kernelcache simbole bevat

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

Hiermee kan ons nou **al die uitbreidings onttrek** of die **een waarin jy belangstel:**

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>Onlangse kwesbaarhede en uitbuitingstegnieke

| Jaar | CVE | Opsomming |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | ’n Logiese fout in **`storagekitd`** het ’n aanvaller met *root* -toegang toegelaat om ’n kwaadwillige lêerstelselbondel te registreer, wat uiteindelik ’n **ongtekende kext** gelaai het, **System Integrity Protection (SIP) omseil het** en volgehoue rootkits moontlik gemaak het. Reggestel in macOS 14.2 / 15.2. <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | Die installasiedaemon met die regtekenning `com.apple.rootless.install` kon misbruik word om arbitrêre na-installasieskripte uit te voer, SIP te deaktiveer en arbitrêre kexts te laai. <sup>[[3]](#references)</sup> |

**Belangrike lesse vir rooi-spanne**

1. **Soek na daemons met regtekennings (`codesign -dvv /path/bin | grep entitlements`) wat met Disk Arbitration, Installer of Kext Management interaksie het.**  
2. **Die misbruik van SIP-omseilings gee byna altyd die vermoë om ’n kext te laai → kernkode-uitvoering**.

**Verdedigingswenke**

*Hou SIP geaktiveer*, monitor vir aanroepe van `kmutil load`/`kmutil create -n aux` wat van nie-Apple-binêre lêers afkomstig is, en maak ’n waarskuwing vir enige skryfbewerking na `/Library/Extensions`. Endpoint Security-gebeurtenisse `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` bied byna intydse sigbaarheid.

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>Ontfouting van macOS-pitte en kexts

Apple se aanbevole werkvloei is om ’n **Kernel Debug Kit (KDK)** te bou wat by die lopende bouweergawe pas, en dan **LLDB** oor ’n **KDP (Kernel Debugging Protocol)** -netwerksessie te koppel.

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>Eenmalige plaaslike ontfouting van ’n kernpaniek

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>Regstreekse afstandontfouting vanaf ’n ander Mac

1. Laai die presiese **KDK** -weergawe vir die teikenmasjien af en installeer dit.
2. Koppel die teiken-Mac en die gasheer-Mac met ’n **USB-C- of Thunderbolt-kabel**.
3. Op die **teiken**:

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. Op die **gasheer**:

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>Koppel LLDB aan ’n spesifieke gelaaide kext

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDP stel slegs ’n **leesalleen** -koppelvlak beskikbaar. Vir dinamiese instrumentering sal jy die binêre lêer op skyf moet lap, **kernel-funksiehaakwerk** moet gebruik (bv. `mach_override`), of die drywer na ’n **hipervisor** moet migreer vir volle lees-/skryftoegang.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [DriverKit-sekuriteit vir macOS - Apple Platform Security Guide](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [Ontleding van CVE-2024-44243, ’n omseiling van macOS-stelselintegriteitbeskerming deur kernuitbreidings - Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft ontdek nuwe macOS-kwesbaarheid, Shrootless, wat stelselintegriteitbeskerming kan omseil - Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
