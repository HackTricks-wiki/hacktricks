# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>macOS Gevaarlike Entitlements en TCC-toestemmings

{{#include ../../../banners/hacktricks-training.md}}

Entitlements verklaar vermoëns en sekuriteitsuitsonderings wat die bedryfstelsel aan ondertekende kode toestaan. Die inskrywings hieronder fokus op dié wat besonder nuttig is tydens ’n offensiewe hersiening.<sup>[[13]](#references)</sup>

> [!WARNING]
> **`com.apple.*` is nie ’n eksklusiewe Apple-naamruimte nie.** Op macOS kan openbare App Sandbox- en Hardened Runtime-regte, insluitend `com.apple.security.get-task-allow`, sonder ’n voorsieningsprofiel toegeken word. Beperkte regte moet deur die profiel se lys van toegelate regte gemagtig word. Ondernemingsondertekening magtig nie op sigself arbitrêre beperkte regte nie. Onderskei tussen die regte wat in ’n handtekening opgeëis word en dié wat deur voorsiening gemagtig word.<sup>[[15]](#references)</sup>

Sien [AMFI-voorsieningsprofiele](macos-amfi-applemobilefileintegrity.md#provisioning-profiles) vir profielinspeksie.

## <span class="translation-source-anchor" id="high"></span>Hoog

### `com.apple.rootless.install.heritable`

Die entitlement **`com.apple.rootless.install.heritable`** laat ’n proses toe om **SIP te omseil**. Kyk [hier vir meer inligting](macos-sip.md#com.apple.rootless.install.heritable).

### **`com.apple.rootless.install`**

Die entitlement **`com.apple.rootless.install`** laat ’n proses toe om **SIP te omseil**. Kyk [hier vir meer inligting](macos-sip.md#com.apple.rootless.install).

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (voorheen `task_for_pid-allow` genoem)**

Hierdie entitlement laat ’n proses toe om die **taakpoort vir enige** proses behalwe die kern te kry. Kyk [**hier vir meer inligting**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.get-task-allow`

Dit is die **teiken-kant se intekening vir ontfouting**. Dit laat ’n gemagtigde ontfouter toe om die proses se taakpoort te verkry, selfs wanneer Hardened Runtime andersins aanhegting sou blokkeer. Suksesvolle aanhegting laat toegang tot geheue en kode-inspuiting in die teiken se sekuriteitskonteks toe. Magtiging van die aanroeper en sandbox-beperkings bly belangrik; die reg gee nie ’n onvoorwaardelike magtiging aan elke proses nie.<sup>[[16]](#references)</sup>

Sien [ontdekking van ontfoutbare prosesse en taakpoort-inspuiting](macos-code-signing-weaknesses-and-sandbox-escapes.md#debuggable-processes-get-task-allow) en [Mach-IPC](../macos-proces-abuse/macos-ipc-inter-process-communication/).

### `com.apple.security.cs.debugger`

Dit is die **ontfouter-kant se reg**, nie toestemming om elke proses te ontfout nie. Dit laat `task_for_pid()` toe vir geskikte teikens, soos ongetekende kode en derdepartytoepassings met `get-task-allow`. Apple dokumenteer ’n magtigingsaanvraag vir Developer Tools vir ontfouters wat nie as root loop nie, asook ’n magtigingsessie van 10 uur.<sup>[[3]](#references)</sup>

Navorsing toon ook aanhegting aan teikens sonder Hardened Runtime en aanhegting sonder ’n aanvraag aan `get-task-allow`-teikens in die getoetste konfigurasie. **Die afwesigheid van `get-task-allow` impliseer nie SIP-beskerming nie**: onderskei tussen Hardened Runtime, SIP en ontfoutermagtiging wanneer jy ’n fout diagnoseer.<sup>[[16]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

Hierdie entitlement laat ’n toepassing toe om **raamwerke, inproppe of biblioteke te laai sonder dat dit deur Apple of met dieselfde Team ID as die hoofuitvoerbare lêer onderteken hoef te wees** , sodat ’n aanvaller ’n arbitrêre biblioteeklaai kan misbruik om kode in te spuit. Kyk [**hier vir meer inligting**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation).<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

Hierdie magtiging stem baie ooreen met **`com.apple.security.cs.disable-library-validation`** , maar **in plaas daarvan** om **biblioteekvalidering regstreeks te deaktiveer** , laat dit die proses toe om tydens looptyd **'n `csops`-stelseloproep te maak om dit te deaktiveer** .

Die entitlementnaam is hardgekodeer in XNU, langs die `csops`-bewerking wat dit gebruik:<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

Die kern se hanteerder vir `CS_OPS_CLEAR_LV` (`bsd/kern/kern_proc.c`) wys presies hoe beperk hierdie primitief is:<sup>[[2]](#references)</sup>

```c
case CS_OPS_CLEAR_LV: {
#if !defined(XNU_TARGET_OS_OSX)
        // We only support dropping library validation on macOS
        error = ENOTSUP;
#else
        if (forself == 1 && IOTaskHasEntitlement(proc_task(pt), CLEAR_LV_ENTITLEMENT)) {
                proc_lock(pt);
                if (!(proc_getcsflags(pt) & CS_INSTALLER) && (pt->p_subsystem_root_path == NULL)) {
                        proc_csflags_clear(pt, CS_REQUIRE_LV | CS_FORCED_LV);
                        error = 0;
```

Die bewerking:

- Is **slegs vir macOS** (`ENOTSUP` op elke ander platform).
- Werk slegs op **homself** (`forself == 1`) — jy kan nie daarmee biblioteekvalidering van ’n ander proses verwyder nie.
- Vereis dat die proses werklik **die entitlement het**, en weier as die proses met `CS_INSTALLER` gemerk is of onder ’n wortelpad van ’n substelsel loop.
- Verwyder **`CS_REQUIRE_LV | CS_FORCED_LV`** uit die proses se kodeondertekeningsvlae.

Die XNU-opmerking verduidelik die beoogde gebruiksgeval, en ook waarom dit vir ’n aanvaller interessant is:

> Hierdie opsie word gebruik om biblioteekvalidering uit ’n lopende proses te verwyder. Dit word in inprop-argitekture gebruik wanneer ’n program onbetroubare biblioteke moet laai. [...] Sodra ’n proses die onbetroubare biblioteek gelaai het, sal dit nie meer doeltreffend wees om in die toekoms op biblioteekvalidering staat te maak nie.

Met ander woorde, **enige binêre lêer met hierdie reg is ’n teiken vir dylib-inspuiting**: laat kode daarin loop (of oorreed dit om jou inprop te laai) nadat dit `CS_REQUIRE_LV` laat vaar het, en jy erf alles wat die gasheerproses vertrou word om te doen.

### `com.apple.security.cs.allow-dyld-environment-variables`

Hierdie Hardened Runtime-uitsondering laat `dyld` toe om `DYLD_*`-omgewingsveranderlikes te lees. Dit **skakel nie biblioteekvalidering uit nie**: om ’n biblioteek sonder die verwagte ondertekeningsidentiteit in te spuit, vereis ook dat biblioteekvalidering gedeaktiveer word. Evalueer dit saam met `com.apple.security.cs.disable-library-validation`, en nie as ’n selfstandige primitief vir die inspuiting van arbitrêre biblioteke nie.<sup>[[5]](#references)</sup>

Sien die [werkvloei vir inspuiting met gekombineerde toestemmings](macos-code-signing-weaknesses-and-sandbox-escapes.md#no-library-validation--dyld-environment) en [DYLD-inspuitingsbeperkings](../macos-proces-abuse/macos-library-injection/#dyld_insert_libraries).

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` of `com.apple.rootless.storage`.`TCC`

[**Volgens hierdie blog**](https://objective-see.org/blog/blog_0x4C.html) **en** [**hierdie blog**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), laat hierdie regte ’n proses toe om die **TCC** -databasis te **wysig** .<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>Magtigingsregte **`system.install.apple-software`** en **`system.install.apple-software.standard-user`**

Hierdie Authorization Services-regte beheer die installering van sagteware wat deur Apple verskaf word. ’n Proses wat geregtig is om dit te verkry, kan die gewone magtigingsvloei omseil, wat nuttig kan wees vir **voorregte-eskalasie**.<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

Die reg wat nodig is om die **kern te vra om ’n kerna uitbreiding te laai**.

### **`com.apple.private.icloud-account-access`**

Die reg **`com.apple.private.icloud-account-access`** maak dit moontlik om met die **`com.apple.iCloudHelper`** -XPC-diens te kommunikeer, wat **iCloud-tokens sal verskaf**.

**iMovie** en **Garageband** het hierdie reg gehad.

Vir meer **inligting** oor die uitbuiting om **iCloud-tokens te verkry** deur middel van daardie reg, kyk na die praatjie: [**#OBTS v5.0: "What Happens on your Mac, Stays on Apple's iCloud?!" - Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

TODO: Ek weet nie wat dit moontlik maak nie

### `com.apple.private.apfs.revert-to-snapshot`

TODO: [**Hierdie verslag**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) meld dat hierdie reg gebruik kan word om inhoud wat deur SSV beskerm word ná ’n herlaai by te werk. As jy weet hoe, dien asseblief ’n PR in!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

TODO: [**Dieselfde verslag**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) meld dat die skep van ’n verseëlde momentopname gebruik kan word om inhoud wat deur SSV beskerm word ná ’n herlaai by te werk. As jy weet hoe, dien asseblief ’n PR in!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

Hierdie reg lys die **sleutelhangergroepe** waartoe die toepassing toegang het:

```xml
<key>keychain-access-groups</key>
<array>
        <string>ichat</string>
        <string>apple</string>
        <string>appleaccount</string>
        <string>InternetAccounts</string>
        <string>IMCore</string>
</array>
```

### **`kTCCServiceSystemPolicyAllFiles`**

Verleen toestemmings vir **volle skyftoegang** , een van die hoogste TCC-toestemmings wat jy kan hê.

### **`kTCCServiceAppleEvents`**

Laat die toepassing toe om gebeurtenisse na ander toepassings te stuur, wat dikwels gebruik word om **take te outomatiseer**. Deur ander toepassings te beheer, kan dit die toestemmings misbruik wat aan daardie toepassings verleen is.

Byvoorbeeld, om hulle die gebruiker se wagwoord te laat vra:

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

Of om hulle **willekeurige handelinge** te laat uitvoer.

### **`kTCCServiceEndpointSecurityClient`**

Laat onder meer toe om **na die gebruiker se TCC-databasis te skryf**.

### **`kTCCServiceSystemPolicySysAdminFiles`**

Laat toe om die **`NFSHomeDirectory`** -kenmerk van ’n gebruiker te **verander** , wat sy tuisgidspad verander en dus toelaat om **TCC te omseil**.

### **`kTCCServiceSystemPolicyAppBundles`**

Laat toe dat lêers binne toepassingsbundels (binne app.app) gewysig word, wat **by verstek nie toegelaat word nie**.

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

Jy kan nagaan wie hierdie toegang het onder _Stelselinstellings_ > _Privaatheid en sekuriteit_ > _Toepassingsbestuur._

### `kTCCServiceAccessibility`

Die proses sal **die macOS-toeganklikheidskenmerke kan misbruik**, wat beteken dat dit byvoorbeeld sleuteldrukke sal kan uitvoer. Dit kan dus toegang versoek om ’n toepassing soos Finder te beheer en die dialoogvenster goedkeur met hierdie toestemming.

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Trustcache-/CDhash-verwante regte

Daar is sekere regte wat gebruik kan word om Trustcache-/CDhash-beskerming te omseil, wat die uitvoering van afgegradeerde weergawes van Apple-binêre lêers voorkom.

## Medium

### `com.apple.security.cs.allow-jit`

Hierdie reg laat ’n proses toe om **geheue te skep wat skryfbaar en uitvoerbaar is** deur die `MAP_JIT`-vlag aan die `mmap()`-stelselfunksie deur te gee. Kyk na [**hierdie vir meer inligting**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit).<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

Hierdie reg laat toe dat **C-kode oorskryf of reggemaak word**, dat die lank reeds verouderde **`NSCreateObjectFileImageFromMemory`** gebruik word (wat fundamenteel onveilig is), of dat die **DVDPlayback** -raamwerk gebruik word. Kyk na [**hierdie vir meer inligting**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory).<sup>[[11]](#references)</sup>

> [!CAUTION]
> As jy hierdie reg insluit, stel jy jou toepassing bloot aan algemene kwesbaarhede in geheue-onveilige programmeertale. Oorweeg sorgvuldig of jou toepassing hierdie uitsondering nodig het.

### `com.apple.security.cs.disable-executable-page-protection`

Hierdie reg skakel kodeondertekeningsbeskerming vir uitvoerbare geheue uit, wat veranderinge aan die toepassing se uitvoerbare lêers op skyf moontlik maak **sonder die normale gedwonge beëindiging**. Dit sluit ook `allow-unsigned-executable-memory` in, maar **skakel nie biblioteekvalidering uit nie**. Behandel die wysiging van uitvoerbare kode en die laai van ’n vreemde dylib as afsonderlike kontroles.<sup>[[12]](#references)</sup>

> [!CAUTION]
> Die reg om beskerming van uitvoerbare geheue te deaktiveer, is ’n uiterste reg wat ’n fundamentele sekuriteitsbeskerming van jou toepassing verwyder. Dit maak dit vir ’n aanvaller moontlik om jou toepassing se uitvoerbare kode onopgemerk te herskryf. Gebruik, indien moontlik, meer beperkte regte.

### `com.apple.security.cs.allow-relative-library-loads`

TODO

### `com.apple.private.nullfs_allow`

Hierdie reg laat toe dat ’n nullfs-lêerstelsel gemonteer word (wat by verstek verbied word). Hulpmiddel: [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master).

### `kTCCServiceAll`

Volgens hierdie blogplasing kom hierdie TCC-toestemming gewoonlik in die volgende vorm voor:

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

Laat die proses toe om **vir al die TCC-toestemmings te vra**.

### **`kTCCServicePostEvent`**

Laat toe dat **gesimuleerde sleutelbord- en muisgebeure** stelselwyd via `CGEventPost()` ingespuit word. ’n Proses met hierdie toestemming kan sleuteldrukke, muisklikke en rolbewegings in enige toepassing simuleer — wat in werklikheid **afstandbeheer** van die werkskerm moontlik maak.

Dit is besonder gevaarlik in kombinasie met `kTCCServiceAccessibility` of `kTCCServiceListenEvent`, aangesien dit beide die lees én inspuiting van invoer moontlik maak.

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

Laat toe dat **alle sleutelbord- en muisgebeure** stelselwyd onderskep word (invoermonitering/sleutelregistrasie). ’n Proses kan ’n `CGEventTap` registreer om elke sleuteldruk in enige toepassing vas te lê, insluitend wagwoorde, kredietkaartnommers en privaat boodskappe.

Vir gedetailleerde uitbuitingstegnieke, sien:

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

Laat toe dat **die vertoonbuffer gelees word** — skermkiekies geneem en skermvideo van enige toepassing opgeneem word, insluitend veilige teksvelde. In kombinasie met OCR kan dit wagwoorde en sensitiewe data outomaties van die skerm aflees.

> [!WARNING]
> Vanaf macOS Sonoma wys skermopname ’n aanhoudende aanduiding in die kieslysbalk. Op ouer weergawes kan skermopname heeltemal ongemerk plaasvind.

### **`kTCCServiceCamera`**

Laat toe dat **foto’s en video** met die ingeboude kamera of gekoppelde USB-kameras geneem word. Kode-inspuiting in ’n binêre lêer met kameratoestemming maak ongemerkte visuele toesig moontlik.

### **`kTCCServiceMicrophone`**

Laat toe dat **klank** vanaf alle invoertoestelle opgeneem word. Agtergronddienste met mikrofoontoegang maak aanhoudende omgewingsklanktoesig moontlik sonder ’n sigbare toepassingsvenster.

### **`kTCCServiceLocation`**

Laat toe dat die toestel se **fisiese ligging** via Wi-Fi-triangulasie of Bluetooth-bakens bepaal word. Deurlopende monitering onthul huis- en werkadresse, reispatrone en daaglikse roetines.

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

Toegang tot **Kontakte** (name, e-posadresse, telefoonnommers — nuttig vir spiesvissery), **Kalender** (vergaderingskedules, bywonerlyste) en **Foto’s** (persoonlike foto’s, skermskote wat geloofsbriewe kan bevat, liggingmetadata).

Sien die volgende vir volledige tegnieke om geloofsbriewe te steel deur TCC-toestemmings te misbruik:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>Sandbox- en kodeondertekeningregte

### `com.apple.security.temporary-exception.mach-lookup.global-name`

**Tydelike sandbox-uitsonderings** verswak die App Sandbox deur kommunikasie met stelselwye Mach/XPC-dienste toe te laat wat die sandbox normaalweg blokkeer. Dit is die **primêre primitief om uit ’n sandbox te ontsnap** — ’n gekompromitteerde toepassing in ’n sandbox kan mach-lookup-uitsonderings gebruik om bevoorregte daemone te bereik en hul XPC-koppelvlakke te misbruik.

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

Sien die volgende vir ’n gedetailleerde uitbuitingsketting: toepassing in ’n sandbox → mach-lookup-uitsondering → kwesbare daemon → ontsnapping uit die sandbox:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

Hierdie Apple-goedgekeurde entitlement laat ’n uitbreiding toe om **as ’n gebruikersruimtedrywer te loop**; dit verleen nie algemene toegang tot die kern of hardeware nie.<sup>[[17]](#references)</sup>

Ondersoek die afsonderlike USB- en PCI-vervoertoestemmings en hul toestelpassingwoordeboeke voordat jy toegang tot spesifieke hardeware aflei.<sup>[[18]](#references)[[19]](#references)</sup>

Onderskei vir ’n beoordeling van die aanvalsvlak die **drywer** van sy **kliënttoepassing**. `com.apple.developer.driverkit.userclient-access` lys die drywers waarmee ’n kliënt mag koppel. ’n Drywer met `com.apple.developer.driverkit.allow-any-userclient-access` laat enige toepassing toe om as ’n gebruikerskliënt te koppel. Bereikbaarheid alleen is nie uitbuiting nie: ondersoek die blootgestelde selektors en validering van skalêre tellings, struktuurgroottes en terugroepe in die drywer se gebruikerskliëntimplementering. `IOConnectCallMethod` kan ’n DriverKit-gebruikersruimtedrywer bereik, dus bewys die teenwoordigheid daarvan nie dat ’n oproep kernkode teiken nie.<sup>[[20]](#references)</sup>

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

Sien die volgende vir gedetailleerde uitbuiting van IOKit/DriverKit:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [XNU — `bsd/sys/codesign.h` (`CS_OPS_*`-bewerkings en `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c` (`csops` / `CS_OPS_CLEAR_LV`-hanteerder)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer — Ontfoutingsinstrumentreg (`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer — Reg om biblioteekvalidering te deaktiveer](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer — Reg om DYLD-omgewingsveranderlikes toe te laat](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934: Omseiling van TCC](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — Speel die musiek en omseil TCC, oftewel CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: "Wat op jou Mac gebeur, bly op Apple se iCloud?!" - Wojciech Regula (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [Die nagmerrie van Apple se OTA-opdatering: Omseiling van handtekeningverifikasie en oorname van die kern](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer — Reg om JIT-gekompileerde kode uit te voer (`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer — Reg om ongetekende uitvoerbare geheue toe te laat](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer — Reg om beskerming van uitvoerbare geheue te deaktiveer](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple Developer — Regte](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Apple Developer-argief — Programmeringsgids vir magtigingsdienste](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)
- [15] [Apple Developer — TN3125: Binne kodeondertekening: Voorsieningsprofiele](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [16] [AFINE — Om get-task-allow toe te laat of nie: macOS-sekuriteitsontleding](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [17] [Apple Developer — DriverKit-reg vir toegang](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit)
- [18] [Apple Developer — DriverKit-USB-vervoerreg vir toegang](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.usb)
- [19] [Apple Developer — DriverKit-PCI-vervoerreg vir toegang](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.pci)
- [20] [Apple Developer — Kommunikasie tussen ’n DriverKit-uitbreiding en ’n kliënttoepassing](https://developer.apple.com/documentation/driverkit/communicating-between-a-driverkit-extension-and-a-client-app)
{{#include ../../../banners/hacktricks-training.md}}
