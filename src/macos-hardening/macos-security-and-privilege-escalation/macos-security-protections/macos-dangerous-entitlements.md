# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>Entitlements Hatari za macOS na Ruhusa za TCC

{{#include ../../../banners/hacktricks-training.md}}

Entitlements hutangaza uwezo na vighairi vya usalama ambavyo mfumo wa uendeshaji hukabidhi kwa msimbo uliotiwa saini. Maingizo yaliyo hapa chini yanazingatia yale yenye manufaa hasa wakati wa ukaguzi wa kiusalama wa mashambulizi.<sup>[[13]](#references)</sup>

> [!WARNING]
> **`com.apple.*` si nafasi ya majina ya Apple pekee.** Kwenye macOS, entitlements za umma za App Sandbox na Hardened Runtime, ikiwemo `com.apple.security.get-task-allow`, zinaweza kudaiwa bila wasifu wa utoaji. Entitlements zilizowekewa vizuizi lazima ziidhinishwe na orodha ya entitlements zinazoruhusiwa ya wasifu. Kutia saini kwa Enterprise pekee hakuidhinishi kiholela entitlements zilizowekewa vizuizi. Tofautisha entitlements zinazodaiwa kwenye sahihi na zile zilizoidhinishwa kupitia utoaji.<sup>[[15]](#references)</sup>

Kwa ukaguzi wa wasifu, tazama [wasifu wa utoaji wa AMFI](macos-amfi-applemobilefileintegrity.md#provisioning-profiles).

## <span class="translation-source-anchor" id="high"></span>Juu

### `com.apple.rootless.install.heritable`

Entitlement ya **`com.apple.rootless.install.heritable`** huruhusu mchakato **kukwepa SIP**. Angalia [hapa kwa maelezo zaidi](macos-sip.md#com.apple.rootless.install.heritable).

### **`com.apple.rootless.install`**

Entitlement ya **`com.apple.rootless.install`** huruhusu mchakato **kukwepa SIP**. Angalia [hapa kwa maelezo zaidi](macos-sip.md#com.apple.rootless.install).

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (hapo awali iliitwa `task_for_pid-allow`)**

Entitlement hii huruhusu mchakato kupata **mlango wa kazi wa** mchakato wowote isipokuwa kernel. Angalia [**hapa kwa maelezo zaidi**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.get-task-allow`

Hii ni **ruhusa ya wazi ya upande wa lengwa kwa utatuzi wa hitilafu**. Humwezesha kitatuzi kilichoidhinishwa kupata mlango wa kazi wa mchakato hata pale ambapo Hardened Runtime ingezuia uunganishaji. Uunganishaji uliofanikiwa huruhusu ufikiaji wa kumbukumbu na udungaji wa msimbo katika muktadha wa usalama wa lengwa. Uidhinishaji wa mpigaji na vizuizi vya sandbox bado ni muhimu; entitlement hii si ruhusa isiyo na masharti kwa kila mchakato.<sup>[[16]](#references)</sup>

Tazama [ugunduzi wa michakato inayoweza kutatuliwa hitilafu na udungaji kupitia mlango wa kazi](macos-code-signing-weaknesses-and-sandbox-escapes.md#debuggable-processes-get-task-allow) na [Mach IPC](../macos-proces-abuse/macos-ipc-inter-process-communication/).

### `com.apple.security.cs.debugger`

Hii ni **entitlement ya upande wa kitatuzi**, si ruhusa ya kutatua hitilafu za kila mchakato. Huruhusu `task_for_pid()` kwa malengo yanayostahiki, kama vile msimbo ambao haujatiwa saini na programu za wahusika wengine zilizo na `get-task-allow`. Apple inaeleza kidokezo cha uidhinishaji wa Developer Tools kwa vitatuzi visivyo root na kipindi cha uidhinishaji cha saa 10.<sup>[[3]](#references)</sup>

Utafiti pia unaonyesha uunganishaji kwa malengo yasiyoimarishwa na uunganishaji bila kidokezo kwa malengo yenye `get-task-allow` katika usanidi uliojaribiwa. **Kukosekana kwa `get-task-allow` hakumaanishi ulinzi wa SIP**: unapotambua chanzo cha hitilafu, tofautisha Hardened Runtime, SIP na uidhinishaji wa kitatuzi.<sup>[[16]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

Entitlement hii huruhusu programu **kupakia mifumo, programu-jalizi au maktaba bila kuhitaji zitie saini na Apple au kwa Team ID ileile** kama inayoweza kutekelezwa kuu, kwa hivyo mshambulizi anaweza kutumia vibaya upakiaji wa maktaba yoyote ili kudunga msimbo. Angalia [**hapa kwa maelezo zaidi**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation).<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

Entitlement hii inafanana sana na **`com.apple.security.cs.disable-library-validation`** lakini **badala ya** **kuzima moja kwa moja** uthibitishaji wa maktaba, huruhusu mchakato **kuita mwito wa mfumo wa `csops` ili kuuzima** wakati wa utekelezaji.

Jina la entitlement limewekwa moja kwa moja kwenye XNU karibu na operesheni ya `csops` inayoitumia:<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

Kidhibiti cha kernel cha `CS_OPS_CLEAR_LV` (`bsd/kern/kern_proc.c`) kinaonyesha wazi jinsi primitive hii ilivyo na wigo finyu:<sup>[[2]](#references)</sup>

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

Kwa hiyo, operesheni hii:

- Ni ya **macOS pekee** (`ENOTSUP` kwenye kila jukwaa jingine).
- Hufanya kazi kwa **mchakato wenyewe tu** (`forself == 1`) — huwezi kuondoa uthibitishaji wa maktaba kwenye mchakato mwingine kwa kuitumia.
- Huhitaji mchakato uwe na **ruhusa hiyo**, na hukataa ikiwa mchakato umewekewa alama ya `CS_INSTALLER` au unaendeshwa chini ya njia ya msingi ya mfumo mdogo.
- Huondoa **`CS_REQUIRE_LV | CS_FORCED_LV`** kwenye alama za utiaji saini wa msimbo za mchakato.

Maoni ya XNU yanaeleza matumizi yaliyokusudiwa, na pia kwa nini yanamvutia mshambulizi:

> Chaguo hili hutumiwa kuondoa uthibitishaji wa maktaba kutoka kwa mchakato unaoendeshwa. Hutumika katika usanifu wa programu-jalizi pale programu inapohitaji kupakia maktaba zisizoaminika. [...] Mara tu mchakato unapokuwa umepakia maktaba isiyoaminika, kutegemea uthibitishaji wa maktaba baadaye hakutakuwa na ufanisi.

Kwa maneno mengine, **jozi yoyote ya mfumo inayobeba ruhusa hii ni shabaha ya kuingiza dylib**: endesha msimbo ndani yake (au ishawishi ipakie programu-jalizi yako) baada ya kuondoa `CS_REQUIRE_LV`, nawe utapata uwezo wowote ambao mchakato mwenyeji unaaminika kufanya.

### `com.apple.security.cs.allow-dyld-environment-variables`

Kibali hiki cha Hardened Runtime huruhusu `dyld` kusoma vigeu vya mazingira vya `DYLD_*`. **Havizimi uthibitishaji wa maktaba**: kuingiza maktaba bila utambulisho wa utiaji saini unaotarajiwa pia kunahitaji uthibitishaji wa maktaba uzimwe. Kichunguze pamoja na `com.apple.security.cs.disable-library-validation`, si kama njia huru ya kuingiza maktaba yoyote.<sup>[[5]](#references)</sup>

Tazama [mtiririko wa kazi wa kuingiza unaotumia ruhusa zote mbili](macos-code-signing-weaknesses-and-sandbox-escapes.md#no-library-validation--dyld-environment) na [vizuizi vya uingizaji wa DYLD](../macos-proces-abuse/macos-library-injection/#dyld_insert_libraries).

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` au `com.apple.rootless.storage`.`TCC`

[**Kulingana na blogu hii**](https://objective-see.org/blog/blog_0x4C.html) **na** [**blogu hii**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), ruhusa hizi huruhusu mchakato **kurekebisha** hifadhidata ya **TCC** .<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>Haki za uidhinishaji **`system.install.apple-software`** na **`system.install.apple-software.standard-user`**

Haki hizi za Huduma za Uidhinishaji hudhibiti usakinishaji wa programu zinazotolewa na Apple. Mchakato unaostahili kuzipata unaweza kukwepa mtiririko wa kawaida wa uidhinishaji, jambo linaloweza kusaidia katika **kuongeza marupurupu**.<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

Ruhusa inayohitajika ili kuiomba **kernel ipakie kiendelezi cha kernel**.

### **`com.apple.private.icloud-account-access`**

Ruhusa ya **`com.apple.private.icloud-account-access`** huwezesha mawasiliano na huduma ya XPC ya **`com.apple.iCloudHelper`** , ambayo **hutoa tokeni za iCloud**.

**iMovie** na **Garageband** zilikuwa na ruhusa hii.

Kwa **maelezo** zaidi kuhusu unyonyaji unaowezesha **kupata tokeni za iCloud** kupitia ukaguzi wa ruhusa hiyo, tazama mazungumzo haya: [**#OBTS v5.0: "What Happens on your Mac, Stays on Apple's iCloud?!" - Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

TODO: Sijui hii inaruhusu kufanya nini

### `com.apple.private.apfs.revert-to-snapshot`

TODO: [**Ripoti hii**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) inataja kwamba ruhusa hii inaweza kutumiwa kusasisha maudhui yanayolindwa na SSV baada ya kuwasha upya. Ikiwa unajua jinsi, tafadhali tuma PR!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

TODO: [**Ripoti hiyo hiyo**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) inataja kuwa kuunda picha ya mfumo iliyofungwa kunaweza kutumiwa kusasisha maudhui yanayolindwa na SSV baada ya kuwasha upya. Ikiwa unajua jinsi ya kufanya hivyo, tafadhali tuma PR!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

Orodha hii ya entitlement za **keychain** ambazo programu inaweza kufikia ni:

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

Hutoa ruhusa za **Ufikiaji Kamili wa Diski** , mojawapo ya ruhusa za juu zaidi za TCC unazoweza kuwa nazo.

### **`kTCCServiceAppleEvents`**

Hurusu programu kutuma matukio kwa programu nyingine ambazo hutumiwa kwa kawaida **kuendesha kazi kiotomatiki**. Kwa kudhibiti programu nyingine, inaweza kutumia vibaya ruhusa zilizopewa programu hizo.

Kwa mfano, kuzifanya zimwombe mtumiaji nenosiri lake:

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

Au kuzifanya zitekeleze **vitendo vyovyote**.

### **`kTCCServiceEndpointSecurityClient`**

Huruhusu, pamoja na ruhusa nyingine, **kuandika kwenye hifadhidata ya TCC ya watumiaji**.

### **`kTCCServiceSystemPolicySysAdminFiles`**

Huruhusu **kubadilisha** sifa ya **`NFSHomeDirectory`** ya mtumiaji, jambo linalobadilisha njia ya folda yake ya nyumbani na hivyo kuruhusu **kukwepa TCC**.

### **`kTCCServiceSystemPolicyAppBundles`**

Hurusu kurekebisha faili ndani ya kifurushi cha programu (ndani ya app.app), jambo ambalo **haliruhusiwi kwa chaguomsingi**.

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

Unaweza kuangalia ni nani aliye na ufikiaji huu kwenye _Mipangilio ya Mfumo_ > _Faragha na Usalama_ > _Usimamizi wa Programu._

### `kTCCServiceAccessibility`

Mchakato utaweza **kutumia vibaya vipengele vya ufikivu vya macOS**, yaani, kwa mfano, utaweza kubonyeza vitufe. Kwa hiyo, unaweza kuomba ruhusa ya kudhibiti programu kama Finder na kuidhinisha kisanduku cha mazungumzo kwa kutumia ruhusa hii.

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Entitlement zinazohusiana na Trustcache/CDhash

Kuna entitlement kadhaa zinazoweza kutumiwa kukwepa ulinzi wa Trustcache/CDhash, ambao huzuia kutekelezwa kwa matoleo ya zamani ya faili za Apple.

## <span class="translation-source-anchor" id="medium"></span>Wastani

### `com.apple.security.cs.allow-jit`

Entitlement hii huruhusu mchakato **kuunda kumbukumbu inayoweza kuandikwa na kutekelezwa** kwa kupitisha alama ya `MAP_JIT` kwenye kitendakazi cha mfumo cha `mmap()`. Angalia [**hapa kwa maelezo zaidi**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit).<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

Entitlement hii hurusu **kubatilisha au kurekebisha msimbo wa C**, kutumia **`NSCreateObjectFileImageFromMemory`** ambayo imepitwa na wakati kwa muda mrefu (na kimsingi si salama), au kutumia mfumo wa **DVDPlayback** . Angalia [**hapa kwa maelezo zaidi**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory).<sup>[[11]](#references)</sup>

> [!CAUTION]
> Kujumuisha entitlement hii hufichua programu yako kwa udhaifu wa kawaida katika lugha za programu zisizo salama kwa kumbukumbu. Fikiria kwa makini ikiwa programu yako inahitaji ruhusa hii ya kipekee.

### `com.apple.security.cs.disable-executable-page-protection`

Entitlement hii huzima ulinzi wa kutia sahihi msimbo wa kumbukumbu inayotekelezeka, hivyo kuruhusu mabadiliko kwenye faili zinazotekelezeka za programu kwenye diski **bila kusimamishwa kwa lazima kama ilivyo kawaida**. Pia inajumuisha `allow-unsigned-executable-memory`, lakini **haizimi uthibitishaji wa maktaba**. Chukulia urekebishaji wa msimbo unaotekelezeka na upakiaji wa dylib ya nje kama ukaguzi tofauti.<sup>[[12]](#references)</sup>

> [!CAUTION]
> Entitlement ya Kuzima Ulinzi wa Kumbukumbu Inayotekelezeka ni entitlement hatari sana inayoondoa ulinzi wa msingi wa usalama kwenye programu yako, na kumwezesha mshambulizi kuandika upya msimbo unaotekelezeka wa programu yako bila kutambuliwa. Ikiwezekana, pendelea entitlement zenye upeo finyu zaidi.

### `com.apple.security.cs.allow-relative-library-loads`

TODO

### `com.apple.private.nullfs_allow`

Ruhusa hii huwezesha kupachika mfumo wa faili wa nullfs (umepigwa marufuku kwa chaguomsingi). Zana: [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master).

### `kTCCServiceAll`

Kulingana na chapisho hili la blogu, ruhusa hii ya TCC kwa kawaida hupatikana katika mfumo huu:

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

Ruhusu mchakato **kuomba ruhusa zote za TCC**.

### **`kTCCServicePostEvent`**

Huruhusu **kuingiza matukio bandia ya kibodi na kipanya** katika mfumo mzima kupitia `CGEventPost()`. Mchakato wenye ruhusa hii unaweza kuiga mibofyo ya vitufe, mibofyo ya kipanya na matukio ya kusogeza katika programu yoyote — hivyo kutoa **udhibiti wa mbali** wa eneo-kazi.

Hili ni hatari zaidi likiunganishwa na `kTCCServiceAccessibility` au `kTCCServiceListenEvent`, kwa kuwa huruhusu kusoma NA kuingiza data ya ingizo.

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

Huruhusu **kunasa matukio yote ya kibodi na kipanya** katika mfumo mzima (ufuatiliaji wa ingizo / kurekodi mibofyo ya vitufe). Mchakato unaweza kusajili `CGEventTap` ili kunasa kila kitufe kinachobonyezwa katika programu yoyote, ikijumuisha manenosiri, nambari za kadi za mkopo na ujumbe wa faragha.

Kwa mbinu za kina za kutumia udhaifu, angalia:

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

Huruhusu **kusoma bafa ya onyesho** — kupiga picha za skrini na kurekodi video ya skrini ya programu yoyote, ikijumuisha sehemu salama za maandishi. Ikijumuishwa na OCR, hii inaweza kutoa kiotomatiki manenosiri na data nyeti kutoka kwenye skrini.

> [!WARNING]
> Kuanzia macOS Sonoma, kunasa skrini huonyesha kiashirio kinachoendelea kwenye upau wa menyu. Katika matoleo ya zamani, kurekodi skrini kunaweza kufanyika bila kuonekana kabisa.

### **`kTCCServiceCamera`**

Huruhusu **kunasa picha na video** kutoka kwenye kamera iliyojengewa ndani au kamera za USB zilizounganishwa. Kuingiza msimbo kwenye programu inayoruhusiwa kutumia kamera huwezesha ufuatiliaji wa kuona bila mtumiaji kujua.

### **`kTCCServiceMicrophone`**

Huruhusu **kurekodi sauti** kutoka kwa vifaa vyote vya ingizo. Daemon za usuli zenye ufikiaji wa maikrofoni huwezesha ufuatiliaji endelevu wa sauti za mazingira bila dirisha la programu kuonekana.

### **`kTCCServiceLocation`**

Huruhusu kuuliza **mahali halisi** pa kifaa kupitia makadirio ya eneo kwa Wi-Fi au vinara vya Bluetooth. Ufuatiliaji endelevu hufichua anwani za nyumbani/kazini, mienendo ya safari na ratiba za kila siku.

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

Ufikiaji wa **Anwani** (majina, barua pepe, simu — muhimu kwa ulaghai wa kulenga watu maalum), **Kalenda** (ratiba za mikutano, orodha za waliohudhuria) na **Picha** (picha binafsi, picha za skrini zinazoweza kuwa na taarifa za kuingia, metadata ya eneo).

Kwa mbinu kamili za kutumia ruhusa za TCC kuiba taarifa za uthibitishaji, angalia:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>Ruhusa za Sandbox na Utiaji Saini wa Msimbo

### `com.apple.security.temporary-exception.mach-lookup.global-name`

**Vighairi vya muda vya Sandbox** hudhoofisha App Sandbox kwa kuruhusu mawasiliano na huduma za Mach/XPC za mfumo mzima ambazo kwa kawaida sandbox huzuia. Hii ndiyo **njia kuu ya kutoroka kwenye sandbox** — programu iliyoathiriwa iliyo ndani ya sandbox inaweza kutumia vighairi vya mach-lookup kufikia daemon zenye mapendeleo na kutumia vibaya violesura vyake vya XPC.

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

Kwa mnyororo wa kina wa kutumia udhaifu: programu iliyo ndani ya sandbox → kighairi cha mach-lookup → daemon iliyo hatarini → kutoroka kwenye sandbox, angalia:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

Ruhusa hii iliyoidhinishwa na Apple huruhusu kiendelezi **kuendeshwa kama kiendeshi cha nafasi ya mtumiaji**; si ruhusa ya jumla ya kufikia kernel au maunzi.<sup>[[17]](#references)</sup>

Kagua ruhusa tofauti za usafirishaji za USB na PCI pamoja na kamusi zake za ulinganishaji wa vifaa kabla ya kuhitimisha kuwa kuna ufikiaji wa maunzi mahususi.<sup>[[18]](#references)[[19]](#references)</sup>

Unapokagua eneo la mashambulizi, tofautisha **kiendeshi** na **programu yake ya mteja**. `com.apple.developer.driverkit.userclient-access` huorodhesha viendeshi ambavyo mteja anaweza kuunganishwa navyo. Kiendeshi chenye `com.apple.developer.driverkit.allow-any-userclient-access` huruhusu programu yoyote kuunganishwa kama mteja wa mtumiaji. Kuweza kufikia pekee hakumaanishi kuwa udhaifu umetumiwa: kagua selectors zilizowekwa wazi na uthibitishaji wa idadi za thamani za scalar, ukubwa wa miundo na callbacks katika utekelezaji wa user-client wa kiendeshi. `IOConnectCallMethod` inaweza kufikia kiendeshi cha DriverKit cha nafasi ya mtumiaji, kwa hiyo kuwepo kwake hakuthibitishi kuwa mwito unalenga msimbo wa kernel.<sup>[[20]](#references)</sup>

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

Kwa maelezo ya kina kuhusu unyonyaji wa IOKit/DriverKit, angalia:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [XNU — `bsd/sys/codesign.h` (operesheni za `CS_OPS_*` na `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c` (kishughulikiaji cha `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer — Haki ya Kutumia Zana ya Utatuzi (`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer — Haki ya Kuzima Uthibitishaji wa Maktaba](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer — Haki ya Kuruhusu Vigezo vya Mazingira vya DYLD](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934: Kukwepa TCC](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — Cheza muziki na ukwepe TCC, yaani CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: "Kinachotokea kwenye Mac yako, hubaki kwenye iCloud ya Apple?!" - Wojciech Regula (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [Ndoto Mbaya ya Usasishaji wa OTA wa Apple: Kukwepa Uthibitishaji wa Sahihi na Kudhibiti Kernel](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer — Haki ya Kuruhusu Utekelezaji wa Msimbo Uliokusanywa na JIT (`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer — Haki ya Kuruhusu Kumbukumbu ya Utekelezaji Isiyosainiwa](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer — Haki ya Kuzima Ulinzi wa Kumbukumbu Inayotekelezeka](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple Developer — Haki za Uidhinishaji](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Kumbukumbu ya Apple Developer — Mwongozo wa Kuprogramu Huduma za Uidhinishaji](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)
- [15] [Apple Developer — TN3125: Ndani ya Usainishaji wa Msimbo: Wasifu wa Utoaji](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [16] [AFINE — Kuruhusu au Kutokuruhusu get-task-allow: Uchambuzi wa Usalama wa macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [17] [Apple Developer — Haki ya DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit)
- [18] [Apple Developer — Haki ya Usafirishaji wa USB ya DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.usb)
- [19] [Apple Developer — Haki ya Usafirishaji wa PCI ya DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.pci)
- [20] [Apple Developer — Kuwasiliana kati ya kiendelezi cha DriverKit na programu ya mteja](https://developer.apple.com/documentation/driverkit/communicating-between-a-driverkit-extension-and-a-client-app)
{{#include ../../../banners/hacktricks-training.md}}
