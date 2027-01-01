# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>Opasna prava i TCC dozvole u macOS-u

{{#include ../../../banners/hacktricks-training.md}}

Prava (entitlements) definišu mogućnosti i bezbednosne izuzetke koje operativni sistem dodeljuje potpisanom kodu. Stavke u nastavku izdvajaju ona prava koja su naročito korisna tokom ofanzivne analize.<sup>[[13]](#references)</sup>

> [!WARNING]
> **`com.apple.*` nije prostor imena rezervisan samo za Apple.** U macOS-u se javna prava App Sandbox-a i Hardened Runtime-a, uključujući `com.apple.security.get-task-allow`, mogu zatražiti bez profila za provisioning. Ograničena prava moraju biti odobrena listom dozvoljenih prava u profilu. Potpisivanje za preduzeća samo po sebi ne odobrava proizvoljna ograničena prava. Razlikujte prava navedena u potpisu od onih odobrenih provisioning profilom.<sup>[[15]](#references)</sup>

Za pregled profila pogledajte [AMFI provisioning profile](macos-amfi-applemobilefileintegrity.md#provisioning-profiles).

## <span class="translation-source-anchor" id="high"></span>Висока

### `com.apple.rootless.install.heritable`

Pravo **`com.apple.rootless.install.heritable`** omogućava procesu da **zaobiđe SIP**. Više informacija potražite [ovde](macos-sip.md#com.apple.rootless.install.heritable).

### **`com.apple.rootless.install`**

Pravo **`com.apple.rootless.install`** omogućava procesu da **zaobiđe SIP**. Više informacija potražite [ovde](macos-sip.md#com.apple.rootless.install).

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (ranije nazvano `task_for_pid-allow`)**

Ovo pravo omogućava procesu da dobije **priključak za zadatak bilo kog** procesa osim kernela. Više informacija potražite [**ovde**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.get-task-allow`

Ovo je **odobrenje za otklanjanje grešaka na strani ciljnog procesa**. Ovlašćenom alatkom za otklanjanje grešaka omogućava da dobije priključak za zadatak procesa, čak i kada bi Hardened Runtime inače blokirao povezivanje. Uspešno povezivanje omogućava pristup memoriji i ubacivanje koda u bezbednosnom kontekstu ciljnog procesa. Ovlašćenja pozivaoca i ograničenja sandbox-a i dalje su važna; ovo pravo ne daje bezuslovnu dozvolu za pristup svakom procesu.<sup>[[16]](#references)</sup>

Pogledajte [pronalaženje procesa za otklanjanje grešaka i ubacivanje preko priključka zadatka](macos-code-signing-weaknesses-and-sandbox-escapes.md#debuggable-processes-get-task-allow) i [Mach IPC](../macos-proces-abuse/macos-ipc-inter-process-communication/).

### `com.apple.security.cs.debugger`

Ovo je **pravo na strani alatke za otklanjanje grešaka**, a ne dozvola za otklanjanje grešaka u svakom procesu. Omogućava poziv `task_for_pid()` za odgovarajuće ciljeve, kao što su nepotpisani kod i aplikacije trećih strana sa pravom `get-task-allow`. Apple navodi da se za alatke za otklanjanje grešaka koje nisu pokrenute kao root prikazuje zahtev za ovlašćenje Developer Tools-a, kao i da sesija ovlašćenja traje 10 sati.<sup>[[3]](#references)</sup>

Istraživanja takođe pokazuju povezivanje sa nezaštićenim ciljevima i povezivanje bez prikaza zahteva sa ciljevima koji imaju `get-task-allow`, u testiranoj konfiguraciji. **Odsustvo prava `get-task-allow` ne znači da je cilj zaštićen SIP-om**: pri dijagnostikovanju neuspeha razlučite Hardened Runtime, SIP i ovlašćenje alatke za otklanjanje grešaka.<sup>[[16]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

Ovo pravo omogućava aplikaciji da **učitava okvire, dodatke ili biblioteke bez zahteva da ih potpiše Apple ili da budu potpisani istim Team ID-jem** kao glavni izvršni fajl, pa bi napadač mogao da zloupotrebi učitavanje proizvoljne biblioteke za ubacivanje koda. Više informacija potražite [**ovde**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation).<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

Ovo pravo je veoma slično pravu **`com.apple.security.cs.disable-library-validation`** , ali umesto da **direktno** **isključuje** proveru biblioteka, ono omogućava procesu da **u toku izvršavanja pozove sistemski poziv `csops` i isključi je** .

Naziv prava je tvrdo kodiran u XNU-u, pored operacije `csops` koja ga koristi:<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

Обрађивач језгра за `CS_OPS_CLEAR_LV` (`bsd/kern/kern_proc.c`) тачно показује колико је ова примитивна операција ограничена:<sup>[[2]](#references)</sup>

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

Дакле, ова операција:

- Ради **само на macOS-у** (`ENOTSUP` на свим осталим платформама).
- Ради само над **самим процесом** (`forself == 1`) — њоме не можете уклонити проверу библиотека из другог процеса.
- Захтева да процес заиста **поседује ентитлмент** и одбија захтев ако је процес означен са `CS_INSTALLER` или ради под путањом основног директоријума подсистема.
- Уклања **`CS_REQUIRE_LV | CS_FORCED_LV`** из заставица за потписивање кода процеса.

Коментар у XNU-у објашњава предвиђену употребу, али и зашто је занимљива нападачу:

> Ова опција се користи за уклањање провере библиотека из процеса који је у току. Користи се у архитектурама заснованим на додацима, када програм мора да учита непоуздане библиотеке. [...] Када процес учита непоуздану библиотеку, убудуће се више не може делотворно ослањати на проверу библиотека.

Другим речима, **сваки бинарни фајл који има овај ентитлмент мета је за убацивање dylib библиотеке**: покрените код у њему (или га убедите да учита ваш додатак) након што уклони `CS_REQUIRE_LV` и добићете сва овлашћења која има процес домаћин.

### `com.apple.security.cs.allow-dyld-environment-variables`

Овај изузетак у Hardened Runtime-у омогућава `dyld`-у да чита променљиве окружења `DYLD_*`. Он **не искључује проверу библиотека**: за убацивање библиотеке без очекиваног идентитета потписивања такође је потребно искључити проверу библиотека. Разматрајте га заједно са `com.apple.security.cs.disable-library-validation`, а не као самосталну примитивну операцију за убацивање произвољних библиотека.<sup>[[5]](#references)</sup>

Погледајте [поступак убацивања помоћу комбинованих ентитлмента](macos-code-signing-weaknesses-and-sandbox-escapes.md#no-library-validation--dyld-environment) и [ограничења за DYLD убацивање](../macos-proces-abuse/macos-library-injection/#dyld_insert_libraries).

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` или `com.apple.rootless.storage`.`TCC`

[**Према овом блогу**](https://objective-see.org/blog/blog_0x4C.html) **и** [**овом блогу**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), ови ентитлменти омогућавају процесу да **измени** базу података **TCC-а** .<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>Права за ауторизацију **`system.install.apple-software`** и **`system.install.apple-software.standard-user`**

Ова права Authorization Services управљају инсталацијом софтвера који обезбеђује Apple. Процес овлашћен да их добије може да заобиђе уобичајени ток ауторизације, што може бити корисно за **ескалацију привилегија**.<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

Ентитлмент потребан да би се од **језгра затражило учитавање екстензије језгра**.

### **`com.apple.private.icloud-account-access`**

Ентитлмент **`com.apple.private.icloud-account-access`** омогућава комуникацију са XPC сервисом **`com.apple.iCloudHelper`** , који ће **обезбедити iCloud токене**.

Овај ентитлмент су имали **iMovie** и **Garageband** .

За више **информација** о експлоиту за **добијање iCloud токена** помоћу тог ентитлмента погледајте предавање: [**#OBTS v5.0: „What Happens on your Mac, Stays on Apple's iCloud?!“ - Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

TODO: Не знам шта ово омогућава

### `com.apple.private.apfs.revert-to-snapshot`

TODO: [**У овом извештају**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) се помиње да би се овај ентитлмент могао користити за ажурирање садржаја заштићеног помоћу SSV-а након поновног покретања. Ако знате како, пошаљите PR!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

TODO: [**Isti izveštaj**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) navodi da bi kreiranje zapečaćenog snimka moglo da se koristi za ažuriranje sadržaja zaštićenog SSV-om nakon ponovnog pokretanja. Ako znate kako, pošaljite PR!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

Ova lista ovlašćenja **grupa keychain-a** kojima aplikacija ima pristup:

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

Omogućava dozvole za **potpun pristup disku** , jedne od najviših dozvola koje TCC može da dodeli.

### **`kTCCServiceAppleEvents`**

Omogućava aplikaciji da šalje događaje drugim aplikacijama koje se često koriste za **automatizaciju zadataka**. Kontrolisanjem drugih aplikacija, može da zloupotrebi dozvole dodeljene tim aplikacijama.

Na primer, može da ih navede da zatraže korisničku lozinku:

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

Ili da ih navede da izvrše **proizvoljne radnje**.

### **`kTCCServiceEndpointSecurityClient`**

Između ostalog, omogućava **upisivanje u TCC bazu podataka korisnika**.

### **`kTCCServiceSystemPolicySysAdminFiles`**

Omogućava **promenu** atributa **`NFSHomeDirectory`** korisnika, čime se menja putanja njegove matične fascikle i time omogućava **zaobilaženje TCC-a**.

### **`kTCCServiceSystemPolicyAppBundles`**

Omogućava menjanje datoteka unutar paketa aplikacije (unutar app.app), što je **podrazumevano zabranjeno**.

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

Možete proveriti ko ima ovaj pristup u _Podešavanjima sistema_ > _Privatnost i bezbednost_ > _Upravljanje aplikacijama._

### `kTCCServiceAccessibility`

Proces će moći da **zloupotrebi funkcije pristupačnosti macOS-a**, što znači da će, na primer, moći da pritiska tastere. Dakle, mogao bi da zatraži pristup za kontrolisanje aplikacije kao što je Finder i da odobri dijalog koristeći ovu dozvolu.

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Ovlašćenja povezana sa Trustcache/CDhash-om

Neka ovlašćenja mogu da se iskoriste za zaobilaženje zaštita Trustcache/CDhash, koje sprečavaju izvršavanje starijih verzija Apple binarnih datoteka.

## <span class="translation-source-anchor" id="medium"></span>Средња

### `com.apple.security.cs.allow-jit`

Ovo ovlašćenje omogućava procesu da **kreira memoriju koja može i da se upisuje i da se izvršava** prosleđivanjem oznake `MAP_JIT` sistemskoj funkciji `mmap()`. Za više informacija pogledajte [**ovo**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit).<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

Ovo ovlašćenje omogućava da se **zameni ili zakrpi C kod**, koristi odavno zastareli **`NSCreateObjectFileImageFromMemory`** (koji je u osnovi nesiguran) ili koristi okvir **DVDPlayback** . Za više informacija pogledajte [**ovo**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory).<sup>[[11]](#references)</sup>

> [!CAUTION]
> Uključivanje ovog ovlašćenja izlaže vašu aplikaciju uobičajenim ranjivostima jezika za programiranje koji ne obezbeđuju bezbednost memorije. Pažljivo razmotrite da li je aplikaciji potreban ovaj izuzetak.

### `com.apple.security.cs.disable-executable-page-protection`

Ovo ovlašćenje isključuje zaštite potpisivanja koda za izvršnu memoriju, omogućavajući izmene izvršnih datoteka aplikacije na disku **bez uobičajenog prinudnog prekidanja rada**. Obuhvata i `allow-unsigned-executable-memory`, ali **ne isključuje validaciju biblioteka**. Izmenu izvršnog koda i učitavanje spoljne dylib biblioteke posmatrajte kao zasebne provere.<sup>[[12]](#references)</sup>

> [!CAUTION]
> Ovlašćenje za onemogućavanje zaštite izvršne memorije predstavlja izuzetno široko ovlašćenje koje uklanja osnovnu bezbednosnu zaštitu aplikacije i omogućava napadaču da neprimećeno prepiše njen izvršni kod. Ako je moguće, dajte prednost užim ovlašćenjima.

### `com.apple.security.cs.allow-relative-library-loads`

TODO

### `com.apple.private.nullfs_allow`

Ово овлашћење омогућава монтирање система датотека nullfs (подразумевано забрањено). Алатка: [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master).

### `kTCCServiceAll`

Према овој блог-објави, ова TCC дозвола се обично налази у облику:

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

Омогућава процесу да **затражи све TCC дозволе**.

### **`kTCCServicePostEvent`**

Омогућава **убацивање синтетичких догађаја тастатуре и миша** на нивоу целог система путем `CGEventPost()`. Процес са овом дозволом може да симулира притиске тастера, кликове мишем и померање точкића у било којој апликацији — чиме практично омогућава **даљинско управљање** радном површином.

Ово је нарочито опасно у комбинацији са `kTCCServiceAccessibility` или `kTCCServiceListenEvent`, јер омогућава и читање И убацивање улазних података.

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

Омогућава **пресретање свих догађаја тастатуре и миша** на нивоу целог система (надгледање уноса / бележење притисака тастера). Процес може да региструје `CGEventTap` и забележи сваки притисак тастера у било којој апликацији, укључујући лозинке, бројеве кредитних картица и приватне поруке.

Детаљне технике експлоатације потражите овде:

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

Омогућава **читање бафера екрана** — прављење снимака екрана и снимање видео-снимка екрана било које апликације, укључујући безбедна текстуална поља. У комбинацији са OCR-ом, ово може аутоматски да издвоји лозинке и осетљиве податке са екрана.

> [!WARNING]
> Од macOS Sonoma, снимање екрана приказује трајни индикатор у траци менија. У старијим верзијама, снимање екрана може бити потпуно неприметно.

### **`kTCCServiceCamera`**

Омогућава **снимање фотографија и видео-записа** уграђеном камером или повезаним USB камерама. Убацивање кода у бинарну датотеку која има овлашћење за приступ камери омогућава неприметно визуелно надгледање.

### **`kTCCServiceMicrophone`**

Омогућава **снимање звука** са свих улазних уређаја. Позадински демони са приступом микрофону омогућавају трајно надгледање амбијенталног звука без видљивог прозора апликације.

### **`kTCCServiceLocation`**

Омогућава утврђивање **физичке локације** уређаја помоћу триангулације Wi-Fi сигнала или Bluetooth светионика. Стално надгледање открива кућну и пословну адресу, обрасце путовања и дневне рутине.

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

Приступ **контактима** (имена, адресе е-поште, телефони — корисно за циљани фишинг), **календару** (распореди састанака, спискови учесника) и **фотографијама** (личне фотографије, снимци екрана који могу садржати акредитиве, метаподаци о локацији).

Комплетне технике експлоатације за крађу акредитива путем TCC дозвола потражите овде:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>Овлашћења за sandbox и потписивање кода

### `com.apple.security.temporary-exception.mach-lookup.global-name`

**Привремени изузеци sandbox-а** слабе App Sandbox тако што омогућавају комуникацију са системским Mach/XPC сервисима које sandbox обично блокира. Ово је **главни примитив за излазак из sandbox-а** — компромитована апликација у sandbox-у може да користи изузетке mach-lookup да би дошла до привилегованих демона и искористила њихове XPC интерфејсе.

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

Детаљан ланац експлоатације: апликација у sandbox-у → изузетак mach-lookup → рањиви демон → излазак из sandbox-а, потражите овде:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

Ово овлашћење које је одобрио Apple дозвољава проширењу да **ради као управљачки програм у корисничком простору**; не даје општи приступ језгру или хардверу.<sup>[[17]](#references)</sup>

Пре него што закључите да постоји приступ одређеном хардверу, проверите засебна овлашћења за USB и PCI транспорт и њихове речнике за подударање уређаја.<sup>[[18]](#references)[[19]](#references)</sup>

При прегледу површине напада разликујте **управљачки програм** од његове **клијентске апликације**. `com.apple.developer.driverkit.userclient-access` наводи управљачке програме са којима клијент може да се повеже. Управљачки програм са овлашћењем `com.apple.developer.driverkit.allow-any-userclient-access` дозвољава било којој апликацији да се повеже као кориснички клијент. Сама могућност приступа не значи и експлоатацију: проверите изложене селекторе и валидацију броја скаларних вредности, величина структура и повратних позива у имплементацији корисничког клијента управљачког програма. `IOConnectCallMethod` може да досегне управљачки програм DriverKit-а у корисничком простору, па само његово присуство не доказује да позив циља код језгра.<sup>[[20]](#references)</sup>

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

Za detaljnu analizu eksploatacije IOKit/DriverKit-a pogledajte:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [XNU — `bsd/sys/codesign.h` (operacije `CS_OPS_*` i `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c` (obrađivač za `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer — pravo za alatku za otklanjanje grešaka (`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer — pravo za onemogućavanje validacije biblioteka](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer — pravo za dozvolu promenljivih okruženja DYLD](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934: zaobilaženje TCC-a](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — Pustite muziku i zaobiđite TCC, odnosno CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: „Šta se desi na vašem Mac-u, ostaje u Apple-ovom iCloud-u?!“ – Wojciech Regula (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [Noćna mora Apple-ovog OTA ažuriranja: zaobilaženje provere potpisa i preuzimanje kontrole nad jezgrom](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer — pravo za dozvolu izvršavanja JIT-kompiliranog koda (`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer — pravo za dozvolu nepotpisane izvršne memorije](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer — pravo za onemogućavanje zaštite izvršne memorije](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple Developer — prava](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Arhiva Apple Developer — Vodič za programiranje servisa za autorizaciju](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)
- [15] [Apple Developer — TN3125: Unutar potpisivanja koda: profili za obezbeđivanje](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [16] [AFINE — Dozvoliti ili ne dozvoliti get-task-allow: analiza bezbednosti macOS-a](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [17] [Apple Developer — pravo za DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit)
- [18] [Apple Developer — pravo za USB transport DriverKit-a](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.usb)
- [19] [Apple Developer — pravo za PCI transport DriverKit-a](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.pci)
- [20] [Apple Developer — Komunikacija između DriverKit ekstenzije i klijentske aplikacije](https://developer.apple.com/documentation/driverkit/communicating-between-a-driverkit-extension-and-a-client-app)
{{#include ../../../banners/hacktricks-training.md}}
