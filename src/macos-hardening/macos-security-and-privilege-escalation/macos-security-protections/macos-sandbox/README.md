# <span class="translation-source-anchor" id="macos-sandbox"></span>macOS песак

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

macOS песак (првобитно назван Seatbelt) **ограничава апликације** које се извршавају унутар песка на **дозвољене радње наведене у профилу песка** са којим се апликација покреће. То помаже да се осигура да **апликација приступа само очекиваним ресурсима**.

Свака апликација са **овлашћењем** **`com.apple.security.app-sandbox`** извршаваће се унутар песка. **Apple бинарне датотеке** се обично извршавају унутар песка, а све апликације из **App Store-а имају то овлашћење**. Зато ће се неколико апликација извршавати унутар песка.<sup>[[4]](#references)</sup>

Да би контролисао шта процес може, а шта не може да ради, **песак има закачке** у готово свакој операцији коју процес може да покуша (укључујући већину системских позива), користећи **MACF**. Међутим, **у зависности** од **овлашћења** апликације, песак може бити попустљивији према процесу.

Неки важни делови песка су:

- **Екстензија језгра** `/System/Library/Extensions/Sandbox.kext`
- **Приватни оквир** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- **Демон** који ради у корисничком простору `/usr/libexec/sandboxd`
- **Контејнери** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>Контејнери

Свака апликација у песку имаће сопствени контејнер у `~/Library/Containers/{CFBundleIdentifier}` :

```bash
ls -l ~/Library/Containers
total 0
drwx------@ 4 username  staff  128 May 23 20:20 com.apple.AMPArtworkAgent
drwx------@ 4 username  staff  128 May 23 20:13 com.apple.AMPDeviceDiscoveryAgent
drwx------@ 4 username  staff  128 Mar 24 18:03 com.apple.AVConference.Diagnostic
drwx------@ 4 username  staff  128 Mar 25 14:14 com.apple.Accessibility-Settings.extension
drwx------@ 4 username  staff  128 Mar 25 14:10 com.apple.ActionKit.BundledIntentHandler
[...]
```

Унутар фасцикле сваког bundle ID-а можете пронаћи **plist** и **директоријум Data** апликације, чија структура опонаша почетну фасциклу:

```bash
cd /Users/username/Library/Containers/com.apple.Safari
ls -la
total 104
drwx------@   4 username  staff    128 Mar 24 18:08 .
drwx------  348 username  staff  11136 May 23 20:57 ..
-rw-r--r--    1 username  staff  50214 Mar 24 18:08 .com.apple.containermanagerd.metadata.plist
drwx------   13 username  staff    416 Mar 24 18:05 Data

ls -l Data
total 0
drwxr-xr-x@  8 username  staff   256 Mar 24 18:08 CloudKit
lrwxr-xr-x   1 username  staff    19 Mar 24 18:02 Desktop -> ../../../../Desktop
drwx------   2 username  staff    64 Mar 24 18:02 Documents
lrwxr-xr-x   1 username  staff    21 Mar 24 18:02 Downloads -> ../../../../Downloads
drwx------  35 username  staff  1120 Mar 24 18:08 Library
lrwxr-xr-x   1 username  staff    18 Mar 24 18:02 Movies -> ../../../../Movies
lrwxr-xr-x   1 username  staff    17 Mar 24 18:02 Music -> ../../../../Music
lrwxr-xr-x   1 username  staff    20 Mar 24 18:02 Pictures -> ../../../../Pictures
drwx------   2 username  staff    64 Mar 24 18:02 SystemData
drwx------   2 username  staff    64 Mar 24 18:02 tmp
```

> [!CAUTION]
> Имајте на уму да, иако су симболичке везе ту да би се „изашло“ из песка и приступило другим фасциклама, апликација и даље мора да **има дозволе** за приступ њима. Те дозволе су унутар датотеке **`.plist`** , у одељку `RedirectablePaths`.

**`SandboxProfileData`** су компајлирани профил песка, CFData кодиран у B64.

```bash
# Get container config
## You need FDA to access the file, not even just root can read it
plutil -convert xml1 .com.apple.containermanagerd.metadata.plist -o -

# Binary sandbox profile
<key>SandboxProfileData</key>
<data>
AAAhAboBAAAAAAgAAABZAO4B5AHjBMkEQAUPBSsGPwsgASABHgEgASABHwEf...

# In this file you can find the entitlements:
<key>Entitlements</key>
	<dict>
		<key>com.apple.MobileAsset.PhishingImageClassifier2</key>
		<true/>
		<key>com.apple.accounts.appleaccount.fullaccess</key>
		<true/>
		<key>com.apple.appattest.spi</key>
		<true/>
		<key>keychain-access-groups</key>
		<array>
			<string>6N38VWS5BX.ru.keepcoder.Telegram</string>
			<string>6N38VWS5BX.ru.keepcoder.TelegramShare</string>
		</array>
[...]

# Some parameters
<key>Parameters</key>
	<dict>
		<key>_HOME</key>
		<string>/Users/username</string>
		<key>_UID</key>
		<string>501</string>
		<key>_USER</key>
		<string>username</string>
[...]

# The paths it can access
<key>RedirectablePaths</key>
	<array>
		<string>/Users/username/Downloads</string>
		<string>/Users/username/Documents</string>
		<string>/Users/username/Library/Calendars</string>
		<string>/Users/username/Desktop</string>
<key>RedirectedPaths</key>
	<array/>
[...]
```

> [!WARNING]
> Све што апликација у песку креира или измени добија **атрибут карантина**. То може спречити излазак из песка тако што ће покренути Gatekeeper ако апликација у песку покуша да изврши нешто помоћу **`open`**.

## <span class="translation-source-anchor" id="sandbox-profiles"></span>Профили песка

Профили песка су конфигурационе датотеке које наводе шта ће у том **песку** бити **дозвољено/забрањено** . Користи се **језик профила песка (SBPL)**, који је заснован на програмском језику [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>).

Овде можете видети пример:

```scheme
(version 1) ; First you get the version

(deny default) ; Then you should indicate the default action when no rule applies

(allow network*) ; You can use wildcards and allow everything

(allow file-read* ; You can specify where to apply the rule
    (subpath "/Users/username/")
    (literal "/tmp/afile")
    (regex #"^/private/etc/.*")
)

(allow mach-lookup
    (global-name "com.apple.analyticsd")
)
```

> [!TIP]
> Погледајте ово [**истраживање**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/) **да бисте сазнали више о радњама које могу бити дозвољене или одбијене.**<sup>[[5]](#references)</sup>
>
> Имајте на уму да се у компајлираној верзији профила називи операција замењују њиховим ставкама у низу који познају dylib и kext, што компајлирану верзију чини краћом и тежом за читање.

Важне **системске услуге** такође раде у сопственом прилагођеном **песку** , као што је услуга `mdnsresponder`. Ове прилагођене **профиле песка** можете пронаћи у:

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- Ostali profili sandboxa mogu se proveriti u [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles).
- U iOS-u se profil platforme nalazi unutar sandboxa `.kext`, u `_platform_profile_data`, unutar binarne datoteke.

Aplikacije iz prodavnice **App Store** koriste **profil** **`/System/Library/Sandbox/Profiles/application.sb`**. U ovom profilu možete proveriti kako ovlašćenja kao što je **`com.apple.security.network.server`** omogućavaju procesu da koristi mrežu.

Zatim, neke **Apple daemon usluge** koriste različite profile koji se nalaze u `/System/Library/Sandbox/Profiles/*.sb` ili `/usr/share/sandbox/*.sb`. Ovi sandboxovi se primenjuju u glavnoj funkciji koja poziva API `sandbox_init_XXX`.<sup>[[3]](#references)</sup>

**SIP** je profil sandboxa pod nazivom platform_profile u `/System/Library/Sandbox/rootless.conf`.

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>Primeri profila sandboxa

Da biste pokrenuli aplikaciju sa **određenim profilom sandboxa** , možete koristiti:

```bash
sandbox-exec -f example.sb /Path/To/The/Application
sandbox-exec -n no-internet ping 8.8.8.8
```

{{#tabs}}
{{#tab name="touch"}}

```scheme:touch.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
```

```bash
# This will fail because default is denied, so it cannot execute touch
sandbox-exec -f touch.sb touch /tmp/hacktricks.txt
# Check logs
log show --style syslog --predicate 'eventMessage contains[c] "sandbox"' --last 30s
[...]
2023-05-26 13:42:44.136082+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) process-exec* /usr/bin/touch
2023-05-26 13:42:44.136100+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /usr/bin/touch
2023-05-26 13:42:44.136321+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
2023-05-26 13:42:52.701382+0200  localhost kernel[0]: (Sandbox) 5 duplicate reports for Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
[...]
```

```scheme:touch2.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
; This will also fail because:
; 2023-05-26 13:44:59.840002+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/bin/touch
; 2023-05-26 13:44:59.840016+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin/touch
; 2023-05-26 13:44:59.840028+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin
; 2023-05-26 13:44:59.840034+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/lib/dyld
; 2023-05-26 13:44:59.840050+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) sysctl-read kern.bootargs
; 2023-05-26 13:44:59.840061+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /
```

```scheme:touch3.sb
(version 1)
(deny default)
(allow file* (literal "/private/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
(allow file-read-data (literal "/"))
; This one will work
```

{{#endtab}}
{{#endtabs}}

> [!TIP]
> Imajte na umu da **softver** **koji je napravio Apple** i radi na **Windows-u** **nema dodatne bezbednosne mere**, kao što je sandboxing aplikacija.

Primeri zaobilaženja:

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) (mogu da upisuju datoteke izvan sandboxa čije ime počinje sa `~$`).<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>Praćenje sandboxa

#### <span class="translation-source-anchor" id="via-profile"></span>Putem profila

Moguće je pratiti sve provere koje sandbox obavlja svaki put kada se proverava neka radnja. Da biste to uradili, samo napravite sledeći profil:

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

Zatim samo pokrenite nešto koristeći taj profil:

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

U `/tmp/trace.out` moći ćete da vidite svaku proveru sandboxa koja je izvršena pri svakom pozivu (dakle, mnogo duplikata).

Praćenje sandboxa moguće je i pomoću parametra **`-t`** : `sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>Putem API-ja

Funkcija `sandbox_set_trace_path`, koju izvozi `libsystem_sandbox.dylib`, omogućava navođenje naziva datoteke praćenja u koju će se upisivati provere sandboxa.\
Moguće je uraditi i nešto slično pozivanjem funkcije `sandbox_vtrace_enable()`, a zatim dobiti zapisnike grešaka iz bafera pozivom funkcije `sandbox_vtrace_report()`.

### <span class="translation-source-anchor" id="sandbox-inspection"></span>Pregled sandboxa

`libsandbox.dylib` izvozi funkciju pod nazivom sandbox_inspect_pid koja daje spisak stanja sandboxa procesa (uključujući proširenja). Međutim, ovu funkciju mogu da koriste samo binarne datoteke platforme.

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>Profili sandboxa za macOS i iOS

macOS čuva sistemske profile sandboxa na dve lokacije: **/usr/share/sandbox/** i **/System/Library/Sandbox/Profiles**.

Ako aplikacija nezavisnog proizvođača poseduje ovlašćenje _**com.apple.security.app-sandbox**_ , sistem primenjuje profil **/System/Library/Sandbox/Profiles/application.sb** na taj proces.

У iOS-у се подразумевани профил назива **container** , а немамо текстуални приказ у формату SBPL. У меморији је ово sandbox окружење представљено као бинарно стабло дозвола/забрана за сваку дозволу sandbox-а.

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>Прилагођени SBPL у апликацијама из App Store-а

Компаније би могле да учине да њихове апликације раде **са прилагођеним профилима sandbox-а** (уместо са подразумеваним профилом). За то морају да користе entitlement **`com.apple.security.temporary-exception.sbpl`** , који Apple мора да одобри.

Дефиницију овог entitlement-а можете проверити у датотеци **`/System/Library/Sandbox/Profiles/application.sb:`**

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

Ово ће **проценити стринг наведен после овог entitlement-а** као профил sandbox-а.

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>Компајлирање и декомпајлирање профила Sandbox-а

Алат **`sandbox-exec`** користи функције `sandbox_compile_*` из библиотеке `libsandbox.dylib`. Главне извезене функције су: `sandbox_compile_file` (очекује путању до датотеке, параметар `-f`), `sandbox_compile_string` (очекује стринг, параметар `-p`), `sandbox_compile_name` (очекује назив container-а, параметар `-n`), `sandbox_compile_entitlements` (очекује plist са entitlements-има).

Ова реверзно инжењерисана и [**верзија алата sandbox-exec отвореног кода**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c) омогућава да **`sandbox-exec`** упише компајлирани профил sandbox-а у датотеку.

Поред тога, да би ограничио процес унутар container-а, може да позове `sandbox_spawnattrs_set[container/profilename]` и проследи container или постојећи профил.

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>Отклањање грешака и заобилажење Sandbox-а

За разлику од iOS-а, где kernel од почетка ставља процесе у sandbox, на macOS-у **сами процеси морају да се определе за коришћење sandbox-а**. То значи да процес на macOS-у није ограничен sandbox-ом док сам активно не одлучи да у њега уђе, мада су апликације из App Store-а увек у sandbox-у.

Процеси се аутоматски стављају у Sandbox из корисничког простора при покретању ако имају entitlement: `com.apple.security.app-sandbox`. Детаљно објашњење овог поступка потражите овде:


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**Sandbox проширења**

Проширења омогућавају да се објекту доделе додатне привилегије, а додељују се позивањем једне од функција:

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

Проширења се чувају у другом MACF слоту ознаке, доступном из акредитива процеса. Следећи алат **`sbtool`** може да приступи овим информацијама.

Имајте у виду да проширења обично додељују процеси којима је то дозвољено. На пример, `tccd` ће доделити токен проширења `com.apple.tcc.kTCCServicePhotos` када процес затражи приступ фотографијама и добије дозволу у XPC поруци. Затим процес мора да преузме токен проширења како би му се он додао.\
Имајте у виду да су токени проширења дугачки хексадецимални бројеви који кодирају додељене дозволе. Међутим, у њима није унапред кодирана дозвољена вредност PID-а, што значи да токен може да **преузме више процеса**.

Имајте у виду да су проширења уско повезана и са entitlements-има, па одређени entitlements могу аутоматски да доделе одређена проширења.

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**Провера привилегија PID-а**

[**Према овом извору**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s), функције **`sandbox_check`** (то је `__mac_syscall`) могу да провере **да ли sandbox дозвољава неку операцију** за одређени PID, audit токен или јединствени ID.<sup>[[8]](#references)</sup>

[**alat sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c) (možete ga pronaći [ovde kompajliranog](https://newosxbook.com/articles/hitsb.html)) može da proveri da li PID može da izvrši određene radnje:

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[obustaviti]nastaviti

Sandbox je moguće i obustaviti i ponovo aktivirati pomoću funkcija `sandbox_suspend` i `sandbox_unsuspend` iz `libsystem_sandbox.dylib`.

Imajte na umu da se pri pozivanju funkcije za obustavljanje proveravaju određena ovlašćenja kako bi se pozivaocu dozvolilo da je pozove, na primer:

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

Ovaj sistemski poziv (#381) očekuje da prvi argument bude string koji označava modul koji treba pokrenuti, a zatim kod u drugom argumentu koji označava funkciju koju treba izvršiti. Treći argument zavisi od izvršene funkcije.<sup>[[2]](#references)</sup>

Poziv funkcije `___sandbox_ms` obavija `mac_syscall`, navodeći u prvom argumentu `"Sandbox"`, baš kao što je `___sandbox_msp` omotač za `mac_set_proc` (#387). Neki od podržanih kodova za `___sandbox_ms` navedeni su u ovoj tabeli:

- **set_profile (#0)**: Primeni kompajlirani ili imenovani profil na proces.
- **platform_policy (#1)**: Sprovodi provere smernica specifičnih za platformu (razlikuju se između macOS-a i iOS-a).
- **check_sandbox (#2)**: Ručno proverava određenu operaciju sandboxa.
- **note (#3)**: Dodaje napomenu u sandbox.
- **container (#4)**: Dodaje napomenu sandboxu, obično u svrhu otklanjanja grešaka ili identifikacije.
- **extension_issue (#5)**: Generiše novo proširenje za proces.
- **extension_consume (#6)**: Koristi dato proširenje.
- **extension_release (#7)**: Oslobađa memoriju povezanu sa iskorišćenim proširenjem.
- **extension_update_file (#8)**: Menja parametre postojećeg proširenja datoteke unutar sandboxa.
- **extension_twiddle (#9)**: Podešava ili menja postojeće proširenje datoteke (npr. TextEdit, rtf, rtfd).
- **suspend (#10)**: Privremeno obustavlja sve provere sandboxa (zahteva odgovarajuća ovlašćenja).
- **unsuspend (#11)**: Ponovo aktivira sve prethodno obustavljene provere sandboxa.
- **passthrough_access (#12)**: Omogućava direktan prolazni pristup resursu, zaobilazeći provere sandboxa.
- **set_container_path (#13)**: (samo iOS) Postavlja putanju kontejnera za grupu aplikacija ili ID potpisivanja.
- **container_map (#14)**: (samo iOS) Preuzima putanju kontejnera od `containermanagerd`.
- **sandbox_user_state_item_buffer_send (#15)**: (iOS 10+) Postavlja metapodatke korisničkog režima u sandboxu.
- **inspect (#16)**: Pruža informacije za otklanjanje grešaka o procesu u sandboxu.
- **dump (#18)**: (macOS 11) Ispisuje trenutni profil sandboxa radi analize.
- **vtrace (#19)**: Праћење операција sandbox-а ради надгледања или отклањања грешака.
- **builtin_profile_deactivate (#20)**: (macOS < 11) Деактивирање профила по имену (нпр. `pe_i_can_has_debugger`).
- **check_bulk (#21)**: Извршавање више операција `sandbox_check` у једном позиву.
- **reference_retain_by_audit_token (#28)**: Креирање референце за токен ревизије ради коришћења у sandbox проверама.
- **reference_release (#29)**: Ослобађање претходно задржане референце на токен ревизије.
- **rootless_allows_task_for_pid (#30)**: Провера да ли је `task_for_pid` дозвољен (слично `csr` проверама).
- **rootless_whitelist_push (#31)**: (macOS) Примена датотеке манифеста за System Integrity Protection (SIP).
- **rootless_whitelist_check (preflight) (#32)**: Провера датотеке SIP манифеста пре извршавања.
- **rootless_protected_volume (#33)**: (macOS) Примена SIP заштите на диск или партицију.
- **rootless_mkdir_protected (#34)**: Примена SIP/DataVault заштите на процес креирања директоријума.

## Sandbox.kext

Имајте на уму да у iOS-у екстензија језгра садржи **све профиле чврсто уграђене у код** у сегменту `__TEXT.__const`, како би се спречила њихова измена. Следе неке занимљиве функције екстензије језгра:

- **`hook_policy_init`**: Пресреће `mpo_policy_init` и позива се након `mac_policy_register`. Обавља већину иницијализације sandbox-а. Такође иницијализује SIP.
- **`hook_policy_initbsd`**: Поставља sysctl интерфејс регистровањем ставки `security.mac.sandbox.sentinel`, `security.mac.sandbox.audio_active` и `security.mac.sandbox.debug_mode` (ако је систем покренут са `PE_i_can_has_debugger`).
- **`hook_policy_syscall`**: Позива је `mac_syscall`, при чему је први аргумент „Sandbox“, а други је код који означава операцију. Пребацивање се користи за проналажење кода који треба да се покрене у складу са траженим кодом.

### <span class="translation-source-anchor" id="macf-hooks"></span>MACF куке

**`Sandbox.kext`** користи више од стотину кука преко MACF-а. Већина кука само проверава неке једноставне случајеве који дозвољавају извршавање радње ако она није дозвољена, позваће **`cred_sb_evalutate`** са **акредитивима** из MACF-а, бројем који одговара **операцији** коју треба извршити и **бафером** за излаз.<sup>[[1]](#references)</sup>

Добар пример за то је функција **`_mpo_file_check_mmap`** , која пресреће **`mmap`** и почиње да проверава да ли ће нова меморија моћи да се уписује (а ако неће, дозвољава извршавање), затим проверава да ли се она користи за дељену кеш меморију dyld-а и, ако је тако, дозвољава извршавање, а на крају позива **`sb_evaluate_internal`** (или један од његових омотача) ради додатних провера дозвола.

Штавише, од стотина кука које Sandbox користи, три су посебно занимљиве:

- `mpo_proc_check_for`: Примењује профил ако је то потребно и ако није већ био примењен.
- `mpo_vnode_check_exec`: Позива се када процес учита придружени бинарни фајл; затим се проверава профил, као и забрана SUID/SGID извршавања.
- `mpo_cred_label_update_execve`: Позива се када се додели ознака. Ово је најдужа функција, јер се позива када је бинарни фајл у потпуности учитан, али још није извршен. Обавља радње као што су креирање sandbox објекта, припајање sandbox структуре kauth акредитивима и уклањање приступа mach портовима...

Imajte na umu da je **`_cred_sb_evalutate`** omotač oko funkcije **`sb_evaluate_internal`** i da ova funkcija preuzima prosleđene akreditive, a zatim obavlja evaluaciju pomoću funkcije **`eval`** , koja obično procenjuje **profil platforme** , koji se podrazumevano primenjuje na sve procese, a zatim i **profil konkretnog procesa**. Imajte na umu da je profil platforme jedna od glavnih komponenti sistema **SIP** u macOS-u.

## Sandboxd

Sandbox ima i korisnički demon koji izlaže XPC Mach servis `com.apple.sandboxd` i vezuje specijalni port 14 (`HOST_SEATBELT_PORT`), koji proširenje jezgra koristi za komunikaciju s njim. Izlaže neke funkcije pomoću MIG-a.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [XNU — `security/mac_policy.h` (MACF kuke koje registruje Sandbox kext)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`__mac_syscall`, ulazna tačka iza `__sandbox_ms`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [stranica priručnika za `sandbox_init(3)`](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple Developer — песковник апликације](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Vodič za Apple Sandbox v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Izlazak iz Mac sandboxa](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Izlazak iz sandboxa u Office365 za MacOS](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG — Apple Sandbox: dublje u živo blato — Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
