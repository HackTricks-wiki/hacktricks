# <span class="translation-source-anchor" id="macos-sandbox"></span>macOS-sandkas

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Basiese inligting

macOS-sandkas (aanvanklik Seatbelt genoem) **beperk toepassings** wat binne die sandkas loop tot die **toegelate aksies wat in die Sandkas-profiel gespesifiseer is** waarmee die toepassing loop. Dit help verseker dat **die toepassing slegs toegang tot verwagte hulpbronne verkry**.

Enige toepassing met die **regte** **`com.apple.security.app-sandbox`** sal binne die sandkas uitgevoer word. **Apple-binêre lêers** word gewoonlik binne ’n sandkas uitgevoer, en alle toepassings van die **App Store het daardie reg**. Verskeie toepassings sal dus binne die sandkas uitgevoer word.<sup>[[4]](#references)</sup>

Om te beheer wat ’n proses kan of nie kan doen nie, het die **sandkas hake** in byna enige bewerking wat ’n proses kan probeer (insluitend die meeste stelseloproepe), deur **MACF** te gebruik. Die sandkas kan egter, af**hangend** van die **toestemmings** van die toepassing, meer toegeeflik teenoor die proses wees.

Enkele belangrike komponente van die sandkas is:

- Die **kernuitbreiding** `/System/Library/Extensions/Sandbox.kext`
- Die **private raamwerk** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- ’n **daemon** wat in gebruikersruimte loop `/usr/libexec/sandboxd`
- Die **houers** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>Houers

Elke toepassing wat in ’n sandkas loop, het sy eie houer in `~/Library/Containers/{CFBundleIdentifier}` :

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

In elke bundel-ID-lêergids kan jy die toepassing se **plist** en **Data-gids** vind, met ’n struktuur wat die Tuis-lêergids naboots:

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
> Let daarop dat die toepassing, selfs al is die simboliese skakels daar om uit die sandkas te “ontsnap” en toegang tot ander vouers te verkry, steeds **toestemming moet hê** om toegang daartoe te kry. Hierdie toestemmings is in die **`.plist`** onder `RedirectablePaths`.

Die **`SandboxProfileData`** is die saamgestelde sandkasprofiel-CFData wat na B64 omgeskakel is.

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
> Alles wat deur ’n toepassing in ’n sandkas geskep of gewysig word, kry die **kwarantynkenmerk**. Dit kan ’n ontsnapping uit die sandkas voorkom deur Gatekeeper te aktiveer as die toepassing in die sandkas iets met **`open`** probeer uitvoer.

## <span class="translation-source-anchor" id="sandbox-profiles"></span>Sandkasprofiele

Sandkasprofiele is konfigurasielêers wat aandui wat in daardie **sandkas** **toegelaat of verbied** sal word. Dit gebruik die **Sandbox Profile Language (SBPL)**, wat die [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>)-programmeertaal gebruik.

Hier is ’n voorbeeld:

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
> Kyk na hierdie [**navorsing**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/) **om meer aksies te sien wat toegelaat of geweier kan word.**<sup>[[5]](#references)</sup>
>
> Let daarop dat in die saamgestelde weergawe van ’n profiel die name van die bewerkings vervang word deur hul inskrywings in ’n skikking wat aan die dylib en die kext bekend is. Dit maak die saamgestelde weergawe korter en moeiliker om te lees.

Belangrike **stelseldienste** loop ook binne hul eie pasgemaakte **sandkas** , soos die `mdnsresponder`-diens. Jy kan hierdie pasgemaakte **sandkasprofiele** hier bekyk:

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- Ander sandboxprofiele kan nagegaan word in [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles).
- In iOS is die platformprofiel binne die sandbox-`.kext` in die `_platform_profile_data` binne die binêre lêer.

**App Store** -toepassings gebruik die **profiel** **`/System/Library/Sandbox/Profiles/application.sb`**. In hierdie profiel kan jy nagaan hoe toestemmings soos **`com.apple.security.network.server`** ’n proses toelaat om die netwerk te gebruik.

Verder gebruik sommige **Apple-daemondienste** verskillende profiele in `/System/Library/Sandbox/Profiles/*.sb` of `/usr/share/sandbox/*.sb`. Hierdie sandkaste word toegepas in die hooffunksie wat die API `sandbox_init_XXX` aanroep.<sup>[[3]](#references)</sup>

**SIP** is ’n sandboxprofiel met die naam platform_profile in `/System/Library/Sandbox/rootless.conf`.

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>Voorbeelde van sandboxprofiele

Om ’n toepassing met ’n **spesifieke sandboxprofiel** te begin, kan jy die volgende gebruik:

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
> Let daarop dat **Apple-geskrewe** **sagteware** wat op **Windows** loop, **geen bykomende sekuriteitsmaatreëls het nie**, soos toepassingsandboksing.

Voorbeelde van omseilings:

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) (hulle kan lêers buite die sandbox skryf waarvan die naam met `~$` begin).<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>Naspeuring van die sandbox

#### <span class="translation-source-anchor" id="via-profile"></span>Via profiel

Dit is moontlik om al die kontroles na te spoor wat die sandbox uitvoer elke keer wanneer ’n handeling nagegaan word. Skep hiervoor eenvoudig die volgende profiel:

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

Voer dan eenvoudig iets uit met daardie profiel:

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

In `/tmp/trace.out` kan jy elke sandboxkontrole sien wat uitgevoer is, elke keer wanneer dit aangeroep is (dus baie duplikate).

Dit is ook moontlik om die sandbox na te spoor met die parameter **`-t`** : `sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### Via API

Die funksie `sandbox_set_trace_path`, wat deur `libsystem_sandbox.dylib` uitgevoer word, laat jou toe om ’n naspeurlêernaam te spesifiseer waarna sandboxkontroles geskryf word.\
Dit is ook moontlik om iets soortgelyks te doen deur `sandbox_vtrace_enable()` aan te roep en dan die foutlogboeke uit die buffer te verkry deur `sandbox_vtrace_report()` aan te roep.

### <span class="translation-source-anchor" id="sandbox-inspection"></span>Sandbox-inspeksie

`libsandbox.dylib` voer ’n funksie genaamd sandbox_inspect_pid uit, wat ’n lys van die sandboxtoestand van ’n proses gee (insluitend uitbreidings). Slegs platformbinêre lêers kan egter hierdie funksie gebruik.

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>MacOS- en iOS-sandboxprofiele

MacOS stoor stelselsandboxprofiele op twee plekke: **/usr/share/sandbox/** en **/System/Library/Sandbox/Profiles**.

En as ’n derdepartytoepassing die _**com.apple.security.app-sandbox**_ -toestemming bevat, pas die stelsel die profiel **/System/Library/Sandbox/Profiles/application.sb** op daardie proses toe.

In iOS word die verstekprofiel **container** genoem, en ons het nie die SBPL-teksvoorstelling nie. In die geheue word hierdie sandbox voorgestel as ’n binêre Toelaat/Weier-boom vir elke toestemming van die sandbox.

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>Pasgemaakte SBPL in App Store-toepassings

Dit kan moontlik wees vir maatskappye om hul toepassings **met pasgemaakte Sandbox-profiele** te laat loop (in plaas van met die verstekprofiel). Hulle moet die reg **`com.apple.security.temporary-exception.sbpl`** gebruik, wat deur Apple gemagtig moet word.

Dit is moontlik om die definisie van hierdie reg na te gaan in **`/System/Library/Sandbox/Profiles/application.sb:`**

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

Dit sal **die string ná hierdie reg evalueer** as ’n Sandbox-profiel.

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>Kompilering en dekompilering van ’n Sandbox-profiel

Die **`sandbox-exec`** -nutsding gebruik die funksies `sandbox_compile_*` van `libsandbox.dylib`. Die belangrikste uitgevoerde funksies is: `sandbox_compile_file` (verwag ’n lêerpad, parameter `-f`), `sandbox_compile_string` (verwag ’n string, parameter `-p`), `sandbox_compile_name` (verwag die naam van ’n container, parameter `-n`), `sandbox_compile_entitlements` (verwag ’n entitlements-plist).

Hierdie omgekeerde en [**oopbronweergawe van die nutsding sandbox-exec**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c) maak dit moontlik om **`sandbox-exec`** ’n saamgestelde sandbox-profiel na ’n lêer te laat skryf.

Om ’n proses binne ’n container in te perk, kan dit boonop `sandbox_spawnattrs_set[container/profilename]` aanroep en ’n container of bestaande profiel deurgee.

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>Ontfouting en omseiling van die Sandbox

Op macOS, anders as op iOS waar die kern prosesse van die begin af sandbox, **moet prosesse self kies om die sandbox te betree**. Dit beteken dat ’n proses op macOS nie deur die sandbox beperk word voordat dit aktief besluit om dit te betree nie, hoewel App Store-toepassings altyd in ’n sandbox is.

Prosesse word outomaties vanuit gebruikersruimte in ’n sandbox geplaas wanneer hulle begin, as hulle die reg `com.apple.security.app-sandbox` het. Raadpleeg die volgende vir ’n gedetailleerde verduideliking van hierdie proses:


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**Sandbox-uitbreidings**

Uitbreidings maak dit moontlik om verdere voorregte aan ’n objek toe te ken, en word toegeken deur een van die funksies aan te roep:

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

Die uitbreidings word in die tweede MACF-etiketgleuf gestoor, wat vanuit die prosesbewyse toeganklik is. Die volgende **`sbtool`** kan toegang tot hierdie inligting verkry.

Let daarop dat uitbreidings gewoonlik deur toegelate prosesse toegeken word. Byvoorbeeld, `tccd` sal die uitbreidingstoken `com.apple.tcc.kTCCServicePhotos` toeken wanneer ’n proses probeer om toegang tot die foto’s te verkry en in ’n XPC-boodskap toegelaat word. Daarna moet die proses die uitbreidingstoken verbruik sodat dit daarby gevoeg word.\
Let daarop dat die uitbreidingstokens lang heksadesimale waardes is wat die toegekenne toestemmings enkodeer. Die toegelate PID is egter nie hardgekodeer daarin nie, wat beteken dat enige proses met toegang tot die token dit **deur verskeie prosesse kan laat verbruik**.

Let ook daarop dat uitbreidings nou verwant is aan entitlements; daarom kan sekere entitlements sekere uitbreidings outomaties toeken.

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**Kontroleer PID-voorregte**

[**Volgens hierdie bron**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s) kan die **`sandbox_check`** -funksies (dit is ’n `__mac_syscall`) kontroleer **of ’n bewerking deur die sandbox toegelaat word of nie** vir ’n gegewe PID, ouditteken of unieke ID.<sup>[[8]](#references)</sup>

Die [**nutsding sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c) (vind dit [hier saamgestel](https://newosxbook.com/articles/hitsb.html)) kan kontroleer of ’n PID sekere aksies kan uitvoer:

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[on]skort

Dit is ook moontlik om die sandbox op te skort en die opskorting daarvan op te hef met die funksies `sandbox_suspend` en `sandbox_unsuspend` uit `libsystem_sandbox.dylib`.

Let daarop dat sekere aansprake nagegaan word om die oproeper te magtig voordat die opskortingsfunksie aangeroep kan word, soos:

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

Hierdie stelseloproep (#381) verwag eers ’n string as eerste argument wat die module aandui wat uitgevoer moet word, en daarna ’n kode as tweede argument wat die funksie aandui wat uitgevoer moet word. Die derde argument hang dan af van die funksie wat uitgevoer word.<sup>[[2]](#references)</sup>

Die funksie `___sandbox_ms` roep `mac_syscall` aan en gee `"Sandbox"` as eerste argument, net soos `___sandbox_msp` ’n omhulsel vir `mac_set_proc` (#387) is. Dan kan sommige van die ondersteunde kodes deur `___sandbox_ms` in hierdie tabel gevind word:

- **set_profile (#0)**: Pas ’n saamgestelde of benoemde profiel op ’n proses toe.
- **platform_policy (#1)**: Dwing platformspesifieke beleidskontroles af (verskil tussen macOS en iOS).
- **check_sandbox (#2)**: Voer ’n handmatige kontrole van ’n spesifieke sandbox-bewerking uit.
- **note (#3)**: Voeg ’n aantekening by ’n Sandbox
- **container (#4)**: Heg ’n aantekening aan ’n sandbox, gewoonlik vir ontfouting of identifikasie.
- **extension_issue (#5)**: Genereer ’n nuwe uitbreiding vir ’n proses.
- **extension_consume (#6)**: Gebruik ’n gegewe uitbreiding.
- **extension_release (#7)**: Maak die geheue vry wat aan ’n gebruikte uitbreiding gekoppel is.
- **extension_update_file (#8)**: Verander die parameters van ’n bestaande lêeruitbreiding binne die sandbox.
- **extension_twiddle (#9)**: Pas ’n bestaande lêeruitbreiding aan of verander dit (bv. TextEdit, rtf, rtfd).
- **suspend (#10)**: Skort alle sandbox-kontroles tydelik op (vereis toepaslike aansprake).
- **unsuspend (#11)**: Hervat alle sandbox-kontroles wat voorheen opgeskort is.
- **passthrough_access (#12)**: Laat direkte deurgangstoegang tot ’n hulpbron toe, waardeur sandbox-kontroles omseil word.
- **set_container_path (#13)**: (Slegs iOS) Stel ’n houerpad vir ’n programgroep of ondertekenings-ID in.
- **container_map (#14)**: (Slegs iOS) Kry ’n houerpad by `containermanagerd`.
- **sandbox_user_state_item_buffer_send (#15)**: (iOS 10+) Stel metadata in gebruikersmodus in die sandbox.
- **inspect (#16)**: Verskaf ontfoutingsinligting oor ’n proses in ’n sandbox.
- **dump (#18)**: (macOS 11) Stort die huidige profiel van ’n sandbox uit vir ontleding.
- **vtrace (#19)**: Volg sandboxbewerkings vir monitering of ontfouting.
- **builtin_profile_deactivate (#20)**: (macOS < 11) Deaktiveer benoemde profiele (bv. `pe_i_can_has_debugger`).
- **check_bulk (#21)**: Voer verskeie `sandbox_check`-bewerkings in een oproep uit.
- **reference_retain_by_audit_token (#28)**: Skep ’n verwysing na ’n ouditteken vir gebruik in sandbox-kontroles.
- **reference_release (#29)**: Stel ’n voorheen behoue verwysing na ’n ouditteken vry.
- **rootless_allows_task_for_pid (#30)**: Verifieer of `task_for_pid` toegelaat word (soortgelyk aan `csr`-kontroles).
- **rootless_whitelist_push (#31)**: (macOS) Pas ’n lêer met ’n Stelselintegriteitsbeskerming- (SIP-) manifes toe.
- **rootless_whitelist_check (preflight) (#32)**: Kontroleer die SIP-manifeslêer voor uitvoering.
- **rootless_protected_volume (#33)**: (macOS) Pas SIP-beskerming op ’n skyf of partisie toe.
- **rootless_mkdir_protected (#34)**: Pas SIP/DataVault-beskerming op ’n gidskeppingsproses toe.

## Sandbox.kext

Let daarop dat die kernuitbreiding in iOS **al die profiele hardgekodeer** in die `__TEXT.__const`-segment bevat om te voorkom dat hulle gewysig word. Die volgende is ’n paar interessante funksies in die kernuitbreiding:

- **`hook_policy_init`**: Dit haak by `mpo_policy_init` in en word ná `mac_policy_register` geroep. Dit voer die meeste van die Sandbox-inisialisering uit. Dit inisialiseer ook SIP.
- **`hook_policy_initbsd`**: Dit stel die sysctl-koppelvlak op deur `security.mac.sandbox.sentinel`, `security.mac.sandbox.audio_active` en `security.mac.sandbox.debug_mode` te registreer (indien met `PE_i_can_has_debugger` gestart).
- **`hook_policy_syscall`**: Dit word deur `mac_syscall` geroep, met “Sandbox” as die eerste argument en ’n kode wat die bewerking aandui as die tweede. ’n Skakelaar word gebruik om die kode te vind wat uitgevoer moet word volgens die aangevraagde kode.

### <span class="translation-source-anchor" id="macf-hooks"></span>MACF-hake

**`Sandbox.kext`** gebruik meer as honderd hake via MACF. Die meeste hake kontroleer net ’n paar eenvoudige gevalle wat die aksie laat uitvoer as dit nie, roep hulle **`cred_sb_evalutate`** met die **geloofsbriewe** van MACF, ’n getal wat ooreenstem met die **bewerking** wat uitgevoer moet word, en ’n **buffer** vir die afvoer.<sup>[[1]](#references)</sup>

’n Goeie voorbeeld hiervan is die funksie **`_mpo_file_check_mmap`** wat **`mmap`** haak en begin kontroleer of die nuwe geheue skryfbaar gaan wees (en, indien nie, die uitvoering toelaat), dan kontroleer dit of dit vir die dyld-gedeelde kas gebruik word en laat, indien wel, die uitvoering toe; uiteindelik roep dit **`sb_evaluate_internal`** (of een van sy omhulsels) om verdere toelaatbaarheidskontroles uit te voer.

Boonop is daar, uit die honderd of meer hake wat Sandbox gebruik, drie wat besonder interessant is:

- `mpo_proc_check_for`: Dit pas die profiel toe indien nodig en indien dit nie reeds toegepas is nie.
- `mpo_vnode_check_exec`: Word geroep wanneer ’n proses die geassosieerde binêre lêer laai; daarna word ’n profielkontrole uitgevoer, asook ’n kontrole wat SUID-/SGID-uitvoerings verbied.
- `mpo_cred_label_update_execve`: Dit word geroep wanneer die etiket toegeken word. Dit is die langste een, aangesien dit geroep word wanneer die binêre lêer volledig gelaai is, maar nog nie uitgevoer is nie. Dit voer take uit soos om die sandbox-objek te skep, die sandbox-struktuur aan die kauth-geloofsbriewe te heg, toegang tot mach-poorte te verwyder...

Let daarop dat **`_cred_sb_evalutate`** ’n omhulsel om **`sb_evaluate_internal`** is, en dat hierdie funksie die aangestuurde geloofsbriewe ontvang en dan die evaluering uitvoer met die **`eval`** -funksie, wat gewoonlik die **platformprofiel** evalueer, wat by verstek op alle prosesse toegepas word, en daarna die **spesifieke prosesprofiel**. Let daarop dat die platformprofiel een van die hoofkomponente van **SIP** in macOS is.

## Sandboxd

Sandbox het ook ’n gebruikerdaemon wat loop en die XPC Mach-diens `com.apple.sandboxd` blootstel, en wat die spesiale poort 14 (`HOST_SEATBELT_PORT`) bind, wat die kernuitbreiding gebruik om daarmee te kommunikeer. Dit stel sommige funksies met MIG bloot.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [XNU — `security/mac_policy.h` (MACF-hooks wat deur die Sandbox-kernuitbreiding geregistreer word)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`__mac_syscall`, die toegangspunt agter `__sandbox_ms`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [`sandbox_init(3)`-handleidingbladsy](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple-ontwikkelaar — App Sandbox](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Apple Sandbox-gids v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Mac-sandbox-ontsnapping](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Office365 MacOS-sandbox-ontsnapping](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG - Apple-sandkas: Dieper in die moeras - Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
