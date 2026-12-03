# <span class="translation-source-anchor" id="macos-sandbox"></span>Sandbox ya macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

Sandbox ya macOS (iliyoitwa Seatbelt mwanzoni) **huzuia programu** zinazoendeshwa ndani ya sandbox kufanya tu **vitendo vinavyoruhusiwa vilivyoainishwa kwenye wasifu wa Sandbox** ambao programu inaendeshwa nao. Hii husaidia kuhakikisha kwamba **programu itafikia rasilimali zinazotarajiwa pekee**.

Programu yoyote yenye **haki** ya **`com.apple.security.app-sandbox`** itaendeshwa ndani ya sandbox. **Programu za Apple** kwa kawaida huendeshwa ndani ya Sandbox, na programu zote kutoka **App Store zina haki hiyo**. Kwa hiyo, programu kadhaa zitaendeshwa ndani ya sandbox.<sup>[[4]](#references)</sup>

Ili kudhibiti kile ambacho mchakato unaweza au hauwezi kufanya, **Sandbox ina vihook** katika takriban kila operesheni ambayo mchakato unaweza kujaribu (ikiwemo simu nyingi za mfumo), kwa kutumia **MACF**. Hata hivyo, **kulingana** na **haki** za programu, Sandbox inaweza kuruhusu mchakato kufanya mambo mengi zaidi.

Baadhi ya vipengele muhimu vya Sandbox ni:

- **Kiendelezi cha kernel** `/System/Library/Extensions/Sandbox.kext`
- **Framework ya faragha** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- **Daemon** inayoendeshwa katika userland `/usr/libexec/sandboxd`
- **Kontena** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>Kontena

Kila programu iliyowekwa kwenye sandbox itakuwa na kontena lake katika `~/Library/Containers/{CFBundleIdentifier}` :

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

Ndani ya kila folda ya kitambulisho cha bundle unaweza kupata **plist** na **orodha ya Data** ya programu, ikiwa na muundo unaofanana na folda ya Nyumbani:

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
> Kumbuka kwamba hata kama viungo vya kiishara vipo ili "kutoka" kwenye Sandbox na kufikia folda nyingine, programu bado inahitaji **ruhusa** ya kuzifikia. Ruhusa hizi ziko ndani ya **`.plist`** katika `RedirectablePaths`.

**`SandboxProfileData`** ni wasifu wa sandbox uliokusanywa, wa aina ya CFData, uliosimbwa kwa B64.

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
> Kila kitu kinachoundwa au kurekebishwa na programu iliyowekwa kwenye sandbox hupata **sifa ya karantini**. Hii inaweza kuzuia kutoroka kwenye sandbox kwa kuanzisha Gatekeeper ikiwa programu iliyowekwa kwenye sandbox itajaribu kutekeleza kitu kwa kutumia **`open`**.

## <span class="translation-source-anchor" id="sandbox-profiles"></span>Wasifu wa Sandbox

Wasifu wa Sandbox ni faili za usanidi zinazoonyesha kitakachokuwa **kimeruhusiwa/kimepigwa marufuku** katika **Sandbox** hiyo. Hutumia **Lugha ya Wasifu wa Sandbox (SBPL)**, inayotumia lugha ya programu ya [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>).

Hapa unaweza kupata mfano:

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
> Tazama [**utafiti**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/) huu **ili kuona vitendo vingine vinavyoweza kuruhusiwa au kukataliwa.**<sup>[[5]](#references)</sup>
>
> Kumbuka kwamba katika toleo lililokusanywa la wasifu, majina ya operesheni hubadilishwa na viingilio vyake katika safu inayojulikana na dylib na kext, hivyo kufanya toleo lililokusanywa kuwa fupi na gumu zaidi kusoma.

**Huduma muhimu za mfumo** pia huendeshwa ndani ya **sandbox** maalum zake, kama vile huduma ya `mdnsresponder`. Unaweza kuona **wasifu maalum wa sandbox** huu katika:

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- Wasifu mwingine wa sandbox unaweza kukaguliwa katika [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles).
- Katika iOS, wasifu wa jukwaa uko ndani ya `.kext` ya sandbox, ndani ya `_platform_profile_data` kwenye faili ya binary.

Programu za **App Store** hutumia **wasifu** **`/System/Library/Sandbox/Profiles/application.sb`**. Unaweza kukagua katika wasifu huu jinsi haki kama vile **`com.apple.security.network.server`** zinavyoruhusu mchakato kutumia mtandao.

Kisha, baadhi ya **huduma za daemon za Apple** hutumia wasifu tofauti ulio katika `/System/Library/Sandbox/Profiles/*.sb` au `/usr/share/sandbox/*.sb`. Sandbox hizi hutumika katika utendaji mkuu kwa kuita API `sandbox_init_XXX`.<sup>[[3]](#references)</sup>

**SIP** ni wasifu wa Sandbox unaoitwa platform_profile katika `/System/Library/Sandbox/rootless.conf`.

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>Mifano ya Wasifu wa Sandbox

Ili kuanzisha programu kwa kutumia **wasifu mahususi wa sandbox** , unaweza kutumia:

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
> Kumbuka kwamba **programu** za **Apple** zinazoendeshwa kwenye **Windows** **hazina tahadhari za ziada za usalama**, kama vile sandbox ya programu.

Mifano ya njia za kukwepa:

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) (zinaweza kuandika faili nje ya sandbox ambazo majina yake huanza na `~$`).<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>Ufuatiliaji wa Sandbox

#### <span class="translation-source-anchor" id="via-profile"></span>Kupitia wasifu

Inawezekana kufuatilia ukaguzi wote unaofanywa na sandbox kila inapokagua kitendo. Ili kufanya hivyo, unda tu wasifu ufuatao:

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

Kisha endesha tu kitu ukitumia wasifu huo:

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

Katika `/tmp/trace.out` utaweza kuona kila ukaguzi wa sandbox uliofanywa kila mara ulipoitwa (kwa hiyo, kutakuwa na nakala nyingi).

Inawezekana pia kufuatilia sandbox kwa kutumia kigezo cha **`-t`** : `sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>Kupitia API

Chaguo la kukokotoa `sandbox_set_trace_path` linalotolewa na `libsystem_sandbox.dylib` huruhusu kubainisha jina la faili la ufuatiliaji ambamo ukaguzi wa sandbox utaandikwa.\
Inawezekana pia kufanya jambo linalofanana kwa kuita `sandbox_vtrace_enable()`, kisha kupata kumbukumbu za hitilafu kutoka kwenye bafa kwa kuita `sandbox_vtrace_report()`.

### <span class="translation-source-anchor" id="sandbox-inspection"></span>Ukaguzi wa Sandbox

`libsandbox.dylib` hutoa chaguo la kukokotoa linaloitwa sandbox_inspect_pid ambalo hutoa orodha ya hali ya sandbox ya mchakato (pamoja na viendelezi). Hata hivyo, ni faili za binary za jukwaa pekee zinazoweza kutumia chaguo hili la kukokotoa.

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>Wasifu wa Sandbox wa MacOS na iOS

MacOS huhifadhi wasifu wa sandbox wa mfumo katika maeneo mawili: **/usr/share/sandbox/** na **/System/Library/Sandbox/Profiles**.

Na ikiwa programu ya mtu mwingine ina haki ya _**com.apple.security.app-sandbox**_ , mfumo hutumia wasifu wa **/System/Library/Sandbox/Profiles/application.sb** kwa mchakato huo.

Katika iOS, wasifu chaguomsingi huitwa **container** na hatuna uwakilishaji wa maandishi wa SBPL. Kwenye kumbukumbu, sandbox hii huwakilishwa kama mti wa jozi wa Ruhusu/Kataa kwa kila ruhusa ya sandbox.

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>SBPL maalum katika programu za App Store

Huenda kampuni zikaweza kufanya programu zao zifanye kazi **zikiwa na wasifu maalum wa Sandbox** (badala ya ule chaguomsingi). Zinahitaji kutumia entitlement **`com.apple.security.temporary-exception.sbpl`** ambayo lazima iidhinishwe na Apple.

Inawezekana kuangalia ufafanuzi wa entitlement hii katika **`/System/Library/Sandbox/Profiles/application.sb:`**

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

Hii itafanya **tathmini mfuatano wa herufi unaofuata entitlement hii** kama wasifu wa Sandbox.

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>Kukusanya na kutenganisha wasifu wa Sandbox

Zana ya **`sandbox-exec`** hutumia vitendaji vya `sandbox_compile_*` kutoka `libsandbox.dylib`. Vitendaji vikuu vinavyotolewa ni: `sandbox_compile_file` (hutarajia njia ya faili, param `-f`), `sandbox_compile_string` (hutarajia mfuatano wa herufi, param `-p`), `sandbox_compile_name` (hutarajia jina la container, param `-n`), `sandbox_compile_entitlements` (hutarajia plist ya entitlements).

Toleo hili lililofanyiwa uhandisi wa kubadili na [**kutolewa kama programu huria la zana sandbox-exec**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c) huwezesha **`sandbox-exec`** kuandika wasifu wa sandbox uliokusanywa kwenye faili.

Zaidi ya hayo, ili kuzuia mchakato ndani ya container, unaweza kuita `sandbox_spawnattrs_set[container/profilename]` na kupitisha container au wasifu uliopo.

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>Utatuzi na kukwepa Sandbox

Kwenye macOS, tofauti na iOS ambapo michakato huwekwa kwenye sandbox na kernel tangu mwanzo, **michakato lazima ijichagulie kuingia kwenye sandbox**. Hii inamaanisha kuwa kwenye macOS, mchakato hauzuiliwi na sandbox hadi uamue kuingia ndani yake, ingawa programu za App Store huwa kwenye sandbox kila wakati.

Michakato huwekwa kiotomatiki kwenye Sandbox kutoka userland inapoanza ikiwa ina entitlement: `com.apple.security.app-sandbox`. Kwa maelezo ya kina kuhusu mchakato huu, angalia:


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**Viendelezi vya Sandbox**

Viendelezi huruhusu kumpa kitu ruhusa zaidi, na hutolewa kwa kuita mojawapo ya vitendaji hivi:

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

Viendelezi huhifadhiwa katika nafasi ya pili ya lebo ya MACF inayoweza kufikiwa kutoka kwenye stakabadhi za mchakato. **`sbtool`** ifuatayo inaweza kufikia maelezo haya.

Kumbuka kwamba viendelezi kwa kawaida hutolewa na michakato iliyoruhusiwa; kwa mfano, `tccd` itatoa tokeni ya kiendelezi ya `com.apple.tcc.kTCCServicePhotos` mchakato unapojaribu kufikia picha na kuruhusiwa kupitia ujumbe wa XPC. Kisha, mchakato utahitaji kutumia tokeni ya kiendelezi ili iongezwe kwake.\
Kumbuka kwamba tokeni za kiendelezi ni nambari ndefu za heksadesimali zinazosimba ruhusa zilizotolewa. Hata hivyo, hazina PID iliyoruhusiwa iliyowekwa ndani yake, kumaanisha kwamba mchakato wowote unaoweza kufikia tokeni hiyo unaweza **kutumiwa na michakato mingi**.

Kumbuka kwamba viendelezi vinahusiana sana pia na entitlements, kwa hiyo kuwa na entitlements fulani kunaweza kutoa viendelezi fulani kiotomatiki.

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**Kukagua Ruhusa za PID**

[**Kulingana na hili**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s), vitendaji vya **`sandbox_check`** (ni `__mac_syscall`), vinaweza kuangalia **iwapo operesheni inaruhusiwa au la** na sandbox kwa PID fulani, tokeni ya ukaguzi au kitambulisho cha kipekee.<sup>[[8]](#references)</sup>

[**Zana la sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c) (lipate [likiwa limekusanywa hapa](https://newosxbook.com/articles/hitsb.html)) linaweza kuangalia ikiwa PID inaweza kutekeleza vitendo fulani:

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[kusimamisha]kuendelea

Pia inawezekana kusimamisha na kurejesha sandbox kwa kutumia vitendakazi `sandbox_suspend` na `sandbox_unsuspend` kutoka `libsystem_sandbox.dylib`.

Kumbuka kuwa ili kuita kitendakazi cha kusimamisha, ruhusa fulani hukaguliwa ili kuidhinisha mpigaji kukiita, kama vile:

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

Simu hii ya mfumo (#381) inatarajia hoja ya kwanza iwe mfuatano mmoja wa herufi unaoonyesha moduli itakayoendeshwa, kisha hoja ya pili iwe msimbo unaoonyesha kitendakazi kitakachoendeshwa. Hoja ya tatu itategemea kitendakazi kilichotekelezwa.<sup>[[2]](#references)</sup>

Wito wa kitendakazi `___sandbox_ms` hufunika `mac_syscall`, ukionyesha `"Sandbox"` katika hoja ya kwanza, sawa na jinsi `___sandbox_msp` inavyofunika `mac_set_proc` (#387). Kisha, baadhi ya misimbo inayotumika na `___sandbox_ms` inaweza kupatikana katika jedwali hili:

- **set_profile (#0)**: Tumia wasifu uliokusanywa au wenye jina kwenye mchakato.
- **platform_policy (#1)**: Tekeleza ukaguzi wa sera mahususi za jukwaa (hutofautiana kati ya macOS na iOS).
- **check_sandbox (#2)**: Fanya ukaguzi wa mwenyewe wa operesheni mahususi ya sandbox.
- **note (#3)**: Huongeza dokezo kwenye Sandbox.
- **container (#4)**: Ambatisha dokezo kwenye sandbox, kwa kawaida kwa ajili ya utatuzi au utambuzi.
- **extension_issue (#5)**: Tengeneza kiendelezi kipya cha mchakato.
- **extension_consume (#6)**: Tumia kiendelezi kilichotolewa.
- **extension_release (#7)**: Achilia kumbukumbu iliyohusishwa na kiendelezi kilichotumiwa.
- **extension_update_file (#8)**: Badilisha vigezo vya kiendelezi cha faili kilichopo ndani ya sandbox.
- **extension_twiddle (#9)**: Rekebisha au badilisha kiendelezi cha faili kilichopo (kwa mfano, TextEdit, rtf, rtfd).
- **suspend (#10)**: Sitisha kwa muda ukaguzi wote wa sandbox (unahitaji ruhusa zinazofaa).
- **unsuspend (#11)**: Rejesha ukaguzi wote wa sandbox uliokuwa umesimamishwa.
- **passthrough_access (#12)**: Ruhusu ufikiaji wa moja kwa moja wa kupitisha hadi kwenye rasilimali, huku ukikwepa ukaguzi wa sandbox.
- **set_container_path (#13)**: (iOS pekee) Weka njia ya kontena kwa kikundi cha programu au kitambulisho cha kutia saini.
- **container_map (#14)**: (iOS pekee) Pata njia ya kontena kutoka kwa `containermanagerd`.
- **sandbox_user_state_item_buffer_send (#15)**: (iOS 10+) Weka metadata ya hali ya mtumiaji katika sandbox.
- **inspect (#16)**: Toa maelezo ya utatuzi kuhusu mchakato ulio kwenye sandbox.
- **dump (#18)**: (macOS 11) Tupa wasifu wa sasa wa sandbox kwa ajili ya uchanganuzi.
- **vtrace (#19)**: Fuatilia shughuli za sandbox kwa ajili ya ufuatiliaji au utatuzi wa hitilafu.
- **builtin_profile_deactivate (#20)**: (macOS < 11) Zima profaili zilizotajwa (kwa mfano, `pe_i_can_has_debugger`).
- **check_bulk (#21)**: Tekeleza shughuli nyingi za `sandbox_check` katika mwito mmoja.
- **reference_retain_by_audit_token (#28)**: Unda rejeleo la tokeni ya ukaguzi kwa matumizi katika ukaguzi wa sandbox.
- **reference_release (#29)**: Achilia rejeleo la tokeni ya ukaguzi lililohifadhiwa awali.
- **rootless_allows_task_for_pid (#30)**: Thibitisha ikiwa `task_for_pid` inaruhusiwa (sawa na ukaguzi wa `csr`).
- **rootless_whitelist_push (#31)**: (macOS) Tekeleza faili ya manifesti ya Ulinzi wa Uadilifu wa Mfumo (SIP).
- **rootless_whitelist_check (preflight) (#32)**: Kagua faili ya manifesti ya SIP kabla ya utekelezaji.
- **rootless_protected_volume (#33)**: (macOS) Tekeleza ulinzi wa SIP kwenye diski au kizigeu.
- **rootless_mkdir_protected (#34)**: Tekeleza ulinzi wa SIP/DataVault katika mchakato wa kuunda saraka.

## Sandbox.kext

Kumbuka kwamba katika iOS kiendelezi cha kernel kina **profaili zote zilizowekwa moja kwa moja kwenye msimbo** ndani ya sehemu ya `__TEXT.__const` ili kuzuia zisibadilishwe. Zifuatazo ni baadhi ya kazi za kuvutia kutoka kwenye kiendelezi cha kernel:

- **`hook_policy_init`**: Hufunga ndoano kwenye `mpo_policy_init` na huitwa baada ya `mac_policy_register`. Hutekeleza sehemu kubwa ya uanzishaji wa Sandbox. Pia huanzisha SIP.
- **`hook_policy_initbsd`**: Huandaa kiolesura cha sysctl kwa kusajili `security.mac.sandbox.sentinel`, `security.mac.sandbox.audio_active` na `security.mac.sandbox.debug_mode` (ikiwa imewashwa kwa kutumia `PE_i_can_has_debugger`).
- **`hook_policy_syscall`**: Huitwa na `mac_syscall`, ambapo "Sandbox" ndiyo hoja ya kwanza na msimbo unaoonyesha operesheni ndiyo ya pili. Hutumia swichi kutafuta msimbo wa kutekeleza kulingana na msimbo ulioombwa.

### <span class="translation-source-anchor" id="macf-hooks"></span>Kulabu za MACF

**`Sandbox.kext`** hutumia zaidi ya ndoano mia moja kupitia MACF. Nyingi ya ndoano hukagua tu hali chache rahisi zinazoruhusu kitendo kutekelezwa ikiwa sivyo, zitaita **`cred_sb_evalutate`** zikiwa na **kitambulisho** kutoka MACF, nambari inayolingana na **operesheni** ya kutekelezwa, na **bafa** ya matokeo.<sup>[[1]](#references)</sup>

Mfano mzuri wa hilo ni kazi ya **`_mpo_file_check_mmap`** inayoweka ndoano kwenye **`mmap`** , kisha huanza kukagua ikiwa kumbukumbu mpya itaruhusu kuandikwa (na ikiwa sivyo, huruhusu utekelezaji), kisha hukagua ikiwa inatumiwa kwa akiba ya pamoja ya dyld; ikiwa ndivyo, huruhusu utekelezaji, na hatimaye huita **`sb_evaluate_internal`** (au mojawapo ya vifungashio vyake) ili kufanya ukaguzi zaidi wa ruhusa.

Zaidi ya hayo, kati ya ndoano mia moja (au zaidi) zinazotumiwa na Sandbox, kuna tatu zinazovutia sana:

- `mpo_proc_check_for`: Hutumia profaili inapohitajika na ikiwa haikuwa imetumika awali
- `mpo_vnode_check_exec`: Huitwa mchakato unapopakia programu-tendaji inayohusishwa; kisha hukagua profaili na pia hukagua ili kuzuia utekelezaji wa SUID/SGID.
- `mpo_cred_label_update_execve`: Huitwa lebo inapokabidhiwa. Hii ndiyo ndefu zaidi kwa kuwa huitwa baada ya programu-tendaji kupakiwa kikamilifu lakini kabla haijatekelezwa. Hutekeleza vitendo kama vile kuunda kitu cha sandbox, kuambatisha muundo wa sandbox kwenye vitambulisho vya kauth, kuondoa ufikiaji wa milango ya mach...

Kumbuka kwamba **`_cred_sb_evalutate`** ni kizungushio cha **`sb_evaluate_internal`** na chaguo hili la kukokotoa hupokea vitambulisho vilivyopitishwa kisha hufanya tathmini kwa kutumia chaguo la kukokotoa la **`eval`** , ambalo kwa kawaida hutathmini **wasifu wa jukwaa** , ambao hutumika kwa michakato yote kwa chaguomsingi, kisha **wasifu mahususi wa mchakato**. Kumbuka kwamba wasifu wa jukwaa ni mojawapo ya vipengele vikuu vya **SIP** katika macOS.

## Sandboxd

Sandbox pia ina daemon ya mtumiaji inayoendeshwa, inayotoa huduma ya XPC Mach `com.apple.sandboxd` na kuunganisha porti maalum ya 14 (`HOST_SEATBELT_PORT`) ambayo kiendelezi cha kernel hutumia kuwasiliana nayo. Hutoa baadhi ya chaguo za kukokotoa kwa kutumia MIG.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [XNU — `security/mac_policy.h` (hooks za MACF ambazo kiendelezi cha Sandbox cha kext husajili)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`__mac_syscall`, sehemu ya kuingilia iliyo nyuma ya `__sandbox_ms`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [Ukurasa wa mwongozo wa `sandbox_init(3)`](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple Developer — Sandbox ya Programu](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Mwongozo wa Apple Sandbox v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Kutoroka kutoka kwenye sandbox ya Mac](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Kutoroka kutoka kwenye sandbox ya Office365 MacOS](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG - Apple Sandbox: Kuzama Zaidi Katika Mkanganyiko - Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
