# <span class="translation-source-anchor" id="macos-sandbox"></span>macOS Korumalı Alanı

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Temel Bilgiler

macOS Korumalı Alanı (başlangıçta Seatbelt olarak adlandırılıyordu), korumalı alan içinde çalışan **uygulamaların** , uygulamanın çalıştığı Sandbox profilinde belirtilen **izin verilen eylemlerle** sınırlanmasını sağlar. Bu, **uygulamanın yalnızca beklenen kaynaklara erişmesini** sağlamaya yardımcı olur.

**Yetkisi** **`com.apple.security.app-sandbox`** olan tüm uygulamalar korumalı alan içinde çalıştırılır. **Apple ikilileri** genellikle bir Sandbox içinde çalıştırılır ve **App Store'daki tüm uygulamalar bu yetkiye** sahiptir. Bu nedenle birkaç uygulama korumalı alan içinde çalıştırılır.<sup>[[4]](#references)</sup>

Bir sürecin ne yapıp ne yapamayacağını denetlemek için **Sandbox, MACF** kullanarak bir sürecin deneyebileceği hemen her işlemde (çoğu sistem çağrısı dâhil) **kancalara** sahiptir. Ancak uygulamanın **yetkilerine** **bağlı olarak** Sandbox sürece daha fazla izin verebilir.

Sandbox'ın bazı önemli bileşenleri şunlardır:

- **Çekirdek uzantısı** `/System/Library/Extensions/Sandbox.kext`
- **Özel framework** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- Kullanıcı alanında çalışan bir **arka plan programı** `/usr/libexec/sandboxd`
- **Kapsayıcılar** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>Kapsayıcılar

Korumalı alanda çalışan her uygulamanın `~/Library/Containers/{CFBundleIdentifier}` konumunda kendine ait bir kapsayıcısı olur:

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

Her bundle ID klasörünün içinde uygulamanın **plist** dosyasını ve Ana klasör yapısını taklit eden bir yapıya sahip **Veri dizinini** bulabilirsiniz:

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
> Sembolik bağlantılar Sandbox'tan "kaçıp" diğer klasörlere erişmeyi mümkün kılsa da uygulamanın bu klasörlere erişmek için **izinlere** sahip olması gerekir. Bu izinler `RedirectablePaths` içindeki **`.plist`** dosyasında yer alır.

**`SandboxProfileData`** , derlenmiş sandbox profilinin B64 biçiminde kodlanmış CFData verisidir.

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
> Korumalı alanda çalışan bir uygulamanın oluşturduğu veya değiştirdiği her öğeye **karantina özniteliği** eklenir. Korumalı alanda çalışan uygulama **`open`** ile bir şeyi çalıştırmayı denerse Gatekeeper'ı tetikleyerek bu, korumalı alan dışına kaçışı önleyebilir.

## <span class="translation-source-anchor" id="sandbox-profiles"></span>Sandbox Profilleri

Sandbox profilleri, ilgili **Sandbox** içinde nelerin **izinli/yasak** olduğunu belirten yapılandırma dosyalarıdır. Bu profiller, [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>) programlama dilini kullanan **Sandbox Profil Dili'ni (SBPL)** kullanır.

Burada bir örnek bulabilirsiniz:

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
> İzin verilebilecek veya reddedilebilecek diğer eylemler için bu [**araştırmaya**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/) **göz atın.**<sup>[[5]](#references)</sup>
>
> Bir profilin derlenmiş sürümünde işlem adlarının, dylib ve kext tarafından bilinen bir dizideki karşılıklarıyla değiştirildiğini; böylece derlenmiş sürümün daha kısa ve okunmasının daha zor hâle geldiğini unutmayın.

`mdnsresponder` hizmeti gibi önemli **sistem hizmetleri** de kendi özel **sandbox'ları** içinde çalışır. Bu özel **sandbox profillerini** şu konumda görüntüleyebilirsiniz:

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- Diğer sandbox profilleri [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles) içinde incelenebilir.
- iOS'ta platform profili, ikili dosyanın içindeki `_platform_profile_data` bölümünde, sandbox `.kext` dosyasının içindedir.

**App Store** uygulamaları **`/System/Library/Sandbox/Profiles/application.sb`** **profilini** kullanır. Bu profilde, **`com.apple.security.network.server`** gibi yetkilerin bir sürecin ağı kullanmasına nasıl izin verdiğini inceleyebilirsiniz.

Bazı **Apple arka plan hizmetleri** ise `/System/Library/Sandbox/Profiles/*.sb` veya `/usr/share/sandbox/*.sb` konumlarında bulunan farklı profilleri kullanır. Bu sandbox'lar, `sandbox_init_XXX` API'sini çağıran ana işlevde uygulanır.<sup>[[3]](#references)</sup>

**SIP** , `/System/Library/Sandbox/rootless.conf` dosyasındaki platform_profile adlı bir sandbox profilidir.

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>Sandbox Profili Örnekleri

Bir uygulamayı **belirli bir sandbox profiliyle** başlatmak için şunu kullanabilirsiniz:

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
>  **Windows'ta** çalışan **Apple tarafından geliştirilen** **yazılımların** uygulama sandbox'ı gibi **ek güvenlik önlemlerine sahip olmadığını** unutmayın.

Atlatma örnekleri:

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) (sandbox dışında, adı `~$` ile başlayan dosyalar yazabilirler).<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>Sandbox İzleme

#### <span class="translation-source-anchor" id="via-profile"></span>Profil aracılığıyla

Sandbox'ın bir eylemi her denetleyişinde yaptığı tüm kontrolleri izlemek mümkündür. Bunun için aşağıdaki profili oluşturmanız yeterlidir:

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

Ardından, bu profili kullanarak bir şey çalıştırmanız yeterlidir:

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

`/tmp/trace.out` dosyasında, her çağrıldığında gerçekleştirilen sandbox denetimlerini görebilirsiniz (dolayısıyla çok sayıda yinelenen kayıt olur).

Sandbox'ı **`-t`** parametresiyle izlemek de mümkündür: `sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>API aracılığıyla

`libsystem_sandbox.dylib` tarafından dışa aktarılan `sandbox_set_trace_path` işlevi, sandbox denetimlerinin yazılacağı iz dosyasının adını belirtmeye olanak tanır.\
`sandbox_vtrace_enable()` çağırıp ardından arabellekteki hata günlüklerini `sandbox_vtrace_report()` çağrısıyla alarak benzer bir işlem yapmak da mümkündür.

### <span class="translation-source-anchor" id="sandbox-inspection"></span>Sandbox İncelemesi

`libsandbox.dylib`, bir sürecin sandbox durumlarının listesini (uzantılar dahil) sağlayan sandbox_inspect_pid adlı bir işlevi dışa aktarır. Ancak bu işlevi yalnızca platform ikili dosyaları kullanabilir.

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>macOS ve iOS Sandbox Profilleri

macOS, sistem sandbox profillerini iki konumda saklar: **/usr/share/sandbox/** ve **/System/Library/Sandbox/Profiles**.

Üçüncü taraf bir uygulama _**com.apple.security.app-sandbox**_ yetkisini taşıyorsa sistem, **/System/Library/Sandbox/Profiles/application.sb** profilini bu sürece uygular.

iOS'ta varsayılan profilin adı **container** 'dır ve SBPL metin gösterimi mevcut değildir. Bellekte bu sandbox, sandbox'taki her izin için bir İzin Ver/Reddet ikili ağacı olarak temsil edilir.

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>App Store uygulamalarında özel SBPL

Şirketlerin uygulamalarını varsayılan profil yerine **özel Sandbox profilleriyle** çalıştırması mümkün olabilir. Bunun için Apple tarafından yetkilendirilmesi gereken **`com.apple.security.temporary-exception.sbpl`** yetkisini kullanmaları gerekir.

Bu yetkinin tanımını **`/System/Library/Sandbox/Profiles/application.sb:`** dosyasında kontrol etmek mümkündür.

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

Bu, bu yetkiden sonraki dizgeyi bir Sandbox profili olarak **değerlendirir** .

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>Sandbox Profilini Derleme ve Tersine Derleme

**`sandbox-exec`** aracı, `libsandbox.dylib` içindeki `sandbox_compile_*` işlevlerini kullanır. Dışa aktarılan başlıca işlevler şunlardır: `sandbox_compile_file` (dosya yolu bekler, parametre `-f`), `sandbox_compile_string` (dizge bekler, parametre `-p`), `sandbox_compile_name` (container adı bekler, parametre `-n`), `sandbox_compile_entitlements` (entitlements plist'i bekler).

Bu tersine mühendislikle elde edilmiş ve [**açık kaynaklı sandbox-exec aracı sürümü**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c), derlenmiş sandbox profilini bir dosyaya yazması için **`sandbox-exec`** aracını kullanmaya olanak tanır.

Ayrıca, bir süreci container içinde kısıtlamak için `sandbox_spawnattrs_set[container/profilename]` çağrısı yapabilir ve bir container ya da önceden var olan bir profil iletebilir.

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>Sandbox'ta Hata Ayıklama ve Sandbox'ı Aşma

Süreçlerin çekirdek tarafından başlangıçtan itibaren sandbox'a alındığı iOS'un aksine, macOS'ta **süreçlerin sandbox'ı kendilerinin etkinleştirmesi gerekir**. Bu, macOS'ta bir sürecin sandbox'a girmeyi etkin olarak seçene kadar sandbox tarafından kısıtlanmadığı anlamına gelir; ancak App Store uygulamaları her zaman sandbox'a alınır.

Bir sürecin şu yetkisi varsa, kullanıcı alanından başlatıldığında otomatik olarak sandbox'a alınır: `com.apple.security.app-sandbox`. Bu sürecin ayrıntılı açıklaması için şuraya bakın:


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**Sandbox Uzantıları**

Uzantılar bir nesneye ek ayrıcalıklar kazandırmayı sağlar ve şu işlevlerden biri çağrılarak verilir:

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

Uzantılar, süreç kimlik bilgilerinden erişilebilen ikinci MACF etiketi yuvasında saklanır. Aşağıdaki **`sbtool`** bu bilgilere erişebilir.

Uzantıların genellikle izin veren süreçler tarafından verildiğini unutmayın. Örneğin, bir süreç fotoğraflara erişmeyi denediğinde ve XPC mesajında izin aldığında, `tccd` `com.apple.tcc.kTCCServicePhotos` uzantı belirtecini verir. Ardından, sürecin uzantı belirtecini tüketmesi gerekir; böylece belirteç sürece eklenir.\
Uzantı belirteçlerinin, verilen izinleri kodlayan uzun onaltılık dizeler olduğunu unutmayın. Ancak belirteçlerde izin verilen PID sabit kodlanmış değildir; bu da belirtece erişimi olan herhangi bir sürecin onu **birden fazla süreç tarafından tüketilebilir** hâle getirebileceği anlamına gelir.

Uzantıların yetkilerle de yakından ilişkili olduğunu unutmayın; bu nedenle belirli yetkilere sahip olmak bazı uzantıların otomatik olarak verilmesini sağlayabilir.

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**PID Ayrıcalıklarını Denetleme**

[**Buna göre**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s), **`sandbox_check`** işlevleri (bir `__mac_syscall`'dur), belirli bir PID'de sandbox'ın **bir işleme izin verip vermediğini** denetleyebilir, denetim belirtecinde veya benzersiz kimlikte.<sup>[[8]](#references)</sup>

[**sbtool aracı**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c) ( [burada derlenmiş](https://newosxbook.com/articles/hitsb.html) hâlini bulun) bir PID'nin belirli eylemleri gerçekleştirip gerçekleştiremeyeceğini denetleyebilir:

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[askıya al]askıdan çıkar

`sandbox_suspend` ve `sandbox_unsuspend` işlevlerini `libsystem_sandbox.dylib` kitaplığından kullanarak korumalı alanı askıya almak ve askıdan çıkarmak da mümkündür.

Askıya alma işlevini çağırmak için çağıranın bu işlevi çağırmasına yetki vermek üzere bazı yetkilendirmelerin denetlendiğini unutmayın; örneğin:

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

Bu sistem çağrısı (#381), ilk bağımsız değişken olarak çalıştırılacak modülü belirten bir dize, ikinci bağımsız değişken olarak ise çalıştırılacak işlevi belirten bir kod bekler. Üçüncü bağımsız değişken, çalıştırılan işleve bağlıdır.<sup>[[2]](#references)</sup>

`___sandbox_ms` işlevi, ilk bağımsız değişkende `"Sandbox"` belirterek `mac_syscall` çağrısını sarmalar; tıpkı `___sandbox_msp` işlevinin `mac_set_proc` (#387) için bir sarmalayıcı olması gibi. Ardından, `___sandbox_ms` tarafından desteklenen bazı kodlar şu tabloda bulunabilir:

- **set_profile (#0)**: Derlenmiş veya adlandırılmış bir profili sürece uygular.
- **platform_policy (#1)**: Platforma özgü politika denetimlerini uygular (macOS ve iOS arasında farklılık gösterir).
- **check_sandbox (#2)**: Belirli bir korumalı alan işlemini elle denetler.
- **note (#3)**: Bir korumalı alana açıklama ekler.
- **container (#4)**: Korumalı alana, genellikle hata ayıklama veya tanımlama amacıyla bir açıklama ekler.
- **extension_issue (#5)**: Bir süreç için yeni bir uzantı oluşturur.
- **extension_consume (#6)**: Belirtilen bir uzantıyı kullanır.
- **extension_release (#7)**: Kullanılmış bir uzantıyla ilişkili belleği serbest bırakır.
- **extension_update_file (#8)**: Korumalı alandaki mevcut bir dosya uzantısının parametrelerini değiştirir.
- **extension_twiddle (#9)**: Mevcut bir dosya uzantısını (ör. TextEdit, rtf, rtfd) ayarlar veya değiştirir.
- **suspend (#10)**: Tüm korumalı alan denetimlerini geçici olarak askıya alır (uygun yetkilendirmeler gerektirir).
- **unsuspend (#11)**: Daha önce askıya alınmış tüm korumalı alan denetimlerini sürdürür.
- **passthrough_access (#12)**: Korumalı alan denetimlerini atlayarak bir kaynağa doğrudan geçiş erişimi sağlar.
- **set_container_path (#13)**: (Yalnızca iOS) Bir uygulama grubu veya imzalama kimliği için kapsayıcı yolu ayarlar.
- **container_map (#14)**: (Yalnızca iOS) `containermanagerd` üzerinden bir kapsayıcı yolu alır.
- **sandbox_user_state_item_buffer_send (#15)**: (iOS 10+) Korumalı alanda kullanıcı modu meta verilerini ayarlar.
- **inspect (#16)**: Korumalı alana alınmış bir süreç hakkında hata ayıklama bilgileri sağlar.
- **dump (#18)**: (macOS 11) Analiz için korumalı alanın geçerli profilini döker.
- **vtrace (#19)**: İzleme veya hata ayıklama için sandbox işlemlerini izler.
- **builtin_profile_deactivate (#20)**: (macOS < 11) Adlandırılmış profilleri devre dışı bırakır (ör. `pe_i_can_has_debugger`).
- **check_bulk (#21)**: Bir çağrıda birden çok `sandbox_check` işlemi gerçekleştirir.
- **reference_retain_by_audit_token (#28)**: Sandbox denetimlerinde kullanılmak üzere bir denetim belirteci için başvuru oluşturur.
- **reference_release (#29)**: Daha önce tutulan bir denetim belirteci başvurusunu serbest bırakır.
- **rootless_allows_task_for_pid (#30)**: `task_for_pid` işlemine izin verilip verilmediğini doğrular (`csr` denetimlerine benzer).
- **rootless_whitelist_push (#31)**: (macOS) Sistem Bütünlüğü Koruması (SIP) bildirim dosyasını uygular.
- **rootless_whitelist_check (preflight) (#32)**: SIP bildirim dosyasını yürütmeden önce denetler.
- **rootless_protected_volume (#33)**: (macOS) Bir diske veya bölüme SIP korumalarını uygular.
- **rootless_mkdir_protected (#34)**: Bir dizin oluşturma sürecine SIP/DataVault koruması uygular.

## Sandbox.kext

iOS'ta, değiştirilmesini önlemek için çekirdek uzantısının `__TEXT.__const` bölümünde **tüm profilleri sabit kodla içerdiğini** unutmayın. Aşağıda çekirdek uzantısındaki ilgi çekici işlevlerden bazıları verilmiştir:

- **`hook_policy_init`**: `mpo_policy_init` işlevine kanca ekler ve `mac_policy_register` çağrısından sonra çağrılır. Sandbox'ın başlatma işlemlerinin çoğunu gerçekleştirir. Ayrıca SIP'yi başlatır.
- **`hook_policy_initbsd`**: `security.mac.sandbox.sentinel`, `security.mac.sandbox.audio_active` ve ( `PE_i_can_has_debugger` ile başlatılmışsa) `security.mac.sandbox.debug_mode` kaydını yaparak sysctl arayüzünü kurar.
- **`hook_policy_syscall`**: İlk bağımsız değişkeni "Sandbox", ikinci bağımsız değişkeni ise işlemi belirten kod olacak şekilde `mac_syscall` tarafından çağrılır. İstenen koda göre çalıştırılacak kodu bulmak için bir switch kullanılır.

### <span class="translation-source-anchor" id="macf-hooks"></span>MACF Kancaları

**`Sandbox.kext`** , MACF aracılığıyla yüzden fazla kanca kullanır. Kancaların çoğu, işlem yapılabiliyorsa eyleme izin veren bazı basit durumları denetler; aksi takdirde MACF'den alınan **kimlik bilgileri** ni, gerçekleştirilecek **işleme** karşılık gelen bir sayıyı ve çıktı için bir **arabellek** i kullanarak **`cred_sb_evalutate`** işlevini çağırırlar.<sup>[[1]](#references)</sup>

Buna iyi bir örnek, **`mmap`** işlevine kanca ekleyen **`_mpo_file_check_mmap`** işlevidir. Bu işlev, yeni belleğin yazılabilir olup olmadığını denetlemeye başlar (yazılabilir değilse yürütmeye izin verir); ardından belleğin dyld paylaşılan önbelleği için kullanılıp kullanılmadığını denetler ve kullanılıyorsa yürütmeye izin verir. Son olarak, ek izin denetimleri gerçekleştirmek için **`sb_evaluate_internal`** işlevini (veya sarmalayıcılarından birini) çağırır.

Ayrıca, Sandbox'ın kullandığı yüzlerce kanca arasından özellikle ilgi çekici üç tanesi vardır:

- `mpo_proc_check_for`: Profili gerektiğinde ve daha önce uygulanmamışsa uygular.
- `mpo_vnode_check_exec`: Bir süreç ilişkili ikili dosyayı yüklediğinde çağrılır; ardından profil denetimi ve SUID/SGID yürütmelerini yasaklayan bir denetim yapılır.
- `mpo_cred_label_update_execve`: Etiket atanırken çağrılır. İkili dosya tamamen yüklenmiş ancak henüz yürütülmemişken çağrıldığı için en uzun işlevidir. Sandbox nesnesi oluşturma, sandbox yapısını kauth kimlik bilgilerine ekleme ve mach portlarına erişimi kaldırma gibi işlemleri gerçekleştirir...

**`_cred_sb_evalutate`** , **`sb_evaluate_internal`** üzerinde bir sarmalayıcıdır; bu işlev, iletilen kimlik bilgilerini alır ve ardından değerlendirmeyi genellikle **`eval`** işlevini kullanarak tüm süreçlere varsayılan olarak uygulanan **platform profilini** ve ardından **belirli sürecin profilini** değerlendirir. Platform profilinin macOS'taki **SIP** 'nin ana bileşenlerinden biri olduğunu unutmayın.

## Sandboxd

Sandbox ayrıca, `com.apple.sandboxd` XPC Mach hizmetini sunan ve çekirdek uzantısının iletişim kurmak için kullandığı özel 14 numaralı bağlantı noktasını (`HOST_SEATBELT_PORT`) bağlayan bir kullanıcı arka plan programına sahiptir. MIG kullanarak bazı işlevler sunar.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [XNU — `security/mac_policy.h` (Sandbox kext'inin kaydettiği MACF kancaları)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`__mac_syscall`, `__sandbox_ms`'in arkasındaki giriş noktası)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [`sandbox_init(3)` man sayfası](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple Developer — Uygulama Korumalı Alanı](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Apple Sandbox Kılavuzu v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Mac korumalı alanından kaçış](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Office365 macOS Korumalı Alanından Kaçış](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG - Apple Korumalı Alanı: Bataklığın Derinliklerine - Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
