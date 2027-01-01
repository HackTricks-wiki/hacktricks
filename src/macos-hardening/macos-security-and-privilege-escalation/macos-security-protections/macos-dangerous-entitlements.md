# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>macOS Tehlikeli Yetkiler ve TCC İzinleri

{{#include ../../../banners/hacktricks-training.md}}

Yetkiler, işletim sisteminin imzalı koda tanıdığı özellikleri ve güvenlik istisnalarını belirtir. Aşağıdaki girdiler, saldırı odaklı incelemelerde özellikle yararlı olanlara odaklanır.<sup>[[13]](#references)</sup>

> [!WARNING]
> **`com.apple.*` yalnızca Apple'a özgü bir ad alanı değildir.** macOS'te `com.apple.security.get-task-allow` dâhil genel App Sandbox ve Hardened Runtime yetkileri, bir hazırlık profili olmadan da talep edilebilir. Kısıtlı yetkilere, profilin yetki izin listesi aracılığıyla izin verilmelidir. Kurumsal imzalama, tek başına rastgele kısıtlı yetkilere izin vermez. İmzayla talep edilen yetkileri, hazırlık profiliyle izin verilenlerden ayırt edin.<sup>[[15]](#references)</sup>

Profil incelemesi için [AMFI hazırlık profilleri](macos-amfi-applemobilefileintegrity.md#provisioning-profiles) sayfasına bakın.

## <span class="translation-source-anchor" id="high"></span>Yüksek

### `com.apple.rootless.install.heritable`

**`com.apple.rootless.install.heritable`** yetkisi, bir sürecin **SIP'yi aşmasına** olanak tanır. Daha fazla bilgi için [buraya bakın](macos-sip.md#com.apple.rootless.install.heritable).

### **`com.apple.rootless.install`**

**`com.apple.rootless.install`** yetkisi, bir sürecin **SIP'yi aşmasına** olanak tanır. Daha fazla bilgi için [buraya bakın](macos-sip.md#com.apple.rootless.install).

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (önceden `task_for_pid-allow` olarak adlandırılıyordu)**

Bu yetki, bir sürecin çekirdek dışındaki **herhangi bir sürecin görev bağlantı noktasını** almasına olanak tanır. Daha fazla bilgi için [**buraya bakın**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.get-task-allow`

Bu, **hedef tarafındaki hata ayıklama iznidir**. Yetkili bir hata ayıklayıcının, Hardened Runtime aksi durumda bağlanmayı engellese bile sürecin görev bağlantı noktasını almasını sağlar. Bağlantı başarıyla kurulduğunda, hedefin güvenlik bağlamında belleğe erişim ve kod enjeksiyonu mümkün olur. Çağıranın yetkilendirmesi ve sanal alan kısıtlamaları önemini korur; bu yetki her sürece koşulsuz izin vermez.<sup>[[16]](#references)</sup>

[Hata ayıklanabilir süreçleri keşfetme ve görev bağlantı noktası üzerinden enjeksiyon](macos-code-signing-weaknesses-and-sandbox-escapes.md#debuggable-processes-get-task-allow) ile [Mach IPC](../macos-proces-abuse/macos-ipc-inter-process-communication/) sayfalarına bakın.

### `com.apple.security.cs.debugger`

Bu, **hata ayıklayıcı tarafındaki yetkidir**; her süreci hata ayıklama izni değildir. Bu yetki, imzasız kod ve `get-task-allow` yetkisine sahip üçüncü taraf uygulamalar gibi uygun hedefler için `task_for_pid()` kullanımına olanak tanır. Apple, root olmayan hata ayıklayıcılar için bir Geliştirici Araçları yetkilendirme istemini ve 10 saatlik bir yetkilendirme oturumunu belgeliyor.<sup>[[3]](#references)</sup>

Araştırmalar, sıkılaştırılmamış hedeflere bağlanmayı ve test edilen yapılandırmada `get-task-allow` yetkisine sahip hedeflere istem göstermeden bağlanmayı da ortaya koyuyor. **`get-task-allow` değerinin eksik olması, SIP koruması olduğu anlamına gelmez**: Sorunu tanılarken Hardened Runtime'ı, SIP'yi ve hata ayıklayıcı yetkilendirmesini birbirinden ayırın.<sup>[[16]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

Bu yetki, bir uygulamanın **ana yürütülebilir dosyayla aynı Team ID'ye sahip olmaları veya Apple tarafından imzalanmaları gerekmeksizin çerçeveleri, eklentileri ya da kitaplıkları yüklemesine** olanak tanır; bu nedenle bir saldırgan, kod enjekte etmek için keyfî bir kitaplık yüklemesinden yararlanabilir. Daha fazla bilgi için [**buraya bakın**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation).<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

Bu yetki, **`com.apple.security.cs.disable-library-validation`** yetkisine çok benzer; ancak kitaplık doğrulamasını **doğrudan devre dışı bırakmak** **yerine** , sürecin çalışma zamanında doğrulamayı devre dışı bırakmak için **bir `csops` sistem çağrısı yapmasına** olanak tanır.

Yetki adı, onu kullanan `csops` işleminin yanında XNU'da sabit kodlanmıştır:<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

`CS_OPS_CLEAR_LV` işleminin (`bsd/kern/kern_proc.c`) çekirdek işleyicisi, bu temel işlemin kapsamının ne kadar dar olduğunu açıkça gösterir:<sup>[[2]](#references)</sup>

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

Dolayısıyla bu işlem:

- **Yalnızca macOS'ta** kullanılabilir (diğer tüm platformlarda `ENOTSUP`).
- Yalnızca **kendisi** üzerinde çalışır (`forself == 1`) — bununla başka bir sürecin kitaplık doğrulamasını kaldıramazsınız.
- Sürecin gerçekten **bu yetkiye sahip** olmasını gerektirir; süreç `CS_INSTALLER` olarak işaretlenmişse veya bir alt sistem kök yolu altında çalışıyorsa işlemi reddeder.
- Sürecin kod imzalama bayraklarından **`CS_REQUIRE_LV | CS_FORCED_LV`** değerlerini temizler.

XNU yorumu, amaçlanan kullanım durumunu ve bunun bir saldırgan için neden ilgi çekici olduğunu açıklar:

> Bu seçenek, çalışan bir süreçten kitaplık doğrulamasını kaldırmak için kullanılır. Bir programın güvenilmeyen kitaplıkları yüklemesi gerektiğinde eklenti mimarilerinde kullanılır. [...] Bir süreç güvenilmeyen kitaplığı yükledikten sonra, gelecekte kitaplık doğrulamasına güvenmek etkili olmayacaktır.

Başka bir deyişle, **bu yetkilendirmeyi taşıyan her ikili dosya bir dylib enjeksiyonu hedefidir**: `CS_REQUIRE_LV` kaldırıldıktan sonra içinde kod çalıştırın (ya da eklentinizi yüklemesini sağlayın); böylece ana makine sürecinin yapmasına izin verilen her şeyi siz de yapabilirsiniz.

### `com.apple.security.cs.allow-dyld-environment-variables`

Bu Hardened Runtime istisnası, `dyld`'nin `DYLD_*` ortam değişkenlerini okumasını sağlar. Bu istisna, **kitaplık doğrulamasını devre dışı bırakmaz**: beklenen imzalama kimliğine sahip olmayan bir kitaplığın enjekte edilmesi için kitaplık doğrulamasının da devre dışı bırakılması gerekir. Bunu tek başına keyfî kitaplık enjeksiyonu sağlayan bir mekanizma olarak değil, `com.apple.security.cs.disable-library-validation` ile birlikte değerlendirin.<sup>[[5]](#references)</sup>

[Birleşik yetki enjeksiyonu iş akışına](macos-code-signing-weaknesses-and-sandbox-escapes.md#no-library-validation--dyld-environment) ve [DYLD enjeksiyon kısıtlamalarına](../macos-proces-abuse/macos-library-injection/#dyld_insert_libraries) bakın.

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` veya `com.apple.rootless.storage`.`TCC`

[**Bu bloga göre**](https://objective-see.org/blog/blog_0x4C.html) **ve** [**bu bloga göre**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), bu yetkilendirmeler bir sürecin **TCC** veritabanını **değiştirmesine** olanak tanır.<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>Yetkilendirme hakları: **`system.install.apple-software`** ve **`system.install.apple-software.standard-user`**

Bu Authorization Services hakları, Apple tarafından sağlanan yazılımların yüklenmesini yönetir. Bunları edinme yetkisi olan bir süreç, olağan yetkilendirme akışını atlayabilir; bu, **yetki yükseltme** için faydalı olabilir.<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

**Çekirdekten bir çekirdek uzantısı yüklemesini** istemek için gereken yetkilendirme.

### **`com.apple.private.icloud-account-access`**

**`com.apple.private.icloud-account-access`** yetkilendirmesi, **`com.apple.iCloudHelper`** XPC hizmetiyle iletişim kurulmasını sağlar; bu hizmet **iCloud belirteçlerini sağlar**.

**iMovie** ve **Garageband** bu yetkilendirmeye sahipti.

Bu yetkilendirme sayesinde **iCloud belirteçlerinin alınması** açığından yararlanma hakkında daha fazla **bilgi** için şu konuşmaya bakın: [**#OBTS v5.0: "Mac'inizde Olan Mac'inizde Kalır mı, Apple'ın iCloud'unda mı?!" - Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

TODO: Bunun ne yapılmasına olanak tanıdığını bilmiyorum.

### `com.apple.private.apfs.revert-to-snapshot`

TODO: [**Bu raporda**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/), bu yetkilendirmenin yeniden başlatmanın ardından SSV korumalı içerikleri güncellemek için kullanılabileceği belirtiliyor. Nasıl yapıldığını biliyorsanız lütfen bir PR gönderin!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

TODO: [**Aynı raporda**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/), mühürlü bir anlık görüntü oluşturmanın yeniden başlatmanın ardından SSV korumalı içerikleri güncellemek için kullanılabileceği belirtiliyor. Nasıl yapıldığını biliyorsanız lütfen bir PR gönderin!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

Bu yetkilendirme, uygulamanın erişebildiği **anahtar zinciri** gruplarını listeler:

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

Sahip olabileceğiniz en yüksek TCC izinlerinden biri olan **Tam Disk Erişimi** izinlerini verir.

### **`kTCCServiceAppleEvents`**

Uygulamanın, genellikle **görevleri otomatikleştirmek** için kullanılan diğer uygulamalara etkinlik göndermesine olanak tanır. Diğer uygulamaları denetleyerek, onlara verilmiş izinleri kötüye kullanabilir.

Örneğin, kullanıcının parolasını sormalarını sağlayabilir:

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

Ya da **keyfi eylemler** gerçekleştirmelerini sağlayabilir.

### **`kTCCServiceEndpointSecurityClient`**

Diğer izinlerin yanı sıra, **kullanıcının TCC veritabanına yazmaya** olanak tanır.

### **`kTCCServiceSystemPolicySysAdminFiles`**

Bir kullanıcının ana klasör yolunu değiştiren **`NFSHomeDirectory`** özniteliğini **değiştirmeye** ve dolayısıyla **TCC'yi atlatmaya** olanak tanır.

### **`kTCCServiceSystemPolicyAppBundles`**

Uygulama paketinin (app.app içinde) içindeki dosyaları değiştirmeye olanak tanır; bu işlem **varsayılan olarak yasaktır**.

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

Bu erişime kimlerin sahip olduğunu _Sistem Ayarları_ > _Gizlilik ve Güvenlik_ > _Uygulama Yönetimi_ bölümünden kontrol edebilirsiniz.

### `kTCCServiceAccessibility`

İşlem, **macOS erişilebilirlik özelliklerini kötüye kullanabilir**; bu da örneğin tuşlara basabileceği anlamına gelir. Böylece Finder gibi bir uygulamayı denetlemek için erişim isteyebilir ve bu izni veren iletişim kutusunu onaylayabilir.

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Trustcache/CDhash ile ilgili yetkilendirmeler

Apple ikililerinin eski sürümlerinin çalıştırılmasını engelleyen Trustcache/CDhash korumalarını atlamak için kullanılabilecek bazı yetkilendirmeler vardır.

## <span class="translation-source-anchor" id="medium"></span>Orta

### `com.apple.security.cs.allow-jit`

Bu yetkilendirme, `MAP_JIT` bayrağını `mmap()` sistem işlevine ileterek bir işlemin **hem yazılabilir hem yürütülebilir bellek oluşturmasına** olanak tanır. Daha fazla bilgi için [**buraya**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit) göz atın.<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

Bu yetkilendirme, **C kodunu geçersiz kılmaya veya yamalamaya**, uzun süredir kullanımdan kaldırılmış olan **`NSCreateObjectFileImageFromMemory`** işlevini (temelde güvenli değildir) ya da **DVDPlayback** çerçevesini kullanmaya olanak tanır. Daha fazla bilgi için [**buraya**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory) göz atın.<sup>[[11]](#references)</sup>

> [!CAUTION]
> Bu yetkilendirmenin eklenmesi, uygulamanızı bellek güvenliği sağlamayan programlama dillerindeki yaygın güvenlik açıklarına maruz bırakır. Uygulamanızın bu istisnaya gerçekten ihtiyacı olup olmadığını dikkatlice değerlendirin.

### `com.apple.security.cs.disable-executable-page-protection`

Bu yetki, yürütülebilir bellek için kod imzalama korumalarını devre dışı bırakarak uygulamanın diskteki yürütülebilir dosyalarının **normalde zorunlu olan sonlandırma olmadan** değiştirilmesine olanak tanır. Ayrıca `allow-unsigned-executable-memory` yetkisini de kapsar, ancak **kitaplık doğrulamasını devre dışı bırakmaz**. Yürütülebilir kodun değiştirilmesini ve yabancı bir dylib yüklenmesini ayrı denetimler olarak ele alın.<sup>[[12]](#references)</sup>

> [!CAUTION]
> Yürütülebilir Bellek Korumasını Devre Dışı Bırakma Yetkilendirmesi, uygulamanızdan temel bir güvenlik korumasını kaldıran ve saldırganların uygulamanızın yürütülebilir kodunu fark edilmeden yeniden yazabilmesini sağlayan aşırı kapsamlı bir yetkilendirmedir. Mümkünse daha dar kapsamlı yetkilendirmeleri tercih edin.

### `com.apple.security.cs.allow-relative-library-loads`

YAPILACAK

### `com.apple.private.nullfs_allow`

Bu yetkilendirme, varsayılan olarak yasak olan bir nullfs dosya sistemini bağlamaya olanak tanır. Araç: [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master).

### `kTCCServiceAll`

Bu blog yazısına göre, bu TCC izni genellikle şu biçimde bulunur:

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

İşlemin **tüm TCC izinlerini istemesine** olanak tanır.

### **`kTCCServicePostEvent`**

`CGEventPost()` aracılığıyla sistem genelinde **sahte klavye ve fare olayları göndermeye** olanak tanır. Bu izne sahip bir işlem, herhangi bir uygulamada tuş vuruşlarını, fare tıklamalarını ve kaydırma olaylarını taklit edebilir; böylece masaüstünün **uzaktan denetlenmesini** sağlar.

`kTCCServiceAccessibility` veya `kTCCServiceListenEvent` ile birlikte kullanılması özellikle tehlikelidir; çünkü hem girdilerin okunmasına HEM DE girdi gönderilmesine olanak tanır.

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

Sistem genelinde **tüm klavye ve fare olaylarını yakalamaya** (girdi izleme / tuş kaydı) olanak tanır. Bir işlem, herhangi bir uygulamada yazılan tüm tuş vuruşlarını (parolalar, kredi kartı numaraları ve özel mesajlar dâhil) yakalamak için bir `CGEventTap` kaydedebilir.

Ayrıntılı istismar teknikleri için bkz.:

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

Ekran arabelleğini **okumaya** olanak tanır; böylece güvenli metin alanları da dâhil olmak üzere tüm uygulamaların ekran görüntüleri alınabilir ve ekran videoları kaydedilebilir. OCR ile birleştirildiğinde ekrandaki parolalar ve hassas veriler otomatik olarak çıkarılabilir.

> [!WARNING]
> macOS Sonoma'dan itibaren ekran yakalama, menü çubuğunda sürekli görünen bir göstergeyle belirtilir. Daha eski sürümlerde ekran kaydı tamamen gizli yapılabilir.

### **`kTCCServiceCamera`**

Dahili kameradan veya bağlı USB kameralardan **fotoğraf ve video çekmeye** olanak tanır. Kamera yetkisi verilmiş bir ikiliye kod enjekte edilmesi, gizli görsel gözetimi mümkün kılar.

### **`kTCCServiceMicrophone`**

Tüm giriş aygıtlarından **ses kaydetmeye** olanak tanır. Mikrofona erişimi olan arka plan hizmetleri, görünür bir uygulama penceresi olmadan sürekli ortam sesi gözetimi yapabilir.

### **`kTCCServiceLocation`**

Wi-Fi üçgenlemesi veya Bluetooth işaretçileri aracılığıyla aygıtın **fiziksel konumunu** sorgulamaya olanak tanır. Sürekli izleme; ev ve iş adreslerini, seyahat düzenlerini ve günlük rutinleri ortaya çıkarır.

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

**Kişiler** (adlar, e-postalar, telefonlar — hedefli kimlik avı için kullanışlı), **Takvim** (toplantı programları, katılımcı listeleri) ve **Fotoğraflar** (kişisel fotoğraflar, kimlik bilgileri içerebilecek ekran görüntüleri, konum meta verileri) erişimi.

TCC izinleri aracılığıyla kimlik bilgilerini tamamen ele geçirme teknikleri için bkz.:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>Sandbox ve Kod İmzalama Yetkilendirmeleri

### `com.apple.security.temporary-exception.mach-lookup.global-name`

**Sandbox geçici istisnaları** , sandbox'ın normalde engellediği sistem genelindeki Mach/XPC hizmetleriyle iletişime izin vererek App Sandbox'ı zayıflatır. Bu, **birincil sandbox kaçış ilkelidir** — güvenliği ihlal edilmiş, sandbox'a alınmış bir uygulama, ayrıcalıklı arka plan programlarına erişmek ve bunların XPC arayüzlerinden yararlanmak için mach-lookup istisnalarını kullanabilir.

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

Ayrıntılı istismar zinciri için: sandbox'a alınmış uygulama → mach-lookup istisnası → güvenlik açığı bulunan arka plan programı → sandbox'tan kaçış, bkz.:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

Bu Apple onaylı yetki, bir uzantının **kullanıcı alanı sürücüsü olarak çalışmasına** izin verir; genel bir çekirdek veya donanım erişimi izni değildir.<sup>[[17]](#references)</sup>

Belirli donanımlara erişim olduğu sonucuna varmadan önce ayrı USB ve PCI taşıma yetkilerini ve bunların aygıt eşleştirme sözlüklerini inceleyin.<sup>[[18]](#references)[[19]](#references)</sup>

Saldırı yüzeyini incelerken **sürücüyü** **istemci uygulamasından** ayırt edin. `com.apple.developer.driverkit.userclient-access`, istemcinin bağlanabileceği sürücüleri listeler. `com.apple.developer.driverkit.allow-any-userclient-access` yetkisine sahip bir sürücü, herhangi bir uygulamanın kullanıcı istemcisi olarak bağlanmasına izin verir. Erişilebilir olmak tek başına istismar edildiği anlamına gelmez: sürücünün kullanıcı istemcisi uygulamasında dışarıya açılan seçicileri ve skaler sayıların, yapı boyutlarının ve geri çağrıların doğrulanmasını inceleyin. `IOConnectCallMethod`, DriverKit kullanıcı alanı sürücüsüne ulaşabilir, dolayısıyla bu çağrının varlığı, hedefinin çekirdek kodu olduğunu kanıtlamaz.<sup>[[20]](#references)</sup>

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

Ayrıntılı IOKit/DriverKit istismarı için bkz.:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [XNU — `bsd/sys/codesign.h` (`CS_OPS_*` işlemleri ve `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c` (`csops` / `CS_OPS_CLEAR_LV` işleyicisi)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Geliştirici — Hata Ayıklama Aracı Yetkilendirmesi (`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Geliştirici — Kitaplık Doğrulamasını Devre Dışı Bırakma Yetkilendirmesi](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Geliştirici — DYLD Ortam Değişkenlerine İzin Verme Yetkilendirmesi](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934: TCC'yi Atlama](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — Müziği çal ve TCC'yi atla, yani CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: "Mac'inizde Olan, Apple'ın iCloud'unda mı Kalır?!" - Wojciech Regula (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [Apple'ın OTA Güncellemesinin Kabusu: İmza Doğrulamasını Atlatmak ve Çekirdeği Ele Geçirmek](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Geliştirici — JIT ile Derlenmiş Kodun Yürütülmesine İzin Verme Yetkilendirmesi (`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Geliştirici — İmzasız Yürütülebilir Belleğe İzin Verme Yetkilendirmesi](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Geliştirici — Yürütülebilir Bellek Korumasını Devre Dışı Bırakma Yetkilendirmesi](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple Geliştirici — Yetkilendirmeler](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Apple Geliştirici Arşivi — Yetkilendirme Hizmetleri Programlama Kılavuzu](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)
- [15] [Apple Developer — TN3125: Kod İmzalamanın İçinde: Hazırlık Profilleri](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [16] [AFINE — get-task-allow İzni Verilmeli mi?: macOS Güvenlik Analizi](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [17] [Apple Developer — DriverKit Yetkisi](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit)
- [18] [Apple Developer — DriverKit USB Taşıma Yetkisi](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.usb)
- [19] [Apple Developer — DriverKit PCI Taşıma Yetkisi](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.pci)
- [20] [Apple Developer — DriverKit uzantısı ile istemci uygulaması arasında iletişim kurma](https://developer.apple.com/documentation/driverkit/communicating-between-a-driverkit-extension-and-a-client-app)
{{#include ../../../banners/hacktricks-training.md}}
