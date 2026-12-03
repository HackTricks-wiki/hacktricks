# <span class="translation-source-anchor" id="macos---amfi---applemobilefileintegrity"></span>macOS - AMFI - Apple Mobil Dosya Bütünlüğü

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="applemobilefileintegritykext-and-amfid"></span>AppleMobileFileIntegrity.kext ve amfid

Sistemde çalışan kodun bütünlüğünü sağlamaya odaklanır ve XNU'nun kod imzası doğrulamasının arkasındaki mantığı sağlar. Ayrıca yetkileri denetleyebilir ve hata ayıklamaya izin verme veya görev portlarını edinme gibi hassas işleri gerçekleştirebilir.

Ayrıca bazı işlemler için kext, kullanıcı alanında çalışan `/usr/libexec/amfid` arka plan hizmetiyle iletişim kurmayı tercih eder. Bu güven ilişkisi çeşitli jailbreak'lerde kötüye kullanılmıştır.

Son macOS sürümlerinde AMFI artık diskte bağımsız bir kext olarak kolayca sunulmadığından, tersine mühendislik genellikle `/System/Library/Extensions` içinde gezinmek yerine **kernelcache** veya **KDK** üzerinde çalışmayı gerektirir.

AMFI, **MACF** ilkelerini kullanır ve başlatıldığı anda kancalarını kaydeder. Ayrıca yüklenmesinin engellenmesi veya kaldırılması çekirdek paniğine yol açabilir. Bununla birlikte AMFI'yi etkisizleştirmeye olanak tanıyan bazı önyükleme bağımsız değişkenleri vardır:

- `amfi_unrestricted_task_for_pid`: task_for_pid çağrısının gerekli yetkiler olmadan yapılmasına izin verir
- `amfi_allow_any_signature`: Herhangi bir kod imzasına izin verir
- `cs_enforcement_disable`: Kod imzası zorunluluğunu sistem genelinde devre dışı bırakmak için kullanılan bağımsız değişken
- `amfi_prevent_old_entitled_platform_binaries`: Yetkileri olan platform ikili dosyalarını geçersiz kılar
- `amfi_get_out_of_my_way`: amfi'yi tamamen devre dışı bırakır

Kaydettiği MACF ilkelerinden bazıları şunlardır:<sup>[[1]](#references)</sup>

- **`cred_check_label_update_execve:`** Etiket güncellemesi gerçekleştirilir ve 1 döndürülür
- **`cred_label_associate`**: AMFI'nin mac etiket yuvasını etiketle günceller
- **`cred_label_destroy`**: AMFI'nin mac etiket yuvasını kaldırır
- **`cred_label_init`**: AMFI'nin mac etiket yuvasına 0 taşır
- **`cred_label_update_execve`:** İşlemin etiketleri değiştirmesine izin verilip verilmemesi gerektiğini belirlemek için yetkilerini denetler.
- **`file_check_mmap`:** mmap'in bellek edinip onu yürütülebilir olarak ayarlayıp ayarlamadığını denetler. Böyle bir durumda kitaplık doğrulamasının gerekli olup olmadığını kontrol eder ve gerekiyorsa kitaplık doğrulama işlevini çağırır.
- **`file_check_library_validation`**: Diğer şeylerin yanı sıra, bir platform ikili dosyasının başka bir platform ikili dosyasını yükleyip yüklemediğini veya işlemin ve yeni yüklenen dosyanın aynı TeamID'ye sahip olup olmadığını denetleyen kitaplık doğrulama işlevini çağırır. Bazı yetkiler herhangi bir kitaplığın yüklenmesine de izin verir.
- **`policy_initbsd`**: Güvenilir NVRAM anahtarlarını ayarlar
- **`policy_syscall`**: İkili dosyanın kısıtlanmamış segmentlere sahip olup olmadığı veya ortam değişkenlerine izin verilip verilmeyeceği gibi DYLD ilkelerini denetler... Bu işlev, bir işlem `amfi_check_dyld_policy_self()` aracılığıyla başlatıldığında da çağrılır.
- **`proc_check_inherit_ipc_ports`**: Bir işlem yeni bir ikili dosya çalıştırdığında, işlemin görev portu üzerinde SEND haklarına sahip diğer işlemlerin bu hakları koruyup korumaması gerektiğini denetler. Platform ikili dosyalarına izin verilir; `get-task-allow` yetkisi buna izin verir; `task_for_pid-allow` yetkilerine izin verilir ve aynı TeamID'ye sahip ikili dosyalar kabul edilir.
- **`proc_check_expose_task`**: Yetkileri uygular
- **`amfi_exc_action_check_exception_send`**: Hata ayıklayıcıya bir istisna iletisi gönderilir
- **`amfi_exc_action_label_associate & amfi_exc_action_label_copy/populate & amfi_exc_action_label_destroy & amfi_exc_action_label_init & amfi_exc_action_label_update`**: İstisna işleme sırasında yaşam döngüsü etiketleri (hata ayıklama)
- **`proc_check_get_task`**: Diğer işlemlerin görev bağlantı noktasını almasına izin veren `get-task-allow` ve işlemin diğer işlemlerin görev bağlantı noktalarını almasına izin veren `task_for_pid-allow` gibi yetkileri denetler. Bunlardan hiçbiri yoksa izin verilip verilmediğini denetlemek için `amfid permitunrestricteddebugging` çağrısını yapar.
- **`proc_check_mprotect`**: `VM_PROT_TRUSTED` bayrağıyla `mprotect` çağrılırsa işlemi reddeder; bu bayrak, bölgenin geçerli bir kod imzası varmış gibi ele alınması gerektiğini belirtir.
- **`vnode_check_exec`**: Yürütülebilir dosyalar belleğe yüklendiğinde çağrılır ve sayfalardan herhangi biri geçersiz hâle gelirse işlemi sonlandıracak olan `cs_hard | cs_kill` ayarını yapar<sup>[[2]](#references)</sup>
- **`vnode_check_getextattr`**: macOS: `com.apple.root.installed` ve `isVnodeQuarantined()` öğelerini denetler
- **`vnode_check_setextattr`**: get ile aynıdır; ayrıca com.apple.private.allow-bless ve internal-installer-equivalent yetkileri gerekir
- **`vnode_check_signature`**: Yetkileri, güven önbelleğini ve `amfid` öğesini kullanarak kod imzasını denetlemek için XNU'yu çağıran kod<sup>[[3]](#references)</sup>
- **`proc_check_run_cs_invalid`**: `ptrace()` çağrılarını (`PT_ATTACH` ve `PT_TRACE_ME`) yakalar. `get-task-allow`, `run-invalid-allow` ve `run-unsigned-code` yetkilerinden herhangi birinin olup olmadığını denetler; hiçbiri yoksa hata ayıklamaya izin verilip verilmediğini denetler.
- **`proc_check_map_anon`**: mmap, **`MAP_JIT`** bayrağıyla çağrılırsa AMFI, `dynamic-codesigning` yetkisini denetler.

`AMFI.kext` diğer çekirdek uzantıları için de bir API sunar ve bağımlılıklarını şu komutla bulmak mümkündür:

```bash
kextstat | grep " 19 " | cut -c2-5,50- | cut -d '(' -f1
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
   8   com.apple.kec.corecrypto
  19   com.apple.driver.AppleMobileFileIntegrity
  22   com.apple.security.sandbox
  24   com.apple.AppleSystemPolicy
  67   com.apple.iokit.IOUSBHostFamily
  70   com.apple.driver.AppleUSBTDM
  71   com.apple.driver.AppleSEPKeyStore
  74   com.apple.iokit.EndpointSecurity
  81   com.apple.iokit.IOUserEthernet
 101   com.apple.iokit.IO80211Family
 102   com.apple.driver.AppleBCMWLANCore
 118   com.apple.driver.AppleEmbeddedUSBHost
 134   com.apple.iokit.IOGPUFamily
 135   com.apple.AGXG13X
 137   com.apple.iokit.IOMobileGraphicsFamily
 138   com.apple.iokit.IOMobileGraphicsFamily-DCP
 162   com.apple.iokit.IONVMeFamily
```

## amfid

Bu, `AMFI.kext`'in kullanıcı modunda kod imzalarını denetlemek için kullandığı, kullanıcı modunda çalışan arka plan programıdır.\
`AMFI.kext`'in arka plan programıyla iletişim kurması için `HOST_AMFID_PORT` bağlantı noktası üzerinden Mach iletilerini kullanır; bu, özel `18` numaralı bağlantı noktasıdır.

macOS'te kök işlemlerin artık özel bağlantı noktalarını ele geçirmesinin mümkün olmadığını unutmayın; bu bağlantı noktaları `SIP` tarafından korunur ve bunlara yalnızca launchd erişebilir. iOS'te ise yanıtı gönderen işlemin `amfid` için sabit kodlanmış CDHash değerine sahip olduğu denetlenir.

`amfid`'den bir ikili dosyayı denetlemesi istendiği anı ve verdiği yanıtı, hata ayıklama yapıp `mach_msg` içinde bir kesme noktası ayarlayarak görmek mümkündür.

Özel bağlantı noktası üzerinden bir ileti alındığında, her işlevi çağrıldığı işleve yönlendirmek için **MIG** kullanılır. Ana işlevler tersine mühendislikle çözümlenmiş ve kitapta açıklanmıştır.

### <span class="translation-source-anchor" id="dyld-policy-and-library-validation"></span>DYLD politikası ve kitaplık doğrulaması

Güncel `dyld` sürümleri, sürecin `DYLD_*` yol değişkenlerini, araya girme işlemlerini, yedek yolları ve gömülü değişkenleri kullanıp kullanamayacağını ya da başarısız kitaplık eklemelerini tolere edip edemeyeceğini AMFI'ye sormak için `configureProcessRestrictions()` içinden çok erken bir aşamada `amfi_check_dyld_policy_self()` çağrısını yapar. Bu nedenle, bir enjeksiyon yüzeyini incelerken yalnızca Mach-O yükleme komutlarını incelemek yeterli değildir: AMFI'nin `dyld` politikasına dönüştüreceği yetkileri ve çalışma zamanı bayraklarını da incelemeniz gerekir.

Uygulanabilir bir inceleme döngüsü şöyledir:

```bash
BIN=/path/to/app/Contents/MacOS/binary

# Interesting AMFI-related entitlements
codesign -d --entitlements :- "$BIN" 2>&1 | \
  egrep "disable-library-validation|clear-library-validation|allow-dyld-environment-variables|allow-jit|allow-unsigned-executable-memory|disable-executable-page-protection|get-task-allow"

# Runtime flags / TeamID / hardened-runtime metadata
codesign -dvvv "$BIN" 2>&1 | egrep "TeamIdentifier=|Runtime Version|flags="
```

Güncel macOS sürümlerinde birçok Apple ikili dosyası artık doğrudan `com.apple.security.cs.disable-library-validation` taşımıyor; bunun yerine `com.apple.private.security.clear-library-validation` ile dağıtılıyor. Bu durumda kitaplık doğrulaması `execve` sırasında devre dışı bırakılmaz: süreç kendi üzerinde `csops(..., CS_OPS_CLEAR_LV, ...)` çağrısını yapmalıdır ve XNU bu işleme yalnızca söz konusu yetki mevcut olduğunda çağrıyı yapan süreç için izin verir. Saldırgan bakış açısından bu önemlidir; çünkü hedef, LV'yi açıkça temizleyen kod yoluna ulaşana **kadar** (örneğin, isteğe bağlı eklentileri yüklemeden hemen önce) enjekte edilebilir hâle gelmeyebilir.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="provisioning-profiles"></span>Hazırlama Profilleri

Bir hazırlama profili, kodu imzalamak için kullanılabilir. Kodu imzalamak ve test etmek için kullanılabilen **Geliştirici** profilleri ve tüm aygıtlarda kullanılabilen **Kurumsal** profiller vardır.

Bir uygulama Apple Store'a gönderildikten sonra onaylanırsa Apple tarafından imzalanır ve hazırlama profiline artık gerek kalmaz.

Bir profil genellikle `.mobileprovision` veya `.provisionprofile` uzantısını kullanır ve şu komutla dökümlenebilir:

```bash
openssl asn1parse -inform der -in /path/to/profile

# Or

security cms -D -i /path/to/profile
```

Bazen sertifika olarak adlandırılsalar da bu hazırlama profilleri bir sertifikadan fazlasını içerir:

- **AppIDName:** Uygulama Tanımlayıcısı
- **AppleInternalProfile**: Bunun bir Apple dahili profili olduğunu belirtir
- **ApplicationIdentifierPrefix**: AppIDName'in önüne eklenir (TeamIdentifier ile aynıdır)
- **CreationDate**: `YYYY-MM-DDTHH:mm:ssZ` biçiminde tarih
- **DeveloperCertificates**: Base64 verisi olarak kodlanmış (genellikle bir) sertifika dizisi
- **Entitlements**: Bu profile izin verilen yetkiler
- **ExpirationDate**: `YYYY-MM-DDTHH:mm:ssZ` biçiminde sona erme tarihi
- **Name**: Uygulama adı; AppIDName ile aynıdır
- **ProvisionedDevices**: Bu profilin geçerli olduğu UDID'lerin dizisi (geliştirici sertifikaları için)
- **ProvisionsAllDevices**: Bir boole değeri (kurumsal sertifikalarda true)
- **TeamIdentifier**: Uygulamalar arası etkileşim amacıyla geliştiriciyi tanımlamak için kullanılan alfasayısal dizelerin (genellikle bir) dizisi
- **TeamName**: Geliştiriciyi tanımlamak için kullanılan, insanlar tarafından okunabilir bir ad
- **TimeToLive**: Sertifikanın geçerlilik süresi (gün olarak)
- **UUID**: Bu profil için Evrensel Benzersiz Tanımlayıcı
- **Version**: Şu anda 1 olarak ayarlanmıştır

Entitlements girdisinin kısıtlı bir yetki kümesi içereceğini ve Apple'a özel yetkilerin verilmesini önlemek için hazırlama profilinin yalnızca bu belirli yetkileri sağlayabileceğini unutmayın.

Profillerin genellikle `/var/MobileDeviceProvisioningProfiles` konumunda bulunduğunu ve **`security cms -D -i /path/to/profile`** komutuyla kontrol edilebileceğini unutmayın.

## **libmis.dylib**

Bu, `amfid`'nin bir şeye izin verip vermeyeceğini sormak için çağırdığı harici kitaplıktır. Geçmişte jailbreak işlemlerinde, her şeye izin veren arka kapılı bir sürümü çalıştırılarak kötüye kullanılmıştır.

macOS'te bu, `MobileDevice.framework` içindedir.

## <span class="translation-source-anchor" id="amfi-trust-caches"></span>AMFI Güven Önbellekleri

Güven önbellekleri yalnızca iOS'a özgü bir kavram değildir. Modern macOS'te, özellikle **Apple silicon** üzerinde, statik güven önbelleği ve yüklenebilir güven önbellekleri Güvenli Önyükleme zincirinin bir parçasıdır. Bir Mach-O'nun **CodeDirectory karması** burada bulunduğunda AMFI, başlatma sırasında ek özgünlük denetimleri yapmadan ona **platform ayrıcalığı** tanıyabilir. Bu aynı zamanda Apple'ın platform ikililerini belirli bir işletim sistemi sürümüne kilitleyebileceği ve Apple tarafından imzalanmış eski ikililerin daha yeni sistemlerde yeniden kullanılmasını önleyebileceği anlamına gelir.<sup>[[6]](#references)</sup>

Yeni macOS sürümlerinde güven önbelleği meta verileri **başlatma kısıtlamalarına** da bağlıdır; bu nedenle kopyalanmış sistem uygulamaları ve yanlış üst süreçten/konumdan başlatılan ikililer, Apple tarafından hâlâ imzalanmış olsalar bile AMFI tarafından reddedilebilir. Ayrıntılı çıkarma ve tersine mühendislik iş akışı şu kaynakta ele alınmıştır:

{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

iOS ve jailbreak araştırmalarında, gelişigüzel imzalanmış ikilileri beyaz listeye almak için kullanılan geleneksel **yüklenebilir güven önbellekleri** modeline hâlâ rastlayabilirsiniz.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [XNU — `security/mac_policy.h` (AMFI'nin kaydettiği MACF ilke işlemleri; `mpo_policy_syscall` dâhil)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `osfmk/kern/cs_blobs.h` (AMFI'nin ayarladığı `CS_*` kod imzalama bayrakları)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [3] [XNU — `bsd/kern/ubc_subr.c` (kod imzası blob'larının ayrıştırılması ve doğrulanması)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/ubc_subr.c)
- [4] [XNU — `bsd/sys/codesign.h` (`CS_OPS_*` işlemleri ve `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [5] [XNU — `bsd/kern/kern_proc.c` (`csops` / `CS_OPS_CLEAR_LV` işleyicisi)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [6] [Apple Platform Güvenliği Kılavuzu — Güven önbellekleri](https://support.apple.com/guide/security/trust-caches-sec7d38fbf97/web)

{{#include ../../../banners/hacktricks-training.md}}
