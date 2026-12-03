# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>macOS Çekirdek Uzantıları ve Çekirdek Önbellekleri

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Temel Bilgiler

Çekirdek uzantıları (Kext'ler), ana işletim sistemine ek işlevsellik sağlayan, **doğrudan macOS çekirdek alanına yüklenen** **paketlerdir** ve **`.kext`** uzantısına sahiptir.

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>Kullanımdan kaldırılma durumu ve DriverKit / Sistem Uzantıları  
**macOS Catalina (10.15)** ile Apple, eski KPI'ların çoğunu *kullanımdan kaldırılmış* olarak işaretledi ve **kullanıcı alanında** çalışan **Sistem Uzantıları ve DriverKit** çerçevelerini kullanıma sundu. **macOS Big Sur (11)** sürümünden itibaren işletim sistemi, makine **Azaltılmış Güvenlik** modunda başlatılmadığı sürece, kullanımdan kaldırılmış KPI'lara dayanan üçüncü taraf kext'lerin yüklenmesini *reddeder* . Apple Silicon'da kext'leri etkinleştirmek için kullanıcının ayrıca şunları yapması gerekir:

1. **Kurtarma** modunda yeniden başlatın → *Başlangıç Güvenliği İzlencesi*.
2. **Azaltılmış Güvenlik** 'i seçin ve **“Tanımlanmış geliştiricilerden gelen çekirdek uzantılarının kullanıcı tarafından yönetilmesine izin ver”** seçeneğini işaretleyin.
3. Yeniden başlatın ve kext'i **Sistem Ayarları → Gizlilik ve Güvenlik** bölümünden onaylayın.

DriverKit/Sistem Uzantıları kullanılarak yazılan kullanıcı alanı sürücüleri, çökmeler veya bellek bozulması çekirdek alanı yerine korumalı bir süreçle sınırlı kaldığından, **saldırı yüzeyini önemli ölçüde azaltır** .<sup>[[1]](#references)</sup>  

> 📝 macOS Sequoia (15) ile Apple, eski ağ ve USB KPI'larından bazılarını tamamen kaldırdı; satıcılar için geriye dönük uyumlu tek çözüm, Sistem Uzantılarına geçiş yapmaktır.

### <span class="translation-source-anchor" id="requirements"></span>Gereksinimler

Açıkça görüldüğü üzere bu, **bir çekirdek uzantısının yüklenmesini karmaşıklaştıracak** kadar güçlüdür. Bir çekirdek uzantısının yüklenebilmesi için karşılaması gereken **gereksinimler** şunlardır:

- **Kurtarma moduna** girerken, çekirdek **uzantılarının yüklenmesine izin verilmelidir** :

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- Çekirdek uzantısı, yalnızca **Apple tarafından verilebilen** bir çekirdek kod imzalama sertifikasıyla **imzalanmalıdır**. Apple, şirketi ve buna neden ihtiyaç duyulduğunu ayrıntılı olarak inceleyecektir.
- Çekirdek uzantısı ayrıca **noter tasdikli** olmalıdır; Apple kötü amaçlı yazılım içerip içermediğini denetleyebilir.
- Ardından, çekirdek uzantısını **yükleyebilecek** kişi **root** kullanıcısıdır ve paketin içindeki dosyalar **root'a ait olmalıdır**.
- Yükleme işlemi sırasında paket, **root olmayan korumalı bir konumda** hazırlanmalıdır: `/Library/StagedExtensions` (`com.apple.rootless.storage.KernelExtensionManagement` yetkisi gerekir).
- Son olarak, yüklemeye çalışırken kullanıcıya bir [**onay isteği gösterilir**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html) ve isteğin kabul edilmesi durumunda yüklenebilmesi için bilgisayarın **yeniden başlatılması** gerekir.

### <span class="translation-source-anchor" id="loading-process"></span>Yükleme süreci

Catalina'da süreç şöyleydi: **doğrulama** işleminin **kullanıcı alanında** gerçekleştiğini belirtmek ilginçtir. Ancak yalnızca **`com.apple.private.security.kext-management`** yetkisine sahip uygulamalar, **çekirdekten bir uzantı yüklemesini isteyebilir**: `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. **`kextutil`** CLI, bir uzantıyı yüklemek için **doğrulama** sürecini **başlatır**
   - **`kextd`** ile bir **Mach hizmeti** üzerinden iletişim kurar.
2. **`kextd`** **imza** gibi çeşitli şeyleri kontrol eder
   - Uzantının **yüklenip yüklenemeyeceğini** **kontrol etmek** için **`syspolicyd`** ile iletişim kurar.
3. Uzantı daha önce yüklenmemişse **`syspolicyd`** **kullanıcıya** bir **istem** gösterir.
   - **`syspolicyd`** sonucu **`kextd`**'ye bildirir
4. Son olarak **`kextd`** , uzantıyı **yüklemesi için çekirdeğe talimat verebilir**

**`kextd`** kullanılamıyorsa **`kextutil`** aynı kontrolleri gerçekleştirebilir.

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>Listeleme ve yönetim (yüklenmiş kext'ler)

`kextstat` geçmişte kullanılan araçtı, ancak macOS'un güncel sürümlerinde **kullanımdan kaldırılmıştır** . Modern arayüz **`kmutil`**'dir:

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

Eski sözdizimi başvuru amacıyla hâlâ kullanılabilir:

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

`kmutil inspect`, bir Çekirdek Koleksiyonu'nun (KC) **içeriğini dökmek** veya bir kext'in tüm sembol bağımlılıklarını çözdüğünü doğrulamak için de kullanılabilir:

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## Kernelcache

> [!CAUTION]
> Çekirdek uzantılarının `/System/Library/Extensions/` içinde bulunması beklense de bu klasöre giderseniz **hiçbir ikili dosya bulamazsınız**. Bunun nedeni **kernelcache** 'tir; bir `.kext`'i tersine mühendislik etmek için onu edinmenin bir yolunu bulmanız gerekir.

**kernelcache** , temel aygıt **sürücüleri** ve **çekirdek uzantılarıyla** birlikte **önceden derlenmiş ve bağlantılanmış XNU çekirdeği sürümüdür**. **Sıkıştırılmış** biçimde saklanır ve önyükleme işlemi sırasında bellekte açılır. Kernelcache, çalıştırılmaya hazır bir çekirdek sürümüyle önemli sürücüleri hazır bulundurarak **daha hızlı önyükleme süresi** sağlar; böylece bu bileşenleri önyükleme sırasında dinamik olarak yüklemek ve bağlantılamak için harcanacak zaman ve kaynaklar azalır.

Kernelcache'in başlıca faydaları **yükleme hızı** ve tüm modüllerin önceden bağlanmış olmasıdır (yükleme sırasında gecikme olmaz). Ayrıca tüm modüller önceden bağlandıktan sonra KXLD bellekten kaldırılabilir; böylece **XNU yeni KEXT'ler yükleyemez.**

> [!TIP]
> [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) aracı, Apple'ın AEA (Apple Encrypted Archive / AEA asset) kapsayıcılarının şifresini çözer — Apple'ın OTA varlıkları ve bazı IPSW bileşenleri için kullandığı şifreli kapsayıcı biçimi — ve sağlanan aastuff araçlarıyla çıkarabileceğiniz temel .dmg/varlık arşivini oluşturabilir.


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>Yerel kernelcache
  
iOS'te **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** konumunda bulunur; macOS'te şu komutla bulabilirsiniz: **`find / -name "kernelcache" 2>/dev/null`** \
Benim durumumda macOS'te şu konumda buldum:

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

[**14. sürümün sembollü kernelcache'ini**](https://x.com/tihmstar/status/1295814618242318337?lang=en) burada da bulabilirsiniz.

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>IMG4 / BVX2 (LZFSE) sıkıştırılmış

IMG4 dosya biçimi, Apple'ın iOS ve macOS aygıtlarında bileşenleri (örneğin **kernelcache**) güvenli bir şekilde **depolamak ve doğrulamak** için kullandığı bir kapsayıcı biçimidir. IMG4 biçimi, gerçek yük (kernel veya önyükleyici gibi), imza ve bir dizi bildirim özelliği dâhil olmak üzere farklı veri parçalarını kapsayan bir başlık ve çeşitli etiketler içerir. Biçim, kriptografik doğrulamayı destekler ve aygıtın, yürütmeden önce ürün yazılımı bileşeninin özgünlüğünü ve bütünlüğünü doğrulamasını sağlar.

Genellikle şu bileşenlerden oluşur:

- **Yük (IM4P)**:
  - Genellikle sıkıştırılmıştır (LZFSE4, LZSS, …)
  - İsteğe bağlı olarak şifrelenir
- **Bildirim (IM4M)**:
  - İmza içerir
  - Ek Anahtar/Değer sözlüğü
- **Geri Yükleme Bilgisi (IM4R)**:
  - APNonce olarak da bilinir
  - Bazı güncellemelerin yeniden oynatılmasını önler
  - İSTEĞE BAĞLI: Genellikle buna rastlanmaz

Kernelcache'in sıkıştırmasını açın:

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

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>Kernel için Disarm sembolleri

**`Disarm`** , eşleştiriciler kullanarak kernelcache içindeki işlevlerin sembollerini çözümlemeyi sağlar. Bu eşleştiriciler, disarm'a ikili dosya içindeki işlevleri, bağımsız değişkenleri ve panic/log dizelerini nasıl tanıyacağını ve sembollerini otomatik olarak nasıl çözeceğini söyleyen basit kalıp kurallarından (metin satırlarından) ibarettir.

Yani temelde bir işlevin kullandığı dizeyi belirtirsiniz; disarm onu bulup **sembollerini çözümler**.

[https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html) içindeki **`Matchers`** bölümünde bazı `xnu.matchers` bulabilirsiniz. Kendi eşleştiricilerinizi de oluşturabilirsiniz.

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>İndir

**IPSW (iPhone/iPad Yazılımı)** , aygıt geri yüklemeleri, güncellemeleri ve tam ürün yazılımı paketleri için kullanılan Apple ürün yazılımı paketi biçimidir. İçerdiği diğer şeylerin yanı sıra **kernelcache** de bulunur.

- [**KernelDebugKit Github**](https://github.com/dortania/KdkSupportPkg/releases)

[https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases) içinde tüm kernel hata ayıklama kitlerini bulmak mümkündür. İndirebilir, bağlayabilir, [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html) aracıyla açabilir, **`.kext`** klasörüne erişebilir ve **içindekileri çıkarabilirsiniz**.

Sembolleri şu komutla kontrol edin:

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x)**,** [**ipsw.me**](https://ipsw.me/)**,** [**theiphonewiki.com**](https://www.theiphonewiki.com/)

Apple bazen **kernelcache** 'i **sembollerle** birlikte yayımlar. Sembollü bazı aygıt yazılımlarını bu sayfalardaki bağlantılardan indirebilirsiniz. Aygıt yazılımları, diğer dosyaların yanı sıra **kernelcache** 'i de içerir.

Kernel önbelleğini **ayıklamak** için şunu yapabilirsiniz:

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

Dosyaları **ayıklamak** için başka bir seçenek, uzantıyı `.ipsw`'den `.zip`'e değiştirip **zip dosyasını açarak** başlamaktır.

Aygıt yazılımını ayıkladıktan sonra şu türde bir dosya elde edersiniz: **`kernelcache.release.iphone14`**. Bu dosya **IMG4** biçimindedir; ilgilendiğiniz bilgileri şu araçlarla ayıklayabilirsiniz:

[**pyimg4**](https://github.com/m1stadev/PyIMG4)**:**

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool)**:**

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool)**:**

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>Kernelcache'i inceleme

Kernelcache'in sembol içerip içermediğini şu komutla kontrol edin:

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

Bununla artık **tüm uzantıları ayıklayabilir** veya **ilgilendiğiniz uzantıyı ayıklayabilirsiniz:**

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


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>Son dönemdeki güvenlik açıkları ve istismar teknikleri

| Yıl | CVE | Özet |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | **`storagekitd`** içindeki bir mantık hatası, *root* yetkili bir saldırganın kötü amaçlı bir dosya sistemi paketini kaydetmesine olanak tanıdı; bu paket sonuçta **imzasız bir kext** yükleyerek **Sistem Bütünlüğü Koruması'nı (SIP) atlattı** ve kalıcı rootkit'lerin kullanılmasını mümkün kıldı. macOS 14.2 / 15.2 sürümlerinde düzeltildi. <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | `com.apple.rootless.install` yetkisine sahip yükleme arka plan hizmeti, kurulum sonrası rastgele komut dosyalarını çalıştırmak, SIP'yi devre dışı bırakmak ve rastgele kext'ler yüklemek için kötüye kullanılabiliyordu. <sup>[[3]](#references)</sup> |

**Kırmızı takım üyeleri için çıkarımlar**

1. **Disk Arbitration, Installer veya Kext Management ile etkileşime giren yetkili arka plan hizmetlerini (`codesign -dvv /path/bin | grep entitlements`) araştırın.**  
2. **SIP atlatmalarının kötüye kullanılması neredeyse her zaman kext yükleme, yani çekirdek düzeyinde kod yürütme yeteneği sağlar**.

**Savunma ipuçları**

*SIP’yi etkin tutun*, Apple dışı ikili dosyalardan gelen `kmutil load`/`kmutil create -n aux` çağrılarını izleyin ve `/Library/Extensions` konumuna yapılan tüm yazma işlemleri için uyarı verin. Endpoint Security olayları `ES_EVENT_TYPE_NOTIFY_KEXTLOAD`, neredeyse gerçek zamanlı görünürlük sağlar.

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>macOS çekirdeğinde ve kext’lerde hata ayıklama

Apple’ın önerdiği iş akışı, çalışan sürümle eşleşen bir **Kernel Debug Kit (KDK)** derlemek ve ardından bir **KDP (Kernel Debugging Protocol)** ağ oturumu üzerinden **LLDB**’yi bağlamaktır.

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>Panic durumunda tek seferlik yerel hata ayıklama

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>Başka bir Mac’ten canlı uzaktan hata ayıklama

1. Hedef makine için tam olarak eşleşen **KDK** sürümünü indirin ve yükleyin.
2. Hedef Mac’i ve ana bilgisayar Mac’ini bir **USB-C veya Thunderbolt kablosuyla** bağlayın.
3. **Hedefte**:

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. **Ana bilgisayarda**:

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>Belirli bir yüklü kext’e LLDB bağlama

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDP yalnızca **salt okunur** bir arayüz sunar. Dinamik araçlama için ikili dosyayı diskte yamalamanız, **çekirdek işlevi kancalama** yönteminden (ör. `mach_override`) yararlanmanız veya tam okuma/yazma erişimi için sürücüyü bir **hipervizöre** taşımanız gerekir.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [macOS için DriverKit güvenliği - Apple Platform Güvenliği Kılavuzu](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [CVE-2024-44243’ün analizi: Çekirdek uzantıları aracılığıyla macOS Sistem Bütünlüğü Koruması’nı atlatma - Microsoft Güvenlik Blogu](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft, Sistem Bütünlüğü Koruması’nı atlatabilecek Shrootless adlı yeni macOS güvenlik açığını buldu - Microsoft Güvenlik Blogu](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
