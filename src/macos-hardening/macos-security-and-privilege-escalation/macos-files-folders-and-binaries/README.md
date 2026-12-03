# <span class="translation-source-anchor" id="macos-files-folders-binaries--memory"></span>macOS Dosyaları, Klasörleri, İkili Dosyaları ve Bellek

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="file-hierarchy-layout"></span>Dosya hiyerarşisinin düzeni

Apple, macOS dosya sistemini sistem, yerel, ağ ve kullanıcı etki alanlarından oluşan bir hiyerarşi olarak belgeler. İçerik tam olarak işletim sistemi sürümüne göre değişir ve sistem konumları giderek daha fazla korunur veya sanal olarak oluşturulur. <sup>[[1]](#references)</sup>

- **/Applications**: Yüklenen uygulamalar burada bulunmalıdır. Tüm kullanıcılar bunlara erişebilir.
- **/bin**: Komut satırı ikili dosyaları
- **/cores**: Varsa, çekirdek dökümlerini depolamak için kullanılır.
- **/dev**: Her şey dosya olarak ele alınır; bu nedenle donanım aygıtlarının burada depolandığını görebilirsiniz.
- **/etc**: Yapılandırma dosyaları
- **/Library**: Tercihler, önbellekler ve günlüklerle ilgili pek çok alt dizin ve dosya burada bulunabilir. Kök dizinde ve her kullanıcının dizininde bir Library klasörü vardır.
- **/private**: Belgelenmemiştir; ancak sözü edilen klasörlerin çoğu private dizinine sembolik bağlantıdır.
- **/sbin**: Temel sistem ikili dosyaları (yönetimle ilgili)
- **/System**: macOS'un gerektirdiği dosyalar; bu ağaç öncelikli olarak Apple tarafından sağlanan bileşenleri içerir.
- **/tmp**: Geçici dosyalar (`/private/tmp` konumuna sembolik bağlantı). Eski kurulumlarda geçici dosyalar genellikle düzenli aralıklarla, bazen üç gün olarak belirtilen bir sürenin sonunda temizlenirdi; ancak günümüzde temizleme zamanlaması sisteme ve ilkelere bağlıdır. Buradaki verilerin kalıcı olacağına güvenmeyin.
- **/Users**: Kullanıcıların ana dizini.
- **/usr**: Yapılandırma ve sistem ikili dosyaları
- **/var**: Günlük dosyaları
- **/Volumes**: Bağlanan birimler burada görünür.
- **/.vol**: `stat a.txt` komutunu çalıştırdığınızda `16777223 7545753 -rw-r--r-- 1 username wheel ...` gibi bir çıktı alırsınız; burada ilk sayı dosyanın bulunduğu birimin kimlik numarası, ikinci sayı ise inode numarasıdır. Bu bilgileri kullanarak `cat /.vol/16777223/7545753` komutunu çalıştırıp bu dosyanın içeriğine /.vol/ üzerinden erişebilirsiniz.

### <span class="translation-source-anchor" id="applications-folders"></span>Uygulama Klasörleri

- **Sistem uygulamaları** , `/System/Applications` konumunda bulunur.
- **Yüklenen** uygulamalar genellikle `/Applications` veya `~/Applications` konumuna yüklenir.
- **Uygulama verileri** , root olarak çalışan uygulamalar için `/Library/Application Support` konumunda, kullanıcı olarak çalışan uygulamalar içinse `~/Library/Application Support` konumunda bulunabilir.
- Root olarak çalışması **gereken** üçüncü taraf uygulama **daemon'ları** genellikle `/Library/PrivilegedHelperTools/` konumunda bulunur.
- **Korumalı alana alınmış** uygulamalar `~/Library/Containers` klasörüne eşlenir. Her uygulamanın, uygulamanın paket kimliğine (`com.apple.Safari`) göre adlandırılmış bir klasörü vardır.
- **Çekirdek** , `/System/Library/Kernels/kernel` konumunda bulunur.
- **Apple çekirdek uzantıları** , `/System/Library/Extensions` konumunda bulunur.
- **Üçüncü taraf çekirdek uzantıları** , `/Library/Extensions` konumunda saklanır.

### <span class="translation-source-anchor" id="files-with-sensitive-information"></span>Hassas Bilgi İçeren Dosyalar

macOS, kimlik bilgileri de dahil olmak üzere hassas bilgileri çeşitli konumlarda saklar:


{{#ref}}
macos-sensitive-locations.md
{{#endref}}

### <span class="translation-source-anchor" id="vulnerable-pkg-installers"></span>Güvenlik Açığı Bulunan pkg Yükleyicileri


{{#ref}}
macos-installers-abuse.md
{{#endref}}

Bu hiyerarşide görülebilen, yazılabilir Veri birimi ile mühürlü Sistem birimi arasındaki fark için [macOS Mühürlü Sistem Birimi ve DataVault](../macos-security-protections/macos-sealed-system-volume-and-datavault.md) konusuna bakın.

## <span class="translation-source-anchor" id="os-x-specific-extensions"></span>OS X'e Özgü Uzantılar

- **`.dmg`**: Apple Disk Image dosyaları yükleyicilerde çok yaygın olarak kullanılır.
- **`.kext`**: Belirli bir yapıyı izlemesi gereken bu paket, sürücünün OS X sürümüdür. (bir pakettir)
- **`.plist`**: Bir özellik listesi, yapılandırılmış bilgileri XML veya ikili biçimde depolar.
  - XML veya ikili biçimde olabilir. İkili olanlar şu araçla okunabilir:
    - `defaults read config.plist`
    - `/usr/libexec/PlistBuddy -c print config.plist`
    - `plutil -p ~/Library/Preferences/com.apple.screensaver.plist`
    - `plutil -convert xml1 ~/Library/Preferences/com.apple.screensaver.plist -o -`
    - `plutil -convert json ~/Library/Preferences/com.apple.screensaver.plist -o -`
- **`.app`**: Standart macOS dizin yapısını izleyen bir uygulama paketi.
- **`.dylib`**: Dinamik kitaplıklar (Windows DLL dosyaları gibi)
- **`.pkg`**: Modern düz yükleyici paketleri XAR arşivleridir; ancak `.pkg` bir yükleyici biçimidir, XAR'ın eş anlamlısı değildir. Eski paket tarzı yükleyici paketleri dizinlerden oluşur. Paket yapısı ve incelemesi için [macOS yükleyicileri](macos-installers-abuse.md) konusuna bakın. <sup>[[9]](#references)[[12]](#references)</sup>
- **`.DS_Store`**: Bu dosya her dizinde bulunur ve dizinin özniteliklerini ve özelleştirmelerini kaydeder.
- **`.Spotlight-V100`**: Bu klasör, sistemdeki her birimin kök dizininde görünür.
- **`.metadata_never_index`**: Bu dosya bir birimin kök dizinindeyse Spotlight o birimi dizine eklemez.
- **`.noindex`**: Bu uzantıya sahip dosya ve klasörler Spotlight tarafından dizine eklenmez.
- **`.sdef`**: AppleScript'in bir uygulamayla nasıl etkileşim kurabileceğini açıklayan bir betik tanım dosyası.

### <span class="translation-source-anchor" id="macos-bundles"></span>macOS Paketleri

Paket, Finder'ın tek bir nesne olarak sunabildiği, standartlaştırılmış bir hiyerarşiye sahip dizindir; uygulama paketleri `.app` uzantısını kullanır. <sup>[[2]](#references)</sup>


{{#ref}}
macos-bundles.md
{{#endref}}

## <span class="translation-source-anchor" id="dyld-shared-library-cache-slc"></span>Dyld Paylaşılan Kitaplık Önbelleği (SLC)

macOS ve iOS'ta yaygın olarak kullanılan sistem kitaplıkları ve çerçeveler, uygulama başlangıç performansını artıran **dyld paylaşılan önbelleğine** önceden bağlanır. Tek bir mantıksal önbellek olarak ele alınsa da güncel sürümlerde gerçek anlamda tek bir dosya yerine bir ana önbellek ve birden fazla alt önbellek dosyası olarak depolanabilir. Biçimi ve konumu, işletim sistemi sürümleri arasında değişen uygulama ayrıntılarıdır. <sup>[[3]](#references)</sup>

macOS'ta bu, `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/` konumundadır; eski sürümlerde **paylaşılan önbelleği** **`/System/Library/dyld/`** konumunda bulabilirsiniz.\
iOS'ta bunları **`/System/Library/Caches/com.apple.dyld/`** konumunda bulabilirsiniz.

dyld paylaşılan önbelleğine benzer şekilde çekirdek ve çekirdek uzantıları da önyükleme sırasında yüklenen bir çekirdek önbelleğinde derlenir.

Eski sürümler [dyld_shared_cache_util](https://www.mbsplugins.de/files/dyld_shared_cache_util-dyld-733.8.zip) ile çıkarılabiliyordu. Bu derleme güncel önbellek biçimlerini desteklemeyebilir; diğer bir seçenek de [**dyldextractor**](https://github.com/arandomdev/dyldextractor):

```bash
# dyld_shared_cache_util
dyld_shared_cache_util -extract ~/shared_cache/ /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e

# dyldextractor
dyldex -l [dyld_shared_cache_path] # List libraries
dyldex_all [dyld_shared_cache_path] # Extract all
# More options inside the readme
```

> [!TIP]
>  `dyld_shared_cache_util` aracı çalışmasa bile **paylaşılan dyld ikili dosyasını Hopper'a aktarabileceğinizi** ve Hopper'ın tüm kitaplıkları tanımlayıp incelemek istediğinizi **seçmenize** olanak sağlayacağını unutmayın:

<figure><img src="../../../images/image (1152).png" alt="" width="563"><figcaption></figcaption></figure>

Bazı çıkarıcılar çalışmayabilir; dylib'ler sabit kodlanmış adreslerle önceden bağlanır, bu nedenle bilinmeyen adreslere atlama yapabilirler.

> [!TIP]
> Xcode'da bir emülatör kullanarak diğer \*işletim sistemi aygıtlarının Paylaşılan Kitaplık Önbelleğini macOS'a indirmek de mümkündür. Şu konuma indirilecekler: ls `$HOME/Library/Developer/Xcode/<*>OS\ DeviceSupport/<version>/Symbols/System/Library/Caches/com.apple.dyld/`, şöyle:`$HOME/Library/Developer/Xcode/iOS\ DeviceSupport/14.1\ (18A8395)/Symbols/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64`

### <span class="translation-source-anchor" id="mapping-slc"></span>SLC'yi eşleme

**`dyld`** , SLC'nin eşlenip eşlenmediğini öğrenmek için **`shared_region_check_np`** sistem çağrısını (adres döndürür) ve SLC'yi eşlemek için **`shared_region_map_and_slide_np`** sistem çağrısını kullanır.

SLC ilk kullanımda kaydırılsa bile tüm **süreçlerin** **aynı kopyayı** kullandığını unutmayın. Bu durum, saldırgan sistemde süreç çalıştırabiliyorsa **ASLR korumasını ortadan kaldırıyordu** . Bu durum geçmişte istismar edilmiş ve paylaşılan bölge sayfalayıcısıyla düzeltilmiştir.

Dal havuzları, görüntü eşlemeleri arasında küçük boşluklar oluşturan ve işlevlerin araya yerleştirilmesini imkânsız kılan küçük Mach-O dylib'leridir.

### <span class="translation-source-anchor" id="shared-cache-environment-restrictions"></span>Paylaşılan önbellek ortamı kısıtlamaları

`DYLD_SHARED_CACHE_DIR` bir önbellek dizinini belirtirken `DYLD_SHARED_REGION` paylaşılan bölge modunu seçer. Önceki `DYLD_DHARED_REGION` yazımı geçersizdi ve `avoid`, `DYLD_SHARED_CACHE_DIR` için bir değer değildir. Güncel dyld, `private` modunu özel paylaşılan önbellekleri kullanma AMFI iznine bağlı kılar; dolayısıyla yalnızca ortam değişkenlerini ayarlamak, bir sürecin başka bir önbelleği yükleyebileceğini göstermez. <sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="special-file-permissions"></span>Özel Dosya İzinleri

### <span class="translation-source-anchor" id="folder-permissions"></span>Klasör izinleri

Bir dizinde **okuma** girdileri listelemeye, **yazma** girdi oluşturmaya veya kaldırmaya, **yürütme** ise dizinde gezinmeye izin verir. Bu nedenle bir dosyayı okuyabilen ancak üst dizinlerden birinde gezinme izni olmayan kullanıcı, o dosyaya yolunu kullanarak erişemez. <sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="flag-modifiers"></span>Bayrak değiştiricileri

Dosyalar, davranışlarını değiştiren bayraklar taşıyabilir. Bir dizindeki bayrakları `ls -lO /path/directory` komutuyla inceleyin.

- **`uchg`**: **uchange** bayrağı olarak bilinir ve **dosyayı** değiştirecek veya silecek **herhangi bir işlemi engeller** . Ayarlamak için şunu çalıştırın: `chflags uchg file.txt`
  - Dosyanın sahibi veya root, `chflags nouchg file.txt` komutuyla bu **kullanıcı** bayrağını kaldırabilir; bu bayrak ikisine karşı da koruma sağlamaz. Ayrı **sistem** değiştirilemez bayrağı (`schg`) yalnızca root tarafından kullanılabilir. <sup>[[11]](#references)</sup>
- **`restricted`**: Bu bayrak dosyayı **SIP tarafından korunan** hâle getirir (bu bayrağı bir dosyaya ekleyemezsiniz).
- **`Sticky bit`**: Yapışkan bitin ayarlı olduğu bir dizinde, bir girdiyi yalnızca dosyanın sahibi, dizinin sahibi veya root yeniden adlandırabilir ya da silebilir. Kullanıcıların diğer kullanıcıların dosyalarını silmesini veya taşımasını önlemek için bu bit genellikle `/tmp` üzerinde etkinleştirilir.

Tüm bayraklar `sys/stat.h` dosyasında bulunabilir (`mdfind stat.h | grep stat.h` komutuyla bulun) ve şunlardır:

- `UF_SETTABLE` 0x0000ffff: Sahip tarafından değiştirilebilen bayrakların maskesi.
- `UF_NODUMP` 0x00000001: Dosyanın dökümünü alma.
- `UF_IMMUTABLE` 0x00000002: Dosya değiştirilemez.
- `UF_APPEND` 0x00000004: Dosyaya yalnızca ekleme yapılabilir.
- `UF_OPAQUE` 0x00000008: Dizin, union açısından opaktır.
- `UF_COMPRESSED` 0x00000020: Dosya sıkıştırılmıştır (bazı dosya sistemlerinde).
- `UF_TRACKED` 0x00000040: Bu bayrak ayarlanmış dosyalar silindiğinde veya yeniden adlandırıldığında bildirim gönderilmez.
- `UF_DATAVAULT` 0x00000080: Okuma ve yazma için yetki gerekir.
- `UF_HIDDEN` 0x00008000: Bu öğenin grafik kullanıcı arayüzünde görüntülenmemesi gerektiğine dair ipucu.
- `SF_SUPPORTED` 0x009f0000: Süper kullanıcı tarafından desteklenen bayrakların maskesi.
- `SF_SETTABLE` 0x3fff0000: Süper kullanıcı tarafından değiştirilebilen bayrakların maskesi.
- `SF_SYNTHETIC` 0xc0000000: Sistem tarafından oluşturulan salt okunur bayrakların maskesi.
- `SF_ARCHIVED` 0x00010000: Dosya arşivlenmiştir.
- `SF_IMMUTABLE` 0x00020000: Dosya değiştirilemez.
- `SF_APPEND` 0x00040000: Dosyaya yalnızca ekleme yapılabilir.
- `SF_RESTRICTED` 0x00080000: Yazma için yetki gerekir.
- `SF_NOUNLINK` 0x00100000: Öğe kaldırılamaz, yeniden adlandırılamaz veya üzerine bağlama yapılamaz.
- `SF_FIRMLINK` 0x00800000: Dosya bir firmlink'tir.
- `SF_DATALESS` 0x40000000: Dosya veri içermeyen bir nesnedir.

### <span class="translation-source-anchor" id="file-acls"></span>**Dosya ACL'leri**

Dosya **ACL'leri** , farklı kullanıcılara daha **ayrıntılı izinler** atanabilen **ACE** (Erişim Denetimi Girdileri) içerir.

Bir **dizine** şu izinler verilebilir: `list`, `search`, `add_file`, `add_subdirectory`, `delete_child`, `delete_child`.\
Bir **dosya** için: `read`, `write`, `append` ve `execute`.

Dosya ACL içerdiğinde, izinleri listelerken **şurada olduğu gibi "+" işaretini görürsünüz**:

```bash
ls -ld Movies
drwx------+   7 username  staff     224 15 Apr 19:42 Movies
```

Dosyanın **ACL'lerini okuyabilirsiniz** şu komutla:

```bash
ls -lde Movies
drwx------+ 7 username  staff  224 15 Apr 19:42 Movies
 0: group:everyone deny delete
```

Aşağıdaki komutla **ACL içeren tüm dosyaları** bulabilirsiniz (bu işlem çok yavaştır):

```bash
ls -RAle / 2>/dev/null | grep -E -B1 "\d: "
```

### <span class="translation-source-anchor" id="extended-attributes"></span>Genişletilmiş Öznitelikler

Genişletilmiş öznitelikler, dosyanın sıradan özniteliklerinden ayrı olarak depolanan, adlandırılmış meta veri değerleridir. Bunları `ls -l@` ile listeleyin; `xattr` ile inceleyin veya değiştirin. <sup>[[5]](#references)</sup> Yaygın genişletilmiş özniteliklerden bazıları:

- `com.apple.resourceFork`: Kaynak çatalı uyumluluğu. `filename/..namedfork/rsrc` olarak da görülebilir
- `com.apple.quarantine`: macOS Gatekeeper karantina meta verileri
- `metadata:*`: `_backup_excludeItem` veya `kMD*` gibi macOS meta verileri
- `com.apple.lastuseddate` (#PS): Dosyanın son kullanıldığı tarih
- `com.apple.FinderInfo`: Renk etiketleri gibi macOS Finder bilgileri
- `com.apple.TextEncoding`: ASCII metin dosyalarının metin kodlamasını belirtir
- `com.apple.logd.metadata`: `/var/db/diagnostics` içindeki dosyalarda logd tarafından kullanılır
- `com.apple.genstore.*`: Nesil tabanlı depolama (dosya sisteminin kökündeki `/.DocumentRevisions-V100`)
- `com.apple.rootless`: Sistem Bütünlüğü Koruması ile ilişkili macOS meta verileri
- `com.apple.uuidb.boot-uuid`: Benzersiz UUID ile önyükleme dönemlerini işaretleyen logd kayıtları
- `com.apple.decmpfs`: macOS şeffaf dosya sıkıştırma meta verileri
- `com.apple.cprotect`: \*OS: Dosya başına şifreleme verileri (III/11)
- `com.apple.installd.*`: \*OS: installd tarafından kullanılan meta veriler; ör. `installType`, `uniqueInstallID`

### <span class="translation-source-anchor" id="resource-forks--macos-ads"></span>Kaynak Çatalları | macOS ADS

Kaynak çatalları macOS'te alternatif bir veri akışı sağlar. İçerik, `com.apple.ResourceFork` genişletilmiş özniteliğinde saklanabilir ve `file/..namedfork/rsrc` üzerinden erişilebilir.

```bash
echo "Hello" > a.txt
echo "Hello Mac ADS" > a.txt/..namedfork/rsrc

xattr -l a.txt #Read extended attributes
com.apple.ResourceFork: Hello Mac ADS

ls -l a.txt # The data-fork length is still 6 bytes
-rw-r--r--@ 1 username  wheel  6 17 Jul 01:15 a.txt
```

Bu genişletilmiş özniteliği içeren tüm dosyaları **bulmak** için şunu kullanabilirsiniz:

```bash
find / -type f -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.ResourceFork"
```

### decmpfs

`com.apple.decmpfs` genişletilmiş özniteliği, şeffaf sıkıştırma için meta verileri saklar; şifrelemeyi belirtmez. Sıkıştırma biçimine bağlı olarak sıkıştırılmış veriler öznitelikte veya bir kaynak çatalında saklanabilir ve okuma sırasında şeffaf biçimde açılır.

`UF_COMPRESSED` işareti, `ls -lO` çıktısında `compressed` olarak görünür. Bu işareti elle temizlemeyin: bunu yapmak, sistemin sıkıştırılmış gösterimi yanlış yorumlamasına yol açabilir.

İşareti temizleyen komut, adli inceleme sırasında yararlı olduğu için burada gösterilmiştir; ancak sıkıştırılmış bir dosyada çalıştırılması, meta verileri onarılana kadar dosyanın boş veya erişilemez görünmesine neden olabilir:

```bash
chflags nocompressed /path/to/file
```

Yerleşik `/usr/bin/afscexpand` aracı, şeffaf biçimde sıkıştırılmış dosyaların açılmasını zorlayabilir. Ayrı bir üçüncü taraf aracı olan `afsctool` da Apple dosya sistemi sıkıştırmasını inceleyebilir veya açabilir; ancak yerleşik komutla karıştırılmamalıdır. <sup>[[8]](#references)</sup>


### <span class="translation-source-anchor" id="interesting-configuration-locations-macos"></span>İlginç yapılandırma konumları (macOS)

| Yol / Konum | Amaç / Yapılandırdığı şey | Güvenlik / Saldırı Potansiyeli |
|---|---|---|
| `/System/Library/FeatureFlags/Domain/` | Sistem arka plan hizmetlerindeki / çatılardaki isteğe bağlı veya deneysel davranışları denetleyen Apple özellik işareti plist dosyalarını saklar | Bir saldırgan SIP'yi aşabilir veya ayrıcalık elde edebilirse, bunlara müdahale etmek gizli kod yollarını etkinleştirebilir ya da güvenlik önlemlerini devre dışı bırakabilir |
| `/System/Library/CoreServices/systemVersion.plist` | Uygulamaların / yükleyicilerin davranışı belirlemek için kullandığı macOS sürüm meta verilerini (ProductVersion, BuildVersion) barındırır | Değişiklik, uygulamaları veya yükleyicileri desteklenmeyen işletim sistemi sürümlerini kabul etmeleri ya da özelliklerin kilidini açmaları için yanıltabilir |
| `/Library/Preferences/com.apple.*.plist` & `~/Library/Preferences/*.plist` | Uygulama / sistem genelindeki tercihler | Yazılabilir durumdalarsa saldırganlar, uygulama davranışını yönlendirmek, korumaları devre dışı bırakmak veya yanlış yapılandırmaya yol açmak için ayarlar ekleyebilir |
| `/Library/LaunchDaemons/` / `/Library/LaunchAgents/` | Arka plan hizmetleri ve aracılar için plist tanımları | Kötü amaçlı plist eklenmesi veya değiştirilmesi (izinler elveriyorsa) kalıcılık ya da ayrıcalık yükseltmeleri sağlar |
| `/etc/hosts` | Sistemin DNS çözümleyicisinin kullandığı ana makine adı ↔ IP eşlemeleri | Etki alanı adlarını yönlendirme, trafiği ele geçirme, yerel denetim altındaki hizmetleri taklit etme |
| `/etc/sudoers` | `sudo` ile kimlerin ve hangi koşullarda komut çalıştırabileceğini tanımlar | Bozulmuş bir sudoers dosyası, saldırgan hesaplara root veya uygunsuz ayrıcalıklar verebilir |
| `/private/var/db/dslocal/nodes/Default/users/` | Yerel kullanıcı hesabı tanım plist dosyaları | Kurcalama, kullanıcı hesaplarının, parola özetlerinin veya kullanıcı meta verilerinin oluşturulmasına ya da değiştirilmesine olanak tanır |
| `/System/Library/Extensions/` / `/Library/Extensions/` | Çekirdek uzantıları / sürücüler | Kext'leri yüklemek veya değiştirmek çekirdek düzeyinde denetime yol açabilir; SIP / imza ilkeleri tarafından sıkı biçimde korunurlar |
| `/private/var/db/SystemPolicyConfiguration/` | Sistem ilkesi uygulamasına ilişkin yapılandırmaları depolar (ör. Gatekeeper, noter onayı) | Bunların kurcalanması, ilke denetimlerinin veya güven kurallarının aşılmasına olanak tanıyabilir |
| `/usr/libexec/ssh-keysign`, `/etc/ssh/ssh_config`, `/etc/ssh/sshd_config` | SSH yardımcı ikilileri ve yapılandırma dosyaları | Hatalı yapılandırma; zayıf SSH güvenliğine, yetkisiz erişime veya güvenli olmayan algoritmalara yol açar |
| `/System/Library/Sandbox/Profiles` | İşlem eylemlerini kısıtlamak için kullanılan sistem korumalı alan profilleri (SBPL) | Profillerin değiştirilmesi veya bozulması, korumalı alanı aşma yolları açabilir ya da yalıtımı zayıflatabilir |

> **Not**: Bu yolların çoğu SIP korumalı dizinlerde (ör. `/System`) bulunur ve SIP devre dışı bırakılmadıkça veya aşılmadıkça yazmaya karşı korunur.  


## <span class="translation-source-anchor" id="universal-binaries-and-mach-o-format"></span>Evrensel İkili Dosyalar ve Mach-O Biçimi

Mach-O, macOS'teki yerel yürütülebilir dosya biçimidir. Evrensel veya fat ikili dosya, mimariye özgü birden çok Mach-O dilimini tek bir dosyada bir araya getirir; özel sayfada her iki biçim de açıklanır:

{{#ref}}
universal-binaries-and-mach-o-format.md
{{#endref}}


## <span class="translation-source-anchor" id="macos-memory-dumping"></span>macOS bellek dökümü

{{#ref}}
macos-memory-dumping.md
{{#endref}}

## <span class="translation-source-anchor" id="file-risk-and-handler-metadata"></span>Dosya Risk ve İşleyici Üst Verileri

LaunchServices, dosya karantinası ve Gatekeeper; macOS'in indirilen dosyaları nasıl işlediğini ve uzantılar ile URL şemaları için hangi uygulamaları seçtiğini birlikte etkiler. Veritabanları ve dahili kaynak dosyaları sürümler arasında değişir; özel bir CoreTypes yolunu kararlı bir ilke arayüzü olarak görmek yerine ilgili özel sayfaları kullanın:

Eski CoreTypes risk üst verilerini `/System/Library/CoreServices/CoreTypes.bundle/Contents/Resources/System` altında sunan sürümlerde, yaygın olarak karşılaşılan kategoriler şunlardır:<sup>[[7]](#references)</sup>

- **`LSRiskCategorySafe`**: ilgili uygulama ilkesi kapsamında otomatik olarak açılabilecek kadar güvenli kabul edilen içerik.
- **`LSRiskCategoryNeutral`**: normalde bir uyarıyı tetiklemeyen ve otomatik olarak açılmayan içerik.
- **`LSRiskCategoryUnsafeExecutable`**: kullanıcıya uygulama uyarısı gösterilmesi gereken yürütülebilir içerik.
- **`LSRiskCategoryMayContainUnsafeExecutable`**: yürütülebilir içerik barındırabilecek ve daha ayrıntılı incelenmesi gereken arşivler gibi kapsayıcılar.

Bunlar uygulama ayrıntılarıdır; kararlı bir genel ilke API'si değildir. Test edilen macOS sürümündeki gerçek üst verileri ve Safari/Gatekeeper davranışını doğrulayın.

{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

{{#ref}}
../macos-security-protections/macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="log-files"></span>Günlük dosyaları

- **`$HOME/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`**: İndirilen dosyalarla ilgili bilgileri, örneğin indirildikleri URL'yi içerir.
- **Birleşik günlük**: Güncel macOS sürümlerinde sistem ve uygulama olaylarını `log show` ve `log stream` ile sorgulayın. <sup>[[6]](#references)</sup>
- **`/var/log/system.log`** ve **`/private/var/log/asl/*.asl`**: Eski sistemlerde hâlâ önem taşıyabilecek eski günlük kayıtları. Bu sürümlerde `/System/Library/LaunchDaemons/com.apple.syslogd.plist`, `syslogd` hizmetini yapılandırır; `launchctl list | grep com.apple.syslogd` hizmetin yüklenip yüklenmediğini belirlemeye yardımcı olabilir.
- **`$HOME/Library/Preferences/com.apple.recentitems.plist`**: "Finder" aracılığıyla yakın zamanda erişilen dosyaları ve uygulamaları saklar.
- **`$HOME/Library/Preferences/com.apple.loginitems.plist`**: Giriş öğeleriyle ilişkili eski tercih yolu; modern macOS sürümleri ek mekanizmalar kullanır.
- **`$HOME/Library/Logs/DiskUtility.log`**: USB aygıtları da dahil olmak üzere sürücüler hakkında bilgi içerebilen eski Disk İzlencesi günlüğü.
- **`/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist`**: Kablosuz erişim noktaları hakkındaki veriler.
- **`/private/var/db/launchd.db/com.apple.launchd/overrides.plist`**: Eski launchd geçersiz kılma verileri.



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Apple - Dosya Sistemi Programlama Kılavuzu](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/)
- [2] [Apple - Paket Programlama Kılavuzu](https://developer.apple.com/library/archive/documentation/CoreFoundation/Conceptual/CFBundles/AboutBundles/AboutBundles.html)
- [3] [Apple Geliştirici Forumları - dyld paylaşılan önbelleğine genel bakış](https://developer.apple.com/forums/thread/692383)
- [4] [Apple - Dosya Sistemi Programlama Kılavuzu: macOS Dosya Sistemi Güvenliği](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/FileSystemDetails/FileSystemDetails.html)
- [5] [`xattr(1)` - macOS kılavuz sayfası](https://manp.gs/mac/1/xattr)
- [6] [`log(1)` - macOS kılavuz sayfası](https://manp.gs/mac/1/log)
- [7] [Apple Geliştirici - Launch Services](https://developer.apple.com/documentation/coreservices/launch_services)
- [8] [`afscexpand(1)` - macOS kılavuz sayfası](https://manp.gs/mac/1/afscexpand)
- [9] [Apple Geliştirici Forumları - Apple Arşivlerinin Açılması](https://developer.apple.com/forums/thread/133985)
- [10] [Apple'ın dyld'si - DyldProcessConfig.cpp](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [11] [Apple - Kabuk Betiği Güvenliği: özel dosya izin bayrakları](https://developer.apple.com/library/archive/documentation/OpenSource/Conceptual/ShellScripting/ShellScriptSecurity/ShellScriptSecurity.html)
- [12] [Apple - Kod İmzalama Görevleri: yükleyici paketleri](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html)
{{#include ../../../banners/hacktricks-training.md}}
