# macOS SIP

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**Temel Bilgiler**

macOS’taki **Sistem Bütünlüğü Koruması (SIP)** , en ayrıcalıklı kullanıcıların bile önemli sistem klasörlerinde yetkisiz değişiklikler yapmasını önlemek için tasarlanmış bir mekanizmadır. Bu özellik, korunan alanlarda dosya ekleme, değiştirme veya silme gibi işlemleri kısıtlayarak sistemin bütünlüğünün korunmasında önemli bir rol oynar. SIP tarafından korunan başlıca klasörler şunlardır:

- **/System**
- **/bin**
- **/sbin**
- **/usr**

SIP’nin davranışını yöneten kurallar, **`/System/Library/Sandbox/rootless.conf`** konumundaki yapılandırma dosyasında tanımlanır. Bu dosyada yıldız işaretiyle (\*) başlayan yollar, aksi hâlde katı olan SIP kısıtlamalarının istisnaları olarak belirtilir.

Aşağıdaki örneği inceleyin:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

Bu kod parçacığı, SIP’nin genel olarak **`/usr`** dizinini korumasına karşın, yollarının önündeki yıldız işaretinin (\*) gösterdiği gibi belirli alt dizinlerde (`/usr/libexec/cups`, `/usr/local` ve `/usr/share/man`) değişiklik yapılmasına izin verildiğini gösterir.

Bir dizinin veya dosyanın SIP tarafından korunup korunmadığını doğrulamak için **`ls -lOd`** komutunu kullanarak **`restricted`** veya **`sunlnk`** bayrağının bulunup bulunmadığını kontrol edebilirsiniz. Örneğin:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

Bu durumda **`sunlnk`** bayrağı, `/usr/libexec/cups` dizininin kendisinin **silinemeyeceğini** belirtir; ancak içindeki dosyalar oluşturulabilir, değiştirilebilir veya silinebilir.

Öte yandan:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

Burada **`restricted`** bayrağı, `/usr/libexec` dizininin SIP tarafından korunduğunu gösterir. SIP korumalı bir dizinde dosyalar oluşturulamaz, değiştirilemez veya silinemez.

Ayrıca, bir dosyada genişletilmiş **öznitelik** olarak **`com.apple.rootless`** özniteliği bulunuyorsa, bu dosya da **SIP tarafından korunur**.

> [!TIP]
> Unutmayın: **Sandbox** kancası **`hook_vnode_check_setextattr`** , genişletilmiş **`com.apple.rootless`** özniteliğini değiştirme girişimlerini engeller.

**SIP, aşağıdakiler gibi diğer root işlemlerini de kısıtlar:**

- Güvenilmeyen çekirdek uzantılarını yükleme
- Apple tarafından imzalanmış işlemler için görev bağlantı noktalarını alma
- NVRAM değişkenlerini değiştirme
- Çekirdek hata ayıklamasına izin verme

Seçenekler, nvram değişkeninde bit bayrağı olarak tutulur (Intel’de `csr-active-config`; ARM için `lp-sip0`, başlatılan Aygıt Ağacı’ndan okunur). Bayrakları XNU kaynak kodundaki `csr.sh` dosyasında bulabilirsiniz:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>SIP Durumu

Aşağıdaki komutla sisteminizde SIP'in etkin olup olmadığını kontrol edebilirsiniz:

```bash
csrutil status
```

SIP'i devre dışı bırakmanız gerekiyorsa, bilgisayarınızı kurtarma modunda yeniden başlatmanız (başlangıç sırasında Command+R tuşlarına basarak) ve ardından aşağıdaki komutu çalıştırmanız gerekir:

```bash
csrutil disable
```

SIP'i etkin tutup hata ayıklama korumalarını kaldırmak istiyorsanız, bunu şu komutla yapabilirsiniz:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>Diğer Kısıtlamalar

- **İmzasız kernel uzantılarının yüklenmesini engeller** (kext'ler); böylece yalnızca doğrulanmış uzantıların sistem çekirdeğiyle etkileşime girmesini sağlar.
- **macOS sistem süreçlerinde hata ayıklamayı önler** ; temel sistem bileşenlerini yetkisiz erişim ve değişikliklere karşı korur.
- dtrace gibi araçların sistem süreçlerini incelemesini **engeller** ve sistemin işleyişinin bütünlüğünü daha da korur.

[**Bu konuşmada SIP bilgileri hakkında daha fazla bilgi edinin**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**SIP ile İlgili Yetkiler**

- `com.apple.rootless.xpc.bootstrap`: launchd'yi denetleme
- `com.apple.rootless.install[.heritable]`: Dosya sistemine erişim
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: UF_DATAVAULT'u yönetme
- `com.apple.rootless.xpc.bootstrap`: XPC kurulum yetenekleri
- `com.apple.rootless.xpc.effective-root`: launchd XPC üzerinden root erişimi
- `com.apple.rootless.restricted-block-devices`: Ham blok aygıtlarına erişim
- `com.apple.rootless.internal.installer-equivalent`: Kısıtlamasız dosya sistemi erişimi
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: NVRAM'e tam erişim
- `com.apple.rootless.storage.label`: İlgili etiketle, com.apple.rootless xattr tarafından kısıtlanan dosyaları değiştirme
- `com.apple.rootless.volume.VM.label`: Birim üzerindeki VM takas alanını koruma

## <span class="translation-source-anchor" id="sip-bypasses"></span>SIP Atlatma Yöntemleri

SIP'i atlatmak, saldırganların şunları yapmasına olanak tanır:

- **Kullanıcı Verilerine Erişme**: Tüm kullanıcı hesaplarındaki e-posta, mesajlar ve Safari geçmişi gibi hassas kullanıcı verilerini okuma.
- **TCC'yi Atlatma**: Web kamerasına, mikrofona ve diğer kaynaklara yetkisiz erişim izni vermek için TCC (Şeffaflık, Onay ve Denetim) veritabanını doğrudan değiştirme.
- **Kalıcılık Sağlama**: Kötü amaçlı yazılımları SIP korumalı konumlara yerleştirerek root ayrıcalıklarıyla bile kaldırılmaya karşı dayanıklı hâle getirme. Buna, Kötü Amaçlı Yazılım Kaldırma Aracı'nın (MRT) kurcalanma olasılığı da dahildir.
- **Çekirdek Uzantılarını Yükleme**: Ek güvenlik önlemleri olsa da SIP'yi devre dışı bırakmak, imzasız çekirdek uzantılarının yüklenmesi sürecini kolaylaştırır.

### <span class="translation-source-anchor" id="installer-packages"></span>Yükleyici Paketleri

**Apple sertifikasıyla imzalanmış yükleyici paketleri** korumalarını aşabilir. Bu, standart geliştiriciler tarafından imzalanan paketlerin bile SIP korumalı dizinleri değiştirmeye çalışmaları hâlinde engelleneceği anlamına gelir.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>Var olmayan SIP dosyası

Olası bir açık, **`rootless.conf` dosyasında belirtilen ancak mevcut olmayan bir dosyanın** oluşturulabilmesidir. Kötü amaçlı yazılımlar bunu sistemde **kalıcılık sağlamak** için kullanabilir. Örneğin, `rootless.conf` dosyasında listeleniyor ancak mevcut değilse, kötü amaçlı bir program `/System/Library/LaunchDaemons` içinde bir .plist dosyası oluşturabilir.

### com.apple.rootless.install.heritable

> [!CAUTION]
> **`com.apple.rootless.install.heritable`** yetkisi SIP'nin aşılmasına olanak tanır

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

Kod imzası doğrulandıktan sonra **yükleyici paketinin değiştirilebildiği** ve bunun sonucunda sistemin orijinal paket yerine kötü amaçlı paketi yüklediği keşfedildi. Bu işlemler **`system_installd`** tarafından gerçekleştirildiğinden SIP'nin aşılmasına olanak tanıyordu.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

Bir paket bağlanmış bir disk görüntüsünden veya harici bir sürücüden yüklenirse, **yükleyici** ikili dosyayı SIP korumalı bir konumdan değil **o dosya sisteminden** **çalıştırır** ; böylece **`system_installd`** rastgele bir ikili dosyayı çalıştırabilir.<sup>[[3]](#references)</sup>

#### CVE-2021-30892 - Shrootless

[**Bu blog gönderisindeki araştırmacılar**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/) bir güvenlik açığı keşfetti macOS'in Sistem Bütünlüğü Koruması (SIP) mekanizmasında; bu açık, 'Shrootless' güvenlik açığı olarak adlandırıldı. Bu güvenlik açığı, **`system_installd`** arka plan hizmetiyle ilgilidir. Bu hizmet, alt süreçlerinden herhangi birinin SIP'nin dosya sistemi kısıtlamalarını aşmasına olanak tanıyan **`com.apple.rootless.install.heritable`** yetkisine sahiptir.<sup>[[4]](#references)</sup>

**`system_installd`** arka plan hizmeti, **Apple** tarafından imzalanmış paketleri yükler.

Araştırmacılar, Apple tarafından imzalanmış bir paketin (.pkg dosyası) yüklenmesi sırasında **`system_installd`** hizmetinin, pakete eklenmiş tüm **yükleme sonrası** betiklerini **çalıştırdığını** buldu. Bu betikler varsayılan kabuk olan **`zsh`** tarafından çalıştırılır; bu kabuk, etkileşimsiz modda bile, varsa **`/etc/zshenv`** dosyasındaki komutları otomatik olarak **çalıştırır** . Saldırganlar bu davranışı istismar edebilir: kötü amaçlı bir `/etc/zshenv` dosyası oluşturup **`system_installd` hizmetinin `zsh`'yi çağırmasını** bekleyerek aygıtta istedikleri işlemleri gerçekleştirebilirler.<sup>[[4]](#references)</sup>

Ayrıca, **`/etc/zshenv` dosyasının yalnızca SIP'yi aşmak için değil, genel bir saldırı tekniği olarak kullanılabileceği** keşfedildi. Her kullanıcı profilinde, `/etc/zshenv` ile aynı şekilde çalışan ancak kök izinleri gerektirmeyen bir `~/.zshenv` dosyası bulunur. Bu dosya, `zsh` her başlatıldığında tetiklenen bir kalıcılık mekanizması veya ayrıcalık yükseltme mekanizması olarak kullanılabilir. Bir yönetici kullanıcısı `sudo -s` veya `sudo <command>` kullanarak kök kullanıcıya yükselirse, `~/.zshenv` dosyası tetiklenir ve böylece kullanıcı kök ayrıcalıklarını elde eder.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

[**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)’te, aynı **`system_installd`** işleminin, SIP tarafından korunan, rastgele adlandırılmış bir klasörün içine `/tmp`’de **kurulum sonrası betiğini yerleştirdiği** için hâlâ kötüye kullanılabileceği keşfedildi. Asıl mesele, **`/tmp` dizininin SIP tarafından korunmuyor olmasıydı**; bu nedenle üzerine bir **sanal görüntü** **bağlamak** mümkündü, ardından **yükleyici** oraya **kurulum sonrası betiğini** koyar, sanal görüntüyü **bağlantısından çıkarır** , tüm **klasörleri** **yeniden oluşturuyor** ve çalıştırılacak **yükleme sonrası** betiğini **ekliyordu** ; betikte çalıştırılacak **yük** bulunuyordu.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[fsck_cs yardımcı programı](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

**`fsck_cs`**’nin **sembolik bağlantıları** izleyebilmesi nedeniyle önemli bir dosyayı bozacak şekilde yanıltıldığı bir güvenlik açığı belirlendi. Özellikle saldırganlar _`/dev/diskX`_’ten `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist` dosyasına bir bağlantı oluşturdu. _`/dev/diskX`_ üzerinde **`fsck_cs`** çalıştırılması, `Info.plist` dosyasının bozulmasına yol açtı. Bu dosyanın bütünlüğü, çekirdek uzantılarının yüklenmesini denetleyen işletim sisteminin SIP’si (Sistem Bütünlüğü Koruması) için hayati önem taşır. Bozulduğunda, SIP’nin çekirdek istisnalarını yönetme yeteneği tehlikeye girer.<sup>[[6]](#references)</sup>

Bu güvenlik açığından yararlanma komutları:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

Bu güvenlik açığından yararlanmanın ciddi sonuçları vardır. Normalde çekirdek uzantılarının izinlerini yönetmekten sorumlu olan `Info.plist` dosyası işlevsiz hâle gelir. Buna, `AppleHWAccess.kext` gibi belirli uzantıları kara listeye alamama durumu da dahildir. Sonuç olarak, SIP’nin denetim mekanizması devre dışı kaldığında bu uzantı yüklenebilir ve sistemin RAM’ine yetkisiz okuma ve yazma erişimi sağlar.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[SIP korumalı klasörlerin üzerine bağlama](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

Korumayı aşmak için **SIP korumalı klasörlerin üzerine yeni bir dosya sistemi bağlamak** mümkündü.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[Yükseltme korumasını aşma (2016)](https://objective-see.org/blog/blog_0x14.html)

İşletim sistemini yükseltmek için sistem, `Install macOS Sierra.app` içindeki gömülü bir yükleyici disk görüntüsünden `bless` yardımcı programını kullanarak önyükleme yapacak şekilde ayarlanır. Kullanılan komut şöyledir:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

Saldırganın önyükleme öncesinde yükseltme görüntüsünü (`InstallESD.dmg`) değiştirmesi hâlinde bu sürecin güvenliği tehlikeye girebilir. Yöntem, dinamik yükleyicinin (dyld) kötü amaçlı bir sürümle (`libBaseIA.dylib`) değiştirilmesini içerir. Bu değiştirme, yükleyici başlatıldığında saldırganın kodunun çalıştırılmasına neden olur.<sup>[[7]](#references)</sup>

Saldırganın kodu, sistemin yükleyiciye duyduğu güvenden yararlanarak yükseltme işlemi sırasında denetimi ele geçirir. Saldırı, özellikle `InstallESD.dmg` imajındaki `extractBootBits` yöntemini hedef alıp method swizzling kullanarak imajı değiştirme yoluyla gerçekleştirilir. Bu, disk imajı kullanılmadan önce kötü amaçlı kodun enjekte edilmesini sağlar.<sup>[[7]](#references)</sup>

Ayrıca `InstallESD.dmg` içinde, yükseltme kodunun kök dosya sistemi işlevini gören bir `BaseSystem.dmg` bulunur. Buraya dinamik bir kütüphane enjekte etmek, kötü amaçlı kodun işletim sistemi düzeyindeki dosyaları değiştirebilen bir süreç içinde çalışmasını sağlar ve sistemin tehlikeye atılma olasılığını önemli ölçüde artırır.<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

[**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk) konuşmasında, SIP'yi atlayabilen **`systemmigrationd`** adlı işlemin bir **bash** ve bir **perl** betiği çalıştırdığı gösteriliyor; bunlar, **`BASH_ENV`** ve **`PERL5OPT`** ortam değişkenleri aracılığıyla istismar edilebilir.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

[**Bu blog yazısında ayrıntılı olarak açıklandığı üzere**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), `InstallAssistant.pkg` paketlerindeki bir `postinstall` betiğinin çalıştırılmasına izin veriliyordu:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

ve `${SHARED_SUPPORT_PATH}/SharedSupport.dmg` konumunda, kullanıcının **SIP korumasını atlatarak herhangi bir dosyanın kısıtlamasını kaldırmasına** olanak tanıyan bir sembolik bağlantı oluşturmak mümkündü.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> **`com.apple.rootless.install`** yetkisi SIP'nin atlatılmasına olanak tanır

`com.apple.rootless.install` yetkisinin macOS'te Sistem Bütünlüğü Koruması'nı (SIP) atlattığı bilinmektedir. Bu yetkiden özellikle [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/) ile ilgili olarak söz edilmiştir.<sup>[[10]](#references)</sup>

Bu özel durumda, `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` konumundaki sistem XPC hizmeti bu yetkiye sahiptir. Bu, ilgili sürecin SIP kısıtlamalarını aşmasını sağlar. Ayrıca bu hizmet, herhangi bir güvenlik önlemi uygulamadan dosyaların taşınmasına izin veren bir yöntem sunar.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>Mühürlü Sistem Anlık Görüntüleri

Mühürlü Sistem Anlık Görüntüleri, Apple tarafından **macOS Big Sur (macOS 11)** ile **Sistem Bütünlüğü Koruması (SIP)** mekanizmasının bir parçası olarak sunulan ve ek bir güvenlik ve sistem kararlılığı katmanı sağlayan bir özelliktir. Bunlar, esasen sistem biriminin salt okunur sürümleridir.

Daha ayrıntılı bir açıklama şöyle:

1. **Değiştirilemez Sistem**: Mühürlü Sistem Anlık Görüntüleri, macOS sistem birimini “değiştirilemez” hâle getirir; yani birim değiştirilemez. Böylece güvenliği veya sistem kararlılığını tehlikeye atabilecek yetkisiz ya da kazara değişiklikler önlenir.
2. **Sistem Yazılımı Güncellemeleri**: macOS güncellemelerini veya yükseltmelerini yüklediğinizde, macOS yeni bir sistem anlık görüntüsü oluşturur. macOS başlangıç birimi daha sonra bu yeni anlık görüntüye geçmek için **APFS'yi (Apple Dosya Sistemi)** kullanır. Sistem, güncelleme sırasında bir sorun çıkarsa her zaman önceki anlık görüntüye dönebildiğinden, güncellemelerin uygulanma süreci bütünüyle daha güvenli ve güvenilir hâle gelir.
3. **Veri Ayrımı**: macOS Catalina'da tanıtılan Veri ve Sistem birimi ayrımı kavramıyla birlikte, Mühürlü Sistem Anlık Görüntüsü özelliği tüm verilerinizin ve ayarlarınızın ayrı bir "**Veri**" biriminde saklanmasını sağlar. Bu ayrım, verilerinizi sistemden bağımsız kılar; böylece sistem güncellemeleri kolaylaşır ve sistem güvenliği artar.

APFS'nin alan paylaşımı özellikleri sayesinde bu anlık görüntülerin macOS tarafından otomatik olarak yönetildiğini ve diskinizde ek alan kaplamadığını unutmayın. Bu anlık görüntülerin, tüm sistemin kullanıcı tarafından erişilebilen yedekleri olan **Time Machine anlık görüntülerinden** farklı olduğunu da belirtmek önemlidir.

### <span class="translation-source-anchor" id="check-snapshots"></span>Anlık Görüntüleri Denetleme

**`diskutil apfs list`** komutu, **APFS birimlerinin ayrıntılarını** ve düzenlerini listeler:

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

Önceki çıktıda **kullanıcının erişebildiği konumların** `/System/Volumes/Data` altında bağlandığı görülebilir.

Ayrıca, **macOS Sistem birimi anlık görüntüsü** `/` konumuna bağlanır ve **mühürlenmiştir** (işletim sistemi tarafından kriptografik olarak imzalanmıştır). Dolayısıyla SIP atlatılır ve anlık görüntü değiştirilirse **işletim sistemi artık önyükleme yapamaz**.

Ayrıca şu komutu çalıştırarak **mührün etkin olduğunu doğrulamak** mümkündür:

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

Ayrıca, anlık görüntü diski **salt okunur** olarak da bağlanır:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [SyScan360 - Stefan Esser - OS X El Capitan S\H/IP'yi batırıyor](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Objective-See Blogu](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: "Kimlik doğrulamasız" (üç) mantık hatası, yaşasın! - Objective-See Blogu](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft, Sistem Bütünlüğü Koruması'nı atlatabilecek yeni macOS güvenlik açığı Shrootless'ı buldu](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [Teknik Analiz: CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [Apple'ın meyvesiz rootless güvenliği, bir tweet'e sığan kodla kırıldı - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Apple'ın Sistem Bütünlüğü Koruması'nı Atlatma - Objective-See Blog](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - Migren Olmak - MacOS'ta Eşsiz SIP Atlatma - Or, Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple, Yükleyici Betiklerindeki Güvenlik Açıklarını Gideriyor - Kandji Blog](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: SIP Atlatma POC'si Tweet'e Bile Sığar](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
