# <span class="translation-source-anchor" id="macos-gatekeeper--quarantine--xprotect"></span>macOS Gatekeeper / Karantina / XProtect

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="gatekeeper"></span>Kapı bekçisi

**Gatekeeper** , Mac işletim sistemleri için geliştirilmiş ve kullanıcıların sistemlerinde **yalnızca güvenilir yazılımları çalıştırmasını** sağlamayı amaçlayan bir güvenlik özelliğidir. Kullanıcının App Store dışındaki **kaynaklardan** (ör. bir uygulama, eklenti veya yükleyici paketi) indirip açmaya çalıştığı yazılımları **doğrulayarak** çalışır.

Gatekeeper’ın temel mekanizması **doğrulama** sürecidir. İndirilen yazılımın **tanınmış bir geliştirici tarafından imzalanıp imzalanmadığını** kontrol ederek yazılımın gerçekliğini doğrular. Ayrıca yazılımın **Apple tarafından noter tasdikinden geçirilip geçirilmediğini** kontrol eder; böylece bilinen kötü amaçlı içerik barındırmadığını ve noter tasdikinden sonra üzerinde değişiklik yapılmadığını doğrular.

Buna ek olarak Gatekeeper, indirilen yazılım ilk kez açılırken kullanıcıdan **açılmasına onay vermesini isteyerek** kullanıcı denetimini ve güvenliğini güçlendirir. Bu koruma, kullanıcıların zararsız bir veri dosyası sanabilecekleri, potansiyel olarak zararlı çalıştırılabilir kodları yanlışlıkla çalıştırmalarını önlemeye yardımcı olur.

### <span class="translation-source-anchor" id="application-signatures"></span>Uygulama İmzaları

Kod imzaları olarak da bilinen uygulama imzaları, Apple’ın güvenlik altyapısının önemli bir bileşenidir. Yazılımın yazarının (geliştiricinin) kimliğini **doğrulamak** ve kodun son imzalandığı zamandan beri değiştirilmediğinden emin olmak için kullanılırlar.

İşleyişi şöyledir:

1. **Uygulamayı imzalama:** Geliştirici uygulamasını dağıtmaya hazır olduğunda, **uygulamayı özel bir anahtar kullanarak imzalar**. Bu özel anahtar, geliştirici Apple Developer Program’a kaydolduğunda **Apple’ın geliştiriciye verdiği bir sertifikayla** ilişkilidir. İmzalama sürecinde uygulamanın tüm bileşenlerinin kriptografik özeti oluşturulur ve bu özet geliştiricinin özel anahtarıyla şifrelenir.
2. **Uygulamayı dağıtma:** İmzalanan uygulama, karşılık gelen genel anahtarı içeren geliştirici sertifikasıyla birlikte kullanıcılara dağıtılır.
3. **Uygulamayı doğrulama:** Kullanıcı uygulamayı indirip çalıştırmaya çalıştığında, Mac işletim sistemi özeti çözmek için geliştiricinin sertifikasındaki genel anahtarı kullanır. Ardından uygulamanın mevcut durumuna göre özeti yeniden hesaplar ve bunu çözülen özetle karşılaştırır. Özetler eşleşirse, **geliştirici imzaladığından beri uygulamada değişiklik yapılmadığı** anlamına gelir ve sistem uygulamanın çalışmasına izin verir.

Uygulama imzaları, Apple’ın Gatekeeper teknolojisinin temel bir parçasıdır. Kullanıcı **internet üzerinden indirdiği bir uygulamayı açmaya** çalıştığında Gatekeeper uygulama imzasını doğrular. Uygulama, Apple’ın tanınmış bir geliştiriciye verdiği sertifikayla imzalanmışsa ve kodda oynama yapılmamışsa Gatekeeper uygulamanın çalışmasına izin verir. Aksi takdirde uygulamayı engeller ve kullanıcıyı uyarır.

macOS Catalina’dan itibaren **Gatekeeper, uygulamanın Apple tarafından noter tasdikinden geçirilip geçirilmediğini de denetler** ve böylece ek bir güvenlik katmanı sağlar. Noter tasdiki sürecinde uygulama bilinen güvenlik sorunları ve kötü amaçlı kod açısından denetlenir. Denetimler başarılı olursa Apple, Gatekeeper’ın doğrulayabileceği bir bilet ekler.

#### <span class="translation-source-anchor" id="check-signatures"></span>İmzaları Denetleme

Bazı **kötü amaçlı yazılım örneklerini** incelerken, ikili dosyanın imzasını her zaman **kontrol etmelisiniz** ; çünkü onu imzalayan **geliştirici** zaten **ilişkili** **kötü amaçlı yazılımla.**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo
```

### <span class="translation-source-anchor" id="notarization"></span>Noter Onayı

Apple'ın noter onayı süreci, kullanıcıları potansiyel olarak zararlı yazılımlardan korumak için ek bir güvenlik önlemi sağlar. Bu süreçte **geliştirici, uygulamasını incelenmek üzere gönderir** ve **Apple'ın Noter Onay Hizmeti** tarafından değerlendirilmesini sağlar; bu işlem App Review ile karıştırılmamalıdır. Bu hizmet, gönderilen yazılımları **kötü amaçlı içerik** ve kod imzalamayla ilgili olası sorunlar açısından inceleyen **otomatik bir sistemdir** .

Yazılım bu incelemeden herhangi bir sorun saptanmadan **geçerse** , Noter Onay Hizmeti bir noter onayı bileti oluşturur. Ardından geliştiricinin **bu bileti yazılıma eklemesi** gerekir; bu işlem “zımbalama” olarak bilinir. Ayrıca noter onayı bileti çevrimiçi olarak da yayımlanır; böylece Apple'ın güvenlik teknolojisi Gatekeeper bu bilete erişebilir.

Kullanıcının yazılımı ilk kez yüklemesi veya çalıştırması sırasında, noter onayı biletinin (ister yürütülebilir dosyaya zımbalanmış ister çevrimiçi bulunmuş olsun) varlığı, **Gatekeeper'a yazılımın Apple tarafından noter onayından geçirildiğini bildirir**. Bunun sonucunda Gatekeeper, ilk açılış iletişim kutusunda yazılımın Apple tarafından kötü amaçlı içerik açısından denetlendiğini belirten açıklayıcı bir mesaj gösterir. Bu süreç, kullanıcıların sistemlerine yükledikleri veya çalıştırdıkları yazılımların güvenliğine duydukları güveni böylece artırır.

### <span class="translation-source-anchor" id="spctl--syspolicyd"></span>spctl ve syspolicyd

> [!CAUTION]
> Sequoia sürümünden itibaren **`spctl`** artık Gatekeeper yapılandırmasını değiştirmeye izin vermiyor.

**`spctl`** , Gatekeeper'ı listelemek ve onunla etkileşim kurmak için kullanılan CLI aracıdır (`syspolicyd` arka plan hizmetiyle XPC mesajları üzerinden). Örneğin, Gatekeeper'ın **durumunu** şu komutla görebilirsiniz:

```bash
# Check the status
spctl --status
```

> [!CAUTION]
> Gatekeeper imza denetimlerinin her dosyada değil, yalnızca **Quarantine özniteliğine sahip dosyalarda** yapıldığını unutmayın.

Gatekeeper, **tercihlere ve imzaya** göre bir ikili dosyanın çalıştırılıp çalıştırılamayacağını denetler:

<figure><img src="../../../images/image (1150).png" alt=""><figcaption></figcaption></figure>

**`syspolicyd`** , Gatekeeper'ı uygulamaktan sorumlu ana arka plan hizmetidir. `/var/db/SystemPolicy` konumunda bir veritabanı tutar ve veritabanını destekleyen kodu [burada](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/policydb.cpp) bulabilirsiniz ve [SQL şablonunu burada](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/syspolicy.sql) bulabilirsiniz. Veritabanının SIP kısıtlamalarına tabi olmadığını ve root tarafından yazılabildiğini unutmayın. Diğer veritabanının bozulması durumunda özgün yedek olarak `/var/db/.SystemPolicy-default` veritabanı kullanılır.

Ayrıca **`/var/db/gke.bundle`** ve **`/var/db/gkopaque.bundle`** paketleri, veritabanına eklenen kuralları içeren dosyalar barındırır. Bu veritabanını root olarak şu komutla inceleyebilirsiniz:

```bash
# Open database
sqlite3 /var/db/SystemPolicy

# Get allowed rules
SELECT requirement,allow,disabled,label from authority where label != 'GKE' and disabled=0;
requirement|allow|disabled|label
anchor apple generic and certificate 1[subject.CN] = "Apple Software Update Certification Authority"|1|0|Apple Installer
anchor apple|1|0|Apple System
anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists|1|0|Mac App Store
anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and (certificate leaf[field.1.2.840.113635.100.6.1.14] or certificate leaf[field.1.2.840.113635.100.6.1.13]) and notarized|1|0|Notarized Developer ID
[...]
```

**`syspolicyd`** ayrıca `assess`, `update` gibi farklı işlemler sunan bir XPC sunucusunu da kullanıma açar; `record` ve `cancel` işlemlerine **`Security.framework`'ün `SecAssessment*`** API'leri aracılığıyla da erişilebilir ve **`spctl`** aslında XPC üzerinden **`syspolicyd`** ile iletişim kurar.

İlk kuralın "**App Store**" ile, ikincisinin ise "**Developer ID**" ile bittiğine ve önceki görüntüde **App Store'dan gelen uygulamaları ve kimliği doğrulanmış geliştiricilerin uygulamalarını çalıştırmaya izin verecek şekilde etkinleştirildiğine** dikkat edin.\
Bu ayarı App Store olarak **değiştirirseniz** , "**Notarized Developer ID" kuralları kaybolur**.

Ayrıca **GKE türünde** binlerce kural vardır:

```bash
SELECT requirement,allow,disabled,label from authority where label = 'GKE' limit 5;
cdhash H"b40281d347dc574ae0850682f0fd1173aa2d0a39"|1|0|GKE
cdhash H"5fd63f5342ac0c7c0774ebcbecaf8787367c480f"|1|0|GKE
cdhash H"4317047eefac8125ce4d44cab0eb7b1dff29d19a"|1|0|GKE
cdhash H"0a71962e7a32f0c2b41ddb1fb8403f3420e1d861"|1|0|GKE
cdhash H"8d0d90ff23c3071211646c4c9c607cdb601cb18f"|1|0|GKE
```

Bunlar, şunlara ait özet değerleridir:

- `/var/db/SystemPolicyConfiguration/gke.bundle/Contents/Resources/gke.auth`
- `/var/db/gke.bundle/Contents/Resources/gk.db`
- `/var/db/gkopaque.bundle/Contents/Resources/gkopaque.db`

Ya da önceki bilgileri şu komutla listeleyebilirsiniz:

```bash
sudo spctl --list
```

**`--master-disable`** ve **`--global-disable`** **`spctl`** seçenekleri bu imza denetimlerini tamamen **devre dışı bırakır** :

```bash
# Disable GateKeeper
spctl --global-disable
spctl --master-disable

# Enable it
spctl --global-enable
spctl --master-enable
```

Tamamen etkinleştirildiğinde yeni bir seçenek görünür:

<figure><img src="../../../images/image (1151).png" alt=""><figcaption></figcaption></figure>

Şununla **bir uygulamanın GateKeeper tarafından çalıştırılmasına izin verilip verilmeyeceğini denetlemek** mümkündür:

```bash
spctl --assess -v /Applications/App.app
```

macOS 14 ve sonraki sürümlerde **`syspolicy_check`** , uygulama paketleri için dağıtım öncesinde kullanılabilecek, daha üst düzey ve kullanışlı bir denetimdir. Bu araç, yalın bir `spctl` sonucuna kıyasla daha eyleme dönüştürülebilir güvenilir yürütme tanılamaları sunar. Bununla birlikte Apple, karantina bilgisinin aktarımını da sınadığı için gerçek indirme/çıkarma/ilk açılış akışının denenmesini önermeye devam ediyor.<sup>[[14]](#references)</sup>

```bash
# Check the complete app bundle before distribution
syspolicy_check distribution /path/to/App.app

# Keep the lower-level assessment when comparing policy outcomes
spctl --assess --type execute -vv /path/to/App.app
```

Belirli uygulamaların çalıştırılmasına izin vermek için GateKeeper'a şu komutla yeni kurallar eklemek mümkündür:

```bash
# Check if allowed - nop
spctl --assess -v /Applications/App.app
/Applications/App.app: rejected
source=no usable signature

# Add a label and allow this label in GateKeeper
sudo spctl --add --label "whitelist" /Applications/App.app
sudo spctl --enable --label "whitelist"

# Check again - yep
spctl --assess -v /Applications/App.app
/Applications/App.app: accepted
```

**Çekirdek uzantılarına** gelince, `/var/db/SystemPolicyConfiguration` klasöründe yüklenmesine izin verilen kext'lerin listelerini içeren dosyalar bulunur. Ayrıca `spctl`, `com.apple.private.iokit.nvram-csr` yetkisine sahiptir; çünkü önceden onaylanmış yeni çekirdek uzantıları ekleyebilir. Bunların `kext-allowed-teams` anahtarı altında NVRAM'e de kaydedilmesi gerekir.

#### <span class="translation-source-anchor" id="managing-gatekeeper-on-macos-15-sequoia-and-later"></span>macOS 15 (Sequoia) ve sonraki sürümlerde Gatekeeper'ı yönetme

- Finder'daki uzun süredir kullanılan **Ctrl+Open / Sağ tık → Aç** atlatma yöntemi kaldırıldı; ilk engelleme iletişim kutusunun ardından kullanıcıların engellenen bir uygulamaya **Sistem Ayarları → Gizlilik ve Güvenlik → Yine de Aç** yoluyla açıkça izin vermesi gerekiyor.<sup>[[4]](#references)</sup>
- `spctl --master-disable/--global-disable` artık gözetimsiz ilke değişiklikleri için kabul edilmiyor. Kural veritabanını veya genel değerlendirme durumunu değiştiren işlemler kullanımdan kaldırılmıştır. Bu nedenle değerlendirme için `spctl`'i kullanın; zorunlu kılma ayarlarını ise kullanıcı arayüzü veya MDM üzerinden yapılandırın.

macOS 15 Sequoia'dan itibaren son kullanıcılar Gatekeeper ilkesini artık `spctl` üzerinden değiştiremez. Yönetim, Sistem Ayarları üzerinden veya `com.apple.systempolicy.control` yükünü içeren bir MDM yapılandırma profili dağıtılarak gerçekleştirilir. App Store'dan gelen uygulamalara ve kimliği doğrulanmış geliştiricilere izin veren (ancak "Her Yerden" gelenlere izin vermeyen) örnek profil parçası:

<details>
<summary>App Store'dan gelen uygulamalara ve kimliği doğrulanmış geliştiricilere izin veren MDM profili</summary>

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key>
      <string>com.apple.systempolicy.control</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>PayloadIdentifier</key>
      <string>com.example.gatekeeper</string>
      <key>EnableAssessment</key>
      <true/>
      <key>AllowIdentifiedDevelopers</key>
      <true/>
    </dict>
  </array>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadIdentifier</key>
  <string>com.example.profile.gatekeeper</string>
  <key>PayloadUUID</key>
  <string>00000000-0000-0000-0000-000000000000</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadDisplayName</key>
  <string>Gatekeeper</string>
</dict>
</plist>
```

</details>

### <span class="translation-source-anchor" id="quarantine-files"></span>Karantina Dosyaları

Bir uygulama veya dosya **indirildiğinde** , web tarayıcıları veya e-posta istemcileri gibi belirli macOS **uygulamaları** , indirilen dosyaya genellikle "**karantina işareti**" olarak bilinen bir **genişletilmiş dosya özniteliği ekler**. Bu öznitelik, dosyayı güvenilmeyen bir kaynaktan (internet) geldiği ve potansiyel riskler taşıyabileceği gerekçesiyle **işaretlemeye** yarayan bir güvenlik önlemidir. Ancak tüm uygulamalar bu özniteliği eklemez; örneğin yaygın BitTorrent istemcisi yazılımları genellikle bu süreci atlar.

**Karantina işaretinin varlığı, kullanıcı dosyayı çalıştırmaya çalıştığında macOS'in Gatekeeper güvenlik özelliğine sinyal verir**.

**Karantina işareti yoksa** (bazı BitTorrent istemcileri üzerinden indirilen dosyalarda olduğu gibi), Gatekeeper'ın **denetimleri yapılmayabilir**. Bu nedenle kullanıcılar, daha az güvenli veya bilinmeyen kaynaklardan indirilen dosyaları açarken dikkatli olmalıdır.

> [!NOTE] > **Kod imzalarının** **geçerliliğini** denetlemek; kodun ve pakete dahil tüm kaynakların kriptografik **özetlerinin** oluşturulmasını içeren **kaynak yoğun** bir işlemdir. Ayrıca, sertifika geçerliliğini denetlemek için sertifikanın düzenlendikten sonra iptal edilip edilmediğini öğrenmek üzere Apple sunucularına **çevrimiçi bir denetim** yapılması gerekir. Bu nedenlerden dolayı, kod imzasının ve noter onayının tamamını denetlemek **bir uygulama her başlatıldığında yapılması pratik olmayan** bir işlemdir.
>
> Bu nedenle, bu denetimler **yalnızca karantina özniteliğine sahip uygulamalar çalıştırılırken yapılır.**

> [!WARNING]
> Bu öznitelik, dosyayı oluşturan/indiren **uygulama tarafından ayarlanmalıdır** .
>
> Ancak korumalı alana alınmış dosyalar, oluşturdukları her dosyaya bu özniteliği ekler. Korumalı alana alınmamış uygulamalar da bu özniteliği kendileri ayarlayabilir veya [**LSFileQuarantineEnabled**](https://developer.apple.com/documentation/bundleresources/information_property_list/lsfilequarantineenabled?language=objc) anahtarını sistemin oluşturulan dosyalara `com.apple.quarantine` genişletilmiş özniteliğini eklemesini sağlayan **Info.plist** dosyasında belirtebilir,

Ayrıca, **`qtn_proc_apply_to_self`** çağrısı yapan bir işlem tarafından oluşturulan tüm dosyalar karantinaya alınır. Ya da **`qtn_file_apply_to_path`** API'si, belirtilen dosya yoluna karantina özniteliğini ekler.

Durumunu **denetlemek ve etkinleştirmek/devre dışı bırakmak** (root gerekir) mümkündür:

```bash
spctl --status
assessments enabled

spctl --enable
spctl --disable
#You can also allow nee identifies to execute code using the binary "spctl"
```

Bir dosyada karantina genişletilmiş özniteliği olup olmadığını **öğrenmek** için şunu da kullanabilirsiniz:

```bash
xattr file.png
com.apple.macl
com.apple.quarantine
```

**Genişletilmiş** **özniteliklerin** **değerini** denetleyin ve karantina özniteliğini hangi uygulamanın yazdığını şu komutla öğrenin:

```bash
xattr -l portada.png
com.apple.macl:
00000000  03 00 53 DA 55 1B AE 4C 4E 88 9D CA B7 5C 50 F3  |..S.U..LN.....P.|
00000010  16 94 03 00 27 63 64 97 98 FB 4F 02 84 F3 D0 DB  |....'cd...O.....|
00000020  89 53 C3 FC 03 00 27 63 64 97 98 FB 4F 02 84 F3  |.S....'cd...O...|
00000030  D0 DB 89 53 C3 FC 00 00 00 00 00 00 00 00 00 00  |...S............|
00000040  00 00 00 00 00 00 00 00                          |........|
00000048
com.apple.quarantine: 00C1;607842eb;Brave;F643CD5F-6071-46AB-83AB-390BA944DEC5
# 00c1 -- The user has been allowed to execute this file (QTN_FLAG_USER_APPROVED = 0x0040)
# 607842eb -- Timestamp
# Brave -- App
# F643CD5F-6071-46AB-83AB-390BA944DEC5 -- UID assigned to the file downloaded
```

Aslında bir işlem, "oluşturduğu dosyalara karantina işaretleri ekleyebilir" (oluşturulan bir dosyaya USER_APPROVED işaretini eklemeyi denedim ama eklenmedi):

<details>

<summary>Kaynak kodu, karantina işaretlerini uygula</summary>

```c
#include <stdio.h>
#include <stdlib.h>

enum qtn_flags {
    QTN_FLAG_DOWNLOAD = 0x0001,
    QTN_FLAG_SANDBOX = 0x0002,
    QTN_FLAG_HARD = 0x0004,
    QTN_FLAG_USER_APPROVED = 0x0040,
};

#define qtn_proc_alloc _qtn_proc_alloc
#define qtn_proc_apply_to_self _qtn_proc_apply_to_self
#define qtn_proc_free _qtn_proc_free
#define qtn_proc_init _qtn_proc_init
#define qtn_proc_init_with_self _qtn_proc_init_with_self
#define qtn_proc_set_flags _qtn_proc_set_flags
#define qtn_file_alloc _qtn_file_alloc
#define qtn_file_init_with_path _qtn_file_init_with_path
#define qtn_file_free _qtn_file_free
#define qtn_file_apply_to_path _qtn_file_apply_to_path
#define qtn_file_set_flags _qtn_file_set_flags
#define qtn_file_get_flags _qtn_file_get_flags
#define qtn_proc_set_identifier _qtn_proc_set_identifier

typedef struct _qtn_proc *qtn_proc_t;
typedef struct _qtn_file *qtn_file_t;

int qtn_proc_apply_to_self(qtn_proc_t);
void qtn_proc_init(qtn_proc_t);
int qtn_proc_init_with_self(qtn_proc_t);
int qtn_proc_set_flags(qtn_proc_t, uint32_t flags);
qtn_proc_t qtn_proc_alloc();
void qtn_proc_free(qtn_proc_t);
qtn_file_t qtn_file_alloc(void);
void qtn_file_free(qtn_file_t qf);
int qtn_file_set_flags(qtn_file_t qf, uint32_t flags);
uint32_t qtn_file_get_flags(qtn_file_t qf);
int qtn_file_apply_to_path(qtn_file_t qf, const char *path);
int qtn_file_init_with_path(qtn_file_t qf, const char *path);
int qtn_proc_set_identifier(qtn_proc_t qp, const char* bundleid);

int main() {

  qtn_proc_t qp = qtn_proc_alloc();
  qtn_proc_set_identifier(qp, "xyz.hacktricks.qa");
  qtn_proc_set_flags(qp, QTN_FLAG_DOWNLOAD | QTN_FLAG_USER_APPROVED);
  qtn_proc_apply_to_self(qp);
  qtn_proc_free(qp);

  FILE *fp;
  fp = fopen("thisisquarantined.txt", "w+");
  fprintf(fp, "Hello Quarantine\n");
  fclose(fp);

  return 0;

}
```

</details>

Bu özniteliği **kaldırmak** için:

```bash
xattr -d com.apple.quarantine portada.png
#You can also remove this attribute from every file with
find . -iname '*' -print0 | xargs -0 xattr -d com.apple.quarantine
```

Karantinaya alınmış tüm dosyaları bulmak için:

```bash
find / -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.quarantine"
```

Karantina bilgileri, dosyanın kaynağı hakkındaki verileri GUI'nin edinmesini sağlayan **`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`** konumunda LaunchServices tarafından yönetilen merkezi bir veritabanında da saklanır. Ayrıca, kaynaklarını gizlemek isteyen uygulamalar bu bilgilerin üzerine yazabilir. Üstelik bu işlem LaunchServices API'leri üzerinden de yapılabilir.

#### **libquarantine.dylib**

Bu kitaplık, genişletilmiş öznitelik alanlarının değiştirilmesine olanak tanıyan çeşitli işlevler sunar.

`qtn_file_*` API'leri dosya karantina ilkelerini ele alırken, `qtn_proc_*` API'leri süreçlere (süreç tarafından oluşturulan dosyalara) uygulanır. Dışa aktarılmayan `__qtn_syscall_quarantine*` işlevleri, ilk bağımsız değişken olarak "Quarantine" ile `mac_syscall`'ı çağıran ve istekleri `Quarantine.kext`'e gönderen ilkeleri uygular.

#### **Quarantine.kext**

Çekirdek uzantısı sistemde yalnızca **çekirdek önbelleği** üzerinden kullanılabilir; ancak uzantının sembolleri çözümlenmiş bir sürümünü içeren [**https://developer.apple.com/**](https://developer.apple.com/) üzerinden **Kernel Debug Kit'i** indirmeniz _mümkün_ .

Bu Kext, tüm dosya yaşam döngüsü olaylarını yakalamak için MACF aracılığıyla çeşitli çağrılara kancalar yerleştirir: oluşturma, açma, yeniden adlandırma, sabit bağlantı oluşturma... hatta `setxattr` çağrısı bile, `com.apple.quarantine` genişletilmiş özniteliğinin ayarlanmasını önlemek için yakalanır.

Ayrıca birkaç MIB kullanır:

- `security.mac.qtn.sandbox_enforce`: Karantinayı Sandbox genelinde zorunlu kılar
- `security.mac.qtn.user_approved_exec`: Karantinadaki süreçler yalnızca onaylanmış dosyaları çalıştırabilir

#### <span class="translation-source-anchor" id="provenance-xattr-ventura-and-later"></span>Provenance genişletilmiş özniteliği (Ventura ve sonrası)

macOS 13 Ventura, karantinaya alınmış bir uygulamanın çalıştırılmasına ilk kez izin verildiğinde doldurulan ayrı bir provenance mekanizması kullanıma sundu.<sup>[[2]](#references)</sup> İki bileşen oluşturulur:

- `com.apple.provenance` genişletilmiş özniteliği, `.app` paket dizininde bulunur (birincil anahtar ve bayrakları içeren, sabit boyutlu ikili değer).
- ExecPolicy veritabanındaki `provenance_tracking` tablosunda yer alan `/var/db/SystemPolicyConfiguration/ExecPolicy/` satırı, uygulamanın cdhash değerini ve üst verilerini saklar.

Pratik kullanım:

```bash
# Inspect provenance xattr (if present)
xattr -p com.apple.provenance /Applications/Some.app | hexdump -C

# Observe Gatekeeper/provenance events in real time
log stream --style syslog --predicate 'process == "syspolicyd"'

# Retrieve historical Gatekeeper decisions for a specific bundle
log show --last 2d --style syslog --predicate 'process == "syspolicyd" && eventMessage CONTAINS[cd] "GK scan"'
```

### XProtect

XProtect, macOS'te yerleşik bir **kötü amaçlı yazılımdan koruma** özelliğidir. XProtect, bilinen kötü amaçlı yazılımlar ve güvenli olmayan dosya türlerinden oluşan veritabanına göre **her uygulamayı ilk kez başlatıldığında veya değiştirildiğinde denetler** . Safari, Mail veya Mesajlar gibi belirli uygulamalar üzerinden bir dosya indirdiğinizde XProtect dosyayı otomatik olarak tarar. Dosya veritabanındaki bilinen kötü amaçlı yazılımlardan biriyle eşleşirse XProtect **dosyanın çalışmasını engeller** ve sizi tehdit konusunda uyarır.

XProtect veritabanı, Apple tarafından yeni kötü amaçlı yazılım tanımlarıyla **düzenli olarak güncellenir** ve bu güncellemeler Mac'inize otomatik olarak indirilip yüklenir. Böylece XProtect, bilinen en yeni tehditlere karşı her zaman güncel kalır.

Ancak **XProtect'in tüm özelliklere sahip bir antivirüs çözümü olmadığını** belirtmek gerekir. Yalnızca bilinen tehditlerden oluşan belirli bir listeyi denetler ve çoğu antivirüs yazılımı gibi erişim sırasında tarama yapmaz.

En son XProtect güncellemesi hakkında şu komutu çalıştırarak bilgi alabilirsiniz:

```bash
system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A 4 "XProtectPlistConfigData" | tail -n 5
```

XProtect, SIP tarafından korunan **/Library/Apple/System/Library/CoreServices/XProtect.bundle** konumunda bulunur; paket içinde XProtect'in kullandığı bilgileri bulabilirsiniz:

- **`XProtect.bundle/Contents/Resources/LegacyEntitlementAllowlist.plist`**: Bu cdhash değerlerine sahip kodların eski yetkilendirmeleri kullanmasına izin verir.
- **`XProtect.bundle/Contents/Resources/XProtect.meta.plist`**: BundleID ve TeamID aracılığıyla yüklenmesi yasaklanan veya en düşük sürüm gereksinimi belirtilen eklentilerin ve uzantıların listesi.
- **`XProtect.bundle/Contents/Resources/XProtect.yara`**: Kötü amaçlı yazılımları tespit etmek için kullanılan Yara kuralları.
- **`XProtect.bundle/Contents/Resources/gk.db`**: letilen uygulamaların ve TeamID'lerin karmalarını içeren SQLite3 veritabanı.

XProtect ile ilişkili olan ancak Gatekeeper sürecinde yer almayan başka bir Uygulamanın **`/Library/Apple/System/Library/CoreServices/XProtect.app`** konumunda bulunduğunu unutmayın.

> XProtect Remediator: Güncel macOS sürümlerinde Apple, kötü amaçlı yazılım ailelerini tespit edip etkisiz hâle getirmek için launchd aracılığıyla düzenli olarak çalışan isteğe bağlı tarayıcılar (XProtect Remediator) sunar. Bu taramaları birleşik günlüklerde gözlemleyebilirsiniz:
>
> ```bash
> log show --last 2h --predicate 'subsystem == "com.apple.XProtectFramework" || category CONTAINS "XProtect"' --style syslog
> ```

### <span class="translation-source-anchor" id="not-gatekeeper"></span>Gatekeeper Değil

> [!CAUTION]
> Gatekeeper'ın **her çalıştırdığınızda** yürütülmediğini unutmayın; yalnızca _**AppleMobileFileIntegrity**_ (AMFI), daha önce Gatekeeper tarafından çalıştırılmış ve doğrulanmış bir uygulamayı çalıştırdığınızda **yürütülebilir kod imzalarını doğrular** .

Bu nedenle, geçmişte bir uygulamayı Gatekeeper'da önbelleğe almak için çalıştırmak, ardından **uygulamanın yürütülebilir olmayan dosyalarını değiştirmek** (Electron asar veya NIB dosyaları gibi) mümkündü ve başka bir koruma yoksa uygulama **kötü amaçlı** eklemelerle **çalıştırılıyordu** .

Ancak artık bu mümkün değil, çünkü macOS uygulama paketlerinin içindeki dosyaların **değiştirilmesini engelliyor** . Dolayısıyla [Dirty NIB](../macos-proces-abuse/macos-dirty-nib.md) saldırısını denerseniz, artık bundan yararlanmanın mümkün olmadığını görürsünüz; çünkü uygulamayı Gatekeeper'da önbelleğe almak için çalıştırdıktan sonra paketi değiştiremezsiniz. Örneğin Contents dizininin adını istismarda belirtildiği gibi NotCon olarak değiştirip ardından uygulamanın ana ikilisini Gatekeeper'da önbelleğe almak için çalıştırırsanız, bu bir hatayı tetikler ve uygulama çalıştırılmaz.

Harici göreli yolların korunmasına bağlı indirilen bir uygulama dylib-hijack testi için [sembolik bağlantılı yürütülebilir dosya ve App Translocation](../macos-proces-abuse/macos-library-injection/#symlinked-executable-and-app-translocation) bölümüne bakın.

## <span class="translation-source-anchor" id="gatekeeper-bypasses"></span>Gatekeeper Atlatmaları

Gatekeeper'ı atlamanın herhangi bir yolu (kullanıcıya bir şey indirip Gatekeeper'ın buna izin vermemesi gerekirken onu çalıştırmasını sağlamak), macOS'te güvenlik açığı sayılır. Geçmişte Gatekeeper'ı atlatmaya imkân veren tekniklere atanmış bazı CVE'ler şunlardır:

### [CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)

Çıkarma işlemi için **Arşiv İzlencesi** kullanıldığında, **886 karakteri aşan yollara** sahip dosyalara com.apple.quarantine genişletilmiş özniteliğinin eklenmediği gözlemlendi. Bu durum, söz konusu dosyaların Gatekeeper'ın güvenlik denetimlerini **atlamasına** istemeden olanak tanıyor.<sup>[[5]](#references)</sup>

Daha fazla bilgi için [**orijinal rapora**](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810) bakın.<sup>[[5]](#references)</sup>

### [CVE-2021-30990](https://ronmasas.com/posts/bypass-macos-gatekeeper)

**Automator** ile bir uygulama oluşturulduğunda, neyi çalıştırması gerektiğine ilişkin bilgiler yürütülebilir dosyada değil, `application.app/Contents/document.wflow` içinde bulunur. Yürütülebilir dosya, **Automator Application Stub** adlı genel bir Automator ikilisinden ibarettir.

Dolayısıyla `application.app/Contents/MacOS/Automator\ Application\ Stub` dosyasını **sistemdeki başka bir Automator Application Stub dosyasına sembolik bağlantıyla yönlendirebilir** ve böylece `document.wflow` içindeki şeyi çalıştırabilirsiniz (betiğinizi) çünkü gerçek yürütülebilir dosyada karantina xattr'ı bulunmadığından, **Gatekeeper'ı tetiklemeden** .<sup>[[6]](#references)</sup>

Beklenen konum örneği: `/System/Library/CoreServices/Automator\ Application\ Stub.app/Contents/MacOS/Automator\ Application\ Stub`

Daha fazla bilgi için [**orijinal rapora**](https://ronmasas.com/posts/bypass-macos-gatekeeper) bakın.<sup>[[6]](#references)</sup>

### [CVE-2022-22616](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)

Bu atlatma yönteminde, sıkıştırmaya `application.app/Contents` yerine `application.app` konumundan başlayan bir uygulamayı içeren zip dosyası oluşturuldu. Böylece **karantina özniteliği** , **`application.app/Contents` içindeki tüm dosyalara** uygulandı, ancak Gatekeeper'ın denetlediği **`application.app` öğesine uygulanmadı**; bu nedenle Gatekeeper atlatıldı; çünkü `application.app` başlatıldığında **karantina özniteliği yoktu.**<sup>[[7]](#references)</sup>

```bash
zip -r test.app/Contents test.zip
```

Daha fazla bilgi için [**orijinal rapora**](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/) bakın.<sup>[[7]](#references)</sup>

### [CVE-2022-32910](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-32910)

Bileşenler farklı olsa da bu güvenlik açığından yararlanma yöntemi öncekiyle çok benzerdir. Bu durumda **`application.app/Contents`** konumundan bir Apple Archive oluşturacağız; böylece **`application.app` karantina özniteliğini almayacak** , **Archive Utility** tarafından açıldığında.<sup>[[8]](#references)</sup>

```bash
aa archive -d test.app/Contents -o test.app.aar
```

Daha fazla bilgi için [**orijinal rapora**](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/) bakın.<sup>[[8]](#references)</sup>

### [CVE-2022-42821](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)

ACL'deki **`writeextattr`** , herhangi birinin dosyaya öznitelik yazmasını önlemek için kullanılabilir:

```bash
touch /tmp/no-attr
chmod +a "everyone deny writeextattr" /tmp/no-attr
xattr -w attrname vale /tmp/no-attr
xattr: [Errno 13] Permission denied: '/tmp/no-attr'
```

`com.apple.acl.text`/AppleDouble mekanizması ve yan dosyaların eksiksiz yeniden oluşturulması için [AppleDouble ACL karantina atlatma yeniden oluşturması](macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md) sayfasına bakın. Gatekeeper'ın uygulama ZIP'i varyantında şu işlem dizisi kullanılır:

```bash
chmod +a "everyone deny write,writeattr,writeextattr" /tmp/test
ditto -c -k test test.zip
python3 -m http.server
# Download the zip from the browser and decompress it, the file should be without a quarantine xattr
```

Daha fazla bilgi için [**orijinal rapora**](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/) bakın.<sup>[[9]](#references)</sup>

Bunun AppleArchives kullanılarak da istismar edilebileceğini unutmayın:

```bash
mkdir app
touch app/test
chmod +a "everyone deny write,writeattr,writeextattr" app/test
aa archive -d app -o test.aar
```

### [CVE-2023-27943](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)

Bazı macOS iç sorunları nedeniyle **Google Chrome'un indirilen dosyalara karantina özniteliğini ayarlamadığı** keşfedildi.<sup>[[10]](#references)</sup>

### [CVE-2023-27951](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)

AppleDouble, bir dosyanın özniteliklerini adı `._` ile başlayan ayrı bir dosyada saklar; bu, dosya özniteliklerinin **macOS makineleri arasında** kopyalanmasını sağlar. Ancak bir AppleDouble dosyası açıldıktan sonra `._` ile başlayan dosyaya **karantina özniteliği atanmıyordu**.<sup>[[11]](#references)</sup>

```bash
mkdir test
echo a > test/a
echo b > test/b
echo ._a > test/._a
aa archive -d test/ -o test.aar

# If you download and decompress the resulting test.aar, test/._a won't have a quarantine attribute
```

Karantina özniteliği ayarlanmamış bir dosya oluşturabilmek, **Gatekeeper'ı atlatmayı mümkün kılıyordu.** Yöntem, AppleDouble adlandırma kuralını (adı `._` ile başlatmayı) kullanarak **bir DMG uygulama dosyası oluşturmak** ve karantina özniteliği olmayan bu gizli dosyaya sembolik bağlantı veren **görünür bir dosya oluşturmaktı** .\
**dmg dosyası çalıştırıldığında**, karantina özniteliği olmadığı için **Gatekeeper'ı atlatır**.

```bash
# Create an app bundle with the backdoor an call it app.app

echo "[+] creating disk image with app"
hdiutil create -srcfolder app.app app.dmg

echo "[+] creating directory and files"
mkdir
mkdir -p s/app
cp app.dmg s/app/._app.dmg
ln -s ._app.dmg s/app/app.dmg

echo "[+] compressing files"
aa archive -d s/ -o app.aar
```

### [CVE-2023-41067]

Apple, macOS Sonoma 14.0'da LaunchServices mantık hatasını daha iyi denetimler uygulayarak giderdi. Kamuya açık güvenlik duyurusunda yalnızca bir uygulamanın Gatekeeper'ı atlatabileceği belirtiliyor; bu nedenle yalnızca CVE girdisine dayanarak belirli bir taşıyıcı biçim veya istismar zinciri olduğu sonucuna varmayın.<sup>[[13]](#references)</sup>

### [CVE-2024-27853]

Mart 2024'te yayımlanan macOS 14.4'te, `libarchive`'ın kötü amaçlı ZIP dosyalarını işlemesinden kaynaklanan Gatekeeper atlatma açığı, uygulamaların güvenlik değerlendirmesinden kaçmasına olanak tanıyordu. Apple'ın sorunu giderdiği 14.4 veya sonraki bir sürüme güncelleyin.<sup>[[1]](#references)</sup>

### [CVE-2024-44128](https://support.apple.com/en-us/121234)

İndirilen bir uygulamaya gömülü **Automator Quick Action iş akışı** , Gatekeeper değerlendirmesi yapılmadan tetiklenebiliyordu; çünkü iş akışları veri olarak ele alınıyor ve Automator yardımcı süreci tarafından normal noter onayı istemi yolunun dışında çalıştırılıyordu. Bu nedenle kabuk betiği çalıştıran bir Quick Action içeren (ör. `Contents/PlugIns/*.workflow/Contents/document.wflow` içinde) özel hazırlanmış bir `.app`, başlatılır başlatılmaz çalışabilirdi. Apple, Ventura **13.7**, Sonoma **14.7** ve Sequoia **15** sürümlerinde ek bir izin iletişim kutusu ekledi ve değerlendirme yolunu düzeltti.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quarantine-propagation-failures-at-extraction-and-copy-boundaries"></span>Çıkarma ve kopyalama sınırlarında karantina aktarım hataları

2024 tarihli bir araştırma, iZip (ZIP/TAR/7Z), Archiver (ARCHIVER/ZIP/TAR/7Z), BetterZip (ZIP/TAR/7Z), WinRAR (ZIP/TAR/7Z) ve 7z Utility'nin (DMG/ZIP/7Z) test edilen sürümlerinde aktarım boşlukları buldu; ayrıca VMware Tools ile ana makineden konuk makineye kopyalama sırasında özniteliğin kaybolduğunu gözlemledi. Sonradan birkaç üretici düzeltme duyurdu; bu nedenle bu adları kalıcı bir güvenlik açığı bulunan yazılım listesi olarak değil, **sürüme özgü yeniden test** için başlangıç noktaları olarak değerlendirin. Aynı güven sınırı sorunu yerel Unix iş akışları için de geçerlidir: `curl`/`scp` karantina eklemez ve komut satırındaki `tar`/`unzip`, bunu taşıyıcı arşivden otomatik olarak devralmaz.<sup>[[15]](#references)</sup>

Saldırı amaçlı testlerde, her tarayıcı, e-posta istemcisi, arşiv, disk imajı, bulut eşitleme, paylaşılan klasör ve VM kopyalama geçişinden **sonra** taşıyıcıyı ve son uygulamayı karşılaştırın. Açık bir `spctl` reddi, eksik bir xattr'ı düzeltmez: karantina yoksa, normal ilk açılış Gatekeeper yolu bu değerlendirmeyi hiç istemeyebilir.<sup>[[15]](#references)</sup>

```bash
# 1. Confirm the browser-downloaded carrier is quarantined
xattr -p com.apple.quarantine ./payload.zip

# 2. Extract/copy it through the application under test, then inspect the result
xattr -p com.apple.quarantine ./out/Payload.app || echo "QUARANTINE LOST"
spctl --assess --type execute -vv ./out/Payload.app

# 3. Enumerate every app bundle whose top-level directory lost the marker
find ./out -type d -name '*.app' -prune -exec sh -c \
  'for app do xattr -p com.apple.quarantine "$app" >/dev/null 2>&1 || echo "$app"; done' sh {} +
```

### <span class="translation-source-anchor" id="uchg-from-this-talk"></span>uchg ([bu konuşmadan](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf))

- Bir uygulama içeren dizin oluşturun.
- Uygulamaya uchg ekleyin.
- Uygulamayı tar.gz dosyasına sıkıştırın.
- tar.gz dosyasını bir kurbana gönderin.
- Kurban tar.gz dosyasını açar ve uygulamayı çalıştırır.
- Gatekeeper uygulamayı denetlemez.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="prevent-quarantine-xattr"></span>Karantina xattr'ını engelleme

Bir ".app" paketine karantina xattr'ı eklenmezse, çalıştırıldığında **Gatekeeper tetiklenmez**.

Genişletilmiş öznitelikleri engelleyebilen veya silebilen dosya sistemi, bayrak, ACL ve AppleDouble tabanlı temel yöntemler için [macOS FS Tricks](macos-fs-tricks/README.md#avoid-quarantine-xattrs-tricks) sayfasına bakın.





## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Apple Platform Security: macOS Sonoma 14.4'ün güvenlik içeriği hakkında (CVE-2024-27853 dahil)](https://support.apple.com/en-us/HT214084)
- [2] [Eclectic Light: macOS artık uygulamaların kaynağını nasıl izliyor?](https://eclecticlight.co/2023/05/10/how-macos-now-tracks-the-provenance-of-apps/)
- [3] [Apple: macOS Sonoma 14.7 / Ventura 13.7'nin güvenlik içeriği hakkında (CVE-2024-44128)](https://support.apple.com/en-us/121234)
- [4] [MacRumors: macOS 15 Sequoia, Gatekeeper'ı atlatan Control‑tıklama “Aç” yöntemini kaldırıyor](https://www.macrumors.com/2024/08/06/macos-sequoia-gatekeeper-security-change/)
- [5] [WithSecure Labs: CVE-2021-1810'un keşfi](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)
- [6] [CVE-2021-30990, macOS Gatekeeper'ı atlatma](https://ronmasas.com/posts/bypass-macos-gatekeeper)
- [7] [Jamf Threat Labs, Gatekeeper'ın atlatılmasına olanak tanıyan Safari güvenlik açığını tespit etti](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)
- [8] [Jamf Threat Labs, Gatekeeper'ın aşılmasına olanak tanıyan macOS Arşiv Yardımcı Programı güvenlik açığını tespit etti (CVE-2022-32910)](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/)
- [9] [Gatekeeper'ın Aşil topuğu: macOS güvenlik açığının ortaya çıkarılması](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)
- [10] [F-Secure: Gatekeeper'ı aşma güvenlik açığının keşfi (CVE-2023-27943)](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)
- [11] [Mac Monitor'ın yardımıyla Gatekeeper'ı aşma istismarını bulma ve bildirme](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)
- [12] [CODE BLUE 2023: macOS Güvenlik ve Gizlilik Mekanizmalarını Aşmak — Gatekeeper'dan Sistem Bütünlüğü Koruması'na (Koh Nakagawa)](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf)
- [13] [Apple: macOS Sonoma 14'ün güvenlik içeriği hakkında (CVE-2023-41067)](https://support.apple.com/en-us/HT213940)
- [14] [Apple Developer Forums: Noter onaylı bir ürünü test etme](https://developer.apple.com/forums/thread/130560)
- [15] [Unit 42: Gatekeeper'ı Aşmak — macOS Güvenlik Mekanizmasındaki Zayıflıkları Ortaya Çıkarmak](https://unit42.paloaltonetworks.com/gatekeeper-bypass-macos/)
{{#include ../../../banners/hacktricks-training.md}}
