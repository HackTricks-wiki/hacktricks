# <span class="translation-source-anchor" id="macos-security-protections"></span>macOS Güvenlik Korumaları

{{#include ../../../banners/hacktricks-training.md}}

## Gatekeeper

Gatekeeper genellikle **Karantina + Gatekeeper + XProtect** birleşimini ifade etmek için kullanılır. Bunlar, **kullanıcıların indirdiği potansiyel olarak kötü amaçlı yazılımları çalıştırmasını önlemeye** çalışan 3 macOS güvenlik modülüdür.

Daha fazla bilgi:


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>Sınırlayıcı Süreçler

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP - Sistem Bütünlüğü Koruması


{{#ref}}
macos-sip.md
{{#endref}}

### <span class="translation-source-anchor" id="sandbox"></span>Korumalı alan

macOS Sandbox, korumalı alan içinde çalışan **uygulamaları** , uygulamanın çalıştığı Sandbox profilinde **belirtilen izin verilen eylemlerle** sınırlar. Bu, **uygulamanın yalnızca beklenen kaynaklara erişmesini** sağlamaya yardımcı olur.


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC - **Şeffaflık, Onay ve Denetim**

**TCC (Şeffaflık, Onay ve Denetim)** bir güvenlik çerçevesidir. Özellikle hassas özelliklere erişimlerini düzenleyerek uygulamaların **izinlerini yönetmek** için tasarlanmıştır. Buna **konum servisleri, kişiler, fotoğraflar, mikrofon, kamera, erişilebilirlik ve tam disk erişimi** gibi öğeler dahildir. TCC, uygulamaların bu özelliklere yalnızca kullanıcıdan açık onay aldıktan sonra erişebilmesini sağlayarak gizliliği ve kişisel veriler üzerindeki denetimi güçlendirir.


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>Başlatma/Ortam Kısıtlamaları ve Güven Önbelleği

macOS'taki başlatma kısıtlamaları, bir süreci **kimin başlatabileceğini** , **nasıl** ve **nereden** başlatabileceğini tanımlayarak **süreçlerin başlatılmasını düzenleyen** bir güvenlik özelliğidir. macOS Ventura'da kullanıma sunulan bu özellik, sistem ikili dosyalarını bir **güven önbelleği** içinde kısıtlama kategorilerine ayırır. Her yürütülebilir ikili dosyanın **başlatılmasına** ilişkin **kuralları** vardır; bunlar **kendi**, **üst** ve **sorumlu** kısıtlamalarını içerir. macOS Sonoma'da üçüncü taraf uygulamalara **Ortam** Kısıtlamaları olarak genişletilen bu özellikler, süreç başlatma koşullarını düzenleyerek olası sistem istismarlarını azaltmaya yardımcı olur.


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT - Kötü Amaçlı Yazılım Kaldırma Aracı

Kötü Amaçlı Yazılım Kaldırma Aracı (MRT), macOS güvenlik altyapısının bir başka parçasıdır. Adından da anlaşılacağı üzere MRT'nin temel işlevi, **bilinen kötü amaçlı yazılımları bulaştıkları sistemlerden kaldırmaktır**.

Bir Mac'te kötü amaçlı yazılım algılandığında (XProtect tarafından veya başka bir yolla), MRT **kötü amaçlı yazılımı otomatik olarak kaldırmak** için kullanılabilir. MRT arka planda sessizce çalışır ve genellikle sistem güncellendiğinde ya da yeni bir kötü amaçlı yazılım tanımı indirildiğinde çalıştırılır (MRT'nin kötü amaçlı yazılımları algılamak için kullandığı kurallar ikili dosyanın içindeymiş gibi görünüyor).

XProtect ve MRT macOS'un güvenlik önlemlerinin birer parçası olsa da farklı işlevleri yerine getirir:

- **XProtect** önleyici bir araçtır. **Dosyalar indirilirken (belirli uygulamalar aracılığıyla) onları denetler** ve bilinen herhangi bir kötü amaçlı yazılım türü tespit ederse **dosyanın açılmasını engeller**; böylece kötü amaçlı yazılımın sisteminize en baştan bulaşmasını önler.
- **MRT** ise **tepkisel bir araçtır**. Sistemde kötü amaçlı yazılım tespit edildikten sonra çalışır ve sistemi temizlemek için zararlı yazılımı kaldırmayı amaçlar.

MRT uygulaması şurada bulunur: **`/Library/Apple/System/Library/CoreServices/MRT.app`**

## <span class="translation-source-anchor" id="background-tasks-management"></span>Arka Plan Görevleri Yönetimi

**macOS** artık bir araç, bilinen bir **kod yürütmesini kalıcı hâle getirme tekniği** (Giriş Öğeleri, Daemon'lar gibi) kullandığında **uyarı verir** ; böylece kullanıcı **hangi yazılımın kalıcı olduğunu** daha iyi bilir.<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

Bu işlem, `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd` konumunda bulunan bir **daemon** ve `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup> konumundaki **ajan** ile yürütülür.

**`backgroundtaskmanagementd`** , bir şeyin kalıcı bir klasöre yüklendiğini **FSEvents'leri alıp** bunlar için bazı **işleyiciler** oluşturarak anlar.<sup>[[1]](#references)</sup>

Ayrıca, Apple tarafından bakımı yapılan ve sıklıkla kalıcı hâle gelen **bilinen uygulamaları** içeren bir plist dosyası şu konumda bulunur: `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>Numaralandırma

Apple'ın CLI aracını çalıştırarak yapılandırılmış tüm arka plan öğelerini **listelemek** mümkündür:<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

Ayrıca bu bilgileri [**DumpBTM**](https://github.com/objective-see/DumpBTM) ile listelemek de mümkündür.<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

Bu bilgiler **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** içinde saklanır ve Terminal'in FDA erişimine ihtiyacı vardır.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>BTM ile Oynamak

Yeni bir kalıcılık öğesi bulunduğunda **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`** türünde bir olay oluşur. Dolayısıyla, bu **olayın** gönderilmesini veya **ajanın kullanıcıyı uyarmasını** **engellemenin** herhangi bir yolu saldırgana BTM'yi _**atlatmada**_ yardımcı olur.<sup>[[1]](#references)</sup>

- **Veritabanını sıfırlama**: Aşağıdaki komutu çalıştırmak veritabanını sıfırlar (veritabanının en baştan yeniden oluşturulması gerekir). Ancak bunu yaptıktan sonra, sistem yeniden başlatılana kadar **yeni kalıcılık uyarıları görünmez**.<sup>[[1]](#references)</sup>
  - **root** yetkisi gerekir.

```bash
# Reset the database
sfltool resettbtm
```

- **Ajanı durdurma**: Yeni tespitler bulunduğunda **kullanıcıyı uyarmaması** için ajana durdurma sinyali göndermek mümkündür.<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **Hata**: **Kalıcılık öğesini oluşturan süreç hemen ardından sonlanırsa**, daemon bu süreç hakkında **bilgi almaya** çalışır, **başarısız olur** ve yeni bir öğenin kalıcı hâle geldiğini bildiren **olayı gönderemez** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [OBTS v6.0: "macOS'un Arka Plan Görevleri Yönetiminin Gizemini Çözmek (ve Atlatmak)" - Patrick Wardle ve Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [Yeni (Geliştirici) Aracı: "DumpBTM" - Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Mac'te giriş öğelerini ve arka plan görevlerini yönetme - Apple Platform Deployment](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
