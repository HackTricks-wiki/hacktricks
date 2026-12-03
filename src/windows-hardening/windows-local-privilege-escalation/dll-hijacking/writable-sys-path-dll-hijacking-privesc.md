# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>Yazılabilir Sistem PATH’i + DLL Ele Geçirme ile Yetki Yükseltme

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>Giriş

Sistem genelindeki `PATH` içinde bir dizine **yazabiliyorsanız** (yalnızca kullanıcı `PATH`’inize değil), sistemde **yetkilerinizi yükseltebilirsiniz** .

Daha yüksek yetkilere sahip bir hizmet veya işlem, önceki arama konumlarında bulunmayan bir DLL’yi yüklemeye çalışıp sonunda yazılabilir sistem `PATH` dizinini aradığında, bu durum **DLL ele geçirme** yoluyla kötüye kullanılabilir.

Yazılabilir bir Makine `PATH` girdisi yalnızca bir **temeldir**; kod yürütüldüğünün kanıtı değildir. Standart arama sırasını kullanan, paketlenmemiş bir uygulamada `PATH`; yönlendirme, API kümeleri, SxS, yüklenmiş modül listesi, KnownDLLs, uygulama ve Windows dizinleri ile geçerli dizinden sonra aranır. Tam bir yol veya `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories` ilkesi, `PATH` aramasını tamamen devre dışı bırakabilir.<sup>[[4]](#references)</sup>

**DLL ele geçirme** hakkında daha fazla bilgi için bkz.:

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>DLL Ele Geçirme ile Yetki Yükseltme

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>Eksik DLL’yi Bulma

Önce, **yazılabilir bir sistem `PATH` dizininden DLL yüklemeye çalışan** ve **daha yüksek yetkilerle** çalışan bir **işlem belirleyin**.

Bu tekniğin yalnızca **Makine/Sistem PATH** girdisine bağlı olduğunu, **Kullanıcı PATH**’ine bağlı olmadığını unutmayın. Bu nedenle Procmon’da zaman harcamadan önce **Makine PATH** girdilerini listeleyip hangilerine yazılabildiğini kontrol etmekte fayda var:<sup>[[1]](#references)</sup>

```powershell
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ }
$machinePath | ForEach-Object {
    $path = $_.Trim()
    if ($path) {
        Write-Host "`n[*] $path"
        icacls $path 2>$null
    }
}
```

Grup üyeliği, reddetme ACE’leri ve devralınan izinler sonucu etkilediğinden ACL metni yanıltıcı olabilir. Yetkili bir testte, oluşturma/silme denemesi **geçerli belirtecin etkin erişimini** sınar (bu müdahalecidir ve uyarıları tetikleyebilir):<sup>[[1]](#references)</sup>

```powershell
$dirs = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } |
    Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $probe = Join-Path $dir ('.ht-write-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try { [IO.File]::WriteAllBytes($probe, [byte[]]@()); Remove-Item -LiteralPath $probe -Force; "[WRITABLE] $dir" }
    catch { }
}
```

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span>Hedefin etkin `PATH` değerini doğrulayın

Kayıt defterinden okunan Makine `PATH` değeri yapılandırma verisidir; yükleyici, **hedef işlemin** ortam bloğunu kullanır. Her işlemin kendine ait bir ortam bloğu vardır ve alt süreç normalde üst sürecinin ortamının bir kopyasını devralır. Dolayısıyla uzun süredir çalışan bir hizmet eski bir değeri koruyor olabilir; özel bir ortamla başlatılan bir hizmetin değeri de kabuğunuzda gördüğünüz değerden farklı olabilir. Hedef PID’nin tam dizin için yaptığı gözlemlenmiş Procmon yoklamasını kesin kanıt olarak değerlendirin; laboratuvar ortamında `PATH`’i değiştirdikten sonra, aramanın gerçekleşmediği sonucuna varmadan önce ilgili işlem ağacını yeniden başlatın veya sistemi yeniden başlatın.<sup>[[5]](#references)</sup>

Bu durumlarda sorun, söz konusu işlemlerin muhtemelen zaten çalışıyor olmasıdır. Hizmetlerin yüklemeyi deneyip başarısız olduğu DLL’leri belirlemek için Procmon’u mümkün olduğunca erken (işlemler başlamadan önce) başlatın ve ardından:

> [!WARNING]
> Kullanıcının yazabildiği bir dizini Makine `PATH`’ine eklemek **güvenlik açığına yol açan koşulu oluşturur**. Bunu yalnızca hangi ayrıcalıklı işlemlerin `PATH` dizinine ulaştığını ortaya çıkarmak için yalıtılmış bir araştırma VM’sinde yapın; değerlendirilen bir ana makinede sistem yapılandırmasını değiştirmeden mevcut yazılabilir girdiyi izleyin.<sup>[[1]](#references)</sup>

- **Oluşturun** : `C:\privesc_hijacking` klasörünü oluşturun ve `C:\privesc_hijacking` yolunu **Sistem Yolu ortam değişkenine** ekleyin. Bunu **elle** veya **PS** ile yapabilirsiniz:

```bash
# Set the folder path to create and check events for
$folderPath = "C:\privesc_hijacking"

# Create the folder if it does not exist
if (!(Test-Path $folderPath -PathType Container)) {
    New-Item -ItemType Directory -Path $folderPath | Out-Null
}

# Set the folder path in the System environment variable PATH
$envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
if ($envPath -notlike "*$folderPath*") {
    $newPath = "$envPath;$folderPath"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
}
```

- **`procmon`**’u başlatın ve **`Options`** --> **`Enable boot logging`** seçeneklerine gidip istemde **`OK`**’e basın.
- Ardından **yeniden başlatın**. Bilgisayar yeniden başladığında **`procmon`** olayları mümkün olan en kısa sürede **kaydetmeye** başlayacaktır.
- **Windows** **başlatıldıktan sonra `procmon`'u** yeniden çalıştırın; çalışmakta olduğunu söyleyecek ve olayları bir dosyaya **kaydetmek isteyip istemediğinizi soracaktır** . dosyaya. **evet** deyin ve **olayları bir dosyaya kaydedin**.
- **Dosya** **oluşturulduktan** **sonra**, açık olan **`procmon`** penceresini **kapatın** ve **olaylar dosyasını açın**.
- Yazılabilir System Path klasöründen bir **sürecin yüklemeye çalıştığı** tüm DLL'leri bulmak için şu **filtreleri** ekleyin:

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **Önyükleme günlüğü, yalnızca başka türlü gözlemlenemeyecek kadar erken başlayan hizmetler için gereklidir.** **Hedef hizmeti/programı isteğe bağlı olarak tetikleyebiliyorsanız** (örneğin, COM arayüzüyle etkileşim kurarak, hizmeti yeniden başlatarak veya zamanlanmış bir görevi yeniden çalıştırarak), **`Path contains .dll`**, **`Result is NAME NOT FOUND`** ve **`Path begins with <writable_machine_path>`** gibi filtrelerle normal bir Procmon yakalamasını sürdürmek genellikle daha hızlıdır.

### <span class="translation-source-anchor" id="missed-dlls"></span>Kaçırılan DLL'ler

Ücretsiz bir **sanal (vmware) Windows 11 makinesinde** çalıştırdığımda şu sonuçları aldım:

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

Bu durumda `.exe` sonuçlarını dikkate almayın. Eksik DLL aramaları şunlardan kaynaklandı:

| Hizmet                         | DLL                | CMD satırı                                                             |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| Görev Zamanlayıcı (Schedule)       | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| Tanılama İlkesi Hizmeti (DPS) | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

Aşağıdaki örnekte, ayrıcalık yükseltme için [**`WptsExtensions.dll`'yi kötüye kullanma**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll) hakkındaki bu makalede açıklanan teknik kullanılıyor.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span>İncelenmeye değer diğer adaylar

`WptsExtensions.dll` iyi bir örnektir; ancak ayrıcalıklı hizmetlerde görülen, tekrar eden tek **hayalet DLL** bu değildir. Modern avlama kuralları ve herkese açık ele geçirme katalogları hâlâ şu adlar gibi adları izliyor:<sup>[[2]](#references)</sup>

| Hizmet / Senaryo | Eksik DLL | Notlar |
| --- | --- | --- |
| Görev Zamanlayıcı (`Schedule`) | `WptsExtensions.dll` | İstemci sistemlerinde klasik bir **SYSTEM** adayı. Yazılabilir dizin **Makine PATH** 'i içindeyse ve hizmet başlangıç sırasında DLL'yi arıyorsa iyi bir seçenektir. |
| Windows Server'da NetMan | `wlanhlp.dll` / `wlanapi.dll` | **Sunucu sürümlerinde** ilginçtir; hizmet **SYSTEM** olarak çalışır ve bazı derlemelerde **normal bir kullanıcı tarafından isteğe bağlı olarak tetiklenebilir** . Bu da onu yalnızca yeniden başlatma gerektiren durumlardan daha kullanışlı kılar. |
| Bağlı Cihazlar Platformu Hizmeti (`CDPSvc`) | `cdpsgshims.dll` | Genellikle önce **`NT AUTHORITY\LOCAL SERVICE`** elde edilir. Bu çoğu zaman yine de yeterlidir; çünkü belirteçte **`SeImpersonatePrivilege`** bulunur ve bunu [RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md) ile zincirleyebilirsiniz. |

Bu adları kesin sonuçlar olarak değil, **ön inceleme ipuçları** olarak değerlendirin: **SKU/derleme sürümüne bağlıdırlar** ve Microsoft sürümler arasında davranışı değiştirebilir. Önemli çıkarım, özellikle hizmet **yeniden başlatma olmadan tekrar tetiklenebiliyorsa**, **Machine PATH boyunca arama yapan ayrıcalıklı hizmetlerde eksik DLL'leri aramaktır**.

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span>Adayı kötüye kullanmadan önce doğrulayın

Tek başına bir `NAME NOT FOUND` olayı yeterli değildir. Bir yük yerleştirmeden önce zincirin tamamını doğrulayın:<sup>[[1]](#references)[[4]](#references)</sup>

1. Olayın beklenen **PID'ye, komut satırına, hizmet hesabına ve bütünlük düzeyine** ait olduğundan ve eksik yolun yazılabilir tam Machine `PATH` dizini olduğundan emin olun.
2. Aynı DLL temel adı için daha önceki hiçbir dizin `SUCCESS` döndürmemeli; ayrıca modül, yüklü modüller listesi, KnownDLLs, yeniden yönlendirme veya SxS manifesti tarafından karşılanmamalıdır.
3. Düşük ayrıcalıklı bir kullanıcı amaçlanan tetikleyiciyi çalıştırdığında yoklama tekrarlanır. Yalnızca açılışta gerçekleşen arama kullanılabilir, ancak isteğe bağlı olana kıyasla operasyonel olarak çok daha elverişsizdir.
4. Yük mimarisi işlemle eşleşmelidir. Uygulama daha sonra dışa aktarımları çözümlerse, meşru DLL'yi proxy olarak kullanın veya beklenen sembolleri dışa aktarın; bkz. [DLL oluşturma ve derleme](README.md#creating-and-compiling-dlls).
5. Önce PID'yi, kimliği ve zaman damgasını kaydeden zararsız bir kanarya DLL kullanın. Procmon'da, önceki bir dosya yoklamasının yürütmeye neden olduğunu varsaymak yerine, eklenen yoldan başarılı bir **`Load Image`** işlemi gerçekleştiğini doğrulayın.

### <span class="translation-source-anchor" id="exploitation"></span>İstismar

**Ayrıcalıkları yükseltmek** için **`WptsExtensions.dll`**'yi ele geçirin. **Yolu** ve **adı** öğrendikten sonra kötü amaçlı DLL'yi oluşturun.

Bu örneklerden herhangi birini [**kullanmayı deneyebilirsiniz**](README.md#creating-and-compiling-dlls). Ters kabuk alma, kullanıcı ekleme, beacon çalıştırma gibi yükleri çalıştırabilirsiniz...

> [!WARNING]
> Unutmayın, **tüm hizmetler** **`NT AUTHORITY\SYSTEM`** olarak çalışmaz. Bazıları **`NT AUTHORITY\LOCAL SERVICE`** olarak çalışır ve bu hesabın **ayrıcalıkları daha azdır**; bu nedenle bu hizmetlerden birini kötüye kullanmak yeni bir kullanıcı oluşturmanıza izin vermeyebilir.\
> Ancak bu hesapta **`SeImpersonatePrivilege`** kullanıcı hakkı bulunur; bu nedenle ayrıcalıkları yükseltmek için [**Potato araç takımını**](../roguepotato-and-printspoofer.md) kullanabilirsiniz. Bu durumda ters kabuk, kullanıcı oluşturmaya çalışmaktan daha iyi bir seçenektir.

**Görev Zamanlayıcı** hizmeti normalde **`NT AUTHORITY\SYSTEM`** olarak çalışır; ancak gerçek dağıtımı doğrulayın ve yürütme kimliğini yalnızca hizmet adına bakarak çıkarsamayın:<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

**Kötü amaçlı DLL'yi oluşturduktan** sonra (_ben x64 ters kabuk kullandım ve bir kabuk elde ettim, ancak msfvenom'dan geldiği için Defender onu durdurdu_), onu yazılabilir System Path'e **WptsExtensions.dll** adıyla kaydedin ve bilgisayarı **yeniden başlatın** (veya hizmeti yeniden başlatın ya da etkilenen hizmeti/programı yeniden çalıştırmak için gerekeni yapın).

Hizmet yeniden başlatıldığında **DLL yüklenip çalıştırılmalıdır** (**kitaplığın beklendiği gibi yüklenip yüklenmediğini** kontrol etmek için **Procmon** yöntemini **yeniden** kullanabilirsiniz).

> [!NOTE]
> Tetiklemeyi başlatmadan önce temizliği planlayın. Bir hizmet, durana kadar DLL’i belleğe eşlenmiş halde tutup dosyayı kilitleyebilir; `WptsExtensions.dll` için Görev Zamanlayıcı’yı durdurmak yükseltilmiş izinler gerektirir. İstenen bağlamı elde ettikten sonra hedefi güvenli bir şekilde durdurun, yükü kaldırın ve yalnızca laboratuvarda kullanılan `PATH` değişikliğini geri alın.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>Düzeltme / tespit

Tüm Machine `PATH` dizinlerindeki zayıf yazma izinlerini kaldırın ve eski girdileri silin. Geliştiriciler, güvenilir kitaplıkları tam yollarını kullanarak yüklemeli veya çözümlemeyi `SetDefaultDllDirectories` / `LoadLibraryEx` arama bayraklarıyla kısıtlamalıdır. Savunma ekipleri, Machine `PATH` değişikliklerini; ayrıcalıklı işlemlerin sistem dışı, kullanıcıların yazabildiği dizinlerden DLL yüklemesiyle ilişkilendirebilir.<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Windows DLL Ele Geçirme (Umarız) Açıklığa Kavuştu](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [Kalıcılık veya Ayrıcalık Yükseltme için Şüpheli DLL Yüklendi](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [DLL Ele Geçirme – Windows Ayrıcalık Yükseltme](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [Dinamik bağlantı kitaplığı arama sırası](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [Ortam Değişkenleri](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
