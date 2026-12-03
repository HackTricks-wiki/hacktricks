# <span class="translation-source-anchor" id="kernel-race-condition-exploitation-via-object-manager-slow-paths"></span>Nesne Yöneticisinin Yavaş Yolları Üzerinden Çekirdek Yarış Durumu İstismarı

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-stretching-the-race-window-matters"></span>Yarış penceresini genişletmek neden önemli?

Birçok Windows çekirdeği LPE'si klasik örüntüyü izler: `check_state(); NtOpenX("name"); privileged_action();`. Modern donanımda, önbellekte olmayan bir `NtOpenEvent`/`NtOpenSection` çağrısı kısa bir adı ~2 µs içinde çözümler ve güvenli eylem gerçekleşmeden önce denetlenen durumu değiştirmek için neredeyse hiç zaman bırakmaz. Saldırgan, 2. adımdaki Object Manager Namespace (OMNS) aramasını kasıtlı olarak onlarca mikrosaniye sürecek şekilde zorlayarak, binlerce denemeye gerek kalmadan normalde kararsız olan yarışları tutarlı biçimde kazanmak için yeterli zamanı elde eder.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="object-manager-lookup-internals-in-a-nutshell"></span>Nesne Yöneticisi aramasının iç işleyişine kısaca bakış

* **OMNS yapısı** – `\BaseNamedObjects\Foo` gibi adlar dizin dizin çözümlenir. Her bileşen, çekirdeğin bir *Nesne Dizini* bulup açmasını ve Unicode dizelerini karşılaştırmasını gerektirir. Sembolik bağlantılar (ör. sürücü harfleri) yol boyunca izlenebilir.
* **UNICODE_STRING sınırı** – OM yolları, `Length` alanı 16 bitlik bir değer olan `UNICODE_STRING` içinde taşınır. Mutlak sınır 65 535 bayttır (32 767 UTF-16 kod noktası). `\BaseNamedObjects\` gibi öneklerle bile saldırgan yaklaşık 32 000 karakteri denetleyebilir.
* **Saldırganın ön koşulları** – Herhangi bir kullanıcı, `\BaseNamedObjects` gibi yazılabilir dizinlerin altında nesneler oluşturabilir. Güvenlik açığı bulunan kod içerideki bir adı kullandığında veya oraya çıkan bir sembolik bağlantıyı izlediğinde, saldırgan özel ayrıcalıklara gerek kalmadan arama performansını denetleyebilir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-1--single-maximal-component"></span>Yavaşlatma tekniği #1 – Tek bir en uzun bileşen

Bir bileşeni çözümlemenin maliyeti uzunluğuyla kabaca doğrusal artar; çünkü çekirdek, üst dizindeki her girişe karşı Unicode karşılaştırması yapmak zorundadır. 32 kB uzunluğunda bir ada sahip olay oluşturmak, Windows 11 24H2'de (Snapdragon X Elite test düzeneğinde) `NtOpenEvent` gecikmesini hemen ~2 µs'den ~35 µs'ye çıkarır.

```cpp
std::wstring path;
while (path.size() <= 32000) {
    auto result = RunTest(L"\\BaseNamedObjects\\A" + path, 1000);
    printf("%zu,%f\n", path.size(), result);
    path += std::wstring(500, 'A');
}
```

*Uygulamaya yönelik notlar*

- Adlandırılmış herhangi bir çekirdek nesnesiyle (olaylar, bölümler, semaforlar…) uzunluk sınırına ulaşabilirsiniz.
- Sembolik bağlantılar veya yeniden ayrıştırma noktaları, kısa bir “kurban” adını bu dev bileşene yönlendirebilir; böylece yavaşlatma şeffaf biçimde uygulanır.
- Her şey kullanıcıların yazabildiği ad alanlarında bulunduğundan, bu yük standart kullanıcı bütünlük düzeyinde çalışır.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-2--deep-recursive-directories"></span>Yavaşlatma tekniği #2 – Derin özyinelemeli dizinler

Daha agresif bir seçenek, binlerce dizinden oluşan bir zincir oluşturur (`\BaseNamedObjects\A\A\...\X`). Her adım, dizin çözümleme mantığını (ACL denetimleri, karma aramaları, başvuru sayımı) tetikler; bu nedenle düzey başına gecikme, tek bir dize karşılaştırmasındakinden daha yüksektir. Aynı `UNICODE_STRING` boyut sınırıyla kısıtlı yaklaşık 16 000 düzeyde, ölçülen süreler tek ve uzun bileşenle elde edilen 35 µs eşiğini aşar.

```cpp
ScopedHandle base_dir = OpenDirectory(L"\\BaseNamedObjects");
HANDLE last_dir = base_dir.get();
std::vector<ScopedHandle> dirs;
for (int i = 0; i < 16000; i++) {
    dirs.emplace_back(CreateDirectory(L"A", last_dir));
    last_dir = dirs.back().get();
    if ((i % 500) == 0) {
        auto result = RunTest(GetName(last_dir) + L"\\X", iterations);
        printf("%d,%f\n", i + 1, result);
    }
}
```

Tips:

* Üst dizin yinelenen adları reddetmeye başlarsa her düzeyde karakteri değiştirin (`A/B/C/...`).
* Ad alanını kirletmemek için istismardan sonra zinciri düzgünce silebilmeniz amacıyla bir tanıtıcı dizisi tutun.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-3--shadow-directories-hash-collisions--symlink-reparses-minutes-instead-of-microseconds"></span>Yavaşlatma tekniği #3 – Gölge dizinler, karma çakışmaları ve sembolik bağlantı yeniden ayrıştırmaları (mikrosaniyeler yerine dakikalar)

Nesne dizinleri **gölge dizinleri** ni (yedek aramalar) ve girişler için bölmeli karma tablolarını destekler. `UNICODE_STRING` uzunluğunu aşmadan yavaşlatmayı katlamak için her ikisini ve sembolik bağlantıların 64 bileşenli yeniden ayrıştırma sınırını kötüye kullanın:

1. `\BaseNamedObjects` altında iki dizin oluşturun; örneğin `A` (gölge) ve `A\A` (hedef). İkinci dizini, ilkini gölge dizin olarak kullanarak oluşturun (`NtCreateDirectoryObjectEx`); böylece `A` içindeki başarısız aramalar `A\A` dizinine yönlendirilir.
2. Her dizini aynı karma kovasına düşen binlerce **çakışan adla** doldurun (ör. `RtlHashUnicodeString` değerini aynı tutarken sondaki rakamları değiştirerek). Aramalar artık tek bir dizin içinde O(n) doğrusal taramalara dönüşür.
3. Uzun `A\A\…` son ekine tekrar tekrar yeniden ayrıştırma yapan yaklaşık 63 **Nesne Yöneticisi sembolik bağlantısından** oluşan bir zincir kurarak yeniden ayrıştırma bütçesini tüketin. Her yeniden ayrıştırma ayrıştırmayı en baştan başlatır ve çakışma maliyetini katlar.
4. Son bileşenin (`...\\0`) aranması, dizin başına 16.000 çakışma bulunduğunda Windows 11'de artık **dakikalar** sürüyor; bu da tek seferlik çekirdek LPE'leri için pratikte garantili bir yarış kazanımı sağlıyor.

```cpp
ScopedHandle shadow = CreateDirectory(L"\\BaseNamedObjects\\A");
ScopedHandle target = CreateDirectoryEx(L"A", shadow.get(), shadow.get());
CreateCollidingEntries(shadow, 16000, dirs);
CreateCollidingEntries(target, 16000, dirs);
CreateSymlinkChain(shadow, LongSuffix(L"\\A", 16000), 63);
printf("%f\n", RunTest(LongSuffix(L"\\A", 16000) + L"\\0", 1));
```

*Neden önemli*: Dakikalar süren bir yavaşlama, tek seferlik yarış tabanlı LPE'leri deterministik açıklara dönüştürür.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2025-retest-notes--ready-made-tooling"></span>2025 yeniden test notları ve kullanıma hazır araçlar

- James Forshaw, Windows 11 24H2 (ARM64) üzerinde güncellenmiş zamanlamalarla tekniği yeniden yayımladı. Temel açma işlemleri yaklaşık 2 µs sürüyor; 32 kB'lık bir bileşen bu süreyi yaklaşık 35 µs'ye çıkarıyor. Gölge dizin + çakışma + 63 yeniden ayrıştırma zincirleri yine de yaklaşık 3 dakikaya ulaşıyor ve bu da temel yöntemlerin güncel derlemelerde çalışmaya devam ettiğini doğruluyor. Kaynak kodu ve performans test düzeneği, yenilenen Project Zero gönderisinde yer alıyor.<sup>[[1]](#references)</sup>
- Kurulumu herkese açık `symboliclink-testing-tools` paketiyle betikleyebilirsiniz: gölge/hedef çiftini oluşturmak için `CreateObjectDirectory.exe`'yi, 63 adımlı zinciri oluşturmak için de `NativeSymlink.exe`'yi döngü içinde çalıştırın. Böylece elle yazılmış `NtCreate*` sarmalayıcılarına gerek kalmaz ve ACL'ler tutarlı olur.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="measuring-your-race-window"></span>Yarış penceresini ölçme

Kurban donanımında pencerenin ne kadar genişlediğini ölçmek için açığınızın içine hızlı bir test düzeneği ekleyin. Aşağıdaki kod parçacığı hedef nesneyi `iterations` kez açar ve açma başına ortalama maliyeti `QueryPerformanceCounter` kullanarak döndürür.<sup>[[1]](#references)</sup>

```cpp
static double RunTest(const std::wstring name, int iterations,
        std::wstring create_name = L"", HANDLE root = nullptr) {
    if (create_name.empty()) {
        create_name = name;
    }
    ScopedHandle event_handle = CreateEvent(create_name, root);
    ObjectAttributes obja(name);
    std::vector<ScopedHandle> handles;
    Timer timer;
    for (int i = 0; i < iterations; ++i) {
        HANDLE open_handle;
        Check(NtOpenEvent(&open_handle, MAXIMUM_ALLOWED, &obja));
        handles.emplace_back(open_handle);
    }
    return timer.GetTime(iterations);
}
```

Sonuçlar, yarış düzenleme stratejinize doğrudan girdi sağlar (ör. gereken iş parçacığı sayısı, uyku aralıkları ve paylaşılan durumu ne kadar erken değiştirmeniz gerektiği).

## <span class="translation-source-anchor" id="exploitation-workflow"></span>İstismar iş akışı

1. **Açığa sahip açma işlemini bulun** – Saldırganın denetimindeki bir adı veya kullanıcı tarafından yazılabilir bir dizindeki sembolik bağlantıyı izleyen bir `NtOpen*`/`ObOpenObjectByName` çağrısı bulana kadar çekirdek yolunu (semboller, ETW, hipervizör izleme veya tersine mühendislik yoluyla) izleyin.
2. **Bu adı yavaş bir yolla değiştirin**
   - Uzun bileşeni veya dizin zincirini `\BaseNamedObjects` altında (ya da yazılabilir başka bir OM kökünde) oluşturun.
   - Çekirdeğin beklediği adın artık yavaş yola çözülmesini sağlayacak bir sembolik bağlantı oluşturun. Özgün hedefe dokunmadan, güvenlik açığı bulunan sürücünün dizin aramasını kendi yapınıza yönlendirebilirsiniz.
3. **Yarışı tetikleyin**
   - İş parçacığı A (kurban), güvenlik açığı bulunan kodu çalıştırır ve yavaş arama sırasında bloke olur.
   - İş parçacığı B (saldırgan), A meşgulken korunan durumu değiştirir (ör. dosya tanıtıcısını değiştirir, sembolik bağlantıyı yeniden yazar veya nesne güvenliğini değiştirir).
   - İş parçacığı A devam edip ayrıcalıklı işlemi gerçekleştirdiğinde, eski durumu görür ve saldırganın denetimindeki işlemi gerçekleştirir.
4. **Temizleyin** – Şüpheli izler bırakmamak veya meşru IPC kullanıcılarını aksatmamak için dizin zincirini ve sembolik bağlantıları silin.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="applied-chain-mutable-cloud-files-placeholders--object-manager-path-switching"></span>Uygulamalı zincir: değiştirilebilir Cloud Files yer tutucuları + Nesne Yöneticisi yol değiştirme

[ShieldBreak](https://github.com/MSNightmare/ShieldBreak), RoguePlanet için bir atlatma yöntemi olarak yayımlanan bu çalışma (CVE-2026-50656), daha geniş bir istismar örüntüsünü gösteriyor: ayrıcalıklı bir tarayıcıya mantıksal bir dosyanın bir gösterimini sınıflandırmasını sağlamak, ardından düzeltme işlemi dosyayı kullanmadan önce hem baytlarını hem de ad alanı çözümlemesini değiştirmek. PoC; Cloud Files hidratasyonundaki TOCTOU açığını, Object Manager gölge dizini geri dönüşünü, CLFS tarafından oluşturulan adın yakalanmasını ve yerel bir yönetici paylaşımına yönelik bağlantıyı birleştirerek Defender temizleme işleminin korumalı bir DLL yazmasına yol açıyor.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-substitute-content-through-cloud-files-hydration"></span>1. Cloud Files hidratasyonu üzerinden içeriği değiştirme

Saldırganın yazabildiği bir dizini Cloud Files eşitleme kökü olarak kaydedin, bir `CF_CALLBACK_TYPE_FETCH_DATA` geri çağrısı bağlayın ve EICAR ZIP gibi belirleyici bir algılama tetikleyicisinin boyutuyla eşleşen, duyurulan boyuta sahip bir yer tutucu oluşturun. İlk getirme tetikleyiciyi döndürür ve geri çağrı durumunu değiştirir; sonraki getirmeler ise yükü döndürür. Tarayıcı ilk gösterimi sınıflandırdıktan sonra aktarım anahtarını alın ve yük boyutundaki meta verilerle hidratasyonu yeniden başlatın, ardından hidratasyonu dosya sonuna kadar zorlayın.<sup>[[4]](#references)</sup>

```cpp
CfRegisterSyncRoot(sync_root, &registration, &policies, flags);
CfConnectSyncRoot(sync_root, callbacks, &state, connect_flags, &connection);
CfCreatePlaceholders(sync_root, &placeholder, 1, 0, &created);
// First FETCH_DATA => detection trigger; later FETCH_DATA => payload.
CfGetTransferKey(placeholder_handle, &transfer_key);
opInfo.Type = CF_OPERATION_TYPE_RESTART_HYDRATION;
CfExecute(&opInfo, &restart_params);
CfHydratePlaceholder(placeholder_handle, {0}, CF_EOF, 0, NULL);
```

Tarama, karar ve düzeltme yalnızca bir yol adına ya da yer tutucu kimliğine dayanıyorsa güvenlik sınırı başarısız olur: bunların hiçbiri sonraki bir hidratasyonun incelenen baytları döndüreceğini garanti etmez.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-switch-an-invariant-path-through-a-shadow-directory-fallback"></span>2. Gölge dizin geri dönüşü üzerinden sabit bir yolu yönlendirme

Bir hedef Object Manager dizini ve `NtCreateDirectoryObjectEx` ile ikinci bir dizin oluşturun; hedef tutamacını gölge/geri dönüş dizini olarak iletin. Her iki çözümleme katmanına da aynı adlı bir `WD_SCAN` girdisi yerleştirin: görünür girdi normal çalışma dizinini, geri dönüş girdisi ise `\CLFS\??\<working-directory>` konumunu göstersin. Defender'a yalnızca aşağıdaki sabit yolu verin; işlem etkinken görünür bağlantının silinmesi, aynı dizenin CLFS destekli girdiye yönelmesini sağlar.<sup>[[4]](#references)</sup>

```text
\\.\globalroot\BaseNamedObjects\Restricted\WD_SHADOW_<GUID>\WD_SCAN\BERLIN
```

Bu, gölge dizinleri yalnızca aramayı yavaşlatmak için kullanmaktan farklıdır: saldırgan, dizesini değiştirmeden önceden kabul edilmiş bir yolun **anlamını** değiştirir.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="3-capture-the-generated-name-and-install-a-filename-specific-link"></span>3. Oluşturulan adı yakalama ve dosya adına özgü bir bağlantı kurma

Çalışma dizinini `ReadDirectoryChangesW` ile izleyin. İlk `FILE_ACTION_ADDED` olayında geri dönüş aramasını etkinleştirmek için görünür `WD_SCAN` bağlantısını kaldırın. İkinci oluşturulan dosya adını yakalayın, CLFS ile ilişkili dosyayı açın ve `0..MAXLONGLONG` aralığını `LockFileEx` ile kilitleyin. Ayrıcalıklı işlem askıdayken, görünür dizindeki `WD_SCAN` girdisini gerçek bir Object Manager diziniyle değiştirin ve gözlemlenen dosya adını kullanan bir alt sembolik bağlantı oluşturun (PoC, adın son dört karakterini çıkarır). Bunu yerel SMB üzerinden korumalı hedefe yönlendirin:<sup>[[4]](#references)</sup>

```text
\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll
```

Ayrıcalıksız işlem bu hedefe kendisi yazamaz, ancak Defender'ın SYSTEM bağlamı döngüsel yönetici paylaşımına erişebilir. Oluşturulan dosya adını gözlemlemeyi dosya adına özgü bir Object Manager bağlantısıyla birleştirmek, düzeltme dosyasının adını önceden tahmin etme gereğini ortadan kaldırır.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="4-stabilize-the-cleanup-race-and-trigger-a-privileged-loader"></span>4. Temizleme yarışını kararlı hâle getirme ve ayrıcalıklı bir yükleyiciyi tetikleme

PoC, taramadan önce geçerli bir PE dosyasını (`ntdll.dll`) yer tutucunun `:stream` NTFS alternatif veri akışında saklar. Yönlendirme korumalı temel dosyayı oluşturduktan sonra, yürütme erişimiyle `phoneinfo.dll:stream` dosyasını açar ve temizleme sürerken `PAGE_EXECUTE_READ | SEC_IMAGE` eşlemesini etkin tutar; etkin dosya/bölüm nesneleri son yarış sırasında silme veya değiştirme işlemlerini sınırlar. Yeniden başlatılan hidratasyon artık EICAR yerine yük DLL'sini döndürür; böylece korumalı temel dosya saldırganın denetimindeki kodu içerir.<sup>[[4]](#references)</sup>

Korunan bir yazma işlemi, hazırlanmış bir `Report.wer` dosyasının `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\...` altına yerleştirilmesi ve Görev Zamanlayıcısı COM API’si aracılığıyla `\Microsoft\Windows\Windows Error Reporting\QueueReporting` görevini çalıştırarak SYSTEM yetkisiyle yürütmeye dönüştürülür. Bu zincirde, ayrıcalıklı WER işlemesi yerleştirilen `C:\Windows\System32\phoneinfo.dll` dosyasını yükler; adlandırılmış kanal bağlantısı, yükün çalıştırıldığını gösteren sinyal olarak kullanılır.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="detection-pivots"></span>Tespit için korelasyonlar

Yararlı korelasyonlar, tek bir geçici dosya adından daha belirgindir ve zincirdeki tüm ad alanı geçişlerini kapsar:<sup>[[4]](#references)</sup>

- Yeni kaydedilmiş bir Cloud Files sağlayıcısının ardından EICAR tespiti ve aynı yer tutucuda `CF_OPERATION_TYPE_RESTART_HYDRATION` işleminin görülmesi.
- `WD_TARGET_*`, `WD_SHADOW_*` veya `WD_SCAN` içeren Object Manager yolları; özellikle de `\\.\globalroot\BaseNamedObjects\Restricted\` altındaki bir tarama yolu.
- CLFS dosyası oluşturulmasının ardından ayrıcalıklı bir güvenlik sürecinden özel, tüm dosyayı kapsayan kilit alınması ve `\\127.0.0.1\C$\Windows\System32\*.dll` yoluna döngüsel erişim.
- Bir System32 DLL’sinin NTFS ADS ile birlikte oluşturulmasının ardından akışın `SEC_IMAGE` olarak eşlenmesi.
- Saldırgan tarafından oluşturulmuş bir WER kuyruğu girdisinin ardından `\Microsoft\Windows\Windows Error Reporting\QueueReporting` görevinin alışılmadık biçimde elle çalıştırılması ve yerleştirilen DLL’nin yüklenmesi.

## <span class="translation-source-anchor" id="applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation"></span>Uygulanan zincir: ayrıcalıklı düzeltme işlemine karşı oplock denetimli bağlama noktası geçişi

Yeniden kullanılabilir bir LPE örüntüsü, ayrıcalıklı bir tarayıcının saldırganın denetimindeki bir dosyayı inceleyip daha sonra doğrulanmış tanıtıcıları kullanarak işleme devam etmek yerine **yol adını** yeniden açarak düzeltme uyguladığı durumlarda görülür. FalconFlank, CrowdStrike Falcon’ın Office makro kaldırma iş akışını hedefleyen ve kamuya açık bir örnektir; depo, ilgili ilke etkin durumdayken Windows 11 25H2 ve Windows Server 2025 üzerinde test yapıldığını öne sürüyor ancak herhangi bir CVE yayımlamıyor, etkilenen derleme aralığı, üretici güvenlik bildirimi veya yama durumu da belirtmiyor; bu nedenle ürüne özgü iddiayı doğrulanmamış ve derlemeye bağlı kabul edin.<sup>[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="race-layout"></span>Yarışın düzeni

1. Nihai göreli adı hedef konumda işe yarayacak şekilde yazılabilir bir ağaç oluşturun. Örnekte `%TEMP%\\Flanker_{GUID}\\WindowsPowerShell\\v1.0\\bcrypt.dll` kullanılıyor; ancak başlangıçta `bcrypt.dll` dosyasına PE DLL yerine OLE makro belgesi yazılıyor. İçeriğe dayalı tespit, saldırganın denetimindeki temel dosya adını daha sonraki yan yükleme için korurken düzeltme işlemini tetikler.<sup>[[5]](#references)</sup>
2. Dizinleri geniş paylaşım izinleriyle ve `FILE_OPEN_REPARSE_POINT` kullanarak açın; ardından tetikleyici üzerinde `FSCTL_REQUEST_OPLOCK`, `OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE` ve `REQUEST_OPLOCK_INPUT_FLAG_REQUEST` ile asenkron bir RH oplock isteyin. Çakışmalı işlemin tamamlanma olayını bekleyin ve bu tamamlanmayı yol değiştirme işareti olarak kullanın. RH oplock kırılma bildirimi, çakışan her işlemin engellendiğinin kanıtı değil, yalnızca bir uyarıdır; dolayısıyla istismar edilebilirlik yine de hedefin tam açma/düzeltme sırasına bağlıdır.<sup>[[5]](#references)[[7]](#references)</sup>
3. Kırılmanın ardından yaprak dizini, silme ve POSIX semantiği bayrakları kullanarak `FileDispositionInformationEx` (bilgi sınıfı 64) ile kaldırın, tanıtıcısını kapatın ve artık boş olan üst dizine `IO_REPARSE_TAG_MOUNT_POINT` uygulamak için `FSCTL_SET_REPARSE_POINT_EX` kullanın. Bağlama noktası, değişmemiş son eki `\\SystemRoot\\System32\\WindowsPowerShell` gibi korumalı bir ağaca yönlendirir; dizin boş değilse yeniden ayrıştırma noktası ayarlanamaz; önceki silme adımının nedeni budur.<sup>[[5]](#references)[[8]](#references)</sup>
4. Ayrıcalıklı iş akışını sürdürün. Dizin zincirinin ve son nesnenin daha önce incelenenlerle aynı olduğunu doğrulamadan aynı dizeyi yeniden çözümlerse, aynı mantıksal yol adı artık saldırganın seçtiği korumalı dizine ulaşır. Örnekte başarı, özgün süreçten `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll` dosyasının yeniden açılıp okuma/yazma erişimiyle açılmasıyla sınanır; bu, şaşkın vekil yazma ilkelini sonraki kod yürütme aşamasından ayırır.<sup>[[5]](#references)</sup>
5. Oluşan dosyayı gerçek DLL ile değiştirin ve ayrıcalıklı bir yükleyiciyi etkinleştirin. PoC, `CreateTransaction` + `CreateFileTransacted` kullanır, dosyayı keser, DLL boyutunda bir yedek eşler, PE'yi kopyalar ve işlemi tamamlar; TxF, dosya tanıtıcısını ve sonraki tanıtıcı tabanlı işlemleri işleme bağlar, ancak ayrıcalık sınırı ihlalinin kaynağı değil, yarış sonrasında kullanılan bir değiştirme mekanizmasıdır.<sup>[[5]](#references)[[9]](#references)</sup>
6. Son olarak, yürütülebilir dosyası ekilen bitişik dosya adını yoklayan mevcut bir ayrıcalıklı zamanlanmış görevi çalıştırın. FalconFlank, `\\Microsoft\\Windows\\Application Experience\\MareBackup` görevini çağırır, DLL'nin `\\??\\pipe\\FALCONFLANK` ile bağlantı kurmasını bekler ve ardından ekilen dosyayı siler. Yalnızca görev adına bakarak ortaya çıkan belirli bir belirtecin oluşacağını varsaymayın; test edilen derlemede başlatılan işlemi, modül yolunu, bütünlük düzeyini ve belirteci doğrulayın.<sup>[[5]](#references)</sup>

Bu nedenle temel denetim sorusu “hizmet özgün girdi yolunu doğruluyor mu?” değil, “ayrıcalıklı her değişiklik, doğrulanan aynı açılmış dosya ve dizin nesnelerine bağlı kalıyor mu?” sorusudur. Denetim ve kullanım boyunca tanıtıcıları açık tutmak, alt nesneleri güvenilir bir dizin tanıtıcısına göre açmak, beklenmeyen yeniden ayrıştırma etiketlerini reddetmek ve değişiklikten önce dosya kimliğini yeniden doğrulamak, yol ikamesi hatalarının bu sınıfını önler.<sup>[[1]](#references)[[8]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-poc-triage"></span>Algılama ve PoC önceliklendirmesi

Yüksek sinyalli algılama, ad alanı geçişini ayrıcalıklı tüketiciyle ilişkilendirir: GUID adını taşıyan geçici bir ağaçta DLL temel adı altında bulunan bir OLE başlığı, oplock kesintisi, dizinin yaprak öğesinin POSIX tarzı silinmesi, korumalı bir Windows dizinini hedefleyen bir bağlama noktası oluşturulması ve hedefin altında aynı temel ada sahip bir dosyanın oluşturulması ya da değiştirilmesi. Herkese açık örnek için, daha dar kapsamlı göstergeler olarak `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll` yolunu, `MareBackup`'ın elle çalıştırılmasını ve `FALCONFLANK` adlı yöneltme birimini ekleyin; bunların hiçbiri tek başına yeterli değildir.<sup>[[5]](#references)</sup>

PoC'yi yeniden üretirken, yayımlanmış kaynak koddaki üç güvenilirlik kusurunu göz önünde bulundurun: dosya tanıtıcısı yerine gömülü bayt dizisinin işaretçisiyle `FlushFileBuffers` çağrısı yapar, `GetFolder` çağrısından sonra güncelliğini yitirmiş bir `HRESULT` değerini sınar, `GetTask` ve `Run` çağrılarından sonra da güncelliğini yitirmiş değeri sınar; ayrıca dizin silme, yeniden ayrıştırma noktası oluşturma, oplock olayı ve yöneltme birimi bağlantısı için sınırsız yeniden deneme/bekleme döngüleri kullanır.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="operational-considerations"></span>Operasyonel hususlar

- **İlkel öğeleri birleştirme** – `UNICODE_STRING` boyut sınırına ulaşana kadar gecikmeyi daha da artırmak için dizin zincirindeki *her düzeyde* uzun bir ad kullanabilirsiniz.
- **Tek seferlik hatalar** – Genişletilmiş zaman aralığı (onlarca mikrosaniyeden dakikalara kadar), CPU yakınlığı sabitleme veya hiper yönetici destekli ön kesme ile birlikte kullanıldığında “tek tetiklemeli” hataları gerçekçi kılar.
- **Yan etkiler** – Yavaşlama yalnızca kötü amaçlı yolu etkiler; bu nedenle genel sistem performansı etkilenmez. Ad alanı büyümesini izlemedikleri sürece savunma ekipleri bunu nadiren fark eder.
- **Temizleme** – Sonrasında `NtMakeTemporaryObject`/`NtClose` çağrısı yapabilmek için oluşturduğunuz her dizin/nesnenin tanıtıcısını açık tutun. Aksi hâlde sınırsız dizin zincirleri yeniden başlatmalar boyunca kalabilir.
- **Dosya sistemi yarışları** – Güvenlik açığı bulunan yol sonunda NTFS üzerinden çözülüyorsa, OM yavaşlaması sürerken arka plandaki dosyaya bir Oplock (ör. aynı araç setindeki `SetOpLock.exe`) ekleyerek OM grafiğini değiştirmeden tüketiciyi birkaç milisaniye daha dondurabilirsiniz.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-notes"></span>Savunma notları

- Adlandırılmış nesnelere dayanan çekirdek kodu, güvenlik açısından hassas durumu açma işleminden *sonra* yeniden doğrulamalı veya denetimden önce bir başvuru alarak TOCTOU açığını kapatmalıdır.
- Kullanıcı denetimindeki adlara başvurmadan önce OM yolu derinliği/uzunluğu için üst sınırlar uygulayın. Aşırı uzun adları reddetmek, saldırganları mikrosaniyelik zaman aralığına geri zorlar.
- Şüpheli binlerce bileşenli zincirleri `\BaseNamedObjects` altında algılamak için nesne yöneticisi ad alanı büyümesini (ETW `Microsoft-Windows-Kernel-Object`) izleyin.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Project Zero – Windows İstismar Teknikleri: Yol Aramalarıyla Yarış Koşullarını Kazanmak](https://projectzero.google/2025/12/windows-exploitation-techniques.html)
- [2] [googleprojectzero/symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)
- [3] [MSNightmare/ShieldBreak](https://github.com/MSNightmare/ShieldBreak)
- [4] [ShieldBreak.cpp (be016d8 numaralı işleme)](https://github.com/MSNightmare/ShieldBreak/blob/be016d8c18c8355a12753286c1ce9d5a48a0dab4/ShieldBreak.cpp)
- [5] [FalconFlank.cpp (702b574 işlemesi)](https://github.com/MSNightmare/FalconFlank/blob/702b57477a9f0a99ddabef56e7ebe6c1e99c2435/FalconFlank.cpp)
- [6] [MSNightmare/FalconFlank](https://github.com/MSNightmare/FalconFlank)
- [7] [Microsoft Learn - FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [8] [Microsoft Learn - FSCTL_SET_REPARSE_POINT_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/fsctl-set-reparse-point-ex)
- [9] [Microsoft Learn - İşlemsel NTFS Nasıl Kullanılır](https://learn.microsoft.com/en-us/windows/win32/fileio/how-to-use-transactional-ntfs)

{{#include ../../banners/hacktricks-training.md}}
