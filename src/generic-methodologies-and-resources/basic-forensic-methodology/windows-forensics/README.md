# <span class="translation-source-anchor" id="windows-artifacts"></span>Windows Kalıntıları

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Kanıt türüne göre seçin

EVTX dosyaları ve olay kimliği yorumlaması için [Windows olay günlüklerinin analizine](windows-event-logs.md#log-locations-and-viewers) bakın. Diğer Windows kanıtları için aşağıdan bir yapıt ailesi seçin.

| Kanıt veya görev | Buradan başlayın |
| --- | --- |
| Bildirimler, Zaman Çizelgesi, Recall veya Not Defteri durumu | [Uygulama etkinliği yapıtları](#generic-windows-artifacts) |
| Silinen dosyalar, gölge kopyalar veya Office kurtarma | [Dosya yedekleri](#file-backups) |
| Son kullanılan belgeler ve Jump List'ler | [Shell öğeleri](#shell-items) |
| Çıkarılabilir aygıt geçmişi | [USB yapıtları ve SetupAPI](#use-of-windows-usbs) |
| E-posta depoları ve ekleri | [E-posta yapıtları](#emails) |
| Küçük resim veritabanları | [Görüntü küçük resimleri](#image-thumbnails) |
| Kayıt defteri kovanı analizi | [Kovan konumları, araçlar ve zaman damgaları](#windows-registry-information) |
| Yürütme ve uygulama envanteri | [Yürütülen programlar](#programs-executed) |

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>Genel Windows Kalıntıları

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Windows 10 Bildirimleri

Kullanıcı başına bildirim veritabanı `%LOCALAPPDATA%\Microsoft\Windows\Notifications` konumundadır (örneğin, `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`). Windows 10'un ilk sürümlerinde `appdb.dat` kullanılıyordu; Yıldönümü Güncelleştirmesi (1607) ile `wpndatabase.db` kullanıma sunuldu. SQLite veritabanında bildirim yüklerini ve zamanlama alanlarını içeren bir `Notification` tablosu bulunur; ancak saklama süresi ve kullanılabilir veriler sürüme ve temizleme ilkesine göre değişir.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>Zaman Çizelgesi

Windows Zaman Çizelgesi, desteklenen uygulamalar, belgeler ve diğer kullanıcı etkinliklerine ilişkin kayıtlar içerebilen bir etkinlik geçmişi özelliğidir; kapsamı uygulamaya ve Windows sürümüne bağlıdır.<sup>[[4]](#references)</sup>

Veritabanı `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db` konumunda bulunur. SQLite ile açılabilir veya [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd) ile ayrıştırılabilir; çıktısı [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md) ile incelenebilir.<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Windows Recall anlık görüntüleri (Copilot+ bilgisayarları)

Recall, desteklenen Windows 11 Copilot+ bilgisayarlarında isteğe bağlıdır. Güncel derlemelerde anlık görüntüler ve dizinleri, Windows Hello'ya ve bir VBS güvenli bölgesine bağlı anahtarlarla şifrelenir. Mağazanın çevrimdışı bir kopyasını düz metin SQLite veritabanı olarak değerlendirmeyin; 2024 önizlemesiyle yayımlanan tasarımın erişim özellikleri farklıdır.<sup>[[60]](#references)</sup>

**Etkin ve açık bir Recall oturumunda**, aynı kullanıcıya ait `AIXHost.exe` işleme süreci farklı bir erişim yüzeyidir. TotalRecall Reloaded kavram kanıtlama aracı, bu sürece bir DLL enjekte eder ve Recall COM arayüzlerini çağırır. Tüm geçmişin çıkarılması için kullanıcının yine de Windows Hello ile kimlik doğrulaması yapması gerekir; bu, çevrimdışı şifre çözme veya Hello'yu atlatma yöntemi değildir. Araştırmacı aracı Windows 11 ARM64 üzerinde belgeledi; bu nedenle araca güvenmeden önce hedef derlemeyle uyumluluğunu doğrulayın.<sup>[[61]](#references)[[60]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth`, Hello olmadan en son yakalamanın büyük boyutlu bir görüntüsünü istemek için `GetRecentCaptureThumbnail` kullanır. Yetkilendirmeden sonra `--wait`; ekran görüntülerini, OCR metnini ve uygulama ile pencere bağlamı dâhil her yakalamaya ait meta verileri çıkarabilir. Çıktı, zaman damgalı bir `extraction_*` dizinine yazılır. Bunlar kavram kanıtına dayalı, derlemeye bağlı bulgulardır; Recall özelliğinin etkin olduğunu veya her ekranın yakalandığını garanti etmez.<sup>[[61]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Windows 11 Not Defteri oturum durumu (kaydedilmemiş metin)

Sekme/oturum geri yüklemesi etkin olan Windows 11 derlemelerinde, paketlenmiş Not Defteri kullanıcı başına durumu `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\` konumunda tutar. `TabState\{GUID}.bin`, kaydedilmemiş bir sekmedeki metni veya dosyaya bağlı bir sekmede kaydedilmemiş düzenlemeleri içerebilir; bu metin kaydedilen dosyada bulunmasa bile. `WindowState`, açık sekmelerin sırasını ve etkin sekmeyi belirler. Bu nedenle durum dosyaları, erişim sağlandıktan sonra taslak notları, betikleri ve yanlışlıkla yapıştırılmış gizli bilgileri bulmak için yararlı bir kaynaktır; eski [Not Defteri bellek dökümünden veri çıkarma](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text) yöntemiyle aynı şey değildir.<sup>[[62]](#references)</sup>

Notepad'i açmadan, kapatmadan veya düzenlemeden önce `TabState` ve `WindowState` dizinlerinin **tamamını** kopyalayın: bu işlemler kaydedilmemiş düzenleme parçalarını diske yazabilir veya silebilir.<sup>[[62]](#references)</sup> Ardından kopyaları [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library) ile çevrimdışı olarak ayrıştırın; araç sekmeler ve pencere durumu için CSV dosyaları, ayrıca, minimal olmayan derlemesinde düzenleme parçalarının görselleştirmelerini oluşturur.<sup>[[63]](#references)</sup> Kurtarılan sekme içeriğini ve düzenleme parçalarını birlikte inceleyin: geçerli sekme zararsız görünürken silinmiş metin düzenleme parçalarında kalabilir.<sup>[[62]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

Yokluğu yorumlamadan önce Not Defteri **uygulama sürümünü ve ayarlarını** kontrol edin: oturum durumu depolaması devre dışı bırakılmış olabilir.<sup>[[62]](#references)</sup> Markdown biçimli sekmelerde mevcut içerik, önceki her tuş vuruşunda kaydedilmeyen parçalar olmadan saklanır; bu nedenle düzenleme tekrar oynatımı kullanılamaz.<sup>[[65]](#references)</sup> Not Defteri 11.2508.38.0 üzerinde yapılan araştırmalar, kaydedilmiş dosya sekmelerinin artık önceki `file_content`, karma ve son yazma alanlarını göstermediğini de ortaya koydu; her yapının kaydedilmiş dosyanın tamamını sakladığını varsaymayın.<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS (Alternatif Veri Akışları)

Yerel güven sınırının dışından indirilen dosyalar, bölge bilgilerini kaydeden ve URL gibi kaynak üst verilerini içerebilen **`Zone.Identifier` alternatif veri akışını** barındırabilir. Bu akışın varlığı ve alanları, dosyayı oluşturan yazılıma ve sistem ilkesine bağlıdır.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**Dosya Yedekleri**

### <span class="translation-source-anchor" id="recycle-bin"></span>Geri Dönüşüm Kutusu

Vista ve sonraki sürümlerde **Geri Dönüşüm Kutusu** , sürücünün kök dizinindeki **`$Recycle.bin`** klasöründe bulunur (örneğin, `C:\$Recycle.bin`).\
Bu klasörde bir dosya silindiğinde 2 belirli dosya oluşturulur:

- `$I{id}`: Silinme zamanı ve özgün yol dâhil dosya bilgileri
- `$R{id}`: Dosyanın içeriği

![Dosya Yedekleri - Geri Dönüşüm Kutusu: $R{id}: Dosyanın içeriği](<../../../images/image (1029).png>)

Bu dosyalarla, özgün yolu ve silinme zamanını çıkarmak için [**Rifiuti2**](https://github.com/abelcheung/rifiuti2) aracını kullanabilirsiniz (hedef Windows sürümüne uygun sürümü kullanın).<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![Dosya Yedekleri - Geri Dönüşüm Kutusu: rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>Birim Gölge Kopyaları

Birim Gölge Kopyası Hizmeti (VSS), dosyalar kullanımdayken birimlerin belirli bir zamana ait gölge kopyalarını oluşturabilir; gölge kopya, adli bilişim imajının yerini tutmaz.<sup>[[8]](#references)</sup>

Kopya üst verileri genellikle birim kökündeki `\System Volume Information` ile ilişkilidir; tanımlayıcılar sisteme göre değişir:

![Geri Dönüşüm Kutusu - Birim Gölge Kopyaları: Bu yedekler genellikle dosya sisteminin kökündeki System Volume Information içinde bulunur ve adları şurada gösterilen UID'lerden oluşur...](<../../../images/image (94).png>)

Uygun bir adli bilişim bağlama aracıyla imajı bağladıktan sonra, [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) kullanılabilir VSS anlık görüntülerini listeleyebilir ve bunlardaki dosyalara göz atabilir veya dosyaları kopyalayabilir.<sup>[[9]](#references)</sup>

![Geri Dönüşüm Kutusu - Birim Gölge Kopyaları: Adli bilişim imajı ArsenalImageMounter ile bağlandığında, ShadowCopyView aracı bir gölge kopyayı incelemek ve dosyaları çıkarmak için kullanılabilir...](<../../../images/image (576).png>)

VSS kayıt defteri yazıcısı yapılandırması, yedeklemenin dışında tutulacak dosya ve anahtarları belirtebilen `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore` öğesini içerir:<sup>[[10]](#references)[[11]](#references)</sup>

![Geri Dönüşüm Kutusu - Birim Gölge Kopyaları: HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore kayıt defteri girdisi, yedeklenmemesi gereken dosya ve anahtarları içerir](<../../../images/image (254).png>)

`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` anahtarı ayrıca VSS hizmeti yapılandırmasını da içerir.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Office'in Otomatik Kaydedilen Dosyaları

Otomatik Kurtarma konumları Office uygulamasına, sürüme ve yapılandırmaya göre değişir. Word için Microsoft, varsayılan konum olarak `%APPDATA%\Microsoft\Word` yolunu belgeler; etkin yolu öğrenmek için uygulama ayarlarını kontrol edin.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>Shell Öğeleri

Shell öğesi, başka bir dosyaya nasıl erişileceği hakkında bilgi içeren bir öğedir.

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>Son Kullanılan Belgeler (LNK)

Windows, kullanıcı bir öğeyi açtığında veya başka bir şekilde ona eriştiğinde genellikle son kullanılan öğelere yönelik kısayollar oluşturur:

- Win7-Win10: `%APPDATA%\Microsoft\Windows\Recent\`
- Office: `%APPDATA%\Microsoft\Office\Recent\`

Klasöre erişilmesi, klasör ve ilgili üst klasörler için de bağlantılar oluşturabilir.

Bu bağlantı dosyaları hedef türünü, hedefin MAC zaman damgalarını, birim bilgilerini ve hedef yolunu içerebilir. Bu meta veriler, kaldırılmış bir hedefin belirlenmesine yardımcı olabilir; ancak bu yapıt, hedefin belirli bir kullanıcı tarafından açıldığının tek başına kanıtı değildir.<sup>[[13]](#references)[[14]](#references)</sup>

LNK dosyasının kendi dosya sistemi zaman damgaları ile içine gömülü hedef zaman damgaları birbirinden farklıdır. Destekleyici yapıtlar olmadan bağlantının oluşturulmasını ilk kullanım, bağlantının değiştirilmesini de son kullanım olarak yorumlamayın; biçim, hedef zaman damgalarını bağlantı dosyasının zaman damgalarından ayrı olarak saklar.<sup>[[13]](#references)[[14]](#references)</sup>

Mevcut [**LinkParser**](http://4discovery.com/our-tools/) bağlantısı geçmişe dönük bir seçenek olarak korunmuştur, ancak inceleme sırasında belgelere erişilememiştir. Belgelenmiş bir komut satırı ayrıştırıcısı için [**LECmd**](https://github.com/EricZimmerman/LECmd) kullanın.<sup>[[15]](#references)</sup>

Bu araçlar genellikle iki zaman damgası grubunu gösterir:

- **Hedef zaman damgaları:**
  1. DosyaDeğiştirilmeTarihi
  2. DosyaErişimTarihi
  3. DosyaOluşturulmaTarihi
- **Bağlantı dosyası zaman damgaları:**
  1. BağlantıDeğiştirilmeTarihi
  2. BağlantıErişimTarihi
  3. LinkCreationDate.

İlk küme hedefi, ikinci küme ise LNK dosyasının kendisini ifade eder. Her ikisini de ayrıştırıcının belgelerine ve dosya sistemi bağlamına göre yorumlayın.<sup>[[14]](#references)[[15]](#references)</sup>

Aynı bilgileri Windows CLI aracını çalıştırarak da alabilirsiniz: [**LECmd.exe**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

Bu durumda bilgiler bir CSV dosyasına kaydedilir.

### <span class="translation-source-anchor" id="jumplists"></span>Atlama Listeleri

Atlama Listeleri, uygulama başına son kullanılan veya belirli görevlere yönelik öğe listeleridir ve otomatik ya da özel olabilir.<sup>[[13]](#references)</sup>

Otomatik Atlama Listeleri `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` konumunda saklanır ve uygulamayı tanımlayan kimliğin yer aldığı `{id}.automaticDestinations-ms` gibi adlar kullanır.

Özel Atlama Listeleri `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\` konumunda saklanır; hangi görev veya öğe kayıtlarının oluşturulacağını uygulama belirler.

Dosya sisteminin oluşturulma ve değiştirilme zamanları, Atlama Listesi dosyasını tanımlar; listedeki her hedefe ilk ve son erişim zamanlarını kendiliğinden göstermez. Ayrıştırılan girdileri dosyanın zaman damgaları ve diğer yapıtlarla karşılaştırın.<sup>[[13]](#references)</sup>

Atlama Listelerini [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md) kullanarak inceleyebilirsiniz.<sup>[[5]](#references)</sup>

![Son Kullanılan Belgeler (LNK) - Atlama Listeleri: Atlama listelerini JumplistExplorer kullanarak inceleyebilirsiniz](<../../../images/image (168).png>)

(_JumplistExplorer tarafından sağlanan zaman damgalarının atlama listesi dosyasına ait olduğunu unutmayın_)

### <span class="translation-source-anchor" id="shellbags"></span>Shellbag'ler

[**Shellbag'lerin ne olduğunu öğrenmek için bu bağlantıyı izleyin.**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Windows'ta USB Kullanımı

Çıkarılabilir medyadaki dosyalara erişildiğinde oluşturulan yapıtlar, USB kullanımını bazen doğrulayabilir. Bunlar arasında şunlar bulunur:

- Windows Son Kullanılanlar Klasörü
- Microsoft Office Son Kullanılanlar Klasörü
- Atlama Listeleri

[**USBDetective**](https://usbdetective.com) gibi araçlar bu yapıtları USB aygıtı kayıtlarıyla ilişkilendirir; ancak yapıtların kullanılabilirliği Windows sürümüne ve uygulamaya bağlıdır.<sup>[[18]](#references)</sup>

Windows XP ve Windows 7 MTP iş akışları için belgelenen testlerde, bazı LNK'ler özgün yol yerine `WPDNSE` klasörünü gösteriyordu.<sup>[[16]](#references)</sup>

![Shellbag'ler - Windows'ta USB Kullanımı: Bazı LNK dosyalarının özgün yolu göstermek yerine WPDNSE klasörünü gösterdiğini unutmayın](<../../../images/image (218).png>)

Bu çalışmada `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}` altında kopyalar gözlemlendi; testlerde geçici içerikler yeniden başlatmadan sonra kalmadı ve GUID, shellbag verileriyle ilişkilendirilebildi. Bunu evrensel bir kural olarak değil, işletim sistemine, aygıta ve uygulamaya bağlı bir davranış olarak değerlendirin.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>Kayıt Defteri Bilgileri

[Öğrenmek için bu sayfayı inceleyin](interesting-windows-registry-keys.md#usb-information) USB'ye bağlı cihazlar hakkında ilgi çekici bilgiler içeren kayıt defteri anahtarlarını.

### setupapi

Vista ve sonraki sürümlerde, cihaz yükleme etkinlikleri için `C:\Windows\inf\setupapi.dev.log` dosyasını inceleyin. Bölüm başlıklarında `Section start` zaman damgaları bulunur; bunlar kurulum işlemlerini belgeler ve fiziksel olarak takılma zamanını kesin olarak gösterdikleri varsayılmamalı, diğer bağlantı kanıtlarıyla birlikte değerlendirilmelidir.<sup>[[17]](#references)</sup>

![Kayıt Defteri Bilgileri - setupapi: USB bağlantısının ne zaman gerçekleştiğine ilişkin zaman damgalarını almak için C: Windows inf setupapi.dev.log dosyasını kontrol edin (Section start ifadesini arayın)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### <span class="translation-source-anchor" id="usb-detective"></span>USB Dedektifi

[**USBDetective**](https://usbdetective.com), bir imaja bağlanmış USB cihazları hakkında bilgi edinmek için kullanılabilir.<sup>[[18]](#references)</sup>

![setupapi - USB Detective: USBDetective, bir imaja bağlanmış USB cihazları hakkında bilgi edinmek için kullanılabilir](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>Tak ve Kullan Temizleme

`Plug and Play Cleanup` olarak bilinen zamanlanmış görev, eski sürücü sürümlerini kaldırır. Adam Harrison tarafından belgelenen bir Windows 10 görev tanımı, 30 gündür etkin olmayan sürücüleri de hedefler. Bu nedenle çıkarılabilir cihaz sürücülerine ilişkin kanıtlar temizlenmiş olabilir; bu davranışı genellemeden önce yerel görev tanımını ve Windows derlemesini doğrulayın.<sup>[[1]](#references)</sup>

Görev şu konumda bulunur: `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![Windows Tak ve Kullan Temizleme zamanlanmış görevinin XML tanımı](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**Görevin Temel Bileşenleri ve Ayarları:**

- **pnpclean.dll**: Bu DLL, gerçek temizleme işleminden sorumludur.
- **UseUnifiedSchedulingEngine**: Genel görev zamanlama altyapısının kullanıldığını belirtmek üzere `TRUE` olarak ayarlanır.
- **MaintenanceSettings**:’
  - **Period ('P1M')**: Görev Zamanlayıcı'ya, düzenli Otomatik bakım sırasında temizleme görevini her ay başlatmasını söyler.
  - **Deadline ('P2M')**: Görev Zamanlayıcı'ya, görev art arda iki ay başarısız olursa görevi acil Otomatik bakım sırasında yürütmesini söyler.

Bu yapılandırma düzenli bakımı planlar ve art arda yaşanan başarısızlıklardan sonra yeniden dener; XML'in ve davranışın tam biçimi Windows sürümüne bağlıdır.<sup>[[1]](#references)</sup>

**Daha fazla bilgi için şuraya bakın:** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>E-posta adresleri

E-postalar **2 ilgi çekici bölüm içerir: başlıklar ve e-posta içeriği** . **Başlıklarda** şu tür bilgileri bulabilirsiniz:

- E-postaları **kimin** gönderdiği (e-posta adresi, IP, e-postayı yönlendiren posta sunucuları)
- **E-postanın gönderildiği** zaman

Ayrıca, `References` ve `In-Reply-To` başlıkları, yanıtları bir konuşmayla ilişkilendirmek için kullanılan ileti kimliklerini içerebilir.<sup>[[59]](#references)</sup>

![Tak ve Çalıştır Temizliği - E-postalar: E-posta ne zaman gönderildi](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Windows Posta Uygulaması

Bu uygulama, e-posta içeriğini `\Users\<username>\AppData\Local\Comms\Unistore\data\3\` gibi yollardaki yardımcı metin veya HTML dosyalarına kaydeder; numaralandırılmış klasör ve dosya düzeni, esere göre değişiklik gösterebilir.<sup>[[58]](#references)</sup>

E-postaların **meta verileri** ve **kişiler** , **ESE veritabanında** bulunabilir`\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`.<sup>[[58]](#references)</sup>

`store.vol`, Extensible Storage Engine (ESE) biçimini kullanır. Bir kopya üzerinde çalışın ve [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html) gibi bir ESE ayrıştırıcısı kullanın; bir araç `.edb` uzantısı gerektiriyorsa yalnızca kopyanın adını değiştirin, ve `Message` tablosuna güvenmeden önce tablo şemasını doğrulayın.<sup>[[19]](#references)[[58]](#references)</sup>

### Microsoft Outlook

Outlook MAPI özelliklerini incelerken, kanonik özellikler şunlardır:

- `PidTagClientSubmitTime`: istemcinin iletiyi gönderdiği UTC saati.
- `PidTagConversationIndex`: iletinin konuşma dizisindeki göreli konumu.
- `PidTagEntryId`: ileti nesnesinin tanımlayıcısı.
- `PidTagMessageFlags`: gönderildi, okundu, okunmadı veya ek içeriyor gibi durum bayrakları.
- `PidTagLastVerbExecuted`: açma, yanıtlama veya iletme gibi ileti için kaydedilen son işlem.<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Outlook veri dosyalarının konumları sürüme ve hesap türüne göre değişir. Microsoft, PST/OST dosyaları için şu yaygın konumları belgeliyor:

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (WinXP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

`HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` kayıt defteri yolu, Outlook profilini ve ilişkili veri dosyası yapılandırmasını gösterebilir.

PST dosyaları iletiler, kişiler, takvim verileri ve diğer Outlook öğelerini içerebilir. Bir kopyayı [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html) ile inceleyebilirsiniz.<sup>[[25]](#references)[[50]](#references)</sup>

![Windows Posta Uygulaması - Microsoft Outlook: PST dosyasını Kernel PST Viewer aracıyla açabilirsiniz](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Microsoft Outlook OST Dosyaları

Bir **OST dosyası** , Exchange veya Microsoft 365 hesapları için yerel bir önbellektir; Önbelleğe Alınmış Exchange Modu POP veya IMAP hesapları için geçerli değildir. Çevrimdışı dönem yapılandırılabilir ve varsayılan olarak genellikle 12 aydır; PST/OST boyut sınırları ise ayrı yapılandırılabilir ayarlardır. Bir OST dosyasını görüntülemek için [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html) kullanılabilir.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>Ekleri Alma

Kaybolan ekler şu konumlardan kurtarılabilir:

- Eski Outlook/IE yapılandırmaları için: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- Daha yeni Outlook/IE11 yapılandırmaları için: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`.<sup>[[48]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Thunderbird MBOX Dosyaları

**Thunderbird** , profil verilerini `%APPDATA%\Thunderbird\Profiles` konumunda saklar; posta klasörleri genellikle hesaba özgü `Mail` veya `ImapMail` dizinlerinde uzantısız mbox dosyaları kullanır.<sup>[[29]](#references)[[30]](#references)</sup>

## <span class="translation-source-anchor" id="image-thumbnails"></span>Görüntü Küçük Resimleri

- **Windows XP**: Küçük resim önizlemeleri genellikle her klasöre ait `thumbs.db` dosyalarında saklanırdı.
- **Ağ klasörleri**: İlgili küçük resim davranışı etkinleştirildiğinde, bir UNC klasörü için yine de `thumbs.db` dosyası oluşturulabilir; her Windows sürümünün veya ilkenin böyle bir dosya oluşturduğunu varsaymayın.
- **Windows Vista ve sonrası**: Sistemin küçük resim önbelleği, **thumbcache_xxx.db** gibi dosyalarla birlikte `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer` konumunda merkezi olarak tutulur. [**Thumbsviewer**](https://thumbsviewer.github.io), eski `Thumbs.db` dosyalarını ayrıştırabilir; [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) ise modern küçük resim önbelleği veritabanlarını ayrıştırabilir.<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

## <span class="translation-source-anchor" id="windows-registry-information"></span>Windows Kayıt Defteri Bilgileri

Sistem ve kullanıcı yapılandırma verilerini saklayan Windows Kayıt Defteri, şu konumlardaki kovan dosyalarında bulunur:

- Makine kovanları için `%WINDIR%\System32\Config`; bu kovanlar çeşitli `HKEY_LOCAL_MACHINE` alt anahtarlarını destekler.
- Kullanıcının `HKEY_CURRENT_USER` kovanı için `%USERPROFILE%\NTUSER.DAT`.
- Bazı eski Windows kurulumlarında `%WINDIR%\System32\Config\RegBack\` konumunda kopyalar bulunur; Windows 10 sürüm 1803 ve sonrasında, düzenli yedekleme etkinleştirilmediği sürece bu dizin otomatik olarak doldurulmaz.<sup>[[34]](#references)[[35]](#references)</sup>
- Kullanıcı başına kabuk ve sınıf kaydı verileri, modern Windows'ta genellikle `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat` konumunda da depolanır.<sup>[[34]](#references)[[49]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>Araçlar

Kayıt defteri kovanlarını analiz etmek için bazı araçlar kullanışlıdır; bir çıktıya güvenmeden önce her aracın desteklediği kovan biçimlerini ve sürümlerini doğrulayın:

- **Kayıt Defteri Düzenleyicisi**: Windows'ta yüklüdür. Geçerli oturumun Windows kayıt defterinde gezinmek için kullanılan bir grafik kullanıcı arayüzüdür.
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): Kayıt defteri dosyasını yüklemenize ve dosyada bir grafik kullanıcı arayüzüyle gezinmenize olanak tanır. Ayrıca ilgi çekici bilgiler içeren anahtarları vurgulayan yer imleri de bulunur.
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): Yine, yüklenen kayıt defterinde gezinmeye olanak tanıyan bir grafik kullanıcı arayüzüne sahiptir ve yüklenen kayıt defterindeki ilgi çekici bilgileri vurgulayan eklentiler içerir.
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): Yüklenmiş bir kayıt defteri kovanından bilgi çıkarabilen başka bir grafik kullanıcı arayüzü uygulamasıdır.<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>Silinmiş Öğeyi Kurtarma

Silinmiş kovan hücreleri, alanları yeniden kullanılana kadar kalabilir; ancak kurtarma işlemi kovanın durumuna ve ayrıştırıcıya bağlıdır. Kurtarılan silinmiş anahtarları, doğrulanması gereken kanıtlar olarak değerlendirin; bunların kesin kayıtlar olduğunu varsaymayın.

### <span class="translation-source-anchor" id="last-write-time"></span>Son Yazma Zamanı

Kayıt defteri anahtarlarında son yazılma zaman damgası bulunur; Windows bunu anahtar veya değer girdilerinden herhangi biri için sunar. Bu nedenle bir değerin kendine ait, bağımsız bir değiştirilme zaman damgası olması şart değildir.<sup>[[52]](#references)</sup>

### SAM

**SAM** kovanı; sistemin önyükleme anahtarı materyaliyle korunan parola karmaları da dahil olmak üzere yerel kullanıcı ve grup hesabı verilerini içerir.<sup>[[38]](#references)[[39]](#references)</sup>

`SAM\Domains\Account\Users` içinde hesap tanımlayıcılarını ve bazı oturum açma ve ilke alanlarını edinebilirsiniz. Çevrimdışı parola karmalarını çıkarmak için ilgili önyükleme anahtarı materyalini kurtarmak üzere `SYSTEM` kovanı da gerekir.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Windows Kayıt Defterindeki İlginç Girdiler


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>Çalıştırılan Programlar

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Temel Windows İşlemleri

Yaygın Windows işlemleriyle ilgili mevcut [gönderi](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d) ek okuma kaynağı olarak korunmuştur; işlem davranışına ilişkin iddiaları güncel Windows belgeleri ve yerel kanıtlarla doğrulayın.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Windows Son Kullanılan Uygulamalar

Bunu sunan Windows 10 sürümlerinde `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps`, son kullanım zamanı ve başlatma sayısı gibi alanlar içeren uygulama başına alt anahtarlar barındırır; bu artefakt sonraki sürümlerden kaldırılmıştır, bu nedenle hedef derlemeyi doğrulayın.<sup>[[47]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM (Arka Plan Etkinliği Yöneticisi)

Arka Plan Etkinliği Yöneticisinin bulunduğu sistemlerde `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` veya daha yeni olan `...\bam\State\UserSettings\{SID}` yolunu inceleyin. Değerler kullanıcı SID'sine göre anahtarlanır ve izlenen yürütülebilir dosya yolları ile FILETIME benzeri yürütme verileri içerebilir; artefakt sürüme bağlıdır ve diğer kanıtlarla doğrulanmalıdır.<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Windows Ön Getirme

Prefetch, programların daha hızlı başlatılabilmesi için kaynakları ve başlatma meta verilerini önbelleğe alır.

Prefetch dosyaları `C:\Windows\Prefetch` konumunda `.pf` dosyaları olarak saklanır; biçim, saklama süresi ve dosya sayısı sınırları Windows sürümüne göre değişir. Microsoft, Windows 8 ve sonraki sürümlerde son sekiz çalıştırma zamanının ve en fazla 1024 dosyanın saklandığını belgeliyor. Bu nedenle eski, sabit sınırlara ilişkin özetler genellenmemelidir.<sup>[[13]](#references)</sup>

Dosya adı genellikle `{program_name}-{hash}.pf` biçimindedir; karma, yol ve bağımsız değişkenler gibi yürütme bağlamından türetilir. Windows 10 ve sonraki sürümlerde dosya sıkıştırılmış olabilir. Dosyanın varlığı, programın çalıştırıldığına dair yararlı bir kanıttır; ancak tek başına kullanıcının programı çalıştırdığını kanıtlamaz ve diğer veri öğeleriyle karşılaştırılmalıdır.<sup>[[13]](#references)</sup>

Bu dosyaları incelemek için dizin ayrıştırmayı, CSV/HTML çıktısını ve Windows 10 Prefetch dosyalarının uygun olanlarında sıkıştırmayı açma desteğini belgeleyen [**PECmd.exe**](https://github.com/EricZimmerman/PECmd) aracını kullanabilirsiniz.<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM (Arka Plan Etkinliği Yöneticisi) - Windows Prefetch: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### <span class="translation-source-anchor" id="superprefetch"></span>Süper Ön Getirme

**Superfetch/SysMain** , yüklemeyi iyileştirmek için geçmiş kullanım kalıplarından yararlanarak Prefetch'i tamamlar. Bu dosyaları oluşturan sistemlerde veritabanı dosyaları genellikle `C:\Windows\Prefetch\Ag*.db` konumunda bulunur; biçim ve dosyaların varlığı Windows sürümüne bağlıdır.<sup>[[41]](#references)</sup>

Bu veritabanlarında uygulama adları, kullanım sayıları, erişilen dosyalar veya birimler, yollar ve zaman aralıkları bulunabilir; ancak bunlar kesin bir yürütme günlüğü olarak değerlendirilmemelidir.<sup>[[41]](#references)</sup>

Mevcut [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) bağlantısı olası bir ayrıştırıcı olarak korunmuştur; kullanmadan önce aracın güncel kullanılabilirliğini ve desteklenen çıktısını belgelerinden doğrulayın.

### SRUM

**Sistem Kaynak Kullanımı İzleyicisi** (SRUM), uygulamaların ve kullanıcıların kaynak kullanımını kaydeder. Windows 8'de kullanıma sunulmuştur ve verileri ESE veritabanı olan `C:\Windows\System32\sru\SRUDB.dat` dosyasında saklar.<sup>[[13]](#references)</sup>

Aşağıdaki bilgileri sağlar:

- AppID ve Yol
- Kayıtla ilişkili Kullanıcı/SID
- Gönderilen Bayt
- Alınan Bayt
- Ağ Arayüzü
- Bağlantı süresi
- İşlem süresi

Veri toplama sıklığı ve saklama süresi uygulamaya bağlıdır; her kaydın tam olarak 60 dakikalık bir yürütme aralığını temsil ettiğini varsaymayın.<sup>[[13]](#references)</sup>

Verileri [**srum_dump**](https://github.com/MarkBaggett/srum-dump) ile çıkarıp inceleyebilir, aracın güncel sürümünün belgelerinde açıklanan seçenekleri kullanabilirsiniz.<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### AppCompatCache (ShimCache)

**AppCompatCache**, **ShimCache** olarak da bilinir; Windows'un uygulama uyumluluğu altyapısının bir parçasıdır ve uyumluluk kararları için dosya meta verilerini kaydeder. Kovanın yolu, kayıt biçimi, saklanan veri kapasitesi ve alanları Windows sürümüne göre değişir; modern Windows'ta tek başına ShimCache, kullanıcının bir dosyayı çalıştırdığını kanıtlayamaz. İlgili `SYSTEM` kovanını [**AppCompatCacheParser** aracı](https://github.com/EricZimmerman/AppCompatCacheParser) ile ayrıştırın ve çıktısını yürütme yapıtlarıyla doğrulayın.<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM - AppCompatCache (ShimCache): Saklanan bilgileri ayrıştırmak için AppCompatCacheParser aracının kullanılması önerilir](<../../../images/image (75).png>)

### Amcache

**Amcache.hve** dosyası, Windows tarafından gözlemlenen uygulamaların ve dosyaların envanterini tutan bir kayıt defteri kovanıdır. Genellikle `C:\Windows\AppCompat\Programs\Amcache.hve` konumunda bulunur.

İlişkili veya ilişkisiz dosya girdilerini, yolları ve SHA1 değerlerini içerebilir; ancak bu dosyanın varlığı yalnızca envanter kanıtıdır ve bir işlemin yürütüldüğünü tek başına kanıtlamaz.<sup>[[13]](#references)[[44]](#references)</sup>

**Amcache.hve** dosyasını çıkarmak ve analiz etmek için [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser) aracını kullanın. Bu komut, hive dosyasını ayrıştırır ve CSV çıktısı yazar.<sup>[[44]](#references)</sup>

Örneğin:

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

Oluşturulan CSV dosyaları arasında `Amcache_Unassociated file entries`, tanınan bir programla ilişkili olmayan dosyaları araştırırken yararlı olabilir.<sup>[[44]](#references)</sup>

### RecentFileCache

Windows 7 sistemlerinde `C:\Windows\AppCompat\Programs\RecentFileCache.bcf`, yakın zamanda gözlemlenen ikili dosyalar hakkında bilgi içerebilir; kullanılabilirliği ve anlamı sürüme bağlıdır.

Dosyayı ayrıştırmak için [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser) aracını kullanabilirsiniz.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Zamanlanmış görevler

Zamanlanmış görevlerin kanıtları, modern görevler için `C:\Windows\System32\Tasks` konumunda; eski görevler içinse `C:\Windows\Tasks` konumunda `.job` dosyaları olarak bulunabilir. İşletim sistemine uygun görev tanımı biçimini inceleyin.<sup>[[56]](#references)[[57]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>Hizmetler

Hizmet Denetim Yöneticisi veritabanı `SYSTEM\CurrentControlSet\Services` konumundadır (çevrimdışı bir SYSTEM hive için ilgili control-set anahtarını inceleyin); veritabanı, yürütülebilir dosya yolları ve başlatma türleri gibi hizmet ve sürücü yapılandırmalarını içerir.<sup>[[55]](#references)</sup>

### **Windows Store**

Yüklü Windows Store uygulamaları, `\ProgramData\Microsoft\Windows\AppRepository\` konumunda, **`StateRepository-Machine.srd`** veritabanı da dahil olmak üzere bulunabilir. Şema ve yollar, Windows sürümüne göre değişir.<sup>[[54]](#references)</sup>

Veritabanında uygulama tanımlayıcıları, paket numaraları ve görünen adlar bulunabilir. Tanımlayıcılardaki boşluklar tek başına bir uygulamanın kaldırıldığını kanıtlamaz; paket ve kayıt defteri durumunu doğrulayıcı olarak inceleyin.

Paket kayıtları `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\` altında da görünebilir. Microsoft, kaldırılan önceden sağlanmış uygulamalar için sürüme özgü bir `Deprovisioned` alt anahtarını belgeler; her derlemede `Deleted` adlı bir alt anahtarın bulunduğunu varsaymayın.<sup>[[53]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Windows Tak ve Kullan Temizliği](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com - Yaygın Windows İşlemlerini İnceleme](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Windows 10 Bildirimlerine Dijital Adli Bilişim Bakışı](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Eric Zimmerman adli bilişim araçları](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier ve Alternatif Veri Akışları](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [Birim Gölge Kopyası Hizmeti](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [VSS kapsamındaki kayıt defteri yedekleme ve geri yükleme işlemleri](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [Yedekleme ve geri yükleme için kayıt defteri anahtarları](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [AutoRecover konumunda Word performans sorunu](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [Olay Müdahale Rehberi](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: Shell Bağlantısı İkili Dosya Biçimi](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [USB MTP Adli Bilişimi: Veri Sızdırma İzlerini Belirleme](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [SetupAPI cihaz yükleme günlük girdileri](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID ve İlgili Türler](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Outlook veri dosyalarını bulma ve aktarma](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [Önbelleğe Alınmış Exchange Modu'nu açma](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [Yalnızca öğelerin bir alt kümesi eşitleniyor](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Outlook veri dosyaları için boyut sınırlarını yapılandırma](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [Profiller - Thunderbird'ün kullanıcı verilerini depoladığı konum](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Thunderbird hesap ayarları ve mbox dizinleri](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [IThumbnailCache arabirimi](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [Küçük Resim Görüntüleyicisi](https://thumbsviewer.github.io)
- [33] [Thumbcache Görüntüleyicisi](https://thumbcacheviewer.github.io)
- [34] [Kayıt Defteri Kovanları](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [RegBack'e yedeklenmeyen sistem kayıt defteri](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Windows Kayıt Defteri Kurtarma](https://www.mitec.cz/wrr.html)
- [38] [Kayıt defterini uzaktan düzenleme](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [Parolalara teknik genel bakış](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Superfetch kanıtı](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [Arka plan etkinliği moderatörü](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [47] [Kayıt Defteri - RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [48] [Quick Print, Outlook Masaüstü'nde PDF eklerini yazdırmayı durduruyor](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [49] [Windows Kayıt Defteri dosyaları](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [50] [Kernel PST Görüntüleyicisi](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [51] [Kernel OST Görüntüleyicisi](https://www.nucleustechnologies.com/ost-viewer.html)
- [52] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [53] [Kaldırılan uygulamaların güncelleme sırasında geri gelmesini önleyin](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [54] [NIST CFTT: FTK ve Registry Viewer test sonuçları](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [55] [Yüklü Hizmetler Veritabanı](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [56] [Görevler](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [57] [Zamanlanmış görevler, Görev Zamanlayıcı Hizmeti Kullanılamıyor hatasıyla başarısız oluyor](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [58] [Windows Mail veritabanında gezinme](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [59] [RFC 5322: İnternet İleti Biçimi](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [60] [Windows istemcileri için Recall'ı yönetme](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [61] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [62] [Windows Not Defteri penceresi gerçekten boş mu?](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [63] [Notepad State Library ve WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [64] [Windows Kalıntılarını Keşfetme: Not Defteri Dosyaları](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [65] [Windows Not Defteri Markdown Desteği](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
