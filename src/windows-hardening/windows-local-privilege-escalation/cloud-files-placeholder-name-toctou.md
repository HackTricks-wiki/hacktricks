# <span class="translation-source-anchor" id="windows-mdl-mapped-user-buffer-double-fetch"></span>Windows MDL ile eşlenen kullanıcı arabelleğinde çift okuma

{{#include ../../banners/hacktricks-training.md}}

Bir Windows çekirdek sürücüsü, çağıranın desteklediği sayfalardaki verileri doğrulayıp ardından aynı sayfalara işaretçi veren bir güvenlik açısından hassas API'yi çağırdığında çift okuma oluşur. Sayfaları kilitlemek ve eşlemek, içeriklerini değiştirilemez hâle getirmez. `cldflt.sys` içindeki CVE-2025-55680 bu örüntüyü gösterir: sürücü, Cloud Files yer tutucusunun göreli adını doğruladıktan sonra hâlâ çağıranın değiştirilebilir arabelleğine başvurarak nesneyi oluşturdu.<sup>[[1]](#references)[[3]](#references)</sup>

`CfCreatePlaceholders()`, kayıtlı bir Cloud Files eşitleme kökünün altında dosyalar veya dizinler oluşturur. Güvenlik açığı bulunan kod yolunda, doğrulamadan sonra adın değiştirilmesi, ayrıcalıklı oluşturma işlemini bu kökün dışına yönlendirebilirdi.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="why-locking-the-pages-did-not-lock-the-data"></span>Sayfaları kilitlemek neden verileri kilitlemedi?

Güvenlik açığı bulunan `HsmpOpCreatePlaceholders()` yolu, çağıranın yükü için bir MDL ayırdı; `ProbeForRead()` ve `MmProbeAndLockPages()` çağrılarını yaptı ve bu sayfaları çekirdek sanal adres alanına eşledi. Bir MDL, fiziksel sayfaları tanımlar ve bellekte yerleşik kalmalarını sağlamak için kilitler. Ancak baytlarının anlık bir kopyasını **almaz** . Bu nedenle kullanıcı modu, sürücü sistem eşlemesi üzerinden okurken aynı fiziksel belleği değiştirebilir.<sup>[[1]](#references)[[3]](#references)</sup>

İlgili istek ve kullanım yolu şöyleydi:<sup>[[1]](#references)</sup>

1. `cldapi.dll`, `IO_REPARSE_TAG_CLOUD` etiketi (`0x9000001A`) ve yer tutucu oluşturma işlemi `0xC0000001` ile Cloud Files denetim kodu `0x903BC`'yi gönderdi.
2. Her yük kaydı, göreli ad ve dosya kimliği için 16 bitlik ofset/uzunluk çiftleri içeriyordu. Sabit alanların çoğu yığın üzerindeki bir kayda kopyalanırken değişken uzunluktaki ad eşlenmiş kullanıcı sayfalarında kaldı.
3. Sürücü, UTF-16 adını taradı ve ters eğik çizgi ya da iki nokta işaretini reddetti.
4. Ardından `UNICODE_STRING` oluşturdu; bu yapının `Buffer` alanı hâlâ eşlenmiş yüke işaret ediyordu ve bu yapıyı `OBJECT_ATTRIBUTES.ObjectName` alanına atadı.
5. `FltCreateFileEx2()` bu işaretçiyi yeniden okudu. Bu nedenle eşzamanlı bir yazıcı, doğrulamada bir dizenin, dosya oluşturmadaysa başka bir dizenin görülmesine yol açabilirdi.

Her iki okuma da çekirdek sanal adresi kullansa bile bu bir **çift okumadır** : güvenlik sınırı, sürücünün hangi sanal eşlemeyi adreslediğine değil, verilerin bulunduğu depolama alanına bağlıdır.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="cloud-files-race-layout"></span>Cloud Files yarışının düzeni

Açıklanan istismar yöntemi, çift okumayı yol yönlendirmeye dönüştürmek için yinelenen istekler, değiştirici iş parçacıkları ve bir bağlantı noktası kullandı:<sup>[[1]](#references)</sup>

1. Saldırganın denetimindeki bir dizini `CfRegisterSyncRoot()` ile kaydedin ve altındaki `JUSTASTRING` dizinini korunan bir hedefe giden bağlantı noktası olarak oluşturun.
2. Geçerli, tek bileşenli `JUSTASTRINGDnewfile.dll` adını içeren paylaşılan bir yer tutucu kaydı hazırlayın.
3. Değiştirici iş parçacıklarının UTF-16 `D` kod birimini `D` ile `\` arasında değiştirmesini sağlayın. İkinci gösterim `JUSTASTRING\newfile.dll` biçimindedir.
4. Buna paralel olarak, çalışan iş parçacıklarının aynı yüke başvuran yer tutucu oluşturma isteklerini tekrar tekrar göndermesini sağlayın; bir izleyici de korunan hedefi denetlesin.
5. Başarılı bir yinelemede, ayraç içermeyen gösterim doğrulanır; ardından daha sonraki oluşturma işlemi `\` içeren gösterimi gördüğünde bağlantı noktası izlenir.

Bu temel işlem yalnızca korunan bir dosya veya dizin oluşturulmasını sağlar. Bunu kod yürütmeye dönüştürmek için oluşturulan dosyanın içeriği üzerinde denetim ve uygun bir DLL yan yükleme hedefi gibi ayrıcalıklı bir tüketici gerekir. İlk analizde bu son zincir sınıfı kullanılmış, ancak yükleyici, yük veya eksiksiz, bağımsız bir istismar yayımlanmamıştır.<sup>[[1]](#references)</sup>

Windows yol arama yarışlarını kasıtlı olarak genişleten tamamlayıcı teknikler için bkz. [Object Manager Yavaş Yolları Üzerinden Çekirdek Yarış Koşulundan Yararlanma](kernel-race-condition-object-manager-slowdown.md).

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Exodus Intelligence - Microsoft Windows Cloud Files Minifilter TOCTOU Yetki Yükseltmesi](https://blog.exodusintel.com/2025/10/20/microsoft-windows-cloud-files-minifilter-toctou-privilege-escalation/)
- [2] [Microsoft Learn - CfCreatePlaceholders işlevi](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfcreateplaceholders)
- [3] [Microsoft Learn - MmProbeAndLockPages işlevi](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprobeandlockpages)

{{#include ../../banners/hacktricks-training.md}}
