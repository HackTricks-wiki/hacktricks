# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Windows Olay Günlüğü Analizi

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>Günlük konumları ve görüntüleyiciler

Sağlayıcıya bağlı olarak Windows olayları şunları içerebilir:

- Ne oldu
- Olay şeması ve ana bilgisayarın saat bağlamıyla birlikte yorumlanması gereken bir `TimeCreated` zaman damgası
- Dahil olan kullanıcılar
- Dahil olan ana bilgisayarlar (ana bilgisayar adı, IP)
- Erişilen varlıklar (dosyalar, klasörler, yazıcılar veya hizmetler).<sup>[[6]](#references)</sup>

Windows Vista’dan önce olay günlükleri genellikle `C:\Windows\System32\config` altında eski ikili biçimi kullanıyordu; Vista ve sonraki sürümlerde, normalde `C:\Windows\System32\winevt\Logs` altında bulunan Windows Olay Günlüğü biçimi kullanılır; `.evtx` dosyaları XML olarak işlenmiş olay verilerini içerir.<sup>[[3]](#references)[[4]](#references)</sup>

SYSTEM kayıt defteri, yapılandırılmış dosya yolu ve saklama ayarları da dahil olmak üzere kanal yapılandırmasını **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`** altında depolar.<sup>[[4]](#references)</sup>

Bunlar Windows Olay Görüntüleyicisi (**`eventvwr.msc`**) veya [**Event Log Explorer**](https://eventlogxp.com) gibi araçlarla ve [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md) ile görüntülenebilir.<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Windows Güvenlik Olay Günlüğünü Anlama

Vista ve sonraki sürümlerde Güvenlik kanalı genellikle `C:\Windows\System32\winevt\Logs\Security.evtx` konumunda saklanır. Maksimum boyutu ve saklama ilkesi yapılandırılabilir; dairesel günlük kaydı etkin olduğunda dosya sınırına ulaştığında eski kayıtların üzerine yazılabilir. İlgili denetim etkinleştirildiğinde kanal; kimlik doğrulama, oturumu kapatma, ayrıcalık, denetim ilkesi ve nesne erişimi olaylarını kaydedebilir.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Kullanıcı Kimlik Doğrulaması için Önemli Olay Kimlikleri:

- **Olay Kimliği 4624**: Hesapta oturum açma başarılı oldu.<sup>[[7]](#references)</sup>
- **Olay Kimliği 4625**: Hesapta oturum açma başarısız oldu.<sup>[[8]](#references)</sup>
- **Olay Kimliği 4634**: Oturum açma oturumu sonlandırıldı.<sup>[[9]](#references)</sup>
- **Olay Kimliği 4647**: Kullanıcı oturumu kapatmayı başlattı.<sup>[[10]](#references)</sup>
- **Olay Kimliği 4672**: Yeni bir oturum açma işlemine özel ayrıcalıklar atandı; bu, sistem ve yönetici hesaplarında yaygın olduğundan tek başına kötü amaçlı etkinliğin kanıtı değildir.<sup>[[11]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>4624, 4625, 4634 ve 4647 olaylarında yaygın olarak kaydedilen oturum açma türleri:

- **Etkileşimli (2)**: Yerel bilgisayarda etkileşimli oturum açma.
- **Ağ (3)**: Paylaşılan bir kaynağa erişim.
- **Toplu İş (4)**: Toplu iş işlemi için oturum açma.
- **Hizmet (5)**: Hizmet oturumu açma.
- **Kilit Açma (7)**: İş istasyonunun kilidini açma.
- **NetworkCleartext (8)**: Kimlik bilgilerini kimlik doğrulama paketine açık metin olarak sağlayan ağ oturumu açma.
- **NewCredentials (9)**: Giden bağlantılar için sağlanan alternatif kimlik bilgilerini kullanan oturum açma.
- **RemoteInteractive (10)**: Uzak Masaüstü veya Terminal Hizmetleri oturumu açma.
- **CachedInteractive (11)**: Önbelleğe alınmış etki alanı kimlik bilgileriyle etkileşimli oturum açma.
- **CachedRemoteInteractive (12)**: Önbelleğe alınmış uzak etkileşimli oturum açma.
- **CachedUnlock (13)**: Kilitli açma, önbelleğe alınmış kimlik bilgileri kullanılarak gerçekleştirilir.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>4625 Olayı için Durum ve Alt Durum Kodları:

- **0xC0000064**: Böyle bir kullanıcı yok.
- **0xC000006A**: Kullanıcı adı doğru, parola yanlış.
- **0xC0000234**: Hesap kilitlendi.
- **0xC0000072**: Hesap devre dışı bırakıldı.
- **0xC000006F**: İzin verilen saatlerin dışında oturum açma.
- **0xC0000070**: İş istasyonu kısıtlaması ihlali.
- **0xC0000193**: Hesabın süresi doldu.
- **0xC0000071**: Parolanın süresi doldu.
- **0xC0000133**: İstemci ile sunucu arasındaki saat farkı çok büyük.
- **0xC0000224**: Hesabın parolasını değiştirmesi gerekiyor.
- **0xC0000225**: `STATUS_NOT_FOUND`; yalnızca bu kod, bir sistem hatasını veya saldırıyı tanımlamaz.
- **0xC000015B**: İstenen oturum açma türü hesaba verilmemiştir.<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>Olay Kimliği 4616:

- **Saat Değişikliği**: Sistem saati değiştirildi. Birçok olay rutin saat eşitleme düzeltmelerinden kaynaklanır; bu nedenle olayı kurcalama olarak değerlendirmeden önce aktörü ve saat kaynağını ilişkilendirin.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>Olay Kimlikleri 12, 13, 1074, 6005, 6006, 6008 ve 6009:

- **Güç ve hizmet bağlamı**: 12 numaralı olay işletim sisteminin başlatıldığını, 13 işletim sisteminin kapatıldığını, 1074 planlı bir kapatma veya yeniden başlatmayı, 6008 beklenmeyen bir kapatmayı kaydeder; 6009 ise önyükleme sırasında Windows sürümünü kaydeder. 6005 ve 6006 olayları, sırasıyla Olay Günlüğü hizmetinin başlatıldığını ve durdurulduğunu gösterir; tek başlarına işletim sisteminin başlatıldığının veya kapatıldığının kanıtı değildirler.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>Olay Kimliği 1102:

- **Günlük Silme**: 1102 olayı, Güvenlik denetim günlüğünün temizlendiğini kaydeder; yalnızca bu olaya bakarak kasıt varsaymak yerine aktörü ve çevresindeki olayları araştırın.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>USB Aygıtı İzleme için Olay Kimlikleri:

- **20001 / 20003**: İlk kullanım veya yükleme etkinliğinin belirlenmesine yardımcı olabilecek `UserPnp` aygıt yükleme olayları.
- **10000 / 10100**: Aygıt etkinliğine eşlik edebilecek `DriverFrameworks-UserMode` olayları.
- **Olay Kimliği 112**: Aygıtın takılmasıyla ilgili zaman damgaları sağlayabilen `DeviceSetupManager/Admin` etkinliği.
- Sağlayıcı, kanal ve olay anlamları Windows sürümüne göre değişir; anlam atamadan önce sağlayıcı adını ve olay yükünü inceleyin.<sup>[[16]](#references)</sup>

Oturum açma türleri ve bunlarla ilişkili kimlik bilgisi materyalleri hakkında uygulamalı örnekler için [Altered Security'nin ayrıntılı kılavuzuna](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them) bakın.<sup>[[17]](#references)</sup>

Oturum açma türü, durum, alt durum, kaynak adresi ve işlem alanları dahil olmak üzere olay ayrıntıları, 4625 Olay Kimliği için bağlam sağlar; bir durum kodu veya tekrarlanan başarısızlık örüntüsü, bir araştırma ipucudur; kesin sonuç değildir.<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Windows Etkinliklerini Kurtarma

Etkinlik günlükleri genellikle döngüsel olduğundan, günlükleyici tarafından üzerine yazılan kayıtlar kurtarılamayabilir. Canlı bir sistemle etkileşime geçmeden önce adli imajı veya çalışma kopyasını koruyun; Bulk_extractor gibi doğrulanmış bir ayrıştırıcıyı veya veri kurtarma aracını yalnızca araç sürümünün hedef **`.evtx`** verisini desteklediğini doğruladıktan sonra kullanın, ve yalnızca olayları kurtarmayı denemek amacıyla çalışan bir sistemin fişini çekmeyin.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Windows Etkinlikleriyle Yaygın Saldırıları Belirleme

Pratik bir etkinlik kimliği başvuru kaynağı için mevcut [Red Team Recipe](https://redteamrecipe.com/event-codes/) bağlantısına bakın ve örneklerini yukarıdaki sağlayıcı belgelerine göre doğrulayın.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Kaba Kuvvet Saldırıları

Tekrarlanan 4625 Olay Kimliği başarısızlıklarını daha sonra gelen 4624 başarısı, oturum açma türü, durum, kaynak ve hesap bağlamıyla ilişkilendirin; bu dizi, araştırma için bir göstergedir; saldırı kanıtı değildir.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Saat Değişikliği

4616 Olay Kimliği sistem saati değişikliklerini kaydeder; bu, zaman çizelgesi analizini zorlaştırabilir. Zaman hizmeti ve ana bilgisayar kanıtlarıyla karşılaştırın.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>USB Aygıtı İzleme

USB olay kimlikleri sağlayıcıya özgüdür; `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 ve `DeviceSetupManager/Admin` 112 değerlerini [SetupAPI](README.md#setupapi) ve [kayıt defteri bulgularıyla](interesting-windows-registry-keys.md#usb-information) ilişkilendirin.<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Sistem Güç Etkinlikleri

İşletim sisteminin başlatılması, kapatılması, yeniden başlatılması ve beklenmedik güç kesintisi bağlamı için 12/13/1074/6008/6009 değerlerini kullanın; 6005/6006, Olay Günlüğü hizmetinin başlatıldığını/durdurulduğunu gösterir.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Günlük Silme

Güvenlik Olay Kimliği 1102, Güvenlik denetim günlüğünün temizlendiğini kaydeder; bu olay sorumlu hesap ve işlemle ilişkilendirilmelidir.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>İlgili Windows bulguları

Dosya sistemi, uygulama ve kayıt defteri bulguları için [Windows bulgu kataloğunu](README.md#choose-by-evidence-type) kullanın.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Eric Zimmerman adli bilişim araçları](https://ericzimmerman.github.io/#!index.md)
- [2] [SetupAPI aygıt yükleme günlüğü girdileri](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [Olay Günlüğü Dosya Biçimi](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Eventlog kayıt defteri anahtarı](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [TimeCreated olay özelliği](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [Olay 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [Olay 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [Olay 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [Olay 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [Olay 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: NTSTATUS değerleri](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [Olay 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [Sistem olay günlüklerini kullanarak beklenmedik yeniden başlatmaları giderme](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [İşlem sırasında kapatmayı giderme](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Windows 10 için USB depolama aygıtı adli bilişimi](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Windows oturum açma türleri](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [Olay Günlüğü Gezgini](https://eventlogxp.com)
- [19] [Olay 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
