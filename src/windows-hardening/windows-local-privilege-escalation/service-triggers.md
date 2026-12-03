# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Windows Hizmet Tetikleyicileri: Listeleme ve Kötüye Kullanım

{{#include ../../banners/hacktricks-training.md}}

Windows Hizmet Tetikleyicileri, bir koşul gerçekleştiğinde (ör. bir IP adresinin kullanılabilir hâle gelmesi, adlandırılmış bir kanal bağlantısı girişiminde bulunulması veya bir ETW olayının yayımlanması) Service Control Manager'ın (SCM) bir hizmeti başlatmasını/durdurmasını sağlar. Hedef hizmet üzerinde SERVICE_START haklarına sahip olmasanız bile tetikleyicisini ateşleyerek hizmeti başlatmanız mümkün olabilir.<sup>[[1]](#references)</sup>

Bu sayfada, saldırganların işine yarayan listeleme yöntemlerine ve yaygın tetikleyicileri kolayca etkinleştirme yollarına odaklanılıyor.

> İpucu: Ayrıcalıklı, yerleşik bir hizmeti (ör. RemoteRegistry, WebClient/WebDAV, EFS) başlatmak yeni RPC/adlandırılmış kanal dinleyicilerini açığa çıkarabilir ve başka kötüye kullanım zincirlerinin önünü açabilir.

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>Hizmet Tetikleyicilerini Listeleme

- sc.exe (yerel)
  - Bir hizmetin tetikleyicilerini listeleyin: `sc.exe qtriggerinfo <ServiceName>`
- Kayıt Defteri (yerel)
  - Tetikleyiciler şu konumda bulunur: `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - Özyinelemeli olarak dökün: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- Win32 API (yerel)
  - SERVICE_TRIGGER_INFO'yu almak için SERVICE_CONFIG_TRIGGER_INFO (8) ile QueryServiceConfig2 çağrısını yapın.
    - Belgeler: QueryServiceConfig2[W/A] ve SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- MS‑SCMR üzerinden RPC (uzak)
  - SCM, MS‑SCMR kullanılarak tetikleyici bilgilerini almak için uzaktan sorgulanabilir. TrustedSec'in Titanis aracı bunu sunar: `Scm.exe qtriggers`.
  - Impacket, msrpc MS-SCMR içindeki yapıları tanımlar; bunları kullanarak uzak sorgu uygulayabilirsiniz.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell (toplu listeleme)
  - `TriggerInfo` anahtarını açığa çıkaran tüm hizmetleri hızla listeleyin:
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell (programatik)
  - James Forshaw'ın `NtObjectManager` modülü, tetikleyici meta verilerini `sc.exe` çıktısını ayrıştırmadan incelemek için `Get-Win32ServiceTrigger` işlevini sunar.

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>Yüksek Değerli Tetikleyici Türleri ve Bunları Etkinleştirme Yöntemleri

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>Ağ Uç Noktası Tetikleyicileri

Bunlar, bir istemci IPC uç noktasına erişmeye çalıştığında hizmeti başlatır. SCM, istemciniz gerçekten bağlanamadan önce hizmeti otomatik başlattığından, düşük ayrıcalıklı kullanıcılar için kullanışlıdır.<sup>[[1]](#references)</sup>

- Adlandırılmış kanal tetikleyicisi
  - Davranış: \\.\pipe\<PipeName> adresine yönelik bir istemci bağlantı girişimi, SCM'nin hizmeti başlatmasına ve hizmetin dinlemeye başlamasına neden olur.
  - Etkinleştirme (PowerShell):
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - İç işleyiş notu: Adlandırılmış kanal tetikleyicileri, kayıtlı tetikleyici kanal adlarına yönelik açma girişimlerini izleyen bir dosya sistemi minifiltresi olan `npsvctrig.sys` tarafından desteklenir. Bu nedenle, hizmet kanalı kendisi oluşturmadan/dinlemeye başlamadan önce bile açma girişimi hizmeti başlatabilir.<sup>[[5]](#references)</sup>
  - Ayrıca bkz.: Başlatma sonrası kötüye kullanım için Adlandırılmış Kanal İstemci Kimliğine Bürünmesi.

- RPC uç noktası tetikleyicisi (Uç Nokta Eşleyicisi)
  - Davranış: Uç Nokta Eşleyicisi'nde (EPM, TCP/135), bir hizmetle ilişkilendirilmiş arayüz UUID'sini sorgulamak, SCM'nin hizmeti başlatıp uç noktasını kaydetmesini sağlar.
  - Etkinleştirme (Impacket):
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>Özel (ETW) Tetikleyiciler

Bir hizmet, bir ETW sağlayıcısına/olayına bağlı bir tetikleyici kaydedebilir. Ek filtreler (anahtar sözcük/düzey/ikili dizi/dize) yapılandırılmamışsa, bu sağlayıcıdan gelen herhangi bir olay hizmeti başlatır.<sup>[[1]](#references)</sup>

- Örnek (WebClient/WebDAV): sağlayıcı {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - Tetikleyiciyi listele: `sc.exe qtriggerinfo webclient`
  - Sağlayıcının kayıtlı olduğunu doğrula: `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - Eşleşen olayları yayımlamak genellikle bu sağlayıcıya günlük yazan kod gerektirir; filtre yoksa herhangi bir olay yeterlidir.
  - Sağlayıcıyı tetiklemek için asgari C kalıbı (ek ETW filtresi yapılandırılmadığında):
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>Grup İlkesi Tetikleyicileri

Alt türler: Bilgisayar/Kullanıcı. İlgili ilkenin bulunduğu etki alanına katılmış ana makinelerde tetikleyici önyükleme sırasında çalışır. `gpupdate` tek başına, değişiklik yoksa tetikleyiciyi çalıştırmaz; ancak:<sup>[[1]](#references)</sup>

- Etkinleştirme: `gpupdate /force`
  - İlgili ilke türü mevcutsa bu işlem, tetikleyicinin çalışmasını ve hizmeti başlatmasını güvenilir biçimde sağlar.

### <span class="translation-source-anchor" id="ip-address-available"></span>IP Adresi Kullanılabilir

İlk IP alındığında (veya son IP kaybedildiğinde) çalışır. Genellikle önyükleme sırasında tetiklenir.<sup>[[1]](#references)</sup>

- Etkinleştirme: Yeniden tetiklemek için bağlantıyı değiştirin; örneğin:
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>Aygıt Arayüzünün Gelişi

Eşleşen bir aygıt arayüzü geldiğinde hizmeti başlatır. Veri öğesi belirtilmemişse tetikleyici alt türü GUID'siyle eşleşen herhangi bir aygıt tetikleyiciyi çalıştırır. Önyükleme sırasında ve aygıt takıldığında değerlendirilir.<sup>[[1]](#references)</sup>

- Etkinleştirme: Tetikleyici alt türünde belirtilen sınıf/donanım kimliğiyle eşleşen bir aygıtı (fiziksel veya sanal) bağlayın/takın.

### <span class="translation-source-anchor" id="domain-join-state"></span>Etki Alanına Katılma Durumu

MSDN’deki kafa karıştırıcı ifadeye rağmen bu, önyükleme sırasında etki alanı durumunu değerlendirir:<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → etki alanına katılmışsa hizmeti başlatır
- DOMAIN_LEAVE_GUID → yalnızca etki alanına KATILMAMIŞSA hizmeti başlatır

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>Sistem Durumu Değişikliği – WNF (belgelenmemiş)

Bazı hizmetler, WNF tabanlı belgelenmemiş tetikleyiciler kullanır (SERVICE_TRIGGER_TYPE 0x7). Etkinleştirme, ilgili WNF durumunun yayımlanmasını gerektirir; ayrıntılar durum adına bağlıdır. Arka plan bilgisi için: Windows Bildirim Tesisi’nin iç işleyişi.

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>Toplu Hizmet Tetikleyicileri (belgelenmemiş)

Windows 11’de bazı hizmetlerde (ör. CDPSvc) gözlemlenmiştir. Toplu yapılandırma şurada depolanır:

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

Bir hizmetin Trigger değeri bir GUID’dir; bu GUID’yi taşıyan alt anahtar, toplu olayı tanımlar. Bileşen olaylardan herhangi birinin tetiklenmesi hizmeti başlatır.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>Güvenlik Duvarı Bağlantı Noktası Olayı (tuhaflıklar ve DoS riski)

Belirli bir bağlantı noktası/protokolle sınırlandırılmış bir tetikleyicinin, yalnızca belirtilen bağlantı noktasında değil, herhangi bir güvenlik duvarı kuralı değişikliğinde (devre dışı bırakma/silme/ekleme) devreye girdiği gözlemlenmiştir. Daha da kötüsü, protokol belirtmeden bir bağlantı noktası yapılandırmak, yeniden başlatmalar boyunca BFE’nin başlatılmasını bozabilir; bu da zincirleme biçimde birçok hizmetin başarısız olmasına ve güvenlik duvarı yönetiminin aksamasına yol açabilir. Son derece dikkatli kullanın.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>Uygulamalı İş Akışı

1) İlgi çekici hizmetlerdeki tetikleyicileri listeleyin (RemoteRegistry, WebClient, EFS, …):
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) Bir Ağ Uç Noktası tetikleyicisi varsa:
- Adlandırılmış kanal → \\.\pipe\<PipeName> için istemci açma girişiminde bulunun
- RPC uç noktası → arabirim UUID’si için bir Uç Nokta Eşleyicisi araması gerçekleştirin

3) Bir ETW tetikleyicisi varsa:
- `sc.exe qtriggerinfo` ile sağlayıcıyı ve filtreleri denetleyin; filtre yoksa bu sağlayıcıdan gelen herhangi bir olay hizmeti başlatır

4) Grup İlkesi/IP/Aygıt/Etki Alanı tetikleyicileri için:
- Ortam değişkenlerini kullanın: `gpupdate /force`, NIC’leri açıp kapatma, aygıtları takıp çıkarma vb.

## <span class="translation-source-anchor" id="related"></span>İlgili

- Adlandırılmış Boru tetikleyicisi aracılığıyla ayrıcalıklı bir hizmeti başlattıktan sonra, bu hizmeti taklit edebilirsiniz:

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>Komutların hızlı özeti

- Tetikleyicileri listele (yerel): `sc.exe qtriggerinfo <Service>`
- Kayıt Defteri görünümü: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- Win32 API: `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- Uzak RPC (Titanis): `Scm.exe qtriggers`
- ETW sağlayıcısı denetimi (WebClient): `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>Dikkat Edilecekler / Operatör Notları

- Önce hizmetin başlatma türünü `sc.exe qc <Service>` ile denetleyin. Tür `DISABLED` ise tetikleyiciyi çalıştırmak yeterli değildir; önce yapılandırmayı değiştirecek bir yol bulmanız gerekir.
- Tetikleyiciyle başlatılan hizmetler, boşta kaldıktan sonra yeniden durabilir. Sonraki işleminiz kısa ömürlü bir dinleyiciye (RPC/adlandırılmış boru/WebDAV) bağlıysa, tetikleyip hemen kullanın.
- `sc.exe qtriggerinfo`, belgelenmemiş tüm tetikleyici türlerini tam olarak anlayamaz. Daha yeni Windows sürümlerindeki toplu tetikleyiciler için, `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents` içindeki destekleyici GUID'yi ve bileşen olayları doğrulayın.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Tespit ve Güçlendirme Notları

- Hizmetler genelinde TriggerInfo için bir temel oluşturun ve denetim yapın. Ayrıca toplu tetikleyiciler için HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents öğesini inceleyin.
- Ayrıcalıklı hizmet UUID'leri için yapılan şüpheli EPM aramalarını ve hizmet başlatmalarından önce gerçekleşen adlandırılmış boru bağlantı girişimlerini izleyin.
- Hizmet tetikleyicilerini kimlerin değiştirebileceğini kısıtlayın; tetikleyici değişikliklerinden sonra beklenmedik BFE hatalarını şüpheli kabul edin.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar
- [1] [Windows Hizmetini Tetiklemenin Birden Fazla Yolu Var (TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [QueryServiceConfig2 işlevi (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR: Hizmet Denetim Yöneticisi Uzak Protokolü – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis (SCM tetikleyicilerinin listelenmesi)](https://github.com/trustedsec/Titanis)
- [5] [npsvctrig.sys'in Tersine Mühendisliği - Adlandırılmış Boru Hizmet Tetikleyicileri (Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [WebClient Hizmetini Programlı Olarak Başlatma (Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
