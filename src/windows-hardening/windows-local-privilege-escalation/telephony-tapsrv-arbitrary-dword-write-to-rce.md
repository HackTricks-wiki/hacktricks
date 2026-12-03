# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Telephony tapsrv ile RCE'ye Yol Açan Keyfi DWORD Yazma (TAPI Sunucu Modu)

{{#include ../../banners/hacktricks-training.md}}

Windows Telephony hizmeti (TapiSrv, `tapisrv.dll`) **TAPI sunucusu** olarak yapılandırıldığında, kimliği doğrulanmış SMB istemcilerine **`tapsrv` MSRPC arayüzünü `\pipe\tapsrv` adlı kanal üzerinden sunar** . Asenkron olay iletimindeki CVE-2026-20931, saldırganın sözde bir mailslot tanıtıcısını **`NETWORK SERVICE` tarafından yazılabilir, önceden var olan bir dosyaya kontrollü 4 baytlık yazmaya** dönüştürmesine olanak tanır. Yayımlanan saldırı zinciri, Telephony yönetici listesinin üzerine yazar; ardından yalnızca yöneticilere açık bir DLL yükleme noktasına ulaşır ve `NETWORK SERVICE` olarak kod yürütür.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>Saldırı Yüzeyi

- **Uzaktan erişim yalnızca etkinleştirildiğinde mümkündür**: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` paylaşmaya izin vermeli (veya `TapiMgmt.msc` / `tcmsetup /c <server>` üzerinden yapılandırılmış olmalı). Varsayılan olarak `tapsrv` yalnızca yerel erişime açıktır.
- Arayüz: **SMB adlı kanal** üzerinden MS-TRP (`tapsrv`); bu nedenle saldırganın geçerli SMB kimlik bilgilerine ihtiyacı vardır.
- Hizmet hesabı: `NETWORK SERVICE` (elle başlatılır, isteğe bağlı).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>İlkel: Mailslot Yolu Karışıklığı → Keyfi DWORD Yazma
- `ClientAttach(pszDomainUser, pszMachine, ...)`, asenkron olay iletimini başlatır. Çekme modunda hizmet şunu yapar:
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  `pszDomainUser` değerinin bir mailslot yolu (`\\*\MAILSLOT\...`) olduğunu doğrulamadan. `NETWORK SERVICE` tarafından yazılabilir herhangi bir **mevcut dosya sistemi yolu** kabul edilir.
- Her asenkron olay yazma işlemi, açılan tanıtıcıya tek bir **`DWORD` = `InitContext`** yazar (`Initialize` isteğinde sonradan saldırgan tarafından denetlenir); böylece **istenen değeri istenen yere yazma (4 bayt)** olanağı sağlar.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>Belirleyici Yazmaları Zorlama
1. **Hedef dosyayı açın**: `ClientAttach` çağrısını `pszDomainUser = <existing writable path>` ile yapın (ör. `C:\Windows\TAPI\tsec.ini`).
2. Yazılacak her `DWORD` için `ClientRequest` çağrısına karşı şu RPC sırasını yürütün:
   - `Initialize` (`Req_Func 47`): `InitContext = <4-byte value>` değerini ayarlayın ve `pszModuleName = DIALER.EXE` olarak belirleyin (veya kullanıcı başına öncelik listesindeki başka bir üst sıradaki girdiyi kullanın).
   - `LRegisterRequestRecipient` (`Req_Func 61`): `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1` (hat uygulamasını kaydeder ve en yüksek öncelikli alıcıyı yeniden hesaplar).
   - `TRequestMakeCall` (`Req_Func 121`): `NotifyHighestPriorityRequestRecipient` işlevini zorlayarak asenkron olayı oluşturur.
   - `GetAsyncEvents` (`Req_Func 0`): yazma işlemini kuyruktan çıkarır/tamamlar.
   - `bEnable = 0` ile `LRegisterRequestRecipient` işlevini yeniden çağırın (kaydı siler).
   - Hat uygulamasını kapatmak için `Shutdown` (`Req_Func 86`) çağrısını yapın.
- Öncelik denetimi: “en yüksek öncelikli” alıcı, `pszModuleName` değerinin `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` ile karşılaştırılmasıyla seçilir (istemci kimliğine bürünülerek okunur). Gerekirse `LSetAppPriority` (`Req_Func 69`) aracılığıyla modül adınızı ekleyin.
- **Dosya önceden mevcut olmalıdır** ; çünkü `OPEN_EXISTING` kullanılır. `NETWORK SERVICE` tarafından yazılabilen yaygın adaylar: `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>DWORD Yazmadan TapiSrv İçinde RCE'ye
1. **Kendinize Telephony “yönetici” yetkisi verin**: `C:\Windows\TAPI\tsec.ini` dosyasını hedefleyin ve yukarıdaki 4 baytlık yazma işlemlerini kullanarak `[TapiAdministrators]\r\n<DOMAIN\\user>=1` ekleyin. Hizmetin INI dosyasını yeniden okuması ve hesabınız için `ptClient->dwFlags |= 9` ayarlaması amacıyla **yeni** bir oturum başlatın (`ClientAttach`).
2. **Yalnızca yöneticilerin DLL yüklemesi**: `GetUIDllName` ile `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID` gönderin ve `dwProviderFilenameOffset` aracılığıyla bir yol belirtin. Yöneticiler için hizmet `LoadLibrary(path)` işlemini gerçekleştirir ve ardından `TSPI_providerUIIdentify` dışa aktarılan işlevini çağırır:
   - Gerçek bir Windows SMB paylaşımına giden UNC yollarıyla çalışır; bazı saldırgan SMB sunucuları `ERROR_SMB_GUEST_LOGON_BLOCKED` hatası verir.
   - Alternatif: aynı 4 baytlık yazma ilkelini kullanarak yerel bir DLL'yi yavaşça bırakın, ardından yükleyin.
3. **Yük**: dışa aktarılan işlev `NETWORK SERVICE` altında çalışır. Minimal bir DLL, `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` işlemini yürütebilir ve hizmetin DLL'yi kaldırmasını sağlayarak yürütmenin gerçekleştiğini doğrulamak için sıfırdan farklı bir değer (ör. `0x1337`) döndürebilir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>Güçlendirme / Tespit Notları
- CVE-2026-20931 için Microsoft güvenlik güncellemesini yükleyin. Ayrıca, gerekli değilse TAPI sunucu modunu devre dışı bırakın ve `\pipe\tapsrv` öğesine uzaktan erişimi engelleyin.
- İstemci tarafından sağlanan yolları açmadan önce Mailslot ad alanı doğrulamasını (`\\*\MAILSLOT\`) zorunlu kılın.
- `C:\Windows\TAPI\tsec.ini` ACL'lerini sıkılaştırın ve değişiklikleri izleyin; varsayılan olmayan yolları yükleyen `GetUIDllName` çağrıları için uyarı verin.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Hatta kim var? Windows Telephony Service'te RCE istismar etme (CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Microsoft Güvenlik Yanıt Merkezi — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
