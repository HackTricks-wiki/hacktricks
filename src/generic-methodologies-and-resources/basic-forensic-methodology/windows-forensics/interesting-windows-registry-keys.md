# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>İlginç Windows Kayıt Defteri Anahtarları

{{#include ../../../banners/hacktricks-training.md}}

Windows Kayıt Defteri kovanları, _ne oldu?_ sorusundan _hangi kullanıcı, ne zaman ve nereden?_ sorusuna geçmenin en hızlı yollarından biridir. Canlı analizde `CurrentControlSet` kullanın; çevrimdışı kovan analizinde ise `ControlSet001` değerini sabit kodlamak yerine önce hangi `ControlSet00x` değerinin etkin olduğunu belirleyin.

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Windows Sürümü ve Sahip Bilgileri

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`: Windows sürümü/derlemesi, yükleme zamanı, kayıtlı sahip, ürün adı ve diğer derleme meta verileri.
- `SYSTEM\Select`: `Current`, `Default` ve `LastKnownGood` değerlerini sistem tarafından kullanılan gerçek `ControlSet00x` değerleriyle eşler.

### <span class="translation-source-anchor" id="computer-name"></span>Bilgisayar Adı

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`: geçerli ana bilgisayar adı.

### <span class="translation-source-anchor" id="time-zone-setting"></span>Saat Dilimi Ayarı

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`: yapılandırılmış saat dilimi ve yaz saati uygulamasıyla ilgili değerler.

### <span class="translation-source-anchor" id="access-time-tracking"></span>Erişim Zamanı Takibi

- `SYSTEM\CurrentControlSet\Control\FileSystem`: `NtfsDisableLastAccessUpdate`, NTFS son erişim zaman damgalarının güncellenip güncellenmediğini belirtir.
- Etkinleştirmek için şunu kullanın: `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>Kapatma Ayrıntıları

- `SYSTEM\CurrentControlSet\Control\Windows`: son kapatma zamanı.
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`: eski sistemlerde kapatma sayaçları da bulunabilir.

### <span class="translation-source-anchor" id="network-configuration"></span>Ağ Yapılandırması

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: arabirim IP adresleri, DHCP kiraları, ağ geçidi ve DNS verileri.<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`: ağ profili adı/SSID'si ve ilk ve son bağlantı zamanları.
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` ve `...\Unmanaged\{GUID}`: ağ geçidinin MAC adresi ve DNS soneki gibi profil ilişkilendirme verileri.
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`: ana bilgisayar tarafından paylaşıma açılan yerel klasörler.

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>Uzaktan Erişim ve Ağ Paylaşımı Geçmişi

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`: giden RDP en son kullanılanlar listesi (`MRU0`..`MRU9`).<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: ana bilgisayar bazında giden RDP geçmişi. Alt anahtarlarda genellikle `UsernameHint` bulunur; anahtarın `LastWrite` zamanı ise inceleme için yararlı bir başlangıç noktasıdır.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: belirli bir kullanıcıyla ilişkili eşlenmiş ağ sürücüleri, UNC paylaşımları ve çıkarılabilir medya bağlama noktaları.

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>Otomatik Başlayan Programlar ve Zamanlanmış Kalıcılık

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` ve `...\Tasks\{GUID}`: zamanlanmış görev meta verileri. Bir görev burada varsa ancak `Tree\<TaskName>` içinde `SD` değeri eksikse, gizli Tarrask tarzı görev kurcalamasından şüphelenin ve bunu `C:\Windows\System32\Tasks\<TaskName>` ile ilişkilendirin.

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>Aramalar, Yazılan Yollar ve MRU'lar

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: Dosya Gezgini arama terimleri.<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: Gezgine elle yazılan yollar.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: son 26 `Win + R` komutu. `MRUList` bunların sırasını korur.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: yakın zamanda açılan belgeler ve klasörler.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: Office son kullanılan dosyaları.

### <span class="translation-source-anchor" id="user-activity-tracking"></span>Kullanıcı Etkinliği İzleme

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: GUI üzerinden yürütme geçmişi. Değer adları ROT13 ile kodlanır ve ikili veriler çalıştırma sayaçlarıyla son çalıştırılma zamanını içerir.<sup>[[1]](#references)</sup>
- `UserAssist`'i tek başına kesin kanıt olarak değil, güçlü bir destekleyici kanıt olarak değerlendirin: esas olarak Gezgin üzerinden başlatılan uygulamaları veya `.lnk` dosyalarını izler; komut satırı ya da hizmet yürütmelerini gözden kaçırabilir. Windows 10 ve sonraki sürümlerde bazı girdiler, işlemin gerçekten çalıştığı anlamına gelmeyebilir.
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` ve `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: SID ilişkilendirmesi ve son yürütülme zamanını içeren modern Windows 10/11 yürütme izleri. Bunlar özellikle yerel olarak yürütülen ikili dosyaları tespit etmekte kullanışlıdır; ancak eski girdiler hızla silinebilir ve ağ paylaşımlarından/çıkarılabilir medyadan yapılan yürütmeler daha az güvenilirdir.
- Prefetch, Amcache, ShimCache ve SRUM gibi daha geniş yürütme artefaktları için ana [Windows adli bilişim genel bakışına](./#programs-executed) bakın.

### <span class="translation-source-anchor" id="shellbags"></span>Shellbag'ler

- Shellbag'ler hem `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` içinde hem de `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` içinde saklanır.<sup>[[1]](#references)</sup>
- `NTUSER.DAT` girdileri UNC/ağ gezinmeleri için özellikle kullanışlıdır; Windows Vista ve sonraki sürümlerde yerel/çıkarılabilir klasörlere ait shellbag'ler genellikle `UsrClass.dat` içinde saklanır.
- Klasör silinmiş olsa bile klasörün varlığını, klasörlerde gezinildiğini ve klasör görünümü tercihlerini gösterebilirler. Arşiv dosyalarına Gezgin benzeri erişim de shellbag izleri bırakabilir.<sup>[[1]](#references)</sup>
- Her shellbag, klasöre başarıyla erişildiğini kanıtlamaz; bu nedenle LNK'ler, Jump List'ler, zaman damgaları veya birim eşlemeleriyle doğrulayın.
- Bunları ayrıştırmak için **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** veya **SBECmd** kullanın.

### <span class="translation-source-anchor" id="usb-information"></span>USB Bilgileri

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: USB yığın depolama aygıtlarının birincil envanteri (üretici, ürün, revizyon, seri/aygıt örneği).
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: depolama aygıtı olmayanlar da dahil, daha geniş USB aygıt envanteri.
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: Son Windows 10/11 derlemelerinde burası, yükleme, ilk yükleme, son bağlanma ve son çıkarılma gibi aygıt başına yaşam döngüsü zaman damgaları için önemli bir konumdur.<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: kö birimlerini ve cihaz tanımlayıcılarını sürücü harfleri / birim GUID'leriyle eşler. Belirli bir sürücü harfi için yalnızca son eşleme kalabilir.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: birim seri numaraları ve önceki medya meta verileri için yararlı bir pivot noktasıdır.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: kullanıcıya özgü sürücü harfi ve ağ paylaşımı etkileşim geçmişi.<sup>[[2]](#references)</sup>
- MTP/PTP üzerinden bağlanan modern telefonlar ve tabletler **görünmeyebilir** `USBSTOR` altında. Ayrıca `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` ve `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices` konumlarını da kontrol edin.<sup>[[2]](#references)</sup>
- Bir cihazı kullanıcıyla ilişkilendirmek için cihaz veya birim tanımlayıcılarından shellbag'ler, LNK'ler, Jump List'ler, `RecentDocs` ve `MountPoints2` gibi kullanıcı başına oluşturulan yapıtları inceleyin.<sup>[[2]](#references)</sup>

Sağlayıcıya özgü günlük kayıtlarıyla korelasyon için bkz. [USB cihazı izleme olayları](windows-event-logs.md#eventids-for-usb-device-tracking).



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Windows Kayıt Defteri Adli Bilişim Hızlı Başvuru Kılavuzu 2026 - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Windows 10 ve 11'de USB Cihazı Adli Bilişimi - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
