# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>Kontrol Listesi - Yerel Windows Ayrıcalık Yükseltme

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Windows'ta yerel ayrıcalık yükseltme vektörlerini aramak için en iyi araç:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[Sistem Bilgileri](windows-local-privilege-escalation/index.html#system-info)

- [ ] [**Sistem bilgilerini**](windows-local-privilege-escalation/index.html#system-info) edinin
- [ ] **Çekirdek** [**açıklarını betiklerle arayın**](windows-local-privilege-escalation/index.html#version-exploits)
- [ ] Çekirdek **açıklarını** bulmak için **Google'da arama yapın**
- [ ] Çekirdek **açıklarını** bulmak için **searchsploit ile arama yapın**
- [ ] [**Ortam değişkenlerinde**](windows-local-privilege-escalation/index.html#environment) ilginç bilgiler var mı?
- [ ] [**PowerShell geçmişinde**](windows-local-privilege-escalation/index.html#powershell-history) parolalar var mı?
- [ ] [**İnternet ayarlarında**](windows-local-privilege-escalation/index.html#internet-settings) ilginç bilgiler var mı?
- [ ] [**Sürücüler**](windows-local-privilege-escalation/index.html#drives)?
- [ ] [**WSUS açığı**](windows-local-privilege-escalation/index.html#wsus)?
- [ ] [**Üçüncü taraf aracı otomatik güncelleyicileri / IPC kötüye kullanımı**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)?

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[Günlük kaydı/AV keşfi](windows-local-privilege-escalation/index.html#enumeration)

- [ ] [**Denetim** ](windows-local-privilege-escalation/index.html#audit-settings)ve [**WEF** ](windows-local-privilege-escalation/index.html#wef)ayarlarını kontrol edin
- [ ] [**LAPS**](windows-local-privilege-escalation/index.html#laps)'ı kontrol edin
- [ ] [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)etkin mi kontrol edin
- [ ] [**LSA Koruması**](windows-local-privilege-escalation/index.html#lsa-protection)?
- [ ] [**Kimlik Bilgileri Koruması**](windows-local-privilege-escalation/index.html#credentials-guard)[?](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**Önbelleğe Alınmış Kimlik Bilgileri**](windows-local-privilege-escalation/index.html#cached-credentials)?
- [ ] Herhangi bir [**AV**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md) olup olmadığını kontrol edin
- [ ] [**AppLocker İlkesi**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)?
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**Yönetici Koruması / UIAccess sessiz yükseltme**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**Güvenli Masaüstü erişilebilirlik kayıt defteri yayılımı (RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**Kullanıcı Ayrıcalıkları**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Şunları kontrol edin: [**geçerli** kullanıcının **ayrıcalıklarını**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] [Herhangi bir ayrıcalıklı grubun **üyesi**](windows-local-privilege-escalation/index.html#privileged-groups) misiniz?
- [ ] Bu [ayrıcalıkların geçerli belirteçte bulunup bulunmadığını](windows-local-privilege-escalation/access-tokens.md), **Devre dışı** olarak gösterilseler bile kontrol edin: **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. Devre dışı bırakılmış bir ayrıcalık, yalnızca belirteçte zaten bulunuyorsa etkinleştirilebilir.<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] Birim bakımı hakkı olarak [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md) olup olmadığını kontrol edin. Bu, tek başına ham birime okuma erişimi sağlamaz; disk veya birimi açmak için ayrıca erişim izinleri gerekir.<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**Kullanıcı Oturumları**](windows-local-privilege-escalation/index.html#logged-users-sessions)?
- [ ] [**Kullanıcı ana klasörlerini**](windows-local-privilege-escalation/index.html#home-folders) kontrol edin (erişim?)
- [ ] [**Parola İlkesini**](windows-local-privilege-escalation/index.html#password-policy) kontrol edin
- [ ] [**Panoda**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard) ne var?

### <span class="translation-source-anchor" id="network"></span>[Ağ](windows-local-privilege-escalation/index.html#network)

- [ ] **Geçerli** [**ağ** **bilgilerini**](windows-local-privilege-escalation/index.html#network) kontrol edin
- [ ] Dışarıya kapalı **gizli yerel hizmetleri** kontrol edin

### <span class="translation-source-anchor" id="running-processes"></span>[Çalışan İşlemler](windows-local-privilege-escalation/index.html#running-processes)

- [ ] İşlem ikililerinin [**dosya ve klasör izinleri**](windows-local-privilege-escalation/index.html#file-and-folder-permissions)
- [ ] [**Bellekten parola çıkarma**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**Güvenli olmayan GUI uygulamaları**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] `ProcDump.exe` ile **ilginç işlemlerden** kimlik bilgilerini çalabilir misiniz? (firefox, chrome vb.)

### <span class="translation-source-anchor" id="services"></span>[Hizmetler](windows-local-privilege-escalation/index.html#services)

- [ ] [Herhangi bir **hizmeti değiştirebilir** misiniz?](windows-local-privilege-escalation/index.html#permissions)
- [ ] [Herhangi bir **hizmet** tarafından **çalıştırılan** **ikili dosyayı** **değiştirebilir** misiniz?](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [Herhangi bir **hizmetin** **kayıt defterini** **değiştirebilir** misiniz?](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [Herhangi bir **tırnak içine alınmamış hizmet** ikili dosya **yolundan** yararlanabilir misiniz?](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [Hizmet Tetikleyicileri: ayrıcalıklı hizmetleri listeleyin ve tetikleyin](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**Uygulamalar**](windows-local-privilege-escalation/index.html#applications)

- [ ] **Yazma** [**yüklü uygulamalardaki izinler**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**Başlangıç Uygulamaları**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] [**Sürücülerdeki**](windows-local-privilege-escalation/index.html#drivers) **güvenlik açıkları**

### <span class="translation-source-anchor" id="dll-hijacking"></span>[DLL Ele Geçirme](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] PATH içindeki herhangi bir klasöre **yazabilir** misiniz?
- [ ] Var olmayan bir DLL'yi **yüklemeye çalışan** bilinen bir hizmet ikili dosyası var mı?
- [ ] Herhangi bir **ikili dosya klasörüne** **yazabilir** misiniz?

### <span class="translation-source-anchor" id="network-1"></span>[Ağ](windows-local-privilege-escalation/index.html#network)

- [ ] Ağı numaralandırın (paylaşımlar, arabirimler, rotalar, komşular, ...)
- [ ] Yerel ana bilgisayarda (127.0.0.1) dinleme yapan ağ hizmetlerine özellikle dikkat edin

### <span class="translation-source-anchor" id="windows-credentials"></span>[Windows Kimlik Bilgileri](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)kimlik bilgileri
- [ ] Kullanabileceğiniz [**Windows Kasası**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault) kimlik bilgileri var mı?
- [ ] İlginç [**DPAPI kimlik bilgileri**](windows-local-privilege-escalation/index.html#dpapi) var mı?
- [ ] Kaydedilmiş [**Wi-Fi ağlarının**](windows-local-privilege-escalation/index.html#wifi) parolaları?
- [ ] [**Kaydedilmiş RDP bağlantılarında**](windows-local-privilege-escalation/index.html#saved-rdp-connections) ilginç bilgiler var mı?
- [ ] [**Yakın zamanda çalıştırılan komutlarda**](windows-local-privilege-escalation/index.html#recently-run-commands) parolalar var mı?
- [ ] [**Uzak Masaüstü Kimlik Bilgileri Yöneticisi**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager) parolaları?
- [ ] [**AppCmd.exe** mevcut](windows-local-privilege-escalation/index.html#appcmd-exe)? Kimlik bilgileri?
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)? DLL yan yükleme?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[Dosyalar ve Kayıt Defteri (Kimlik Bilgileri)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**Kimlik bilgileri**](windows-local-privilege-escalation/index.html#putty-creds) **ve** [**SSH ana bilgisayar anahtarları**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] Kayıt defterinde [**SSH anahtarları**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)?
- [ ] [**Katılımsız kurulum dosyalarında**](windows-local-privilege-escalation/index.html#unattended-files) parolalar?
- [ ] Herhangi bir [**SAM ve SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups) yedeği?
- [ ] Okunabilir bir ham birim tanıtıcısına bağımsız olarak erişim izni verilmişse, `SAM`, `SYSTEM`, DPAPI materyali ve `MachineKeys` verilerinin olası açığa çıkmasını değerlendirin; bu erişimin yalnızca **SeManageVolumePrivilege** üzerinden sağlandığını varsaymayın.<sup>[[5]](#references)</sup>
- [ ] [**Bulut kimlik bilgileri**](windows-local-privilege-escalation/index.html#cloud-credentials)?
- [ ] [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml) dosyası?
- [ ] [**Önbelleğe alınmış GPP parolası**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)?
- [ ] [**IIS Web yapılandırma dosyasında**](windows-local-privilege-escalation/index.html#iis-web-config) parola?
- [ ] [**Web** **günlüklerinde**](windows-local-privilege-escalation/index.html#logs) ilginç bilgiler?
- [ ] Kullanıcıdan [**kimlik bilgilerini istemek**](windows-local-privilege-escalation/index.html#ask-for-credentials) ister misiniz?
- [ ] İlginç [**Geri Dönüşüm Kutusu'ndaki dosyalar**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin)?
- [ ] Kimlik bilgileri içeren başka [**kayıt defteri**](windows-local-privilege-escalation/index.html#inside-the-registry) girdileri?
- [ ] [**Tarayıcı verilerinde**](windows-local-privilege-escalation/index.html#browsers-history) (veritabanları, geçmiş, yer işaretleri, ...)?
- [ ] Dosyalarda ve kayıt defterinde [**genel parola araması**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry)
- [ ] Parolaları otomatik olarak aramak için [**araçlar**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords)

### <span class="translation-source-anchor" id="leaked-handlers"></span>[Sızdırılmış İşleyiciler](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] Yönetici tarafından çalıştırılan bir işlemin herhangi bir işleyicisine erişiminiz var mı?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[Boru İstemcisi Kimliğine Bürünme](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] Kötüye kullanıp kullanamayacağınızı kontrol edin



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Project Zero - UI Erişimini Kötüye Kullanarak Yönetici Korumasını Atlatma](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec - RegPwn’i Kökten Ele Geçirme](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft - Ayrıcalıklar](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft - Bir Belirteçteki Ayrıcalıkları Değiştirme](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft - CreateFile ile fiziksel diskler ve birimler](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft - Dosya Sisteminde Ayrıcalıkları Yönetme](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
