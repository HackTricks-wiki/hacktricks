# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Windows Kimlik Bilgisi Koruması

{{#include ../../banners/hacktricks-training.md}}

## WDigest

Windows XP ile sunulan [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>) protokolü, HTTP Protokolü üzerinden kimlik doğrulama için tasarlanmıştır ve Windows XP'den Windows 8.0'a kadar ve Windows Server 2003'ten Windows Server 2012'ye kadar **varsayılan olarak etkindir**. Bu varsayılan ayar, LSASS (Yerel Güvenlik Yetkilisi Alt Sistemi Hizmeti) içinde **parolaların düz metin olarak depolanmasına** yol açar. Bir saldırgan, aşağıdaki komutu çalıştırarak Mimikatz ile **bu kimlik bilgilerini çıkarabilir** :<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

Bu özelliği **kapatmak veya açmak** için, _**UseLogonCredential**_ ve _**Negotiate**_ kayıt defteri anahtarları _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ "1" olarak ayarlanmalıdır. Bu anahtarlar **yoksa veya "0" olarak ayarlanmışsa**, WDigest **devre dışıdır**:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>LSA Koruması (PP ve PPL korumalı işlemler)

**Korumalı İşlem (PP)** ve **Hafif Korumalı İşlem (PPL)** , **LSASS** gibi hassas işlemlere yetkisiz erişimi önlemek için tasarlanmış **Windows çekirdek düzeyinde korumalardır** . **Windows Vista** ile sunulan **PP modeli** , başlangıçta **DRM** uygulamaları için oluşturulmuştu ve yalnızca **özel bir medya sertifikasıyla** imzalanmış ikili dosyaların korunmasına izin veriyordu. **PP** olarak işaretlenmiş bir işleme yalnızca **aynı zamanda PP olan** ve **eşit veya daha yüksek bir koruma düzeyine** sahip diğer işlemler erişebilir; buna rağmen, özellikle izin verilmediği sürece **yalnızca sınırlı erişim haklarıyla** erişebilirler.

**PPL**, **Windows 8.1** ile sunulmuş olup PP'nin daha esnek bir sürümüdür. **İmza düzeyleri** kavramını **dijital imzanın EKU (Gelişmiş Anahtar Kullanımı)** alanına göre tanımlayarak, daha **geniş kullanım alanlarına** (ör. LSASS, Defender) olanak tanır. Koruma düzeyi, `PS_PROTECTION` yapısı olan `EPROCESS.Protection` alanında saklanır ve şu öğeleri içerir:
- **Tür** (`Protected` veya `ProtectedLight`)
- **İmzalayan** (ör. `WinTcb`, `Lsa`, `Antimalware` vb.)

Bu yapı tek bir bayta sığdırılır ve **kimin kime erişebileceğini** belirler:
- **Daha yüksek imzalayan değerleri, daha düşük değerlere erişebilir**
- **PPL'ler PP'lere erişemez**
- **Korumasız işlemler hiçbir PPL'ye/PP'ye erişemez**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>Saldırı perspektifinden bilmeniz gerekenler

- **LSASS bir PPL olarak çalıştığında**, normal bir yönetici bağlamından `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` kullanarak LSASS'ı açma girişimleri, `SeDebugPrivilege` etkin olsa bile **`0x5 (Access Denied)` hatasıyla başarısız olur**.
- LSASS koruma düzeyini **kontrol edebilirsiniz** ; bunu Process Hacker gibi araçlarla veya programatik olarak `EPROCESS.Protection` değerini okuyarak yapabilirsiniz.
- LSASS genellikle `PsProtectedSignerLsa-Light` (`0x41`) düzeyinde olur; bu değere **yalnızca daha üst düzey bir imzalayıcıyla imzalanmış işlemler**, örneğin `WinTcb` (`0x61` veya `0x62`) erişebilir.
- PPL, **yalnızca kullanıcı alanında geçerli bir kısıtlamadır**; **çekirdek düzeyindeki kod bu kısıtlamayı tamamen aşabilir**.
- LSASS'in PPL olması, **çekirdek kabuk kodu çalıştırabiliyorsanız kimlik bilgilerini dökmenizi engellemez** veya **uygun erişime sahip yüksek ayrıcalıklı bir süreçten yararlanabiliyorsanız**.
- **PPL'yi ayarlamak veya kaldırmak** için yeniden başlatma ya da **Secure Boot/UEFI ayarları** gerekir; bu ayarlar, kayıt defteri değişiklikleri geri alınsa bile PPL ayarını kalıcı kılabilir.
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>Başlangıçta PPL süreci oluşturma (belgelenmiş API)

Windows, genişletilmiş başlangıç öznitelik listesi aracılığıyla oluşturma sırasında bir alt süreç için Protected Process Light düzeyi talep etmenin belgelenmiş bir yolunu sunar. Bu, imzalama gereksinimlerini aşmaz — hedef görüntünün talep edilen imzalayıcı sınıfı için imzalanmış olması gerekir.

C/C++ dilinde en temel akış:

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

Notlar ve kısıtlamalar:
- `STARTUPINFOEX` ile `InitializeProcThreadAttributeList` ve `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)` kullanın; ardından `EXTENDED_STARTUPINFO_PRESENT` öğesini `CreateProcess*` işlevine iletin.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- Koruma `DWORD` değeri `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` veya `PROTECTION_LEVEL_LSA_LIGHT` gibi sabitlere ayarlanabilir.
- Alt süreç, yalnızca görüntüsü ilgili imzalayıcı sınıfı için imzalanmışsa PPL olarak başlatılır; aksi takdirde süreç oluşturma işlemi genellikle `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)` hatasıyla başarısız olur.
- Bu bir aşma yöntemi değildir — uygun şekilde imzalanmış görüntüler için tasarlanmış, desteklenen bir API'dir. Araçları güçlendirmek veya PPL korumalı yapılandırmaları doğrulamak için kullanışlıdır.

En temel yükleyiciyi kullanan örnek CLI:<sup>[[1]](#references)</sup>
- Antimalware imzalayıcısı: `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- LSA-light imzalayıcısı: `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**PPL korumalarını aşma seçenekleri:**

PPL'ye rağmen LSASS dökümü almak istiyorsanız, başlıca 3 seçeneğiniz var:
1. **İmzalı bir çekirdek sürücüsü (ör. Mimikatz + mimidrv.sys)** kullanarak **LSASS'in koruma bayrağını kaldırın**:

![Mimikatz mimidrv sürücüsünün kimlik bilgisi korumasıyla etkileşimini gösteren çıktı](../../images/mimidrv.png)

2. Özel çekirdek kodu çalıştırıp korumayı devre dışı bırakmak için **Kendi Güvenlik Açığı Bulunan Sürücünüzü Getirin (BYOVD)** . **PPLKiller**, **gdrv-loader** veya **kdmapper** gibi araçlar bunu mümkün kılar.
3. Başka bir süreçten (ör. bir AV sürecinden) **açık olan mevcut bir LSASS tanıtıcısını çalın** ve ardından bunu **sürecinize çoğaltın** . `pypykatz live lsa --method handledup` tekniğinin temeli budur.
4. Adres alanına veya başka bir ayrıcalıklı sürecin içine keyfi kod yüklemenize izin veren **ayrıcalıklı bir süreci kötüye kullanarak** PPL kısıtlamalarını etkili biçimde aşabilirsiniz. Bunun bir örneğini [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) veya [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump) bölümünde görebilirsiniz.

**LSA korumasının (PPL/PP) mevcut durumunu kontrol edin (LSASS)**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

**`mimikatz privilege::debug sekurlsa::logonpasswords`** çalıştırıldığında, bu koruma nedeniyle muhtemelen `0x00000005` hata koduyla başarısız olur.

- Bu kontrol hakkında daha fazla bilgi için [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## <span class="translation-source-anchor" id="credential-guard"></span>Kimlik Bilgisi Koruması

**Credential Guard**, yalnızca **Windows 10'un Enterprise ve Education sürümlerinde** bulunan bir özelliktir ve **Sanal Güvenli Mod (VSM)** ile **Sanallaştırma Tabanlı Güvenlik (VBS)** kullanarak makine kimlik bilgilerinin güvenliğini artırır. CPU sanallaştırma uzantılarından yararlanarak temel işlemleri korumalı bir bellek alanında, ana işletim sisteminin erişemeyeceği şekilde yalıtır. Bu yalıtım, çekirdeğin bile VSM'deki belleğe erişememesini sağlar ve kimlik bilgilerini **pass-the-hash** gibi saldırılara karşı etkili biçimde korur. **Yerel Güvenlik Yetkilisi (LSA)** bu güvenli ortamda bir güven ilişkisi bileşeni olarak çalışırken, ana işletim sistemindeki **LSASS** işlemi yalnızca VSM'nin LSA'sıyla iletişim kurar.

Varsayılan olarak **Credential Guard** etkin değildir ve kuruluş içinde elle etkinleştirilmesi gerekir. Kimlik bilgilerini ayıklama becerisi kısıtlanan **Mimikatz** gibi araçlara karşı güvenliği artırmak açısından kritik öneme sahiptir. Ancak oturum açma girişimleri sırasında kimlik bilgilerini açık metin olarak yakalamak için özel **Güvenlik Desteği Sağlayıcıları (SSP)** eklenerek güvenlik açıklarından yine de yararlanılabilir.

**Credential Guard**'ın etkin olup olmadığını doğrulamak için, kayıt defterindeki _altında_ _**LsaCfgFlags**_ anahtarı _**HKLM\System\CurrentControlSet\Control\LSA**_ incelenebilir. "**1**" değeri, **UEFI kilidi** ile etkin olduğunu; "**2**" kilit olmadan etkin olduğunu; "**0**" ise etkin olmadığını gösterir. Bu kayıt defteri denetimi güçlü bir gösterge olsa da Credential Guard'ı etkinleştirmek için atılması gereken tek adım değildir. Bu özelliğin etkinleştirilmesine yönelik ayrıntılı yönergeler ve bir PowerShell betiği çevrimiçi olarak mevcuttur.

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Windows 10'da **Credential Guard** 'ı etkinleştirme ve **Windows 11 Enterprise ve Education (sürüm 22H2)** uyumlu sistemlerde otomatik olarak etkinleştirilmesi hakkında kapsamlı bilgi ve yönergeler için [Microsoft'un belgelerini](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage) inceleyin.<sup>[[9]](#references)</sup>

Kimlik bilgilerini yakalamak için özel SSP'lerin uygulanmasıyla ilgili ayrıntılara [bu kılavuzda](../active-directory-methodology/custom-ssp.md) yer verilmiştir.

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>RDP Kısıtlı Yönetici Modu

**Windows 8.1 ve Windows Server 2012 R2** , _**RDP için Kısıtlı Yönetici modu**_ da dahil olmak üzere birçok yeni güvenlik özelliği sundu. Bu mod, [**pass the hash**](https://blog.ahasayen.com/pass-the-hash/) saldırılarıyla ilişkili riskleri azaltarak güvenliği artırmak için tasarlanmıştır.

Geleneksel olarak, RDP üzerinden uzak bir bilgisayara bağlanırken kimlik bilgileriniz hedef makinede saklanır. Bu durum, özellikle yükseltilmiş ayrıcalıklara sahip hesaplar kullanıldığında önemli bir güvenlik riski oluşturur. Ancak _**Kısıtlı Yönetici modu**_ ile bu risk önemli ölçüde azaltılır.

**mstsc.exe /RestrictedAdmin** komutunu kullanarak RDP bağlantısı başlatıldığında, uzak bilgisayarda kimlik bilgileriniz saklanmadan kimlik doğrulaması yapılır. Bu yaklaşım, kötü amaçlı yazılım bulaşması veya kötü niyetli bir kullanıcının uzak sunucuya erişim sağlaması durumunda, kimlik bilgileriniz sunucuda depolanmadığından ele geçirilmelerini önler.

**Kısıtlı Yönetici modunda**, RDP oturumundan ağ kaynaklarına erişme girişimlerinde kişisel kimlik bilgileriniz kullanılmaz; bunun yerine **makinenin kimliği** kullanılır.

Bu özellik, uzak masaüstü bağlantılarının güvenliğini sağlamada ve güvenlik ihlali durumunda hassas bilgilerin açığa çıkmasını önlemede önemli bir ilerleme sağlar.

![Kimlik bilgisi çıkarma bağlamında Windows RAM belleği şeması](../../images/RAM.png)

Daha ayrıntılı bilgi için [bu kaynağı](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/) ziyaret edin.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>Önbelleğe Alınmış Kimlik Bilgileri

Windows, **etki alanı kimlik bilgilerini** **Yerel Güvenlik Yetkilisi (LSA)** aracılığıyla güvence altına alır; **Kerberos** ve **NTLM** gibi güvenlik protokolleriyle oturum açma işlemlerini destekler. Windows'un önemli bir özelliği, kullanıcıların **etki alanı denetleyicisi çevrimdışı olsa** bile bilgisayarlarına erişebilmelerini sağlamak için **son on etki alanı oturum açma bilgisini** önbelleğe alabilmesidir. Bu, şirket ağından sık sık uzakta olan dizüstü bilgisayar kullanıcıları için büyük kolaylık sağlar.

Önbelleğe alınan oturum açma sayısı, belirli bir **kayıt defteri anahtarı veya grup ilkesi** aracılığıyla ayarlanabilir. Bu ayarı görüntülemek veya değiştirmek için aşağıdaki komut kullanılır:

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

Bu önbelleğe alınan kimlik bilgilerine erişim sıkı bir şekilde denetlenir; bunları görüntülemek için gerekli izinlere yalnızca **SYSTEM** hesabı sahiptir. Bu bilgilere erişmesi gereken yöneticiler, işlemi SYSTEM kullanıcısı ayrıcalıklarıyla gerçekleştirmelidir. Kimlik bilgileri şu konumda depolanır: `HKEY_LOCAL_MACHINE\SECURITY\Cache`

Bu önbelleğe alınan kimlik bilgilerini **Mimikatz** ile `lsadump::cache` komutu kullanılarak çıkarabilirsiniz.

Daha fazla ayrıntı için orijinal [kaynak](http://juggernaut.wikidot.com/cached-credentials) kapsamlı bilgi sunar.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>Korumalı Kullanıcılar

**Korumalı Kullanıcılar grubuna** üye olmak, kimlik bilgilerinin çalınmasına ve kötüye kullanılmasına karşı daha yüksek düzeyde koruma sağlayan çeşitli güvenlik iyileştirmeleri sunar:

- **Kimlik Bilgisi Yetkilendirmesi (CredSSP)**: **Varsayılan kimlik bilgilerinin yetkilendirilmesine izin ver** Grup İlkesi ayarı etkin olsa bile, Korumalı Kullanıcıların düz metin kimlik bilgileri önbelleğe alınmaz.
- **Windows Digest**: **Windows 8.1 ve Windows Server 2012 R2** sürümlerinden itibaren, Windows Digest'in durumundan bağımsız olarak sistem Korumalı Kullanıcıların düz metin kimlik bilgilerini önbelleğe almaz.
- **NTLM**: Sistem, Korumalı Kullanıcıların düz metin kimlik bilgilerini veya tek yönlü NT işlevlerini (NTOWF) önbelleğe almaz.
- **Kerberos**: Korumalı Kullanıcılar için Kerberos kimlik doğrulaması **DES** veya **RC4 anahtarları** oluşturmaz; ayrıca ilk Bilet Verme Bileti (TGT) ediniminin ötesinde düz metin kimlik bilgilerini ya da uzun süreli anahtarları önbelleğe almaz.
- **Çevrimdışı Oturum Açma**: Korumalı Kullanıcılar için oturum açma veya kilit açma sırasında önbelleğe alınan bir doğrulayıcı oluşturulmaz; bu nedenle bu hesaplarda çevrimdışı oturum açma desteklenmez.

**Korumalı Kullanıcılar grubunun** üyesi olan bir kullanıcı cihazda oturum açtığı anda bu korumalar etkinleşir. Böylece kimlik bilgilerinin ele geçirilmesine yönelik çeşitli yöntemlere karşı temel güvenlik önlemlerinin alınması sağlanır.

Daha ayrıntılı bilgi için resmi [belgelere](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group) başvurun.<sup>[[10]](#references)</sup>

**Tablo kaynağı:** [**belgeler**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003 üretim sürümü | Windows Server 2003 SP1 ve üzeri | `Windows Server 2012`<br>`Windows Server 2008 R2`<br>`Windows Server 2008` | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| Hesap Operatörleri       | Hesap Operatörleri        | Hesap Operatörleri                                                             | Hesap Operatörleri            |
| Yönetici           | Yönetici            | Yönetici                                                                 | Yönetici                |
| Yöneticiler          | Yöneticiler           | Yöneticiler                                                                | Yöneticiler               |
| Yedekleme İşleçleri        | Yedekleme İşleçleri         | Yedekleme İşleçleri                                                              | Yedekleme İşleçleri             |
| Sertifika Yayımcıları         |                          |                                                                               |                              |
| Etki Alanı Yöneticileri           | Etki Alanı Yöneticileri            | Etki Alanı Yöneticileri                                                                 | Etki Alanı Yöneticileri                |
| Etki Alanı Denetleyicileri      | Etki Alanı Denetleyicileri       | Etki Alanı Denetleyicileri                                                            | Etki Alanı Denetleyicileri           |
| Kurumsal Yöneticiler       | Kurumsal Yöneticiler        | Kurumsal Yöneticiler                                                             | Kurumsal Yöneticiler            |
|                         |                          |                                                                               | Kurumsal Anahtar Yöneticileri        |
|                         |                          |                                                                               | Anahtar Yöneticileri                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| Yazdırma İşletmenleri         | Yazdırma İşletmenleri          | Yazdırma İşletmenleri                                                               | Yazdırma İşletmenleri              |
|                         |                          | Salt Okunur Etki Alanı Denetleyicileri                                                  | Salt Okunur Etki Alanı Denetleyicileri |
| Çoğaltıcı              | Çoğaltıcı               | Çoğaltıcı                                                                    | Çoğaltıcı                   |
| Şema Yöneticileri           | Şema Yöneticileri            | Şema Yöneticileri                                                                 | Şema Yöneticileri                |
| Sunucu İşletmenleri        | Sunucu İşletmenleri         | Sunucu İşletmenleri                                                              | Sunucu İşletmenleri             |

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [CreateProcessAsPPL – minimum PPL süreç başlatıcısı](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [STARTUPINFOEX yapısı (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – arka plan ve iç işleyiş](https://itm4n.github.io/lsass-runasppl/)
- [6] [RDP için Kısıtlı Yönetici Modu](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [Önbelleğe Alınmış Kimlik Bilgileri - Juggernaut AppSec Wiki](http://juggernaut.wikidot.com/cached-credentials)
- [8] [WDigest Kimlik Doğrulaması (Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Windows Defender Credential Guard'ı Yönetme (Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [Korumalı Kullanıcılar Güvenlik Grubu (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [Ek C: Active Directory'deki Korumalı Hesaplar ve Gruplar (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
