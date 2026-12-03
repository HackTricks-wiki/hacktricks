# <span class="translation-source-anchor" id="skeleton-key"></span>İskelet Anahtar

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="skeleton-key-attack"></span>İskelet Anahtar Saldırısı

**İskelet Anahtar saldırısı** , saldırganların her etki alanı denetleyicisinin LSASS işlemine **bir ana parola enjekte ederek** **Active Directory kimlik doğrulamasını atlatmasını** sağlayan bir tekniktir. Enjeksiyondan sonra ana parola (varsayılan **`mimikatz`**), **herhangi bir etki alanı kullanıcısı** olarak kimlik doğrulamak için kullanılabilir; kullanıcıların gerçek parolaları da çalışmaya devam eder.<sup>[[1]](#references)[[2]](#references)</sup>

Önemli bilgiler:

- Her DC'de **Etki Alanı Yöneticisi/SYSTEM + SeDebugPrivilege** gerektirir ve **her yeniden başlatmanın ardından yeniden uygulanmalıdır**.<sup>[[2]](#references)</sup>
- Klasik Mimikatz uygulaması, **NTLM** ve **Kerberos RC4 (etype 0x17)** doğrulama yollarına yama uygular; yalnızca AES kullanan kimlik doğrulama, **RC4 kancası üzerinden bu iskelet parolasını kabul etmez**.<sup>[[2]](#references)</sup>
- Üçüncü taraf LSA kimlik doğrulama paketleri veya ek akıllı kart / MFA sağlayıcılarıyla çakışabilir.<sup>[[2]](#references)</sup>
- Mimikatz modülü, uyumluluk sorunları durumunda Kerberos/AES kancalarına dokunmamak için isteğe bağlı `/letaes` anahtarını kabul eder.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="execution"></span>Yürütme

Klasik, PPL koruması olmayan LSASS:

```text
mimikatz # privilege::debug
mimikatz # misc::skeleton
```

**LSASS korumalı hafif işlem (PPL) olarak çalışıyorsa**, kullanıcı modu hata ayıklama erişimi engellenir. Aşağıdaki geçmiş Mimikatz yordamı, çekirdek sürücüsünü yükler ve LSASS'e yama uygulamadan önce korumayı kaldırır. Credential Guard ayrı bir yalıtım denetimidir ve PPL ile eş anlamlı olarak kullanılmamalıdır.<sup>[[3]](#references)[[4]](#references)</sup>

```text
mimikatz # privilege::debug
mimikatz # !+
mimikatz # !processprotect /process:lsass.exe /remove   # drop PPL
mimikatz # misc::skeleton                               # inject master password 'mimikatz'
```

Enjeksiyondan sonra herhangi bir etki alanı hesabıyla kimlik doğrulayın, ancak parola olarak `mimikatz` (veya operatörün belirlediği değeri) kullanın. Birden çok DC bulunan ortamlarda işlemi **tüm DC'lerde** yinelemeyi unutmayın.

## <span class="translation-source-anchor" id="mitigations"></span>Azaltıcı önlemler

- **Günlük izleme**
  - İmzasız sürücüler (ör. `mimidrv.sys`) için Sistem **Olay Kimliği 7045** (hizmet/sürücü yüklemesi).
  - **Sysmon**: `mimidrv.sys` için Olay Kimliği 7 (sürücü yüklemesi); sistem dışı işlemlerden `lsass.exe`'ye şüpheli erişim için Olay Kimliği 10.
  - Hassas ayrıcalık kullanımı veya LSA kimlik doğrulama paketi kaydı anomalileri için Güvenlik **Olay Kimliği 4673/4611** ; DC'lerden RC4 (etype 0x17) kullanan beklenmedik 4624 oturum açma olaylarıyla ilişkilendirin.
- **LSASS'i güçlendirme**
  - Desteklendiği yerlerde **RunAsPPL** ve **Credential Guard** özelliklerini etkin tutun. Farklı korumalar sağlarlar ve birlikte, LSASS gizli bilgilerini değiştirme veya çıkarma girişimlerinin maliyetini ve bu girişimlere ilişkin telemetriyi artırırlar.<sup>[[4]](#references)</sup>
  - Mümkün olduğunda eski **RC4** 'ü devre dışı bırakın; yalnızca AES ile sınırlı Kerberos biletleri, iskelet anahtarının kullandığı RC4 kanca yolunu engeller.<sup>[[2]](#references)</sup>
- Hızlı PowerShell avları:
  - İmzasız çekirdek sürücüsü yüklemelerini tespit edin: `Get-WinEvent -FilterHashtable @{Logname='System';ID=7045} | ?{$_.message -like "*Kernel Mode Driver*"}`
  - Mimikatz sürücüsünü araştırın: `Get-WinEvent -FilterHashtable @{Logname='System';ID=7045} | ?{$_.message -like "*Kernel Mode Driver*" -and $_.message -like "*mimidrv*"}`
  - Yeniden başlatmanın ardından PPL'nin zorunlu kılındığını doğrulayın: `Get-WinEvent -FilterHashtable @{Logname='System';ID=12} | ?{$_.message -like "*protected process*"}`

Kimlik bilgilerini daha iyi korumaya yönelik ek yönergeler için [Windows kimlik bilgisi korumaları](../stealing-credentials/credentials-protections.md) sayfasını inceleyin.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Netwrix – Active Directory'de Skeleton Key saldırısı (2022)](https://blog.netwrix.com/2022/11/29/skeleton-key-attack-active-directory/)
- [2] [TheHacker.recipes – Skeleton Key (2026)](https://www.thehacker.recipes/ad/persistence/skeleton-key/)
- [3] [TheHacker.Tools – Mimikatz misc::skeleton modülü](https://tools.thehacker.recipes/mimikatz/modules/misc/skeleton)
- [4] [Microsoft Learn — Ek LSA korumasını yapılandırma](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)

{{#include ../../banners/hacktricks-training.md}}
