# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>Güvenli Masaüstü Erişilebilirlik Kayıt Defteri Yayılımı LPE (RegPwn)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Genel Bakış

Bu sayfa **düzeltme öncesi davranışı** açıklar: MDSec, RegPwn'in **Mart 2026 Salı Yaması güncellemelerinde** düzeltildiğini bildirdi.<sup>[[1]](#references)</sup>

Windows Erişilebilirlik özellikleri kullanıcı yapılandırmasını HKCU altında kalıcı olarak saklar ve bunu oturum başına HKLM konumlarına yayar. Bir **Güvenli Masaüstü** geçişi sırasında (kilit ekranı veya UAC istemi), **SYSTEM** bileşenleri bu değerleri yeniden kopyalar. **Oturum başına HKLM anahtarı kullanıcı tarafından yazılabilir durumdaysa**, **kayıt defteri sembolik bağlantıları** kullanılarak başka bir hedefe yönlendirilebilen ayrıcalıklı bir yazma noktası hâline gelir ve **keyfî bir SYSTEM kayıt defteri yazma** işlemi sağlar.<sup>[[1]](#references)</sup>

RegPwn tekniği, `osk.exe` tarafından kullanılan bir dosyadaki **fırsatçı kilit (oplock)** aracılığıyla küçük bir yarış penceresini kararlı hâle getirerek bu yayılım zincirini istismar eder.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>Kayıt Defteri Yayılım Zinciri (Erişilebilirlik -> Güvenli Masaüstü)

Örnek özellik: **Ekran Klavyesi** (`osk`). İlgili konumlar:

- **Sistem genelindeki özellik listesi**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **Kullanıcı başına yapılandırma (kullanıcı tarafından yazılabilir)**:
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **Oturum başına HKLM yapılandırması (`winlogon.exe` tarafından oluşturulur, kullanıcı tarafından yazılabilir)**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **LocalSystem profil kovanı (SYSTEM bağlamı)**:
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT`, **LocalSystem profil kovanıdır**; yeni kullanıcı profilleri oluşturmak için kullanılan varsayılan profil şablonu değildir (`C:\Users\Default\NTUSER.DAT`).<sup>[[3]](#references)[[4]](#references)</sup>

Güvenli masaüstü geçişi sırasında yayılım (basitleştirilmiş):

1. **Kullanıcı `atbroker.exe`** , `HKCU\...\ATConfig\osk` konumunu `HKLM\...\Session<session id>\ATConfig\osk` konumuna kopyalar.
2. **SYSTEM `atbroker.exe`** , `HKLM\...\Session<session id>\ATConfig\osk` konumunu `HKU\.DEFAULT\...\ATConfig\osk` konumuna kopyalar.
3. **SYSTEM `osk.exe`** , `HKU\.DEFAULT\...\ATConfig\osk` konumunu `HKLM\...\Session<session id>\ATConfig\osk` konumuna geri kopyalar.

Oturum HKLM alt ağacı kullanıcı tarafından yazılabilir durumdaysa, 2. ve 3. adımlar, kullanıcının değiştirebileceği bir konum üzerinden SYSTEM yazma işlemi sağlar.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>Temel İlkel: Kayıt Defteri Bağlantılarıyla Keyfî SYSTEM Kayıt Defteri Yazma

Kullanıcı tarafından yazılabilir oturum başına anahtarı, saldırganın seçtiği bir hedefe işaret eden bir **kayıt defteri sembolik bağlantısıyla** değiştirin. SYSTEM kopyalama işlemi gerçekleştiğinde bağlantıyı izler ve saldırgan denetimindeki değerleri hedef anahtara yazar.

Temel fikir:

- Kurbanın yazma hedefi (kullanıcı tarafından yazılabilir):
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- Saldırgan bu anahtarı başka herhangi bir anahtara yönlendiren bir **kayıt defteri bağlantısıyla** değiştirir.
- SYSTEM kopyalama işlemini gerçekleştirir ve saldırganın seçtiği anahtara SYSTEM izinleriyle yazar.

Bu, **istediği kayıt defteri konumuna SYSTEM olarak yazma** olanağı sağlar.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Oplock’larla Yarış Penceresini Kazanma

**SYSTEM `osk.exe`** başlatıldıktan sonra oturuma özel anahtara yazma işlemi gerçekleşene kadar kısa bir zaman aralığı vardır. Bunu güvenilir hâle getirmek için istismar, şu öğeye bir **oplock** koyar:

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

Oplock tetiklendiğinde saldırgan, oturuma özel HKLM anahtarını bir kayıt defteri bağlantısıyla değiştirir, SYSTEM yazma işleminin tamamlanmasını sağlar ve ardından bağlantıyı kaldırır.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>Örnek İstismar Akışı (Üst Düzey)

1. Erişim belirtecinden geçerli **oturum kimliğini** alın.
2. Gizli bir `osk.exe` örneği başlatın ve kısa süre bekleyin (oplock’un tetikleneceğinden emin olun).
3. Saldırganın denetimindeki değerleri şuraya yazın:
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml` üzerinde bir **oplock** ayarlayın.
5. **Güvenli Masaüstü** 'nü tetikleyin (`LockWorkstation()`); böylece SYSTEM `atbroker.exe` / `osk.exe` başlatılır.
6. Oplock tetiklendiğinde, `HKLM\...\Session<session id>\ATConfig\osk` öğesini rastgele bir hedefe yönlendiren bir **kayıt defteri bağlantısıyla** değiştirin.
7. SYSTEM kopyalama işleminin tamamlanması için kısa süre bekleyin, ardından bağlantıyı kaldırın.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>Bu Olanağı SYSTEM Yürütmesine Dönüştürme

Basit bir zincir, bir **hizmet yapılandırması** değerinin (ör. `ImagePath`) üzerine yazıp ardından hizmeti başlatmaktır. RegPwn PoC, **`msiserver`** hizmetinin `ImagePath` değerinin üzerine yazar ve **MSI COM nesnesini** örnekleyerek hizmeti tetikler; bunun sonucunda **SYSTEM** kodu yürütülür.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>İlgili

UAC yükseltme istemlerini denetleyen ilkeler için [UAC - Kullanıcı Hesabı Denetimi](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac) sayfasına bakın.

Güvenli Masaüstü / UIAccess ile ilgili diğer davranışlar için şu kaynaklara bakın:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [RegPwn PoC](https://github.com/mdsecactivebreach/RegPwn)
- [3] [.Default kullanıcısı varsayılan kullanıcı değildir - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [CopyProfile kullanarak varsayılan kullanıcı profilini özelleştirme - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
