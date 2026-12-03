# <span class="translation-source-anchor" id="admin-protection-bypasses-via-uiaccess"></span>UIAccess aracılığıyla yönetici korumasını aşma

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Genel bakış
- Windows AppInfo, erişilebilirlik amacıyla UIAccess uygulamalarını başlatmak için kullanılan dahili `RAiLaunchAdminProcess` yolunu sunar. UIAccess, belirli etkileşimlerin Kullanıcı Arayüzü Ayrıcalık İzolasyonu (UIPI) sınırlarını aşmasına izin verir; tüm işlem güvenliği sınırlarını genel olarak aşmayı sağlamaz.<sup>[[1]](#references)[[3]](#references)</sup>
- UIAccess'i doğrudan etkinleştirmek için `NtSetInformationToken(TokenUIAccess)` ve **SeTcbPrivilege** gerekir; bu nedenle düşük ayrıcalıklı çağıranlar hizmete başvurur. Hizmet, UIAccess'i ayarlamadan önce hedef ikili dosyada üç denetim gerçekleştirir:
  - Gömülü bildirim dosyası `uiAccess="true"` içerir.
  - Yerel Bilgisayar kök deposunun güvendiği herhangi bir sertifika tarafından imzalanmış olması (EKU/Microsoft koşulu yoktur).
  - Sistem sürücüsünde yalnızca yöneticilerin erişebildiği bir konumda bulunması (ör. `C:\Windows`, `C:\Windows\System32`, `C:\Program Files`; yazılabilir belirli alt yollar hariç).
- `RAiLaunchAdminProcess`, UIAccess başlatmalarında izin istemi göstermez (aksi takdirde erişilebilirlik araçları bu istemle etkileşime geçemezdi).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="token-shaping-and-integrity-levels"></span>Belirteç biçimlendirme ve bütünlük düzeyleri
- Denetimler başarılı olursa AppInfo **çağıranın belirtecini kopyalar**, UIAccess'i etkinleştirir ve Bütünlük Düzeyini (IL) yükseltir:
  - Kısıtlı yönetici kullanıcısı (kullanıcı Administrators grubundadır ancak filtrelenmiş belirteçle çalışıyordur) ➜ **Yüksek IL**.
  - Yönetici olmayan kullanıcı ➜ IL, **+16 düzey** artırılır; üst sınır **Yüksek** düzeydir (Sistem IL'si hiçbir zaman atanmaz).
  - Çağıranın belirtecinde zaten UIAccess varsa IL değiştirilmez.
- “Mandallama” numarası: UIAccess kullanan bir işlem, kendi UIAccess'ini devre dışı bırakıp `RAiLaunchAdminProcess` üzerinden yeniden başlatılabilir ve IL'sini 16 düzey daha artırabilir. Orta➜Yüksek için 255 kez yeniden başlatmak gerekir (gürültülü ama işe yarar).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-uiaccess-enables-an-admin-protection-escape"></span>UIAccess, Yönetici Korumasından kaçışı neden mümkün kılar?
- UIAccess, daha düşük IL'ye sahip bir işlemin daha yüksek IL'li pencerelere ileti göndermesine izin verir (UIPI filtrelerini aşarak). **Aynı IL** düzeyinde, `SetWindowsHookEx` gibi klasik kullanıcı arayüzü araçları, pencere sahibi olan tüm işlemlere (COM tarafından kullanılan **yalnızca ileti pencereleri** dâhil) **kod enjekte edilmesine/DLL yüklenmesine izin verir** . 
- Yönetici Koruması, UIAccess işlemini **kısıtlı kullanıcının kimliğiyle** ancak sessizce **Yüksek IL** düzeyinde başlatır. Saldırgan, bu Yüksek IL'li UIAccess işleminin içinde istediği kodu çalıştırdığında masaüstündeki diğer Yüksek IL'li işlemlere (farklı kullanıcılara ait olanlar dâhil) kod enjekte edebilir ve amaçlanan ayrımı bozabilir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hwnd-to-process-handle-primitive-getprocesshandlefromhwnd--ntusergetwindowprocesshandle"></span>HWND'den işlem tanıtıcısı alma aracı (`GetProcessHandleFromHwnd` / `NtUserGetWindowProcessHandle`)
- Windows 10 1803 ve sonraki sürümlerde API, Win32k'e (`NtUserGetWindowProcessHandle`) taşındı ve çağıranın belirttiği `DesiredAccess` değerini kullanarak bir işlem tanıtıcısı açabiliyor. Çekirdek yolu, normal kullanıcı modu erişim denetimlerini aşan `ObOpenObjectByPointer(..., KernelMode, ...)` çağrısını kullanıyor.<sup>[[2]](#references)</sup>
- Uygulamadaki ön koşullar: hedef pencere aynı masaüstünde olmalı ve UIPI denetimleri başarılı olmalı. Geçmişte UIAccess kullanan bir çağıran, UIPI hatasını aşarak yine de çekirdek modunda bir tanıtıcı alabiliyordu (CVE-2023-41772 ile düzeltildi).
- Geçmişteki etki: pencere tanıtıcısı, çağıranın normalde elde edemeyeceği `PROCESS_DUP_HANDLE`, `PROCESS_VM_READ`, `PROCESS_VM_WRITE` veya `PROCESS_VM_OPERATION` gibi işlem erişimleri için bir **yetki** hâline geliyordu. Belgelendirilmiş düzeltmelerden önce, hedef bir pencere (yalnızca ileti penceresi dâhil) sunduğunda bu durum korumalı işlem ve korumalı alan sınırlarının aşılmasına yol açabiliyordu.<sup>[[2]](#references)</sup>
- Pratik kötüye kullanım akışı: HWND'leri numaralandırın veya bulun (örn. `EnumWindows`/`FindWindowEx`), sahibi PID'yi belirleyin (`GetWindowThreadProcessId`), `GetProcessHandleFromHwnd` çağrısını yapın, ardından döndürülen tanıtıcıyı bellek okuma/yazma veya kod ele geçirme ilkelleri için kullanın.
- Düzeltme sonrası davranış: UIPI hatası durumunda UIAccess artık çekirdek modu açma işlemlerine izin vermez ve izin verilen erişim hakları eski kanca kümesiyle sınırlandırılmıştır; Windows 11 24H2 süreç koruma denetimleri ve özellik bayrağıyla etkinleştirilen daha güvenli yollar ekler. UIPI'yi sistem genelinde devre dışı bırakmak (`EnforceUIPI=0`) bu korumaları zayıflatır.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="secure-directory-validation-weaknesses-appinfo-aichecksecureapplicationdirectory"></span>Güvenli dizin doğrulamasındaki zayıflıklar (AppInfo `AiCheckSecureApplicationDirectory`)
AppInfo, sağlanan yolu `GetFinalPathNameByHandle` aracılığıyla çözümler ve ardından sabit kodlanmış kökler/dışlamalar üzerinde **dize tabanlı izin/verme denetimleri** uygular. Bu basit doğrulamadan birden çok atlatma yöntemi doğar:
- **Dizin adlandırılmış akışları**: Dışlanan yazılabilir dizinler (örn. `C:\Windows\tracing`), dizinin kendisinde adlandırılmış bir akış kullanılarak atlatılabilir; ör. `C:\Windows\tracing:file.exe`. Dize denetimleri `C:\Windows\` değerini görür ve dışlanan alt yolu gözden kaçırır.
- **İzin verilen bir kök içindeki yazılabilir dosya/dizin**: `CreateProcessAsUser` için **`.exe` uzantısı gerekmez**. İzin verilen bir kökün altındaki herhangi bir yazılabilir dosyanın üzerine yürütülebilir bir yük yazmak işe yarar; imzalı bir `uiAccess="true"` EXE'yi herhangi bir yazılabilir alt dizine kopyalamak da (varsa `Tasks_Migrated` gibi güncelleme artıkları) güvenli yol denetimini geçmesini sağlar.
- **`C:\Program Files\WindowsApps` içine MSIX (düzeltildi)**: Yönetici olmayan kullanıcılar, `WindowsApps` içine yerleşen imzalı MSIX paketlerini yükleyebiliyordu; bu yol dışlananlar arasında değildi. MSIX içine bir UIAccess ikilisi paketleyip ardından `RAiLaunchAdminProcess` aracılığıyla başlatmak, **istem göstermeden yüksek IL'li bir UIAccess süreci** oluşturuyordu. Microsoft bu yolu dışlayarak riski azalttı; `uiAccess` kısıtlı MSIX özelliğinin kendisi zaten yönetici tarafından yükleme gerektirir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attack-workflow-high-il-without-a-prompt"></span>Saldırı iş akışı (istem göstermeden yüksek IL)
1. İmzalı bir **UIAccess ikilisi** edinin/oluşturun (manifest `uiAccess="true"`). Gerçekçi bir değerlendirme için güven malzemelerini ve yolları laboratuvar için açıkça yetkilendirilmiş şekilde kullanın; saldırgana ait bir sertifikayı üretim makinesinin Yerel Makine kök deposuna eklemeyin.
2. AppInfo'nun izin listesinde kabul ettiği bir konuma yerleştirin (veya yukarıda açıklandığı gibi yol doğrulamasındaki bir uç durumu/yazılabilir bir öğeyi kötüye kullanın).
3. UIAccess ve yükseltilmiş IL ile **sessizce** başlatmak için `RAiLaunchAdminProcess` çağrısını yapın.
4. Bu yüksek IL dayanağından, yönetici bağlamını tamamen ele geçirmek için masaüstündeki başka bir yüksek IL sürecini **pencere kancaları/DLL enjeksiyonu** veya aynı IL düzeyindeki diğer ilkellerle hedefleyin.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enumerating-candidate-writable-paths"></span>Yazılabilir olabilecek yolları numaralandırma
Seçilen belirtecin bakış açısından, görünüşte güvenli kökler içindeki yazılabilir/üzerine yazılabilir nesneleri bulmak için PowerShell yardımcı aracını çalıştırın:<sup>[[1]](#references)</sup>

```powershell
$paths = "C:\\Windows","C:\\Program Files","C:\\Program Files (x86)"
Get-AccessibleFile -Win32Path $paths -Access Execute,WriteData `
  -DirectoryAccess AddFile -Recurse -ProcessId <PID>
```

- Daha geniş görünürlük için Yönetici olarak çalıştırın; bu belirtecin erişimini yansıtmak üzere `-ProcessId` değerini düşük ayrıcalıklı bir sürece ayarlayın.
- Adayları `RAiLaunchAdminProcess` ile kullanmadan önce bilinen izin verilmeyen alt dizinleri elle filtreleyin.

## <span class="translation-source-anchor" id="related"></span>İlgili

Güvenli Masaüstü erişilebilirlik kayıt defteri yayılımı LPE'si (RegPwn):

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [UI Access'i Kötüye Kullanarak Yönetici Korumasını Atlatma](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [GetProcessHandleFromHwnd (GPHFH) Derinlemesine İnceleme](https://projectzero.google/2026/02/gphfh-deep-dive.html)
- [3] [Microsoft Learn — UIAccess uygulamaları](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works#uiaccess-applications)

{{#include ../../banners/hacktricks-training.md}}
