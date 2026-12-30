# <span class="translation-source-anchor" id="windows-kernel-debugging-with-kernelflirt"></span>KernelFlirt ile Windows Çekirdeği Hata Ayıklama

{{#include ../../banners/hacktricks-training.md}}

KernelFlirt, kontrollü tersine mühendislik laboratuvarları için bir Windows x64 hata ayıklayıcısıdır. Ana makine tarafındaki bir WPF kullanıcı arayüzü veya `KfConsole.exe`, test imzalı bir Windows sanal makinesindeki `KfRelay.exe`'ye komut gönderir. Aktarıcı bunları `KernelFlirt.sys` için `DeviceIoControl` isteklerine dönüştürür. Sürücü; bellek, yazmaç, kesme noktası, yürütme denetimi ve çekirdek modülü işlemlerini sağlar. Sürücü ayrıca `KdpStub`/`KdTrap` satır içi kancasıyla çekirdek hata ayıklama yolunu değiştirir; bu nedenle yalnızca geçici bir sanal makinede kullanın.<sup>[[1]](#references)</sup>

```text
Host UI / KfConsole
        |
        | TCP 31337 (CMD + debug-event channels)
        v
KfRelay.exe -- DeviceIoControl/IOCTL --> KernelFlirt.sys
        ^
        |
KfLoader.exe -- SCM load/unload/status
```

Aktarıcı, sıradan bir uzak hizmet değil, ayrıcalıklı bir hata ayıklama sınırıdır. TCP `31337` bağlantı noktasını yalıtılmış, yalnızca ana makineye açık bir ağda tutun ve test imzalı sürücüyü ya da aktarıcıyı güvenilmeyen bir ağa asla açmayın.<sup>[[1]](#references)</sup>

[Windows çekirdek araştırmaları dizininde](../../binary-exploitation/windows-kernel-exploitation/README.md) bir sürücü araştırma görevi seçin. İlgili Windows istismar teknikleri:

{{#ref}}
../../binary-exploitation/windows-exploiting-basic-guide-oscp-lvl.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="lab-setup-and-first-stop"></span>Laboratuvar kurulumu ve ilk duraklama

Derleme için Windows 10/11 x64, C++ bileşeniyle Visual Studio 2022, WDK 10.0.26100.0 veya üstü ve .NET 9 gerekir. Sürücüyü ve aktarıcıyı sanal makinenin içine yükleyin, ardından ana makineden bağlanın. Kullanıcı arayüzü uzak bir EXE veya SYS dosyası açabilir; **Kernel Modülleri** görünümü ise önceden yüklenmiş sürücülere kesme noktaları koyabilir.<sup>[[1]](#references)</sup>

```bat
:: VM
KfLoader.exe load
KfLoader.exe status
KfRelay.exe

:: Host
KernelFlirt.exe
:: Connect -> <VM-IP>
```

Laboratuvar bittiğinde `KfLoader.exe unload` komutunu kullanın. Konsol; bağlantısız REPL'yi, doğrudan yerel aygıta erişimi ve aktarıcı erişimini destekler. Aşağıda açıklanan belirleyici `open` iş akışını yalnızca aktarıcı modu uygular.<sup>[[2]](#references)</sup>

```bat
KfConsole.exe
KfConsole.exe local
KfConsole.exe 10.100.102.6
KfConsole.exe 10.100.102.6:31337
```

Asgari bir konsol iş akışı:<sup>[[2]](#references)</sup>

```text
connect 10.100.102.6:31337
open C:\Temp\target.exe
bp ntdll!NtCreateFile if rcx != 0
g
u rip 8
dq rsp 8
r
detach
```

Adresler ifade olarak girilir. Yalın sayılar onaltılıktır; ifadelerde yazmaçlar, aritmetik işlemler, `[rsp]` gibi başvurudan değer alma işlemleri ve `ntdll!NtCreateFile` gibi simgeler kullanılabilir. Simgeli kesme noktaları yalnızca modüller numaralandırılıp PDB'leri yüklendikten sonra, yani `open` veya `attach` işleminden sonra eklenmelidir.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="deterministic-entry-point-trapping-with-eb-fe"></span>`EB FE` ile belirleyici giriş noktası yakalama

Aktarıcı tarafındaki `open`, hedefi askıya alınmış durumda oluşturur, giriş noktasındaki ilk baytları kaydeder, `EB FE` yazar, giriş iş parçacığını sürdürür ve komut işaretçisi o adrese ulaşana kadar yoklama yapar. `EB FE`, kendisine geri dönen iki baytlık kısa bir atlamadır; bu nedenle kullanıcı modu hata ayıklama özel durumunun iletilmesine bel bağlamadan yürütmeyi yakalar. Ardından aktarıcı özgün baytları geri yükler ve hedefi giriş noktasında durmuş halde bırakır.<sup>[[2]](#references)</sup>

Bu yöntem, normal hata ayıklayıcı kurulumu tamamlanmadan önce erken bir yükleyici yolunun gözlemlenmesi gerektiğinde de kullanışlıdır.<sup>[[2]](#references)</sup>

1. Süreci askıya alınmış durumda oluşturun ve görüntü eşlemesinden sonra gerçek giriş noktasını belirleyin.
2. Giriş noktasındaki özgün baytları kaydedin ve bunları iki baytlık kendine döngüyle değiştirin.
3. Giriş iş parçacığını sürdürün ve komut işaretçisi yamalanan adrese ulaşana kadar yoklama yapın.
4. Hedefi askıya alın ve analiz devam etmeden önce özgün baytları aynen geri yükleyin.

Bu teknik bilerek müdahalecidir. Geri yükleme gerçekleşmeden hata ayıklayıcı veya aktarıcı kapanırsa hedef dönüp durabilir. KernelFlirt'in yerel modu, aktarıcı tarafındaki giriş noktası yamalama özelliğini sağlamaz; süreci elle başlatın ve bunun yerine `attach <pid>` kullanın.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="choose-the-breakpoint-primitive"></span>Kesme noktası ilkelini seçin

KernelFlirt, yan etkileri farklı olan çeşitli kesme noktası mekanizmaları sunar. Paketlenmiş kod kendi kendini yeniden yazdığında, yürütülebilir sayfalar salt okunur olduğunda veya yazılım kesme noktası baytlarının bütünlüğü denetlendiğinde, aşağıdaki komutlarla ilkeller arasında geçiş yapabilirsiniz.<sup>[[1]](#references)[[2]](#references)</sup>

| İlkel | Komut | Mekanizma ve kullanım |
| --- | --- | --- |
| Yazılım | `bp <expr>` | MDL destekli `INT3`; RX `.text` sayfalarına araç ekleyebilir |
| Koşullu yazılım | `bp <expr> if <condition>` | Her tetiklenmede değerlendirilir ve sonuç false olduğunda sessizce devam eder |
| Donanım yürütmesi | `ba e1 <expr>` | Kod baytlarını değiştirmeden DR0-DR3 yuvalarından birini kullanır |
| Donanım verisi | `ba w4 <expr>` / `ba r8 <expr>` | 1, 2, 4 veya 8 baytlık yazmaları ya da okuma/yazmaları izler |
| Koruma sayfası | `bm <expr> [size]` | Bellek aralığı kesme noktası için `PAGE_GUARD` kullanır |
| Geçici | `g <expr>`, `p` veya `o` | Adrese çalıştırma, adım atlayarak ilerleme ve adım dışarı çıkma yardımcı kesme noktası |

Yazılım, donanım, bellek ve geçici girdileri ayırt etmek için `bl`, bunları kaldırmak için `bc <address|handle|all>` kullanın. Donanım yuvaları sınırlıdır ve hata ayıklama yazmaçlarının durumu üzerinden uygulanır; koruma sayfaları ise daha geniş bir aralığı kapsar ancak aynı sayfaya yapılan ilgisiz erişimlerde de tetiklenir.

## <span class="translation-source-anchor" id="native-x64-versus-wow64-stepping"></span>Yerel x64 ile WoW64 adımlama

Yerel x64 tek adımlı yürütme, işlemcinin tuzak bayrağını `IOCTL_KF_SINGLE_STEP` aracılığıyla ayarlar. Adım Atlayarak İlerle, geçerli komutu çözümler ve olası sonraki adreslerine geçici kesme noktaları yerleştirir. Adım Dışarı Çık, dönüş adresini geçerli yığının en üstünden okur. Bir işlev önsözünde bu yığın varsayımı yanlış olabilir; bu nedenle bilinen bir dahili kesme noktasını tercih edin.<sup>[[2]](#references)</sup>

`KdTrap` kancası, 32 bitlik istisnaları aynı şekilde yakalamaz. WoW64 hedeflerinde hata ayıklayıcı, Iced ile komutu çözümler, hesaplanan sonraki `EIP` adresine `EB FE` yazar ve iş parçacıklarının komut işaretçilerini yoklar. Sonuç olarak, `g <address>` WoW64 için kullanılamaz ve tek başına `g`, bir kesme noktasına ulaşılana kadar konsolu bloke eder. Önce erişilebilir bir kesme noktası ayarlayın ve süresiz çalıştırmaktan kaçının; çünkü `Ctrl+C` yoklamayı iptal etmek yerine konsolu sonlandırır.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="memory-register-and-symbol-assisted-analysis"></span>Bellek, yazmaç ve sembol destekli analiz

Konsol; sembolik bir durdurma noktasını bellek incelemesi ve kontrollü bir yamayla birleştirebilir. Arama çağrıları bayt joker karakterlerini, ASCII'yi veya UTF-16'yı kabul eder; arama 4 MB ile ve bildirilen eşleşme sayısı en fazla 256 ile sınırlıdır. Ayırma ve koruma komutları, sürücünün ayırma, serbest bırakma ve koruma IOCTL'lerine karşılık gelir.<sup>[[2]](#references)</sup>

```text
s 7ff700000000 100000 48 8b ?? c3
s 7ff700000000 100000 "MZ"
d rip 40
r rax
r rip=module!Function+5
e rip 90 90
.alloc 1000 rwx
.protect <addr> 1000 rx
.free <addr>
```

PDB yükleme işlemi, her uzak modülün PE hata ayıklama dizinini okur, RSDS tanımlayıcısını çıkarır, DbgHelp/SymSrv aracılığıyla eşleşen PDB'yi bulur ve PDB olarak yüklendiğini doğrular. Özel PDB dosyalarını geçiş makinesinde hedefin yanına koyun veya dizinlerini ana makinedeki `_NT_SYMBOL_PATH` değişkenine ekleyin.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="kernel-backed-anti-debug-state-changes"></span>Çekirdek destekli hata ayıklama karşıtı durum değişiklikleri

Çekirdek erişimi, hata ayıklayıcının kullanıcı kipindeki bir hata ayıklayıcının güvenilir biçimde gizleyemeyeceği göstergeleri kaldırmasını sağlar. Her seferinde tek bir değişiklik uygulayın, hedef denetimini doğrulayın ve oturumu sonlandırmadan önce ilgili kancayı geri alın.<sup>[[2]](#references)</sup>

```text
!peb
ad clr_debug_port
ad clr_thread_hide
ad ntqsi on
ad spoof on
stats
ad spoof off
ad ntqsi off
```

- `clr_debug_port`, `EPROCESS.DebugPort` değerini temizler.
- `clr_thread_hide`, hedef iş parçacıklarındaki `HideFromDebugger` değerini kaldırır.
- `ntqsi on`, `NtQuerySystemInformation` sınıfı `0x23`'ü (`SystemKernelDebuggerInformation`) taklit eder.
- `spoof on`, tuzak mekanizması için gereken çekirdek durumunu korurken kullanıcı kipindeki `KUSER_SHARED_DATA.KdDebuggerEnabled` okumalarının false görmesini sağlar.
- `stats`, kanca sayaçlarını ve kaydedilen `KiDebugRoutine`, `KdpStub` ve `KdTrap` durumlarını denetler.

Bu işlemler süreç ve çekirdek durumunu değiştirir. Çökme, eski kalmış satır içi kanca, yanlış yapı ofseti veya tamamlanmamış yama geri yüklemesi sanal makineyi kararsızlaştırabilir; bu nedenle anlık görüntüler ve yalıtılmış bir test imzalama ortamı zorunludur.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [KernelFlirt deposu ve ana belgeleri](https://github.com/AkaTorich/KernelFlirt)
- [2] [KernelFlirt konsol başvurusu](https://github.com/AkaTorich/KernelFlirt/blob/main/docs/cli.md)

{{#include ../../banners/hacktricks-training.md}}
