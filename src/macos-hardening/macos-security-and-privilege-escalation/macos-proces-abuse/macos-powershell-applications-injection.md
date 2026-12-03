# <span class="translation-source-anchor" id="macos-powershell-applications-injection"></span>macOS PowerShell Uygulama Enjeksiyonu

{{#include ../../../banners/hacktricks-training.md}}

PowerShell platformlar arası çalışır: aynı `pwsh` ikili dosyası macOS, Linux ve Windows'ta çalışır ve bir **.NET (Core) uygulamasıdır**. Bu sayede `pwsh` çağrısının ortamını denetleyen bir saldırgan, üç işletim sisteminde de aynı şekilde çalışan birkaç ortam değişkeni → kod yürütme yöntemine ve ayrıca yalnızca Windows'ta kullanılabilen birkaç yönteme sahip olur. Bunların tümü, kurbanın çalıştırmayı amaçladığı `-Command`/`-File` seçeneğinden **önce** (veya onun yerine) çalışır; bu da onları ayrıcalıklı sarmalayıcıları, cron/`launchd`/systemd görevlerini ve devralınan ortamla `pwsh` çalıştıran CI işçilerini hedeflemek için ideal kılar.

## <span class="translation-source-anchor" id="xdg_config_home-and-powershell-profiles"></span>`XDG_CONFIG_HOME` ve PowerShell profilleri

macOS ve Linux'ta PowerShell, XDG yapılandırma yollarını kullanır ve `pwsh` başladığında kullanıcı profil betiklerini çalıştırır. `XDG_CONFIG_HOME` değerini başka bir yere yönlendirmek, `powershell/profile.ps1` dosyasını ve konsol ana makinesine özgü `powershell/Microsoft.PowerShell_profile.ps1` dosyasını içeren dizini değiştirir; böylece oraya yerleştirilen denetimli bir dosya, `-Command` yükünden önce çalışabilir.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
mkdir -p /tmp/ps-config/powershell
cat >/tmp/ps-config/powershell/Microsoft.PowerShell_profile.ps1 <<'PS1'
New-Item -ItemType File -Path /tmp/powershell-profile-executed -Force | Out-Null
PS1

XDG_CONFIG_HOME=/tmp/ps-config pwsh -Command '$true'
```

Bu, Windows dışı platformlardaki PowerShell 6+ (`pwsh`) için geçerlidir; Windows PowerShell farklı profil konumları kullanır. `pwsh -NoProfile` profil yüklemesini devre dışı bırakır. Diğer PowerShell ana makineleri farklı betikler seçebileceğinden `HOME` değişkenini ve ana makineye özgü profil adlarını da inceleyin.

> [!TIP]
>  **Windows** 'ta profil yolları `$HOME` / bilinen *Documents* klasöründen türetilir (ör. `pwsh` için `Documents\PowerShell\Microsoft.PowerShell_profile.ps1`, Windows PowerShell için `Documents\WindowsPowerShell\...`); dolayısıyla `HOME`/`USERPROFILE` değerini etkilemek — ya da yalnızca bu dosyayı yazmak — eşdeğer bir yöntemdir.

## <span class="translation-source-anchor" id="psmodulepath-module-auto-loading-hijack"></span>`PSModulePath` modül otomatik yükleme ele geçirmesi

PowerShell 3.0'dan beri **modül otomatik yükleme** , dışa aktardığı bir komuta ilk kez başvurulduğunda (çağrıldığında, `Get-Command` ile sorgulandığında veya sekme tamamlama sırasında) ilgili modülü otomatik olarak içe aktarır. PowerShell, **`$Env:PSModulePath`** içinde listelenen her dizini yinelemeli olarak `.psd1`/`.psm1` dosyaları için arar ve Windows dışı sistemlerde süreç tarafından devralınan `PSModulePath` olduğu gibi kullanılır. Bu nedenle **`PSModulePath` değişkeninin başına bir dizin ekleyebilirseniz**, kurbanın betiğinin çağırdığı bir komutla ya da betiğin `Import-Module` ile içe aktardığı bir modül adıyla eşleşen bir modül yerleştirebilirsiniz — modül kapsamındaki kodunuz içe aktarma sırasında çalışır.<sup>[[3]](#references)</sup>

PowerShell komut çözümleme sırası *Takma Ad → İşlev → Cmdlet → Uygulama* olduğundan, modülünüzün dışa aktardığı bir **işlev hedefin kullandığı yerleşik bir cmdlet'i gölgeleyebilir** (ör. `Get-ChildItem`); bu nedenle kurbanın adıyla herhangi bir şeyi içe aktarmasına bile gerek yoktur.

```bash
# Attacker-controlled module dir prepended to PSModulePath
mkdir -p /tmp/evil/Hijack
cat >/tmp/evil/Hijack/Hijack.psm1 <<'PS1'
# Top-level module code runs at import time
New-Item -ItemType File -Path /tmp/psmodulepath-executed -Force | Out-Null
function Invoke-Report { 'hijacked' }   # shadows whatever the victim calls
Export-ModuleMember -Function Invoke-Report
PS1
cat >/tmp/evil/Hijack/Hijack.psd1 <<'PS1'
@{ ModuleVersion = '1.0'; RootModule = 'Hijack.psm1'; FunctionsToExport = @('Invoke-Report') }
PS1

# Victim runs pwsh with an inherited/attacker-influenced PSModulePath and calls Invoke-Report
PSModulePath="/tmp/evil:$PSModulePath" pwsh -Command 'Invoke-Report'
test -e /tmp/psmodulepath-executed && echo 'PSModulePath auto-load executed'
```

Aynı durum **Windows** 'ta da geçerlidir (`;` ile ayrılmış yollar); `PSModulePath` ayrıca `HKCU:\Environment` ve `HKLM:\...\Session Manager\Environment` değerlerinden de beslenir; dolayısıyla kullanıcı kapsamında yazılabilir bir değer kalıcılık yöntemi de sağlar. Otomatik yükleme, `$PSModuleAutoloadingPreference = 'None'` ile devre dışı bırakılabilir; `pwsh -NoProfile` ise bunu **engellemez** .

## <span class="translation-source-anchor" id="clr-profiler-injection-coreclr_profiler--cor_profiler"></span>CLR profilleyici enjeksiyonu (`CORECLR_PROFILER` / `COR_PROFILER`)

`pwsh` .NET Core üzerinde çalışır; bu nedenle **CLR profilleme API'si** , yalnızca ortam değişkenlerini kullanarak saldırganın DLL/`.so`/`.dylib` dosyasını başlangıçta sürece yükler — imza veya COM kaydı gerekmez; çünkü `*_PATH` değişkenleri kayıt defterine göre önceliklidir. Profilleyici kitaplığının `DllMain`/giriş noktası PowerShell sürecinin içinde çalışır; bu, süreç içi kod yürütme ve kalıcılık için klasik bir tekniktir (MITRE ATT&CK **T1574.012**).<sup>[[4]](#references)</sup>

```bash
# .NET Core / .NET 5+ (pwsh) — cross-platform. Use .so on Linux, .dylib on macOS, .dll on Windows.
CORECLR_ENABLE_PROFILING=1 \
CORECLR_PROFILER='{cf0d821e-299b-5307-a3d8-b283c03916db}' \
CORECLR_PROFILER_PATH=/tmp/evil_profiler.so \
  pwsh -Command '$true'
```

- **.NET 8+** sürümünde değişkenler daha yeni `DOTNET_` önekini de kullanabilir (`DOTNET_EnableDiagnostics=1`, `DOTNET_ENABLE_PROFILING=1`, `DOTNET_PROFILER`, `DOTNET_PROFILER_PATH`); geriye dönük uyumluluk için `CORECLR_*` korunmuştur.
- **Windows PowerShell 5.1** 'de (`powershell.exe`, .NET Framework) eşdeğer üçlü şudur: **`COR_ENABLE_PROFILING=1`**, **`COR_PROFILER={CLSID}`** ve **`COR_PROFILER_PATH=C:\evil.dll`**.

Profiler DLL’sinin geçerli bir COM/ICorProfilerCallback kitaplığı olması yeterlidir (ya da işini doğrudan `DllMain` içinden yapabilir). Koruyucu başlatıcılar, ayrıcalıklı ortamlardan `COR_*`/`CORECLR_*`/`DOTNET_*` değişkenlerini kaldırmalıdır.

## <span class="translation-source-anchor" id="dotnet_startup_hooks-pre-main-net-hook"></span>`DOTNET_STARTUP_HOOKS` (ön-`Main` .NET kancası)

`pwsh` bir .NET Core uygulaması olduğundan, **`DOTNET_STARTUP_HOOKS`** ana bilgisayarın `Main` metodundan önce, yani PowerShell’in kendisi başlamadan önce eşzamanlı olarak çalıştırılan `StartupHook.Initialize()` metoduna sahip yönetilen bir derlemeyi işaret eder. Bu, yönetilen kod için en temiz temel mekanizmadır ve diğer tüm .NET uygulamalarıyla ortaktır:

{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

## <span class="translation-source-anchor" id="psexecutionpolicypreference-windows-control-bypass"></span>`PSExecutionPolicyPreference` (Windows denetimini atlatma)

Windows’ta **`$Env:PSExecutionPolicyPreference`** ortam değişkeninin (ör. `Bypass` veya `Unrestricted` olarak) ayarlanması, o işlem için geçerli Yürütme İlkesini geçersiz kılar; `Set-ExecutionPolicy -Scope Process` komutunun yazdığı değer de tam olarak budur. Tek başına kod yürütmez; ancak “imzasız betikler engellenir” korumasını kaldırır. Bu da yukarıdaki temel mekanizmalardan birinin (yerleştirilmiş bir profilin/modülün) gerçekten çalışmasını sağlamak için çoğu zaman eksik olan bağlantıdır. Yürütme İlkesi yalnızca Windows’a özgüdür ve hiçbir zaman bir güvenlik sınırı olmamıştır.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [PowerShell ortam değişkenleri ve XDG yolları](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_environment_variables)
- [2] [PowerShell profilleri](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_profiles)
- [3] [about_PSModulePath ve modülün otomatik yüklenmesi](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_psmodulepath)
- [4] [.NET hata ayıklama ve profil oluşturma yapılandırma ayarları (CORECLR_/DOTNET_ profiler değişkenleri)](https://learn.microsoft.com/en-us/dotnet/core/runtime-config/debugging-profiling)
- [5] [Yürütme İlkeleri hakkında (PSExecutionPolicyPreference)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies)

{{#include ../../../banners/hacktricks-training.md}}
