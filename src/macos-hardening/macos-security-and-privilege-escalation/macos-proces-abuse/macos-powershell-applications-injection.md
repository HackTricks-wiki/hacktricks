# <span class="translation-source-anchor" id="macos-powershell-applications-injection"></span>macOS PowerShell एप्लिकेशन इंजेक्शन

{{#include ../../../banners/hacktricks-training.md}}

PowerShell क्रॉस-प्लैटफ़ॉर्म है: वही `pwsh` बाइनरी macOS, Linux और Windows पर चलती है, और यह एक **.NET (Core) एप्लिकेशन** है। इससे `pwsh` आह्वान के परिवेश को नियंत्रित करने वाले हमलावर को कई ऐसे पर्यावरण-चर → कोड-निष्पादन प्रिमिटिव मिलते हैं, जो तीनों OS पर समान रूप से काम करते हैं, साथ ही कुछ ऐसे भी जो केवल Windows पर काम करते हैं। ये सभी पीड़ित द्वारा चलाए जाने के लिए निर्धारित `-Command`/`-File` से **पहले** (या उसकी जगह) निष्पादित होते हैं, इसलिए विशेषाधिकार प्राप्त रैपर, cron/`launchd`/systemd जॉब और CI रनर, जो विरासत में मिले परिवेश के साथ `pwsh` चलाते हैं, इनके लिए आदर्श लक्ष्य हैं।

## <span class="translation-source-anchor" id="xdg_config_home-and-powershell-profiles"></span>`XDG_CONFIG_HOME` और PowerShell प्रोफ़ाइल

macOS और Linux पर PowerShell, XDG कॉन्फ़िगरेशन पथों का उपयोग करता है और `pwsh` शुरू होने पर उपयोगकर्ता की प्रोफ़ाइल स्क्रिप्ट निष्पादित करता है। `XDG_CONFIG_HOME` को पुनर्निर्देशित करने से `powershell/profile.ps1` और कंसोल-होस्ट-विशिष्ट `powershell/Microsoft.PowerShell_profile.ps1` वाली डायरेक्टरी बदल जाती है; इसलिए वहाँ मौजूद नियंत्रित फ़ाइल, `-Command` पेलोड से पहले निष्पादित हो सकती है।<sup>[[1]](#references)[[2]](#references)</sup>

```bash
mkdir -p /tmp/ps-config/powershell
cat >/tmp/ps-config/powershell/Microsoft.PowerShell_profile.ps1 <<'PS1'
New-Item -ItemType File -Path /tmp/powershell-profile-executed -Force | Out-Null
PS1

XDG_CONFIG_HOME=/tmp/ps-config pwsh -Command '$true'
```

यह गैर-Windows प्लेटफ़ॉर्म पर PowerShell 6+ (`pwsh`) पर लागू होता है; Windows PowerShell अलग प्रोफ़ाइल पथों का उपयोग करता है। `pwsh -NoProfile` प्रोफ़ाइल लोड होने से रोकता है। साथ ही `HOME` और होस्ट-विशिष्ट प्रोफ़ाइल नामों की जाँच करें, क्योंकि अन्य PowerShell होस्ट अलग स्क्रिप्ट चुन सकते हैं।

> [!TIP]
>  **Windows** पर प्रोफ़ाइल पथ `$HOME` / *Documents* ज्ञात फ़ोल्डर से निर्धारित होते हैं (जैसे, `pwsh` के लिए `Documents\PowerShell\Microsoft.PowerShell_profile.ps1`, Windows PowerShell के लिए `Documents\WindowsPowerShell\...`), इसलिए `HOME`/`USERPROFILE` को प्रभावित करना—या बस उस फ़ाइल को लिखना—समकक्ष प्रिमिटिव है।

## <span class="translation-source-anchor" id="psmodulepath-module-auto-loading-hijack"></span>`PSModulePath` मॉड्यूल ऑटो-लोडिंग हाइजैक

PowerShell 3.0 से, **मॉड्यूल ऑटो-लोडिंग** किसी मॉड्यूल को उसके द्वारा निर्यात किया गया कमांड पहली बार संदर्भित किए जाने (चलाए जाने, `Get-Command` से खोजे जाने या टैब-कम्प्लीशन) पर अपने आप इम्पोर्ट करती है। PowerShell, **`$Env:PSModulePath`** में सूचीबद्ध हर डायरेक्टरी को पुनरावर्ती रूप से खोजता है और `.psd1`/`.psm1` फ़ाइलें ढूँढता है; गैर-Windows पर प्रक्रिया से विरासत में मिले `PSModulePath` का ज्यों-का-त्यों सम्मान किया जाता है। इसलिए यदि आप **`PSModulePath` में कोई डायरेक्टरी आगे जोड़ सकते हैं**, तो आप ऐसा मॉड्यूल रख सकते हैं जो या तो पीड़ित की स्क्रिप्ट द्वारा बुलाए गए कमांड से मेल खाता हो, या उस मॉड्यूल नाम से जिसे स्क्रिप्ट `Import-Module` करती हो—और इम्पोर्ट के समय आपके मॉड्यूल-स्कोप का कोड चल जाता है।<sup>[[3]](#references)</sup>

क्योंकि PowerShell में कमांड का समाधान *Alias → Function → Cmdlet → Application* के क्रम में होता है, इसलिए आपके मॉड्यूल द्वारा निर्यात किया गया **फ़ंक्शन, लक्ष्य द्वारा उपयोग किए जाने वाले अंतर्निहित cmdlet को छाया सकता है** (जैसे, `Get-ChildItem`); यानी आपको पीड़ित से किसी चीज़ को नाम लेकर इम्पोर्ट कराने की भी ज़रूरत नहीं है।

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

**Windows** पर भी यही लागू होता है (`;` से अलग किए गए पथ); `PSModulePath` का मान `HKCU:\Environment` और `HKLM:\...\Session Manager\Environment` से भी आता है, इसलिए उपयोगकर्ता-स्कोप में लिखे जा सकने वाले मान का उपयोग स्थायित्व के प्रिमिटिव के रूप में भी किया जा सकता है। ऑटो-लोडिंग को `$PSModuleAutoloadingPreference = 'None'` से बंद किया जा सकता है, और `pwsh -NoProfile` इसे **नहीं** रोकता।

## <span class="translation-source-anchor" id="clr-profiler-injection-coreclr_profiler--cor_profiler"></span>CLR प्रोफ़ाइलर इंजेक्शन (`CORECLR_PROFILER` / `COR_PROFILER`)

`pwsh` .NET Core पर चलता है, इसलिए **CLR प्रोफ़ाइलिंग API** केवल परिवेश के आधार पर, स्टार्टअप पर हमलावर की DLL/`.so`/`.dylib` को प्रक्रिया में लोड कर सकती है—हस्ताक्षर या COM पंजीकरण की ज़रूरत नहीं, क्योंकि `*_PATH` चर रजिस्ट्री पर प्राथमिकता रखते हैं। प्रोफ़ाइलर लाइब्रेरी का `DllMain`/एंट्री पॉइंट PowerShell प्रक्रिया के भीतर निष्पादित होता है; यह प्रक्रिया के भीतर कोड निष्पादन और स्थायित्व की एक पारंपरिक तकनीक है (MITRE ATT&CK **T1574.012**)।<sup>[[4]](#references)</sup>

```bash
# .NET Core / .NET 5+ (pwsh) — cross-platform. Use .so on Linux, .dylib on macOS, .dll on Windows.
CORECLR_ENABLE_PROFILING=1 \
CORECLR_PROFILER='{cf0d821e-299b-5307-a3d8-b283c03916db}' \
CORECLR_PROFILER_PATH=/tmp/evil_profiler.so \
  pwsh -Command '$true'
```

- **.NET 8+** पर ये चर नया `DOTNET_` प्रीफ़िक्स भी इस्तेमाल कर सकते हैं (`DOTNET_EnableDiagnostics=1`, `DOTNET_ENABLE_PROFILING=1`, `DOTNET_PROFILER`, `DOTNET_PROFILER_PATH`); पिछली संगतता के लिए `CORECLR_*` बनाए रखा गया है।
- **Windows PowerShell 5.1** (`powershell.exe`, .NET Framework) पर समकक्ष तीन चर हैं: **`COR_ENABLE_PROFILING=1`**, **`COR_PROFILER={CLSID}`** और **`COR_PROFILER_PATH=C:\evil.dll`**।

प्रोफाइलर DLL का एक मान्य COM/ICorProfilerCallback लाइब्रेरी होना ही पर्याप्त है (या वह अपना काम सीधे `DllMain` से कर सकती है)। सुरक्षात्मक लॉन्चर को विशेषाधिकार-प्राप्त परिवेशों से `COR_*`/`CORECLR_*`/`DOTNET_*` हटा देने चाहिए।

## <span class="translation-source-anchor" id="dotnet_startup_hooks-pre-main-net-hook"></span>`DOTNET_STARTUP_HOOKS` (pre-`Main` .NET हुक)

चूँकि `pwsh` एक .NET Core ऐप्लिकेशन है, **`DOTNET_STARTUP_HOOKS`** एक managed assembly की ओर संकेत करता है, जिसका `StartupHook.Initialize()` होस्ट के `Main` से पहले—यानी PowerShell के स्वयं शुरू होने से पहले—समकालिक रूप से चलता है। यह managed code का सबसे साफ़-सुथरा प्रिमिटिव है और हर दूसरे .NET ऐप के साथ साझा होता है:

{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

## <span class="translation-source-anchor" id="psexecutionpolicypreference-windows-control-bypass"></span>`PSExecutionPolicyPreference` (Windows नियंत्रण को बायपास करना)

Windows पर, परिवेश चर **`$Env:PSExecutionPolicyPreference`** को सेट करने से (जैसे `Bypass` या `Unrestricted` पर) उस प्रक्रिया के लिए प्रभावी Execution Policy ओवरराइड हो जाती है—यही वह मान है जिसे `Set-ExecutionPolicy -Scope Process` लिखता है। यह अपने आप में कोड निष्पादन नहीं है, लेकिन यह “अहस्ताक्षरित स्क्रिप्ट अवरुद्ध हैं” वाली सुरक्षा बाधा हटा देता है। अक्सर यही वह कड़ी होती है जिससे ऊपर दिए गए प्रिमिटिव में से कोई एक (रोपित प्रोफ़ाइल/मॉड्यूल) वास्तव में चल पाता है। Execution Policy केवल Windows पर उपलब्ध है और इसे कभी भी सुरक्षा सीमा के रूप में नहीं बनाया गया था।<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [PowerShell परिवेश चर और XDG पथ](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_environment_variables)
- [2] [PowerShell प्रोफ़ाइल](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_profiles)
- [3] [about_PSModulePath और मॉड्यूल का स्वचालित लोड होना](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_psmodulepath)
- [4] [.NET डिबगिंग और प्रोफाइलिंग कॉन्फ़िगरेशन सेटिंग्स (CORECLR_/DOTNET_ प्रोफाइलर चर)](https://learn.microsoft.com/en-us/dotnet/core/runtime-config/debugging-profiling)
- [5] [Execution_Policies के बारे में (PSExecutionPolicyPreference)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies)

{{#include ../../../banners/hacktricks-training.md}}
