# <span class="translation-source-anchor" id="admin-protection-bypasses-via-uiaccess"></span>Обилажење заштите администратора путем UIAccess-а

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Pregled
- Windows AppInfo излаже интерну путању `RAiLaunchAdminProcess` која се користи за покретање апликација са UIAccess-ом ради приступачности. UIAccess омогућава одабраним процесима интеракцију преко граница изолације корисничког интерфејса (UIPI); то није опште заобилажење свих безбедносних граница процеса.<sup>[[1]](#references)[[3]](#references)</sup>
- Непосредно омогућавање UIAccess-а захтева `NtSetInformationToken(TokenUIAccess)` уз **SeTcbPrivilege**, па се позиваоци са ниским привилегијама ослањају на сервис. Сервис проверава циљну бинарну датотеку на три начина пре постављања UIAccess-а:
  - Уграђени манифест садржи `uiAccess="true"`.
  - Потписана било којим сертификатом коме се верује у основном складишту сертификата локалног рачунара (без захтева за EKU или Microsoft).
  - Смештена на путањи на системском диску којој могу да приступе само администратори (нпр. `C:\Windows`, `C:\Windows\System32`, `C:\Program Files`, уз изузетак одређених потпутања у које може да се уписује).
- `RAiLaunchAdminProcess` не приказује упит за потврду при покретању UIAccess-а (иначе алатке за приступачност не би могле да управљају упитом).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="token-shaping-and-integrity-levels"></span>Обликовање токена и нивои интегритета
- Ако провере успеју, AppInfo **копира токен позиваоца**, омогућава UIAccess и подиже ниво интегритета (IL):
  - Корисник са ограниченим администраторским правима (корисник је члан групе Administrators, али ради са филтрираним правима) ➜ **висок IL**.
  - Корисник који није администратор ➜ IL се повећава за **+16 нивоа** , највише до **високог** (System IL се никада не додељује).
  - Ако токен позиваоца већ има UIAccess, IL остаје непромењен.
- Трик са „чегртаљком“: процес са UIAccess-ом може да онемогући UIAccess за себе, поново се покрене преко `RAiLaunchAdminProcess` и добије још једно повећање IL-а за +16. Прелазак са средњег на висок ниво захтева 255 поновних покретања (приметно је, али функционише).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-uiaccess-enables-an-admin-protection-escape"></span>Зашто UIAccess омогућава заобилажење заштите администратора
- UIAccess омогућава процесу са нижим IL-ом да шаље поруке прозорима са вишим IL-ом (заобилазећи UIPI филтере). При **једнаком IL-у**, класични механизми корисничког интерфејса, као што је `SetWindowsHookEx`, **омогућавају убацивање кода и учитавање DLL-ова** у било који процес који поседује прозор (укључујући **прозоре само за поруке** које користи COM). 
- Заштита администратора нечујно покреће процес са UIAccess-ом под **идентитетом корисника са ограниченим правима** , али са **високим IL-ом**. Када се произвољан код покрене унутар тог процеса са UIAccess-ом и високим IL-ом, нападач може да убаци код у друге процесе са високим IL-ом на радној површини (чак и оне који припадају другим корисницима), чиме нарушава предвиђено раздвајање.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hwnd-to-process-handle-primitive-getprocesshandlefromhwnd--ntusergetwindowprocesshandle"></span>Примитив за добијање ручке процеса из HWND-а (`GetProcessHandleFromHwnd` / `NtUserGetWindowProcessHandle`)
- У Windows-у 10 верзије 1803 и новијим, API је премештен у Win32k (`NtUserGetWindowProcessHandle`) и може да отвори ручку процеса користећи `DesiredAccess` који је навео позивалац. Путања у језгру користи `ObOpenObjectByPointer(..., KernelMode, ...)`, чиме се заобилазе уобичајене провере приступа у корисничком режиму.<sup>[[2]](#references)</sup>
- Практични предуслови: циљни прозор мора да буде на истој радној површини, а UIPI провере морају да прођу. Раније је позивалац са UIAccess-ом могао да заобиђе неуспех UIPI провере и ипак добије ручку у режиму језгра (исправљено у оквиру CVE-2023-41772).
- Историјски утицај: ручка прозора постала је **могућност приступа** ресурсима процеса, као што су `PROCESS_DUP_HANDLE`, `PROCESS_VM_READ`, `PROCESS_VM_WRITE` или `PROCESS_VM_OPERATION`, које позивалац иначе не би могао да добије. Пре објављених исправки, ово је могло да премости границе између окружења са ограниченим приступом и заштићених процеса када је циљни процес излагао прозор, укључујући прозор само за поруке.<sup>[[2]](#references)</sup>
- Практичан ток злоупотребе: набројати или пронаћи HWND-ове (нпр. `EnumWindows`/`FindWindowEx`), утврдити PID власничког процеса (`GetWindowThreadProcessId`), позвати `GetProcessHandleFromHwnd`, а затим користити добијени хендл за примитиве за читање/писање меморије или отмицу кода.
- Понашање након исправке: UIAccess више не омогућава отварање у режиму језгра при неуспеху UIPI-ја, а дозвољена права приступа ограничена су на скуп застарелих hook-ова; Windows 11 24H2 додаје провере заштите процеса и безбедније путање које се укључују заставицом функције. Онемогућавање UIPI-ја на нивоу система (`EnforceUIPI=0`) слаби ове заштите.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="secure-directory-validation-weaknesses-appinfo-aichecksecureapplicationdirectory"></span>Слабости у провери безбедних директоријума (AppInfo `AiCheckSecureApplicationDirectory`)
AppInfo разрешава наведену путању помоћу `GetFinalPathNameByHandle`, а затим примењује **провере низа за дозвољавање/одбијање** у односу на хардкодиране коренске путање и изузетке. Из овако поједностављене провере произлази више класа заобилажења:
- **Именовани токови директоријума**: Изузете директоријуме у које је могуће уписивати (нпр. `C:\Windows\tracing`) могуће је заобићи именованим током на самом директоријуму, нпр. `C:\Windows\tracing:file.exe`. Провере низа виде `C:\Windows\` и не уочавају изузету поддиректоријумску путању.
- **Датотека/директоријум у који је могуће уписивати, унутар дозвољеног корена**: `CreateProcessAsUser` **не захтева наставак `.exe`**. Преписивање било које датотеке у коју је могуће уписивати, унутар дозвољеног корена, извршним садржајем функционише; такође, копирање потписане EXE датотеке `uiAccess="true"` у било који поддиректоријум у који је могуће уписивати (нпр. заостале датотеке после ажурирања као што је `Tasks_Migrated`, ако постоји) омогућава јој да прође проверу безбедне путање.
- **MSIX у `C:\Program Files\WindowsApps` (исправљено)**: Корисници који нису администратори могли су да инсталирају потписане MSIX пакете смештене у `WindowsApps`, који није био изузет. Паковање бинарне датотеке UIAccess у MSIX, а затим њено покретање преко `RAiLaunchAdminProcess`, омогућавало је добијање **процеса UIAccess са високим IL-ом без приказа упита**. Microsoft је ублажио проблем тако што је изузео ову путању; сама ограничена MSIX могућност `uiAccess` већ захтева инсталацију од стране администратора.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attack-workflow-high-il-without-a-prompt"></span>Ток напада (високи IL без упита)
1. Набавите/изградите **потписану бинарну датотеку UIAccess** (манифест `uiAccess="true"`). За реалистичну процену тестирајте са материјалом за успостављање поверења и путањама изричито одобреним за лабораторију; немојте додавати сертификат нападача у складиште корена локалне машине на продукционом рачунару.
2. Сместите је на место које AppInfo прихвата на основу листе дозвољених путања (или злоупотребите гранични случај провере путање/артефакт у који је могуће уписивати, као горе).
3. Позовите `RAiLaunchAdminProcess` да је покренете **нечујно** са UIAccess-ом и повишеним IL-ом.
4. Из тог упоришта са високим IL-ом циљајте други процес са високим IL-ом на радној површини помоћу **window hook-ова/убацивања DLL-а** или других примитива истог IL-а да бисте у потпуности компромитовали администраторски контекст.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enumerating-candidate-writable-paths"></span>Проналажење потенцијалних путања у које је могуће уписивати
Покрените PowerShell помоћну скрипту да бисте открили објекте у које је могуће уписивати/које је могуће преписати унутар номинално безбедних корена, из перспективе изабраног токена:<sup>[[1]](#references)</sup>

```powershell
$paths = "C:\\Windows","C:\\Program Files","C:\\Program Files (x86)"
Get-AccessibleFile -Win32Path $paths -Access Execute,WriteData `
  -DirectoryAccess AddFile -Recurse -ProcessId <PID>
```

- Покрените као администратор ради ширег увида; поставите `-ProcessId` на процес са ниским привилегијама да бисте опонашали приступ тог токена.
- Ручно филтрирајте резултате да бисте изузели познате забрањене поддиректоријуме пре употребе потенцијалних путања са `RAiLaunchAdminProcess`.

## <span class="translation-source-anchor" id="related"></span>Повезано

LPE услед ширења регистра приступачности на безбедну радну површину (RegPwn):

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Заобилажење заштите администратора злоупотребом UI Access-а](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [Детаљан преглед функције GetProcessHandleFromHwnd (GPHFH)](https://projectzero.google/2026/02/gphfh-deep-dive.html)
- [3] [Microsoft Learn — aplikacije UIAccess](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works#uiaccess-applications)

{{#include ../../banners/hacktricks-training.md}}
