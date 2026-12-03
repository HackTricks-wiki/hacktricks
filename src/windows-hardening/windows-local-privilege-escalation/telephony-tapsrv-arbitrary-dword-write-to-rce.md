# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Telephony tapsrv: произвољно уписивање DWORD вредности до RCE-а (режим TAPI сервера)

{{#include ../../banners/hacktricks-training.md}}

Када је услуга Windows Telephony (TapiSrv, `tapisrv.dll`) конфигурисана као **TAPI сервер**, она излаже **MSRPC интерфејс `tapsrv` преко именоване цеви `\pipe\tapsrv`** SMB клијентима који су се аутентификовали. CVE-2026-20931 у асинхроној испоруци догађаја омогућава нападачу да наводни руковалац mailslot-а претвори у **контролисани упис од 4 бајта у постојећу датотеку у коју може да уписује `NETWORK SERVICE`**. Објављени ланац напада преписује листу администратора телефоније, затим долази до учитавања DLL-а које је дозвољено само администратору и извршава код као `NETWORK SERVICE`.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>Napadna površina

- **Даљинска изложеност само када је омогућено**: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` мора да дозвољава дељење (или да буде конфигурисано преко `TapiMgmt.msc` / `tcmsetup /c <server>`). Подразумевано, `tapsrv` је доступан само локално.
- Интерфејс: MS-TRP (`tapsrv`) преко **SMB именоване цеви**, па су нападачу потребни важећи SMB акредитиви.
- Налог услуге: `NETWORK SERVICE` (ручно покретање, на захтев).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>Примитив: забуна око путање mailslot-а → произвољан упис DWORD вредности
- `ClientAttach(pszDomainUser, pszMachine, ...)` иницијализује асинхрону испоруку догађаја. У режиму преузимања услуга ради следеће:
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  без провере да ли је `pszDomainUser` путања до mailslot-а (`\\*\MAILSLOT\...`). Прихвата се било која **постојећа путања система датотека** у коју може да уписује `NETWORK SERVICE`.
- При сваком упису асинхроног догађаја у отворени руковалац уписује се једна **`DWORD` = `InitContext`** вредност (под контролом нападача у наредном захтеву `Initialize`), што омогућава **упис произвољног садржаја на произвољну локацију (4 бајта)**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>Присиљавање детерминистичких уписа
1. **Отворите циљну датотеку**: позовите `ClientAttach` са `pszDomainUser = <existing writable path>` (нпр. `C:\Windows\TAPI\tsec.ini`).
2. За сваку вредност `DWORD` коју треба уписати, извршите овај RPC низ позива према `ClientRequest`:
   - `Initialize` (`Req_Func 47`): подесите `InitContext = <4-byte value>` и `pszModuleName = DIALER.EXE` (или други модул на врху листе приоритета за корисника).
   - `LRegisterRequestRecipient` (`Req_Func 61`): `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1` (региструје линијску апликацију и поново израчунава примаоца са највишим приоритетом).
   - `TRequestMakeCall` (`Req_Func 121`): приморава `NotifyHighestPriorityRequestRecipient` да генерише асинхрони догађај.
   - `GetAsyncEvents` (`Req_Func 0`): преузима догађај из реда и довршава упис.
   - Поново позовите `LRegisterRequestRecipient` са `bEnable = 0` (одјава).
   - Позовите `Shutdown` (`Req_Func 86`) да бисте уклонили линијску апликацију.
- Контрола приоритета: прималац са „највишим приоритетом“ бира се поређењем вредности `pszModuleName` са `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` (чита се уз опонашање клијента). Ако је потребно, додајте име свог модула помоћу `LSetAppPriority` (`Req_Func 69`).
- Датотека **мора већ да постоји** јер се користи `OPEN_EXISTING`. Уобичајене датотеке у које може да уписује `NETWORK SERVICE`: `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>Од уписа DWORD вредности до RCE-а унутар TapiSrv
1. **Доделите себи Telephony „admin“**: циљајте `C:\Windows\TAPI\tsec.ini` и додајте `[TapiAdministrators]\r\n<DOMAIN\\user>=1` помоћу четворобајтних уписа описаних изнад. Покрените **нову** сесију (`ClientAttach`) да би услуга поново прочитала INI датотеку и поставила `ptClient->dwFlags |= 9` за ваш налог.
2. **Учитавање DLL-а само за администраторе**: пошаљите `GetUIDllName` са `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID` и наведите путању преко `dwProviderFilenameOffset`. За администраторе, услуга извршава `LoadLibrary(path)`, а затим позива извоз `TSPI_providerUIIdentify`:
   - Ради са UNC путањама до стварног Windows SMB дељеног ресурса; неки нападачки SMB сервери не успевају са грешком `ERROR_SMB_GUEST_LOGON_BLOCKED`.
   - Алтернатива: полако упишите локални DLL користећи исти примитив за упис у блоковима од 4 бајта, па га учитајте.
3. **Корисни терет**: извоз се извршава под налогом `NETWORK SERVICE`. Минимални DLL може да покрене `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` и врати вредност различиту од нуле (нпр. `0x1337`), па ће услуга уклонити DLL, чиме се потврђује извршавање.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>Напомене о ојачавању безбедности и откривању
- Инсталирајте Microsoft безбедносну исправку за CVE-2026-20931. Независно од тога, онемогућите режим TAPI сервера ако није неопходан и блокирајте даљински приступ каналу `\pipe\tapsrv`.
- Проверите простор имена mailslot-а (`\\*\MAILSLOT\`) пре отварања путања које је доставио клијент.
- Ограничите ACL дозволе за `C:\Windows\TAPI\tsec.ini` и пратите измене; подесите упозорење за позиве функције `GetUIDllName` којима се учитавају путање које нису подразумеване.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Ко је на вези? Искоришћавање RCE рањивости у Windows Telephony Service-у (CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Microsoft центар за безбедносни одговор — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
