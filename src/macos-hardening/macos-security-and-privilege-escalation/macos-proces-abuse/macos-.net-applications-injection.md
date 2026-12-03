# <span class="translation-source-anchor" id="macos-net-applications-injection"></span>Убацивање у .Net апликације за macOS

{{#include ../../../banners/hacktricks-training.md}}

**Ово је сажетак објаве [https://blog.xpnsec.com/macos-injection-via-third-party-frameworks/](https://blog.xpnsec.com/macos-injection-via-third-party-frameworks/). Погледајте је за више детаља!**<sup>[[1]](#references)</sup>

## `DOTNET_STARTUP_HOOKS`

.NET Core 3.0 и новије верзије подржавају променљиву окружења `DOTNET_STARTUP_HOOKS`. Свака путања мора да указује на управљани склоп који садржи глобални тип `StartupHook` са методом `public static void Initialize()`. Хост учитава склопове и синхроно позива њихове иницијализаторе пре улазне тачке апликације `Main`, што омогућава да подешавање окружења и читљива DLL датотека послуже као непосредан механизам за извршавање кода пре главне функције.<sup>[[2]](#references)</sup>

```csharp
// StartupHook.cs — compile as a class-library assembly.
using System.IO;

internal class StartupHook
{
    public static void Initialize()
    {
        File.WriteAllText("/tmp/dotnet-startup-hook-executed", "executed\n");
    }
}
```

```bash
dotnet new classlib -n StartupHookPayload -f net8.0
cp StartupHook.cs StartupHookPayload/Class1.cs
dotnet build StartupHookPayload -c Release

DOTNET_STARTUP_HOOKS="$PWD/StartupHookPayload/bin/Release/net8.0/StartupHookPayload.dll" \
  dotnet /path/to/TargetApplication.dll
```

Склоп куке за покретање мора да буде компатибилан са окружењем за извршавање и зависностима апликације. Релативне путање које садрже сепараторе директоријума се одбијају; користите апсолутну путању или назив склопа који може да се разреши из подразумеваног контекста учитавања. Куке за покретање су подразумевано онемогућене у апликацијама са скраћеним кодом, а прилагођени изворни хостови могу непосредно да задају својства окружења за извршавање уместо да их наслеђују из окружења.<sup>[[2]](#references)</sup>

Заштитни покретачи треба да уклоне `DOTNET_STARTUP_HOOKS`, спрече непоуздане уписе у путање апликације и дељених склопова и засебно тестирају самосталне примене и примене са скраћеним кодом.

## Отклањање грешака у .NET Core-у <a href="#net-core-debugging" id="net-core-debugging"></a>

### <span class="translation-source-anchor" id="establishing-a-debugging-session"></span>**Успостављање сесије за отклањање грешака** <a href="#net-core-debugging" id="net-core-debugging"></a>

Комуникацијом између програма за отклањање грешака и програма у коме се отклањају грешке у .NET-у управља [**dbgtransportsession.cpp**](https://github.com/dotnet/runtime/blob/0633ecfb79a3b2f1e4c098d1dd0166bc1ae41739/src/coreclr/debug/shared/dbgtransportsession.cpp). Ова компонента успоставља два именована канала по .NET процесу, као што се види у [dbgtransportsession.cpp#L127](https://github.com/dotnet/runtime/blob/0633ecfb79a3b2f1e4c098d1dd0166bc1ae41739/src/coreclr/debug/shared/dbgtransportsession.cpp#L127), који се покрећу преко [twowaypipe.cpp#L27](https://github.com/dotnet/runtime/blob/0633ecfb79a3b2f1e4c098d1dd0166bc1ae41739/src/coreclr/debug/debug-pal/unix/twowaypipe.cpp#L27). Ови канали имају наставке **`-in`** и **`-out`**.

У директоријуму **`$TMPDIR`** корисника могу се пронаћи FIFO канали за отклањање грешака у .Net апликацијама.

[**DbgTransportSession::TransportWorker**](https://github.com/dotnet/runtime/blob/0633ecfb79a3b2f1e4c098d1dd0166bc1ae41739/src/coreclr/debug/shared/dbgtransportsession.cpp#L1259) је задужен за управљање комуникацијом од програма за отклањање грешака. Да би започео нову сесију за отклањање грешака, програм за отклањање грешака мора да пошаље поруку кроз канал `out`, која почиње структуром `MessageHeader`, описаном у изворном коду .NET-а:

```c
struct MessageHeader {
    MessageType   m_eType;        // Message type
    DWORD         m_cbDataBlock;  // Size of following data block (can be zero)
    DWORD         m_dwId;         // Message ID from sender
    DWORD         m_dwReplyId;    // Reply-to Message ID
    DWORD         m_dwLastSeenId; // Last seen Message ID by sender
    DWORD         m_dwReserved;   // Reserved for future (initialize to zero)
        union {
            struct {
                DWORD         m_dwMajorVersion;   // Requested/accepted protocol version
                DWORD         m_dwMinorVersion;
            } VersionInfo;
          ...
        } TypeSpecificData;
    BYTE          m_sMustBeZero[8];
}
```

Да би се затражила нова сесија, ова структура се попуњава на следећи начин, тако што се тип поруке поставља на `MT_SessionRequest`, а верзија протокола на тренутну верзију:

```c
static const DWORD kCurrentMajorVersion = 2;
static const DWORD kCurrentMinorVersion = 0;

// Configure the message type and version
sSendHeader.m_eType = MT_SessionRequest;
sSendHeader.TypeSpecificData.VersionInfo.m_dwMajorVersion = kCurrentMajorVersion;
sSendHeader.TypeSpecificData.VersionInfo.m_dwMinorVersion = kCurrentMinorVersion;
sSendHeader.m_cbDataBlock = sizeof(SessionRequestData);
```

Ово заглавље се затим шаље циљном процесу помоћу системског позива `write`, а за њим следи структура `sessionRequestData`, која садржи GUID за сесију:

```c
write(wr, &sSendHeader, sizeof(MessageHeader));
memset(&sDataBlock.m_sSessionID, 9, sizeof(SessionRequestData));
write(wr, &sDataBlock, sizeof(SessionRequestData));
```

Операција читања из канала `out` потврђује да ли је успостављање сесије за отклањање грешака успело или није:

```c
read(rd, &sReceiveHeader, sizeof(MessageHeader));
```

## <span class="translation-source-anchor" id="reading-memory"></span>Читање меморије

Када се успостави сесија за отклањање грешака, меморија се може читати помоћу типа поруке [`MT_ReadMemory`](https://github.com/dotnet/runtime/blob/f3a45a91441cf938765bafc795cbf4885cad8800/src/coreclr/src/debug/shared/dbgtransportsession.cpp#L1896). Функција readMemory је детаљно описана; она обавља неопходне кораке за слање захтева за читање и преузимање одговора:

```c
bool readMemory(void *addr, int len, unsigned char **output) {
// Allocation and initialization
...
// Write header and read response
...
// Read the memory from the debuggee
...
return true;
}
```

Целовит доказ концепта (POC) доступан је [овде](https://gist.github.com/xpn/95eefc14918998853f6e0ab48d9f7b0b).

## <span class="translation-source-anchor" id="writing-memory"></span>Уписивање меморије

Слично томе, меморија се може уписати помоћу функције `writeMemory`. Поступак подразумева постављање типа поруке на `MT_WriteMemory`, навођење адресе и дужине података, а затим слање података:

```c
bool writeMemory(void *addr, int len, unsigned char *input) {
// Increment IDs, set message type, and specify memory location
...
// Write header and data, then read the response
...
// Confirm memory write was successful
...
return true;
}
```

Повезани POC доступан је [овде](https://gist.github.com/xpn/7c3040a7398808747e158a25745380a5).

## Извршавање кода у .NET Core-у <a href="#net-core-code-execution" id="net-core-code-execution"></a>

Да би се извршио код, потребно је пронаћи меморијску област са rwx дозволама, што се може урадити помоћу команде vmmap -pages:

```bash
vmmap -pages [pid]
vmmap -pages 35829 | grep "rwx/rwx"
```

Неопходно је пронаћи место за преписивање показивача на функцију, а у .NET Core-у то се може урадити циљањем на **табелу динамичких функција (DFT)**. Ову табелу, описану у датотеци [`jithelpers.h`](https://github.com/dotnet/runtime/blob/6072e4d3a7a2a1493f514cdf4be75a3d56580e84/src/coreclr/src/inc/jithelpers.h), извршно окружење користи за помоћне функције JIT компилације.

На x64 системима, претрагом потписа може се пронаћи референца на симбол `_hlpDynamicFuncTable` у датотеци `libcorclr.dll`.

Функција за отклањање грешака `MT_GetDCB` пружа корисне информације, укључујући адресу помоћне функције `m_helperRemoteStartAddr`, која указује на локацију датотеке `libcorclr.dll` у меморији процеса. Та адреса се затим користи за покретање претраге DFT-а и преписивање показивача на функцију адресом шелкода.

Цео POC код за убацивање у PowerShell доступан је [овде](https://gist.github.com/xpn/b427998c8b3924ab1d63c89d273734b6).

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Адам Честер (xpnsec) — Убацивање у macOS помоћу оквира независних произвођача](https://blog.xpnsec.com/macos-injection-via-third-party-frameworks/)
- [2] [Дизајн покретачке куке за хостовање .NET окружења за извршавање](https://github.com/dotnet/runtime/blob/main/docs/design/features/host-startup-hook.md)

{{#include ../../../banners/hacktricks-training.md}}
