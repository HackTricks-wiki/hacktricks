# <span class="translation-source-anchor" id="macos-net-applications-injection"></span>Ін’єкція в застосунки .NET для macOS

{{#include ../../../banners/hacktricks-training.md}}

**Це короткий огляд допису [https://blog.xpnsec.com/macos-injection-via-third-party-frameworks/](https://blog.xpnsec.com/macos-injection-via-third-party-frameworks/). Щоб дізнатися більше, перегляньте його!**<sup>[[1]](#references)</sup>

## `DOTNET_STARTUP_HOOKS`

У .NET Core 3.0 і новіших версіях підтримується змінна середовища `DOTNET_STARTUP_HOOKS`. Кожен шлях має вказувати на керовану збірку з глобальним типом `StartupHook`, що містить метод `public static void Initialize()`. Середовище виконання завантажує збірки та синхронно викликає їхні ініціалізатори перед точкою входу застосунку `Main`, що за наявності контролю над середовищем і доступної для читання DLL дає змогу виконувати код безпосередньо перед запуском програми.<sup>[[2]](#references)</sup>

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

Збірка хуків запуску має бути сумісною із середовищем виконання та залежностями застосунку. Відносні шляхи з роздільниками каталогів відхиляються; використовуйте абсолютний шлях або ім’я збірки, яке можна розпізнати в контексті завантаження за замовчуванням. У застосунках із тримінгом хуки запуску вимкнені за замовчуванням, а власні нативні хости можуть безпосередньо задавати властивості середовища виконання замість успадкування їх зі змінних середовища.<sup>[[2]](#references)</sup>

Захисні засоби запуску мають очищати `DOTNET_STARTUP_HOOKS`, унеможливлювати несанкціонований запис до шляхів застосунків і спільних збірок, а також окремо тестувати автономні розгортання та розгортання з тримінгом.

## Налагодження .NET Core <a href="#net-core-debugging" id="net-core-debugging"></a>

### <span class="translation-source-anchor" id="establishing-a-debugging-session"></span>**Встановлення сеансу налагодження** <a href="#net-core-debugging" id="net-core-debugging"></a>

Обробкою обміну даними між налагоджувачем і програмою, яку налагоджують, у .NET керує [**dbgtransportsession.cpp**](https://github.com/dotnet/runtime/blob/0633ecfb79a3b2f1e4c098d1dd0166bc1ae41739/src/coreclr/debug/shared/dbgtransportsession.cpp). Цей компонент створює два іменовані канали для кожного процесу .NET, як показано в [dbgtransportsession.cpp#L127](https://github.com/dotnet/runtime/blob/0633ecfb79a3b2f1e4c098d1dd0166bc1ae41739/src/coreclr/debug/shared/dbgtransportsession.cpp#L127), які ініціюються через [twowaypipe.cpp#L27](https://github.com/dotnet/runtime/blob/0633ecfb79a3b2f1e4c098d1dd0166bc1ae41739/src/coreclr/debug/debug-pal/unix/twowaypipe.cpp#L27). Ці канали мають суфікси **`-in`** і **`-out`**.

Переглянувши каталог **`$TMPDIR`** користувача, можна знайти FIFO-канали для налагодження застосунків .NET.

За керування обміном даними з налагоджувачем відповідає [**DbgTransportSession::TransportWorker**](https://github.com/dotnet/runtime/blob/0633ecfb79a3b2f1e4c098d1dd0166bc1ae41739/src/coreclr/debug/shared/dbgtransportsession.cpp#L1259). Щоб розпочати новий сеанс налагодження, налагоджувач має надіслати повідомлення через канал `out`, яке починається зі структури `MessageHeader`, описаної у вихідному коді .NET:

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

Щоб запросити новий сеанс, цю структуру заповнюють так: задають тип повідомлення `MT_SessionRequest` і поточну версію протоколу:

```c
static const DWORD kCurrentMajorVersion = 2;
static const DWORD kCurrentMinorVersion = 0;

// Configure the message type and version
sSendHeader.m_eType = MT_SessionRequest;
sSendHeader.TypeSpecificData.VersionInfo.m_dwMajorVersion = kCurrentMajorVersion;
sSendHeader.TypeSpecificData.VersionInfo.m_dwMinorVersion = kCurrentMinorVersion;
sSendHeader.m_cbDataBlock = sizeof(SessionRequestData);
```

Потім цей заголовок надсилають цільовому процесу за допомогою системного виклику `write`, а за ним — структуру `sessionRequestData`, що містить GUID сеансу:

```c
write(wr, &sSendHeader, sizeof(MessageHeader));
memset(&sDataBlock.m_sSessionID, 9, sizeof(SessionRequestData));
write(wr, &sDataBlock, sizeof(SessionRequestData));
```

Операція читання з каналу `out` підтверджує успішне встановлення сеансу налагодження або повідомляє про помилку:

```c
read(rd, &sReceiveHeader, sizeof(MessageHeader));
```

## <span class="translation-source-anchor" id="reading-memory"></span>Читання пам’яті

Після встановлення сеансу налагодження пам’ять можна читати за допомогою типу повідомлення [`MT_ReadMemory`](https://github.com/dotnet/runtime/blob/f3a45a91441cf938765bafc795cbf4885cad8800/src/coreclr/src/debug/shared/dbgtransportsession.cpp#L1896). Функцію readMemory описано нижче; вона виконує необхідні дії для надсилання запиту на читання та отримання відповіді:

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

Повна демонстрація працездатності концепції (POC) доступна [тут](https://gist.github.com/xpn/95eefc14918998853f6e0ab48d9f7b0b).

## <span class="translation-source-anchor" id="writing-memory"></span>Запис у пам’ять

Так само дані можна записати в пам’ять за допомогою функції `writeMemory`. Для цього потрібно встановити тип повідомлення `MT_WriteMemory`, указати адресу й довжину даних, а потім надіслати дані:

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

Відповідний POC доступний [тут](https://gist.github.com/xpn/7c3040a7398808747e158a25745380a5).

## Виконання коду .NET Core <a href="#net-core-code-execution" id="net-core-code-execution"></a>

Щоб виконати код, потрібно знайти ділянку пам’яті з дозволами rwx. Це можна зробити за допомогою команди vmmap -pages:

```bash
vmmap -pages [pid]
vmmap -pages 35829 | grep "rwx/rwx"
```

Потрібно знайти місце, де можна перезаписати вказівник на функцію. У .NET Core для цього можна використати **таблицю динамічних функцій (DFT)**. Ця таблиця, описана в [`jithelpers.h`](https://github.com/dotnet/runtime/blob/6072e4d3a7a2a1493f514cdf4be75a3d56580e84/src/coreclr/src/inc/jithelpers.h), використовується середовищем виконання для допоміжних функцій JIT-компіляції.

У системах x64 можна скористатися пошуком сигнатур, щоб знайти посилання на символ `_hlpDynamicFuncTable` у `libcorclr.dll`.

Функція налагоджувача `MT_GetDCB` надає корисну інформацію, зокрема адресу допоміжної функції `m_helperRemoteStartAddr`, яка вказує на розташування `libcorclr.dll` у пам’яті процесу. Цю адресу використовують, щоб почати пошук DFT і перезаписати вказівник на функцію адресою шеллкоду.

Повний код POC для ін’єкції в PowerShell доступний [тут](https://gist.github.com/xpn/b427998c8b3924ab1d63c89d273734b6).

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Адам Честер (xpnsec) — ін’єкція в macOS через сторонні фреймворки](https://blog.xpnsec.com/macos-injection-via-third-party-frameworks/)
- [2] [Проєктування хука запуску хоста середовища виконання .NET](https://github.com/dotnet/runtime/blob/main/docs/design/features/host-startup-hook.md)

{{#include ../../../banners/hacktricks-training.md}}
