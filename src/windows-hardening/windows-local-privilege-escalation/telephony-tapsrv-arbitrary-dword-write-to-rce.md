# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Довільний запис DWORD через Telephony tapsrv до RCE (режим сервера TAPI)

{{#include ../../banners/hacktricks-training.md}}

Коли службу телефонії Windows (TapiSrv, `tapisrv.dll`) налаштовано як **сервер TAPI**, вона надає автентифікованим клієнтам SMB доступ до інтерфейсу MSRPC **`tapsrv` через іменований канал `\pipe\tapsrv`** . Уразливість CVE-2026-20931 в асинхронній доставці подій дає змогу зловмиснику перетворити нібито дескриптор mailslot на **контрольований 4-байтовий запис у наявний файл, доступний для запису `NETWORK SERVICE`**. Опублікований ланцюжок атак перезаписує список адміністраторів телефонії, а потім дає змогу завантажити DLL, доступну лише адміністраторам, і виконати код від імені `NETWORK SERVICE`.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>Поверхня атаки

- **Віддалений доступ можливий лише за ввімкненого спільного доступу**: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` має дозволяти спільний доступ (або його потрібно налаштувати через `TapiMgmt.msc` / `tcmsetup /c <server>`). За замовчуванням `tapsrv` доступний лише локально.
- Інтерфейс: MS-TRP (`tapsrv`) через **іменований канал SMB**, тому зловмиснику потрібні дійсні облікові дані SMB.
- Обліковий запис служби: `NETWORK SERVICE` (запуск вручну, на вимогу).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>Примітив: плутанина зі шляхом mailslot → довільний запис DWORD
- `ClientAttach(pszDomainUser, pszMachine, ...)` ініціалізує асинхронну доставку подій. У режимі отримання служба виконує:
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  не перевіряючи, чи є `pszDomainUser` шляхом mailslot (`\\*\MAILSLOT\...`). Приймається будь-який **наявний шлях у файловій системі** , доступний для запису `NETWORK SERVICE`.
- Кожен асинхронний запис події зберігає один **`DWORD` = `InitContext`** (контрольований зловмисником у наступному запиті `Initialize`) у відкритий дескриптор, забезпечуючи **запис за довільною адресою довільних даних (4 байти)**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>Забезпечення детермінованих записів
1. **Відкрити цільовий файл**: викликати `ClientAttach` із `pszDomainUser = <existing writable path>` (наприклад, `C:\Windows\TAPI\tsec.ini`).
2. Для кожного `DWORD`, який потрібно записати, виконайте таку послідовність RPC-запитів до `ClientRequest`:
   - `Initialize` (`Req_Func 47`): установити `InitContext = <4-byte value>` і `pszModuleName = DIALER.EXE` (або інший модуль із верхніх позицій списку пріоритетів користувача).
   - `LRegisterRequestRecipient` (`Req_Func 61`): `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1` (реєструє програму лінії та повторно визначає одержувача з найвищим пріоритетом).
   - `TRequestMakeCall` (`Req_Func 121`): примусово викликає `NotifyHighestPriorityRequestRecipient`, генеруючи асинхронну подію.
   - `GetAsyncEvents` (`Req_Func 0`): вилучити з черги / завершити запис.
   - Знову викликати `LRegisterRequestRecipient` із `bEnable = 0` (скасувати реєстрацію).
   - `Shutdown` (`Req_Func 86`) — завершити роботу програми лінії.
- Керування пріоритетом: одержувача з «найвищим пріоритетом» вибирають, порівнюючи `pszModuleName` із `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` (читання відбувається під час імітації клієнта). За потреби додайте назву свого модуля через `LSetAppPriority` (`Req_Func 69`).
- Файл **має вже існувати** , оскільки використовується `OPEN_EXISTING`. Типові файли, доступні для запису `NETWORK SERVICE`: `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>Від запису DWORD до RCE у TapiSrv
1. **Надайте собі права «адміністратора» телефонії**: виберіть `C:\Windows\TAPI\tsec.ini` і допишіть `[TapiAdministrators]\r\n<DOMAIN\\user>=1` за допомогою описаних вище 4-байтових записів. Почніть **новий** сеанс (`ClientAttach`), щоб служба повторно прочитала INI-файл і встановила `ptClient->dwFlags |= 9` для вашого облікового запису.
2. **Завантаження DLL лише для адміністраторів**: надішліть `GetUIDllName` із `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID` і вкажіть шлях через `dwProviderFilenameOffset`. Для адміністраторів служба виконує `LoadLibrary(path)`, а потім викликає експортовану функцію `TSPI_providerUIIdentify`:
   - Працює з UNC-шляхами до справжнього спільного ресурсу Windows SMB; деякі SMB-сервери зловмисників не працюють і повертають `ERROR_SMB_GUEST_LOGON_BLOCKED`.
   - Альтернатива: повільно записати локальну DLL за допомогою того самого примітиву 4-байтового запису, а потім завантажити її.
3. **Корисне навантаження**: експортована функція виконується від імені `NETWORK SERVICE`. Мінімальна DLL може запустити `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` і повернути ненульове значення (наприклад, `0x1337`), щоб служба вивантажила DLL, підтвердивши виконання.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>Заходи захисту / примітки щодо виявлення
- Установіть оновлення безпеки Microsoft для CVE-2026-20931. Окремо вимкніть режим сервера TAPI, якщо він не потрібен, і заблокуйте віддалений доступ до `\pipe\tapsrv`.
- Перед відкриттям шляхів, наданих клієнтом, перевіряйте простір імен mailslot (`\\*\MAILSLOT\`).
- Обмежте ACL для `C:\Windows\TAPI\tsec.ini` і відстежуйте зміни; налаштуйте сповіщення про виклики `GetUIDllName`, що завантажують нестандартні шляхи.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Хто на лінії? Експлуатація RCE у службі телефонії Windows (CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Центр реагування на загрози безпеці Microsoft — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
