# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Аналіз журналу подій Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>Розташування журналів і засоби перегляду

Залежно від постачальника, події Windows можуть містити:

- Що сталося
- Позначку часу `TimeCreated`, яку потрібно тлумачити з урахуванням схеми події та часового контексту хоста
- Залучених користувачів
- Залучені хости (ім’я хоста, IP-адреса)
- Активи, до яких здійснювався доступ (файли, папки, принтери або служби).<sup>[[6]](#references)</sup>

До Windows Vista журнали подій зазвичай використовували застарілий двійковий формат і зберігалися в `C:\Windows\System32\config`; у Vista та новіших версіях використовується формат журналу подій Windows, зазвичай у `C:\Windows\System32\winevt\Logs`, де файли `.evtx` містять дані подій, представлені у форматі XML.<sup>[[3]](#references)[[4]](#references)</sup>

У реєстрі SYSTEM зберігаються налаштування каналів у розділі **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, зокрема налаштований шлях до файлу та параметри зберігання.<sup>[[4]](#references)</sup>

Переглядати їх можна за допомогою засобу «Перегляд подій Windows» (**`eventvwr.msc`**) або таких інструментів, як [**Event Log Explorer**](https://eventlogxp.com) та [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Розуміння журналювання подій безпеки Windows

У Vista та пізніших версіях канал Security зазвичай зберігається в `C:\Windows\System32\winevt\Logs\Security.evtx`. Максимальний розмір і політику зберігання можна налаштувати; за циклічного журналювання старіші записи можуть бути перезаписані, коли файл досягне встановленого обмеження. Канал може реєструвати події автентифікації, завершення сеансу, призначення привілеїв, політики аудиту та доступу до об’єктів, якщо відповідний аудит увімкнено.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Основні ідентифікатори подій автентифікації користувачів:

- **Ідентифікатор події 4624**: успішний вхід облікового запису.<sup>[[7]](#references)</sup>
- **Ідентифікатор події 4625**: невдала спроба входу в обліковий запис.<sup>[[8]](#references)</sup>
- **Ідентифікатор події 4634**: сеанс входу завершено.<sup>[[9]](#references)</sup>
- **Ідентифікатор події 4647**: користувач ініціював вихід із системи.<sup>[[10]](#references)</sup>
- **Ідентифікатор події 4672**: новому входу призначено спеціальні привілеї; це типово для системних облікових записів і облікових записів адміністратора, тому саме по собі не є доказом зловмисної діяльності.<sup>[[11]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Типи входу, які зазвичай реєструються в подіях 4624, 4625, 4634 і 4647:

- **Інтерактивний (2)**: інтерактивний вхід до системи на локальному комп’ютері.
- **Мережевий (3)**: доступ до спільного ресурсу.
- **Пакетний (4)**: вхід до системи для пакетного процесу.
- **Служба (5)**: вхід до системи для служби.
- **Розблокування (7)**: розблокування робочої станції.
- **NetworkCleartext (8)**: мережевий вхід до системи, під час якого облікові дані передаються пакету автентифікації у відкритому вигляді.
- **NewCredentials (9)**: вхід до системи з наданими альтернативними обліковими даними для вихідних підключень.
- **RemoteInteractive (10)**: вхід до системи через віддалений робочий стіл або служби терміналів.
- **CachedInteractive (11)**: інтерактивний вхід до системи з використанням кешованих облікових даних домену.
- **CachedRemoteInteractive (12)**: кешований віддалений інтерактивний вхід до системи.
- **CachedUnlock (13)**: Розблокування з використанням кешованих облікових даних.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Коди стану та підстану для EventID 4625:

- **0xC0000064**: такого користувача не існує.
- **0xC000006A**: правильне ім’я користувача, але неправильний пароль.
- **0xC0000234**: обліковий запис заблоковано.
- **0xC0000072**: обліковий запис вимкнено.
- **0xC000006F**: вхід до системи поза дозволеним часом.
- **0xC0000070**: порушення обмеження на робочу станцію.
- **0xC0000193**: строк дії облікового запису минув.
- **0xC0000071**: строк дії пароля минув.
- **0xC0000133**: різниця в часі між клієнтом і сервером надто велика.
- **0xC0000224**: обліковий запис має змінити пароль.
- **0xC0000225**: `STATUS_NOT_FOUND`; сам по собі цей код не вказує на системну помилку чи атаку.
- **0xC000015B**: Обліковому запису не надано запитаний тип входу.<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>Ідентифікатор події 4616:

- **Зміна часу**: системний час було змінено. Багато подій відображають звичайне коригування часу службою синхронізації, тому перш ніж вважати це втручанням, зіставте дані про ініціатора та джерело часу.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>Ідентифікатори подій 12, 13, 1074, 6005, 6006, 6008 і 6009:

- **Контекст живлення та служб**: подія 12 фіксує запуск ОС, 13 — завершення роботи ОС, 1074 — заплановане завершення роботи або перезапуск, 6008 свідчить про неочікуване завершення роботи, а 6009 фіксує версію Windows під час завантаження. Події 6005 і 6006 відповідно вказують на запуск і зупинку служби журналу подій; самі по собі вони не є доказом завантаження та завершення роботи ОС.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>Ідентифікатор події 1102:

- **Видалення журналу**: подія 1102 фіксує очищення журналу аудиту безпеки; з’ясуйте, хто це зробив, і перевірте пов’язані події, а не робіть висновок про намір лише на підставі цієї події.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>Ідентифікатори подій для відстеження USB-пристроїв:

- **20001 / 20003**: події встановлення пристрою `UserPnp`, які можуть допомогти встановити факт першого використання або встановлення.
- **10000 / 10100**: події `DriverFrameworks-UserMode`, що можуть супроводжувати активність пристрою.
- **Ідентифікатор події 112**: активність `DeviceSetupManager/Admin`, що може містити часові мітки, пов’язані з підключенням пристрою.
- Значення постачальника, каналу та події залежать від версії Windows; перш ніж визначати їхнє значення, перевірте назву постачальника та дані події.<sup>[[16]](#references)</sup>

Практичні приклади типів входу й пов’язаних із ними облікових даних дивіться в [детальному посібнику Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[17]](#references)</sup>

Деталі події, зокрема тип входу, стан, підстан, вихідна адреса та поля процесу, дають контекст для події з ідентифікатором 4625; код стану або повторювана схема невдалих спроб — це підказка для розслідування, а не остаточний висновок.<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Відновлення подій Windows

Оскільки журнали подій зазвичай циклічні, записи, перезаписані засобом ведення журналу, можуть бути невідновними. Перш ніж взаємодіяти з активною системою, створіть криміналістичний образ або робочу копію; використовуйте перевірений аналізатор або засіб відновлення даних, як-от **Bulk_extractor** , лише після того, як переконаєтеся, що ця версія інструмента підтримує цільові дані `.evtx`, і не від’єднуйте систему, що працює, лише заради спроби відновити події.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Виявлення поширених атак за подіями Windows

Практичний довідник з ідентифікаторів подій див. за наявним посиланням [Red Team Recipe](https://redteamrecipe.com/event-codes/); приклади в ньому слід перевірити за наведеною вище документацією постачальника.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Атаки методом перебору

Зіставте повторні невдалі спроби входу з ідентифікатором події 4625 із подальшим успішним входом 4624, типом входу, станом, джерелом та контекстом облікового запису; така послідовність є приводом для розслідування, а не доказом атаки.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Зміна часу

Подія з ідентифікатором 4616 фіксує зміну системного часу, що може ускладнити аналіз часової шкали; порівняйте її з даними служби синхронізації часу та відомостями про хост.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Відстеження USB-пристроїв

Ідентифікатори подій USB залежать від постачальника; зіставте `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 і `DeviceSetupManager/Admin` 112 з [SetupAPI](README.md#setupapi) та [артефактами реєстру](interesting-windows-registry-keys.md#usb-information).<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Події живлення системи

Використовуйте 12/13/1074/6008/6009 для контексту запуску ОС, вимкнення, перезапуску й неочікуваного зникнення живлення; 6005/6006 позначають запуск/зупинку служби журналу подій.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Видалення журналу

Подія безпеки з ідентифікатором 1102 фіксує очищення журналу аудиту безпеки; її слід зіставити з відповідним обліковим записом і процесом.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>Пов’язані артефакти Windows

Для доказів файлової системи, програм і реєстру скористайтеся [каталогом артефактів Windows](README.md#choose-by-evidence-type).

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [криміналістичні інструменти Еріка Циммермана](https://ericzimmerman.github.io/#!index.md)
- [2] [записи журналу встановлення пристроїв SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [формат файлу журналу подій](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [розділ реєстру Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [властивість події TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [подія 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [подія 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [подія 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [подія 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [подія 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: значення NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [подія 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [усунення проблем із неочікуваними перезавантаженнями за допомогою системних журналів подій](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [усунення проблем із вимкненням, що триває](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [криміналістичний аналіз USB-накопичувачів у Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [чудові типи входу в Windows](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [Огляд журналу подій](https://eventlogxp.com)
- [19] [Подія 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
