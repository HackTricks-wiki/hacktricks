# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Тригери служб Windows: перелік та зловживання

{{#include ../../banners/hacktricks-training.md}}

Тригери служб Windows дають змогу диспетчеру служб (SCM) запускати або зупиняти службу за певної умови (наприклад, стає доступною IP-адреса, здійснюється спроба підключення до іменованого каналу або публікується подія ETW). Навіть якщо у вас немає прав SERVICE_START для цільової служби, ви все одно можете запустити її, змусивши спрацювати її тригер.<sup>[[1]](#references)</sup>

На цій сторінці розглянуто зручні для зловмисників способи переліку та прості методи активації поширених тригерів.

> Порада: запуск вбудованої служби з високими привілеями (наприклад, RemoteRegistry, WebClient/WebDAV або EFS) може відкрити нові прослуховувачі RPC/іменованих каналів і створити можливості для подальших ланцюжків зловживань.

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>Перелік тригерів служб

- sc.exe (локально)
  - Перелік тригерів служби: `sc.exe qtriggerinfo <ServiceName>`
- Реєстр (локально)
  - Тригери зберігаються в: `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - Рекурсивне виведення: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- Win32 API (локально)
  - Викличте QueryServiceConfig2 з параметром SERVICE_CONFIG_TRIGGER_INFO (8), щоб отримати SERVICE_TRIGGER_INFO.
    - Документація: QueryServiceConfig2[W/A] та SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- RPC через MS‑SCMR (віддалено)
  - До SCM можна звернутися віддалено, щоб отримати інформацію про тригери за допомогою MS‑SCMR. Цю можливість надає Titanis від TrustedSec: `Scm.exe qtriggers`.
  - Impacket визначає ці структури в msrpc MS-SCMR; за їх допомогою можна реалізувати віддалений запит.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell (масовий перелік)
  - Швидко вивести список усіх служб, для яких доступний ключ `TriggerInfo`:
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell (програмний спосіб)
  - Модуль `NtObjectManager` Джеймса Форшоу надає команду `Get-Win32ServiceTrigger` для аналізу метаданих тригерів без збирання виводу `sc.exe`.

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>Типи тригерів, що становлять особливу цінність, і способи їх активації

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>Тригери кінцевих точок мережі

Вони запускають службу, коли клієнт намагається звернутися до кінцевої точки IPC. Це корисно користувачам із низькими привілеями, оскільки SCM автоматично запустить службу ще до того, як ваш клієнт зможе підключитися.<sup>[[1]](#references)</sup>

- Тригер іменованого каналу
  - Поведінка: спроба підключення клієнта до \\.\pipe\<PipeName> змушує SCM запустити службу, щоб вона почала прослуховувати канал.
  - Активація (PowerShell):
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - Примітка про внутрішню реалізацію: тригери іменованих каналів працюють завдяки `npsvctrig.sys` — файловому мініфільтру, який відстежує спроби відкриття каналів із зареєстрованими іменами-тригерами. Саме тому спроба відкриття може запустити службу ще до того, як сама служба створить канал або почне його прослуховувати.<sup>[[5]](#references)</sup>
  - Див. також: «Імперсонація клієнта іменованого каналу» — зловживання після запуску.

- Тригер кінцевої точки RPC (Endpoint Mapper)
  - Поведінка: запит до Endpoint Mapper (EPM, TCP/135) щодо UUID інтерфейсу, пов’язаного зі службою, змушує SCM запустити її, щоб вона могла зареєструвати свою кінцеву точку.
  - Активація (Impacket):
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>Спеціальні тригери (ETW)

Служба може зареєструвати тригер, пов’язаний із постачальником ETW або його подією. Якщо не налаштовано додаткових фільтрів (ключове слово/рівень/двійкове значення/рядок), будь-яка подія від цього постачальника запустить службу.<sup>[[1]](#references)</sup>

- Приклад (WebClient/WebDAV): постачальник {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - Переглянути тригер: `sc.exe qtriggerinfo webclient`
  - Переконатися, що постачальника зареєстровано: `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - Для створення відповідних подій зазвичай потрібен код, який записує дані до цього постачальника; якщо фільтрів немає, підійде будь-яка подія.
  - Мінімальний приклад коду C для створення події постачальника (якщо не налаштовано додаткових фільтрів ETW):
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>Тригери групової політики

Підтипи: комп’ютерний/користувацький. На комп’ютерах, приєднаних до домену, де є відповідна політика, тригер спрацьовує під час завантаження. Самої команди `gpupdate` недостатньо, щоб активувати його, якщо змін немає, але:<sup>[[1]](#references)</sup>

- Активація: `gpupdate /force`
  - Якщо відповідний тип політики існує, це надійно активує тригер і запустить службу.

### <span class="translation-source-anchor" id="ip-address-available"></span>IP-адреса доступна

Спрацьовує, коли отримано першу IP-адресу (або втрачено останню). Часто активується під час завантаження.<sup>[[1]](#references)</sup>

- Активація: перемкніть підключення, щоб повторно активувати тригер, наприклад:
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>Поява інтерфейсу пристрою

Запускає службу, коли з’являється відповідний інтерфейс пристрою. Якщо елемент даних не вказано, тригер спрацює для будь-якого пристрою, що відповідає GUID підтипу тригера. Перевіряється під час завантаження та під час гарячого підключення пристрою.<sup>[[1]](#references)</sup>

- Активація: під’єднайте або вставте пристрій (фізичний чи віртуальний), який відповідає класу/ідентифікатору обладнання, зазначеному в підтипі тригера.

### <span class="translation-source-anchor" id="domain-join-state"></span>Стан приєднання до домену

Попри заплутане формулювання в MSDN, ця перевірка визначає стан домену під час завантаження:<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → запустити службу, якщо комп’ютер приєднаний до домену
- DOMAIN_LEAVE_GUID → запустити службу, лише якщо комп’ютер НЕ приєднаний до домену

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>Зміна стану системи — WNF (не документовано)

Деякі служби використовують недокументовані тригери на основі WNF (SERVICE_TRIGGER_TYPE 0x7). Для активації потрібно опублікувати відповідний стан WNF; подробиці залежать від назви стану. Довідкова інформація: внутрішня будова Windows Notification Facility.

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>Агреговані тригери служб (не документовано)

Такі тригери спостерігалися у Windows 11 для деяких служб (наприклад, CDPSvc). Агрегована конфігурація зберігається в:

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

Значення Trigger служби — це GUID; підрозділ із цим GUID визначає агреговану подію. Будь-яка подія-складова запускає службу.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>Подія порту брандмауера (особливості та ризик DoS)

Помічено, що тригер, прив’язаний до певного порту/протоколу, спрацьовує за будь-якої зміни правила брандмауера (вимкнення, видалення чи додавання), а не лише для зазначеного порту. Що гірше, налаштування порту без зазначення протоколу може порушити запуск BFE після перезавантажень, спричинити каскад численних збоїв служб і унеможливити керування брандмауером. Будьте вкрай обережні.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>Практичний порядок дій

1) Перелічіть тригери цікавих служб (RemoteRegistry, WebClient, EFS, …):
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) Якщо є тригер Network Endpoint:
- Іменований канал → спробуйте відкрити його клієнтом за адресою \\.\pipe\<PipeName>
- Кінцева точка RPC → виконайте пошук в Endpoint Mapper за UUID інтерфейсу

3) Якщо є тригер ETW:
- Перевірте постачальника та фільтри за допомогою `sc.exe qtriggerinfo`; якщо фільтрів немає, будь-яка подія від цього постачальника запустить службу

4) Для тригерів групової політики/IP/пристроїв/домену:
- Використовуйте засоби впливу на середовище: `gpupdate /force`, вимикайте й вмикайте мережеві адаптери, під’єднуйте пристрої на гарячу тощо.

## <span class="translation-source-anchor" id="related"></span>Пов’язане

- Після запуску привілейованої служби через тригер іменованого каналу ви можете отримати змогу видати себе за неї:

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>Короткий огляд команд

- Перелік тригерів (локально): `sc.exe qtriggerinfo <Service>`
- Перегляд реєстру: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- Win32 API: `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- Віддалений RPC (Titanis): `Scm.exe qtriggers`
- Перевірка постачальника ETW (WebClient): `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>Підводні камені / примітки для операторів

- Спершу перевірте тип запуску служби за допомогою `sc.exe qc <Service>`. Якщо він має значення `DISABLED`, спрацювання тригера недостатньо; спочатку потрібно знайти спосіб змінити конфігурацію.
- Служби, що запускаються тригером, можуть знову зупинятися після переходу в стан простою. Якщо ваша подальша дія залежить від короткочасного слухача (RPC/іменований канал/WebDAV), активуйте тригер і скористайтеся ним негайно.
- `sc.exe qtriggerinfo` не повністю розпізнає всі недокументовані типи тригерів. Для агрегованих тригерів у новіших збірках Windows перевірте базовий GUID і складові події в `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents`.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Примітки щодо виявлення та посилення захисту

- Створіть базову конфігурацію та перевіряйте TriggerInfo для служб. Також перегляньте HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents щодо агрегованих тригерів.
- Відстежуйте підозрілі запити EPM для UUID привілейованих служб і спроби підключення до іменованих каналів, що передують запуску служб.
- Обмежте коло осіб, які можуть змінювати тригери служб; неочікувані збої BFE після змін тригерів вважайте підозрілими.

## <span class="translation-source-anchor" id="references"></span>Джерела
- [1] [Є не один спосіб запустити службу Windows (TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [Функція QueryServiceConfig2 (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR: віддалений протокол диспетчера керування службами — QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis (перелік тригерів SCM)](https://github.com/trustedsec/Titanis)
- [5] [Реверс-інжиніринг npsvctrig.sys — тригери служб іменованих каналів (Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [Програмний запуск служби WebClient (Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
