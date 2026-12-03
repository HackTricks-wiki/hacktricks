# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>Ін’єкція потоку в macOS через порт завдання

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="code"></span>Код

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## <span class="translation-source-anchor" id="1-thread-hijacking"></span>1. Перехоплення потоку

Спочатку для порту завдання викликається функція `task_threads()`, щоб отримати список потоків від віддаленого завдання. Для перехоплення вибирається потік. Цей підхід відрізняється від традиційних методів ін’єкції коду, оскільки створення нового віддаленого потоку заборонене механізмом захисту, який блокує `thread_create_running()`.<sup>[[1]](#references)</sup>

Щоб керувати потоком, викликається `thread_suspend()`, зупиняючи його виконання.<sup>[[1]](#references)</sup>

З віддаленим потоком дозволено лише **зупиняти** й **запускати** його, а також **отримувати**/**змінювати** значення його регістрів. Віддалені виклики функцій ініціюються встановленням у регістри `x0`–`x7` **аргументів**, налаштуванням `pc` на потрібну функцію та відновленням виконання потоку. Щоб потік не аварійно завершився після повернення, потрібно виявити момент повернення.<sup>[[1]](#references)</sup>

Один зі способів — зареєструвати для віддаленого потоку **обробник винятків** за допомогою `thread_set_exception_ports()` і перед викликом функції встановити для регістра `lr` недійсну адресу. Після виконання функції це спричиняє виняток і надсилає повідомлення на порт винятків, що дає змогу перевірити стан потоку й отримати значення, яке повернула функція. Інший варіант, запозичений з експлойту *triple_fetch* Яна Біра, — налаштувати `lr` на нескінченний цикл; після цього регістри потоку безперервно перевіряються, доки `pc` не вкаже на цю інструкцію.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. Порти Mach для зв’язку

На наступному етапі створюються порти Mach для забезпечення зв’язку з віддаленим потоком. Ці порти використовуються для передавання довільних прав на надсилання й отримання між завданнями.<sup>[[1]](#references)</sup>

Для двостороннього зв’язку створюються два права на отримання Mach-портів: одне в локальному завданні, інше — у віддаленому. Потім право на надсилання для кожного порту передається відповідному завданню, що дає змогу обмінюватися повідомленнями.<sup>[[1]](#references)</sup>

Що стосується локального порту, право на отримання належить локальному завданню. Порт створюється за допомогою `mach_port_allocate()`. Складність полягає в передаванні права на надсилання до цього порту у віддалене завдання.<sup>[[1]](#references)</sup>

Один зі способів — скористатися `thread_set_special_port()`, щоб помістити право на надсилання до локального порту в `THREAD_KERNEL_PORT` віддаленого потоку. Потім віддаленому потоку дають команду викликати `mach_thread_self()`, щоб отримати це право.<sup>[[1]](#references)</sup>

Для віддаленого порту процес фактично відбувається у зворотному порядку. Віддаленому потоку дають команду створити порт Mach за допомогою `mach_reply_port()` (оскільки `mach_port_allocate()` не підходить через спосіб повернення результату). Після створення порту у віддаленому потоці викликається `mach_port_insert_right()`, щоб створити право на надсилання. Потім це право зберігається в ядрі за допомогою `thread_set_special_port()`. Повернувшись до локального завдання, для віддаленого потоку викликають `thread_get_special_port()`, щоб отримати право на надсилання до щойно створеного Mach-порту у віддаленому завданні.<sup>[[1]](#references)</sup>

Після виконання цих кроків порти Mach створено, що закладає основу для двостороннього зв’язку.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. Базові примітиви читання/запису пам’яті

У цьому розділі розглядається використання примітива виконання для створення базових примітивів читання/запису пам’яті. Ці початкові кроки мають вирішальне значення для посилення контролю над віддаленим процесом, хоча примітиви на цьому етапі не мають широкого застосування. Невдовзі їх буде замінено вдосконаленими версіями.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>Читання та запис пам’яті за допомогою примітива execute

Мета — читати й записувати пам’ять за допомогою спеціальних функцій. Для **читання пам’яті**:

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

Для **запису в пам’ять**:

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

Цим функціям відповідає такий асемблерний код:

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>Визначення відповідних функцій

Під час сканування поширених бібліотек було знайдено відповідні функції для цих операцій:<sup>[[1]](#references)</sup>

1. **Читання пам’яті — `property_getName()`** (libobjc):

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **Запис у пам’ять — `_xpc_int64_set_value()`** (libxpc):

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

Щоб виконати 64-бітний запис за довільною адресою:

```c
_xpc_int64_set_value(address - 0x18, value);
```

Після визначення цих примітивів можна перейти до створення спільної пам’яті — значного кроку вперед у керуванні віддаленим процесом.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. Налаштування спільної пам’яті

Мета — налаштувати спільну пам’ять між локальним і віддаленим завданнями, спростивши передавання даних і виклик функцій із кількома аргументами. Для цього використовується `libxpc` та тип об’єкта `OS_xpc_shmem`, побудований на основі записів пам’яті Mach.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>Огляд процесу

1. **Виділення пам’яті**
   * Виділіть пам’ять для спільного використання за допомогою `mach_vm_allocate()`.  
   * Скористайтеся `xpc_shmem_create()`, щоб створити об’єкт `OS_xpc_shmem` для виділеної області.
2. **Створення спільної пам’яті у віддаленому процесі**
   * Виділіть пам’ять для об’єкта `OS_xpc_shmem` у віддаленому процесі (`remote_malloc`).  
   * Скопіюйте локальний шаблонний об’єкт; потрібно також виправити вбудоване право надсилання Mach за зміщенням `0x18`.
3. **Виправлення запису пам’яті Mach**
   * Вставте право надсилання за допомогою `thread_set_special_port()` і перезапишіть поле `0x18` ім’ям віддаленого запису.
4. **Завершальні кроки**
   * Перевірте віддалений об’єкт і зіставте його за допомогою віддаленого виклику `xpc_shmem_remote()`.

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. Отримання повного контролю

Коли доступні довільне виконання коду й канал зворотного зв’язку через спільну пам’ять, ви фактично повністю контролюєте цільовий процес:<sup>[[1]](#references)</sup>

* **Довільне читання/запис у пам’ять** — використовуйте `memcpy()` для копіювання між локальними й спільними областями.  
* **Виклики функцій із понад 8 аргументами** — розміщуйте додаткові аргументи в стеку відповідно до угоди про виклики arm64.  
* **Передавання Mach-портів** — передавайте права в повідомленнях Mach через уже встановлені порти.  
* **Передавання дескрипторів файлів** — використовуйте fileport (див. *triple_fetch*).

Для зручного повторного використання все це об’єднано в бібліотеці [`threadexec`](https://github.com/bazad/threadexec).

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Особливості Apple Silicon (arm64e)

На пристроях Apple Silicon (arm64e) **коди автентифікації вказівників (PAC)** захищають усі адреси повернення та багато вказівників на функції. Методи перехоплення потоків, які *повторно використовують наявний код* , і надалі працюють, оскільки початкові значення в `lr`/`pc` уже мають дійсні підписи PAC. Проблеми виникають, коли ви намагаєтеся перейти до пам’яті, контрольованої зловмисником:

1. Виділіть виконувану пам’ять у цільовому процесі (віддалений `mach_vm_allocate` + `mprotect(PROT_EXEC)`).
2. Скопіюйте свій корисний вантаж.
3. У *віддаленому* процесі підпишіть вказівник:

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. Установіть `pc = ptr` у стані перехопленого потоку.

Інший варіант — дотримуватися вимог PAC, об’єднуючи наявні гаджети/функції в ланцюжок (традиційний ROP).

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. Виявлення та посилення захисту за допомогою EndpointSecurity

Фреймворк **EndpointSecurity (ES)** надає доступ до подій ядра, які дають змогу фахівцям із захисту виявляти спроби ін’єкції потоків або блокувати їх:

* `ES_EVENT_TYPE_AUTH_GET_TASK` — виникає, коли процес запитує порт іншого завдання (наприклад, `task_for_pid()`).
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE` — генерується щоразу, коли потік створюється в *іншому* завданні.<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE` (додано в macOS 14 Sonoma) — вказує на зміну регістрів наявного потоку.

Мінімальний клієнт на Swift, який виводить події віддалених потоків:

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

Запит за допомогою **osquery** ≥ 5.8:

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>Міркування щодо посиленого середовища виконання

Розповсюдження вашої програми **без** права `com.apple.security.get-task-allow` не дає зловмисникам без прав root отримати порт її задачі. Захист цілісності системи (SIP) і надалі блокує доступ до багатьох бінарних файлів Apple, але програмне забезпечення сторонніх розробників має явно відмовитися від цього захисту.

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. Нещодавні загальнодоступні інструменти (2023–2025)

| Інструмент | Рік | Примітки |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | Компактний PoC, що демонструє перехоплення потоку з урахуванням PAC у Ventura/Sonoma<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | Помічник EndpointSecurity, який використовують кілька постачальників EDR для виявлення подій `REMOTE_THREAD_CREATE` |

> Вивчення вихідного коду цих проєктів допоможе зрозуміти зміни API, запроваджені в macOS 13/14, і забезпечити сумісність між Intel та Apple Silicon.

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Обхід обмежень для бінарних файлів платформи за допомогою task_threads() - bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/task_vaccine — GitHub](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE - документація Apple для розробників](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
