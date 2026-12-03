# <span class="translation-source-anchor" id="windows-process-injection-via-thread-names-and-waiting-threads"></span>Ін’єкція в процес Windows через імена потоків і потоки, що очікують

{{#include ../banners/hacktricks-training.md}}

Thread Name-Calling (TNC) передає байти в запущений процес без `WriteProcessMemory`; Waiting Thread Hijacking (WTH) запускає їх у наявному потоці без `SetThreadContext` і без створення віддаленого потоку.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Це **примітиви ін’єкції в процес, а не вразливості підвищення привілеїв**: інжектору все одно потрібен доступ до цільового процесу й потоку. API опису потоків потребують Windows 10 версії 1607 або новішої.<sup>[[1]](#references)[[3]](#references)</sup> Див. розділ [Обхід антивірусного захисту (AV)](av-bypass.md), щоб ознайомитися з іншими способами ін’єкції та ухилення.

## <span class="translation-source-anchor" id="thread-name-calling-target-side-payload-copying"></span>Thread Name-Calling: копіювання корисного навантаження на боці цілі

`NtSetInformationThread(ThreadNameInformation)` копіює переданий `UNICODE_STRING` у сховище імені потоку. Виклик `GetThreadDescription` **у цільовому процесі** створює копію цього імені в купі користувацького режиму. Це відокремлює передавання корисного навантаження від остаточного копіювання в пам’ять: інжектор може прочитати повернутий **вказівник** на купу, а APC, що виконує `RtlMoveMemory` у цільовому процесі, копіює байти до місця призначення.<sup>[[1]](#references)</sup> Початковий метод також підтримує спеціальні користувацькі APC; натомість реалізація WhisperHijack використовує звичайний `NtQueueApcThread` у потоці, що очікує.<sup>[[1]](#references)[[3]](#references)</sup>

Для кожного фрагмента розміром не більше ніж `0xFFFE` байтів PoC використовує таку послідовність. Дубльована подія з автоматичним скиданням сигналізує про завершення лише після того, як ціль заповнить тимчасовий слот; інжектор очікує на цей сигнал, перш ніж зчитати вказівник. Подія підтверджує виконання APC, що отримує вказівник на купу, а не наступного APC копіювання. Після постановки APC копіювання в чергу PoC подає сигнал пробудження тому самому потоку й покладається на порядок виконання APC, а не на другий сигнал завершення.<sup>[[3]](#references)[[4]](#references)</sup>

```text
NtSetInformationThread(ThreadNameInformation, chunk)
APC: RtlFillMemory(scratch, sizeof(void *), 0)
APC: GetThreadDescription(NtCurrentThread(), scratch)
APC: NtSetEvent(duplicated_event)
NtWaitForSingleObject(local_event); NtReadVirtualMemory(scratch, &heap_ptr, 8)
APC: RtlMoveMemory(destination + offset, heap_ptr, chunk_length)
NtAlertThread(thread)
```

Тимчасова адреса має бути доступною для запису в цільовому процесі та відомою інжектору без попереднього запису до неї. Початковий PoC використовує `PEB.SpareUlongs`.<sup>[[1]](#references)</sup> WhisperHijack також пропонує `PEB.PostProcessInitRoutine` і за замовчуванням використовує `TEB.TlsSlots[63]` (адреса визначається за допомогою `NtQueryInformationThread(ThreadBasicInformation)`). У кожному цільовому процесі TLS-слот **не гарантовано буде вільним** ; перезапис активного слота може порушити роботу цього потоку. Увімкніть рівно один параметр у `Main.c`. Перевірки під час компіляції відхиляють відсутні або конфліктні варіанти вибору PEB/TEB.<sup>[[4]](#references)</sup>

Звичайний виклик `RtlInitUnicodeString` зупинився б на вбудованому нульовому символі типу wide. Щоб передавати двійкові дані, задайте довжину `UNICODE_STRING` за допомогою буфера заповнення такого самого розміру без нульових символів, замініть байти `Buffer` на реальний фрагмент, а потім передайте його до `NtSetInformationThread`. Таке передавання з урахуванням довжини відрізняється від прямого передавання шеллкоду в `SetThreadDescription` як рядка з кінцевим нульовим символом.<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="waiting-thread-hijacking-return-from-a-queue-wait"></span>Waiting Thread Hijacking: повернення з очікування в черзі

Перелічіть потоки за допомогою `NtQuerySystemInformation(SystemProcessInformation)` і шукайте потоки з `ThreadState == Waiting` та `WaitReason == WrQueue`. Потік, заблокований у syscall-обгортці, як-от `NtWaitForWorkViaWorkerFactory`, має збережену адресу повернення викликувача за адресою `[Rsp]`. Заміна цього слота стека перенаправляє `ret` обгортки на заглушку, не змінюючи `Rip` через `SetThreadContext`. Заглушка має зберегти прапорці та регістри, **викликати** payload, який повертається, відновити стан, а потім перейти за збереженою початковою адресою повернення.<sup>[[2]](#references)[[3]](#references)</sup>

У x64 PoC заглушка має 8-байтовий слот для збереженої адреси повернення за адресою `+0x00`, інструкції за адресою `+0x08`, а payload — за адресою `+0x45`. У слот стека записується `allocation_base + 0x08`, а не адреса слота даних. Сам по собі `WrQueue` — це **не доказ** очікування worker factory: у початковому дослідженні також визначено `NtRemoveIoCompletion`/`GetQueuedCompletionStatus` як шлях очікування в черзі. Перш ніж покладатися на цю схему, перевірте фактичний стек очікування/виклику та переконайтеся, що `[Rsp]` — це потрібний слот адреси повернення.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="combining-tnc-and-wth-without-cross-process-writes"></span>Поєднання TNC і WTH без запису в інший процес

WhisperHijack демонструє об’єднаний робочий процес на наявному нативному x64-процесі. Його Writer вибирає процес/потік-кандидат, а дочірній Flipper успадковує дескриптори, потрібні для фінальної передачі керування. Дескриптор процесу запитує `PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE`, **а не** `PROCESS_VM_WRITE`; утім, поточний PoC відкриває потік із правами `THREAD_ALL_ACCESS`. Перевірки доступу та пом’якшення ризиків процесу все одно застосовуються.<sup>[[3]](#references)[[4]](#references)</sup>

У комбінованому PoC використовується така послідовність; APC копіювання пам’яті виконуються в цільовому процесі, а не через дескриптор із правами віддаленого запису.<sup>[[4]](#references)</sup>

1. Зарезервуйте вільні блоки, вирівняні на 64 КБ, у цільовому процесі, а потім зафіксуйте їхні сторінки розміром 4 КБ як `PAGE_READWRITE`. PoC перевіряє фіксовані адреси-кандидати за допомогою `NtQueryVirtualMemory`; ці адреси є вибором реалізації, а не вимогою TNC чи WTH.
2. Зберіть `[0x45-byte WTH stub][returning x64 payload][8-byte stub-entry pointer]`, де кінцевий вказівник — `allocation_base + 0x08`. Передайте цей буфер циклом чанків TNC.
3. У Flipper отримайте `Rsp` потоку, що очікує, за допомогою `NtGetContextThread(CONTEXT_CONTROL)`. Поставте в чергу APC `RtlMoveMemory`, що виконається в цільовому процесі й скопіює початкове 8-байтове значення з `[Rsp]` у слот даних заглушки.
4. Змініть захист підготовленої області на виконуваний за допомогою `NtProtectVirtualMemory`. У цьому PoC вибрано `PAGE_EXECUTE_READWRITE`, оскільки його поліморфний payload сам себе декодує; WTH сам по собі не вимагає payload, що змінює власний код.
5. Поставте в чергу ще один APC `RtlMoveMemory`, що виконається в цільовому процесі й скопіює **попередньо підготовлений вказівник на хвіст** у `[Rsp]`, а потім викличте `NtAlertThread`. FIFO-порядок APC спочатку зберігає початкову адресу повернення, а потім замінює її; під час повернення обгортка передає керування заглушці, а після повернення payload відновлюється виконання початкового викликувача.

Відсутність `NtWriteVirtualMemory` **не** означає, що в цільовому процесі немає записів: `GetThreadDescription` і `RtlMoveMemory` виконують їх усередині цільового процесу.<sup>[[1]](#references)[[3]](#references)</sup> Доставка звичайних користувацьких APC також залежить від того, чи обслуговує вибраний потік свою чергу APC; знімок `WrQueue` і сигнал не гарантують негайного виконання в загальному випадку.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Приклад не створює віддалений потік, не призупиняє його й не замінює контекст безпосередньо, але його APC і перехід захисту залишаються помітними.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Check Point Research — Thread Name-Calling](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/)
- [2] [Check Point Research — Waiting Thread Hijacking](https://research.checkpoint.com/2025/waiting-thread-hijacking/)
- [3] [Maldev Academy — WhisperHijack PoC і README](https://github.com/Maldev-Academy/WhisperHijack)
- [4] [Maldev Academy – реалізація WhisperHijack Main.c](https://raw.githubusercontent.com/Maldev-Academy/WhisperHijack/main/WhisperHijack/Main.c)
