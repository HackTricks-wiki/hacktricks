# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Керування потоком виконання у Windows за допомогою винятків і протидія налагодженню

{{#include ../banners/hacktricks-training.md}}

Захищена програма для Windows може використовувати навмисно викликаний виняток як перехід: інструкція, що спричиняє помилку, лише передає керування обробнику, який вибирає наступну адресу виконання коду користувача. Це приховує переходи від лінійного дизасемблювання та передає визначення наступного кроку диспетчеризації винятків.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>Диспетчеризація має значення

Налагоджувач, приєднаний до процесу, отримує виняток **першого шансу** до того, як його отримають обробники програми. Якщо він передає подію як необроблену, Windows шукає обробники процесу; якщо обробника для винятку немає, керування повертається налагоджувачу як виняток **останнього шансу**. Отже, налагоджувач, який обробляє точку зупину або подію покрокового виконання, може вплинути на те, чи запуститься обробник програми.<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)` реєструє загальнопроцесний VEH на початку списку векторних обробників. Він виконується до SEH на основі кадрів стека, але пізніша реєстрація з найвищим пріоритетом може перемістити інший обробник перед ним. Повернення `EXCEPTION_CONTINUE_SEARCH` передає виняток іншим обробникам; `EXCEPTION_CONTINUE_EXECUTION` відновлює виконання зі збереженого `CONTEXT`, зокрема зі змінами регістрів, внесеними обробником.<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

У класичному x86 SEH використовуються зв’язані зі стеком записи, які можна переглянути командою `!exchain`. У нативному x64 використовуються записи `RUNTIME_FUNCTION` у `.pdata` із даними розкручування стека в `.xdata`, а не цей ланцюжок x86. Не застосовуйте [сценарій перезапису x86 SEH](../binary-exploitation/stack-overflow/windows-seh-overflow.md) до нативного процесу x64.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>Перетворення помилки на перехід керування

Наприклад, ділення на нуль може навмисно викликати `EXCEPTION_INT_DIVIDE_BY_ZERO`, а не свідчити про помилку. Обробник має розпізнати виняток і адресу помилки, а потім встановити `ContextRecord->Rip` (або `Eip` у x86) на коректну адресу продовження, перш ніж повернути `EXCEPTION_CONTINUE_EXECUTION`.<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

Наведений нижче основний код обробника передбачає, що `fault_site` і `continuation` — відомі адреси в одному контексті потоку керування. Реальна реалізація має зберегти потрібні значення стека й регістрів; не можна відновлювати виконання з тієї самої інструкції, що спричинила помилку, інакше вона виникне знову.<sup>[[7]](#references)</sup>

```c
if (e->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO &&
    e->ExceptionRecord->ExceptionAddress == fault_site) {
#ifdef _M_X64
    e->ContextRecord->Rip = (DWORD64)continuation;
#else
    e->ContextRecord->Eip = (DWORD)continuation;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
return EXCEPTION_CONTINUE_SEARCH;
```

Цей самий механізм може перехопити навмисний виняток `INT3`/`__debugbreak()` (`EXCEPTION_BREAKPOINT`) і перенаправити виконання. **Не** збільшуйте `Rip` навмання, щоб «пропустити точку зупину»: збережена адреса та потрібне зміщення залежать від пастки, кодування інструкції й поведінки налагоджувача. Порівняйте `ExceptionRecord->ExceptionAddress` зі збереженим покажчиком інструкцій і дизасемблюйте байти, перш ніж вибирати адресу продовження.<sup>[[8]](#references)</sup> Завантажувач [Vectored Overloading](../binary-exploitation/windows-vectored-overloading.md) є окремим прикладом апаратної точки зупину, який змінює стан повернення системного виклику завантажувача.

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>Матеріалізація сторінок за помилкою

VEH може перетворити помилку сторінки на **відкладене завантаження**, а не лише на перехід. Зарезервуйте діапазон приватної пам’яті для образу, залишивши сторінки незафіксованими, або, якщо це підтримується, позначте відображені сторінки як сторінки з атрибутом guard. Перш ніж запускати образ, проіндексуйте місця релокації та заглушки IAT за сторінками призначення. У разі збою в цьому діапазоні обробник фіксує сторінку або робить її доступною для запису, копіює байти відповідного розділу, застосовує до цієї сторінки релокації та імпорти, встановлює для неї остаточний захист і повертає `EXCEPTION_CONTINUE_EXECUTION`. Вихідну інструкцію виконують повторно; **не** збільшуйте `Rip`, як це роблять в обробнику, що пропускає інструкцію, яка спричинила збій. Сторінки, до яких ще не зверталися, не обов’язково мають містити дані корисного навантаження в пам’яті.<sup>[[11]](#references)</sup>

У разі порушення доступу `ExceptionRecord->ExceptionAddress` ідентифікує **інструкцію** , під час виконання якої виник збій, тоді як `ExceptionInformation[1]` ідентифікує адресу, до якої зверталися.<sup>[[10]](#references)</sup> Перевірте код винятку, кількість параметрів і діапазон адреси, до якої зверталися, перш ніж матеріалізувати сторінку; інакше сторонній збій можна помилково сприйняти як запит завантажувача.<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD` під час першого звернення генерує `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`), а Windows автоматично скидає біт захисту, тому повторне встановлення захисту — це окремий крок, а не безперервний перехват.<sup>[[12]](#references)</sup> Під час обробки винятку VEH і всі потрібні йому метадані мають бути доступними.<sup>[[11]](#references)</sup> У x64 дані розкручування стека можуть знадобитися ще до першого збою; у згаданому завантажувачі сторінки матеріалізуються заздалегідь, до виклику `DllMain`, щоб уникнути гонок під час ініціалізації.<sup>[[11]](#references)</sup> Скиньте кеш інструкцій після запису коду й до його виконання.<sup>[[13]](#references)</sup>

Щоб відновити цей потік під час реверсингу, встановіть точку зупинки на винятки порушення захисту сторінки та порушення доступу на першому шансі, а потім перегляньте запис винятку, після чого передайте подію обробнику застосунку за допомогою `gn`.<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup> Використайте `!vprot` для адреси, до якої зверталися, щоб переглянути поточний захист її сторінки.<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

Після того як обробник матеріалізує сторінку, збережіть її байти й порівняйте їх із образом у файлі.<sup>[[11]](#references)</sup> Виклик `!vprot` після збою не доводить, що сторінка раніше була захищена прапорцем guard, оскільки цей захист одноразовий.<sup>[[11]](#references)[[12]](#references)</sup> Щоб уникнути сторонніх збоїв, звузьте фільтри винятків або точки зупинки в обробнику, щойно стане відомий відповідний діапазон образу.<sup>[[16]](#references)</sup> Див. [Автоматизація обробки винятків у WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception), щоб налаштувати фільтри.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>Прапорець пастки як залежний від налагоджувача механізм перевірки

Біт `0x100` у `EFLAGS`/`RFLAGS` — це прапорець пастки (TF). Його встановлення спричиняє виняток `STATUS_SINGLE_STEP` (`0x80000004`) на межі виконання наступної інструкції. Гілка VEH або SEH може розрізнити подію покрокового виконання, передану застосунку, та подію, перехоплену налагоджувачем, але це **евристика, залежна від політики обробки винятків налагоджувачем**, а не надійний доказ наявності налагоджувача.<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

Якщо обробнику потрібен лише один крок, перед продовженням скиньте `0x100` у полі `EFlags` контексту, з якого відновлюється виконання. Також розрізняйте кроки, спричинені TF, і події апаратних точок зупинки, перевіряючи адресу спрацьовування та стан налагодження; обидва типи можуть з’являтися як `EXCEPTION_SINGLE_STEP`.<sup>[[8]](#references)[[9]](#references)</sup> Щодо параметрів WinDbg `sxe`, `sxd` і `sxi` для першого та другого шансів див. [Автоматизація обробки винятків у WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception).

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Check Point Research — захист від налагодження: винятки](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn — обробка винятків налагоджувачем](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Microsoft Learn — AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn — Векторизована обробка винятків](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn — обробка винятків x64](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Microsoft Learn — !exchain](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn — використання векторизованого обробника винятків](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research — захист від налагодження: інструкції асемблера](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn — архітектура x86](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Microsoft Learn — EXCEPTION_RECORD](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon — завантаження образу, спричинене помилкою](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn — створення сторінок-запобіжників](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Microsoft Learn — VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn — .exr (відображення запису про виняток)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Microsoft Learn — !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn — фільтри винятків sx](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn — gn (продовжити виконання, якщо виняток не оброблено)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
