# <span class="translation-source-anchor" id="macos-memory-dumping"></span>Створення дампа пам’яті macOS

{{#include ../../../banners/hacktricks-training.md}}

Для отриманих образів системної пам’яті або невеликих дампів аварійного завершення скористайтеся [кросплатформним покажчиком аналізу пам’яті](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task). На цій сторінці зібрано матеріали про отримання даних у macOS та перевірку процесів і купи.

## <span class="translation-source-anchor" id="memory-artifacts"></span>Артефакти пам’яті

### <span class="translation-source-anchor" id="swap-files"></span>Файли підкачки

Файли підкачки, наприклад `/private/var/vm/swapfile0`, слугують **кешем, коли фізична пам’ять заповнена**. Коли у фізичній пам’яті більше не залишається місця, дані з неї переносяться у файл підкачки, а за потреби повертаються назад у фізичну пам’ять. Може бути кілька файлів підкачки з назвами swapfile0, swapfile1 тощо.

### <span class="translation-source-anchor" id="hibernate-image"></span>Образ режиму сну

Файл `/private/var/vm/sleepimage` відіграє важливу роль у **режимі глибокого сну**. **Коли OS X переходить у режим глибокого сну, дані з пам’яті зберігаються в цьому файлі**. Після пробудження комп’ютера система зчитує дані пам’яті з цього файлу, даючи змогу користувачеві продовжити роботу з того місця, де він зупинився.

У сучасних системах macOS цей файл зазвичай зашифрований, що ускладнює відновлення даних.

- Щоб перевірити, чи ввімкнено шифрування для sleepimage, можна виконати команду `sysctl vm.swapusage`. Вона покаже, чи зашифровано файл.

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>Журнали тиску на пам’ять

Ще один артефакт, пов’язаний із пам’яттю в macOS, — це **журнал тиску на пам’ять**. Ці журнали містять відомості про використання пам’яті та події, пов’язані з тиском на неї, і можуть допомогти зрозуміти, як система керувала пам’яттю з часом. У застарілих версіях відповідні файли можуть зберігатися в `/var/log`; у поточних версіях також доступні відомості про тиск на пам’ять через уніфікований журнал і діагностичні звіти.

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>Створення дампа пам’яті за допомогою osxpmem

Щоб створити дамп фізичної пам’яті в підтримуваних застарілих версіях macOS, можна скористатися [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip).

**Примітка**: Нині це здебільшого **застарілий спосіб роботи** . `osxpmem` потребує завантаження розширення ядра, проєкт [Rekall](https://github.com/google/rekall) заархівовано, останній випуск датовано **2017** роком, а опублікований двійковий файл призначений для комп’ютерів **Mac з процесорами Intel**. У сучасних версіях macOS, особливо на пристроях із **Apple Silicon**, збирання повного дампа оперативної пам’яті на основі kext зазвичай блокується сучасними обмеженнями для розширень ядра, SIP і вимогами до підпису платформи. На практиці в сучасних системах частіше вдається створити **дамп окремого процесу** , а не образ усієї оперативної пам’яті.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

Якщо з’явиться ця помилка: `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` її можна виправити так:

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

**Інші помилки** можна усунути, **дозволивши завантаження kext** у розділі «Безпека й конфіденційність --> Загальні», просто натисніть **«Дозволити»** .

Також можна скористатися цим **однорядковим скриптом** , щоб завантажити програму, завантажити kext і створити дамп пам’яті:

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>Створення дампа запущеного процесу за допомогою LLDB

Для **сучасних версій macOS** найпрактичніший підхід зазвичай полягає в тому, щоб зняти дамп пам’яті **певного процесу** , а не намагатися створити образ усієї фізичної пам’яті.

LLDB може зберегти файл core у форматі Mach-O із запущеної цілі:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

Типово це зазвичай створює **компактний core-файл**. Щоб змусити LLDB включити всю відображену пам’ять процесу:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

Корисні команди для перевірки перед створенням дампа:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

Зазвичай цього достатньо, якщо потрібно відновити:

- Розшифровані блоки конфігурації
- Токени, файли cookie або облікові дані в пам’яті
- Секрети у відкритому тексті, захищені лише в стані спокою
- Розшифровані сторінки Mach-O після розпакування / JIT-компіляції / виправлень під час виконання

Якщо ціль захищено **посиленим середовищем виконання** або `taskgated` відмовляє в приєднанні, зазвичай потрібна одна з таких умов:

- Ціль має прапорець **`get-task-allow`**
- Ваш налагоджувач підписано з відповідним **правом налагоджувача**
- Ви маєте права **root** , а ціль — сторонній процес без посиленого захисту

Докладніше про отримання порту завдання та можливості, які він надає:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>Швидкі перевірки перед приєднанням

Перш ніж витрачати час на LLDB/Frida, швидко перевірте, чи можна реально **створити дамп** цільового процесу:

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

На практиці це зазвичай означає:

- Сторонній застосунок, зібраний із прапорцем **`get-task-allow`** , часто можна безпосередньо дампити за допомогою LLDB; отриманий дамп може розкрити дані, захищені TCC, до яких застосунок уже мав доступ.<sup>[[1]](#references)</sup>
- Ціль із **посиленим захистом** , але без `get-task-allow`, зазвичай відхилятиме спроби приєднання, навіть із правами `root`, якщо ви не контролюєте відповідні права налагоджувача або політику доступу.
- Сторонні процеси без посиленого захисту й надалі найпростіше аналізувати за допомогою `lldb`, `vmmap`, Frida або власних засобів читання на основі `task_for_pid`/`vm_read`.

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>Шукайте дамповані вкладені допоміжні процеси

У новіших дослідженнях нотаризованих застосунків macOS знову й знову виявляють **`get-task-allow`** , а не в основному бінарному файлі графічного інтерфейсу. Якщо застосунок верхнього рівня здається захищеним, перш ніж відмовлятися від пошуку, перелічіть його **служби XPC**, **елементи входу в систему**, **допоміжні інструменти** та включені до нього утиліти командного рядка:

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

До вкладеного виконуваного файла з `get-task-allow` часто найлегше приєднатися за допомогою `lldb`, створити дамп core-файлу або зчитати пам’ять власним клієнтом `task_for_pid` — навіть якщо основний застосунок захищено краще.

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Вибіркові дампи за допомогою Frida або засобів читання в userland

Коли повний core-файл містить забагато зайвого, часто швидше дампити лише **цікаві доступні для читання ділянки** . Frida особливо корисна, адже добре підходить для **цільового вилучення** , щойно вдається під’єднатися до процесу.

Приклад підходу:

1. Перелічіть ділянки, доступні для читання/запису
2. Відфільтруйте їх за модулем, купою, стеком або анонімною пам’яттю
3. Дампіть лише ділянки, що містять потенційно цікаві рядки, ключі, protobuf-дані, блоки plist/XML або розшифрований код/дані

Мінімальний приклад Frida для дампу всіх доступних для читання анонімних ділянок:

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

Це стане в пригоді, якщо потрібно уникнути створення величезних core-файлів і зібрати лише:

- Фрагменти купи застосунку, що містять секрети
- Анонімні ділянки, створені користувацькими пакувальниками або завантажувачами
- Сторінки коду JIT / розпакованого коду після зміни дозволів

Якщо цільовий процес продовжує **виділяти / звільняти пам’ять** під час дампу, для нестабільних ділянок краще використовувати примітив Frida **`readVolatile()`** , а не `readByteArray()`. Цей спосіб повільніший, але не дає завершити цільовий процес, якщо сторінка стане недоступною для читання посеред операції. Для більших обсягів даних також зручніше передавати фрагменти потоком за допомогою `send(..., data)` і стискати їх на стороні контролера, а не створювати тисячі невеликих файлів у цільовому процесі.

Існують також старіші засоби userland, як-от [`readmem`](https://github.com/gdbinit/readmem), але вони корисні переважно як **довідкові приклади коду** для дампу безпосередньо через `task_for_pid`/`vm_read` і погано підтримуються для сучасних робочих процесів на Apple Silicon.

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>Знімки купи / віртуальної пам’яті у форматі `.memgraph`

Якщо вас цікавлять переважно **об’єкти купи**, **походження виділень пам’яті** або знімок, який можна перенести на інший комп’ютер, файл `.memgraph` часто практичніший за величезний Mach-O core. Інструмент `leaks` може створити такий файл із запущеного процесу:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

Потім проаналізуйте його офлайн за допомогою стандартних інструментів Apple:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

`stringdups` — головна причина зберігати захоплення `-fullContent`, адже в мінімальному `.memgraph` не зберігаються мітки, що описують вміст пам’яті.

Це особливо корисно, коли:

- Потрібен **менший знімок, яким легко поділитися** , а не повний core-файл
- Було ввімкнено `MallocStackLogging`, і вам потрібні **зворотні трасування виділень пам’яті**
- Ви вже знаєте **цікаву адресу в купі** й хочете дослідити її далі за допомогою `malloc_history`
- Потрібен швидкий **розбір віртуальної пам’яті/купи** , перш ніж вирішити, чи вартий повний дамп зайвого шуму

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>Диференційний аналіз дампів пам’яті

Якщо ви контролюєте спосіб запуску цільового процесу, увімкніть **історичне журналювання виділень пам’яті** перед запуском, щоб у подальших знімках зберігалися корисні стеки викликів виділення та звільнення пам’яті:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

Потім зробіть знімки до та після потрібної дії й порівняйте їх офлайн:

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

Це практичний спосіб виявити **об’єкти, створені після автентифікації**, **великі буфери `CFData`** або **анонімні області віртуальної пам’яті** , які з’являються лише після етапу розшифрування, розпакування чи отримання секрету.

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Для цілей із великою кількістю Swift-коду: `swift-inspect`

Для програм, які зберігають цінні дані всередині **об’єктів середовища виконання Swift**, `swift-inspect` може стати корисним доповненням до LLDB або Frida. Замість того щоб спершу скидати все, можна запитувати певні структури середовища виконання Swift у живому процесі:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

Це зручно, щоб виявити:

- Великі масиви Swift, у яких буферизуються цікаві дані
- Виділення пам’яті під метадані, що вказують на типи, завантажені під час виконання
- Стан конкурентного виконання Swift (`Task`, зв’язки між акторами й потоками) перед цільовим дампом

Докладніше про аналіз об’єктів під час виконання, коли ви вже можете перевіряти процес, читайте [на окремій сторінці про об’єкти в пам’яті](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).

## <span class="translation-source-anchor" id="quick-triage-notes"></span>Короткі нотатки для первинного аналізу

- `sysctl vm.swapusage` і досі дає змогу швидко перевірити **використання файлу підкачки** та з’ясувати, чи **зашифрований** він.
- `sleepimage` залишається актуальним переважно для сценаріїв **гібернації/безпечного сну** , але сучасні системи зазвичай захищають його, тому його слід розглядати як **джерело артефактів для перевірки**, а не як надійний спосіб отримання даних.
- У нових версіях macOS **дамп на рівні процесу** зазвичай реалістичніший за **повне створення образу фізичної пам’яті** , якщо тільки ви не контролюєте політику завантаження, стан SIP і завантаження kext.

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Дозволяти чи ні get-task-allow: аналіз безпеки macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [Сторінка довідника leaks(1)](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
