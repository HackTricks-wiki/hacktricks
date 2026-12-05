# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>Програми для macOS — дослідження, налагодження та фазинг

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>Статичний аналіз

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool, objdump і nm

```bash
otool -L /bin/ls #List dynamically linked libraries
otool -tv /bin/ps #Decompile application
```

```bash
objdump -m --dylibs-used /bin/ls #List dynamically linked libraries
objdump -m -h /bin/ls # Get headers information
objdump -m --syms /bin/ls # Check if the symbol table exists to get function names
objdump -m --full-contents /bin/ls # Dump every section
objdump -d /bin/ls # Dissasemble the binary
objdump --disassemble-symbols=_hello --x86-asm-syntax=intel toolsdemo #Disassemble a function using intel flavour
```

```bash
nm -m ./tccd # List of symbols
```

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (раніше jtool2)

Ви можете [**завантажити disarm тут**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> Зверніть увагу, що **`disarm`** також працює зі стиснутими файлами IM4P (наприклад, `kernelcache`) і може витягувати лише потрібні частини або навіть аналізувати потрібну частину без її витягування.

```bash
export JCOLOR=1
ARCH=arm64e disarm -c -i -I --signature /path/bin # Get bin info and signature
ARCH=arm64e disarm -c -l /path/bin # Get binary sections
ARCH=arm64e disarm -c -L /path/bin # Get binary commands (dependencies included)
ARCH=arm64e disarm -c -S /path/bin # Get symbols (func names, strings...)
ARCH=arm64e disarm -c -d /path/bin # Get disasembled

disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache
JDEBUG=1 disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache with debug info
disarm -r "code signature" /bin/ps # Check code signature of a binary
disarm -e "code signature" /bin/ps # Extract code signature of a binary
```


### <span class="translation-source-anchor" id="codesign--ldid"></span>Підписування коду / ldid

> [!TIP]
> **`Codesign`** можна знайти в **macOS** , а **`ldid`** — в **iOS**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo

# Get signature info
ldid -h <binary>

# Get entitlements
ldid -e <binary>

# Change entilements
## /tmp/entl.xml is a XML file with the new entitlements to add
ldid -S/tmp/entl.xml <binary>
```

### <span class="translation-source-anchor" id="suspiciouspackage"></span>Підозрілий пакет

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) — це інструмент для перевірки файлів **.pkg** (інсталяторів), який дає змогу побачити їхній вміст до встановлення.\
У цих інсталяторів є bash-скрипти `preinstall` і `postinstall`, якими автори шкідливого ПЗ зазвичай зловживають, щоб **забезпечити** **закріплення** **шкідливого ПЗ**.

### hdiutil

Цей інструмент **підключає** файли образів дисків Apple (`.dmg`), щоб їх можна було перевірити до запуску будь-чого:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

Його буде підключено в `/Volumes`

### <span class="translation-source-anchor" id="packed-binaries"></span>Упаковані бінарні файли

- Перевірте ентропію: чи не надто вона висока
- Перевірте рядки (якщо зрозумілих рядків майже немає, файл упакований)
- Пакувальник UPX для macOS створює секцію з назвою `__XHDR`.

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Статичний аналіз Objective-C

### <span class="translation-source-anchor" id="metadata"></span>Метадані

> [!CAUTION]
> Зверніть увагу, що програми, написані на Objective-C, **зберігають** оголошення своїх класів **під час** **компіляції** у [бінарні файли Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md). Такі оголошення класів **містять** назву й тип:

- Визначені інтерфейси
- Методи інтерфейсу
- Змінні екземпляра інтерфейсу
- Визначені протоколи

Зверніть увагу, що ці назви можуть бути обфусковані, щоб ускладнити зворотний аналіз бінарного файла.

### <span class="translation-source-anchor" id="function-calling"></span>Виклик функцій

Коли в бінарному файлі, що використовує Objective-C, викликається функція, скомпільований код замість безпосереднього виклику цієї функції викликає **`objc_msgSend`**. Саме вона викликає кінцеву функцію:

![Метадані — виклик функцій: коли в бінарному файлі, що використовує Objective-C, викликається функція, скомпільований код замість безпосереднього виклику цієї функції викликає objc msgSend . Саме вона...](<../../../images/image (305).png>)

Параметри, які очікує ця функція:

- Перший параметр (**self**) — це «вказівник на **екземпляр класу, який має отримати повідомлення**». Простіше кажучи, це об’єкт, до якого застосовується метод. Якщо метод є методом класу, це буде екземпляр об’єкта класу (як цілого), тоді як для методу екземпляра self вказуватиме на створений екземпляр класу як об’єкт.
- Другий параметр (**op**) — це «селектор методу, який обробляє повідомлення». Простіше кажучи, це просто **назва методу.**
- Решта параметрів — це будь-які **значення, потрібні методу** (op).

На цій сторінці описано, як **легко отримати цю інформацію за допомогою `lldb` в ARM64** :


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Аргумент**      | **Регістр**                                                    | **(для) objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **1-й аргумент**  | **rdi**                                                         | **self: об’єкт, до якого застосовується метод** |
| **2-й аргумент**  | **rsi**                                                         | **op: назва методу**                             |
| **3-й аргумент**  | **rdx**                                                         | **1-й аргумент методу**                         |
| **4-й аргумент**  | **rcx**                                                         | **2-й аргумент методу**                         |
| **5-й аргумент**  | **r8**                                                          | **3-й аргумент методу**                         |
| **6-й аргумент**  | **r9**                                                          | **4-й аргумент методу**                         |
| **7-й і наступні аргументи** | <p><strong>rsp+</strong><br><strong>(у стеку)</strong></p> | **5-й і наступні аргументи методу**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Дамп метаданих Objective-C

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump) — це інструмент для дампу класів у двійкових файлах Objective-C. У GitHub згадуються dylib, але інструмент також працює з виконуваними файлами.

```bash
./dynadump dump /path/to/bin
```

На момент написання це **найкращий із доступних інструментів**.

#### <span class="translation-source-anchor" id="regular-tools"></span>Звичайні інструменти

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/) — це оригінальний інструмент для створення оголошень класів, категорій і протоколів у форматованому коді Objective-C.

Він застарів і більше не підтримується, тож, імовірно, працюватиме некоректно.

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump) — це сучасний кросплатформний інструмент для дампу класів Objective-C. На відміну від наявних інструментів, iCDump може працювати незалежно від екосистеми Apple та надає прив’язки Python.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Статичний аналіз Swift

Для бінарних файлів Swift завдяки сумісності з Objective-C іноді можна отримати оголошення за допомогою [class-dump](https://github.com/nygard/class-dump/), але не завжди.

За допомогою команд **`jtool -l`** або **`otool -l`** можна знайти кілька секцій, назви яких починаються з префікса **`__swift5`** :

```bash
jtool2 -l /Applications/Stocks.app/Contents/MacOS/Stocks
LC 00: LC_SEGMENT_64              Mem: 0x000000000-0x100000000    __PAGEZERO
LC 01: LC_SEGMENT_64              Mem: 0x100000000-0x100028000    __TEXT
    [...]
    Mem: 0x100026630-0x100026d54        __TEXT.__swift5_typeref
    Mem: 0x100026d60-0x100027061        __TEXT.__swift5_reflstr
    Mem: 0x100027064-0x1000274cc        __TEXT.__swift5_fieldmd
    Mem: 0x1000274cc-0x100027608        __TEXT.__swift5_capture
    [...]
```

Додаткову інформацію про [**відомості, що зберігаються в цих секціях, можна знайти в цій публікації блогу**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

Крім того, **бінарні файли Swift можуть містити символи** (наприклад, бібліотеки мають зберігати символи, щоб їхні функції можна було викликати). **Символи зазвичай містять інформацію про назву функції** та атрибути у потворному вигляді, тож вони дуже корисні; існують «**деманглери»** , які можуть відновити оригінальну назву:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>Динамічний аналіз

> [!WARNING]
> **Не вимикайте SIP як стандартний крок налагодження.** Збірки для розробки з `com.apple.security.get-task-allow` можна налагоджувати, не вимикаючи SIP. Перш ніж використовувати LLDB, перевірте ціль за допомогою `codesign -d --entitlements :- /path/to/binary`. Самого дозволу на налагодження недостатньо для доступу до цілей, захищених SIP.<sup>[[15]](#references)</sup>
>
> У поширюваному застосунку з посиленим захистом середовища виконання зазвичай немає `get-task-allow`, тому налагоджувач не зможе до нього приєднатися. За можливості використовуйте надану розробником збірку для налагодження; повторне підписування тимчасової копії може змінити поведінку, яку ви тестуєте. Якщо для захищеної цілі потрібно вимкнути SIP, використовуйте окрему тестову машину або віртуальну машину, а не ту, на яку покладаєтеся.<sup>[[16]](#references)</sup>
>
> Раніше для захищеної цілі в ізольованому тестовому середовищі наводили такі альтернативи:
>
> Зверніть увагу: щоб налагоджувати бінарні файли, потрібно вимкнути SIP (`csrutil disable` або `csrutil enable --without debug`) або скопіювати бінарні файли до тимчасової папки й видалити підпис за допомогою `codesign --remove-signature <binary-path>` або дозволити налагодження бінарного файла (можна скористатися [цим скриптом](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b))
>
> Це не є загальною вимогою SIP: надавайте перевагу збірці для налагодження та пам’ятайте, що копіювання або зміна підпису можуть змінити поведінку, яку ви тестуєте.

> [!WARNING]
> Зверніть увагу: щоб **інструментувати системні бінарні файли** (наприклад, `cloudconfigurationd`) у macOS, **SIP потрібно вимкнути** (простого видалення підпису недостатньо).

### <span class="translation-source-anchor" id="apis"></span>API

macOS надає кілька цікавих API, які містять інформацію про процеси:

- `proc_info`: основний API, що надає багато інформації про кожен процес. Щоб отримати інформацію про інші процеси, потрібні права root, але спеціальні дозволи чи порти Mach не потрібні.
- `libsysmon.dylib`: надає інформацію про процеси через функції XPC, але для виклику потрібен дозвіл `com.apple.sysmond.client`.

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Знімки стеку та мікрознімки стеку

**Знімання стеку** — це метод фіксації стану процесів, зокрема стеків викликів усіх запущених потоків. Це особливо корисно для налагодження, аналізу продуктивності та розуміння поведінки системи в певний момент часу. В iOS і macOS знімати стек можна за допомогою різних інструментів і методів, зокрема утиліт **`sample`** і **`spindump`**.

### <span class="translation-source-anchor" id="sysdiagnose"></span>Системна діагностика

Цей інструмент (`/usr/bini/ysdiagnose`) збирає багато інформації з вашого комп’ютера, виконуючи десятки різних команд, як-от `ps`, `zprint`...

Його потрібно запускати від імені **root** , а демон `/usr/libexec/sysdiagnosed` має дуже цікаві права, як-от `com.apple.system-task-ports` і `get-task-allow`.

Його plist-файл розташовано в `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist`, де оголошено 3 MachServices:

- `com.apple.sysdiagnose.CacheDelete`: видаляє старі архіви з /var/rmp
- `com.apple.sysdiagnose.kernel.ipc`: спеціальний порт 23 (ядро)
- `com.apple.sysdiagnose.service.xpc`: інтерфейс користувацького режиму через клас Obj-C `Libsysdiagnose`. Можна передати три аргументи у словнику (`compress`, `display`, `run`)

### <span class="translation-source-anchor" id="unified-logs"></span>Уніфіковані журнали

macOS створює докладні журнали, корисні для аналізу поведінки програм.

Деякі поля журналу містять тег `<private>`, щоб приховати інформацію, яка ідентифікує користувача або пристрій. У старіших інструкціях іноді описано встановлення сертифіката для відображення цих полів; у сучасних рекомендаціях із налагодження натомість використовують чітко визначений профіль конфігурації з параметром `Enable-Private-Data` або налаштування `OSLogPreferences` для окремої програми, а поведінка може відрізнятися залежно від підсистеми та версії macOS. Обговорення старих сертифікатів і профілів залишено в посиланнях. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>Ліва панель

У лівій панелі Hopper можна побачити символи (**мітки**) двійкового файла, список процедур і функцій (**Proc**) та рядки (**Str**). Це не всі рядки, а лише ті, що визначені в різних частинах файла Mach-O (наприклад, _cstring або_ `objc_methname`).

#### <span class="translation-source-anchor" id="middle-panel"></span>Середня панель

У середній панелі можна побачити **дизасембльований код**. Його можна переглядати як **необроблений** дизасембльований код, як **граф**, як **декомпільований код** і як **двійкові дані** , натиснувши відповідну піктограму:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

Клацнувши правою кнопкою миші на об’єкті коду, можна переглянути **посилання на цей об’єкт і з нього** або навіть змінити його назву (це не працює для декомпільованого псевдокоду):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

Крім того, **у нижній частині середньої панелі можна вводити команди Python**.

#### <span class="translation-source-anchor" id="right-panel"></span>Права панель

У правій панелі можна побачити корисну інформацію, як-от **історію навігації** (щоб зрозуміти, як ви опинилися в поточному місці), **граф викликів**, де можна побачити всі **функції, які викликають цю функцію** , і всі функції, які **викликає ця функція**, а також інформацію про **локальні змінні** .

### dtrace

Він надає користувачам доступ до програм на надзвичайно **низькому рівні** та дає змогу **відстежувати** **програми** і навіть змінювати потік їхнього виконання. Dtrace використовує **проби** , які **розміщені в ядрі** в таких місцях, як початок і кінець системних викликів.

DTrace використовує функцію **`dtrace_probe_create`** , щоб створити пробу для кожного системного виклику. Ці проби спрацьовують у **точках входу та виходу кожного системного виклику**. Взаємодія з DTrace відбувається через /dev/dtrace, доступний лише користувачеві root.<sup>[[1]](#references)</sup>

> [!TIP]
> Щоб увімкнути Dtrace, не вимикаючи повністю захист SIP, можна виконати в режимі відновлення: `csrutil enable --without dtrace`
>
> Також можна запускати **`dtrace`** або **`dtruss`** для двійкових файлів, які **ви скомпілювали**.

Доступні проби dtrace можна отримати за допомогою:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

Назва проби складається з чотирьох частин: провайдера, модуля, функції та назви (`fbt:mach_kernel:ptrace:entry`). Якщо не вказати якусь частину назви, Dtrace використовуватиме для неї символ підстановки.

Щоб налаштувати DTrace на активацію проб і визначити, які дії виконувати під час їхнього спрацьовування, потрібно скористатися мовою D.

Докладніше пояснення та додаткові приклади наведено в [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>Приклади

Виконайте `man -k dtrace`, щоб переглянути **доступні скрипти DTrace**. Наприклад: `sudo dtruss -n binary`

- Рядок

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- скрипт

```bash
syscall:::entry
/pid == $1/
{
}

#Log every syscall of a PID
sudo dtrace -s script.d 1234
```

```bash
syscall::open:entry
{
    printf("%s(%s)", probefunc, copyinstr(arg0));
}
syscall::close:entry
{
        printf("%s(%d)\n", probefunc, arg0);
}

#Log files opened and closed by a process
sudo dtrace -s b.d -c "cat /etc/hosts"
```

```bash
syscall:::entry
{
        ;
}
syscall:::return
{
        printf("=%d\n", arg1);
}

#Log sys calls with values
sudo dtrace -s syscalls_info.d -c "cat /etc/hosts"
```

### dtruss

```bash
dtruss -c ls #Get syscalls of ls
dtruss -c -p 1000 #get syscalls of PID 1000
```

### kdebug

Це засіб трасування ядра. Документовані коди можна знайти в **`/usr/share/misc/trace.codes`**.

Такі інструменти, як `latency`, `sc_usage`, `fs_usage` і `trace`, використовують його внутрішньо.

Для взаємодії з `kdebug` використовується `sysctl` через простір імен `kern.kdebug`; потрібні MIB можна знайти в `sys/sysctl.h`, а реалізацію функцій — у `bsd/kern/kdebug.c`.

Для взаємодії з kdebug за допомогою власного клієнта зазвичай виконують такі кроки:

- Видалити наявні налаштування за допомогою KERN_KDSETREMOVE
- Налаштувати трасування за допомогою KERN_KDSETBUF і KERN_KDSETUP
- Скористатися KERN_KDGETBUF, щоб отримати кількість записів у буфері
- Вилучити власний клієнт із трасування за допомогою KERN_KDPINDEX
- Увімкніть трасування за допомогою KERN_KDENABLE
- Зчитайте буфер, викликавши KERN_KDREADTR
- Щоб зіставити кожен потік із його процесом, викличте KERN_KDTHRMAP.

Щоб отримати цю інформацію, можна скористатися інструментом Apple **`trace`** або спеціальним інструментом [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html).

**Зверніть увагу: Kdebug доступний лише для одного користувача одночасно.** Тому одночасно можна запустити лише один інструмент, що використовує k-debug.

### ktrace

API `ktrace_*` походять із `libktrace.dylib`, яка є оболонкою для API `Kdebug`. Тож клієнт може просто викликати `ktrace_session_create` і `ktrace_events_[single/class]`, щоб налаштувати зворотні виклики для певних кодів, а потім запустити їх за допомогою `ktrace_start`.

Цим інструментом можна користуватися, навіть коли **SIP активовано**

Як клієнт можна використовувати утиліту `ktrace`:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Або `tailspin`.

### kperf

Цей інструмент використовується для профілювання на рівні ядра й побудований на основі викликів `Kdebug`.

По суті, перевіряється глобальна змінна `kernel_debug_active`; якщо її встановлено, викликається `kperf_kdebug_handler` із кодом `Kdebug` та адресою кадру стека ядра, що викликає. Якщо код `Kdebug` збігається з одним із вибраних, застосовуються налаштовані «дії», подані у вигляді бітової маски (список параметрів див. у `osfmk/kperf/action.h`).

У Kperf також є таблиця MIB для sysctl: (від імені root) `sysctl kperf`. Цей код можна знайти у файлі `osfmk/kperf/kperfbsd.c`.

Крім того, підмножина функцій Kperf міститься в `kpc`, який надає інформацію про апаратні лічильники продуктивності.

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) — дуже корисний інструмент для перевірки дій, пов’язаних із процесами, які виконує процес (наприклад, для відстеження нових процесів, що їх створює певний процес).

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) — це інструмент для виведення зв’язків між процесами.\
Вам потрібно відстежувати роботу свого Mac за допомогою команди на кшталт **`sudo eslogger fork exec rename create > cap.json`** (терміналу, у якому запускається ця команда, потрібен повний доступ до диска — FDA). Потім можна завантажити JSON у цей інструмент, щоб переглянути всі зв’язки:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) відстежує файлові події, як-от створення, змінення та видалення файлів.

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) — це інструмент із графічним інтерфейсом, вигляд і принцип роботи якого можуть бути знайомі користувачам Windows за _Procmon_ від Microsoft Sysinternals. Цей інструмент дає змогу запускати й зупиняти запис різних типів подій, фільтрувати їх за категоріями, як-от файли, процеси, мережа тощо, а також зберігати записані події у форматі JSON.

### <span class="translation-source-anchor" id="apple-instruments"></span>Інструменти Apple

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) входить до інструментів розробника Xcode і використовується для моніторингу продуктивності програм, виявлення витоків пам’яті та відстеження активності файлової системи.

![Crescendo — Apple Instruments: Apple Instruments входить до інструментів розробника Xcode і використовується для моніторингу продуктивності програм, виявлення витоків пам’яті та відстеження активності файлової системи](<../../../images/image (1138).png>)

### fs_usage

Дозволяє відстежувати дії, виконувані процесами:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) зручний для перегляду **бібліотек** , які використовує бінарний файл, **файлів** , з якими він працює, і **мережевих** з’єднань.\
Він також перевіряє процеси бінарного файлу за допомогою **virustotal** і показує інформацію про бінарний файл.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

У [**цій публікації в блозі**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html) наведено приклад того, як **налагодити запущений демон** , який використовував **`PT_DENY_ATTACH`** , щоб заборонити налагодження, навіть якщо SIP було вимкнено.<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` — це специфічний для Darwin запит `ptrace(2)` зі значенням **31** (`0x1f`); інші аргументи ігноруються. Процес може викликати його безпосередньо, не створюючи дочірній процес, щоб заборонити подальше трасування батьківським процесом.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>Стан XNU та порядок викликів

Результат залежить від того, який запит `ptrace` першим надійде до XNU:<sup>[[11]](#references)[[12]](#references)</sup>

- **LLDB під’єднується першим:** `debugserver` використовує `PT_ATTACHEXC`; XNU перетворює його на `PT_ATTACH`, виконує авторизацію `KAUTH_PROCESS_CANTRACE` і встановлює прапорець `P_LTRACED` для цільового процесу. Наступний виклик `PT_DENY_ATTACH` виявляє цей прапорець і завершує цільовий процес із кодом `W_EXITCODE(ENOTSUP, 0)`; зазвичай LLDB показує статус **45** (`0x2d`).
- **Цільовий процес забороняє першим:** XNU встановлює `P_LNOATTACH`. Подальшу спробу під’єднання відхиляє механізм авторизації трасування процесів; під час обробки помилки під’єднання виявляється `P_LNOATTACH` і процесу, що намагається під’єднатися, надсилається `SIGSEGV`. У LLDB це може виглядати як втрата з’єднання з `debugserver`.

Щоб розрізнити ці сценарії, увімкніть журналювання `debugserver` перед запуском або під’єднанням і перевірте його запити `ptrace`:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>Статична ідентифікація та обхід захисту на ARM64

У необфускованому Mach-O для ARM64 знайдіть імпортований заглушковий символ `_ptrace` і перевірте місця його виклику. Перший цілочисельний аргумент передається в `w0`, тому за цією послідовністю можна безпосередньо виявити запит захисту від налагодження. Відсутність імпорту не є остаточним доказом, оскільки код може динамічно знаходити `ptrace`. Імпортований `_sysctl` також може вказувати на перевірки на налагодження, хоча його теж можна знаходити динамічно.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

У наведеному прикладі заміна безпосереднього значення з `0x1f` на `0x0` змінює запит на `PT_TRACE_ME` і дає програмі змогу продовжити роботу під LLDB. Це **обхід, специфічний для цього зразка**, а не універсальна операція без дії: перш ніж вирішувати, змінити запит, пропустити виклик чи примусово повернути успішний результат, перевірте перевірки значення, що повертається, та потік керування у викликачі.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** — це **фактичний стандарт** для **налагодження** двійкових файлів **macOS**.

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

Щоб використовувати в lldb варіант Intel, створіть у домашній теці файл **`.lldbinit`** із таким рядком:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> У lldb створіть дамп процесу за допомогою `process save-core`

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>Команда</strong></td><td><strong>Опис</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>Розпочати виконання, яке триватиме, доки не буде досягнуто точки зупинки або процес не завершиться.</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>Розпочати виконання й зупинитися в точці входу.</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>Продовжити виконання процесу, що налагоджується.</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>Виконати наступну інструкцію. Ця команда пропускає виклики функцій.</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>Виконати наступну інструкцію. На відміну від команди <code>nexti</code>, ця команда виконує перехід усередину викликів функцій.</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>Виконати решту інструкцій у поточній функції (кадрі), повернутися та зупинитися.</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>Призупинити виконання. Якщо процес запущено (<code>r</code>) або продовжено (<code>c</code>), він зупиниться в місці, де виконується зараз.</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # Будь-яка функція з назвою main</p>
<p><code>b &lt;binname&gt;`main</code> # Головна функція двійкового файла</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Головна функція вказаного двійкового файла</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Будь-який метод NSFileManager</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Зупинити виконання в усіх функціях цієї бібліотеки</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Список точок зупинки</p>
<p><code>br e/dis &lt;num&gt;</code> # Увімкнути/вимкнути точку зупинки</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # Довідка щодо команди точок зупинки</p>
<p><code>help memory write</code> # Довідка щодо запису в пам’ять</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>Відобразити пам’ять як рядок із нульовим завершенням.</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>Відобразити пам’ять як інструкцію асемблера.</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>Відобразити пам’ять як байт.</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>Виводить об’єкт, на який посилається параметр.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>Більшість API або методів Apple Objective-C повертають об’єкти, тому їх слід виводити командою «print object» (<code>po</code>) Якщо <code>po</code> не дає зрозумілого результату, скористайтеся <code>x/b</code>.</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Записати AAAA за цією адресою<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Записати AAAA за адресою
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # Дизасемблювати поточну функцію</p>
<p><code>dis -n &lt;funcname&gt;</code> # Дизасемблювати функцію</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Дизасемблювати функцію<br>
<code>dis -c 6</code> # Дизасемблювати шість рядків<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Дизасемблювати від однієї адреси до іншої<br>
<code>dis -p -c 4</code> # Почати дизасемблювання з поточної адреси</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # Переглянути масив із трьох компонентів у регістрі <code>x1</code></td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>Вивести карту пам’яті поточного процесу.</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # Отримати адресу кожного символу з CoreNLP</td></tr>
</tbody>
</table>

> [!TIP]
> Під час виклику функції **`objc_sendMsg`** регістр **rsi** містить **назву методу** у вигляді рядка з нульовим завершенням («C»). Щоб вивести назву через lldb, виконайте:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dynamic-analysis"></span>Протидія динамічному аналізу

#### <span class="translation-source-anchor" id="vm-detection"></span>Виявлення віртуальної машини

- Команда **`sysctl hw.model`** зазвичай повертає ідентифікатор моделі Mac на фізичному обладнанні, а у віртуальній машині може повертати інше значення.<sup>[[3]](#references)</sup>
- Деяке шкідливе ПЗ змінює значення **`hw.logicalcpu`** і **`hw.physicalcpu`** , намагаючись виявити, чи працює воно у віртуальній машині.<sup>[[4]](#references)</sup>
- Перед розпакуванням наступного етапу завантажувач також може запитувати через `sysctl` значення `kern.hv_vmm_present` і `machdep.cpu.brand_string`, щоб перевірити, чи працює він у віртуальній машині. Ці перевірки доповнюють, а не замінюють описану нижче перевірку підключення налагоджувача.<sup>[[20]](#references)</sup>
- Деяке шкідливе ПЗ також може **виявити** , що машина працює на базі **VMware** , за MAC-адресою (00:50:56).
- Також можна перевірити, **чи налагоджується процес** , за допомогою простого коду, наприклад:
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- Також можна викликати системний виклик `ptrace` із прапорцем `PT_DENY_ATTACH`. Це не дає налагоджувачу під’єднатися до процесу та трасувати його. Відомості про залежну від порядку поведінку XNU, журналювання `debugserver` і процес виправлення ARM64 наведено в [розділі PT_DENY_ATTACH](#page-title).<sup>[[7]](#references)[[12]](#references)</sup>
- Також можна викликати системний виклик **`ptrace`** із прапорцем **`PT_DENY_ATTACH`** . Відомості про залежну від порядку поведінку XNU, журналювання `debugserver` і процес виправлення ARM64 наведено в [розділі PT_DENY_ATTACH](#page-title).<sup>[[7]](#references)[[12]](#references)</sup>
  - Можна перевірити, чи функцію **`sysctl`** або **`ptrace`** було **імпортовано** (але шкідливе ПЗ може імпортувати її динамічно)
  - Як зазначено в цьому матеріалі, «[Як обійти методи протидії налагодженню: варіанти macOS ptrace](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)»:<sup>[[7]](#references)</sup>\
    «_Повідомлення Process # exited with **status = 45 (0x0000002d)** зазвичай є очевидною ознакою того, що ціль налагодження використовує **PT_DENY_ATTACH**_»
#### <span class="translation-source-anchor" id="fork-process-handoff"></span>Передавання керування процесом `fork()`

Процес може уникнути налагоджувача, який залишається під’єднаним до початкового PID: для цього він під час запуску викликає `fork()`, завершує батьківський процес (функція `fork()` повертає додатний PID дочірнього процесу), а захищену логіку виконує лише в дочірньому процесі (функція `fork()` повертає `0`). Пошук `fork` за допомогою `dlsym(RTLD_DEFAULT, "fork")` також усуває пряме місце виклику `_fork`, але це лише перешкода для аналізу: рядок із назвою символу та потік даних динамічного пошуку залишаються видимими у двійковому файлі Mach-O.<sup>[[13]](#references)[[14]](#references)</sup>

В arm64 виявляйте цей шаблон, відстежуючи потік даних, а не фіксовані адреси: перші два аргументи `dlsym` передаються в `x0` і `x1`, `RTLD_DEFAULT` може бути представлений як `-2` (наприклад, `movn x0, #1`), а пара `adrp`/`add` зазвичай формує адресу рядка `"fork"`. Після `bl` до заглушки `dlsym` відстежте повернений вказівник від `x0` через перевірку на null і збереження до подальшого непрямого виклику `blr`. Потім відстежте результат `fork()` у `w0`: нуль спрямовує до продовження дочірнього процесу, тоді як додатні значення та `-1` — до шляху батьківського процесу/помилки.<sup>[[13]](#references)[[14]](#references)</sup>

Статичний обхід — придушити непрямий виклик і змусити наявну перевірку результату спрямувати виконання шляхом дочірнього процесу. Наприклад, якщо компілятор згенерував наведену нижче послідовність, замініть `blr` і збереження результату на `nop`, задайте синтетичний нульовий результат і збережіть логіку порівняння/переходу. Тоді застосунок продовжить роботу з початковим PID, не створюючи дочірнього процесу; регістри інструкцій і цілі переходів потрібно адаптувати відповідно до проаналізованої збірки.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>Дампи пам’яті ядра

Дампи пам’яті ядра створюються, якщо:

- значення sysctl `kern.coredump` дорівнює 1 (за замовчуванням)
- процес не мав бітів suid/sgid або `kern.sugid_coredump` дорівнює 1 (за замовчуванням — 0)
- Ліміт `AS_CORE` дозволяє цю операцію. Створення дампів можна вимкнути командою `ulimit -c 0`, а знову ввімкнути командою `ulimit -c unlimited`.

У таких випадках дампи пам’яті ядра створюються відповідно до значення sysctl `kern.corefile` і зазвичай зберігаються у файлі `/cores/core/.%P`.

## <span class="translation-source-anchor" id="fuzzing"></span>Фаззинг

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrash **аналізує аварійно завершені процеси та зберігає звіт про збій на диску**. Звіт про збій містить інформацію, яка може **допомогти розробнику діагностувати** причину збою.\
Для застосунків та інших процесів, **що працюють у контексті launchd користувача**, ReportCrash запускається як LaunchAgent і зберігає звіти про збої в каталозі користувача `~/Library/Logs/DiagnosticReports/`\
Для служб, інших процесів, **що працюють у системному контексті launchd** , та інших привілейованих процесів ReportCrash запускається як LaunchDaemon і зберігає звіти про збої в системному каталозі `/Library/Logs/DiagnosticReports`

Якщо вас непокоїть, що звіти про збої **надсилаються до Apple** , їх можна вимкнути. Якщо ні, звіти про збої можуть допомогти **з’ясувати, чому стався збій сервера**.

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>Сон

Під час фаззингу в macOS не дозволяйте Mac переходити в режим сну:

- systemsetup -setsleep Ніколи
- pmset, Системні параметри
- [KeepingYouAwake](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>Розрив SSH-з’єднання

Якщо ви проводите фаззинг через SSH-з’єднання, важливо переконатися, що сеанс не перерветься. Для цього змініть файл sshd_config:

- TCPKeepAlive Так
- Інтервал активності клієнта 0
- Максимальна кількість перевірок активності клієнта 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>Внутрішні обробники

**Перейдіть на цю сторінку** , щоб дізнатися, як визначити, яка програма відповідає за **обробку зазначеної схеми або протоколу:**


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>Перелік мережевих процесів

Це корисно, щоб знайти процеси, які керують мережевими даними:

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

Або скористайтеся `netstat` чи `lsof`

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>Фаззинг Mach IPC зі збереженням стану

Служби Mach, доступні через привілейовані демони, є корисними цілями для фаззингу, якщо непривілейований клієнт або клієнт у пісочниці може отримати право на надсилання. Почніть із запису `MachServices` демона в launchd і скористайтеся [процесом аналізу MIG](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md), щоб зіставити ідентифікатори повідомлень з обробниками. Перш ніж змінювати байти, установіть точку зупину на серверній процедурі MIG, поки звичайний клієнт взаємодіє зі службою, і збережіть коректні запити як початкові вхідні дані. Зберігайте обов’язкові поля заголовка, розміри повідомлень і структуру дескрипторів, щоб мутації доходили до обробника, а не одразу відхилялися під час диспетчеризації.<sup>[[17]](#references)</sup>

Багато обробників залежать від попередніх викликів. Налаштуйте ініціалізацію стану служби у фаззинг-стенді, а потім обробляйте кожен вхідний набір даних як послідовність **операцій та аргументів**: надсилайте запити налаштування (наприклад, відкриття або створення), зберігайте отримані ідентифікатори й використовуйте їх у наступних запитах. Так зворотний зв’язок про покриття допоможе досліджувати переходи станів, а не раз по раз натикатися на перевірку неініціалізованого об’єкта.<sup>[[17]](#references)</sup>

Для закритої цілі фаззингу інструментувати внутрішній фаззинг-стенд, який викликає процедуру диспетчеризації MIG, можна за допомогою Jackalope/TinyInst. [Фаззинг-стенд CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) — це конкретна реалізація, а не готовий стенд для інших служб.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Перевіряйте кожен збій через реальний шлях IPC.** Фаззинг-стенд із прямою диспетчеризацією пропускає перевірку повідомлень Mach на рівні ядра й може давати хибнопозитивні результати, особливо якщо він передає некоректні дескриптори пам’яті або портів поза лінійним блоком (OOL). Виділіть у фаззинг-стенді коректну пам’ять для OOL, а потім повторно відтворіть скорочений тестовий випадок через `mach_msg` від клієнта з початковим доступом до служби й переконайтеся, що демон усе ще аварійно завершує роботу.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>Фаззери

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

Працює з інструментами командного рядка

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

Він «**просто працює**» з багатьма графічними інструментами macOS. Деякі програми мають додаткові вимоги, як-от унікальні імена файлів, певне розширення або читання файлів із контейнера ізольованого середовища (`~/Library/Containers/com.apple.Safari/Data`).

Деякі приклади:

```bash
# iBooks
litefuzz -l -c "/System/Applications/Books.app/Contents/MacOS/Books FUZZ" -i files/epub -o crashes/ibooks -t /Users/test/Library/Containers/com.apple.iBooksX/Data/tmp -x 10 -n 100000 -ez

# -l : Local
# -c : cmdline with FUZZ word (if not stdin is used)
# -i : input directory or file
# -o : Dir to output crashes
# -t : Dir to output runtime fuzzing artifacts
# -x : Tmeout for the run (default is 1)
# -n : Num of fuzzing iterations (default is 1)
# -e : enable second round fuzzing where any crashes found are reused as inputs
# -z : enable malloc debug helpers

# Font Book
litefuzz -l -c "/System/Applications/Font Book.app/Contents/MacOS/Font Book FUZZ" -i input/fonts -o crashes/font-book -x 2 -n 500000 -ez

# smbutil (using pcap capture)
litefuzz -lk -c "smbutil view smb://localhost:4455" -a tcp://localhost:4455 -i input/mac-smb-resp -p -n 100000 -z

# screensharingd (using pcap capture)
litefuzz -s -a tcp://localhost:5900 -i input/screenshared-session --reportcrash screensharingd -p -n 100000
```

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>Додаткова інформація про фаззинг у macOS

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Реагування на інциденти в OS X: сценарії та аналіз](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown — Літо фаззингу: MacOS — AppSec Village на DEF CON 29](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [Мистецтво шкідливого ПЗ для Mac, том I: аналіз](https://taomm.org/)
- [4] [No Starch Press — Мистецтво шкідливого ПЗ для Mac: посібник з аналізу шкідливого програмного забезпечення](https://nostarch.com/art-mac-malware)
- [5] [knight.sc — інформація, що зберігається в цьому розділі допису в блозі](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc — налагодження бінарних файлів Apple, які використовують Pt Deny Attach](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com — як обійти методи протидії налагодженню: варіанти ptrace у macOS](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Форуми розробників Apple — структуровані журнали Xcode та `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User — відображення приватних даних в уніфікованому журналі macOS](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Визначення запитів `ptrace.h` в Apple XNU](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Реалізація `ptrace` в Apple XNU у файлі `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society — внутрішня будова ptrace: як вона запобігає підключенню налагоджувача](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples — приклади використання fork](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society — метод протидії налагодженню з використанням dlsym і fork](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple — право доступу для інструментів налагодження](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Форуми розробників Apple — налагодження сторонньої програми із посиленим захистом](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero — Подолання звукового бар’єра, частина I: фаззинг CoreAudio за допомогою повідомлень Mach](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero — тестовий стенд CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero — фаззер Jackalope](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist — нова версія викрадача даних MacSync для macOS націлилася на ентузіастів криптовалют і розробників](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
