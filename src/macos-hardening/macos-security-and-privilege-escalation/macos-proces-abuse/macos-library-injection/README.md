# <span class="translation-source-anchor" id="macos-library-injection"></span>Ін’єкція бібліотек у macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Код **dyld має відкритий вихідний код** і доступний за адресою [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) ; також можна завантажити tar-архів за **такою URL-адресою, як** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Процес Dyld**

Погляньте, як Dyld завантажує бібліотеки в бінарні файли:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Дивіться також: [Рефлексивне завантаження Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Це аналог [**LD_PRELOAD у Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Він дає змогу вказати бібліотеку за шляхом, яку процес завантажить під час запуску (якщо змінну середовища ввімкнено)<sup>[[4]](#references)</sup>

Цей метод також можна **використовувати як метод ASEP**, оскільки кожна встановлена програма має файл plist із назвою "Info.plist", який дає змогу **задавати змінні середовища** за допомогою ключа `LSEnvironmental`.

> [!TIP]
> Починаючи з 2012 року **Apple суттєво обмежила можливості** **`DYLD_INSERT_LIBRARIES`**. Процес вважається **обмеженим** — і тоді `dyld` видаляє з його середовища всі змінні `DYLD_*` — якщо виконується будь-яка з таких умов:
>
> - Бінарний файл має `setuid/setgid`
> - Mach-O містить секцію **`__RESTRICT/__restrict`**
> - Бінарний файл підписано з використанням hardened runtime, і AMFI не надає йому дозволів на «змінні шляху/виведення», тобто він не має [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Перевірте **entitlements** бінарного файлу за допомогою: `codesign -dv --entitlements :- </path/to/bin>`
>
> У поточній версії `dyld` це вже не визначається лише `dyld`: `ProcessConfig::Security::Security()` звертається до **AMFI** через `amfi_check_dyld_policy_self()`, а потім викликає `pruneEnvVars()`. Точний код покроково розглянуто нижче в розділі [Видалення змінних середовища `DYLD_*`](#prune-dyld_-env-variables).

### <span class="translation-source-anchor" id="library-validation"></span>Перевірка бібліотек

Навіть якщо бінарний файл допускає змінну середовища **`DYLD_INSERT_LIBRARIES`**, він не завантажить користувацьку бібліотеку, якщо перевіряє її підпис.

Щоб завантажити користувацьку бібліотеку, бінарний файл повинен мати **одне з таких entitlements**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

або бінарний файл **не повинен** мати **прапорця hardened runtime** чи **прапорця library validation**.

Перевірити, чи має бінарний файл **hardened runtime**, можна за допомогою `codesign --display --verbose <bin>`: перевірте прапорець runtime у **`CodeDirectory`**, наприклад: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Також можна завантажити бібліотеку, якщо її **підписано тим самим сертифікатом, що й бінарний файл**.

Приклад того, як цим скористатися і як перевірити обмеження, дивіться тут:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Перехоплення dylib

> [!CAUTION]
> Пам’ятайте, що для атак із перехопленням dylib **також діють наведені вище обмеження Library Validation**.

Як і у Windows, у macOS можна **перехоплювати dylib**, щоб змусити **застосунки виконувати довільний код**. Зі звичайного облікового запису користувача це може бути неможливо, оскільки для запису всередину пакета `.app` з метою перехоплення бібліотеки може знадобитися дозвіл TCC.\
Однак спосіб, у який застосунки **macOS** **завантажують** бібліотеки, **має більше обмежень**, ніж у Windows. Розробники шкідливого ПЗ все ще можуть використовувати цю техніку для **прихованості**, але скористатися нею для підвищення привілеїв значно менш імовірно.

По-перше, **частіше** трапляється, що **бінарні файли MacOS указують повний шлях** до бібліотек, які потрібно завантажити. По-друге, **MacOS ніколи не шукає** бібліотеки в каталогах зі **$PATH**.

**Основна** частина **коду**, пов’язаного з цією функціональністю, міститься в **`ImageLoader::recursiveLoadLibraries`** у `ImageLoader.cpp`.

Бінарний файл macho може використовувати **4 різні команди заголовка** для завантаження бібліотек:

- Команда **`LC_LOAD_DYLIB`** — це звичайна команда для завантаження dylib.
- Команда **`LC_LOAD_WEAK_DYLIB`** працює як попередня, але якщо dylib не знайдено, виконання продовжується без помилки.
- Команда **`LC_REEXPORT_DYLIB`** проксіює (або реекспортує) символи з іншої бібліотеки.
- Команду **`LC_LOAD_UPWARD_DYLIB`** використовують, коли дві бібліотеки залежать одна від одної (це називається _висхідною залежністю_).

Однак є **2 типи перехоплення dylib**:

- **Відсутні слабко зв’язані бібліотеки**: Це означає, що програма намагатиметься завантажити бібліотеку, якої не існує і яку налаштовано через **LC_LOAD_WEAK_DYLIB**. Тоді, **якщо зловмисник розмістить dylib там, де програма очікує її знайти, цю бібліотеку буде завантажено**.
  - Те, що зв’язування є «слабким», означає, що програма продовжить працювати, навіть якщо бібліотеку не знайдено.
  - **Пов’язаний із цим код** міститься у функції `ImageLoaderMachO::doGetDependentLibraries` з `ImageLoaderMachO.cpp`, де `lib->required` є лише `false`, коли `LC_LOAD_WEAK_DYLIB` має значення true.
  - **Знайдіть слабко зв’язані бібліотеки** у бінарних файлах за допомогою наведеної далі команди (нижче є приклад того, як створювати бібліотеки для hijacking):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Налаштовано з @rpath**: бінарні файли Mach-O можуть містити команди **`LC_RPATH`** і **`LC_LOAD_DYLIB`**. Залежно від **значень** цих команд **бібліотеки** **завантажуватимуться** з **різних каталогів**.
  - **`LC_RPATH`** містить шляхи до деяких папок, з яких бінарний файл завантажує бібліотеки.
  - **`LC_LOAD_DYLIB`** містить шляхи до конкретних бібліотек, які потрібно завантажити. Ці шляхи можуть містити **`@rpath`**, який буде **замінено** значеннями з **`LC_RPATH`**. Якщо в **`LC_RPATH`** є кілька шляхів, кожен із них використовуватиметься для пошуку бібліотеки, яку потрібно завантажити. Приклад:
    - Якщо **`LC_LOAD_DYLIB`** містить `@rpath/library.dylib`, а **`LC_RPATH`** містить `/application/app.app/Contents/Framework/v1/` і `/application/app.app/Contents/Framework/v2/`, для завантаження `library.dylib` використовуватимуться обидві папки. Якщо бібліотеки немає в `[...]/v1/`, зловмисник може розмістити її там і перехопити завантаження бібліотеки з `[...]/v2/`, оскільки шляхи в **`LC_LOAD_DYLIB`** перевіряються за порядком.
  - **Знайти шляхи rpath і бібліотеки** в бінарних файлах можна за допомогою: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: це **шлях** до каталогу, що містить **основний виконуваний файл**.
>
> **`@loader_path`**: це **шлях** до **каталогу**, що містить **бінарний файл Mach-O** з командою завантаження.
>
> - Коли використовується у виконуваному файлі, **`@loader_path`** фактично **збігається** з **`@executable_path`**.
> - Коли використовується в **dylib**, **`@loader_path`** указує **шлях** до **dylib**.

**Підвищити привілеї** через цю функціональність можна в рідкісному випадку, коли **програма**, яку запускає **root**, **шукає** певну **бібліотеку в папці, до якої зловмисник має права на запис.**

> [!TIP]
> Зручний **сканер** для пошуку **відсутніх бібліотек** у програмах — [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html); також є [**версія для CLI**](https://github.com/pandazheng/DylibHijack).\
> Докладний **звіт із технічними деталями** про цю техніку можна знайти [**тут**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Приклад**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Перехоплення Dlopen

> [!CAUTION]
> Пам’ятайте, що **згадані раніше обмеження Library Validation також діють** під час атак із перехопленням Dlopen.

Із **`man dlopen`**:

- Коли шлях **не містить символу косої риски** (тобто складається лише з назви файлу), **dlopen() виконуватиме пошук**. Якщо під час запуску було задано **`$DYLD_LIBRARY_PATH`**, dyld спочатку **шукатиме в цьому каталозі**. Далі, якщо mach-o-файл, що викликає функцію, або основний виконуваний файл указує **`LC_RPATH`**, dyld **шукатиме в цих** каталогах. Потім, якщо процес **не має обмежень**, dyld шукатиме в **поточному робочому каталозі**. Нарешті, для старих бінарних файлів dyld спробує резервні варіанти. Якщо під час запуску було задано **`$DYLD_FALLBACK_LIBRARY_PATH`**, dyld шукатиме в **цих каталогах**; інакше dyld шукатиме в **`/usr/local/lib/`** (якщо процес не має обмежень), а потім у **`/usr/lib/`** (цю інформацію взято з **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(якщо немає обмежень)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (якщо немає обмежень)
  6. `/usr/lib/`

> [!CAUTION]
> Якщо в назві немає косих рисок, перехоплення можна здійснити двома способами:
>
> - Якщо будь-який каталог **`LC_RPATH`** **доступний для запису** (але підпис перевіряється, тому для цього також потрібно, щоб бінарний файл не мав обмежень)
> - Якщо бінарний файл **не має обмежень**, тоді можна завантажити щось із CWD (або скористатися однією зі згаданих змінних середовища)

- Коли шлях **має вигляд шляху до фреймворку** (наприклад, `/stuff/foo.framework/foo`), якщо під час запуску було задано **`$DYLD_FRAMEWORK_PATH`**, dyld спочатку шукатиме в цьому каталозі **частковий шлях до фреймворку** (наприклад, `foo.framework/foo`). Далі dyld спробує **вказаний шлях без змін** (використовуючи поточний робочий каталог для відносних шляхів). Нарешті, для старих бінарних файлів dyld спробує резервні варіанти. Якщо під час запуску було задано **`$DYLD_FALLBACK_FRAMEWORK_PATH`**, dyld шукатиме в цих каталогах. Інакше він шукатиме в **`/Library/Frameworks`** (у macOS, якщо процес не має обмежень), а потім у **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. вказаний шлях (з використанням поточного робочого каталогу для відносних шляхів, якщо немає обмежень)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (якщо немає обмежень)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Якщо це шлях до фреймворку, його можна перехопити так:
>
> - Якщо процес **не має обмежень**, скористатися **відносним шляхом від CWD** або згаданими змінними середовища (хоча в документації про це не сказано, якщо процес має обмеження, змінні середовища DYLD\_\* видаляються)

- Коли шлях **містить скісну риску, але не є шляхом до фреймворку** (тобто це повний або частковий шлях до dylib), dlopen() спочатку шукає в **`$DYLD_LIBRARY_PATH`** (якщо задано; використовуючи кінцевий компонент шляху). Далі dyld **пробує вказаний шлях** (для відносних шляхів — відносно поточного робочого каталогу, але лише для процесів без обмежень). Нарешті, для старіших бінарних файлів dyld спробує резервні шляхи. Якщо **`$DYLD_FALLBACK_LIBRARY_PATH`** було задано під час запуску, dyld шукатиме в цих каталогах; інакше dyld шукатиме в **`/usr/local/lib/`** (якщо процес не має обмежень), а потім у **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. вказаний шлях (для відносних шляхів — відносно поточного робочого каталогу, якщо процес не має обмежень)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (якщо процес не має обмежень)
  5. `/usr/lib/`

> [!CAUTION]
> Якщо назва містить скісні риски й не позначає фреймворк, перехопити завантаження можна так:
>
> - Якщо бінарний файл **не має обмежень**, можна завантажити щось із поточного робочого каталогу або `/usr/local/lib` (чи використати одну зі згаданих змінних середовища)

> [!TIP]
> Примітка: **Немає** конфігураційних файлів, які дають змогу **керувати пошуком dlopen**.
>
> Примітка: Якщо основний виконуваний файл є **бінарним файлом set\[ug]id або має кодовий підпис із правами entitlements**, то **всі змінні середовища ігноруються** й можна використовувати лише повний шлях ([перегляньте обмеження DYLD_INSERT_LIBRARIES](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions) для докладнішої інформації)
>
> Примітка: Платформи Apple використовують «універсальні» файли для поєднання 32-бітних і 64-бітних бібліотек. Це означає, що **окремих шляхів пошуку для 32-бітних і 64-бітних бібліотек немає**.
>
> Примітка: На платформах Apple більшість dylib операційної системи **об’єднано в кеші dyld**, і вони не існують як окремі файли на диску. Тому виклик **`stat()`** для попередньої перевірки існування dylib операційної системи **не спрацює**. Однак **`dlopen_preflight()`** використовує ті самі кроки, що й **`dlopen()`**, щоб знайти сумісний файл mach-o.

**Перевірка шляхів**

Перевірмо всі варіанти за допомогою такого коду:

```c
// gcc dlopentest.c -o dlopentest -Wl,-rpath,/tmp/test
#include <dlfcn.h>
#include <stdio.h>

int main(void)
{
    void* handle;

    fprintf("--- No slash ---\n");
    handle = dlopen("just_name_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative framework ---\n");
    handle = dlopen("a/framework/rel_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs framework ---\n");
    handle = dlopen("/a/abs/framework/abs_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative Path ---\n");
    handle = dlopen("a/folder/rel_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs Path ---\n");
    handle = dlopen("/a/abs/folder/abs_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    return 0;
}
```

Якщо скомпілювати та запустити його, можна побачити, **де безуспішно шукали кожну бібліотеку**. Також можна **відфільтрувати журнали FS**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Перехоплення відносного шляху

Якщо **привілейований бінарний файл/застосунок** (наприклад, SUID-файл або бінарний файл із потужними правами) **завантажує бібліотеку за відносним шляхом** (наприклад, за допомогою `@executable_path` або `@loader_path`) і для нього **вимкнено перевірку бібліотек**, бінарний файл можна перемістити туди, де зловмисник зможе **змінити бібліотеку, що завантажується за відносним шляхом**, і використати це для ін’єкції коду в процес.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Видалення змінних середовища `DYLD_*`

У старіших випусках `dyld` (`dyld2.cpp`) це рішення ухвалювалося в межах процесу за допомогою `issetugid()`, `hasRestrictedSegment()` і `csops(CS_OPS_STATUS)`. У **поточній версії `dyld` ухвалення рішення делеговано AMFI**, а код міститься в `ProcessConfig::Security::Security()` у `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

```cpp
    const uint64_t amfiFlags = getAMFI(process, syscall);
    this->allowAtPaths              = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
    this->allowEnvVarsPrint         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS);
    this->allowEnvVarsPath          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS);
    this->allowEnvVarsSharedCache   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE);
    this->allowClassicFallbackPaths = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS);
    this->allowInsertFailures       = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION);
    this->allowInterposing          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING);
    this->allowEmbeddedVars         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS);
    this->allowDevelopmentVars      = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_DEVELOPMENT_VARS);
    this->allowLibSystemOverrides   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBSYSTEM_OVERRIDE);
    ...
    // env vars are only pruned on macOS
    switch ( process.platform.value() ) {
        case PLATFORM_MACOS:
        case PLATFORM_IOSMAC:
        case PLATFORM_DRIVERKIT:
            break;
        default:
            return;
    }

    // env vars are only pruned when process is restricted
    if ( this->allowEnvVarsPrint || this->allowEnvVarsPath || this->allowEnvVarsSharedCache )
        return;

    this->pruneEnvVars(process);
```

Із цього варто виокремити два моменти:

- Відсікання відбувається лише на **macOS / Mac Catalyst / DriverKit** — і лише тоді, коли AMFI не надав **жодного** з `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- У запиті до AMFI використовуються властивості самого виконуваного файлу:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

де `isRestricted()` — це буквально перевірка сегмента `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` потім видаляє **кожну** змінну, ім’я якої починається з `DYLD_`, і зсуває параметри `apple[]` вниз, тож дочірні процеси обмеженого процесу також їх не успадковують:

```cpp
    // For security, setuid programs ignore DYLD_* environment variables.
    // Additionally, the DYLD_* environment variables are removed
    // from the environment, so that any child processes doesn't see them.
    for ( const char* const* s = proc.envp; *s != NULL; s++ ) {
        if ( strncmp(*s, "DYLD_", 5) != 0 ) {
            *d++ = *s;
        }
        ...
```

> [!TIP]
> Практичний наслідок: **`DYLD_*` видаляється, коли на процес накладено обмеження** — через setuid/setgid, секцію `__RESTRICT/__restrict` або бінарні файли з hardened runtime чи entitlement, для яких AMFI відмовляється надавати прапорці path/print. Якщо ж для процесу діє лише **library validation** (`CS_REQUIRE_LV`), змінні зберігаються, але вставлена dylib має бути підписана з **тим самим Team ID** (або Apple), тож для фактичного впровадження коду потрібен один з entitlement, що вимикають library validation.

Оскільки рішення тепер ухвалює AMFI, найшвидший спосіб з’ясувати, що буде дозволено конкретному бінарному файлу, — перевірити те, на що орієнтується AMFI: entitlement і прапорці підпису, а не сам `dyld`:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Перевірка обмежень

### <span class="translation-source-anchor" id="suid--sgid"></span>SUID і SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Розділ `__RESTRICT` із сегментом `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Посилений режим виконання

Створіть новий сертифікат у Keychain і використайте його для підписування бінарного файлу:

```bash
# Apply runtime protection
codesign -s <cert-name> --option=runtime ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello #Library won't be injected

# Apply library validation
codesign -f -s <cert-name> --option=library ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed #Will throw an error because signature of binary and library aren't signed by same cert (signs must be from a valid Apple-signed developer certificate)

# Sign it
## If the signature is from an unverified developer the injection will still work
## If it's from a verified developer, it won't
codesign -f -s <cert-name> inject.dylib
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed

# Apply CS_RESTRICT protection
codesign -f -s <cert-name> --option=restrict hello-signed
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed # Won't work
```

> [!CAUTION]
> Зауважте, що навіть якщо бінарні файли підписані з прапорцями **`0x0(none)`**, під час виконання вони можуть динамічно отримати прапорець **`CS_RESTRICT`**, тому цей прийом для них не спрацює.
>
> Перевірити, чи має процес цей прапорець, можна так (отримайте [**csops тут**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> а потім перевірте, чи встановлено прапорець 0x800.

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (перевірка `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (запуск процесу та вставлення бібліотеки)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
