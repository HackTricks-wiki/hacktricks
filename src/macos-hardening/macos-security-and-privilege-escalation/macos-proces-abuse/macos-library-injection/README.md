# <span class="translation-source-anchor" id="macos-library-injection"></span>Ін’єкція бібліотек у macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Код **dyld є відкритим** і доступний у [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/), а tar-архів можна завантажити за **URL-адресою на кшталт** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Процес Dyld**

Дізнайтеся, як Dyld завантажує бібліотеки всередині бінарних файлів:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Див. також: [Рефлексивне завантаження Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Це схоже на [**LD_PRELOAD у Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Це дає змогу вказати процесу, який буде запущено, завантажити певну бібліотеку з указаного шляху (якщо змінну середовища ввімкнено)<sup>[[4]](#references)</sup>

Цей метод також можна **використовувати як техніку ASEP** , оскільки кожна встановлена програма має plist-файл під назвою «Info.plist», який дає змогу **призначати змінні середовища** за допомогою ключа `LSEnvironmental`.

> [!TIP]
> Починаючи з 2012 року, **Apple значно обмежила можливості** **`DYLD_INSERT_LIBRARIES`**. Процес вважається **обмеженим** — і тоді `dyld` видаляє зі свого середовища всі змінні `DYLD_*`, — якщо виконується будь-яка з таких умов:
>
> - Бінарний файл має атрибут `setuid/setgid`
> - У Mach-O є секція **`__RESTRICT/__restrict`**
> - Бінарний файл підписано з увімкненим hardened runtime, і AMFI не надає йому дозволів «path/print variables», тобто у ньому немає [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Перевірте **ентайтлменти** бінарного файлу за допомогою: `codesign -dv --entitlements :- </path/to/bin>`
>
> У поточній версії `dyld` це вже визначає не лише `dyld`: `ProcessConfig::Security::Security()` звертається до **AMFI** через `amfi_check_dyld_policy_self()`, а потім викликає `pruneEnvVars()`. Точний код розглянуто нижче в розділі [Очищення змінних середовища `DYLD_*`](#prune-dyld_-env-variables).

### <span class="translation-source-anchor" id="library-validation"></span>Перевірка бібліотек

Навіть якщо бінарний файл дозволяє використовувати змінну середовища **`DYLD_INSERT_LIBRARIES`** , він не завантажить користувацьку бібліотеку, якщо перевіряє її підпис.

Щоб завантажити користувацьку бібліотеку, бінарний файл має мати **один із таких ентайтлментів**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

або бінарний файл **не повинен** мати **прапорець hardened runtime** чи **прапорець перевірки бібліотек**.

Перевірити, чи має бінарний файл **hardened runtime** , можна за допомогою `codesign --display --verbose <bin>` — перевірте прапорець runtime у **`CodeDirectory`** , наприклад: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Також можна завантажити бібліотеку, якщо її **підписано тим самим сертифікатом, що й бінарний файл**.

Приклад того, як цим скористатися (або зловживати цим) і перевірити обмеження, наведено в розділі:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Захоплення Dylib

> [!CAUTION]
> Пам’ятайте, що **попередні обмеження перевірки бібліотек також застосовуються** для виконання атак із захопленням Dylib.

Як і у Windows, у macOS можна **захопити dylib** , щоб змусити **програми виконувати довільний код**. Зі звичайного облікового запису користувача це може бути неможливо, оскільки запис у пакет `.app` для захоплення бібліотеки може вимагати дозволу TCC.\
Однак спосіб, у який програми **macOS** **завантажують** бібліотеки, **обмеженіший** , ніж у Windows. Розробники шкідливого ПЗ усе ще можуть використовувати цей прийом для **приховування**, але зловживання ним для підвищення привілеїв значно менш імовірне.

Перш за все, **частіше** можна виявити, що **бінарні файли MacOS указують повний шлях** до бібліотек, які потрібно завантажити. По-друге, **MacOS ніколи не шукає** бібліотеки в папках зі **$PATH** .

**Основна** частина **коду** , пов’язаного з цією функціональністю, міститься у **`ImageLoader::recursiveLoadLibraries`** у `ImageLoader.cpp`.

Існує **4 різні команди заголовка** , які бінарний файл Mach-O може використовувати для завантаження бібліотек:

- Команда **`LC_LOAD_DYLIB`** — це стандартна команда для завантаження dylib.
- Команда **`LC_LOAD_WEAK_DYLIB`** працює так само, як попередня, але якщо dylib не знайдено, виконання триває без помилок.
- Команда **`LC_REEXPORT_DYLIB`** перенаправляє (або повторно експортує) символи з іншої бібліотеки.
- Команда **`LC_LOAD_UPWARD_DYLIB`** використовується, коли дві бібліотеки залежать одна від одної (це називається _висхідною залежністю_).

Однак існує **2 типи захоплення dylib**:

- **Відсутні слабко зв’язані бібліотеки**: це означає, що програма спробує завантажити бібліотеку, якої не існує, налаштовану за допомогою **LC_LOAD_WEAK_DYLIB**. Тоді **якщо зловмисник розмістить dylib там, де її очікують, її буде завантажено**.
  - Те, що зв’язок є «слабким», означає, що програма продовжить роботу, навіть якщо бібліотеку не знайдено.
  - **Пов’язаний із цим код** міститься у функції `ImageLoaderMachO::doGetDependentLibraries` у файлі `ImageLoaderMachO.cpp`, де `lib->required` має значення `false`, лише коли активовано `LC_LOAD_WEAK_DYLIB`.
  - **Знайдіть слабко зв’язані бібліотеки** у бінарних файлах за допомогою (нижче наведено приклад створення бібліотек для захоплення):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Налаштовано з @rpath**: бінарні файли Mach-O можуть містити команди **`LC_RPATH`** і **`LC_LOAD_DYLIB`**. На основі **значень** цих команд **бібліотеки** **завантажуються** з **різних каталогів**.
  - **`LC_RPATH`** містить шляхи до папок, які бінарний файл використовує для завантаження бібліотек.
  - **`LC_LOAD_DYLIB`** містить шлях до конкретних бібліотек для завантаження. Ці шляхи можуть містити **`@rpath`**, який буде **замінено** значеннями з **`LC_RPATH`**. Якщо в **`LC_RPATH`** вказано кілька шляхів, кожен із них використовуватиметься для пошуку бібліотеки, яку потрібно завантажити. Наприклад:
    - Якщо **`LC_LOAD_DYLIB`** містить `@rpath/library.dylib`, а **`LC_RPATH`** містить `/application/app.app/Contents/Framework/v1/` і `/application/app.app/Contents/Framework/v2/`. Для завантаження `library.dylib` використовуватимуться обидві папки. Якщо бібліотеки немає в `[...]/v1/`, зловмисник може розмістити її там, щоб перехопити завантаження бібліотеки з `[...]/v2/`, оскільки порядок шляхів у **`LC_LOAD_DYLIB`** дотримується.
  - **Знаходьте шляхи rpath і бібліотеки** у бінарних файлах за допомогою: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: це **шлях** до каталогу, що містить **основний виконуваний файл**.
>
> **`@loader_path`**: це **шлях** до **каталогу** , що містить **бінарний файл Mach-O** із командою завантаження.
>
> - У виконуваному файлі **`@loader_path`** фактично є **тим самим** , що й **`@executable_path`**.
> - У **dylib** **`@loader_path`** вказує на **шлях** до **dylib**.

Спосіб **підвищити привілеї** , зловживаючи цією функцією, можливий у рідкісному випадку, коли **програма** , що запускається **від імені** **root** , **шукає** якусь **бібліотеку в папці, до якої зловмисник має право запису.**

> [!TIP]
> Корисним **сканером** для пошуку **відсутніх бібліотек** у програмах є [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) або [**версія CLI**](https://github.com/pandazheng/DylibHijack).\
> Знайти [**тут**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x) можна **звіт із технічними подробицями** про цей метод.

**Приклад**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>Символічне посилання на виконуваний файл і App Translocation

Під час першого запуску з завантаженого образу диска або ZIP-архіву [App Translocation](../../macos-security-protections/macos-gatekeeper.md) зазвичай запускає програму з випадково вибраного місця, доступного лише для читання. Зовнішні файли, шляхи до яких вказано відносно початкового пакета програми, стають недоступними.<sup>[[6]](#references)</sup> У демонстрації на macOS 26 відкриття **символічного посилання на виконуваний файл програми** замість `.app` запустило її зі шляху до початкового образу диска. Завдяки цьому зовнішнє відносне розташування dylib залишається доступним, що дає змогу здійснити перехоплення, яке інакше було б неможливим.<sup>[[5]](#references)</sup>

Щоб перевірити цей варіант, спершу знайдіть довірену програму, яка шукає зовнішню dylib за відносним шляхом, і перевірте умови [перевірки бібліотек](#library-validation). Не змінюйте підписану програму. Розмістіть потенційну dylib за попереднім шляхом, який шукатиме завантажувач, а потім створіть відносне символічне посилання на виконуваний файл програми `Contents/MacOS`, перш ніж упакувати тестовий контейнер. Завантаживши та змонтувавши контейнер, відкрийте це символічне посилання у Finder і перевірте шлях процесу та завантажені образи; шлях у `AppTranslocation` означає, що обхід не спрацював. Скористайтеся [прикладом створення перехоплювача](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example), щоб підібрати відповідні версії бібліотеки та експортовані символи.<sup>[[5]](#references)</sup>

```bash
STAGE=/path/to/staging-directory
BIN="$STAGE/Trusted.app/Contents/MacOS/Trusted"
otool -l "$BIN" | grep -A3 -E 'LC_RPATH|LC_LOAD_(WEAK_)?DYLIB'
codesign -dv --verbose=4 "$BIN" 2>&1 | grep -E 'flags=|TeamIdentifier='
codesign -d --entitlements :- "$BIN" 2>/dev/null | grep 'disable-library-validation'
ln -s 'Trusted.app/Contents/MacOS/Trusted' "$STAGE/Launch Trusted"
# After packaging/download, open the symlink in Finder and inspect its PID:
ps -p <pid> -o command=
lsof -p <pid> | grep '\.dylib'
```

Це стосується лише трансляції програми. Перевірка Gatekeeper, нотаризація та перевірка бібліотек усе ще можуть заблокувати програму або dylib; відсутність `AppTranslocation` у `ps` не доводить, що перехоплювач завантажився.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Перехоплення Dlopen

> [!CAUTION]
> Пам’ятайте, що **попередні обмеження перевірки бібліотек також застосовуються** для здійснення атак перехоплення Dlopen.

З **`man dlopen`**:

- Якщо шлях **не містить символу косої риски** (тобто це лише ім’я файлу), **dlopen() виконуватиме пошук**. Якщо під час запуску було задано **`$DYLD_LIBRARY_PATH`** , dyld спершу **шукатиме в цьому каталозі**. Далі, якщо файл Mach-O, що викликає функцію, або головний виконуваний файл задає **`LC_RPATH`**, dyld **шукатиме в цих** каталогах. Далі, якщо процес **необмежений**, dyld шукатиме в **поточному робочому каталозі**. Нарешті, для старих двійкових файлів dyld спробує кілька запасних варіантів. Якщо під час запуску було задано **`$DYLD_FALLBACK_LIBRARY_PATH`** , dyld шукатиме в **цих каталогах**; інакше dyld шукатиме в **`/usr/local/lib/`** (якщо процес необмежений), а потім у **`/usr/lib/`** (цю інформацію взято з **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD` (якщо процес необмежений)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (якщо процес необмежений)
  6. `/usr/lib/`

> [!CAUTION]
> Якщо ім’я не містить косих рисок, перехоплення можна здійснити двома способами:
>
> - Якщо будь-який **`LC_RPATH`** **доступний для запису** (але підпис перевіряється, тож для цього двійковий файл також має бути необмеженим)
> - Якщо двійковий файл **необмежений** , можна завантажити щось із поточного робочого каталогу (CWD) або скористатися однією зі згаданих змінних середовища

- Якщо шлях **схожий на шлях до фреймворку** (наприклад, `/stuff/foo.framework/foo`), і під час запуску було задано **`$DYLD_FRAMEWORK_PATH`** , dyld спершу шукатиме в цьому каталозі **частковий шлях до фреймворку** (наприклад, `foo.framework/foo`). Далі dyld спробує **вказаний шлях без змін** (для відносних шляхів використовуючи поточний робочий каталог). Нарешті, для старих двійкових файлів dyld спробує кілька запасних варіантів. Якщо під час запуску було задано **`$DYLD_FALLBACK_FRAMEWORK_PATH`** , dyld шукатиме в цих каталогах. Інакше він шукатиме в **`/Library/Frameworks`** (у macOS, якщо процес необмежений), а потім у **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. вказаний шлях (для відносних шляхів використовується поточний робочий каталог, якщо процес необмежений)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (якщо процес необмежений)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Якщо це шлях до фреймворку, перехопити його можна так:
>
> - Якщо процес **необмежений**, скориставшись **відносним шляхом від поточного робочого каталогу** та згаданими змінними середовища (хоча в документації не зазначено, що для обмеженого процесу DYLD\_\* змінні середовища вилучаються)

- Якщо шлях **містить косу риску, але не є шляхом до фреймворку** (тобто це повний або частковий шлях до dylib), dlopen() спершу шукає (якщо задано) в **`$DYLD_LIBRARY_PATH`** (використовуючи ім’я файлу з кінця шляху). Далі dyld **пробує вказаний шлях** (для відносних шляхів використовуючи поточний робочий каталог, але лише для необмежених процесів). Нарешті, для старих двійкових файлів dyld спробує запасні варіанти. Якщо під час запуску було задано **`$DYLD_FALLBACK_LIBRARY_PATH`** , dyld шукатиме в цих каталогах; інакше dyld шукатиме в **`/usr/local/lib/`** (якщо процес необмежений), а потім у **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. вказаний шлях (для відносних шляхів використовується поточний робочий каталог, якщо процес необмежений)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (якщо не обмежено)
  5. `/usr/lib/`

> [!CAUTION]
> Якщо в назві є скісні риски й це не фреймворк, перехопити його можна так:
>
> - Якщо бінарний файл **не обмежений** , то можна завантажити щось із CWD або `/usr/local/lib` (або зловжити однією зі згаданих змінних середовища)

> [!TIP]
> Примітка: немає **жодних** файлів конфігурації для **керування пошуком dlopen**.
>
> Примітка: у виконуваних файлах setuid/setgid та інших процесах, які AMFI вважає обмеженими, **видаляються змінні `DYLD_*`**, а не всі змінні середовища. Самі лише ентайтлменти не означають такого обмеження; окремо перевірте [очищення AMFI](#prune-dyld_-env-variables) та [перевірку бібліотек](#library-validation).<sup>[[1]](#references)</sup>
>
> Примітка: на платформах Apple для об’єднання 32-бітних і 64-бітних бібліотек використовуються «універсальні» файли. Це означає, що **окремих шляхів пошуку для 32- і 64-бітних файлів немає**.
>
> Примітка: на платформах Apple більшість системних dylib **об’єднано в кеш dyld** , і на диску їх немає. Тому виклик **`stat()`** , щоб заздалегідь перевірити, чи існує системна dylib, **не спрацює**. Однак **`dlopen_preflight()`** використовує ті самі кроки, що й **`dlopen()`** , щоб знайти сумісний файл mach-o.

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

Якщо скомпілювати й виконати його, можна побачити, **де безуспішно шукали кожну бібліотеку**. Також можна **відфільтрувати журнали FS**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Перехоплення відносного шляху

Якщо **бінарний файл або програма з привілеями** (наприклад, SUID або бінарний файл із потужними ентайтлментами) **завантажує бібліотеку за відносним шляхом** (наприклад, використовуючи `@executable_path` або `@loader_path`) і має **вимкнену перевірку бібліотек**, можна перемістити бінарний файл у місце, де зловмисник зможе **змінити завантажувану бібліотеку за відносним шляхом**, і скористатися цим для впровадження коду в процес.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Очищення змінних середовища `DYLD_*`

У старіших версіях `dyld` (`dyld2.cpp`) це визначалося в самому процесі за допомогою `issetugid()`, `hasRestrictedSegment()` і `csops(CS_OPS_STATUS)`. У **сучасному `dyld` це рішення делеговано AMFI**, а код міститься в `ProcessConfig::Security::Security()` у `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Варто виокремити два моменти:

- Очищення відбувається лише в **macOS / Mac Catalyst / DriverKit** — і лише якщо AMFI не надав жодного з дозволів **none** , `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- Для запиту AMFI використовуються властивості самого виконуваного файлу:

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

Потім `pruneEnvVars()` видаляє **кожну** змінну, назва якої починається з `DYLD_`, і зсуває параметри `apple[]`, тож дочірні процеси обмеженого процесу також їх не успадковують:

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
> Практичний наслідок: **`DYLD_*` вилучаються, коли процес обмежено** — для setuid/setgid, секції `__RESTRICT/__restrict` або бінарних файлів із посиленим середовищем виконання чи ентайтлментами, яким AMFI відмовляє в наданні прапорців path/print. Якщо ж процес має лише **перевірку бібліотек** (`CS_REQUIRE_LV`), змінні залишаються, але вставлена dylib має бути підписана **тим самим Team ID** (або Apple), тож для фактичного завантаження коду потрібен один із ентайтлментів, що вимикають перевірку бібліотек.

Оскільки тепер рішення ухвалює AMFI, найшвидше з’ясувати, що отримає певний бінарний файл, — перевірити, на що спирається AMFI: ентайтлменти та прапорці підпису, а не сам `dyld`:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Перевірте обмеження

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

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Секція `__RESTRICT` із сегментом `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Посилене середовище виконання

Створіть новий сертифікат у Keychain і використайте його для підпису бінарного файлу:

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
> Зауважте, що навіть бінарні файли, підписані з прапорцями **`0x0(none)`**, під час виконання можуть динамічно отримати прапорець **`CS_RESTRICT`** , тому цей спосіб із ними не спрацює.
>
> Перевірити, чи має процес цей прапорець, можна за допомогою ([**csops тут**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> а потім перевірити, чи ввімкнено прапорець 0x800.

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (перевірка `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (запуск процесу та вставлення бібліотек)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — Викрадення dylib у macOS: живе чи мертве?](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — Пакування програм Mac для розповсюдження](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
