# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

I/O Kit — це відкритий об’єктно-орієнтований **фреймворк драйверів пристроїв** у ядрі XNU, який керує **динамічно завантажуваними драйверами пристроїв**. Він дає змогу додавати модульний код до ядра під час роботи, забезпечуючи підтримку різноманітного обладнання.

Драйвери IOKit фактично **експортують функції з ядра**. **Типи** параметрів цих функцій **визначені заздалегідь** і перевіряються. Крім того, подібно до XPC, IOKit — це ще один рівень **над повідомленнями Mach**.

Apple публікує **код IOKit у ядрі XNU** з відкритим вихідним кодом на [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Компоненти IOKit для простору користувача також мають відкритий вихідний код: [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Однак вихідний код **жодного драйвера IOKit** не відкритий. Утім, іноді випуск драйвера може містити символи, які полегшують його налагодження. Дізнайтеся, як [**отримати розширення драйверів із прошивки тут**](macos-kernel-extensions.md#download)**.**

Його написано мовою **C++**. Отримати демангльовані символи C++ можна за допомогою:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> **Доступні функції** IOKit можуть виконувати **додаткові перевірки безпеки**, коли клієнт намагається викликати функцію, але зверніть увагу, що застосунки зазвичай **обмежені** **пісочницею** щодо того, з якими функціями IOKit вони можуть взаємодіяти.

## <span class="translation-source-anchor" id="drivers"></span>Драйвери

У macOS вони розташовані в:

- **`/System/Library/Extensions`**
  - Файли KEXT, вбудовані в операційну систему OS X.
- **`/Library/Extensions`**
  - Файли KEXT, установлені стороннім програмним забезпеченням.

В iOS вони розташовані в:

- **`/System/Library/Extensions`**

```bash
#Use kextstat to print the loaded drivers
kextstat
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>
    1  142 0                  0          0          com.apple.kpi.bsd (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    2   11 0                  0          0          com.apple.kpi.dsep (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    3  170 0                  0          0          com.apple.kpi.iokit (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    4    0 0                  0          0          com.apple.kpi.kasan (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    5  175 0                  0          0          com.apple.kpi.libkern (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    6  154 0                  0          0          com.apple.kpi.mach (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    7   88 0                  0          0          com.apple.kpi.private (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    8  106 0                  0          0          com.apple.kpi.unsupported (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    9    2 0xffffff8003317000 0xe000     0xe000     com.apple.kec.Libm (1) 6C1342CC-1D74-3D0F-BC43-97D5AD38200A <5>
   10   12 0xffffff8003544000 0x92000    0x92000    com.apple.kec.corecrypto (11.1) F5F1255F-6552-3CF4-A9DB-D60EFDEB4A9A <8 7 6 5 3 1>
```

До номера 9 перелічені драйвери **завантажені за адресою 0**. Це означає, що вони не є справжніми драйверами, а **є частиною ядра й не можуть бути вивантажені**.

Щоб знайти конкретні розширення, можна скористатися:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Щоб завантажити й вивантажити розширення ядра, виконайте:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry** — це важлива складова фреймворку IOKit у macOS та iOS, яка слугує базою даних для відображення конфігурації та стану апаратного забезпечення системи. Це **ієрархічна колекція об’єктів, які представляють усе апаратне забезпечення та драйвери**, завантажені в системі, а також зв’язки між ними.

Отримати доступ до IORegistry можна за допомогою утиліти командного рядка **`ioreg`**, щоб переглянути її в консолі (це особливо корисно для iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Ви можете завантажити **`IORegistryExplorer`** із **Xcode Additional Tools** за посиланням [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) і переглядати **macOS IORegistry** через **графічний** інтерфейс.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

У IORegistryExplorer «площини» використовують для впорядкування й відображення зв’язків між різними об’єктами в IORegistry. Кожна площина представляє певний тип зв’язків або окреме подання апаратного забезпечення системи та конфігурації драйверів. Ось деякі поширені площини, які можна побачити в IORegistryExplorer:

1. **Площина IOService**: Це найзагальніша площина, яка відображає об’єкти служб, що представляють драйвери та nubs (канали зв’язку між драйверами). Вона показує зв’язки «постачальник — клієнт» між цими об’єктами.
2. **Площина IODeviceTree**: Ця площина представляє фізичні з’єднання між пристроями, підключеними до системи. Її часто використовують для візуалізації ієрархії пристроїв, підключених через шини на кшталт USB або PCI.
3. **Площина IOPower**: Відображає об’єкти та зв’язки між ними з погляду керування живленням. Вона може показувати, які об’єкти впливають на стан живлення інших, що корисно для налагодження проблем із живленням.
4. **Площина IOUSB**: Зосереджена саме на USB-пристроях і зв’язках між ними та показує ієрархію USB-хабів і підключених пристроїв.
5. **Площина IOAudio**: Ця площина призначена для представлення аудіопристроїв і зв’язків між ними в системі.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Приклад коду для взаємодії з драйвером

Наведений нижче код підключається до служби IOKit `YourServiceNameHere` і викликає селектор 0:

- Спочатку він викликає **`IOServiceMatching`** і **`IOServiceGetMatchingServices`**, щоб отримати службу.
- Потім встановлює з’єднання, викликаючи **`IOServiceOpen`**.
- І нарешті викликає функцію через **`IOConnectCallScalarMethod`**, указуючи селектор 0 (селектор — це номер, призначений функції, яку ви хочете викликати).

<details>
<summary>Приклад виклику селектора драйвера з простору користувача</summary>

```objectivec
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        // Get a reference to the service using its name
        CFMutableDictionaryRef matchingDict = IOServiceMatching("YourServiceNameHere");
        if (matchingDict == NULL) {
            NSLog(@"Failed to create matching dictionary");
            return -1;
        }

        // Obtain an iterator over all matching services
        io_iterator_t iter;
        kern_return_t kr = IOServiceGetMatchingServices(kIOMasterPortDefault, matchingDict, &iter);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to get matching services");
            return -1;
        }

        // Get a reference to the first service (assuming it exists)
        io_service_t service = IOIteratorNext(iter);
        if (!service) {
            NSLog(@"No matching service found");
            IOObjectRelease(iter);
            return -1;
        }

        // Open a connection to the service
        io_connect_t connect;
        kr = IOServiceOpen(service, mach_task_self(), 0, &connect);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to open service");
            IOObjectRelease(service);
            IOObjectRelease(iter);
            return -1;
        }

        // Call a method on the service
        // Assume the method has a selector of 0, and takes no arguments
        kr = IOConnectCallScalarMethod(connect, 0, NULL, 0, NULL, NULL);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to call method");
        }

        // Cleanup
        IOServiceClose(connect);
        IOObjectRelease(service);
        IOObjectRelease(iter);
    }
    return 0;
}
```

</details>

Існують **інші** функції, окрім **`IOConnectCallScalarMethod`**, які можна використовувати для виклику функцій IOKit, наприклад **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Аналіз точки входу драйвера

Їх можна отримати, наприклад, з [**образу прошивки (ipsw)**](macos-kernel-extensions.md#download). Потім завантажте його у свій улюблений декомпілятор.

Можна почати з декомпіляції функції **`externalMethod`**, оскільки саме ця функція драйвера приймає виклик і викликає відповідну функцію:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Цей жахливий виклик після деманглінгу означає:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Зверніть увагу, що в попередньому визначенні пропущено параметр **`self`**; правильне визначення мало б такий вигляд:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Насправді визначення можна знайти в [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

З цією інформацією можна знову натиснути Ctrl+Right -> `Edit function signature` і вказати відомі типи:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Новий декомпільований код матиме такий вигляд:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Для наступного кроку потрібно визначити структуру **`IOExternalMethodDispatch2022`**. Її вихідний код відкритий і доступний за адресою [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176), тож її можна визначити:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Тепер, перейшовши за `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`, можна побачити багато даних:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Змініть тип даних на **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

після зміни:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

А оскільки тепер ми знаємо, що тут є **масив із 7 елементів** (перевірте остаточний декомпільований код), натисніть, щоб створити масив із 7 елементів:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Після створення масиву можна побачити всі експортовані функції:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Якщо пам’ятаєте, щоб **викликати** **експортовану** функцію з простору користувача, нам потрібно вказати не ім’я функції, а **номер селектора**. Тут видно, що селектор **0** відповідає функції **`initializeDecoder`**, селектор **1** — **`startDecoder`**, селектор **2** — **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Нещодавні вектори атак на IOKit (2023–2025)

- **Перехоплення натискань клавіш через IOHIDFamily** – CVE-2024-27799 (14.5) продемонструвала, що клієнт `IOHIDSystem` із надто широкими дозволами міг отримувати події HID навіть за ввімкненого захищеного введення; переконайтеся, що обробники `externalMethod` перевіряють entitlements, а не лише тип клієнта користувача.<sup>[[2]](#references)</sup>
- **Пошкодження пам’яті в IOGPUFamily** – CVE-2024-44197 і CVE-2025-24257 виправили записи за межами буфера, які могли спричинити застосунки в пісочниці, передаючи некоректні дані змінної довжини клієнтам користувача GPU; типовою помилкою є недостатня перевірка меж аргументів `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Моніторинг натискань клавіш через застарілі механізми** – CVE-2023-42891 (14.2) підтвердила, що клієнти користувача HID залишаються вектором виходу з пісочниці; застосовуйте фаззинг до кожного драйвера, що надає доступ до черг подій клавіатури.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Поради щодо швидкого аналізу й фаззингу

- Перелічіть усі зовнішні методи клієнта користувача з простору користувача, щоб підготувати початкові дані для фаззера:

```bash
# list selectors for a service
python3 - <<'PY'
from ioreg import IORegistry
svc = 'IOHIDSystem'
reg = IORegistry()
obj = reg.get_service(svc)
for sel, name in obj.external_methods():
    print(f"{sel:02d} {name}")
PY
```

- Під час реверсингу звертайте увагу на значення полів кількості в `IOExternalMethodDispatch2022`. Поширений шаблон помилки в нещодавніх CVE — невідповідність `structureInputSize`/`structureOutputSize` фактичній довжині `copyin`, що призводить до виходу за межі купи в `IOConnectCallStructMethod`.
- Доступність із пісочниці, як і раніше, залежить від entitlement-ів. Перш ніж витрачати час на ціль, перевірте, чи дозволено доступ до клієнта зі стороннього застосунку:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Для багів GPU/iomfb передавання завеликих масивів через `IOConnectCallMethod` часто достатньо, щоб спричинити вихід за межі буфера. Мінімальний тестовий код (селектор X) для спричинення плутанини з розміром:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — драйвери простору користувача

### <span class="translation-source-anchor" id="driverkit-basics"></span>Основи DriverKit

**DriverKit** — представлена в macOS 10.15 заміна розширень ядра (kexts) від Apple, що працює у просторі користувача. Бінарні файли DriverKit (пакети `.dext`) виконуються як процеси простору користувача, але безпосередньо взаємодіють із ядром через привілейований інтерфейс IOKit.<sup>[[4]](#references)</sup>

Розширення DriverKit керують обладнанням:
- контролерами та пристроями **USB**
- пристроями **Thunderbolt** / PCIe
- пристроями **HID** (клавіатурами, мишами, ігровими контролерами)
- **аудіообладнанням**
- **мережевими** інтерфейсами
- **послідовними** пристроями та пристроями **блокового зберігання даних**

На відміну від kexts (для яких було потрібне завантаження з вимкненим SIP або нотаризація), розширення DriverKit встановлюються через `SystemExtensions.framework` і потребують лише **одноразового схвалення користувача**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Виявлення та перелік

```bash
# List all installed system extensions (includes DriverKit)
systemextensionsctl list

# Find all DriverKit extension bundles
find / -name "*.dext" -type d 2>/dev/null

# Check a binary's DriverKit entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 | grep driverkit

# Common DriverKit entitlements:
# com.apple.developer.driverkit                    — Base DriverKit
# com.apple.developer.driverkit.transport.usb      — USB device access
# com.apple.developer.driverkit.transport.hid      — HID device access
# com.apple.developer.driverkit.transport.pci      — PCIe device access
# com.apple.developer.driverkit.transport.serial   — Serial port access
# com.apple.developer.driverkit.family.networking  — Network interface
# com.apple.developer.driverkit.family.audio       — Audio device
```

### <span class="translation-source-anchor" id="security-implications"></span>Наслідки для безпеки

> [!WARNING]
> Бінарні файли DriverKit мають **прямий канал зв’язку з ядром**. Надсилання некоректно сформованих повідомлень через цей канал може спричинити спрацювання вразливостей ядра. Кожен драйвер реєструє певні класи user-client, а некоректно сформовані виклики `IOConnectCallMethod` можуть призвести до пошкодження пам’яті ядра.

**Поверхня атаки:**
1. **Фаззинг повідомлень IOKit ядра** — Кожен user-client DriverKit надає селектори, які можна викликати з простору користувача. Некоректно сформовані аргументи спричиняють помилки в ядрі.
2. **Підміна USB-пристрою** — Скомпрометований бінарний файл USB DriverKit може представляти шкідливий профіль USB-пристрою (наприклад, імітувати клавіатуру для HID-ін’єкції).
3. **DMA-атаки** — Розширення PCIe/Thunderbolt DriverKit потенційно мають DMA-доступ до фізичної пам’яті.
4. **Закріплення** — Після встановлення як системні розширення бінарні файли DriverKit зберігаються після перезавантажень і оновлень застосунків.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Фаззинг user-client IOKit DriverKit

```bash
# Enumerate DriverKit user-client classes from entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 \
  | grep -A5 "com.apple.developer.driverkit.transport"

# List IOService matching for DriverKit drivers
ioreg -l | grep -i "UserClientClass" | sort -u

# Check if the driver's user-client is reachable from a sandboxed app
ioreg -c IOService -r -d 1 | grep -E '"IOClass"|"CFBundleIdentifier"' | head -40

# Minimal fuzzing harness for a DriverKit selector:
```

```c
#include <IOKit/IOKitLib.h>

io_connect_t conn;
// ... open connection to the DriverKit service ...

// Fuzz selector X with oversized struct input
uint8_t buf[0x2000];
memset(buf, 'A', sizeof(buf));
size_t outSz = sizeof(buf);
kern_return_t kr = IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
// If the driver doesn't validate structureInputSize, this causes kernel OOB
```

### <span class="translation-source-anchor" id="driverkit-cves"></span>CVE у DriverKit

| CVE | Опис |
|---|---|
| CVE-2022-26766 | Вразливість USB-стека DriverKit — виконання коду в ядрі |
| CVE-2021-30838 | Плутанина типів user-client в IOKit у графічних драйверах |
| CVE-2024-44197 | Запис за межами буфера в IOGPUFamily через некоректно сформовані аргументи DriverKit |

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Оновлення безпеки Apple – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – огляд IOHIDFamily CVE-2024-27799](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Оновлення безпеки Apple - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Документація Apple для розробників — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Документація Apple для розробників — розширення системи](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
