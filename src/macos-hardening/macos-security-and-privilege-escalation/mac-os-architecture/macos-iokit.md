# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

I/O Kit — це фреймворк **драйверів пристроїв** із відкритим вихідним кодом, орієнтований на об’єкти, у ядрі XNU, який обробляє **динамічно завантажувані драйвери пристроїв**. Він дає змогу додавати модульний код до ядра на льоту, забезпечуючи підтримку різноманітного обладнання.

Драйвери IOKit фактично **експортують функції з ядра**. **Типи** параметрів цих функцій **попередньо визначені** та перевіряються. Крім того, подібно до XPC, IOKit — це ще один рівень **поверх повідомлень Mach**.

**Код ядра XNU IOKit** відкритий Apple у [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Крім того, компоненти IOKit у просторі користувача також мають відкритий вихідний код [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Однак **драйвери IOKit** не мають відкритого вихідного коду. Втім, час від часу разом із версією драйвера можуть постачатися символи, які полегшують його налагодження. Дізнайтеся, як [**отримати розширення драйверів із прошивки тут**](macos-kernel-extensions.md#download).

Він написаний на **C++**. Отримати декоровані символи C++ можна так:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> Функції IOKit, **відкриті для виклику** , можуть виконувати **додаткові перевірки безпеки** , коли клієнт намагається викликати функцію, але зауважте, що для взаємодії з функціями IOKit застосунки зазвичай **обмежені** **пісочницею** .

## <span class="translation-source-anchor" id="drivers"></span>Драйвери

У macOS вони розташовані тут:

- **`/System/Library/Extensions`**
  - Файли KEXT, вбудовані в операційну систему OS X.
- **`/Library/Extensions`**
  - Файли KEXT, встановлені стороннім програмним забезпеченням.

В iOS вони розташовані тут:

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

До номера 9 включно перелічені драйвери **завантажені за адресою 0**. Це означає, що це не справжні драйвери, а **частина ядра, яку неможливо вивантажити**.

Щоб знайти певні розширення, можна скористатися:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Щоб завантажити та вивантажити розширення ядра, виконайте:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry** — важлива частина фреймворку IOKit у macOS та iOS, що слугує базою даних для представлення конфігурації обладнання системи та його стану. Це **ієрархічна сукупність об’єктів, що представляють усе обладнання та драйвери** , завантажені в системі, а також зв’язки між ними.

Переглянути IORegistry з консолі можна за допомогою CLI **`ioreg`** (особливо корисно для iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Можна завантажити **`IORegistryExplorer`** з **Додаткових інструментів Xcode** із [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) та переглянути **IORegistry у macOS** за допомогою **графічного** інтерфейсу.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

В IORegistryExplorer «площини» використовуються для впорядкування та відображення зв’язків між різними об’єктами в IORegistry. Кожна площина представляє певний тип зв’язків або окреме подання конфігурації обладнання та драйверів системи. Ось деякі поширені площини, які можна зустріти в IORegistryExplorer:

1. **Площина IOService**: Це найбільш загальна площина, у якій показано сервісні об’єкти, що представляють драйвери та нуби (канали зв’язку між драйверами). Вона показує зв’язки «постачальник—клієнт» між цими об’єктами.
2. **Площина IODeviceTree**: Ця площина відображає фізичні з’єднання між пристроями, підключеними до системи. Її часто використовують для візуалізації ієрархії пристроїв, під’єднаних через шини, як-от USB або PCI.
3. **Площина IOPower**: Відображає об’єкти та зв’язки між ними з погляду керування живленням. Вона може показати, які об’єкти впливають на стан живлення інших, що корисно для налагодження проблем, пов’язаних із живленням.
4. **Площина IOUSB**: Призначена спеціально для USB-пристроїв і зв’язків між ними; показує ієрархію USB-концентраторів і підключених пристроїв.
5. **Площина IOAudio**: Ця площина призначена для відображення аудіопристроїв і зв’язків між ними в системі.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Приклад коду зв’язку з драйвером

У наведеному нижче коді встановлюється з’єднання зі службою IOKit `YourServiceNameHere` і викликається селектор 0:

- Спочатку викликаються **`IOServiceMatching`** та **`IOServiceGetMatchingServices`** , щоб отримати службу.
- Потім встановлюється з’єднання викликом **`IOServiceOpen`**.
- І нарешті викликається функція за допомогою **`IOConnectCallScalarMethod`** із зазначенням селектора 0 (селектор — це номер, призначений функції, яку потрібно викликати).

<details>
<summary>Приклад виклику селектора драйвера з користувацького простору</summary>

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

Існують **інші** функції для виклику функцій IOKit, окрім **`IOConnectCallScalarMethod`** , наприклад **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Реверс-інжиніринг точки входу драйвера

Наприклад, їх можна отримати з [**образу мікропрограми (ipsw)**](macos-kernel-extensions.md#download). Потім завантажте його у свій улюблений декомпілятор.

Можна почати декомпіляцію функції **`externalMethod`** , оскільки саме ця функція драйвера отримуватиме виклик і викликатиме потрібну функцію:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Цей жахливий розшифрований виклик означає:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Зверніть увагу, що в попередньому визначенні пропущено параметр **`self`** ; правильне визначення має такий вигляд:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Насправді справжнє визначення можна знайти тут: [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

За допомогою цієї інформації можна натиснути Ctrl+Right → `Edit function signature` і вказати відомі типи:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Новий декомпільований код матиме такий вигляд:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Для наступного кроку потрібно визначити структуру **`IOExternalMethodDispatch2022`** . Її код із відкритим вихідним кодом доступний тут: [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176); можна визначити її так:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Тепер, перейшовши до `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`, можна побачити багато даних:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Змініть тип даних на **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

після зміни:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

Тепер ми бачимо масив із **7 елементів** (перевірте остаточний декомпільований код). Натисніть, щоб створити масив із 7 елементів:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Після створення масиву можна побачити всі експортовані функції:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Якщо пам’ятаєте, щоб **викликати** **експортовану** функцію з простору користувача, нам не потрібно викликати її за назвою — потрібен **номер селектора**. Тут видно, що селектор **0** відповідає функції **`initializeDecoder`**, селектор **1** відповідає **`startDecoder`**, а селектор **2** — **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Актуальна поверхня атак IOKit (2023–2025)

- **Перехоплення натискань клавіш через IOHIDFamily** – CVE-2024-27799 (14.5) продемонструвала, що клієнт `IOHIDSystem` із надто широкими дозволами міг отримувати HID-події навіть за ввімкненого захищеного введення; переконайтеся, що обробники `externalMethod` перевіряють права доступу, а не лише тип клієнта користувача.<sup>[[2]](#references)</sup>
- **Пошкодження пам’яті в IOGPUFamily** – CVE-2024-44197 і CVE-2025-24257 усунули записи за межі буфера, до яких можна було дістатися ізольованим програмам, що передавали некоректні дані змінної довжини клієнтам GPU; типова помилка — недостатня перевірка меж аргументів `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Моніторинг натискань клавіш у застарілих системах** – CVE-2023-42891 (14.2) підтвердила, що клієнти HID у просторі користувача й надалі можуть слугувати вектором виходу з ізоляції; перевіряйте fuzz-тестами будь-які драйвери, що надають доступ до черг клавіатурних подій.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Поради для швидкого аналізу та fuzz-тестування

- Перелічіть усі зовнішні методи клієнта користувача з простору користувача, щоб підготувати дані для фаззера:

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

- Під час зворотного аналізу звертайте увагу на кількість елементів `IOExternalMethodDispatch2022`. Типовий шаблон помилки в недавніх CVE — невідповідність між `structureInputSize`/`structureOutputSize` і фактичною довжиною `copyin`, що призводить до доступу за межами купи в `IOConnectCallStructMethod`.
- Можливість доступу з пісочниці й надалі залежить від прав доступу. Перш ніж витрачати час на ціль, перевірте, чи дозволено доступ до клієнта зі сторонньої програми:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Для помилок у GPU/iomfb часто достатньо передати завеликі масиви через `IOConnectCallMethod`, щоб спричинити помилку перевірки меж. Мінімальний тестовий код (селектор X) для відтворення плутанини з розміром:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — драйвери в просторі користувача

### <span class="translation-source-anchor" id="driverkit-basics"></span>Основи DriverKit

**DriverKit** — це створена Apple заміна розширень ядра (kexts), що працює в просторі користувача й з’явилася в macOS 10.15. Бінарні файли DriverKit (пакети `.dext`) працюють як процеси в просторі користувача, але безпосередньо взаємодіють із ядром через привілейований інтерфейс IOKit.<sup>[[4]](#references)</sup>

Розширення DriverKit керують обладнанням:
- Контролери та пристрої **USB**
- Пристрої **Thunderbolt** / PCIe
- Пристрої **HID** (клавіатури, миші, ігрові контролери)
- Аудіообладнання **Audio**
- **Мережеві** інтерфейси
- **Послідовні** пристрої та **пристрої блокового зберігання**

На відміну від kext (для яких потрібно було завантажувати систему з вимкненим SIP або проходити нотаризацію), розширення DriverKit встановлюються через `SystemExtensions.framework` і потребують лише **одноразового схвалення користувача**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Виявлення та перелічення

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
> Бінарні файли DriverKit мають **прямий канал зв’язку з ядром**. Передавання некоректних повідомлень через цей канал може активувати вразливості ядра. Кожен драйвер реєструє певні класи user-client, а некоректні виклики `IOConnectCallMethod` можуть спричинити пошкодження пам’яті ядра.

**Поверхня атаки:**
1. **Фаззинг повідомлень Kernel IOKit** — кожен user-client DriverKit надає селектори, які можна викликати з простору користувача. Некоректні аргументи активують помилки ядра.
2. **Підміна USB-пристроїв** — скомпрометований бінарний файл USB DriverKit може представити профіль зловмисного USB-пристрою (наприклад, емулювати клавіатуру для HID-ін’єкції).
3. **DMA-атаки** — розширення DriverKit для PCIe/Thunderbolt можуть мати доступ DMA до фізичної пам’яті.
4. **Закріплення** — після встановлення як системного розширення бінарні файли DriverKit зберігаються після перезавантаження та оновлення програм.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Фаззинг IOKit User-Client у DriverKit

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

### <span class="translation-source-anchor" id="driverkit-cves"></span>CVE DriverKit

| CVE | Опис |
|---|---|
| CVE-2022-26766 | Вразливість у стеку USB DriverKit — виконання коду в ядрі |
| CVE-2021-30838 | Плутанина типів user-client IOKit у графічних драйверах |
| CVE-2024-44197 | Запис за межами буфера в IOGPUFamily через некоректні аргументи DriverKit |

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Оновлення системи безпеки Apple – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – короткий опис IOHIDFamily CVE-2024-27799](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Оновлення системи безпеки Apple – macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Системні розширення](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
