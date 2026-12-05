# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>Розширення ядра macOS і кеші ядра

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

Розширення ядра (kexts) — це **пакунки** з розширенням **`.kext`** , які **завантажуються безпосередньо в простір ядра macOS**, надаючи основній операційній системі додаткові функції.

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>Статус застарівання та DriverKit / системні розширення  
Починаючи з **macOS Catalina (10.15)** , Apple позначила більшість застарілих KPI як *застарілі* та представила фреймворки **System Extensions і DriverKit** , які працюють у **просторі користувача**. Починаючи з **macOS Big Sur (11)** , операційна система *відмовлятиметься завантажувати* сторонні kexts, які залежать від застарілих KPI, якщо комп’ютер не завантажено в режимі **зниженого рівня безпеки** . На комп’ютерах Apple Silicon, щоб увімкнути kexts, користувач також має:

1. Перезавантажитися в **режим відновлення** → *Утиліта безпеки запуску*.
2. Вибрати **знижений рівень безпеки** і встановити прапорець **«Дозволити користувачеві керувати розширеннями ядра від ідентифікованих розробників»**.
3. Перезавантажитися й надати дозвіл на kext у розділі **Системні параметри → Конфіденційність і безпека**.

Драйвери користувацького рівня, написані за допомогою DriverKit/System Extensions, значно **зменшують поверхню атаки** , оскільки збої або пошкодження пам’яті обмежуються ізольованим процесом, а не простором ядра.<sup>[[1]](#references)</sup>  

> 📝 Починаючи з macOS Sequoia (15), Apple повністю вилучила кілька застарілих мережевих і USB KPI — єдине сумісне з майбутніми версіями рішення для постачальників — перейти на системні розширення.

### <span class="translation-source-anchor" id="requirements"></span>Вимоги

Очевидно, це настільки потужний механізм, що **завантажити розширення ядра складно**. Ось **вимоги** , яким має відповідати розширення ядра, щоб його можна було завантажити:

- Під час **переходу в режим відновлення** потрібно **дозволити завантаження розширень ядра** :

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- Розширення ядра має бути **підписане сертифікатом підпису коду ядра**, який може **надати лише Apple**. Apple детально перевіряє компанію та причини, через які потрібне це розширення.
- Розширення ядра також має бути **нотаризоване**, щоб Apple могла перевірити його на наявність шкідливого програмного забезпечення.
- Після цього лише користувач **root** може **завантажити розширення ядра** , а файли всередині пакунка мають **належати користувачеві root**.
- Під час завантаження пакунок потрібно підготувати в **захищеному розташуванні, недоступному для root**: `/Library/StagedExtensions` (потрібен дозвіл `com.apple.rootless.storage.KernelExtensionManagement`).
- Нарешті, під час спроби завантажити розширення користувач [**отримає запит на підтвердження**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html), а в разі згоди комп’ютер потрібно буде **перезавантажити** , щоб завантажити його.

### <span class="translation-source-anchor" id="loading-process"></span>Процес завантаження

У Catalina це відбувалося так: цікаво, що процес **перевірки** виконується в **просторі користувача**. Однак лише програми з дозволом **`com.apple.private.security.kext-management`** можуть **надіслати ядру запит на завантаження розширення**: `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. Інтерфейс командного рядка **`kextutil`** **запускає** процес **перевірки** для завантаження розширення
   - Він спілкуватиметься з **`kextd`** , надсилаючи запит через **службу Mach**.
2. **`kextd`** перевірить кілька речей, зокрема **підпис**
   - Він звернеться до **`syspolicyd`** , щоб **перевірити** , чи можна **завантажити** розширення.
3. **`syspolicyd`** **запропонує** **користувачеві** виконати дію, якщо це розширення раніше не завантажувалося.
   - **`syspolicyd`** повідомить про результат **`kextd`**
4. Нарешті **`kextd`** зможе **наказати ядру завантажити** розширення

Якщо **`kextd`** недоступний, **`kextutil`** може виконати ті самі перевірки.

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>Перелік і керування (завантажені kext)

Раніше для цього використовували `kextstat`, але в нових версіях macOS його **не рекомендують використовувати** . Сучасний інтерфейс — **`kmutil`**:

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

Старіший синтаксис досі доступний для довідки:

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

За допомогою `kmutil inspect` також можна **вивести вміст колекції ядра (KC)** або перевірити, чи всі залежності символів kext розв’язуються:

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## <span class="translation-source-anchor" id="kernelcache"></span>Кеш ядра

> [!CAUTION]
> Хоча розширення ядра мають міститися в `/System/Library/Extensions/`, у цій папці ви **не знайдете жодного двійкового файла**. Причина — **кеш ядра** ; щоб провести реверс-інжиніринг одного `.kext`, потрібно знайти спосіб його отримати.

**Кеш ядра** — це **попередньо скомпільована та компонована версія ядра XNU**, що містить необхідні **драйвери** пристроїв і **розширення ядра**. Він зберігається у **стисненому** форматі й розпаковується в пам’ять під час завантаження системи. Кеш ядра забезпечує **швидше завантаження системи** , оскільки готова до запуску версія ядра та важливих драйверів уже доступна, що зменшує час і ресурси, які інакше витрачалися б на динамічне завантаження та компонування цих компонентів під час запуску.

Основні переваги кешу ядра — це **швидкість завантаження** та попереднє компонування всіх модулів (без затримок під час завантаження). А після попереднього компонування всіх модулів KXLD можна вивантажити з пам’яті, тож **XNU не зможе завантажувати нові KEXT.**

> [!TIP]
> Інструмент [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) розшифровує контейнери AEA від Apple (Apple Encrypted Archive / AEA asset) — зашифрований формат контейнерів, який Apple використовує для OTA-ресурсів і деяких компонентів IPSW — і може створити базовий архів .dmg/ресурсів, який потім можна розпакувати за допомогою наданих інструментів aastuff.


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>Локальний кеш ядра
  
В iOS він розташований у **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** ; у macOS його можна знайти за допомогою: **`find / -name "kernelcache" 2>/dev/null`** \
У моєму випадку в macOS я знайшов його тут:

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

Тут також можна знайти [**кеш ядра версії 14 із символами**](https://x.com/tihmstar/status/1295814618242318337?lang=en).

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>Стиснення IMG4 / BVX2 (LZFSE)

Формат файлів IMG4 — це формат контейнера, який Apple використовує на своїх пристроях iOS і macOS для безпечного **зберігання та перевірки прошивок** (наприклад, **кешу ядра**). Формат IMG4 містить заголовок і кілька тегів, які охоплюють різні фрагменти даних, зокрема власне корисне навантаження (наприклад, ядро або завантажувач), підпис і набір властивостей маніфесту. Формат підтримує криптографічну перевірку, завдяки чому пристрій може підтвердити автентичність і цілісність компонента прошивки, перш ніж виконувати його.

Зазвичай він складається з таких компонентів:

- **Корисне навантаження (IM4P)**:
  - Часто стиснуте (LZFSE4, LZSS, …)
  - За потреби зашифроване
- **Маніфест (IM4M)**:
  - Містить підпис
  - Додатковий словник «ключ/значення»
- **Інформація про відновлення (IM4R)**:
  - Також відома як APNonce
  - Запобігає повторному застосуванню деяких оновлень
  - НЕОБОВ’ЯЗКОВО: зазвичай цього немає

Розпакуйте Kernelcache:

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>Символи Disarm для ядра

**`Disarm`** дає змогу символізувати функції з kernelcache за допомогою зіставлювачів. Це прості правила зіставлення шаблонів (текстові рядки), які вказують disarm, як розпізнавати й автоматично символізувати функції, аргументи та рядки panic/log у двійковому файлі.

Тобто ви вказуєте рядок, який використовує функція, а disarm знаходить її та **символізує**.

Деякі `xnu.matchers` можна знайти в [https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html) у розділі **`Matchers`** . Ви також можете створити власні зіставлювачі.

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>Завантажити

**IPSW (програмне забезпечення iPhone/iPad)** — це формат пакета прошивки Apple, який використовується для відновлення пристроїв, оновлень і повних пакетів прошивки. Зокрема, він містить **kernelcache**.

- [**KernelDebugKit на Github**](https://github.com/dortania/KdkSupportPkg/releases)

У [https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases) можна знайти всі набори інструментів для налагодження ядра. Ви можете завантажити його, під’єднати, відкрити за допомогою інструмента [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html), перейти до папки **`.kext`** і **видобути її**.

Перевірте наявність символів за допомогою:

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x), [**ipsw.me**](https://ipsw.me/), [**theiphonewiki.com**](https://www.theiphonewiki.com/)

Іноді Apple випускає **kernelcache** із **символами**. Деякі прошивки із символами можна завантажити за посиланнями на цих сторінках. Серед інших файлів у прошивках буде **kernelcache** .

Щоб **розпакувати** кеш ядра, виконайте:

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

Ще один спосіб **розпакувати** файли — змінити розширення з `.ipsw` на `.zip` і **розпакувати** його.

Після розпакування прошивки ви отримаєте файл на кшталт: **`kernelcache.release.iphone14`**. Він має формат **IMG4** ; потрібну інформацію можна видобути за допомогою:

[**pyimg4**](https://github.com/m1stadev/PyIMG4):

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>Аналіз kernelcache

Перевірте, чи є в kernelcache символи, за допомогою

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

Тепер можна **розпакувати всі розширення** або **те, яке вас цікавить:**

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>Нещодавні вразливості та методи експлуатації

| Рік | CVE | Підсумок |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | Логічна помилка в **`storagekitd`** дозволяла зловмиснику з правами *root* зареєструвати шкідливий пакет файлової системи, який зрештою завантажував **непідписаний kext**, **обходячи захист цілісності системи (SIP)** та даючи змогу встановлювати руткіти, що зберігаються після перезавантаження. Виправлено в macOS 14.2 / 15.2. <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | Демон інсталяції з правом `com.apple.rootless.install` можна було використати для виконання довільних скриптів після інсталяції, вимкнення SIP і завантаження довільних kext. <sup>[[3]](#references)</sup> |

**Висновки для фахівців red team**

1. **Шукайте демони з відповідними правами (`codesign -dvv /path/bin | grep entitlements`), які взаємодіють із Disk Arbitration, Installer або Kext Management.**  
2. **Обхід SIP майже завжди дає змогу завантажити kext → виконати код у ядрі**.

**Поради із захисту**

*Не вимикайте SIP*, відстежуйте виклики `kmutil load`/`kmutil create -n aux` від сторонніх бінарних файлів і сповіщайте про будь-який запис до `/Library/Extensions`. Події Endpoint Security `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` забезпечують майже миттєву видимість.

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>Налагодження ядра macOS і kext-модулів

Apple рекомендує зібрати **Kernel Debug Kit (KDK)** , що відповідає поточній збірці, а потім підключити **LLDB** через мережевий сеанс **KDP (Kernel Debugging Protocol)** .

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>Одноразове локальне налагодження після паніки ядра

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>Налагодження в реальному часі віддалено з іншого Mac

1. Завантажте й інсталюйте точну версію **KDK** для цільового комп’ютера.
2. З’єднайте цільовий Mac і Mac-хост за допомогою **кабелю USB-C або Thunderbolt**.
3. На **цільовому комп’ютері**:

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. На **комп’ютері-хості**:

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>Підключення LLDB до конкретного завантаженого kext-модуля

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDP надає лише інтерфейс **лише для читання** . Для динамічного інструментування потрібно виправити бінарний файл на диску, скористатися **перехопленням функцій ядра** (наприклад, `mach_override`) або перенести драйвер до **гіпервізора** для повного доступу на читання й запис.

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Безпека DriverKit у macOS — посібник із безпеки платформ Apple](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [Аналіз CVE-2024-44243 — обходу захисту цілісності системи macOS за допомогою розширень ядра — блог Microsoft Security](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft виявила нову вразливість macOS Shrootless, що може обійти захист цілісності системи — блог Microsoft Security](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
