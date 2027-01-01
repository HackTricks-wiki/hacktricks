# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>Небезпечні ентайтлменти macOS і дозволи TCC

{{#include ../../../banners/hacktricks-training.md}}

Ентайтлменти визначають можливості й винятки безпеки, які операційна система надає підписаному коду. Наведені нижче записи стосуються тих, що особливо корисні під час аудиту з погляду атак.<sup>[[13]](#references)</sup>

> [!WARNING]
> **`com.apple.*` не є простором імен лише для Apple.** У macOS загальнодоступні ентайтлменти App Sandbox і Hardened Runtime, зокрема `com.apple.security.get-task-allow`, можна заявити без профілю підготовки. Для використання обмежених ентайтлментів потрібен дозвіл, зазначений у списку дозволених ентайтлментів профілю. Корпоративний підпис сам по собі не надає дозволу на довільні обмежені ентайтлменти. Розрізняйте ентайтлменти, заявлені в підписі, та ті, на які надає дозвіл профіль підготовки.<sup>[[15]](#references)</sup>

Докладніше про перевірку профілю див. у розділі [Профілі підготовки AMFI](macos-amfi-applemobilefileintegrity.md#provisioning-profiles).

## <span class="translation-source-anchor" id="high"></span>Високий

### `com.apple.rootless.install.heritable`

Ентайтлмент **`com.apple.rootless.install.heritable`** дає процесу змогу **обійти SIP**. Докладніше — [тут](macos-sip.md#com.apple.rootless.install.heritable).

### **`com.apple.rootless.install`**

Ентайтлмент **`com.apple.rootless.install`** дає процесу змогу **обійти SIP**. Докладніше — [тут](macos-sip.md#com.apple.rootless.install).

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (раніше називався `task_for_pid-allow`)**

Цей ентайтлмент дає процесу змогу отримати **порт завдання будь-якого** процесу, крім ядра. Докладніше — [**тут**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.get-task-allow`

Це **дозвіл на налагодження на боці цільового процесу**. Він дає авторизованому налагоджувачу змогу отримати порт завдання процесу, навіть якщо Hardened Runtime за інших обставин блокував би підключення. Успішне підключення дає змогу отримати доступ до пам’яті й виконувати ін’єкцію коду в контексті безпеки цільового процесу. Авторизація викликача та обмеження пісочниці все ще мають значення; ентайтлмент не є безумовним дозволом для кожного процесу.<sup>[[16]](#references)</sup>

Див. [виявлення процесів, доступних для налагодження, та ін’єкцію через порт завдання](macos-code-signing-weaknesses-and-sandbox-escapes.md#debuggable-processes-get-task-allow) і [Mach IPC](../macos-proces-abuse/macos-ipc-inter-process-communication/).

### `com.apple.security.cs.debugger`

Це **ентайтлмент на боці налагоджувача**, а не дозвіл налагоджувати будь-який процес. Він дає змогу викликати `task_for_pid()` для відповідних цільових процесів, зокрема непідписаного коду й програм сторонніх розробників із `get-task-allow`. Apple описує запит авторизації Developer Tools для налагоджувачів без прав root і сеанс авторизації тривалістю 10 годин.<sup>[[3]](#references)</sup>

Дослідження також демонструють підключення до цільових процесів без Hardened Runtime і підключення без запиту до цільових процесів із `get-task-allow` у перевіреній конфігурації. **Відсутність `get-task-allow` не означає захист SIP**: під час діагностування збоїв розрізняйте Hardened Runtime, SIP та авторизацію налагоджувача.<sup>[[16]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

Цей ентайтлмент дає програмі змогу **завантажувати фреймворки, плагіни або бібліотеки без вимоги підпису Apple чи того самого Team ID** , що й основний виконуваний файл. Тож зловмисник може скористатися завантаженням довільної бібліотеки для впровадження коду. Докладніше — [**тут**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation).<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

Цей ентайтлмент дуже схожий на **`com.apple.security.cs.disable-library-validation`** , але **замість** **безпосереднього вимкнення** перевірки бібліотек він дає процесу змогу **викликати системний виклик `csops`, щоб вимкнути її** під час виконання.

Назву ентайтлмента жорстко закодовано в XNU поруч з операцією `csops`, яка його використовує:<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

Обробник ядра для `CS_OPS_CLEAR_LV` (`bsd/kern/kern_proc.c`) чітко показує, наскільки вузька ця можливість:<sup>[[2]](#references)</sup>

```c
case CS_OPS_CLEAR_LV: {
#if !defined(XNU_TARGET_OS_OSX)
        // We only support dropping library validation on macOS
        error = ENOTSUP;
#else
        if (forself == 1 && IOTaskHasEntitlement(proc_task(pt), CLEAR_LV_ENTITLEMENT)) {
                proc_lock(pt);
                if (!(proc_getcsflags(pt) & CS_INSTALLER) && (pt->p_subsystem_root_path == NULL)) {
                        proc_csflags_clear(pt, CS_REQUIRE_LV | CS_FORCED_LV);
                        error = 0;
```

Отже, ця операція:

- Доступна **лише в macOS** (`ENOTSUP` на всіх інших платформах).
- Працює лише **із самим процесом** (`forself == 1`) — нею не можна вимкнути перевірку бібліотек для іншого процесу.
- Вимагає, щоб процес справді **мав цей ентайтлмент**, і відмовляє, якщо процес позначено як `CS_INSTALLER` або він працює з кореневим шляхом підсистеми.
- Видаляє **`CS_REQUIRE_LV | CS_FORCED_LV`** з прапорців підпису коду процесу.

Коментар у XNU пояснює передбачений сценарій використання, а також те, чому ця можливість цікава зловмиснику:

> Цей параметр використовується, щоб вимкнути перевірку бібліотек для запущеного процесу. Це застосовується в архітектурах плагінів, коли програмі потрібно завантажувати ненадійні бібліотеки. [...] Після завантаження ненадійної бібліотеки процесом подальша перевірка бібліотек уже не буде ефективною.

Іншими словами, **будь-який бінарний файл із цим правом стає ціллю для впровадження dylib**: запустіть у ньому код (або переконайте його завантажити ваш плагін) після того, як він скинув `CS_REQUIRE_LV`, і ви отримаєте всі можливості, надані довірою до хост-процесу.

### `com.apple.security.cs.allow-dyld-environment-variables`

Цей виняток Hardened Runtime дає `dyld` змогу читати змінні середовища `DYLD_*`. Він **не вимикає перевірку бібліотек**: для впровадження бібліотеки з неочікуваною ідентифікацією підпису також потрібно вимкнути перевірку бібліотек. Розглядайте його разом із `com.apple.security.cs.disable-library-validation`, а не як самостійний засіб для впровадження довільних бібліотек.<sup>[[5]](#references)</sup>

Див. [процес впровадження з комбінованими правами](macos-code-signing-weaknesses-and-sandbox-escapes.md#no-library-validation--dyld-environment) і [обмеження впровадження DYLD](../macos-proces-abuse/macos-library-injection/#dyld_insert_libraries).

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` або `com.apple.rootless.storage`.`TCC`

[**Згідно з цим дописом у блозі**](https://objective-see.org/blog/blog_0x4C.html) **і** [**цим дописом у блозі**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), ці права дають процесу змогу **змінювати** базу даних **TCC** .<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>Права авторизації **`system.install.apple-software`** і **`system.install.apple-software.standard-user`**

Ці права служб авторизації керують установленням програмного забезпечення від Apple. Процес, уповноважений отримати їх, може обійти звичайний процес авторизації, що може стати в пригоді для **підвищення привілеїв**.<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

Право, необхідне, щоб попросити **ядро завантажити розширення ядра**.

### **`com.apple.private.icloud-account-access`**

Право **`com.apple.private.icloud-account-access`** дає змогу спілкуватися зі службою XPC **`com.apple.iCloudHelper`** , яка **надає токени iCloud**.

Це право мали **iMovie** і **Garageband** .

Щоб отримати більше **інформації** про експлойт, що дає змогу **отримати токени iCloud** завдяки цьому праву, перегляньте доповідь: [**#OBTS v5.0: «Що відбувається на вашому Mac, залишається в iCloud від Apple?!» — Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

TODO: Не знаю, що це дозволяє робити

### `com.apple.private.apfs.revert-to-snapshot`

TODO: [**У цьому звіті**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) згадується, що це право можна використати для оновлення вмісту, захищеного SSV, після перезавантаження. Якщо знаєте, як це зробити, надішліть PR!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

TODO: [**У тому самому звіті**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) згадується, що створення запечатаного знімка можна використати для оновлення вмісту, захищеного SSV, після перезавантаження. Якщо знаєте, як це зробити, надішліть PR!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

У цьому списку **груп зв’язки ключів** зазначено, до яких груп має доступ програма:

```xml
<key>keychain-access-groups</key>
<array>
        <string>ichat</string>
        <string>apple</string>
        <string>appleaccount</string>
        <string>InternetAccounts</string>
        <string>IMCore</string>
</array>
```

### **`kTCCServiceSystemPolicyAllFiles`**

Надає дозволи на **повний доступ до диска** — один із найвищих рівнів доступу, які можна отримати через TCC.

### **`kTCCServiceAppleEvents`**

Дозволяє програмі надсилати події іншим програмам, які зазвичай використовуються для **автоматизації завдань**. Керуючи іншими програмами, вона може зловживати дозволами, наданими цим програмам.

Наприклад, змушувати їх запитувати в користувача пароль:

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

Або змушувати їх виконувати **довільні дії**.

### **`kTCCServiceEndpointSecurityClient`**

Дозволяє, серед іншого, **записувати в базу даних TCC користувача**.

### **`kTCCServiceSystemPolicySysAdminFiles`**

Дозволяє **змінювати** атрибут **`NFSHomeDirectory`** користувача, що змінює шлях до його домашньої папки й у такий спосіб дає змогу **обійти TCC**.

### **`kTCCServiceSystemPolicyAppBundles`**

Дозволяє змінювати файли всередині пакета програми (у app.app), що **типово заборонено**.

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

Перевірити, кому надано цей доступ, можна в розділі _Системні параметри_ > _Конфіденційність і безпека_ > _Керування програмами._

### `kTCCServiceAccessibility`

Процес зможе **зловживати функціями універсального доступу macOS**, а це означає, що, наприклад, він зможе натискати клавіші. Отже, він може запросити дозвіл на керування програмою, як-от Finder, і підтвердити діалогове вікно, надавши цей дозвіл.

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Права доступу, пов’язані з Trustcache/CDhash

Деякі права доступу можна використати для обходу захисту Trustcache/CDhash, який запобігає виконанню застарілих версій бінарних файлів Apple.

## <span class="translation-source-anchor" id="medium"></span>Середній

### `com.apple.security.cs.allow-jit`

Це право доступу дає змогу процесу **створювати пам’ять, доступну для запису й виконання** , передаючи прапорець `MAP_JIT` системній функції `mmap()`. Докладніше дивіться [**тут**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit).<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

Це право доступу дає змогу **перевизначати або виправляти код C**, використовувати давно застарілу функцію **`NSCreateObjectFileImageFromMemory`** (яка за своєю суттю є небезпечною) або використовувати фреймворк **DVDPlayback** . Докладніше дивіться [**тут**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory).<sup>[[11]](#references)</sup>

> [!CAUTION]
> Додавання цього права доступу наражає вашу програму на типові вразливості мов програмування з небезпечною роботою з пам’яттю. Ретельно зважте, чи потрібен вашій програмі цей виняток.

### `com.apple.security.cs.disable-executable-page-protection`

Цей ентайтлмент вимикає захист від підписування коду у виконуваній пам’яті, даючи змогу змінювати виконувані файли програми на диску **без звичайного примусового завершення роботи**. Він також охоплює `allow-unsigned-executable-memory`, але **не вимикає перевірку бібліотек**. Розглядайте зміну виконуваного коду та завантаження сторонньої dylib як окремі перевірки.<sup>[[12]](#references)</sup>

> [!CAUTION]
> Право доступу Disable Executable Memory Protection є надзвичайним: воно усуває фундаментальний захист вашої програми й дає зловмиснику змогу непомітно перезаписати її виконуваний код. Якщо можливо, віддавайте перевагу правам доступу з вужчою сферою дії.

### `com.apple.security.cs.allow-relative-library-loads`

TODO

### `com.apple.private.nullfs_allow`

Це право доступу дає змогу монтувати файлову систему nullfs (за замовчуванням заборонено). Інструмент: [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master).

### `kTCCServiceAll`

Згідно з цією публікацією в блозі, цей дозвіл TCC зазвичай має такий вигляд:

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

Дозволяє процесу **запитувати всі дозволи TCC**.

### **`kTCCServicePostEvent`**

Дозволяє **системно створювати й надсилати синтетичні події клавіатури та миші** за допомогою `CGEventPost()`. Процес із цим дозволом може імітувати натискання клавіш, клацання миші та прокручування в будь-якій програмі, фактично забезпечуючи **віддалене керування** комп’ютером.

Це особливо небезпечно в поєднанні з `kTCCServiceAccessibility` або `kTCCServiceListenEvent`, оскільки дає змогу і зчитувати, і вводити дані.

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

Дозволяє **системно перехоплювати всі події клавіатури та миші** (моніторинг введення / перехоплення натискань клавіш). Процес може зареєструвати `CGEventTap`, щоб фіксувати кожне натискання клавіші в будь-якій програмі, зокрема паролі, номери кредитних карток і приватні повідомлення.

Докладні методи експлуатації описано тут:

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

Дозволяє **зчитувати буфер зображення екрана** — робити знімки екрана й записувати відео з екрана будь-якої програми, зокрема із захищених текстових полів. У поєднанні з OCR це дає змогу автоматично вилучати з екрана паролі та конфіденційні дані.

> [!WARNING]
> Починаючи з macOS Sonoma, під час захоплення екрана в рядку меню постійно відображається індикатор. У старіших версіях запис екрана може відбуватися цілком непомітно.

### **`kTCCServiceCamera`**

Дозволяє **робити фото й записувати відео** за допомогою вбудованої камери або під’єднаних USB-камер. Впровадження коду в бінарний файл із дозволом на доступ до камери дає змогу вести непомітне візуальне спостереження.

### **`kTCCServiceMicrophone`**

Дозволяє **записувати аудіо** з усіх пристроїв введення. Фонові служби з доступом до мікрофона можуть постійно непомітно записувати навколишні звуки без видимого вікна програми.

### **`kTCCServiceLocation`**

Дозволяє визначати **фізичне місцезнаходження** пристрою за допомогою тріангуляції Wi-Fi або Bluetooth-маяків. Безперервне відстеження розкриває адреси дому й роботи, маршрути пересування та щоденні звички.

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

Доступ до **Контактів** (імена, електронні адреси, телефони — корисні для цільового фішингу), **Календаря** (розклади зустрічей, списки учасників) і **Фото** (особисті фото, знімки екрана, що можуть містити облікові дані, метадані геолокації).

Щоб дізнатися про повний набір методів викрадення облікових даних через дозволи TCC, див.:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>Права Sandbox і підписування коду

### `com.apple.security.temporary-exception.mach-lookup.global-name`

**Тимчасові винятки Sandbox** послаблюють App Sandbox, дозволяючи взаємодію із загальносистемними службами Mach/XPC, які Sandbox зазвичай блокує. Це **основний примітив виходу із Sandbox** — скомпрометований застосунок у Sandbox може використовувати винятки mach-lookup для доступу до привілейованих демонів і використання вразливостей у їхніх інтерфейсах XPC.

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

Докладний ланцюжок експлуатації: застосунок у Sandbox → виняток mach-lookup → вразливий демон → вихід із Sandbox — див.:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

Це схвалене Apple право дозволяє розширенню **працювати як драйверу в просторі користувача**; воно не надає загального доступу до ядра чи обладнання.<sup>[[17]](#references)</sup>

Перш ніж робити висновки про доступ до певного обладнання, перевірте окремі права для USB- і PCI-транспорту та словники зіставлення пристроїв.<sup>[[18]](#references)[[19]](#references)</sup>

Під час аналізу поверхні атаки розрізняйте **драйвер** і його **клієнтську програму**. У `com.apple.developer.driverkit.userclient-access` зазначено драйвери, до яких може підключатися клієнт. Драйвер із правом `com.apple.developer.driverkit.allow-any-userclient-access` дозволяє будь-якій програмі підключатися як клієнт користувача. Самої лише можливості доступу недостатньо, щоб стверджувати про експлуатацію: перевірте доступні селектори, а також перевірку кількості скалярних значень, розмірів структур і зворотних викликів у реалізації клієнта користувача драйвера. `IOConnectCallMethod` може звертатися до драйвера DriverKit у просторі користувача, тому сама його наявність не доводить, що виклик спрямовано до коду ядра.<sup>[[20]](#references)</sup>

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

Докладніше про експлуатацію IOKit/DriverKit див.:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [XNU — `bsd/sys/codesign.h` (операції `CS_OPS_*` і `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c` (обробник `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer — право на налагодження (`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer — право на вимкнення перевірки бібліотек](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer — право на використання змінних середовища DYLD](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934: обхід TCC](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Войцех Регула — відтворити музику й обійти TCC, також відоме як CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: «Що відбувається на вашому Mac, залишається в iCloud від Apple?!» — Войцех Регула (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [Жах оновлення Apple OTA: обхід перевірки підпису та злам ядра](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer — право на виконання JIT-компільованого коду (`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer — право на використання непідписаної виконуваної пам’яті](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer — право на вимкнення захисту виконуваної пам’яті](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple Developer — Права доступу](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Архів Apple Developer — Посібник із програмування служб авторизації](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)
- [15] [Apple Developer — TN3125: Усередині підписування коду: профілі підготовки](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [16] [AFINE — Дозволяти чи ні get-task-allow: аналіз безпеки macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [17] [Apple Developer — право DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit)
- [18] [Apple Developer — право на транспорт USB у DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.usb)
- [19] [Apple Developer — право на транспорт PCI у DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.pci)
- [20] [Apple Developer — обмін даними між розширенням DriverKit і клієнтською програмою](https://developer.apple.com/documentation/driverkit/communicating-between-a-driverkit-extension-and-a-client-app)
{{#include ../../../banners/hacktricks-training.md}}
