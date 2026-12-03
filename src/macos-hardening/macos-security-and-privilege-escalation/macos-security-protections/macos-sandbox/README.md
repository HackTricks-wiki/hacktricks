# <span class="translation-source-anchor" id="macos-sandbox"></span>Пісочниця macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

Пісочниця macOS (спочатку називалася Seatbelt) **обмежує програми** , що працюють у пісочниці, **дозволеними діями, визначеними в профілі пісочниці** , з яким працює програма. Це допомагає гарантувати, що **програма матиме доступ лише до очікуваних ресурсів**.

Усі програми з **правом** **`com.apple.security.app-sandbox`** виконуються в пісочниці. **Бінарні файли Apple** зазвичай виконуються в пісочниці, і всі програми з **App Store мають це право**. Отже, кілька програм виконуватимуться в пісочниці.<sup>[[4]](#references)</sup>

Щоб контролювати, що процес може або не може робити, **пісочниця має перехоплювачі** майже для будь-якої операції, яку може спробувати виконати процес (зокрема для більшості системних викликів), використовуючи **MACF**. Однак, з**алежно** від **прав** програми пісочниця може надавати процесу більше свободи.

Ось деякі важливі компоненти пісочниці:

- **Розширення ядра** `/System/Library/Extensions/Sandbox.kext`
- **Приватний фреймворк** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- **Демон** , що працює в просторі користувача `/usr/libexec/sandboxd`
- **Контейнери** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>Контейнери

Кожна програма, що працює в пісочниці, матиме власний контейнер у `~/Library/Containers/{CFBundleIdentifier}` :

```bash
ls -l ~/Library/Containers
total 0
drwx------@ 4 username  staff  128 May 23 20:20 com.apple.AMPArtworkAgent
drwx------@ 4 username  staff  128 May 23 20:13 com.apple.AMPDeviceDiscoveryAgent
drwx------@ 4 username  staff  128 Mar 24 18:03 com.apple.AVConference.Diagnostic
drwx------@ 4 username  staff  128 Mar 25 14:14 com.apple.Accessibility-Settings.extension
drwx------@ 4 username  staff  128 Mar 25 14:10 com.apple.ActionKit.BundledIntentHandler
[...]
```

У кожній теці з ідентифікатором пакета можна знайти **plist-файл** і **каталог Data** програми зі структурою, що відтворює структуру домашньої теки:

```bash
cd /Users/username/Library/Containers/com.apple.Safari
ls -la
total 104
drwx------@   4 username  staff    128 Mar 24 18:08 .
drwx------  348 username  staff  11136 May 23 20:57 ..
-rw-r--r--    1 username  staff  50214 Mar 24 18:08 .com.apple.containermanagerd.metadata.plist
drwx------   13 username  staff    416 Mar 24 18:05 Data

ls -l Data
total 0
drwxr-xr-x@  8 username  staff   256 Mar 24 18:08 CloudKit
lrwxr-xr-x   1 username  staff    19 Mar 24 18:02 Desktop -> ../../../../Desktop
drwx------   2 username  staff    64 Mar 24 18:02 Documents
lrwxr-xr-x   1 username  staff    21 Mar 24 18:02 Downloads -> ../../../../Downloads
drwx------  35 username  staff  1120 Mar 24 18:08 Library
lrwxr-xr-x   1 username  staff    18 Mar 24 18:02 Movies -> ../../../../Movies
lrwxr-xr-x   1 username  staff    17 Mar 24 18:02 Music -> ../../../../Music
lrwxr-xr-x   1 username  staff    20 Mar 24 18:02 Pictures -> ../../../../Pictures
drwx------   2 username  staff    64 Mar 24 18:02 SystemData
drwx------   2 username  staff    64 Mar 24 18:02 tmp
```

> [!CAUTION]
> Зверніть увагу: хоча символічні посилання дають змогу «вийти» з пісочниці й отримати доступ до інших тек, програма все одно повинна **мати дозвіл** на доступ до них. Ці дозволи вказуються в **`.plist`** у розділі `RedirectablePaths`.

**`SandboxProfileData`** — це скомпільований профіль пісочниці CFData, закодований у B64.

```bash
# Get container config
## You need FDA to access the file, not even just root can read it
plutil -convert xml1 .com.apple.containermanagerd.metadata.plist -o -

# Binary sandbox profile
<key>SandboxProfileData</key>
<data>
AAAhAboBAAAAAAgAAABZAO4B5AHjBMkEQAUPBSsGPwsgASABHgEgASABHwEf...

# In this file you can find the entitlements:
<key>Entitlements</key>
	<dict>
		<key>com.apple.MobileAsset.PhishingImageClassifier2</key>
		<true/>
		<key>com.apple.accounts.appleaccount.fullaccess</key>
		<true/>
		<key>com.apple.appattest.spi</key>
		<true/>
		<key>keychain-access-groups</key>
		<array>
			<string>6N38VWS5BX.ru.keepcoder.Telegram</string>
			<string>6N38VWS5BX.ru.keepcoder.TelegramShare</string>
		</array>
[...]

# Some parameters
<key>Parameters</key>
	<dict>
		<key>_HOME</key>
		<string>/Users/username</string>
		<key>_UID</key>
		<string>501</string>
		<key>_USER</key>
		<string>username</string>
[...]

# The paths it can access
<key>RedirectablePaths</key>
	<array>
		<string>/Users/username/Downloads</string>
		<string>/Users/username/Documents</string>
		<string>/Users/username/Library/Calendars</string>
		<string>/Users/username/Desktop</string>
<key>RedirectedPaths</key>
	<array/>
[...]
```

> [!WARNING]
> Усе, що створює або змінює програма в пісочниці, отримує **атрибут карантину**. Це може запобігти виходу з пісочниці: якщо програма спробує запустити щось за допомогою **`open`**, спрацює Gatekeeper.

## <span class="translation-source-anchor" id="sandbox-profiles"></span>Профілі пісочниці

Профілі пісочниці — це файли конфігурації, які визначають, що буде **дозволено або заборонено** у цій **пісочниці**. У них використовується **мова профілів пісочниці (SBPL)**, заснована на мові програмування [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>).

Ось приклад:

```scheme
(version 1) ; First you get the version

(deny default) ; Then you should indicate the default action when no rule applies

(allow network*) ; You can use wildcards and allow everything

(allow file-read* ; You can specify where to apply the rule
    (subpath "/Users/username/")
    (literal "/tmp/afile")
    (regex #"^/private/etc/.*")
)

(allow mach-lookup
    (global-name "com.apple.analyticsd")
)
```

> [!TIP]
> Перегляньте це [**дослідження**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/), **щоб дізнатися більше про дії, які можна дозволити або заборонити.**<sup>[[5]](#references)</sup>
>
> Зверніть увагу: у скомпільованій версії профілю назви операцій замінено відповідними елементами масиву, відомого dylib і kext, завдяки чому скомпільована версія коротша й її важче прочитати.

Важливі **системні служби** також працюють у власній спеціальній **пісочниці** , наприклад служба `mdnsresponder`. Переглянути ці спеціальні **профілі пісочниці** можна тут:

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- Інші профілі sandbox можна перевірити в [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles).
- В iOS профіль платформи міститься в sandbox `.kext`, усередині `_platform_profile_data` у бінарному файлі.

Програми **App Store** використовують **профіль** **`/System/Library/Sandbox/Profiles/application.sb`**. У цьому профілі можна перевірити, як такі права, як **`com.apple.security.network.server`** , дають процесу змогу використовувати мережу.

Деякі **служби-демони Apple** використовують інші профілі, розташовані в `/System/Library/Sandbox/Profiles/*.sb` або `/usr/share/sandbox/*.sb`. Ці sandbox застосовуються в основній функції, яка викликає API `sandbox_init_XXX`.<sup>[[3]](#references)</sup>

**SIP** — це профіль Sandbox під назвою platform_profile у `/System/Library/Sandbox/rootless.conf`.

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>Приклади профілів Sandbox

Щоб запустити програму з **певним профілем sandbox** , можна скористатися:

```bash
sandbox-exec -f example.sb /Path/To/The/Application
sandbox-exec -n no-internet ping 8.8.8.8
```

{{#tabs}}
{{#tab name="touch"}}

```scheme:touch.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
```

```bash
# This will fail because default is denied, so it cannot execute touch
sandbox-exec -f touch.sb touch /tmp/hacktricks.txt
# Check logs
log show --style syslog --predicate 'eventMessage contains[c] "sandbox"' --last 30s
[...]
2023-05-26 13:42:44.136082+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) process-exec* /usr/bin/touch
2023-05-26 13:42:44.136100+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /usr/bin/touch
2023-05-26 13:42:44.136321+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
2023-05-26 13:42:52.701382+0200  localhost kernel[0]: (Sandbox) 5 duplicate reports for Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
[...]
```

```scheme:touch2.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
; This will also fail because:
; 2023-05-26 13:44:59.840002+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/bin/touch
; 2023-05-26 13:44:59.840016+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin/touch
; 2023-05-26 13:44:59.840028+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin
; 2023-05-26 13:44:59.840034+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/lib/dyld
; 2023-05-26 13:44:59.840050+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) sysctl-read kern.bootargs
; 2023-05-26 13:44:59.840061+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /
```

```scheme:touch3.sb
(version 1)
(deny default)
(allow file* (literal "/private/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
(allow file-read-data (literal "/"))
; This one will work
```

{{#endtab}}
{{#endtabs}}

> [!TIP]
> Зверніть увагу, що **програмне забезпечення** **авторства Apple** , яке працює у **Windows** , **не має додаткових засобів безпеки**, наприклад ізоляції програм у sandbox.

Приклади обходу:

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) (вони можуть записувати файли за межами sandbox, назви яких починаються з `~$`).<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>Трасування Sandbox

#### <span class="translation-source-anchor" id="via-profile"></span>За допомогою профілю

Можна відстежувати всі перевірки, які виконує sandbox під час кожної перевірки дії. Для цього просто створіть такий профіль:

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

Потім просто виконайте щось, використовуючи цей профіль:

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

У `/tmp/trace.out` можна буде побачити кожну перевірку sandbox, виконану під час її виклику (тобто багато дублікатів).

Також можна трасувати sandbox за допомогою параметра **`-t`** : `sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>За допомогою API

Функція `sandbox_set_trace_path`, експортована бібліотекою `libsystem_sandbox.dylib`, дає змогу вказати ім’я файлу трасування, у який записуватимуться перевірки sandbox.\
Також можна зробити щось подібне, викликавши `sandbox_vtrace_enable()`, а потім отримати журнали помилок із буфера за допомогою виклику `sandbox_vtrace_report()`.

### <span class="translation-source-anchor" id="sandbox-inspection"></span>Перевірка Sandbox

`libsandbox.dylib` експортує функцію sandbox_inspect_pid, яка повертає список станів sandbox процесу (зокрема розширень). Однак користуватися цією функцією можуть лише бінарні файли платформи.

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>Профілі Sandbox у macOS та iOS

У macOS системні профілі sandbox зберігаються у двох місцях: **/usr/share/sandbox/** і **/System/Library/Sandbox/Profiles**.

Якщо стороння програма має право _**com.apple.security.app-sandbox**_ , система застосовує до цього процесу профіль **/System/Library/Sandbox/Profiles/application.sb** .

В iOS типовий профіль називається **container** , а текстове представлення SBPL недоступне. У пам’яті ця пісочниця представлена бінарним деревом Allow/Deny для кожного дозволу пісочниці.

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>Власний SBPL у програмах App Store

Компанії можуть запускати свої програми **з власними профілями Sandbox** (замість типового профілю). Для цього їм потрібен ентайтлмент **`com.apple.security.temporary-exception.sbpl`** , який має бути авторизований Apple.

Визначення цього ентайтлменту можна переглянути у файлі **`/System/Library/Sandbox/Profiles/application.sb:`**

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

Це **обчислить рядок після цього ентайтлменту** як профіль Sandbox.

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>Компіляція та декомпіляція профілю Sandbox

Інструмент **`sandbox-exec`** використовує функції `sandbox_compile_*` з `libsandbox.dylib`. Основні експортовані функції: `sandbox_compile_file` (очікує шлях до файлу, параметр `-f`), `sandbox_compile_string` (очікує рядок, параметр `-p`), `sandbox_compile_name` (очікує назву контейнера, параметр `-n`), `sandbox_compile_entitlements` (очікує plist ентайтлментів).

Ця реверснута й [**відкрита версія інструмента sandbox-exec**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c) дає змогу змусити **`sandbox-exec`** записати скомпільований профіль пісочниці у файл.

Крім того, щоб помістити процес у контейнер, він може викликати `sandbox_spawnattrs_set[container/profilename]` і передати контейнер або наявний профіль.

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>Налагодження та обхід пісочниці

У macOS, на відміну від iOS, де ядро із самого початку поміщає процеси в пісочницю, **процеси мають самостійно вибрати використання пісочниці**. Це означає, що в macOS пісочниця не обмежує процес, доки він активно не вирішить увійти до неї, хоча програми App Store завжди працюють у пісочниці.

Якщо процеси мають ентайтлмент `com.apple.security.app-sandbox`, вони автоматично потрапляють у пісочницю з боку користувацького простору під час запуску. Докладне пояснення цього процесу дивіться тут:


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**Розширення пісочниці**

Розширення дають змогу надавати об’єкту додаткові привілеї. Для цього викликають одну з таких функцій:

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

Розширення зберігаються у другому слоті мітки MACF, доступному з облікових даних процесу. Отримати доступ до цієї інформації можна за допомогою **`sbtool`** .

Зверніть увагу, що розширення зазвичай надають процеси, яким це дозволено. Наприклад, `tccd` надасть токен розширення `com.apple.tcc.kTCCServicePhotos`, якщо процес спробував отримати доступ до фотографій і йому дозволили це в повідомленні XPC. Потім процесу потрібно використати токен розширення, щоб додати його до себе.\
Зверніть увагу, що токени розширень — це довгі шістнадцяткові значення, які кодують надані дозволи. Однак у них не закодовано PID, якому надано дозвіл. Це означає, що токен може бути **використаний кількома процесами**, які мають до нього доступ.

Зверніть увагу, що розширення також тісно пов’язані з ентайтлментами, тому наявність певних ентайтлментів може автоматично надавати певні розширення.

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**Перевірка привілеїв PID**

[**Згідно з цим**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s), функції **`sandbox_check`** (це `__mac_syscall`) можуть перевірити, **чи дозволена операція** пісочницею для певного PID, токена аудиту або унікального ID.<sup>[[8]](#references)</sup>

[**Інструмент sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c) (знайти його можна [скомпільованим тут](https://newosxbook.com/articles/hitsb.html)) може перевірити, чи може PID виконувати певні дії:

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[призупинити]відновити роботу

Також можна призупинити й відновити роботу пісочниці за допомогою функцій `sandbox_suspend` і `sandbox_unsuspend` з `libsystem_sandbox.dylib`.

Зверніть увагу: під час виклику функції призупинення перевіряються певні ентайтлменти, щоб уповноважити викликач на її виконання, наприклад:

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

Цей системний виклик (#381) очікує, що перший аргумент буде рядком, який визначає модуль для запуску, а другий — кодом, який визначає функцію для запуску. Третій аргумент залежатиме від виконуваної функції.<sup>[[2]](#references)</sup>

Виклик функції `___sandbox_ms` є обгорткою для `mac_syscall`, де першим аргументом передається `"Sandbox"`, так само як `___sandbox_msp` є обгорткою для `mac_set_proc` (#387). Деякі з підтримуваних кодів `___sandbox_ms` наведено в цій таблиці:

- **set_profile (#0)**: застосувати до процесу скомпільований або іменований профіль.
- **platform_policy (#1)**: виконати перевірки політик для конкретної платформи (відрізняються в macOS та iOS).
- **check_sandbox (#2)**: виконати ручну перевірку певної операції пісочниці.
- **note (#3)**: додати примітку до пісочниці.
- **container (#4)**: додати примітку до пісочниці, зазвичай для налагодження або ідентифікації.
- **extension_issue (#5)**: створити нове розширення для процесу.
- **extension_consume (#6)**: використати задане розширення.
- **extension_release (#7)**: звільнити пам’ять, пов’язану з використаним розширенням.
- **extension_update_file (#8)**: змінити параметри наявного файлового розширення в пісочниці.
- **extension_twiddle (#9)**: налаштувати або змінити наявне файлове розширення (наприклад, TextEdit, rtf, rtfd).
- **suspend (#10)**: тимчасово призупинити всі перевірки пісочниці (потрібні відповідні ентайтлменти).
- **unsuspend (#11)**: відновити всі раніше призупинені перевірки пісочниці.
- **passthrough_access (#12)**: дозволити прямий наскрізний доступ до ресурсу в обхід перевірок пісочниці.
- **set_container_path (#13)**: (лише iOS) задати шлях до контейнера для групи програм або ідентифікатора підпису.
- **container_map (#14)**: (лише iOS) отримати шлях до контейнера від `containermanagerd`.
- **sandbox_user_state_item_buffer_send (#15)**: (iOS 10+) задати метадані користувацького режиму в пісочниці.
- **inspect (#16)**: надати налагоджувальну інформацію про процес у пісочниці.
- **dump (#18)**: (macOS 11) вивантажити поточний профіль пісочниці для аналізу.
- **vtrace (#19)**: Трасування операцій пісочниці для моніторингу або налагодження.
- **builtin_profile_deactivate (#20)**: (macOS < 11) Деактивація іменованих профілів (наприклад, `pe_i_can_has_debugger`).
- **check_bulk (#21)**: Виконання кількох операцій `sandbox_check` за один виклик.
- **reference_retain_by_audit_token (#28)**: Створення посилання для токена аудиту, щоб використовувати його під час перевірок пісочниці.
- **reference_release (#29)**: Звільнення раніше збереженого посилання на токен аудиту.
- **rootless_allows_task_for_pid (#30)**: Перевірка, чи дозволено `task_for_pid` (подібно до перевірок `csr`).
- **rootless_whitelist_push (#31)**: (macOS) Застосування файла маніфесту захисту цілісності системи (SIP).
- **rootless_whitelist_check (preflight) (#32)**: Перевірка файла маніфесту SIP перед виконанням.
- **rootless_protected_volume (#33)**: (macOS) Застосування захисту SIP до диска або розділу.
- **rootless_mkdir_protected (#34)**: Застосування захисту SIP/DataVault під час створення каталогу.

## Sandbox.kext

Зверніть увагу, що в iOS розширення ядра містить **усі профілі, жорстко закодовані** у сегменті `__TEXT.__const`, щоб запобігти їх зміні. Нижче наведено кілька цікавих функцій розширення ядра:

- **`hook_policy_init`**: Перехоплює `mpo_policy_init` і викликається після `mac_policy_register`. Виконує більшість ініціалізацій пісочниці. Також ініціалізує SIP.
- **`hook_policy_initbsd`**: Налаштовує інтерфейс sysctl, реєструючи `security.mac.sandbox.sentinel`, `security.mac.sandbox.audio_active` і `security.mac.sandbox.debug_mode` (якщо завантаження виконано з `PE_i_can_has_debugger`).
- **`hook_policy_syscall`**: Викликається функцією `mac_syscall`, першим аргументом якої є «Sandbox», а другим — код операції. За допомогою оператора switch знаходиться код, який потрібно виконати відповідно до запитаного коду.

### <span class="translation-source-anchor" id="macf-hooks"></span>Перехоплювачі MACF

**`Sandbox.kext`** використовує понад сотню перехоплювачів через MACF. Більшість перехоплювачів лише перевіряють деякі прості умови, які дають змогу виконати дію, якщо їх не дотримано, вони викликають **`cred_sb_evalutate`** , передаючи **облікові дані** з MACF, номер, що відповідає **операції** , яку потрібно виконати, і **буфер** для результату.<sup>[[1]](#references)</sup>

Добрим прикладом є функція **`_mpo_file_check_mmap`** , яка перехоплює **`mmap`** і спочатку перевіряє, чи буде нова пам’ять доступною для запису (і якщо ні — дозволяє виконання), потім перевіряє, чи використовується вона для спільного кешу dyld, і якщо так — дозволяє виконання, а зрештою викликає **`sb_evaluate_internal`** (або одну з обгорток цієї функції) для подальших перевірок дозволу.

Крім того, серед сотень перехоплювачів, які використовує Sandbox, є три особливо цікаві:

- `mpo_proc_check_for`: Застосовує профіль, якщо потрібно, і якщо його ще не було застосовано.
- `mpo_vnode_check_exec`: Викликається, коли процес завантажує відповідний бінарний файл; після цього перевіряється профіль, а також забороняється виконання з SUID/SGID.
- `mpo_cred_label_update_execve`: Викликається під час призначення мітки. Це найдовший перехоплювач, оскільки його викликають після повного завантаження бінарного файла, але до його виконання. Він виконує такі дії, як створення об’єкта пісочниці, приєднання структури пісочниці до облікових даних kauth, закриття доступу до портів Mach...

Зверніть увагу, що **`_cred_sb_evalutate`** є обгорткою для **`sb_evaluate_internal`** : ця функція отримує передані облікові дані, а потім виконує оцінювання за допомогою функції **`eval`** , яка зазвичай оцінює **профіль платформи** , який за замовчуванням застосовується до всіх процесів, а потім **профіль конкретного процесу**. Зверніть увагу, що профіль платформи є одним з основних компонентів **SIP** у macOS.

## Sandboxd

Sandbox також має користувацьку фонову службу, яка надає Mach-службу XPC `com.apple.sandboxd` і прив’язує спеціальний порт 14 (`HOST_SEATBELT_PORT`), який розширення ядра використовує для зв’язку з нею. Вона надає деякі функції за допомогою MIG.

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [XNU — `security/mac_policy.h` (хуки MACF, які реєструє розширення Sandbox)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`__mac_syscall`, точка входу для `__sandbox_ms`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [сторінка посібника з `sandbox_init(3)`](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple Developer — Пісочниця програм](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Посібник з Apple Sandbox v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Вихід із пісочниці Mac](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Вихід із пісочниці macOS в Office365](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG — Пісочниця Apple: глибше у трясовину — Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
