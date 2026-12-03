# <span class="translation-source-anchor" id="macos-security-protections"></span>Засоби захисту macOS

{{#include ../../../banners/hacktricks-training.md}}

## Gatekeeper

Gatekeeper зазвичай використовують для позначення сукупності **Quarantine + Gatekeeper + XProtect** — трьох модулів безпеки macOS, які намагаються **запобігти запуску користувачами потенційно шкідливого завантаженого програмного забезпечення**.

Докладніше:


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>Обмежувальні процеси

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP — захист цілісності системи


{{#ref}}
macos-sip.md
{{#endref}}

### <span class="translation-source-anchor" id="sandbox"></span>Пісочниця

Пісочниця macOS **обмежує програми** , що працюють у ній, **дозволеними діями, визначеними в профілі пісочниці** , з яким запускається програма. Це допомагає гарантувати, що **програма матиме доступ лише до очікуваних ресурсів**.


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC — **прозорість, згода й контроль**

**TCC (прозорість, згода й контроль)** — це система безпеки. Вона призначена для **керування дозволами** програм, зокрема шляхом регулювання їхнього доступу до конфіденційних функцій. До них належать **служби геолокації, контакти, фотографії, мікрофон, камера, універсальний доступ і повний доступ до диска**. TCC гарантує, що програми отримують доступ до цих функцій лише після явної згоди користувача, посилюючи таким чином конфіденційність і контроль над особистими даними.


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>Обмеження запуску й середовища та кеш довіри

Обмеження запуску в macOS — це функція безпеки, яка **регулює запуск процесів** , визначаючи, **хто може запускати** процес, **як** і **звідки**. Їх запровадили в macOS Ventura: системні двійкові файли класифікуються за категоріями обмежень у межах **кешу довіри**. Для кожного виконуваного двійкового файлу визначено **правила** його **запуску**, зокрема обмеження **для самого файлу**, **батьківського процесу** і **відповідального процесу** . У macOS Sonoma ці функції поширили на сторонні програми у вигляді обмежень **середовища** . Вони допомагають зменшити ризик потенційного використання вразливостей системи, визначаючи умови запуску процесів.


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT — засіб видалення шкідливого програмного забезпечення

Засіб видалення шкідливого програмного забезпечення (MRT) — ще одна складова системи безпеки macOS. Як випливає з назви, головна функція MRT — **видаляти відоме шкідливе програмне забезпечення із заражених систем**.

Щойно на Mac виявлено шкідливе програмне забезпечення (XProtect або іншим способом), MRT можна використовувати для автоматичного **видалення шкідливого програмного забезпечення**. MRT непомітно працює у фоновому режимі й зазвичай запускається під час оновлення системи або завантаження нових визначень шкідливого програмного забезпечення (схоже, правила виявлення MRT зберігаються у двійковому файлі).

Хоча XProtect і MRT є складовими засобів безпеки macOS, вони виконують різні функції:

- **XProtect** — це превентивний інструмент. Він **перевіряє файли під час завантаження** (через певні програми) і, якщо виявляє відомі типи шкідливого програмного забезпечення, **не дає відкрити файл**, запобігаючи зараженню системи шкідливим ПЗ.
- **MRT**, натомість, — це **реактивний інструмент**. Він працює після виявлення шкідливого програмного забезпечення в системі й має на меті видалити його, щоб очистити систему.

Програма MRT розташована в **`/Library/Apple/System/Library/CoreServices/MRT.app`**

## <span class="translation-source-anchor" id="background-tasks-management"></span>Керування фоновими завданнями

**macOS** тепер **сповіщає** щоразу, коли інструмент використовує відомий **спосіб забезпечення постійного виконання коду** (наприклад, об’єкти входу, демони тощо), щоб користувач краще розумів, **яке програмне забезпечення забезпечує постійну присутність**.<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

Для цього використовується **демон** , розташований у `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd`, і **агент** у `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup>

**`backgroundtaskmanagementd`** визначає, що щось установлено в папці постійного зберігання, **отримуючи події FSEvents** і створюючи для них **обробники** .<sup>[[1]](#references)</sup>

Крім того, є файл plist зі списком **відомих програм** , які часто забезпечують постійну присутність; Apple підтримує його, і він розташований тут: `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>Розвідка

Можна **перелічити всі** налаштовані фонові елементи за допомогою інструмента командного рядка Apple:<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

Крім того, ці відомості можна переглянути за допомогою [**DumpBTM**](https://github.com/objective-see/DumpBTM).<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

Ці відомості зберігаються в **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** , а для Terminal потрібен повний доступ до диска (FDA).<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>Втручання в BTM

Коли виявляється новий механізм закріплення, генерується подія типу **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`**. Отже, будь-який спосіб **запобігти** надсиланню цієї **події** або **сповіщенню користувача агентом** допоможе зловмиснику _**обійти**_ BTM.<sup>[[1]](#references)</sup>

- **Скидання бази даних**: виконання наведеної нижче команди скидає базу даних (після чого вона має бути створена заново). Однак після цього **нові сповіщення про механізми закріплення не з’являтимуться, доки систему не буде перезавантажено**.<sup>[[1]](#references)</sup>
  - Потрібні права **root** .

```bash
# Reset the database
sfltool resettbtm
```

- **Зупинка агента**: агенту можна надіслати сигнал зупинки, щоб він **не сповіщав користувача** про нові виявлення.<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **Помилка**: якщо **процес, який створив механізм закріплення, одразу після цього завершується**, демон намагається **отримати інформацію** про нього, **але зазнає невдачі**, і **не може надіслати подію** , яка повідомляє про появу нового елемента, що забезпечує постійну присутність.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [OBTS v6.0: «Розвінчання та обхід системи керування фоновими завданнями macOS» — Patrick Wardle і Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [Новий інструмент для розробників: «DumpBTM» — Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Керування об’єктами входу та фоновими завданнями на Mac — розгортання платформ Apple](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
