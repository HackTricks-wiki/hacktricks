# <span class="translation-source-anchor" id="macos-apple-scripts"></span>Скрипти Apple для macOS

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>Скрипти Apple

AppleScript — це мова автоматизації, яка може надсилати події Apple програмам, що підтримують сценарії. За наявності відповідних дозволів шкідливе ПЗ може впроваджувати JavaScript у вкладку браузера, що підтримує сценарії, або використовувати System Events/Accessibility, щоб натискати кнопки в діалоговому вікні дозволу. Події Apple та Accessibility — це окремі служби TCC, для яких зазвичай потрібне відповідне схвалення користувача.<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

У репозиторії `abbeycode/AppleScripts` містяться приклади автоматизації.<sup>[[7]](#references)</sup>\
Більше інформації про шкідливе ПЗ, що використовує AppleScript, — [**тут**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>Особливості автоматизації / TCC

Схвалення подій Apple є **спрямованими**: запит стосується пари **вихідний процес -> цільовий процес** . Щойно користувач натисне **Дозволити**, наступні запити від того самого джерела до тієї самої цілі будуть дозволені, доки запис не буде скинуто. Під час тестування достатньо один раз надати дозвіл для `Terminal -> Finder` або `Terminal -> System Events`, щоб скористатися ним пізніше без повторного спливного вікна.<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

Це особливо важливо, коли **ціллю** є **Finder**, оскільки Finder завжди має **Повний доступ до диска** , навіть якщо його немає в інтерфейсі FDA. Отже, будь-який хост, який уже має дозвіл на автоматизацію Finder, можна використовувати як проксі AppleScript/JXA для доступу до файлів, захищених TCC.<sup>[[1]](#references)</sup> Універсальні дані для Finder і System Events уже задокументовано на [головній сторінці TCC](../README.md) та на [сторінці подій Apple](../macos-apple-events.md).

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>Сучасні методи атак

`/usr/bin/osascript` — лише найпомітніша точка входу. AppleScript і JXA також можуть виконуватися з **двійкових файлів Mach-O** за допомогою **`NSAppleScript`** / **`OSAScript`**, що корисно як для ухилення від виявлення, так і для роботи всередині хоста, який уже має потрібні дозволи TCC.<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

Якщо ви створюєте власний допоміжний процес, який надсилає події Apple безпосередньо, надання йому **справжньої ідентичності програми** значно підвищує надійність тестування та роботи. На практиці це означає вбудувати `Info.plist` із `CFBundleIdentifier` і `NSAppleEventsUsageDescription`, підписати двійковий файл і надати право `com.apple.security.automation.apple-events`. Інакше запит подій Apple часто приписується **батьківському хосту** (наприклад, `Terminal`) або виконання `NSAppleScript` просто завершується помилкою з незрозумілими кодами `-1750` / `errOSASystemError`.<sup>[[2]](#references)</sup>

Скрипти Apple можна зберігати у скомпільованому вигляді та зазвичай декомпілювати за допомогою `osadecompile`.

Однак ці скрипти також можна **експортувати як «Лише для читання»** (за допомогою параметра «Експортувати...»):

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

У такому разі `osadecompile` відмовляється відновлювати звичайний вихідний код, але байткод і термінологію подій Apple усе ще можна аналізувати.

У дослідженні SentinelOne про скрипти, доступні лише для виконання, описано, як відновити структуру попри це обмеження. Інструменти `applescript-disassembler` і `aevt_decompile` допомагають аналізувати скомпільований скрипт і дані подій Apple.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Як обійти засоби захисту конфіденційності користувачів macOS TCC випадково та навмисно](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [Як змусити AppleScript працювати в інструментах CLI для macOS: недокументовані аспекти](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [Як зловмисники використовують AppleScript для атак на macOS](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | Пригоди з реверс-інжинірингом шкідливих AppleScript-сценаріїв, доступних лише для запуску](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [abbeycode/приклади AppleScript](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
