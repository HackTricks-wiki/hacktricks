# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>Безпека macOS і підвищення привілеїв

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>Основи macOS

Якщо ви не знайомі з macOS, почніть з основ і наведених нижче довідників з реагування на інциденти, аналізу шкідливого ПЗ та команд.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- Спеціальні **файли й дозволи** macOS:


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- Поширені **користувачі** macOS


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- **Архітектура** **ядра**


{{#ref}}
mac-os-architecture/
{{#endref}}

- Поширені **мережеві служби та протоколи** macOS


{{#ref}}
macos-protocols.md
{{#endref}}

- **Відкритий код macOS:** [Apple Open Source](https://opensource.apple.com/) містить посилання на опубліковані компоненти операційної системи в каталозі [випусків](https://opensource.apple.com/releases/). Для перегляду вихідного коду користуйтеся посиланнями GitHub у каталозі, а не застарілими URL-адресами `/source/...`.<sup>[[6]](#references)</sup>
  - Виберіть тег випуску macOS у [distribution-macOS](https://github.com/apple-oss-distributions/distribution-macOS) і перейдіть за закріпленим підмодулем компонента, щоб переглянути опублікований вихідний код цього випуску, а не припускайте, що гілка `main` компонента відповідає йому.<sup>[[7]](#references)</sup>
  - Для окремих компонентів, як-от [dyld](https://github.com/apple-oss-distributions/dyld), виберіть версію в розділі **Теги** та завантажте знімок у форматі **tar.gz** або **zip** (наприклад, архів вихідного коду [dyld-852.2](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)).<sup>[[8]](#references)[[9]](#references)</sup> Див. також [архітектуру ядра XNU](mac-os-architecture/).

### <span class="translation-source-anchor" id="macos-mdm"></span>MDM у macOS

У корпоративному середовищі системами macOS часто керують за допомогою керування мобільними пристроями (MDM). Тому з погляду зловмисника корисно розуміти, як працює MDM:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS — перевірка, налагодження та фаззинг


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>Засоби захисту macOS


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>Поверхня атаки

### <span class="translation-source-anchor" id="file-permissions"></span>Дозволи на файли

Якщо **процес, запущений від імені root, записує** файл, яким може керувати користувач, той може скористатися цим, щоб **підвищити привілеї**.\
Таке може статися в таких ситуаціях:

- Файл уже було створено користувачем (він належить користувачеві)
- Користувач може записувати у файл завдяки належності до групи
- Файл розташований у каталозі, що належить користувачеві (користувач міг створити файл)
- Файл розташований у каталозі, що належить root, але користувач має право запису до нього завдяки належності до групи (користувач міг створити файл)

Можливість **створити файл** , який **використовуватиме root**, дає змогу користувачеві **скористатися його вмістом** або навіть створити **символьні/жорсткі посилання** на нього, щоб перенаправити його в інше місце.

Для таких вразливостей не забудьте **перевірити вразливі інсталятори `.pkg`**:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>Обробники розширень файлів і URL-схем

Неочікувані програми, зареєстровані для розширень файлів або схем URL, можуть створювати корисні поверхні для атак або можливості перехоплення обробників.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>Підвищення привілеїв у macOS через TCC / SIP

У macOS **програми й бінарні файли можуть мати дозволи** на доступ до папок або налаштувань, що дає їм вищі привілеї, ніж іншим.

Тому зловмиснику, який прагне успішно скомпрометувати комп’ютер Mac, потрібно буде **підвищити свої привілеї TCC** (або навіть **обійти SIP**, залежно від його потреб).

Такі привілеї зазвичай надаються через **ентайтлменти** підпису коду або через схвалений користувачем доступ, зафіксований у **базах даних TCC**. Деякі привілеї також можуть успадковуватися від батьківського процесу — залежно від ланцюжка захисту та виконання.<sup>[[5]](#references)</sup>

Перейдіть за цими посиланнями, щоб дізнатися, як [**підвищити привілеї TCC**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**обійти TCC**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html), і дізнатися, як раніше [**обходили SIP**](macos-security-protections/macos-sip.md#sip-bypasses).

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>Традиційне підвищення привілеїв у macOS

З погляду червоної команди, підвищення привілеїв до root — ще одна важлива ціль. На наступній сторінці розглянуто поширені підходи:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>Відповідність macOS вимогам

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Реагування на інциденти в OS X: сценарії та аналіз](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Мистецтво шкідливого ПЗ для Mac, том 1 — аналіз](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet — команди macOS/Linux/Windows та інструменти безпеки](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne — ресурс із безпеки macOS](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 — локальна безпека macOS: вихід із пісочниці та обхід TCC (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)
- [6] [Apple Open Source — випуски](https://opensource.apple.com/releases/)
- [7] [Apple Open Source — дистрибутив macOS](https://github.com/apple-oss-distributions/distribution-macOS)
- [8] [Apple Open Source — dyld](https://github.com/apple-oss-distributions/dyld)
- [9] [Документація GitHub — завантаження архівів із вихідним кодом](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)

{{#include ../../banners/hacktricks-training.md}}
