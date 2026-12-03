# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>Вихід із режиму кіоску

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>Перевірка фізичного пристрою

| Компонент    | Дія                                                             |
| ------------ | ------------------------------------------------------------------ |
| Кнопка живлення | Вимкнення та повторне ввімкнення пристрою може відкрити початковий екран |
| Кабель живлення | Перевірте, чи перезавантажується пристрій після короткочасного відключення живлення |
| USB-порти    | Підключіть фізичну клавіатуру, щоб скористатися додатковими комбінаціями клавіш |
| Ethernet     | Сканування мережі або перехоплення трафіку може створити можливості для подальшої експлуатації |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>Перевірка можливих дій у графічному застосунку

**Поширені діалогові вікна** — це вікна для **збереження файлу**, **відкриття файлу**, вибору шрифту, кольору тощо. Більшість із них **надають повноцінні можливості Провідника**. Це означає, що через ці діалогові вікна ви зможете скористатися функціями Провідника:

- Закрити/Закрити як
- Відкрити/Відкрити за допомогою
- Друк
- Експорт/Імпорт
- Пошук
- Сканування

Перевірте, чи можете ви:

- Змінювати або створювати файли
- Створювати символічні посилання
- Отримувати доступ до областей з обмеженим доступом
- Запускати інші застосунки

### <span class="translation-source-anchor" id="command-execution"></span>Виконання команд

Можливо, **за допомогою опції `Open with`** ви зможете відкрити або запустити якусь оболонку.

#### Windows

Наприклад, _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ Інші бінарні файли, які можна використовувати для виконання команд (і неочікуваних дій), наведено тут: [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ Докладніше тут: [https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>Обхід обмежень шляхів

- **Змінні середовища**: Існує багато змінних середовища, що вказують на певні шляхи
- **Інші протоколи**: _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **Символічні посилання**
- **Комбінації клавіш**: CTRL+N (відкрити новий сеанс), CTRL+R (виконати команди), CTRL+SHIFT+ESC (Диспетчер завдань), Windows+E (відкрити Провідник), CTRL-B, CTRL-I (Вибране), CTRL-H (Історія), CTRL-L, CTRL-O (діалогове вікно відкриття файлу), CTRL-P (діалогове вікно друку), CTRL-S (Зберегти як)
  - Приховане меню адміністрування: CTRL-ALT-F8, CTRL-ESC-F9
- **URI оболонки**: _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **UNC-шляхи**: Шляхи для підключення до спільних папок. Спробуйте підключитися до C$ локального комп’ютера ("\\\127.0.0.1\c$\Windows\System32")
  - **Інші UNC-шляхи:**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>Вихід за межі обмеженого робочого столу (Citrix/RDS/VDI)

- **Перехід через діалогові вікна**: Використовуйте діалогові вікна *Відкрити/Зберегти/Друк у файл* як спрощений Провідник. Спробуйте `*.*` / `*.exe` у полі імені файлу, клацайте папки правою кнопкою миші, щоб вибрати **Відкрити в новому вікні**, і використовуйте **Властивості → Відкрити розташування файлу** для розширення можливостей навігації.<sup>[[1]](#references)</sup>
- **Створення шляхів запуску через діалогові вікна**: Створіть новий файл і перейменуйте його на `.CMD` або `.BAT`, або створіть ярлик, що вказує на `%WINDIR%\System32` (або на конкретний бінарний файл, наприклад `%WINDIR%\System32\cmd.exe`).
- **Способи запуску оболонки**: Якщо ви можете перейти до `cmd.exe`, спробуйте **перетягнути** на нього будь-який файл, щоб запустити командний рядок. Якщо доступний Диспетчер завдань (`CTRL+SHIFT+ESC`), скористайтеся пунктом **Запустити нове завдання**.
- **Обхід через Планувальник завдань**: Якщо інтерактивні оболонки заблоковано, але створення запланованих завдань дозволено, створіть завдання для запуску `cmd.exe` (через графічний інтерфейс `taskschd.msc` або `schtasks.exe`).
- **Слабкі списки дозволеного**: Якщо запуск дозволено за **іменем файлу/розширенням**, перейменуйте свій payload на дозволене ім’я. Якщо дозвіл визначається **каталогом**, скопіюйте payload до дозволеної папки програм і запустіть його звідти.
- **Пошук доступних для запису шляхів для розміщення файлів**: Почніть із `%TEMP%` і знайдіть доступні для запису папки за допомогою Sysinternals AccessChk.

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **Наступний крок**: Якщо ви отримали доступ до командної оболонки, перейдіть до контрольного списку підвищення привілеїв у Windows:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>Завантажте потрібні виконувані файли

Консоль: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
Провідник: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
Редактор реєстру: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>Доступ до файлової системи через браузер

| PATH                | PATH              | PATH               | PATH                |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | File:/C:/windows\\ | File:/C:\windows    |
| File:/C:\windows\\  | File:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| File://C:/windows\\ | File://C:\windows | File://C:\windows/ | File://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>Комбінації клавіш

- Залипання клавіш – Натисніть SHIFT 5 разів
- Керування вказівником із клавіатури – SHIFT+ALT+NUMLOCK
- Висока контрастність – SHIFT+ALT+PRINTSCN
- Озвучування перемикання клавіш – SHIFT+ALT+PRINTSCN
- Клавіші фільтрації – Утримуйте праву клавішу SHIFT протягом 12 секунд
- WINDOWS+F1 – Пошук Windows
- WINDOWS+D – Показати робочий стіл
- WINDOWS+E – Запустити Провідник Windows
- WINDOWS+R – Виконати
- WINDOWS+U – Центр спеціальних можливостей
- WINDOWS+F – Пошук
- SHIFT+F10 – Контекстне меню
- CTRL+SHIFT+ESC – Диспетчер завдань
- CTRL+ALT+DEL – Екран параметрів безпеки в новіших версіях Windows
- F1 – Довідка F3 – Пошук
- F6 – Адресний рядок
- F11 – Перемкнути повноекранний режим в Internet Explorer
- CTRL+H – Журнал Internet Explorer
- CTRL+T – Internet Explorer – Нова вкладка
- CTRL+N – Internet Explorer – Нова сторінка
- CTRL+O – Відкрити файл
- CTRL+S – Зберегти CTRL+N – Нове підключення RDP / Citrix

### <span class="translation-source-anchor" id="swipes"></span>Жести проведення пальцем

- Проведіть пальцем зліва направо, щоб побачити всі відкриті вікна, згорнути кіоск-програму й отримати безпосередній доступ до всієї ОС;
- Проведіть пальцем справа наліво, щоб відкрити Центр дій, згорнути кіоск-програму й отримати безпосередній доступ до всієї ОС;
- Проведіть пальцем від верхнього краю екрана, щоб відобразити рядок заголовка програми, відкритої в повноекранному режимі;
- Проведіть пальцем знизу вгору, щоб показати панель завдань у повноекранній програмі.

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Прийоми для Internet Explorer

#### <span class="translation-source-anchor" id="image-toolbar"></span>«Панель інструментів зображення»

Це панель інструментів, яка з’являється у верхньому лівому куті зображення, якщо клацнути його. Вона дає змогу зберегти й надрукувати зображення, надіслати його електронною поштою та відкрити «Мої малюнки» в Провіднику. Кіоск має використовувати Internet Explorer.

#### <span class="translation-source-anchor" id="shell-protocol"></span>Протокол Shell

Введіть ці URL-адреси, щоб відкрити подання Провідника:

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> Панель керування
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> Мій комп’ютер
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> Моє мережеве оточення
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>Відображення розширень файлів

Докладнішу інформацію наведено на цій сторінці: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>Прийоми для браузерів

Резервні версії iKat:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

Створіть стандартне діалогове вікно за допомогою JavaScript і отримайте доступ до файлового провідника: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
Джерело: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>Жести та кнопки

- Проведіть угору чотирма (або п’ятьма) пальцями / Двічі торкніться кнопки «Додому»: Щоб відкрити режим багатозадачності та перейти до іншої програми
- Проведіть чотирма або п’ятьма пальцями в один чи інший бік: Щоб перейти до наступної/попередньої програми
- Зведіть п’ять пальців на екрані / Торкніться кнопки «Додому» / Швидко проведіть одним пальцем від нижнього краю екрана вгору: Щоб перейти на головний екран
- Повільно проведіть одним пальцем на 1–2 дюйми вгору від нижнього краю екрана: З’явиться Dock
- Проведіть одним пальцем униз від верхнього краю дисплея: Щоб переглянути сповіщення
- Проведіть одним пальцем униз від верхнього правого кута екрана: Щоб відкрити Центр керування iPad Pro
- Проведіть одним пальцем на 1–2 дюйми від лівого краю екрана: Щоб відкрити подання «Сьогодні»
- Швидко проведіть одним пальцем від центру екрана праворуч або ліворуч: Щоб перейти до наступної/попередньої програми
- Натисніть і утримуйте кнопку увімкнення/**вимкнення**/сну у верхньому правому куті **iPad +** Пересуньте повзунок «**вимкнути**» до крайнього правого положення: Щоб вимкнути пристрій
- Натисніть кнопку увімкнення/**вимкнення**/сну у верхньому правому куті **iPad і кнопку «Додому» на кілька секунд**: Щоб примусово вимкнути пристрій
- Швидко натисніть кнопку увімкнення/**вимкнення**/сну у верхньому правому куті **iPad і кнопку «Додому»**: Щоб зробити знімок екрана, який з’явиться в нижньому лівому куті дисплея. Натискайте обидві кнопки одночасно й дуже коротко: якщо утримувати їх кілька секунд, пристрій буде примусово вимкнено.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>Комбінації клавіш

Вам знадобиться клавіатура для iPad або адаптер для USB-клавіатури. Тут наведено лише комбінації клавіш, які можуть допомогти вийти з програми.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| Клавіша | Назва        |
| --- | ------------ |
| ⌘   | Command      |
| ⌥   | Option (Alt) |
| ⇧   | Shift        |
| ↩   | Return       |
| ⇥   | Tab          |
| ^   | Control      |
| ←   | Стрілка вліво |
| →   | Стрілка вправо |
| ↑   | Стрілка вгору |
| ↓   | Стрілка вниз |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>Системні комбінації клавіш

Ці комбінації керують налаштуваннями зображення та звуку залежно від способу використання iPad.

| Комбінація | Дія                                                                            |
| -------- | ------------------------------------------------------------------------------ |
| F1       | Зменшити яскравість екрана                                                      |
| F2       | Збільшити яскравість екрана                                                      |
| F7       | Перейти до попередньої пісні                                                    |
| F8       | Відтворити/призупинити                                                          |
| F9       | Пропустити пісню                                                                |
| F10      | Вимкнути звук                                                                   |
| F11      | Зменшити гучність                                                               |
| F12      | Збільшити гучність                                                              |
| ⌘ Space  | Показати список доступних мов; щоб вибрати мову, ще раз натисніть пробіл.       |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>Навігація на iPad

| Комбінація                                         | Дія                                                     |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | Перейти на головний екран                               |
| ⌘⇧H (Command-Shift-H)                              | Перейти на головний екран                               |
| ⌘ (Space)                                          | Відкрити Spotlight                                      |
| ⌘⇥ (Command-Tab)                                   | Показати список десяти останніх використаних програм    |
| ⌘\~                                                | Перейти до попередньої програми                         |
| ⌘⇧3 (Command-Shift-3)                              | Зробити знімок екрана (з’явиться внизу ліворуч, звідки його можна зберегти або виконати з ним іншу дію) |
| ⌘⇧4                                                | Зробити знімок екрана й відкрити його в редакторі       |
| Натисніть і утримуйте ⌘                            | Показати список комбінацій клавіш, доступних у програмі |
| ⌘⌥D (Command-Option/Alt-D)                         | Відкрити Dock                                           |
| ^⌥H (Control-Option-H)                             | Кнопка «Додому»                                         |
| ^⌥H H (Control-Option-H-H)                         | Показати панель багатозадачності                        |
| ^⌥I (Control-Option-i)                             | Вибір елементів                                         |
| Escape                                             | Кнопка «Назад»                                          |
| → (стрілка вправо)                                 | Наступний елемент                                       |
| ← (стрілка вліво)                                  | Попередній елемент                                      |
| ↑↓ (стрілка вгору, стрілка вниз)                    | Одночасно торкнутися вибраного елемента                 |
| ⌥ ↓ (Option-стрілка вниз)                          | Прокрутити вниз                                         |
| ⌥↑ (Option-стрілка вгору)                          | Прокрутити вгору                                        |
| ⌥← або ⌥→ (Option-стрілка вліво або Option-стрілка вправо) | Прокрутити ліворуч або праворуч                 |
| ^⌥S (Control-Option-S)                             | Увімкнути або вимкнути озвучування VoiceOver            |
| ⌘⇧⇥ (Command-Shift-Tab)                            | Перейти до попередньої програми                         |
| ⌘⇥ (Command-Tab)                                   | Повернутися до початкової програми                      |
| ←+→, потім Option + ← або Option+→                  | Переміщатися по Dock                                    |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Комбінації клавіш Safari

| Комбінація              | Дія                                              |
| ----------------------- | ------------------------------------------------ |
| ⌘L (Command-L)          | Відкрити адресний рядок                          |
| ⌘T                      | Відкрити нову вкладку                            |
| ⌘W                      | Закрити поточну вкладку                          |
| ⌘R                      | Оновити поточну вкладку                          |
| ⌘.                      | Зупинити завантаження поточної вкладки           |
| ^⇥                      | Перейти до наступної вкладки                     |
| ^⇧⇥ (Control-Shift-Tab) | Перейти до попередньої вкладки                   |
| ⌘L                      | Вибрати поле введення тексту/URL для редагування |
| ⌘⇧T (Command-Shift-T)   | Відкрити останню закриту вкладку (можна повторювати) |
| ⌘\[                     | Повернутися на одну сторінку назад в історії перегляду |
| ⌘]                      | Перейти на одну сторінку вперед в історії перегляду |
| ⌘⇧R                     | Увімкнути режим читання                          |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>Комбінації клавіш Mail

| Комбінація                | Дія                          |
| -------------------------- | ---------------------------- |
| ⌘L                         | Відкрити адресний рядок      |
| ⌘T                         | Відкрити нову вкладку        |
| ⌘W                         | Закрити поточну вкладку      |
| ⌘R                         | Оновити поточну вкладку      |
| ⌘.                         | Зупинити завантаження поточної вкладки |
| ⌘⌥F (Command-Option/Alt-F) | Пошук у поштовій скриньці    |

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Вихід за межі Citrix та інших обмежених середовищ робочого столу](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [Дайте мені браузер — і я дам вам командну оболонку](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [6 жестів лише для iPad, які варто знати](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [Посібник із комбінацій клавіш iPad](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [Найкращі комбінації клавіш для iPad](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [Комбінації клавіш iPad](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com — Відображення розширень файлів у Провіднику Windows](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
