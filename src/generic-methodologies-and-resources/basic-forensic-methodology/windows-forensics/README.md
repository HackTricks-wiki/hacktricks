# <span class="translation-source-anchor" id="windows-artifacts"></span>Артефакти Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Вибір за типом доказів

Для файлів EVTX та інтерпретації ID подій скористайтеся розділом [аналіз журналів подій Windows](windows-event-logs.md#log-locations-and-viewers). Для інших артефактів Windows виберіть нижче відповідну категорію.

| Доказ або завдання | Почніть звідси |
| --- | --- |
| Сповіщення, хронологія, Recall або стан Блокнота | [Артефакти активності програм](#generic-windows-artifacts) |
| Видалені файли, тіньові копії або відновлення Office | [Резервні копії файлів](#file-backups) |
| Нещодавні документи та списки переходів | [Елементи оболонки](#shell-items) |
| Історія знімних пристроїв | [Артефакти USB та SetupAPI](#use-of-windows-usbs) |
| Сховища пошти та вкладення | [Артефакти електронної пошти](#emails) |
| Бази даних ескізів | [Ескізи зображень](#image-thumbnails) |
| Аналіз вуликів реєстру | [Розташування вуликів, інструменти та часові мітки](#windows-registry-information) |
| Інвентаризація виконаних програм і програм | [Виконані програми](#programs-executed) |

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>Загальні артефакти Windows

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Сповіщення Windows 10

База даних сповіщень для кожного користувача розташована в `%LOCALAPPDATA%\Microsoft\Windows\Notifications` (наприклад, `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`). У ранніх випусках Windows 10 використовувався файл `appdb.dat`; в Anniversary Update (1607) з’явилася база `wpndatabase.db`. База даних SQLite містить таблицю `Notification` з даними сповіщень і часовими полями, хоча збереження та доступність даних залежать від випуску й політики очищення.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>Часова шкала

Часова шкала Windows — це функція журналу активності, яка може містити записи про підтримувані програми, документи та інші дії користувача; її охоплення залежить від програми та версії Windows.<sup>[[4]](#references)</sup>

База даних розташована за адресою `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`. Її можна відкрити за допомогою SQLite або проаналізувати за допомогою [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd), а результати переглянути в [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Знімки Windows Recall (ПК Copilot+)

На підтримуваних ПК Copilot+ із Windows 11 функцію Recall потрібно ввімкнути вручну. У поточних збірках знімки та їхній індекс шифруються ключами, пов’язаними з Windows Hello та анклавом VBS. Не вважайте офлайн-копію сховища звичайною базою даних SQLite; попередня версія 2024 року та випущений дизайн мають різні властивості доступу.<sup>[[60]](#references)</sup>

Для **активного сеансу Recall з увімкненою функцією** окремим способом доступу є процес візуалізації `AIXHost.exe`, що працює від імені того самого користувача. У доказі концепції TotalRecall Reloaded DLL впроваджується в цей процес і викликає його COM-інтерфейси Recall. Для видобування всієї історії користувачеві все одно потрібно пройти автентифікацію за допомогою Windows Hello; це не автономне розшифрування і не обхід Hello. Дослідник задокументував роботу інструмента у Windows 11 ARM64, тож перш ніж покладатися на нього, перевірте сумісність із цільовою збіркою.<sup>[[61]](#references)[[60]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

Параметр `--preauth` використовує `GetRecentCaptureThumbnail`, щоб запитати зменшену копію останнього знімка у високій роздільній здатності без Hello. Після авторизації параметр `--wait` може видобувати знімки екрана, текст OCR і метадані кожного знімка, зокрема контекст програми та вікна. Результати записуються в каталог `extraction_*` із позначкою часу. Це результати, залежні від збірки, отримані під час перевірки концепції, а не гарантія того, що Recall увімкнено або що було зафіксовано кожен екран.<sup>[[61]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Стан сеансу Блокнота у Windows 11 (незбережений текст)

У збірках Windows 11 з увімкненим відновленням вкладок і сеансів Блокнот із пакета зберігає стан користувача в `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\`. `TabState\{GUID}.bin` може містити текст із незбереженої вкладки або незбережені зміни у вкладці з файлом, навіть якщо цього тексту немає у збереженому файлі. `WindowState` визначає порядок відкритих вкладок і активну вкладку. Це робить файли стану корисним джерелом після отримання доступу до нотаток, скриптів і випадково вставлених секретів; це не те саме, що давніше [видобування дампа пам’яті Notepad](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text).<sup>[[62]](#references)</sup>

Скопіюйте **весь** каталоги `TabState` і `WindowState`, перш ніж відкривати, закривати або редагувати Notepad: ці дії можуть записати на диск або видалити незбережені фрагменти редагування.<sup>[[62]](#references)</sup> Потім розберіть копії офлайн за допомогою [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library), який створює CSV-файли для вкладок і стану вікон, а у немінімальній збірці — візуалізації фрагментів редагування.<sup>[[63]](#references)</sup> Перевірте і відновлений вміст вкладок, і фрагменти редагування: видалений текст може зберігатися в останніх, навіть якщо поточна вкладка виглядає безпечною.<sup>[[62]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

Перш ніж тлумачити відсутність даних, перевірте **версію та налаштування програми «Блокнот»** : зберігання стану сеансу можна вимкнути.<sup>[[62]](#references)</sup> На вкладках із форматуванням Markdown поточний вміст зберігається без попередніх незбережених фрагментів після кожного натискання клавіші, тому відтворення редагувань недоступне.<sup>[[65]](#references)</sup> Дослідження Notepad 11.2508.38.0 також виявило, що вкладки зі збереженими файлами більше не надають попередні поля `file_content`, хеш і час останнього запису; не припускайте, що кожна збірка зберігає повний вміст збереженого файла.<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS (альтернативні потоки даних)

Файли, завантажені з-за меж локальної зони довіри, можуть містити **альтернативний потік даних `Zone.Identifier`**, у якому зберігаються відомості про зону та можуть міститися дані про походження, наприклад URL-адреса. Наявність цього потоку та його поля залежать від програми, що створила файл, і системної політики.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**Резервні копії файлів**

### <span class="translation-source-anchor" id="recycle-bin"></span>Кошик

У Vista та новіших версіях **Кошик** міститься в папці **`$Recycle.bin`** у корені диска (наприклад, `C:\$Recycle.bin`).\
Коли файл видаляють у цю папку, створюються 2 спеціальні файли:

- `$I{id}`: відомості про файл, зокрема час видалення та початковий шлях
- `$R{id}`: вміст файлу

![Резервні копії файлів — Кошик: $R{id}: вміст файлу](<../../../images/image (1029).png>)

За наявності цих файлів можна скористатися [**Rifiuti2**](https://github.com/abelcheung/rifiuti2), щоб отримати початковий шлях і час видалення (використовуйте версію, відповідну цільовому випуску Windows).<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![Резервні копії файлів — Кошик: rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>Тіньові копії томів

Служба тіньового копіювання томів (VSS) може створювати тіньові копії томів на певний момент часу, поки файли використовуються; тіньова копія не є заміною криміналістичного образу.<sup>[[8]](#references)</sup>

Метадані копій зазвичай пов’язані з `\System Volume Information` у корені тому; ідентифікатори залежать від системи:

![Кошик — тіньові копії томів: ці резервні копії зазвичай розташовані в папці System Volume Information у корені файлової системи, а їхні імена складаються з UID, показаних у...](<../../../images/image (94).png>)

Після монтування образу за допомогою відповідного криміналістичного засобу для монтування [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) може перелічити доступні знімки VSS і переглядати або копіювати з них файли.<sup>[[9]](#references)</sup>

![Кошик — тіньові копії томів: після монтування криміналістичного образу за допомогою ArsenalImageMounter можна скористатися ShadowCopyView, щоб переглянути тіньову копію та навіть витягти файли...](<../../../images/image (576).png>)

Конфігурація засобу запису реєстру VSS містить `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore`, де можна вказати файли та ключі, які не слід включати до резервної копії:<sup>[[10]](#references)[[11]](#references)</sup>

![Кошик — тіньові копії томів: запис реєстру HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore містить файли та ключі, які не слід включати до резервного копіювання](<../../../images/image (254).png>)

Ключ `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` також містить конфігурацію служби VSS.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Автозбережені файли Office

Розташування файлів AutoRecover залежить від програми Office, її версії та конфігурації. Для Word Microsoft зазначає `%APPDATA%\Microsoft\Word` як стандартне розташування; перевірте налаштування програми, щоб дізнатися активний шлях.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>Елементи оболонки

Елемент оболонки містить інформацію про спосіб доступу до іншого файлу.

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>Останні документи (LNK)

Windows зазвичай створює ярлики останніх елементів, коли користувач відкриває елемент або іншим чином отримує до нього доступ:

- Win7–Win10: `%APPDATA%\Microsoft\Windows\Recent\`
- Офіс: `%APPDATA%\Microsoft\Office\Recent\`

Доступ до папки також може створювати посилання на цю папку та пов’язані батьківські папки.

Ці файли посилань можуть містити тип цільового об’єкта, часові мітки MAC цільового об’єкта, інформацію про том і шлях до цільового об’єкта. Ці метадані можуть допомогти ідентифікувати видалений цільовий об’єкт, але сам артефакт не є доказом того, що певний користувач відкривав цей об’єкт.<sup>[[13]](#references)[[14]](#references)</sup>

Власні часові мітки файлової системи LNK відрізняються від вбудованих часових міток цільового об’єкта. Не вважайте створення посилання першим використанням, а його зміну — останнім використанням, якщо це не підтверджують інші артефакти: формат зберігає часові мітки цільового об’єкта окремо від часових міток самого файла посилання.<sup>[[13]](#references)[[14]](#references)</sup>

Наявне посилання [**LinkParser**](http://4discovery.com/our-tools/) зберігається як історичний варіант, але під час перевірки документація була недоступна. Для документованого засобу командного рядка скористайтеся [**LECmd**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

Ці засоби зазвичай показують два набори часових міток:

- **Часові мітки цільового об’єкта:**
  1. Дата зміни файлу
  2. Дата доступу до файлу
  3. Дата створення файлу
- **Часові мітки файла посилання:**
  1. Дата зміни посилання
  2. Дата доступу до посилання
  3. LinkCreationDate.

Перший набір стосується цільового об’єкта, а другий — самого файла LNK. Інтерпретуйте обидва набори з огляду на документацію аналізатора та контекст файлової системи.<sup>[[14]](#references)[[15]](#references)</sup>

Ті самі відомості можна отримати за допомогою інструмента командного рядка Windows: [**LECmd.exe**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

У цьому випадку відомості буде збережено у файлі CSV.

### <span class="translation-source-anchor" id="jumplists"></span>Списки переходів

Списки переходів — це списки нещодавно використаних або пов’язаних із певними завданнями елементів для окремих програм; вони можуть бути автоматичними або користувацькими.<sup>[[13]](#references)</sup>

Автоматичні списки переходів зберігаються в `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` і мають назви на зразок `{id}.automaticDestinations-ms`, де ідентифікатор указує на програму.

Користувацькі списки переходів зберігаються в `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\`; програма визначає, які записи завдань або елементів створювати.

Час створення та зміни файла у файловій системі описує файл списку переходів, а не автоматично перше й останнє звернення до кожного переліченого цільового об’єкта. Зіставляйте проаналізовані записи з часовими мітками файла та іншими артефактами.<sup>[[13]](#references)</sup>

Переглянути списки переходів можна за допомогою [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)</sup>

![Останні документи (LNK) — списки переходів: переглянути списки переходів можна за допомогою JumplistExplorer](<../../../images/image (168).png>)

(_Зверніть увагу, що часові позначки, які надає JumplistExplorer, стосуються самого файлу списку переходів_)

### Shellbags

[**Перейдіть за цим посиланням, щоб дізнатися, що таке shellbags.**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Використання USB-пристроїв у Windows

Використання USB-пристрою іноді можна підтвердити артефактами, створеними під час доступу до файлів зі знімного носія, зокрема:

- Папка «Останні» у Windows
- Папка «Останні» у Microsoft Office
- Списки переходів

Такі інструменти, як [**USBDetective**](https://usbdetective.com), зіставляють ці артефакти із записами про USB-пристрої, але наявність артефактів залежить від версії Windows і програми.<sup>[[18]](#references)</sup>

Під час тестування сценаріїв MTP у Windows XP і Windows 7, описаних у документації, деякі LNK-файли вказували на папку `WPDNSE`, а не на вихідний шлях.<sup>[[16]](#references)</sup>

![Shellbags — використання USB-пристроїв у Windows: зверніть увагу, що деякі LNK-файли замість вихідного шляху вказують на папку WPDNSE](<../../../images/image (218).png>)

У цьому дослідженні було виявлено копії в папці `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}`; за результатами тестів тимчасовий вміст зникав після перезавантаження, а GUID можна було зіставити з даними shellbag. Розглядайте це як поведінку, що залежить від ОС, пристрою та програми, а не як універсальне правило.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>Відомості реєстру

[Перегляньте цю сторінку, щоб дізнатися,](interesting-windows-registry-keys.md#usb-information) які ключі реєстру містять важливі відомості про підключені USB-пристрої.

### setupapi

У Vista та новіших версіях перевірте файл `C:\Windows\inf\setupapi.dev.log` на наявність записів про встановлення пристроїв. У заголовках розділів є часові позначки `Section start`; вони фіксують перебіг налаштування, тому їх слід зіставляти з іншими свідченнями підключення, а не вважати точним часом фізичного підключення пристрою.<sup>[[17]](#references)</sup>

![Відомості реєстру — setupapi: перевірте файл C: Windows inf setupapi.dev.log, щоб дізнатися часові позначки підключення USB (знайдіть Section start)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

За допомогою [**USBDetective**](https://usbdetective.com) можна отримати відомості про USB-пристрої, підключені до образу.<sup>[[18]](#references)</sup>

![setupapi — USB Detective: за допомогою USBDetective можна отримати відомості про USB-пристрої, підключені до образу](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>Очищення Plug and Play

Заплановане завдання під назвою `Plug and Play Cleanup` видаляє застарілі версії драйверів. Визначення завдання Windows 10, описане Адамом Гаррісоном, також охоплює драйвери, неактивні протягом 30 днів, тому дані про драйвери знімних пристроїв можуть бути видалені; перш ніж узагальнювати цю поведінку, перевірте визначення локального завдання та збірку Windows.<sup>[[1]](#references)</sup>

Завдання розташоване за таким шляхом: `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![XML-визначення запланованого завдання очищення Windows Plug and Play](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**Основні компоненти та параметри завдання:**

- **pnpclean.dll**: ця DLL відповідає за безпосередній процес очищення.
- **UseUnifiedSchedulingEngine**: встановлено значення `TRUE`, що вказує на використання універсального механізму планування завдань.
- **Налаштування обслуговування**:
  - **Період ('P1M')**: вказує планувальнику завдань запускати завдання очищення щомісяця під час регулярного автоматичного обслуговування.
  - **Кінцевий термін ('P2M')**: вказує планувальнику завдань, що якщо завдання не виконується два місяці поспіль, його потрібно виконати під час аварійного автоматичного обслуговування.

Ця конфігурація планує регулярне обслуговування та повторні спроби після кількох невдалих запусків поспіль; точна XML-конфігурація та поведінка залежать від версії.<sup>[[1]](#references)</sup>

**Докладніше дивіться:** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>Електронні адреси

Електронні листи містять **2 цікаві частини: заголовки та вміст** . У **заголовках** можна знайти такі відомості:

- **Хто** надіслав листи (адреса електронної пошти, IP-адреса, поштові сервери, які переспрямували лист)
- **Коли** було надіслано лист

Крім того, заголовки `References` і `In-Reply-To` можуть містити ідентифікатори повідомлень, які використовуються для пов’язування відповідей із розмовою.<sup>[[59]](#references)</sup>

![Очищення Plug and Play — електронні листи: коли було надіслано лист](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Поштова програма Windows

Ця програма зберігає вміст електронної пошти в допоміжних текстових файлах або HTML-файлах за такими шляхами, як `\Users\<username>\AppData\Local\Comms\Unistore\data\3\`; точна структура пронумерованих папок і файлів може відрізнятися залежно від артефакту.<sup>[[58]](#references)</sup>

**Метадані** електронних листів і **контакти** можна знайти в **базі даних ESE** `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`.<sup>[[58]](#references)</sup>

`store.vol` використовує формат Extensible Storage Engine (ESE). Працюйте з копією та використовуйте парсер ESE, наприклад [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html); якщо для роботи інструмента потрібен суфікс `.edb`, перейменуйте лише копію, і перевірте схему таблиці, перш ніж покладатися на таблицю `Message`.<sup>[[19]](#references)[[58]](#references)</sup>

### Microsoft Outlook

Під час перевірки властивостей Outlook MAPI до стандартних властивостей належать:

- `PidTagClientSubmitTime`: час за UTC, коли клієнт надіслав повідомлення.
- `PidTagConversationIndex`: відносне положення повідомлення в ланцюжку розмови.
- `PidTagEntryId`: ідентифікатор об’єкта повідомлення.
- `PidTagMessageFlags`: прапорці стану, як-от надіслано, прочитано, не прочитано або наявність вкладень.
- `PidTagLastVerbExecuted`: остання зафіксована дія з повідомленням, як-от відкриття, відповідь або пересилання.<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Розташування файлів даних Outlook залежить від версії та типу облікового запису. Microsoft документує такі поширені розташування файлів PST/OST:

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (Windows XP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

Шлях реєстру `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` може вказувати на профіль Outlook і пов’язану конфігурацію файлів даних.

Файли PST можуть містити повідомлення, контакти, дані календаря та інші елементи Outlook. Ви можете перевірити копію за допомогою [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html).<sup>[[25]](#references)[[50]](#references)</sup>

![Поштова програма Windows — Microsoft Outlook: файл PST можна відкрити за допомогою інструмента Kernel PST Viewer](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Файли OST Microsoft Outlook

**Файл OST** — це локальний кеш для облікових записів Exchange або Microsoft 365; режим кешованого обміну Exchange не застосовується до облікових записів POP чи IMAP. Період автономної роботи можна налаштувати; зазвичай його значення за замовчуванням становить 12 місяців, тоді як обмеження розміру PST/OST є окремими параметрами, які також можна налаштувати. Щоб переглянути файл OST, можна скористатися [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html).<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>Отримання вкладень

Втрачені вкладення можна спробувати відновити з таких місць:

- Для застарілих конфігурацій Outlook/IE: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- Для новіших конфігурацій Outlook/IE11: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`.<sup>[[48]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Файли MBOX Thunderbird

**Thunderbird** зберігає дані профілю в `%APPDATA%\Thunderbird\Profiles`; поштові папки зазвичай зберігаються у файлах mbox без розширення в каталогах `Mail` або `ImapMail`, окремих для кожного облікового запису.<sup>[[29]](#references)[[30]](#references)</sup>

## <span class="translation-source-anchor" id="image-thumbnails"></span>Ескізи зображень

- **Windows XP**: ескізи зазвичай зберігалися у файлах `thumbs.db` для кожної папки.
- **Мережеві папки**: файл `thumbs.db` може й досі створюватися для папки UNC, якщо ввімкнено відповідний режим роботи з ескізами; не слід припускати, що він створюється в кожній версії Windows або за будь-якої політики.
- **Windows Vista і новіші версії**: системний кеш ескізів централізовано зберігається в `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer` у файлах на кшталт **thumbcache_xxx.db**. [**Thumbsviewer**](https://thumbsviewer.github.io) може обробляти застарілі файли `Thumbs.db`, а [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) може обробляти сучасні бази даних кешу ескізів.<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

## <span class="translation-source-anchor" id="windows-registry-information"></span>Відомості про реєстр Windows

Реєстр Windows, у якому зберігаються дані конфігурації системи й користувачів, міститься у файлах кущів у таких розташуваннях:

- `%WINDIR%\System32\Config` — для системних кущів, що відповідають різним підрозділам `HKEY_LOCAL_MACHINE`.
- `%USERPROFILE%\NTUSER.DAT` — для куща `HKEY_CURRENT_USER` користувача.
- У деяких старіших інсталяціях Windows містяться копії в `%WINDIR%\System32\Config\RegBack\`; у Windows 10 версії 1803 і новіших ця папка не заповнюється автоматично, якщо не ввімкнено періодичне резервне копіювання.<sup>[[34]](#references)[[35]](#references)</sup>
- Дані оболонки та реєстрації класів для кожного користувача також зазвичай зберігаються в `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat` у сучасних версіях Windows.<sup>[[34]](#references)[[49]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>Інструменти

Для аналізу кущів реєстру корисні деякі інструменти; перш ніж покладатися на результати, перевірте, які формати кущів і версії підтримує кожен інструмент:

- **Редактор реєстру**: входить до складу Windows. Це графічний інтерфейс для перегляду реєстру Windows у поточному сеансі.
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): дає змогу завантажити файл реєстру й переглядати його за допомогою графічного інтерфейсу. Також він містить закладки, які позначають ключі з цікавою інформацією.
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): також має графічний інтерфейс для перегляду завантаженого реєстру й містить плагіни, що виділяють цікаву інформацію в ньому.
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): ще одна програма з графічним інтерфейсом, здатна отримувати інформацію із завантаженого куща реєстру.<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>Відновлення видалених елементів

Видалені комірки куща можуть зберігатися, доки їхній простір не буде використано повторно, але можливість відновлення залежить від стану куща й аналізатора; вважайте відновлені видалені ключі доказами, що потребують перевірки, а не гарантовано достовірними записами.

### <span class="translation-source-anchor" id="last-write-time"></span>Час останнього запису

Ключі реєстру мають позначку часу останнього запису; Windows надає її для ключа або будь-якого з його записів значень, тож значення не обов’язково має власну незалежну позначку часу зміни.<sup>[[52]](#references)</sup>

### SAM

Кущ **SAM** містить дані про локальні облікові записи користувачів і груп, зокрема хеші паролів, захищені матеріалом ключа завантаження системи.<sup>[[38]](#references)[[39]](#references)</sup>

У `SAM\Domains\Account\Users` можна отримати ідентифікатори облікових записів, а також деякі поля входу й політик. Для автономного отримання хешів також потрібен кущ `SYSTEM`, щоб відновити відповідний матеріал ключа завантаження.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Цікаві записи в реєстрі Windows


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>Запущені програми

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Основні процеси Windows

Для додаткового ознайомлення залишено [публікацію про поширені процеси Windows](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d); твердження про поведінку процесів слід перевіряти за актуальною документацією Windows і локальними даними.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Нещодавно використані програми Windows

У версіях Windows 10, де цей артефакт доступний, `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps` містить підрозділи для кожної програми з такими полями, як час останнього використання та кількість запусків; у пізніших випусках артефакт видалили, тому перевірте цільову збірку.<sup>[[47]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM (модератор фонової активності)

У системах, де доступний модератор фонової активності, перевірте `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` або новіший шлях `...\bam\State\UserSettings\{SID}`. Значення індексуються за SID користувача й можуть містити відстежувані шляхи до виконуваних файлів і дані про виконання у форматі, подібному до FILETIME; артефакт залежить від версії, тому його слід підтвердити іншими доказами.<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Prefetch у Windows

Prefetch кешує ресурси й метадані запуску, щоб програми запускалися швидше.

Файли Prefetch зберігаються як файли `.pf` у `C:\Windows\Prefetch`; формат, термін зберігання й обмеження на кількість файлів залежать від версії Windows. За документацією Microsoft, у Windows 8 і новіших версіях зберігаються дані про останні вісім запусків і до 1024 файлів, тож не варто узагальнювати застарілі описи фіксованих обмежень.<sup>[[13]](#references)</sup>

Назва файла зазвичай має формат `{program_name}-{hash}.pf`, де хеш залежить від контексту виконання, як-от шлях і аргументи; у Windows 10 і новіших версіях файл може бути стиснуто. Наявність файла є корисним доказом виконання, але сама по собі не доводить, що програму запускав користувач; її слід зіставити з іншими артефактами.<sup>[[13]](#references)</sup>

Щоб переглянути ці файли, можна скористатися [**PECmd.exe**](https://github.com/EricZimmerman/PECmd), який, згідно з документацією, підтримує обробку каталогів, виведення у форматі CSV/HTML і розпакування відповідних файлів Prefetch у Windows 10.<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM (модератор фонової активності) — Prefetch у Windows: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### <span class="translation-source-anchor" id="superprefetch"></span>Суперпопереднє завантаження

**Superfetch/SysMain** доповнює Prefetch, використовуючи історичні шаблони використання для прискорення завантаження. У системах, де створюються відповідні файли, їхні бази даних зазвичай мають назви `C:\Windows\Prefetch\Ag*.db`; формат і наявність залежать від версії.<sup>[[41]](#references)</sup>

Ці бази даних можуть містити назви програм, кількість використань, дані про доступ до файлів або томів, шляхи й часові діапазони, але їх не слід вважати точним журналом виконання.<sup>[[41]](#references)</sup>

Посилання [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) залишено як можливе посилання на аналізатор; перед використанням перевірте його доступність і підтримувані формати виведення за документацією інструмента.

### SRUM

**Монітор використання системних ресурсів** (SRUM) записує дані про використання ресурсів програмами й користувачами. Його представлено у Windows 8; дані зберігаються в базі даних ESE `C:\Windows\System32\sru\SRUDB.dat`.<sup>[[13]](#references)</sup>

Надає таку інформацію:

- AppID і шлях
- Користувач/SID, пов’язаний із записом
- Надіслані байти
- Отримані байти
- Мережевий інтерфейс
- Тривалість підключення
- Тривалість процесу

Періодичність збору даних і строки їх зберігання залежать від реалізації; не припускайте, що кожен запис відповідає точному 60-хвилинному інтервалу виконання.<sup>[[13]](#references)</sup>

Ви можете витягнути й переглянути дані за допомогою [**srum_dump**](https://github.com/MarkBaggett/srum-dump), використовуючи параметри, описані для поточної версії інструмента.<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### AppCompatCache (ShimCache)

**AppCompatCache**, також відомий як **ShimCache**, є частиною інфраструктури сумісності програм Windows і зберігає метадані файлів для ухвалення рішень щодо сумісності. Шлях до куща реєстру, формат записів, місткість сховища та поля відрізняються залежно від версії Windows; у сучасних версіях Windows сам по собі ShimCache не доводить, що користувач запускав файл. Розберіть відповідний кущ реєстру `SYSTEM` за допомогою [інструмента **AppCompatCacheParser** ](https://github.com/EricZimmerman/AppCompatCacheParser) і звірте його результати з артефактами виконання.<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM — AppCompatCache (ShimCache): для розбору збереженої інформації рекомендовано використовувати інструмент AppCompatCacheParser](<../../../images/image (75).png>)

### Amcache

Файл **Amcache.hve** — це кущ реєстру, у якому ведеться облік програм і файлів, виявлених Windows. Зазвичай він розташований за адресою `C:\Windows\AppCompat\Programs\Amcache.hve`.

Він може містити пов’язані та непов’язані записи файлів, шляхи й значення SHA1, але його наявність є свідченням обліку й сама по собі не доводить, що процес було запущено.<sup>[[13]](#references)[[44]](#references)</sup>

Щоб витягнути й проаналізувати **Amcache.hve**, скористайтеся інструментом [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser). Ця команда розбирає кущ реєстру та записує результати у форматі CSV.<sup>[[44]](#references)</sup>

Наприклад:

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

Серед створених CSV-файлів `Amcache_Unassociated file entries` може бути корисним під час розслідування файлів, не пов’язаних із розпізнаною програмою.<sup>[[44]](#references)</sup>

### RecentFileCache

У системах Windows 7 файл `C:\Windows\AppCompat\Programs\RecentFileCache.bcf` може містити інформацію про нещодавно виявлені виконувані файли; його доступність і значення залежать від версії.

Для розбору файла можна скористатися [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser).<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Заплановані завдання

Свідчення про заплановані завдання можна знайти в `C:\Windows\System32\Tasks` для сучасних завдань і в `C:\Windows\Tasks` у файлах `.job` для застарілих завдань; перевірте формат визначення завдань, відповідний до ОС.<sup>[[56]](#references)[[57]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>Служби

База даних диспетчера керування службами міститься в `SYSTEM\CurrentControlSet\Services` (якщо SYSTEM-вулик автономний, перевірте відповідний розділ control-set); вона містить конфігурацію служб і драйверів, зокрема шляхи до виконуваних файлів і типи запуску.<sup>[[55]](#references)</sup>

### <span class="translation-source-anchor" id="windows-store"></span>**Microsoft Store**

Установлені програми Windows Store можуть бути представлені в `\ProgramData\Microsoft\Windows\AppRepository\`, зокрема в базі даних **`StateRepository-Machine.srd`**. Схема та шляхи відрізняються залежно від випуску Windows.<sup>[[54]](#references)</sup>

База даних може містити ідентифікатори програм, номери пакетів і відображувані назви. Пропуски в ідентифікаторах самі по собі не є доказом видалення програми; перевірте стан пакетів і реєстру.

Реєстрації пакетів також можуть з’являтися в `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\`. Microsoft документує залежний від версії підрозділ `Deprovisioned` для видалених попередньо встановлених програм; не припускайте, що підрозділ `Deleted` існує в кожній збірці.<sup>[[53]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Очищення Windows Plug and Play](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com — дослідження типових процесів Windows](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Цифрова криміналістика сповіщень Windows 10](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Криміналістичні інструменти Еріка Циммермана](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier і альтернативні потоки даних](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [Служба тіньового копіювання томів](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [Операції резервного копіювання та відновлення реєстру за допомогою VSS](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [Розділи реєстру для резервного копіювання та відновлення](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [Проблема з продуктивністю Word у розташуванні AutoRecover](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [Посібник із реагування на інциденти](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: двійковий формат файлу посилання Shell](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [Криміналістичний аналіз USB MTP: виявлення артефактів викрадання даних](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [Записи журналу встановлення пристроїв SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID та пов’язані типи](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Пошук і перенесення файлів даних Outlook](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [Увімкнення режиму кешування Exchange](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [Синхронізується лише частина елементів](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Налаштування обмежень розміру файлів даних Outlook](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [Профілі — де Thunderbird зберігає дані користувача](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Параметри облікових записів Thunderbird і каталоги mbox](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [Інтерфейс IThumbnailCache](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [Переглядач Thumbs](https://thumbsviewer.github.io)
- [33] [Переглядач кешу ескізів](https://thumbcacheviewer.github.io)
- [34] [Вулики реєстру](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [Реєстр системи не копіюється до RegBack](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Відновлення реєстру Windows](https://www.mitec.cz/wrr.html)
- [38] [Віддалене редагування реєстру](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [Технічний огляд паролів](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Артефакти Superfetch](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [Модератор фонової активності](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [47] [Реєстр — RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [48] [Швидкий друк припиняє друкувати вкладення PDF у класичному Outlook](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [49] [Файли реєстру Windows](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [50] [Переглядач PST від Kernel](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [51] [Переглядач OST від Kernel](https://www.nucleustechnologies.com/ost-viewer.html)
- [52] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [53] [Не дозволяйте видаленим програмам повертатися під час оновлення](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [54] [NIST CFTT: результати тестування FTK і Registry Viewer](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [55] [База даних установлених служб](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [56] [Завдання](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [57] [Заплановані завдання завершуються помилкою «Служба планувальника завдань недоступна»](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [58] [Навігація базою даних Windows Mail](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [59] [RFC 5322: формат повідомлень в Інтернеті](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [60] [Керуйте Recall для клієнтів Windows](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [61] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [62] [Чи справді вікно Блокнота Windows порожнє?](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [63] [Бібліотека стану Блокнота та WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [64] [Дослідження артефактів Windows: файли Блокнота](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [65] [Підтримка Markdown у Блокноті Windows](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
