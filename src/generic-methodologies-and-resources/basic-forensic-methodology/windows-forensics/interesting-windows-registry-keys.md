# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>Цікаві розділи реєстру Windows

{{#include ../../../banners/hacktricks-training.md}}

Розділи реєстру Windows — один із найшвидших способів перейти від _що сталося?_ до _який користувач, коли й звідки?_. Для аналізу запущеної системи використовуйте `CurrentControlSet`; під час аналізу автономного розділу реєстру спершу визначте, який `ControlSet00x` був активним, замість того щоб жорстко задавати `ControlSet001`.

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Версія Windows та відомості про власника

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`: редакція та збірка Windows, час інсталяції, зареєстрований власник, назва продукту та інші метадані збірки.
- `SYSTEM\Select`: зіставляє значення `Current`, `Default` і `LastKnownGood` із фактичними значеннями `ControlSet00x`, які використовує система.

### <span class="translation-source-anchor" id="computer-name"></span>Ім’я комп’ютера

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`: поточне ім’я хоста.

### <span class="translation-source-anchor" id="time-zone-setting"></span>Налаштування часового поясу

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`: налаштований часовий пояс і значення, пов’язані з переходом на літній час.

### <span class="translation-source-anchor" id="access-time-tracking"></span>Відстеження часу доступу

- `SYSTEM\CurrentControlSet\Control\FileSystem`: `NtfsDisableLastAccessUpdate` показує, чи оновлюються часові позначки останнього доступу NTFS.
- Щоб увімкнути цю функцію, виконайте команду: `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>Відомості про завершення роботи

- `SYSTEM\CurrentControlSet\Control\Windows`: час останнього завершення роботи.
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`: у старіших системах також можуть бути доступні лічильники завершення роботи.

### <span class="translation-source-anchor" id="network-configuration"></span>Конфігурація мережі

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: IP-адреси інтерфейсів, оренди DHCP, дані про шлюз і DNS.<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`: назва/SSID мережевого профілю, а також час першого й останнього підключень.
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` і `...\Unmanaged\{GUID}`: дані для зіставлення мережевих профілів, зокрема MAC-адреса шлюзу та суфікс DNS.
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`: локальні спільні папки, опубліковані хостом.

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>Історія віддаленого доступу та мережевих спільних ресурсів

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`: список нещодавніх адрес вихідних RDP-підключень (`MRU0`..`MRU9`).<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: історія вихідних RDP-підключень для кожного хоста. У підрозділах часто зберігається `UsernameHint`, а час `LastWrite` ключа — корисна зачіпка для подальшого аналізу.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: підключені мережеві диски, спільні ресурси UNC і точки підключення знімних носіїв, пов’язані з конкретним користувачем.

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>Програми, що запускаються автоматично, і заплановане закріплення

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` і `...\Tasks\{GUID}`: метадані запланованих завдань. Якщо завдання існує тут, але в `Tree\<TaskName>` відсутнє значення `SD`, запідозріть приховане втручання в завдання на кшталт Tarrask і зіставте це з `C:\Windows\System32\Tasks\<TaskName>`.

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>Пошукові запити, введені шляхи та MRU

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: пошукові запити у Провіднику файлів.<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: шляхи, вручну введені у Провіднику.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: останні 26 команд `Win + R`. `MRUList` зберігає їхній порядок.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: нещодавно відкриті документи й папки.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: останні файли Office.

### <span class="translation-source-anchor" id="user-activity-tracking"></span>Відстеження активності користувачів

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: історія запусків через графічний інтерфейс. Назви значень закодовані ROT13, а двійкові дані містять лічильники запусків і час останнього запуску.<sup>[[1]](#references)</sup>
- Розглядайте `UserAssist` як вагомий допоміжний доказ, а не як самостійний висновок: він переважно відстежує програми або файли `.lnk`, запущені через Провідник, і може не фіксувати виконання з командного рядка чи службами. У Windows 10 і новіших версіях деякі записи не обов’язково означають, що процес повністю виконався.
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` і `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: сліди виконання в сучасних версіях Windows 10/11 з атрибуцією SID і часом останнього виконання. Вони особливо корисні для локально запущених бінарних файлів, але старі записи можуть швидко зникати, а дані про запуск із мережевих папок і зі знімних носіїв менш надійні.
- Інші артефакти виконання, зокрема Prefetch, Amcache, ShimCache і SRUM, розглянуто в основному [огляді криміналістичного аналізу Windows](./#programs-executed).

### Shellbags

- Дані Shellbags зберігаються і в `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`, і в `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`.<sup>[[1]](#references)</sup>
- Записи `NTUSER.DAT` особливо корисні для перегляду UNC-шляхів і мережевих папок, тоді як у `UsrClass.dat` Windows Vista та новіших версій зазвичай зберігає дані Shellbags для локальних папок і папок на знімних носіях.
- Вони можуть свідчити про існування папки, перехід до неї та налаштування її відображення, навіть якщо папку видалено. Доступ до архівних файлів через Провідник або подібні програми також може залишати сліди Shellbags.<sup>[[1]](#references)</sup>
- Не кожен запис Shellbag доводить успішний доступ до папки, тому звіряйте його з LNK-файлами, списками переходів, часовими позначками або зіставленнями томів.
- Для аналізу скористайтеся **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** або **SBECmd** .

### <span class="translation-source-anchor" id="usb-information"></span>Відомості про USB-пристрої

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: основний перелік USB-накопичувачів (виробник, продукт, ревізія, серійний номер/екземпляр пристрою).
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: ширший перелік USB-пристроїв, зокрема пристроїв, що не є накопичувачами.
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: у нових збірках Windows 10/11 це цінне джерело часових позначок життєвого циклу кожного пристрою, зокрема часу встановлення, першого встановлення, останнього підключення та останнього від’єднання.<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: зіставляє томи й ідентифікатори пристроїв із літерами дисків / GUID томів. Для певної літери диска може зберегтися лише останнє зіставлення.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: корисний артефакт для пошуку серійних номерів томів і метаданих попередніх носіїв.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: історія взаємодії з літерами дисків і спільними ресурсами для конкретного користувача.<sup>[[2]](#references)</sup>
- Сучасні телефони й планшети, підключені через MTP/PTP, можуть **не** відображатися в `USBSTOR`. Також перевірте `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` і `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`.<sup>[[2]](#references)</sup>
- Щоб пов’язати пристрій із користувачем, переходьте від ідентифікаторів пристрою чи тому до артефактів окремих користувачів, як-от shellbags, LNK, списки переходів, `RecentDocs` і `MountPoints2`.<sup>[[2]](#references)</sup>

Для кореляції із записами журналів, специфічними для постачальника, див. [події відстеження USB-пристроїв](windows-event-logs.md#eventids-for-usb-device-tracking).



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Шпаргалка з криміналістичного аналізу реєстру Windows 2026 — Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Криміналістичний аналіз USB-пристроїв у Windows 10 і 11 — ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
