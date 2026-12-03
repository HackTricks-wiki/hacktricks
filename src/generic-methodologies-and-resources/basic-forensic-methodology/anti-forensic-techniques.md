# <span class="translation-source-anchor" id="anti-forensic-techniques"></span>Методи протидії цифровій криміналістиці

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="timestamps"></span>Мітки часу

Зловмисник може захотіти **змінити мітки часу файлів** , щоб не бути виявленим.\
Мітки часу можна знайти в MFT в атрибутах `$STANDARD_INFORMATION` \_\_ та \_\_ `$FILE_NAME`.

Обидва атрибути містять 4 мітки часу: **модифікації**, **доступу**, **створення** та **модифікації запису MFT** (MACE або MACB).

**Провідник Windows** та інші інструменти показують інформацію з **`$STANDARD_INFORMATION`**.

### <span class="translation-source-anchor" id="timestomp---anti-forensic-tool"></span>TimeStomp — інструмент протидії цифровій криміналістиці

Цей інструмент **змінює** інформацію про мітки часу в **`$STANDARD_INFORMATION`** **але** **не** інформацію в **`$FILE_NAME`**. Тому можна **виявити** **підозрілу** **активність**.

### Usnjrnl

**Журнал USN** (журнал номерів послідовності оновлень) — це функція NTFS (файлової системи Windows NT), яка відстежує зміни на томі. Інструмент [**UsnJrnl2Csv**](https://github.com/jschicht/UsnJrnl2Csv) дає змогу досліджувати ці зміни.

![TimeStomp — інструмент протидії цифровій криміналістиці — Usnjrnl: Журнал USN (журнал номерів послідовності оновлень) — це функція NTFS (файлової системи Windows NT), яка відстежує зміни на томі. ...](<../../images/image (801).png>)

На попередньому зображенні показано **вивід** **інструмента** , у якому можна побачити, що у файлі було виконано деякі **зміни** .

### $LogFile

**Усі зміни метаданих у файловій системі записуються до журналу** в процесі, відомому як [журналювання з випереджальним записом](https://en.wikipedia.org/wiki/Write-ahead_logging). Метадані журналу зберігаються у файлі з назвою `**$LogFile**`, розташованому в кореневому каталозі файлової системи NTFS. Для аналізу цього файлу та виявлення змін можна використовувати такі інструменти, як [LogFileParser](https://github.com/jschicht/LogFileParser).

![Usnjrnl — $LogFile: Усі зміни метаданих у файловій системі записуються до журналу в процесі, відомому як журналювання з випереджальним записом. Метадані журналу зберігаються у файлі з назвою $LogFile , розташованому в кореневому...](<../../images/image (137).png>)

Знову ж таки, у виводі інструмента можна побачити, що **було виконано деякі зміни**.

За допомогою того самого інструмента можна визначити, **на який час було змінено мітки часу**:

![Usnjrnl — $LogFile: за допомогою того самого інструмента можна визначити, на який час було змінено мітки часу](<../../images/image (1089).png>)

- CTIME: час створення файлу
- ATIME: час модифікації файлу
- MTIME: час зміни запису файлу в MFT
- RTIME: час доступу до файлу

### <span class="translation-source-anchor" id="standard_information-and-file_name-comparison"></span>порівняння `$STANDARD_INFORMATION` і `$FILE_NAME`

Ще один спосіб виявити підозрілі змінені файли — порівняти час в обох атрибутах і пошукати **невідповідності**.

### <span class="translation-source-anchor" id="nanoseconds"></span>Наносекунди

Мітки часу **NTFS** мають **точність** до **100 наносекунд**. Тому виявлення файлів із такими мітками часу, як 2010-10-10 10:10:**00.000:0000, є дуже підозрілим**.

### <span class="translation-source-anchor" id="setmace---anti-forensic-tool"></span>SetMace — антифорензичний інструмент

Цей інструмент може змінювати обидва атрибути: `$STARNDAR_INFORMATION` і `$FILE_NAME`. Однак починаючи з Windows Vista для зміни цієї інформації потрібна запущена ОС.

## <span class="translation-source-anchor" id="data-hiding"></span>Приховування даних

NFTS використовує кластери та мінімальний розмір даних. Це означає, що якщо файл займає півтора кластера, **решта половини не використовуватиметься** , доки файл не буде видалено. Тоді **у цьому невикористаному просторі можна приховати дані**.

Існують інструменти, як-от slacker, що дають змогу приховувати дані в цьому «прихованому» просторі. Однак аналіз `$logfile` і `$usnjrnl` може виявити, що деякі дані було додано:

![SetMace — антифорензичний інструмент — приховування даних: існують інструменти, як-от slacker, що дають змогу приховувати дані в цьому «прихованому» просторі. Однак аналіз $logfile і $usnjrnl може виявити, що...](<../../images/image (1060).png>)

Потім невикористаний простір можна отримати за допомогою таких інструментів, як FTK Imager. Зверніть увагу, що такий інструмент може зберегти вміст у прихованому вигляді або навіть зашифрованим.

## UsbKill

Цей інструмент **вимикає комп’ютер, якщо виявляє будь-які зміни в USB** -портах.\
Виявити його можна, перевіривши запущені процеси та **переглянувши кожен запущений скрипт Python**.

## <span class="translation-source-anchor" id="live-linux-distributions"></span>Дистрибутиви Linux, що запускаються з носія

Ці дистрибутиви **виконуються в оперативній пам’яті** . Виявити їх можна лише **якщо файлову систему NTFS змонтовано з правами на запис**. Якщо її змонтовано лише з правами на читання, виявити вторгнення буде неможливо.

## <span class="translation-source-anchor" id="secure-deletion"></span>Безпечне видалення

[https://github.com/Claudio-C/awesome-data-sanitization](https://github.com/Claudio-C/awesome-data-sanitization)

### <span class="translation-source-anchor" id="delayed-windows-self-deletion"></span>Відкладене самовидалення у Windows

Запущений образ Windows може бути заблокований, доки активний відповідний процес. Процес може доручити видалення дочірньому процесу `cmd.exe`, використати `choice` як таймер і завершитися до того, як оболонка виконає `del`. Затримка дає початковому процесу змогу звільнити дескриптор образу; якщо шлях містить пробіли, його потрібно брати в лапки.<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

```cmd
cmd.exe /C choice /C Y /N /D Y /T 6 ^>nul ^& Del /F /Q "<full-path-of-current-executable>"
```

Якщо цей рядок передається безпосередньо як аргумент `cmd.exe`, а не вводиться в іншому інтерактивному запрошенні `cmd`, використовуйте `&` замість `^&` і `>nul` замість `^>nul`. Це видаляє запис каталогу; це **не є безпечним стиранням** і не усуває сліди виконання, завдань, журналу файлової системи чи інші криміналістичні сліди. Шукайте короткочасні дочірні процеси `cmd.exe`, у командному рядку яких поєднуються `choice /T`, `Del` і шлях до образу батьківського процесу.<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="windows-configuration"></span>Налаштування Windows

Можна вимкнути кілька способів ведення журналів Windows, щоб значно ускладнити криміналістичне розслідування.

### <span class="translation-source-anchor" id="disable-timestamps---userassist"></span>Вимкнення часових міток — UserAssist

Цей розділ реєстру зберігає дати й час запуску користувачем кожного виконуваного файлу.

Щоб вимкнути UserAssist, виконайте два кроки:

1. Задайте для двох ключів реєстру — `HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\Start_TrackProgs` і `HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\Start_TrackEnabled` — значення нуль, щоб вимкнути UserAssist.
2. Очистьте підрозділи реєстру, схожі на `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\<hash>`.

### <span class="translation-source-anchor" id="disable-timestamps---prefetch"></span>Вимкнення часових міток — Prefetch

Ця функція зберігає інформацію про запущені програми, щоб підвищити продуктивність Windows. Однак ці дані також можуть бути корисними для криміналістичного аналізу.

- Запустіть `regedit`
- Виберіть шлях до файлу `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SessionManager\Memory Management\PrefetchParameters`
- Клацніть правою кнопкою миші на `EnablePrefetcher` і `EnableSuperfetch`
- Для кожного з них виберіть «Змінити» й змініть значення з 1 (або 3) на 0
- Перезавантажте систему

### <span class="translation-source-anchor" id="disable-timestamps---last-access-time"></span>Вимкнення часових міток — час останнього доступу

Коли папку відкривають на томі NTFS у Windows NT Server, система **оновлює поле часової мітки в кожній папці зі списку**. Це поле називається часом останнього доступу. На інтенсивно використовуваному томі NTFS це може вплинути на продуктивність.

1. Відкрийте редактор реєстру (Regedit.exe).
2. Перейдіть до `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\FileSystem`.
3. Знайдіть `NtfsDisableLastAccessUpdate`. Якщо цього параметра немає, створіть значення DWORD і задайте йому значення 1, щоб вимкнути цей процес.
4. Закрийте редактор реєстру та перезавантажте сервер.

### <span class="translation-source-anchor" id="delete-usb-history"></span>Видалення історії USB

Усі **записи про USB-пристрої** зберігаються в реєстрі Windows у розділі реєстру **USBSTOR** . У ньому містяться підрозділи, які створюються щоразу, коли ви підключаєте USB-пристрій до комп’ютера або ноутбука. Цей розділ розташований тут: H`KEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\USBSTOR`. **Видаливши його** , ви видалите історію USB.\
Також можна скористатися інструментом [**USBDeview**](https://www.nirsoft.net/utils/usb_devices_view.html), щоб переконатися, що ви видалили їх (і видалити їх).

Ще один файл, у якому зберігається інформація про USB-пристрої, — це файл `setupapi.dev.log` у папці `C:\Windows\INF`. Його також слід видалити.

### <span class="translation-source-anchor" id="disable-shadow-copies"></span>Вимкнення тіньових копій

**Перегляньте список** тіньових копій за допомогою команди `vssadmin list shadowstorage`\
**Видаліть** їх, виконавши команду `vssadmin delete shadow`

Також їх можна видалити через графічний інтерфейс, виконавши кроки, описані в [https://www.ubackup.com/windows-10/how-to-delete-shadow-copies-windows-10-5740.html](https://www.ubackup.com/windows-10/how-to-delete-shadow-copies-windows-10-5740.html)

Щоб вимкнути тіньові копії, виконайте [ці кроки](https://support.waters.com/KB_Inf/Other/WKB15560_How_to_disable_Volume_Shadow_Copy_Service_VSS_in_Windows):

1. Відкрийте програму «Служби»: натисніть кнопку «Пуск» Windows і введіть «services» у поле пошуку тексту.
2. У списку знайдіть «Тіньове копіювання томів», виберіть цей пункт і відкрийте «Властивості», клацнувши правою кнопкою миші.
3. У спадному меню «Тип запуску» виберіть «Вимкнено», а потім підтвердьте зміну, натиснувши «Застосувати» та «OK».

Також можна змінити в реєстрі конфігурацію файлів, які копіюються під час створення тіньової копії `HKLM\SYSTEM\CurrentControlSet\Control\BackupRestore\FilesNotToSnapshot`

### <span class="translation-source-anchor" id="overwrite-deleted-files"></span>Перезапис видалених файлів

- Можна скористатися **інструментом Windows**: `cipher /w:C` Ця команда вкаже cipher видалити всі дані з вільного невикористаного місця на диску C.
- Також можна скористатися такими інструментами, як [**Eraser**](https://eraser.heidi.ie)

### <span class="translation-source-anchor" id="delete-windows-event-logs"></span>Видалення журналів подій Windows

- Windows + R --> eventvwr.msc --> Розгорніть «Журнали Windows» --> Клацніть правою кнопкою миші кожну категорію та виберіть «Очистити журнал»
- `for /F "tokens=*" %1 in ('wevtutil.exe el') DO wevtutil.exe cl "%1"`
- `Get-EventLog -LogName * | ForEach { Clear-EventLog $_.Log }`

### <span class="translation-source-anchor" id="disable-windows-event-logs"></span>Вимкнення журналів подій Windows

- `reg add 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\eventlog' /v Start /t REG_DWORD /d 4 /f`
- У розділі «Служби» вимкніть службу «Журнал подій Windows»
- `WEvtUtil.exec clear-log` або `WEvtUtil.exe cl`

### <span class="translation-source-anchor" id="disable-usnjrnl"></span>Вимкнення $UsnJrnl

- `fsutil usn deletejournal /d c:`

---

## <span class="translation-source-anchor" id="advanced-logging--trace-tampering-2023-2025"></span>Розширене втручання в журналювання та трасування (2023–2025)

### <span class="translation-source-anchor" id="powershell-scriptblockmodule-logging"></span>Журналювання блоків сценаріїв і модулів PowerShell

У новіших версіях Windows 10/11 і Windows Server зберігаються **детальні криміналістичні артефакти PowerShell** у розділі
`Microsoft-Windows-PowerShell/Operational` (події 4104/4105/4106).  
Зловмисники можуть вимкнути або стерти їх на льоту:

```powershell
# Turn OFF ScriptBlock & Module logging (registry persistence)
New-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\PowerShell\\3\\PowerShellEngine" \
                 -Name EnableScriptBlockLogging -Value 0 -PropertyType DWord -Force
New-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging" \
                 -Name EnableModuleLogging -Value 0 -PropertyType DWord -Force

# In-memory wipe of recent PowerShell logs
Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' |
  Remove-WinEvent               # requires admin & Win11 23H2+
```

Захисникам слід відстежувати зміни цих розділів реєстру та масове видалення подій PowerShell.

### <span class="translation-source-anchor" id="etw-event-tracing-for-windows-patch"></span>Патч ETW (трасування подій для Windows)

Продукти безпеки кінцевих точок значною мірою покладаються на ETW. Популярний метод обходу захисту у 2024 році —
пропатчити `ntdll!EtwEventWrite`/`EtwEventWriteFull` у пам’яті, щоб кожен виклик ETW повертав `STATUS_SUCCESS`
і не генерував подію:<sup>[[5]](#references)</sup>

```c
// 0xC3 = RET on x64
unsigned char patch[1] = { 0xC3 };
WriteProcessMemory(GetCurrentProcess(),
                   GetProcAddress(GetModuleHandleA("ntdll.dll"), "EtwEventWrite"),
                   patch, sizeof(patch), NULL);
```

Публічні PoC (наприклад, `EtwTiSwallow`) реалізують той самий механізм у PowerShell або C++.  
Оскільки патч діє лише в межах **процесу**, EDR, що працюють в інших процесах, можуть його не помітити.<sup>[[5]](#references)</sup>
Виявлення: порівняйте `ntdll` у пам’яті з файлом на диску або встановіть перехоплення до переходу в режим користувача.

### <span class="translation-source-anchor" id="alternate-data-streams-ads-revival"></span>Відродження альтернативних потоків даних (ADS)

У кампаніях зловмисного ПЗ 2023 року (наприклад, завантажувачі **FIN12** ) помічали, як бінарні файли другого етапу розміщують
в ADS, щоб приховати їх від традиційних сканерів:

```cmd
rem Hide cobalt.bin inside an ADS of a PDF
type cobalt.bin > report.pdf:win32res.dll
rem Execute directly
wmic process call create "cmd /c report.pdf:win32res.dll"
```

Перелічіть потоки за допомогою `dir /R`, `Get-Item -Stream *` або `streams64.exe` з пакета Sysinternals.
Копіювання файла-хоста на FAT/exFAT або через SMB видалить прихований потік; слідчі можуть скористатися цим,
щоб відновити корисне навантаження.

### <span class="translation-source-anchor" id="byovd--aukill-2023"></span>BYOVD і «AuKill» (2023)

Bring-Your-Own-Vulnerable-Driver регулярно використовують для **протидії криміналістичному аналізу** під час проникнень із програмами-вимагачами
.  
Інструмент із відкритим кодом **AuKill** завантажує підписаний, але вразливий драйвер (`procexp152.sys`), щоб
призупинити роботу або завершити процеси EDR і засобів криміналістичного аналізу **до шифрування й знищення журналів**:<sup>[[1]](#references)</sup>

```cmd
AuKill.exe -e "C:\\Program Files\\Windows Defender\\MsMpEng.exe"
AuKill.exe -k CrowdStrike
```

Після цього драйвер видаляють, залишаючи мінімум слідів.<sup>[[1]](#references)</sup>  
Заходи захисту: увімкніть список заблокованих вразливих драйверів Microsoft (HVCI/SAC),
а також налаштуйте сповіщення про створення служб ядра з доступних для запису користувачем шляхів.

---

## <span class="translation-source-anchor" id="linux-anti-forensics-self-patching-and-cloud-c2-20232025"></span>Протидія криміналістичному аналізу в Linux: самостійне виправлення та хмарне C2 (2023–2025)

### <span class="translation-source-anchor" id="selfpatching-compromised-services-to-reduce-detection-linux"></span>Самостійне виправлення скомпрометованих служб для зниження ймовірності виявлення (Linux)
Зловмисники дедалі частіше «самостійно виправляють» службу одразу після її експлуатації, щоб запобігти повторній експлуатації та придушити виявлення на основі вразливостей. Ідея полягає в заміні вразливих компонентів на найновіші легітимні бінарні файли/JAR-файли з основних репозиторіїв, щоб сканери вважали хост оновленим, а закріплення в системі й C2 залишалися.<sup>[[3]](#references)</sup>

Приклад: RCE через протокол OpenWire в Apache ActiveMQ (CVE‑2023‑46604).<sup>[[3]](#references)[[4]](#references)</sup>
- Після експлуатації зловмисники завантажили легітимні JAR-файли з Maven Central (repo1.maven.org), видалили вразливі JAR-файли з інсталяції ActiveMQ та перезапустили брокер.
- Це усунуло початкову RCE-вразливість, водночас зберігши інші точки доступу (cron, зміни конфігурації SSH, окремі імпланти C2).

Приклад із практики (ілюстративний)
```bash
# ActiveMQ install root (adjust as needed)
AMQ_DIR=/opt/activemq
cd "$AMQ_DIR"/lib

# Fetch patched JARs from Maven Central (versions as appropriate)
curl -fsSL -O https://repo1.maven.org/maven2/org/apache/activemq/activemq-client/5.18.3/activemq-client-5.18.3.jar
curl -fsSL -O https://repo1.maven.org/maven2/org/apache/activemq/activemq-openwire-legacy/5.18.3/activemq-openwire-legacy-5.18.3.jar

# Remove vulnerable files and ensure the service uses the patched ones
rm -f activemq-client-5.18.2.jar activemq-openwire-legacy-5.18.2.jar || true
ln -sf activemq-client-5.18.3.jar activemq-client.jar
ln -sf activemq-openwire-legacy-5.18.3.jar activemq-openwire-legacy.jar

# Apply changes without removing persistence
systemctl restart activemq || service activemq restart
```

Поради для криміналістичного аналізу та пошуку загроз
- Перевірте каталоги служб на наявність незапланованої заміни бінарних файлів/JAR-файлів:
  - Debian/Ubuntu: `dpkg -V activemq` і порівняйте хеші/шляхи до файлів із дзеркалами репозиторіїв.
  - RHEL/CentOS: `rpm -Va 'activemq*'`
  - Шукайте JAR-файли на диску, якими не володіє менеджер пакетів, або символічні посилання, оновлені поза штатним процесом.
- Часова шкала: `find "$AMQ_DIR" -type f -printf '%TY-%Tm-%Td %TH:%TM %p\n' | sort` щоб зіставити ctime/mtime з періодом компрометації.
- Історія оболонки/телеметрія процесів: ознаки виконання `curl`/`wget` для `repo1.maven.org` чи інших CDN артефактів одразу після початкової експлуатації.
- Керування змінами: перевіряйте, хто застосував «виправлення» і чому, а не лише те, що встановлено версію з виправленням.

### <span class="translation-source-anchor" id="cloudservice-c2-with-bearer-tokens-and-antianalysis-stagers"></span>C2 через хмарні сервіси з токенами Bearer і стейджерами, що протидіють аналізу
Спостережувані методи поєднували кілька каналів C2 для тривалого зв’язку та пакування, що протидіє аналізу:<sup>[[3]](#references)</sup>
- Захищені паролем ELF-завантажувачі PyInstaller, щоб ускладнити роботу пісочниці та статичний аналіз (наприклад, зашифрований PYZ, тимчасове розпакування в `/_MEI*`).
  - Індикатори: збіги `strings`, як-от `PyInstaller`, `pyi-archive`, `PYZ-00.pyz`, `MEIPASS`.
  - Артефакти під час виконання: розпакування в `/tmp/_MEI*` або до власних шляхів `--runtime-tmpdir`.
- C2 через Dropbox із жорстко заданими токенами OAuth Bearer
  - Мережеві маркери: `api.dropboxapi.com` / `content.dropboxapi.com` із `Authorization: Bearer <token>`.
  - Шукайте в проксі, NetFlow, Zeek і Suricata вихідні HTTPS-з’єднання з робочих серверів до доменів Dropbox, якщо ці сервери зазвичай не синхронізують файли.
- Паралельний/резервний канал C2 через тунелювання (наприклад, Cloudflare Tunnel `cloudflared`), щоб зберегти контроль, якщо один канал заблоковано.
  - Індикатори на хості: процеси/служби `cloudflared`, конфігурація в `~/.cloudflared/*.json`, вихідні з’єднання на порт 443 до вузлів Cloudflare.

### <span class="translation-source-anchor" id="persistence-and-hardening-rollback-to-maintain-access-linux-examples"></span>Закріплення в системі та «відкат посилення захисту» для збереження доступу (приклади для Linux)
Зловмисники часто поєднують самостійне встановлення виправлень зі стійкими способами збереження доступу:<sup>[[3]](#references)</sup>
- Cron/Anacron: зміни заглушки `0anacron` у кожному каталозі `/etc/cron.*/` для періодичного виконання.
  - Hunt:
    ```bash
    for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done
    grep -R --line-number -E 'curl|wget|python|/bin/sh' /etc/cron.*/* 2>/dev/null
    ```
- Відкат посилення безпеки конфігурації SSH: увімкнення входу для root і зміна типових оболонок для облікових записів із низькими привілеями.
  - Шукайте ввімкнений вхід для root:
    ```bash
    grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config
    # flag values like "yes" or overly permissive settings
    ```
  - Шукайте підозрілі інтерактивні оболонки в системних облікових записах (наприклад, `games`):
    ```bash
    awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
    ```
- Випадкові артефакти маяків із короткими назвами (8 літер латинського алфавіту), збережені на диску й такі, що також зв’язуються з хмарним C2:
  - Hunt:
    ```bash
    find / -maxdepth 3 -type f -regextype posix-extended -regex '.*/[A-Za-z]{8}$' \
      -exec stat -c '%n %s %y' {} \; 2>/dev/null | sort
    ```

Захисникам слід зіставляти ці артефакти із зовнішньою доступністю та подіями встановлення виправлень у службах, щоб виявляти самовідновлення з приховуванням слідів, спрямоване на маскування початкового злому.

## <span class="translation-source-anchor" id="static-embedded-shell-execution"></span>Виконання вбудованої оболонки безпосередньо з бінарного файла

Оболонка-обгортка зі вбудованим інтерпретатором і реалізаціями команд може виконувати підтримувані операції оболонки в межах одного виконуваного файла замість запуску `/bin/sh` і окремих процесів утиліт. HimitsuShell створює такий статичний бінарний файл на musl. На відміну від [обгорток SHc](../../linux-hardening/processes-crontab-systemd-dbus/cron-and-systemd-timers.md), його вбудовані команди не потребують запуску системної оболонки чи окремого процесу утиліти. Непідтримувані команди можуть передаватися системній оболонці.<sup>[[9]](#references)</sup>

Це зменшує помітність процесів оболонки та дочірніх викликів `execve`.<sup>[[9]](#references)</sup> Процес-обгортка та його системні виклики залишаються видимими через точки трасування ядра, тому твердження проєкту про невидимість навіть для трасування ядра не слід сприймати буквально.<sup>[[9]](#references)[[11]](#references)</sup>

Для задокументованої збірки x86_64 залиште вхідний файл під назвою `launcher.sh` і скопіюйте його в контейнер перед компіляцією. Результат — `safeLauncher`:<sup>[[9]](#references)</sup>

```bash
curl -LO https://github.com/HimitsuShell/Himitsu/releases/download/v2.1.0/himitsu_core_x86_64_linux_musl.tar.gz
docker load -i himitsu_core_x86_64_linux_musl.tar.gz
docker run --name himitsu_core -d -it himitsu_core
docker cp launcher.sh himitsu_core:/var/work/
docker exec himitsu_core /var/work/compile.sh
docker cp himitsu_core:/var/work/safeLauncher .
```

Публічний скрипт `compile.sh` шифрує скрипт за допомогою AES-256-CTR, шифрує значення терміну дії та проміжні ключі/вектори ініціалізації за допомогою AES-256-CBC, перетворює зашифровані файли на масиви C за допомогою `xxd -i` і компонкує їх із `lib.bc` за допомогою `-static -s`. Фінальний ключ шифрування та вектор ініціалізації також вбудовані, тож це захист від невимушеного статичного вилучення, а не секрет, який неможливо відновити.<sup>[[10]](#references)</sup>

Типові проходи LLVM — `-sobf` і `-sub`. Перед збиранням відредагуйте `/var/work/compile.sh`, щоб увімкнути задокументовані альтернативи, як-от розплющення потоку керування (`fla`) або хибний потік керування (`bcf`).<sup>[[9]](#references)[[10]](#references)</sup>

Перевірте сумісність скриптів, перш ніж покладатися на цю обгортку: проєкт орієнтований на синтаксис оболонки POSIX, попереджає, що скрипти Bash/Zsh можуть не працювати, і зазначає, що команди поза вбудованим набором запускаються системною оболонкою.<sup>[[9]](#references)</sup>

Про аналіз розплющеного потоку керування див. [обхід розплющеного потоку керування за допомогою вузького зрізу виконання](../../reversing/reversing-tools-basic-methods/#bypass-flattened-control-flow-with-a-narrow-execution-slice).

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Sophos X-Ops — AuKill: перетворений на зброю вразливий драйвер для вимкнення EDR (березень 2023 року)](https://news.sophos.com/en-us/2023/03/07/aukill-a-weaponized-vulnerable-driver-for-disabling-edr)
- [2] [Red Canary — виправлення EtwEventWrite для прихованості: виявлення й полювання (червень 2024 року)](https://redcanary.com/blog/etw-patching-detection)
- [3] [Red Canary — виправлення для закріплення: як шкідливе ПЗ DripDropper для Linux поширюється у хмарі](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [CVE‑2023‑46604 — віддалене виконання коду в Apache ActiveMQ OpenWire (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2023-46604)
- [5] [Приховування .NET — ETW (Адам Честер / XPN)](https://blog.xpnsec.com/hiding-your-dotnet-etw/)
- [6] [FortiGuard Labs — виявлення варіанта SectopRAT, вбудованого в легітимне програмне забезпечення](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [7] [Microsoft Learn — команда choice](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/choice)
- [8] [Microsoft Learn — команда del](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/del)
- [9] [README HimitsuShell](https://github.com/HimitsuShell/HimitsuShell)
- [10] [Скрипт збирання HimitsuShell](https://github.com/HimitsuShell/HimitsuShell/blob/main/inside_container/compile.sh)
- [11] [Гістограми подій ядра Linux і трасування системних викликів](https://docs.kernel.org/trace/histogram.html)
