# <span class="translation-source-anchor" id="privilege-escalation-with-autoruns"></span>Підвищення привілеїв за допомогою Autoruns

{{#include ../../banners/hacktricks-training.md}}



## WMIC

**Wmic** можна використовувати для запуску програм під час **запуску системи**. Перегляньте, які двійкові файли налаштовано запускати під час запуску системи:

```bash
wmic startup get caption,command 2>nul & ^
Get-CimInstance Win32_StartupCommand | select Name, command, Location, User | fl
```

## <span class="translation-source-anchor" id="scheduled-tasks"></span>Заплановані завдання

**Завдання** можна запланувати для запуску з **певною періодичністю**. Використайте наведені нижче команди, щоб переглянути, які двійкові файли заплановано запускати:

```bash
schtasks /query /fo TABLE /nh | findstr /v /i "disable deshab"
schtasks /query /fo LIST 2>nul | findstr TaskName
schtasks /query /fo LIST /v > schtasks.txt; cat schtasks.txt | grep "SYSTEM\|Task To Run" | grep -B 1 SYSTEM
Get-ScheduledTask | where {$_.TaskPath -notlike "\Microsoft*"} | ft TaskName,TaskPath,State

#Requires an elevated caller to register a task as SYSTEM
#You can also write that content on a bat file that is being executed by a scheduled task
schtasks /Create /RU "SYSTEM" /SC ONLOGON /TN "SchedPE" /TR "cmd /c net localgroup administrators user /add"
```

Завдання, створене з параметрами `/sc ONLOGON /rl HIGHEST`, запитує найвищий рівень запуску, **доступний для його зареєстрованого суб’єкта**; самі лише ці параметри не змінюють цього суб’єкта й не обходять UAC. Процес із низькими привілеями не може зареєструвати завдання з найвищим рівнем запуску або вибрати SYSTEM як ідентичність завдання. Розглядайте наведений вище приклад як дію для вже підвищеного процесу, а не як шлях від звичайного користувача до SYSTEM.<sup>[[8]](#references)</sup>

Увімкнене завдання, яке запускається від імені SYSTEM, варто перевірити, навіть якщо його визначення та файл дії захищені. [Для запуску завдання за запитом Планувальнику завдань потрібен дозвіл на його виконання](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks). Якщо користувач із низькими привілеями має такий дозвіл, перевірте точну дію, особливо сценарії PowerShell, що змінюють ACL Active Directory або скидають параметри захисту облікових записів. Перевірте параметр завдання `AllowDemandStart` і переконайтеся, що вхідні дані сценарію та його вплив зрозумілі; дозвіл запускати незмінне завдання сам по собі не означає можливості довільного виконання коду.

## <span class="translation-source-anchor" id="folders"></span>Папки

Усі двійкові файли, розташовані в **папках автозапуску, запускатимуться під час запуску системи**. Найпоширеніші папки автозапуску наведено далі, але конкретна папка автозапуску вказується в реєстрі. [Дізнайтеся тут, де саме.](privilege-escalation-with-autorun-binaries.md#startup-path)

```bash
dir /b "C:\Documents and Settings\All Users\Start Menu\Programs\Startup" 2>nul
dir /b "C:\Documents and Settings\%username%\Start Menu\Programs\Startup" 2>nul
dir /b "%programdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
dir /b "%appdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
Get-ChildItem "C:\Users\All Users\Start Menu\Programs\Startup"
Get-ChildItem "C:\Users\$env:USERNAME\Start Menu\Programs\Startup"
```

Запис автозапуску користувача з вищими привілеями може запускати захищений сценарій, який постійно відкриває файли з каталогу, доступного для запису іншому користувачеві. Перш ніж вважати цей каталог шляхом до підвищення привілеїв, перевірте **фактичний обліковий запис, від імені якого виконується вхід**, каталог вхідних даних сценарію та його ACL, а також точну дію. Зокрема, [`hh.exe` відкриває файли скомпільованої довідки HTML (`.chm`)](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/about-the-html-help-executable-program); сценарій, який передає йому файли, надані викликачем, перетинає межу довіри до вмісту, навіть якщо перевіряє ім’я файлу або перші байти. [Політики HTML Help можуть обмежувати виконувані ярлики](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/system-policies-for-shortcut-and-winhelp-commands), тому перевірте встановлену політику та поведінку доступного вмісту. Саме лише розширення `.chm` або сигнатурні байти не доводять можливість виконання коду з вищими привілеями. Під час інвентаризації перевірте запис автозапуску, командний рядок процесу та дозволи для шляху, не відкриваючи ненадійний файл.

Та сама межа довіри до вмісту існує, коли користувач із вищими привілеями **вручну відкриває** файл `.chm` із папки документації, вміст якої може замінити інший користувач. Перевірте точний файл і права на запис до батьківського каталогу, фактичний обліковий запис засобу перегляду та подію відкриття, а також чинну політику HTML Help. Доступна для запису папка або прохання переглянути документацію не доводять, що користувач із вищими привілеями відкрив контрольований зловмисником вміст.

> **До відома**: уразливості обходу шляху *під час розпакування архівів* (як-от та, якою зловмисники користувалися у WinRAR до версії 7.13, — CVE-2025-8088) можна використати, щоб **під час розпакування розмістити корисне навантаження безпосередньо в цих папках автозапуску**, що призведе до виконання коду під час наступного входу користувача в систему. Докладніше про цей метод:


{{#ref}}
../../generic-hacking/archive-extraction-path-traversal.md
{{#endref}}



## <span class="translation-source-anchor" id="registry"></span>Реєстр

> [!TIP]
> [Примітка звідси](https://answers.microsoft.com/en-us/windows/forum/all/delete-registry-key/d425ae37-9dcc-4867-b49c-723dcd15147f): запис реєстру **Wow6432Node** вказує на те, що ви використовуєте 64-розрядну версію Windows. Операційна система використовує цей розділ, щоб відображати окреме представлення HKEY_LOCAL_MACHINE\SOFTWARE для 32-розрядних програм, які працюють у 64-розрядних версіях Windows.

### <span class="translation-source-anchor" id="runs"></span>Запуск

**Загальновідомі** записи AutoRun у реєстрі:

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Wow6432Npde\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Runonce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunonceEx`

Розділи реєстру з назвами **Run** і **RunOnce** призначені для автоматичного запуску програм щоразу, коли користувач входить у систему. Довжина командного рядка, заданого як значення даних ключа, не може перевищувати 260 символів.<sup>[[2]](#references)</sup>

**Запуск служб** (можна керувати автоматичним запуском служб під час завантаження):

- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`

**RunOnceEx:**

- `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnceEx`
- `HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx`

У Windows Vista та новіших версіях розділи реєстру **Run** і **RunOnce** не створюються автоматично. Записи в цих розділах можуть безпосередньо запускати програми або вказувати їх як залежності. Наприклад, щоб завантажити DLL-файл під час входу в систему, можна скористатися розділом реєстру **RunOnceEx** разом із ключем «Depend». Це демонструє додавання запису реєстру для виконання «C:\temp\evil.dll» під час запуску системи:<sup>[[2]](#references)</sup>

```
reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\0001\\Depend /v 1 /d "C:\\temp\\evil.dll"
```

> [!TIP]
> **Експлойт 1**: Якщо ви можете записувати дані в будь-який із зазначених розділів реєстру в **HKLM** , ви можете підвищити привілеї, коли ввійде інший користувач.

> [!TIP]
> **Експлойт 2**: Якщо ви можете перезаписати будь-який із бінарних файлів, указаних у будь-якому з розділів реєстру в **HKLM** , ви можете підмінити цей файл бекдором, який запуститься, коли ввійде інший користувач, і підвищити привілеї.

```bash
#CMD
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE

reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Wow5432Node\Microsoft\Windows\CurrentVersion\RunServices

reg query HKLM\Software\Microsoft\Windows\RunOnceEx
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx

#PowerShell
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
```

### <span class="translation-source-anchor" id="startup-path"></span>Шлях до папки автозапуску

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`

Ярлики, розміщені в папці **Startup** , автоматично запускають служби або програми під час входу користувача в систему чи перезавантаження системи. Розташування папки **Startup** визначається в реєстрі для областей **Local Machine** і **Current User** . Отже, будь-який ярлик, доданий у зазначені розташування **Startup** , забезпечить запуск пов’язаної служби або програми після входу в систему чи перезавантаження, що є простим способом налаштувати автоматичний запуск програм.<sup>[[1]](#references)[[2]](#references)</sup>

> [!TIP]
> Якщо ви можете змінити будь-яку папку \[User] Shell Folder у **HKLM**, то зможете вказати папку, яку контролюєте, і розмістити там бекдор, що запускатиметься щоразу, коли користувач входить у систему, підвищуючи ваші привілеї.

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"

Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
```

### <span class="translation-source-anchor" id="userinitmprlogonscript"></span>Сценарій входу UserInitMprLogonScript

- `HKCU\Environment\UserInitMprLogonScript`

Це значення реєстру для окремого користувача може вказувати на сценарій або команду, які виконуються під час входу цього користувача в систему. Це переважно примітив **закріплення** , оскільки він виконується лише в контексті відповідного користувача, але його все одно варто перевіряти під час аналізу після експлуатації та перевірок автозапуску.<sup>[[3]](#references)[[6]](#references)[[7]](#references)</sup>

> [!TIP]
> Якщо ви можете змінити це значення для поточного користувача, ви зможете повторно запускати виконання під час наступного інтерактивного входу без прав адміністратора. Якщо ви можете змінити його у вулику реєстру іншого користувача, то можете отримати можливість виконання коду, коли цей користувач увійде в систему.

```bash
reg query "HKCU\Environment" /v "UserInitMprLogonScript"
reg add "HKCU\Environment" /v "UserInitMprLogonScript" /t REG_SZ /d "C:\Users\Public\logon.bat" /f
reg delete "HKCU\Environment" /v "UserInitMprLogonScript" /f

Get-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
Set-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript" -Value 'C:\Users\Public\logon.bat'
Remove-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
```

Notes:

- Віддавайте перевагу повним шляхам до файлів запуску `.bat`, `.cmd`, `.ps1` або інших, які вже доступні для читання цільовому користувачу.
- Це зберігається після виходу із системи та перезавантаження, доки значення не буде видалено.
- На відміну від `HKLM\...\Run`, це **не** надає підвищених прав саме по собі; це механізм закріплення в межах користувача.

### <span class="translation-source-anchor" id="winlogon-keys"></span>Розділи реєстру Winlogon

`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`

Зазвичай ключ **Userinit** має значення **userinit.exe**. Однак, якщо цей ключ змінити, указаний виконуваний файл також запускатиметься **Winlogon** під час входу користувача в систему. Так само ключ **Shell** має вказувати на **explorer.exe** — стандартну оболонку Windows.<sup>[[1]](#references)</sup>

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Userinit"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Shell"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Userinit"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Shell"
```

> [!TIP]
> Якщо ви можете перезаписати значення реєстру або двійковий файл, то зможете підвищити привілеї.

### <span class="translation-source-anchor" id="policy-settings"></span>Параметри політики

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`

Перевірте ключ **Run** .

```bash
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
```

### <span class="translation-source-anchor" id="alternateshell"></span>Альтернативна оболонка

### <span class="translation-source-anchor" id="changing-the-safe-mode-command-prompt"></span>Зміна командного рядка в безпечному режимі

У реєстрі Windows, у розділі `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot`, є значення **`AlternateShell`** , для якого за замовчуванням задано `cmd.exe`. Це означає, що під час запуску, якщо вибрати «Безпечний режим із командним рядком» (натиснувши F8), використовуватиметься `cmd.exe`. Однак можна налаштувати комп’ютер на автоматичний запуск у цьому режимі, не натискаючи F8 і не вибираючи його вручну.

Дії для створення варіанта завантаження з автоматичним запуском у «Безпечному режимі з командним рядком»:<sup>[[5]](#references)</sup>

1. Змініть атрибути файлу `boot.ini`, щоб зняти прапорці «лише для читання», «системний» і «прихований»: `attrib c:\boot.ini -r -s -h`
2. Відкрийте файл `boot.ini` для редагування.
3. Додайте рядок на зразок: `multi(0)disk(0)rdisk(0)partition(1)\WINDOWS="Microsoft Windows XP Professional" /fastdetect /SAFEBOOT:MINIMAL(ALTERNATESHELL)`
4. Збережіть зміни у файлі `boot.ini`.
5. Відновіть початкові атрибути файлу: `attrib c:\boot.ini +r +s +h`

- **Експлойт 1:** Зміна ключа реєстру **AlternateShell** дає змогу налаштувати власну командну оболонку, що потенційно може використовуватися для несанкціонованого доступу.
- **Експлойт 2 (права на запис у PATH):** Наявність прав на запис у будь-якій частині змінної системи **PATH** , особливо перед `C:\Windows\system32`, дає змогу виконати власний файл `cmd.exe`, який може стати бекдором, якщо систему запустити в безпечному режимі.
- **Експлойт 3 (права на запис у PATH і boot.ini):** Можливість запису до `boot.ini` дає змогу налаштувати автоматичний запуск у безпечному режимі, що полегшує несанкціонований доступ під час наступного перезавантаження.

Щоб перевірити поточне значення **AlternateShell** , скористайтеся такими командами:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot /v AlternateShell
Get-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot' -Name 'AlternateShell'
```

### <span class="translation-source-anchor" id="installed-component"></span>Установлений компонент

Active Setup — це функція Windows, яка **запускається до повного завантаження середовища робочого стола**. Вона надає пріоритет виконанню певних команд, які мають завершитися до продовження входу користувача в систему. Цей процес відбувається ще до запуску інших елементів автозавантаження, наприклад тих, що містяться в розділах реєстру Run або RunOnce.

Керування Active Setup здійснюється за допомогою таких розділів реєстру:

- `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`

У цих розділах є різні підрозділи, кожен із яких відповідає певному компоненту. Особливий інтерес становлять такі значення ключів:

- **Встановлено:**
  - Значення `0` означає, що команда компонента не виконуватиметься.
  - Значення `1` означає, що команда виконуватиметься один раз для кожного користувача. Така поведінка є типовою, якщо значення `IsInstalled` відсутнє.
- **StubPath:** визначає команду, яку має виконати Active Setup. Це може бути будь-який коректний командний рядок, наприклад запуск `notepad`.

**Відомості про безпеку:**

- Зміна або запис до ключа, у якому для **`IsInstalled`** встановлено значення `"1"`, а для **`StubPath`** задано конкретне значення, може призвести до несанкціонованого виконання команд і потенційного підвищення привілеїв.
- Зміна двійкового файлу, на який посилається будь-яке значення **`StubPath`** , також може призвести до підвищення привілеїв за наявності достатніх дозволів.

Щоб перевірити конфігурації **`StubPath`** компонентів Active Setup, можна скористатися такими командами:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
```

### <span class="translation-source-anchor" id="browser-helper-objects"></span>Допоміжні об’єкти браузера

### <span class="translation-source-anchor" id="overview-of-browser-helper-objects-bhos"></span>Огляд допоміжних об’єктів браузера (BHO)

Допоміжні об’єкти браузера (BHO) — це модулі DLL, які додають додаткові функції до Microsoft Internet Explorer. Вони завантажуються в Internet Explorer і Провідник Windows під час кожного запуску. Однак їх виконання можна заблокувати, встановивши для ключа **NoExplorer** значення 1, щоб вони не завантажувалися в екземплярах Провідника Windows.<sup>[[1]](#references)</sup>

BHO сумісні з Windows 10 через Internet Explorer 11, але не підтримуються в Microsoft Edge — браузері за замовчуванням у новіших версіях Windows.

Щоб переглянути зареєстровані в системі BHO, можна перевірити такі розділи реєстру:

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`

Кожен BHO представлений у реєстрі своїм **CLSID** , який слугує унікальним ідентифікатором. Докладні відомості про кожен CLSID можна знайти в `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`.

Для пошуку BHO у реєстрі можна скористатися такими командами:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
```

### <span class="translation-source-anchor" id="internet-explorer-extensions"></span>Розширення Internet Explorer

- `HKLM\Software\Microsoft\Internet Explorer\Extensions`
- `HKLM\Software\Wow6432Node\Microsoft\Internet Explorer\Extensions`

Зверніть увагу: у реєстрі буде створено по одному новому запису для кожної DLL, і цей запис буде представлений значенням **CLSID**. Відомості про CLSID можна знайти в `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`

### <span class="translation-source-anchor" id="font-drivers"></span>Драйвери шрифтів

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers`

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers"
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers'
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers'
```

### <span class="translation-source-anchor" id="open-command"></span>Команда «Відкрити»

- `HKLM\SOFTWARE\Classes\htmlfile\shell\open\command`
- `HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command`

```bash
reg query "HKLM\SOFTWARE\Classes\htmlfile\shell\open\command" /v ""
reg query "HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command" /v ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Classes\htmlfile\shell\open\command' -Name ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command' -Name ""
```

### <span class="translation-source-anchor" id="context-menu-com-handlers"></span>Обробники контекстного меню COM

Обробники контекстного меню Провідника — це розширення оболонки, зареєстровані в таких розділах, як `HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers` і `HKLM\SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers`. Значення за замовчуванням обробника, а іноді й назва його розділу, — це CLSID. Перейдіть за цим CLSID до `HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32`; значення за замовчуванням указує назву DLL, що завантажується під час виклику обробника.

```powershell
reg query "HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers" /s
reg query "HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32" /ve
Get-Acl 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32' |
  Select-Object -ExpandProperty Access
```

Перевірте обидва представлення реєстру: 32- і 64-розрядне. `HKCR` об’єднує реєстрації класів для користувача й усього комп’ютера, тому перевірте, який саме базовий розділ буде використано процесом. Якщо обліковий запис із низьким рівнем привілеїв може змінити машинне значення `InprocServer32`, він може перенаправити процес із вищими привілеями до іншої DLL, але для підвищення привілеїв потрібно, щоб цей процес викликав обробник. Шлях до DLL, доступний для запису, може створювати подібний ризик, навіть якщо саме значення реєстру захищене.

### <span class="translation-source-anchor" id="image-file-execution-options"></span>Параметри виконання файлів зображень

```
HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options
HKLM\Software\Microsoft\Wow6432Node\Windows NT\CurrentVersion\Image File Execution Options
```

## SysInternals

Зверніть увагу: **усі місця, де можна знайти програми автозапуску, уже перевіряє**[ **winpeas.exe**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS/winPEASexe). Однак, щоб отримати **повніший список файлів, що запускаються автоматично** , можна скористатися [autoruns ](https://docs.microsoft.com/en-us/sysinternals/downloads/autoruns)від Sysinternals:

```
autorunsc.exe -m -nobanner -a * -ct /accepteula
```

## <span class="translation-source-anchor" id="more"></span>Докладніше

**Дізнайтеся більше про інші механізми автозапуску, зокрема в реєстрі:** [**https://www.microsoftpressstore.com/articles/article.aspx?p=2762082\&seqNum=2**](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Поширені механізми закріплення шкідливого програмного забезпечення в системі](https://resources.infosecinstitute.com/common-malware-persistence-mechanisms/#gref)
- [2] [MITRE ATT&CK T1547.001 — Автоматичне виконання під час завантаження або входу: ключі Run реєстру / папка автозавантаження](https://attack.mitre.org/techniques/T1547/001/)
- [3] [MITRE ATT&CK T1037.001 — Сценарії ініціалізації під час завантаження або входу: сценарій входу (Windows)](https://attack.mitre.org/techniques/T1037/001/)
- [4] [Autoruns — категорії автозапуску (усунення несправностей за допомогою засобів Windows Sysinternals, 2-ге видання)](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)
- [5] [Як додати параметр завантаження, який запускає альтернативну оболонку?](https://www.itprotoday.com/cloud-computing/how-can-i-add-boot-option-starts-alternate-shell)
- [6] [Підсумки Metasploit 04/03/2026](https://www.rapid7.com/blog/post/pt-metasploit-wrap-up-04-03-2026)
- [7] [PR № 21032 у Metasploit – windows/persistence/userinit_mpr_logon_script](https://github.com/rapid7/metasploit-framework/pull/21032)
- [8] [Microsoft Learn – Контексти безпеки для завдань](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)

{{#include ../../banners/hacktricks-training.md}}
