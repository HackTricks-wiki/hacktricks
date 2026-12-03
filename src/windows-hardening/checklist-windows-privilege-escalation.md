# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>Чекліст — локальне підвищення привілеїв у Windows

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Найкращий інструмент для пошуку векторів локального підвищення привілеїв у Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[Інформація про систему](windows-local-privilege-escalation/index.html#system-info)

- [ ] Отримати [**відомості про систему**](windows-local-privilege-escalation/index.html#system-info)
- [ ] Пошук **ядра** [**експлойтів за допомогою скриптів**](windows-local-privilege-escalation/index.html#version-exploits)
- [ ] Використати **Google для пошуку** **експлойтів** ядра
- [ ] Використати **searchsploit для пошуку** **експлойтів** ядра
- [ ] Цікаві відомості в [**змінних середовища**](windows-local-privilege-escalation/index.html#environment)?
- [ ] Паролі в [**журналі PowerShell**](windows-local-privilege-escalation/index.html#powershell-history)?
- [ ] Цікаві відомості в [**параметрах Інтернету**](windows-local-privilege-escalation/index.html#internet-settings)?
- [ ] [**Диски**](windows-local-privilege-escalation/index.html#drives)?
- [ ] [**Експлойт WSUS**](windows-local-privilege-escalation/index.html#wsus)?
- [ ] [**Агенти сторонніх розробників з автоматичним оновленням / зловживання IPC**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)?

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[Перевірка журналювання й антивірусного захисту](windows-local-privilege-escalation/index.html#enumeration)

- [ ] Перевірити параметри [**аудиту** ](windows-local-privilege-escalation/index.html#audit-settings)та [**WEF** ](windows-local-privilege-escalation/index.html#wef)
- [ ] Перевірити [**LAPS**](windows-local-privilege-escalation/index.html#laps)
- [ ] Перевірити, чи активний [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)
- [ ] [**Захист LSA**](windows-local-privilege-escalation/index.html#lsa-protection)?
- [ ] [**Захист облікових даних**](windows-local-privilege-escalation/index.html#credentials-guard)[?](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**Кешовані облікові дані**](windows-local-privilege-escalation/index.html#cached-credentials)?
- [ ] Перевірити наявність [**антивірусу**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md)
- [ ] [**Політика AppLocker**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)?
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**Захист адміністратора / непомітне підвищення прав через UIAccess**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**Поширення параметрів реєстру спеціальних можливостей Secure Desktop (RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**Привілеї користувача**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Перевірте [**поточні** **привілеї** користувача](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Ви [**входите до привілейованої групи**](windows-local-privilege-escalation/index.html#privileged-groups)?
- [ ] Перевірте, чи [наявні ці привілеї в поточному токені](windows-local-privilege-escalation/access-tokens.md), навіть якщо вони позначені як **Вимкнено**: **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. Вимкнений привілей можна ввімкнути, лише якщо він уже є в токені.<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] Перевірте наявність [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md) як права на обслуговування томів. Саме по собі це не надає доступу для читання необроблених даних тому; для відкриття диска або тому також потрібні окремі дозволи.<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**Сеанси користувачів**](windows-local-privilege-escalation/index.html#logged-users-sessions)?
- [ ] Перевірте[ **домашні каталоги користувачів**](windows-local-privilege-escalation/index.html#home-folders) (доступ?)
- [ ] Перевірте [**політику паролів**](windows-local-privilege-escalation/index.html#password-policy)
- [ ] Що[ **міститься в буфері обміну**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard)?

### <span class="translation-source-anchor" id="network"></span>[Мережа](windows-local-privilege-escalation/index.html#network)

- [ ] Перевірте **поточну** [**мережеву** **інформацію**](windows-local-privilege-escalation/index.html#network)
- [ ] Перевірте **приховані локальні служби** , доступ до яких ззовні обмежено

### <span class="translation-source-anchor" id="running-processes"></span>[Запущені процеси](windows-local-privilege-escalation/index.html#running-processes)

- [ ] Двійкові файли процесів [**і права доступу до файлів і папок**](windows-local-privilege-escalation/index.html#file-and-folder-permissions)
- [ ] [**Пошук паролів у пам’яті**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**Незахищені графічні програми**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] Викрадіть облікові дані за допомогою **цікавих процесів** через `ProcDump.exe`? (firefox, chrome тощо...)

### <span class="translation-source-anchor" id="services"></span>[Служби](windows-local-privilege-escalation/index.html#services)

- [ ] [Чи можете ви **змінити будь-яку службу**?](windows-local-privilege-escalation/index.html#permissions)
- [ ] [Чи можете ви **змінити** **двійковий файл** , який **виконується** будь-якою **службою**?](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [Чи можете ви **змінити** **реєстр** будь-якої **служби**?](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [Чи можете ви скористатися будь-яким **шляхом до двійкового файла служби без лапок** **шляхом**?](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [Тригери служб: перелічувати й запускати служби з підвищеними привілеями](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**Програми**](windows-local-privilege-escalation/index.html#applications)

- [ ] **Права на запис** [**установлених програм**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**Програми автозапуску**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **Вразливі** [**драйвери**](windows-local-privilege-escalation/index.html#drivers)

### <span class="translation-source-anchor" id="dll-hijacking"></span>[Перехоплення DLL](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] Чи можете ви **записувати в будь-яку папку в PATH**?
- [ ] Чи є відомі двійкові файли служб, які **намагаються завантажити неіснуючу DLL**?
- [ ] Чи можете ви **записувати** у будь-яку **папку з двійковими файлами**?

### <span class="translation-source-anchor" id="network-1"></span>[Мережа](windows-local-privilege-escalation/index.html#network)

- [ ] Перелічіть мережеві ресурси (спільні папки, інтерфейси, маршрути, сусіди тощо)
- [ ] Особливу увагу зверніть на мережеві служби, що прослуховують localhost (127.0.0.1)

### <span class="translation-source-anchor" id="windows-credentials"></span>[Облікові дані Windows](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)облікові дані
- [ ] [**Сховище Windows**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault) — облікові дані, якими можна скористатися?
- [ ] Цікаві [**облікові дані DPAPI**](windows-local-privilege-escalation/index.html#dpapi)?
- [ ] Паролі збережених [**мереж Wi-Fi**](windows-local-privilege-escalation/index.html#wifi)?
- [ ] Цікава інформація у [**збережених підключеннях RDP**](windows-local-privilege-escalation/index.html#saved-rdp-connections)?
- [ ] Паролі у [**нещодавно виконаних командах**](windows-local-privilege-escalation/index.html#recently-run-commands)?
- [ ] Паролі в [**Диспетчері облікових даних віддаленого робочого стола**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager)?
- [ ] [**AppCmd.exe** існує](windows-local-privilege-escalation/index.html#appcmd-exe)? Облікові дані?
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)? Завантаження DLL збоку?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[Файли та реєстр (облікові дані)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**Облікові дані**](windows-local-privilege-escalation/index.html#putty-creds) **та** [**Ключі хостів SSH**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] [**Ключі SSH у реєстрі**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)?
- [ ] Паролі у [**файлах автоматичного встановлення**](windows-local-privilege-escalation/index.html#unattended-files)?
- [ ] Є резервна копія [**SAM і SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups)?
- [ ] Якщо доступ до дескриптора необробленого тому для читання дозволено окремо, оцініть можливий витік `SAM`, `SYSTEM`, матеріалів DPAPI та `MachineKeys`; не робіть висновок про наявність такого доступу лише на підставі **SeManageVolumePrivilege** .<sup>[[5]](#references)</sup>
- [ ] [**Хмарні облікові дані**](windows-local-privilege-escalation/index.html#cloud-credentials)?
- [ ] Файл [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml)?
- [ ] [**Кешований пароль GPP**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)?
- [ ] Пароль у [**файлі конфігурації IIS Web**](windows-local-privilege-escalation/index.html#iis-web-config)?
- [ ] Цікава інформація у [**веб** **журналах**](windows-local-privilege-escalation/index.html#logs)?
- [ ] Хочете [**попросити користувача надати облікові дані**](windows-local-privilege-escalation/index.html#ask-for-credentials)?
- [ ] Цікаві [**файли в кошику**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin)?
- [ ] Інші [**розділи реєстру з обліковими даними**](windows-local-privilege-escalation/index.html#inside-the-registry)?
- [ ] У [**даних браузера**](windows-local-privilege-escalation/index.html#browsers-history) (бази даних, історія, закладки тощо)?
- [ ] [**Загальний пошук паролів**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry) у файлах і реєстрі
- [ ] [**Інструменти**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords) для автоматичного пошуку паролів

### <span class="translation-source-anchor" id="leaked-handlers"></span>[Витік дескрипторів](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] Чи маєте ви доступ до будь-якого дескриптора процесу, запущеного адміністратором?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[Імперсонація клієнта каналу](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] Перевірте, чи можете ви цим скористатися



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Project Zero — обхід захисту адміністратора через зловживання UI Access](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec — RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft — привілеї](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft — зміна привілеїв у маркері](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft — CreateFile для фізичних дисків і томів](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft — керування привілеями у файловій системі](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
