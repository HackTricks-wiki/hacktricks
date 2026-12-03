# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound та інші інструменти переліку Active Directory

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> ПРИМІТКА: На цій сторінці зібрано деякі найкорисніші утиліти для **переліку** та **візуалізації** зв’язків Active Directory. Щоб збирати дані через прихований канал **Active Directory Web Services (ADWS)** , див. посилання вище.

---

## AD Explorer

[AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) (Sysinternals) — це розширений **переглядач і редактор AD** , який дає змогу:

* переглядати дерево каталогу в графічному інтерфейсі
* редагувати атрибути об’єктів і дескриптори безпеки
* створювати знімки та порівнювати їх для офлайн-аналізу

### <span class="translation-source-anchor" id="quick-usage"></span>Швидкий початок роботи

1. Запустіть інструмент і під’єднайтеся до `dc01.corp.local` за допомогою будь-яких облікових даних домену.
2. Створіть офлайн-знімок через `File ➜ Create Snapshot`.
3. Порівняйте два знімки за допомогою `File ➜ Compare`, щоб виявити зміни в дозволах.

---

## ADRecon

[ADRecon](https://github.com/adrecon/ADRecon) збирає велику кількість артефактів домену (ACL, GPO, довірчі відносини, шаблони CA…) і створює **звіт Excel**.

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound (візуалізація графів)

[BloodHound](https://github.com/SpecterOps/BloodHound) використовує теорію графів, щоб виявляти приховані зв’язки привілеїв у локальному AD, Entra ID та будь-яких додаткових даних про поверхню атаки, які ви завантажите через OpenGraph.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>Розгортання (Docker CE)

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>Збирачі даних

* `SharpHound.exe` / `Invoke-BloodHound` — нативний варіант або варіант для PowerShell
* `RustHound-CE` — кросплатформний збирач CE для Linux, macOS і Windows
* `NetExec --bloodhound` — швидкий збір даних через LDAP із Linux
* `AzureHound` — перелік Entra ID
* **SoaPy + BOFHound** — збір даних через ADWS (див. посилання вище)

> У BloodHound CE `v8+` формат вихідних даних збирача змінився з появою OpenGraph. Після оновлення зі застарілої версії BloodHound або старішої інсталяції CE повторно виконайте виявлення за допомогою актуальних збирачів, перш ніж імпортувати дані.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>Поширені режими SharpHound

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

Збирачі формують JSON, який завантажується через графічний інтерфейс BloodHound.

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>SharpHound із Windows-хоста, не приєднаного до домену

Якщо ваша операторська віртуальна машина не приєднана до цільового домену, налаштуйте DNS на контролер домену (DC), запустіть оболонку в режимі **лише мережі** , переконайтеся, що бачите `SYSVOL`/`NETLOGON` на контролері домену, а потім виконайте збір даних із віддаленого домену:

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

Це зручно для тимчасових проміжних вузлів або робочих станцій операторів, які не слід приєднувати до домену.

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Кросплатформний збір даних у Linux/macOS

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

`RustHound-CE` — хороший варіант за замовчуванням, якщо потрібен сумісний із CE результат із хоста не під керуванням Windows.<sup>[[2]](#references)</sup> `NetExec` зручний, якщо ви вже використовуєте його для перевірки LDAP або перебору облікових даних і хочете швидко імпортувати граф. Для наборів даних поза AD можливості BloodHound OpenGraph можна розширити за допомогою таких збирачів, як [ShareHound](../../network-services-pentesting/pentesting-smb/README.md).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder (визначення пріоритетності шляхів в OpenGraph)

[ADPathFinder](https://github.com/NetSPI/AD-PathFinder) доповнює BloodHound CE/OpenGraph, коли граф надто великий для ручного аналізу переходів. Замість того щоб лише з’ясовувати, чи може один суб’єкт дістатися до однієї цілі, він обчислює найкоротші шляхи від багатьох користувачів і комп’ютерів із низькими привілеями до цінних об’єктів, групує шляхи, що використовують спільні ребра, і виявляє спільну критичну точку, усунення якої слід поставити на перше місце.<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

Після імпорту даних `MSSQLHound` і `ConfigManBearPig` один результат може охоплювати [AD CS](ad-certificates.md), [зловживання AD через MSSQL](abusing-ad-mssql.md), і [шляхи атак через SCCM](sccm-management-point-relay-sql-policy-secrets.md), замість того щоб розглядати їх як окремі зачіпки.<sup>[[4]](#references)</sup> Приклад спільного шляху:

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- Відстежуйте **ефективний контекст безпеки** на кожному ребрі. Шлях стає критичним для домену щойно один із переходів виконується від імені привілейованого доменного облікового запису, навіть якщо починався зі звичайного користувача.
- Згруповані результати ідеально підходять для **усунення критичних точок**: скасування одного дозволу на імперсонацію SQL, довіри до зв’язаного сервера, шляху зловживання шаблоном сертифіката або призначення SCCM може водночас усунути багато найкоротших шляхів.
- Переглядайте пріоритетність результатів із рівнем «середній», враховуючи **контекст графа**. Вимкнений SMB signing, доступність WebClient, помилки делегування або SQL-сервери, вразливі до ретрансляції NTLM, заслуговують на вищий пріоритет, якщо зі скомпрометованого вузла є подальші шляхи до адміністраторів домену, контролерів домену, центрів сертифікації або серверів сайтів SCCM.
- Якщо у вас також є результат `NTDS.dit` і файл potfile для hashcat, параметр `--pwd` зіставляє зламані паролі з властивостями BloodHound, щоб ви могли швидко відрізнити звичайне повторне використання паролів від зламаних облікових даних привілейованих облікових записів, придатних для Kerberoasting або AS-REP roasting, чи пов’язаних зі шляхами атак.

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>Збір даних про привілеї та права входу

**Привілеї маркера** Windows (наприклад, `SeBackupPrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`) можуть обходити перевірки DACL, тож їхнє зіставлення в масштабах домену виявляє локальні шляхи підвищення привілеїв, яких не видно на графах, побудованих лише на ACL. **Права входу** (`SeInteractiveLogonRight`, `SeRemoteInteractiveLogonRight`, `SeNetworkLogonRight`, `SeServiceLogonRight`, `SeBatchLogonRight` та відповідні їм права `SeDeny*`) застосовуються LSA ще до створення маркера, а заборони мають вищий пріоритет, тому ці права суттєво обмежують латеральне переміщення (вхід через RDP/SMB, заплановане завдання або службу).<sup>[[3]](#references)</sup>

За можливості **запускайте збирачі з підвищеними правами** : UAC створює відфільтрований маркер для інтерактивних адміністраторів (через `NtFilterToken`), вилучаючи чутливі привілеї та позначаючи SID адміністраторів як deny-only. Якщо перераховувати привілеї з оболонки без підвищених прав, важливі привілеї будуть невидимі, а BloodHound не завантажить відповідні ребра.<sup>[[3]](#references)</sup>

Тепер доступні дві взаємодоповнювальні стратегії збору даних за допомогою SharpHound:<sup>[[3]](#references)</sup>

- **Аналіз GPO/SYSVOL (прихований, з низькими привілеями):**
  1. Перелічіть GPO через LDAP (`(objectCategory=groupPolicyContainer)`) і прочитайте значення `gPCFileSysPath` для кожного.
  2. Отримайте з SYSVOL файл `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf` і проаналізуйте розділ `[Privilege Rights]`, у якому назви привілеїв і прав входу зіставляються з SID.
  3. Визначте зв’язки GPO через `gPLink` для OU, сайтів і доменів, перелічіть комп’ютери у зв’язаних контейнерах і призначте ці права відповідним машинам.
  4. Перевага: працює зі звичайним користувачем і не привертає уваги; недолік: показує лише права, призначені через GPO (локальні налаштування не враховуються).

- **Перелічення через LSA RPC (шумне, точне):**
  - Маючи локальні права адміністратора на цільовому комп’ютері, відкрийте локальну політику безпеки та викличте `LsaEnumerateAccountsWithUserRight` для кожного привілею чи права входу, щоб перелічити призначені суб’єкти через RPC.
  - Перевага: виявляє права, призначені локально або поза GPO; недолік: помітний мережевий трафік і потреба в правах адміністратора на кожному хості.

**Приклад шляху зловживання, виявленого завдяки цим зв’язкам:** `CanRDP` ➜ хост, де ваш користувач також має `SeBackupPrivilege` ➜ запустіть оболонку з підвищеними привілеями, щоб уникнути відфільтрованих токенів ➜ скористайтеся семантикою резервного копіювання, щоб прочитати вулики `SAM` і `SYSTEM` попри обмежувальні DACL ➜ вивантажте їх і запустіть `secretsdump.py` офлайн, щоб отримати NT-хеш локального облікового запису адміністратора для горизонтального переміщення чи підвищення привілеїв.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>Пріоритизація Kerberoasting за допомогою BloodHound

Використовуйте контекст графа, щоб цілеспрямовано визначати цілі для Kerberoasting:

1. Зберіть дані один раз за допомогою колектора, сумісного з ADWS, і працюйте офлайн:
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. Імпортуйте ZIP-файл, позначте скомпрометований суб’єкт як контрольований і запустіть вбудовані запити (*Користувачі, вразливі до Kerberoasting*, *Найкоротші шляхи до адміністраторів домену*), щоб виявити облікові записи SPN із правами адміністратора чи доступом до інфраструктури.
3. Пріоритизуйте SPN за масштабом потенційної шкоди; перед зламом перевірте `pwdLastSet`, `lastLogon` і дозволені типи шифрування.
4. Запитуйте лише вибрані квитки, зламуйте їх офлайн, а потім повторно опитайте BloodHound із новими правами доступу:
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r) перелічує **об’єкти групової політики** та виявляє помилки конфігурації.

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/) перевіряє **стан** Active Directory і генерує HTML-звіт з оцінкою ризиків.

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [BloodHound Community Edition v8 запускається з OpenGraph: шляхи атак на ідентифікаційні дані за межами Active Directory та Entra ID](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [Поза межами ACL: зіставлення шляхів підвищення привілеїв у Windows за допомогою BloodHound](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder: зіставлення шляхів атак OpenGraph у BloodHound CE](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
