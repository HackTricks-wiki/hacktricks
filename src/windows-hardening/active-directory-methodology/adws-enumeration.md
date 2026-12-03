# <span class="translation-source-anchor" id="active-directory-web-services-adws-enumeration--stealth-collection"></span>Перелічення Active Directory Web Services (ADWS) і прихований збір даних

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-adws"></span>Що таке ADWS?

Active Directory Web Services (ADWS) **увімкнено за замовчуванням на кожному контролері домену, починаючи з Windows Server 2008 R2** ; служба прослуховує порт TCP **9389**.  Попри назву, **HTTP тут не використовується**. Натомість служба надає доступ до даних у стилі LDAP через стек пропрієтарних протоколів фреймування .NET:<sup>[[1]](#references)[[6]](#references)[[7]](#references)</sup>

* MC-NBFX → MC-NBFSE → MS-NNS → MC-NMF

Оскільки трафік інкапсульовано в ці двійкові SOAP-фрейми й передається через незвичний порт, **перелік об’єктів через ADWS набагато рідше перевіряють, фільтрують або виявляють за сигнатурами, ніж класичний трафік LDAP через порти 389 і 636**. Для операторів це означає:<sup>[[1]](#references)[[7]](#references)</sup>

* Прихованіша розвідка — сині команди часто зосереджуються на LDAP-запитах.
* Можливість збирати дані з **хостів не під керуванням Windows (Linux, macOS)** , тунелюючи 9389/TCP через SOCKS-проксі.
* Ті самі дані, які можна отримати через LDAP (користувачі, групи, ACL, схема тощо), і можливість виконувати **записи** (наприклад, `msDs-AllowedToActOnBehalfOfOtherIdentity` для **RBCD**).

Взаємодія з ADWS реалізована через WS-Enumeration: кожен запит починається з повідомлення `Enumerate`, яке задає фільтр/атрибути LDAP і повертає GUID `EnumerationContext`, після чого надсилається одне або кілька повідомлень `Pull`, що передають результати порціями до визначеного сервером обсягу.<sup>[[7]](#references)</sup> Контексти стають недійсними приблизно через 30 хвилин, тому інструментам потрібно або отримувати результати сторінками, або розбивати фільтри (запити за префіксами CN), щоб не втратити стан.<sup>[[8]](#references)</sup> Під час запиту дескрипторів безпеки вкажіть керівний елемент `LDAP_SERVER_SD_FLAGS_OID`, щоб не отримувати SACL, інакше ADWS просто вилучить атрибут `nTSecurityDescriptor` із SOAP-відповіді.

> ПРИМІТКА: ADWS також використовують багато засобів RSAT із графічним інтерфейсом і PowerShell, тож цей трафік може не відрізнятися від легітимної адміністративної активності.

## <span class="translation-source-anchor" id="soapy--native-python-client"></span>SoaPy — клієнт на Python

[SoaPy](https://github.com/logangoins/soapy) — це **повна реалізація стеку протоколів ADWS на чистому Python**. Він формує фрейми NBFX/NBFSE/NNS/NMF побайтно, даючи змогу збирати дані із Unix-подібних систем без використання середовища виконання .NET.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="key-features"></span>Основні можливості

* Підтримка **підключення через SOCKS-проксі** (корисно для імплантів C2).
* Точні пошукові фільтри, ідентичні LDAP `-q '(objectClass=user)'`.
* Цільові операції **запису** для RBCD, SPN, прапорців облікових записів і ключових облікових даних.<sup>[[2]](#references)</sup>
* Вивід SOAPy можна обробити за допомогою **BOFHound** та імпортувати в BloodHound.<sup>[[2]](#references)[[3]](#references)</sup>
* Прапорець `--parse` для зручного читання часових позначок і `userAccountControl`, коли потрібен зрозумілий людині формат.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="targeted-collection-flags--write-operations"></span>Прапорці цільового збору даних і операції запису

SoaPy містить підібрані параметри, що відтворюють найпоширеніші завдання пошуку через LDAP за допомогою ADWS: `--users`, `--computers`, `--groups`, `--spns`, `--asreproastable`, `--admins`, `--constrained`, `--unconstrained`, `--rbcds`, а також параметри `--query` / `--filter` для довільних запитів. Поєднуйте їх із примітивами запису, як-от `--rbcd <source>` (встановлює `msDs-AllowedToActOnBehalfOfOtherIdentity`), `--spn <service/cn>` (підготовка SPN для цільового Kerberoasting) і `--asrep` (встановлення прапорця `DONT_REQ_PREAUTH` у `userAccountControl`).<sup>[[2]](#references)</sup>

Приклад пошуку цільового SPN, який повертає лише `samAccountName` і `servicePrincipalName`:

```bash
SOAPy corp.local/alice:'Winter2025!'@dc01.corp.local \
      --spns -f samAccountName,servicePrincipalName --parse
```

Використайте той самий хост і облікові дані, щоб одразу застосувати результати: виведіть об’єкти, для яких уже налаштовано RBCD, за допомогою `--rbcds`, а потім застосуйте `--rbcd add --rbcd-source 'WEBSRV01$' --rbcd-target 'FILE01$'`, щоб підготувати ланцюжок делегування з обмеженням на основі ресурсів (див. [Делегування з обмеженням на основі ресурсів](resource-based-constrained-delegation.md), щоб дізнатися про повний шлях зловживання).<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="installation-operator-host"></span>Інсталяція (хост оператора)

Установіть актуальну версію CLI SOAPy з upstream-репозиторію; у Unix-подібних системах назва виконуваного файла чутлива до регістру.<sup>[[2]](#references)[[9]](#references)</sup>

```bash
pipx install git+https://github.com/logangoins/SOAPy
```

### <span class="translation-source-anchor" id="ticket-only-collection-through-a-socks-pivot"></span>Збір даних лише за квитком через SOCKS-півот

Якщо наявний доступ дає квиток Kerberos, але не пароль у відкритому вигляді, перетворіть квиток `.kirbi` на `ccache`, як описано в розділі [Pass the Ticket](pass-the-ticket.md), а потім укажіть цей кеш для SOAPy. Квиток для служби LDAP контролера домену можна використовувати в задокументованому робочому процесі SOAPy ADWS; спрямуйте через півот трафік і ADWS, і Kerberos.<sup>[[9]](#references)</sup>

```bash
KRB5CCNAME=ticket.ccache proxychains4 SOAPy -k \
  corp.local/alice@dc01.corp.local -q '(objectClass=computer)'
```

### <span class="translation-source-anchor" id="shadow-credentials-over-adws"></span>Тіньові облікові дані через ADWS

Якщо поточний принципал може записувати атрибут `msDS-KeyCredentialLink` цільового об’єкта, SOAPy може додати ключовий обліковий запис через ADWS і експортувати відповідний PFX. Для точкового видалення збережіть повернений DeviceID, а не очищайте весь атрибут. Використайте PFX для PKINIT, як описано в розділі [Тіньові облікові дані](acl-persistence-abuse/shadow-credentials.md).<sup>[[10]](#references)</sup>

```bash
SOAPy corp.local/alice:'<PASSWORD>'@dc01.corp.local \
  --shadow-creds add --shadow-target targetuser
# After use, remove only the DeviceID returned by the add action:
SOAPy corp.local/alice:'<PASSWORD>'@dc01.corp.local \
  --shadow-creds remove --shadow-target targetuser --device-id '<DEVICE_ID>'
```

## <span class="translation-source-anchor" id="adwsdomaindump--ldapdomaindump-over-adws-linuxwindows"></span>ADWSDomainDump — LDAPDomainDump через ADWS (Linux/Windows)

* Форк `ldapdomaindump`, у якому LDAP-запити замінено на виклики ADWS через TCP/9389, щоб зменшити кількість спрацьовувань на сигнатури LDAP.
* Спочатку перевіряє доступність порту 9389, якщо не вказано `--force` (пропускає перевірку, якщо сканування портів виявляється або фільтрується).
* У README зазначено успішний обхід Microsoft Defender for Endpoint і CrowdStrike Falcon під час тестування.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="installation"></span>Встановлення

```bash
pipx install .
```

### <span class="translation-source-anchor" id="usage"></span>Використання

```bash
adwsdomaindump -u 'thewoods.local\mathijs.verschuuren' -p 'password' -n 10.10.10.1 dc01.thewoods.local
```

У типових журналах виводяться перевірка доступності порту 9389, прив’язування ADWS і початок та завершення дампу:

```text
[*] Connecting to ADWS host...
[+] ADWS port 9389 is reachable
[*] Binding to ADWS host
[+] Bind OK
[*] Starting domain dump
[+] Domain dump finished
```

## <span class="translation-source-anchor" id="sopa---a-practical-client-for-adws-in-golang"></span>Sopa — практичний клієнт ADWS мовою Golang

Як і soapy, [sopa](https://github.com/Macmod/sopa) реалізує стек протоколу ADWS (MS-NNS + MC-NMF + SOAP) мовою Golang і надає прапорці командного рядка для виконання викликів ADWS, зокрема:<sup>[[5]](#references)</sup>

* **Пошук і отримання об’єктів** — `query` / `get`
* **Життєвий цикл об’єктів** — `create [user|computer|group|ou|container|custom]` і `delete`
* **Редагування атрибутів** — `attr [add|replace|delete]`
* **Керування обліковими записами** — `set-password` / `change-password`
* та інші, як-от `groups`, `members`, `optfeature`, `info [version|domain|forest|dcs]` тощо.

### <span class="translation-source-anchor" id="protocol-mapping-highlights"></span>Основні моменти зіставлення протоколів

* Пошук у стилі LDAP виконується через **WS-Enumeration** (`Enumerate` + `Pull`) із проєкцією атрибутів, керуванням областю пошуку (Base/OneLevel/Subtree) та пагінацією.
* Для отримання окремого об’єкта використовується **WS-Transfer** `Get`; для зміни атрибутів — `Put`; для видалення — `Delete`.
* Для створення вбудованих об’єктів використовується **WS-Transfer ResourceFactory**; для користувацьких — **IMDA AddRequest** , сформований на основі шаблонів YAML.
* Операції з паролями — це дії **MS-ADCAP** (`SetPassword`, `ChangePassword`).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="unauthenticated-metadata-discovery-mex"></span>Неавтентифіковане виявлення метаданих (mex)

ADWS надає доступ до WS-MetadataExchange без облікових даних — це швидкий спосіб перевірити доступність перед автентифікацією:<sup>[[5]](#references)</sup>

```bash
sopa mex --dc <DC>
```

### <span class="translation-source-anchor" id="dnsdc-discovery--kerberos-targeting-notes"></span>Примітки щодо виявлення DNS/DC і націлювання Kerberos

Sopa може знаходити DC через SRV, якщо параметр `--dc` не вказано, а `--domain` надано. Запити надсилаються в такому порядку, а ціллю стає запис із найвищим пріоритетом:<sup>[[5]](#references)</sup>

```text
_ldap._tcp.<domain>
_kerberos._tcp.<domain>
```

З практичного погляду, щоб уникнути збоїв у сегментованих середовищах, використовуйте резолвер, контрольований DC:

* Використовуйте `--dns <DC-IP>`, щоб **усі** запити SRV/PTR/прямого пошуку виконувалися через DNS-сервер DC.
* Використовуйте `--dns-tcp`, якщо UDP заблоковано або відповіді SRV завеликі.
* Якщо `--dc` — це IP-адреса, sopa завжди виконує **зворотний PTR** -запит: фільтру адреси ADWS `wsa:To` потрібне повне доменне ім’я навіть без Kerberos. Якщо зворотна зона відсутня, укажіть FQDN контролера домену безпосередньо.<sup>[[5]](#references)</sup>

Приклад (IP + Kerberos, примусове використання DNS через DC):

```bash
sopa info version --dc 192.168.1.10 --dns 192.168.1.10 -k --domain corp.local -u user -p pass
```

### <span class="translation-source-anchor" id="auth-material-options"></span>Варіанти даних автентифікації

Окрім паролів у відкритому вигляді, sopa підтримує **NT-хеші**, **AES-ключі Kerberos**, **ccache** і **сертифікати PKINIT** (PFX або PEM) для автентифікації ADWS. Під час використання `--aes-key`, `-c` (ccache) або параметрів на основі сертифікатів Kerberos використовується автоматично.<sup>[[5]](#references)</sup>

```bash
# NT hash
sopa --dc <DC> -d <DOMAIN> -u <USER> -H <NT_HASH> query --filter '(objectClass=user)'

# Kerberos ccache
sopa --dc <DC> -d <DOMAIN> -u <USER> -c <CCACHE> info domain
```

### <span class="translation-source-anchor" id="custom-object-creation-via-templates"></span>Створення користувацьких об’єктів за допомогою шаблонів

Для довільних класів об’єктів команда `create custom` використовує шаблон YAML, який відповідає IMDA `AddRequest`:<sup>[[5]](#references)</sup>

* `parentDN` і `rdn` визначають контейнер і відносне розрізнене ім’я.
* У `attributes[].name` можна вказувати `cn` або ім’я з простором імен, як-от `addata:cn`.
* `attributes[].type` приймає `string|int|bool|base64|hex` або явне значення `xsd:*`.
* **Не** додавайте `ad:relativeDistinguishedName` або `ad:container-hierarchy-parent`; sopa додає їх автоматично.
* Значення `hex` перетворюються на `xsd:base64Binary`; використовуйте `value: ""`, щоб задати порожні рядки.

## <span class="translation-source-anchor" id="soaphound--high-volume-adws-collection-windows"></span>SOAPHound — високопродуктивний збір даних ADWS (Windows)

[FalconForce SOAPHound](https://github.com/FalconForceTeam/SOAPHound) — це колектор .NET, який виконує всі взаємодії LDAP через ADWS і створює JSON, сумісний із BloodHound v4. Спочатку він створює повний кеш `objectSid`, `objectGUID`, `distinguishedName` і `objectClass` (`--buildcache`), а потім повторно використовує його під час високопродуктивних проходів `--bhdump`, `--certdump` (ADCS) або `--dnsdump` (інтегрована з AD DNS), тож із контролера домену передаються лише приблизно 35 критично важливих атрибутів. AutoSplit (`--autosplit --threshold <N>`) автоматично розбиває запити на частини за префіксом CN, щоб не перевищити 30-хвилинний час очікування EnumerationContext у великих лісах.<sup>[[8]](#references)</sup>

Типовий робочий процес на операторській віртуальній машині, приєднаній до домену:

```powershell
# Build cache (JSON map of every object SID/GUID)
SOAPHound.exe --buildcache -c C:\temp\corp-cache.json

# BloodHound collection in autosplit mode, skipping LAPS noise
SOAPHound.exe -c C:\temp\corp-cache.json --bhdump --autosplit --threshold 1200 --nolaps -o C:\temp\BH-output

# ADCS & DNS enrichment for ESC chains
SOAPHound.exe -c C:\temp\corp-cache.json --certdump -o C:\temp\BH-output
SOAPHound.exe --dnsdump -o C:\temp\dns-snapshot
```

Експортовані JSON-файли безпосередньо використовуються в робочих процесах SharpHound/BloodHound — ідеї подальшого побудування графів див. у [методології BloodHound](bloodhound.md). AutoSplit забезпечує стійкість SOAPHound у лісах із мільйонами об’єктів, зменшуючи кількість запитів порівняно зі знімками у стилі ADExplorer.

## <span class="translation-source-anchor" id="stealth-ad-collection-workflow"></span>Прихований робочий процес збору даних AD

Наведений нижче робочий процес показує, як через ADWS перелічити **об’єкти домену й ADCS** , перетворити їх на JSON BloodHound і шукати шляхи атак на основі сертифікатів — усе в Linux:

1. **Створіть тунель для 9389/TCP** із цільової мережі до своєї машини (наприклад, через Chisel, Meterpreter, динамічне перенаправлення портів SSH тощо). Спрямуйте необроблений TCP-клієнт через SOCKS за допомогою `proxychains4 SOAPy ...` (налаштуйте адресу SOCKS5 у `proxychains4.conf`); `HTTPS_PROXY` не проксіює цей протокол, який не використовує HTTP.<sup>[[9]](#references)</sup>

2. **Зберіть об’єкт кореневого домену:**

```bash
proxychains4 SOAPy ludus.domain/jdoe:'P@ssw0rd'@10.2.10.10 \
      -q '(objectClass=domain)' \
      | tee data/domain.log
```

3. **Зберіть об’єкти ADCS із Configuration NC:**

```bash
proxychains4 SOAPy ludus.domain/jdoe:'P@ssw0rd'@10.2.10.10 \
      -dn 'CN=Configuration,DC=ludus,DC=domain' \
      -q '(|(objectClass=pkiCertificateTemplate)(objectClass=CertificationAuthority)(objectClass=pkiEnrollmentService)(objectClass=msPKI-Enterprise-Oid))' \
      | tee data/adcs.log
```

4. **Перетворіть на формат BloodHound:**

```bash
bofhound -i data --zip   # produces BloodHound.zip
```

5. **Завантажте ZIP-файл** у графічний інтерфейс BloodHound і виконайте запити Cypher, наприклад `MATCH (u:User)-[:Can_Enroll*1..]->(c:CertTemplate) RETURN u,c`, щоб виявити шляхи підвищення привілеїв через сертифікати (ESC1, ESC8 тощо).

### <span class="translation-source-anchor" id="writing-msds-allowedtoactonbehalfofotheridentity-rbcd"></span>Запис `msDs-AllowedToActOnBehalfOfOtherIdentity` (RBCD)

Якщо у вас є доступ на запис до об’єкта цільового комп’ютера, скористайтеся дією RBCD у SOAPy замість необробленого рядка дескриптора безпеки. Тут `WEBSRV01$` — контрольоване джерело, а `FILE01$` — ціль, атрибут якої змінюється.<sup>[[2]](#references)</sup>

```bash
SOAPy ludus.domain/jdoe:'P@ssw0rd'@dc.ludus.domain \
      --rbcd add --rbcd-source 'WEBSRV01$' --rbcd-target 'FILE01$'
```

Продовжте ланцюжок Kerberos S4U у розділі [обмеженого делегування на основі ресурсів](resource-based-constrained-delegation.md).

## <span class="translation-source-anchor" id="tooling-summary"></span>Підсумок інструментів

| Призначення | Інструмент | Примітки |
|---------|------|-------|
| Перерахування ADWS | [SoaPy](https://github.com/logangoins/soapy) | Python, SOCKS, читання/запис |
| Масове вивантаження даних ADWS | [SOAPHound](https://github.com/FalconForceTeam/SOAPHound) | .NET, кеш насамперед, режими BH/ADCS/DNS |
| Імпорт у BloodHound | [BOFHound](https://github.com/bohops/BOFHound) | Перетворює журнали SoaPy/ldapsearch |
| Компрометація сертифікатів | [Certipy](https://github.com/ly4k/Certipy) | Можна проксувати через той самий SOCKS |
| Перерахування ADWS і зміни об’єктів | [sopa](https://github.com/Macmod/sopa) | Універсальний клієнт для роботи з відомими кінцевими точками ADWS — дає змогу виконувати перерахування, створювати об’єкти, змінювати атрибути й паролі |



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [SpecterOps — Не забудьте про SOAP(y): посібник оператора зі скритного збору даних AD за допомогою ADWS](https://specterops.io/blog/2025/07/25/make-sure-to-use-soapy-an-operators-guide-to-stealthy-ad-collection-using-adws/)
- [2] [SoaPy на GitHub](https://github.com/logangoins/soapy)
- [3] [BOFHound на GitHub](https://github.com/bohops/BOFHound)
- [4] [ADWSDomainDump на GitHub](https://github.com/mverschu/adwsdomaindump)
- [5] [Sopa на GitHub](https://github.com/Macmod/sopa)
- [6] [Microsoft — специфікації MC-NBFX, MC-NBFSE, MS-NNS, MC-NMF](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nbfx/)
- [7] [IBM X-Force Red — Скритне перерахування середовищ Active Directory через ADWS](https://logan-goins.com/2025-02-21-stealthy-enum-adws/)
- [8] [FalconForce — інструмент SOAPHound для збору даних Active Directory через ADWS](https://falconforce.nl/soaphound-tool-to-collect-active-directory-data-via-adws/)
- [9] [Вікі SOAPy — розвідка](https://github.com/logangoins/SOAPy/wiki/Recon)
- [10] [Вікі SOAPy – постексплуатація](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../banners/hacktricks-training.md}}
