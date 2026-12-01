# <span class="translation-source-anchor" id="golden-gmsadmsa-attack-offline-derivation-of-managed-service-account-passwords"></span>Атака Golden gMSA/dMSA (офлайн-виведення паролів керованих облікових записів служб)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Огляд

Керовані облікові записи служб Windows — це доменні принципали, призначені для запуску служб без необхідності адміністратору вручну керувати паролем із тривалим строком дії:

1. **gMSA** (груповий керований обліковий запис служби) можна використовувати на комп’ютерах, авторизованих через `msDS-GroupMSAMembership` / `PrincipalsAllowedToRetrieveManagedPassword`.
2. **dMSA** (делегований керований обліковий запис служби) з’явився у **Windows Server 2025**. Він прив’язує звичайну автентифікацію до авторизованих ідентичностей комп’ютерів і може замінити застарілий обліковий запис служби за допомогою робочого процесу міграції.

Не плутайте **Golden dMSA** з **BadSuccessor**. Для Golden dMSA потрібна компрометація матеріалу кореневого ключа KDS, і вона виводить ключі керованих облікових записів; [BadSuccessor](badsuccessor-dmsa-migration-abuse.md) натомість зловживає контролем над об’єктом dMSA та його атрибутами міграції.

Контролер домену (DC) не зберігає окремо згенерований відкритий пароль для кожного gMSA. Він виводить пароль облікового запису з **кореневого ключа KDS**, ключа протоколу розповсюдження групових ключів (GKDI), індексованого за часом, і SID облікового запису. Об’єкти кореневих ключів — це об’єкти `msKds-ProvRootKey` у гілці `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...`; чутливе значення — це `msKds-RootKeyData`. `msDS-ManagedPasswordId` — це **не GUID**: це двійковий ідентифікатор ключа, що містить GUID кореневого ключа KDS, індекси GKDI `L0`/`L1`/`L2` та метадані домену/лісу. DC застосовує KDF із міткою `GMSA PASSWORD` і двійковим SID як контекстом, після чого надає `MSDS-MANAGEDPASSWORD_BLOB` лише принципалам, авторизованим отримувати пароль gMSA.<sup>[[2]](#references)</sup>

З операційного погляду dMSA зазвичай працює інакше: секрет має залишатися на DC, а KDC видає облікові дані авторизованому комп’ютеру. Однак dMSA використовує той самий базовий механізм виведення паролів KDS/GKDI. Golden dMSA безпосередньо відновлює цей секрет, обходячи таким чином передбачений процес прив’язки до комп’ютера та Credential Guard на хості служби.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="golden-gmsa--golden-dmsa-attack"></span>Атака Golden gMSA / Golden dMSA

Після вилучення кореневого ключа KDS зловмисник може виводити паролі облікових записів, прив’язаних до цього ключа, не читаючи `msDS-ManagedPassword`. Це обходить ACL для отримання пароля окремого облікового запису, і пароль залишається дійсним після звичайної ротації паролів керованих облікових записів, поки використовується скомпрометований кореневий ключ. Для gMSA доступний для читання `msDS-ManagedPasswordId` зазвичай містить точний ідентифікатор ключа. Для dMSA з обмеженнями ACL Golden dMSA зводить кількість невідомих ідентифікаторів лише до **1 024 варіантів**.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="prerequisites"></span>Передумови

* Відповідний об’єкт кореневого ключа KDS, зазвичай отриманий із правами Enterprise Admin / Domain Admin у кореневому домені лісу, від `SYSTEM` на доступному для запису DC або з відкритої бази даних чи резервної копії DC, доступного для запису.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>
* SID цільового облікового запису, DNS-домен, назва лісу та `sAMAccountName`.<sup>[[1]](#references)[[2]](#references)</sup>
* Для прямого обчислення gMSA — `msDS-ManagedPasswordId` у кодуванні base64; для Golden dMSA його натомість можна вгадати.<sup>[[1]](#references)[[2]](#references)</sup>
* Хост x64 Windows із .NET Framework 4.7.2 для [`GoldenDMSA`](https://github.com/Semperis/GoldenDMSA).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="phase-1---extract-the-kds-root-key"></span>Фаза 1 — вилучення кореневого ключа KDS

`GoldenDMSA` і [`GoldenGMSA`](https://github.com/Semperis/GoldenGMSA) експортують поля об’єкта кореневого ключа у вигляді blob-кодування base64. Якщо не вказано домен, інструменти надсилають запит до кореневого домену лісу та потребують відповідних привілейованих прав доступу до каталогу.<sup>[[1]](#references)[[2]](#references)</sup> Якщо вказано домен/ліс, `SYSTEM` на доступному для запису DC може надіслати запит до локальної репліки контексту іменування Configuration цього DC.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>

```cmd
:: GoldenDMSA: Enterprise Admin, or SYSTEM on a writable DC with --domain
GoldendMSA.exe kds
GoldendMSA.exe kds -g KDS_ROOT_KEY_GUID
GoldendMSA.exe kds --domain child.example.local

:: GoldenGMSA equivalents
GoldenGMSA.exe kdsinfo
GoldenGMSA.exe kdsinfo --guid KDS_ROOT_KEY_GUID
```

Запишіть ідентифікатор GUID кореневого ключа та blob кореневого ключа у форматі base64. Експорт вулика реєстру `SECURITY`/`SYSTEM` сам по собі не є кореневим ключем KDS: авторитетний матеріал міститься в розділі конфігурації AD.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="phase-2---enumerate-gmsa--dmsa-objects"></span>Фаза 2 — Перелічіть об’єкти gMSA / dMSA

Для gMSA отримайте `sAMAccountName`, `objectSid` і двійковий `msDS-ManagedPasswordId`. Останній зазвичай доступний для читання, навіть якщо викликач не має права отримувати `msDS-ManagedPassword`.<sup>[[2]](#references)</sup>

```powershell
Get-ADServiceAccount -Filter * -Properties objectSid,msDS-ManagedPasswordId |
    Select-Object sAMAccountName,objectSid,msDS-ManagedPasswordId

GoldenGMSA.exe gmsainfo --domain example.local
```

ACL dMSA за замовчуванням може перешкоджати переліку об’єктів LDAP із низькими привілеями. `GoldenDMSA info` може або надсилати запити до LDAP, або перераховувати можливі RID і визначати SID за допомогою `LsaLookupSids` через `\PIPE\lsarpc`, а потім відрізняти dMSA від облікових записів комп’ютерів і gMSA.<sup>[[1]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe info -d example.local -m ldap
GoldendMSA.exe info -d example.local -m brute -u alice -p PASSWORD -o EXAMPLE -r 5000
```

### <span class="translation-source-anchor" id="phase-3---reconstruct-or-guess-msds-managedpasswordid"></span>Фаза 3 - Відновлення або вгадування `msDS-ManagedPasswordId`

Ідентифікатор ключа містить `L0Index`, `L1Index` і `L2Index`, а не часову позначку створення облікового запису, за якою йдуть випадкові біти. Semperis з’ясувала, що шлях генерації пароля не використовує кандидатний `L0Index`, тоді як значення `L1Index` і `L2Index` обмежені діапазоном `0..31`. Отже, зловмисник, який знає GUID кореневого ключа, домен, ліс і SID, може побудувати всі `32 * 32 = 1,024` можливі ідентифікатори.<sup>[[1]](#references)</sup>

```cmd
:: Write 1,024 base64 ManagedPasswordId candidates to KDS_ROOT_KEY_GUID.txt
GoldendMSA.exe wordlist -s DMSA_SID -d example.local -f example.local -k KDS_ROOT_KEY_GUID

:: Derive and validate candidates; -t caches the successful TGT
GoldendMSA.exe bruteforce -s DMSA_SID -i KDS_ROOT_KEY_GUID -k KDS_ROOT_KEY_BASE64 -d example.local -u svc_dmsa$ -t
```

Обчислення виконуються офлайн, але для визначення актуального кандидата зазвичай потрібні спроби автентифікації. Це може спричинити сплеск невдалих спроб попередньої автентифікації Kerberos або перевірки NTLM до того, як буде знайдено правильний ключ. Для ключів AES Kerberos сіль керованого облікового запису, яку використовує інструмент, має вигляд `UPPERCASE.DNS.DOMAIN` + `host` + UPN облікового запису в нижньому регістрі без кінцевого `$` (наприклад, `EXAMPLE.LOCALhostsvc_dmsa.example.local`).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="phase-4---compute-and-use-the-password"></span>Фаза 4 — Обчислення та використання пароля

Якщо точний ідентифікатор відомий, обчисліть 256-байтовий буфер пароля та перетворіть його на матеріал NTLM/AES. Значення base64, яке виводять ці інструменти, — це закодований буфер пароля, **а не сам об’єкт LDAP `MSDS-MANAGEDPASSWORD_BLOB`**.<sup>[[2]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe compute -s ACCOUNT_SID -k KDS_ROOT_KEY_BASE64 -d example.local -m MANAGED_PASSWORD_ID_BASE64
GoldendMSA.exe convert -d example.local -u svc_account$ -p BASE64_PASSWORD

GoldenGMSA.exe compute --sid ACCOUNT_SID --kdskey KDS_ROOT_KEY_BASE64 --pwdid MANAGED_PASSWORD_ID_BASE64
```

Результат NTLM можна використовувати там, де приймається NTLM; ключ AES можна використовувати для overpass-the-hash / запитів TGT, якщо керований обліковий запис підтримує лише AES. Це надає привілеї, SPN, конфігурацію делегування та доступ до ресурсів скомпрометованого керованого облікового запису служби, не додаючи машину зловмисника до `PrincipalsAllowedToRetrieveManagedPassword`.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="offline-derivation-from-a-dc-database-backup"></span>Офлайнове отримання ключів із резервної копії бази даних контролера домену

Щоб дізнатися про отримання бази даних, див. [викрадення облікових даних Windows](../stealing-credentials/).

Якщо у вас уже є копія `ntds.dit` із **доступного для запису** контролера домену, DSInternals `Get-ADDBServiceAccount` зчитує об’єкти gMSA/dMSA та кореневі ключі KDS із цієї копії й отримує хеш NT і ключі Kerberos керованих облікових записів без запитів LDAP або циклу онлайн-перевірки кандидатів dMSA.<sup>[[6]](#references)[[7]](#references)</sup> Для цього не потрібен вулик `SYSTEM` або BootKey, оскільки ці дані не зашифровані в базі даних.<sup>[[7]](#references)</sup>

```powershell
Import-Module DSInternals
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit'
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit' -EffectiveTime (Get-Date).AddMonths(1)
```

`-EffectiveTime` вибирає цикл ключа для обчислення, тож навіть старіша резервна копія може дати поточний або майбутній ключ, **якщо** вона містить обліковий запис і кореневий ключ KDS, які досі використовуються.<sup>[[6]](#references)[[7]](#references)</sup> Це не спосіб скористатися резервною копією RODC: `msKds-RootKeyData` входить до набору атрибутів, що фільтруються на RODC, а командлет не підтримує бази даних RODC.<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-configuration-partition-abuse"></span>Зловживання розділом Configuration у міждоменному середовищі

Об’єкти кореневих ключів KDS зберігаються в контексті іменування Configuration лісу.<sup>[[5]](#references)</sup> Їхні ключові дані потрапляють на доступні для запису DC у дочірніх доменах, але `msKds-RootKeyData` фільтрується на RODC.<sup>[[5]](#references)[[6]](#references)</sup> Отже, `SYSTEM` на доступному для запису DC дочірнього домену може прочитати локальну репліку матеріалу KDS кореневого домену лісу, хоча адміністратори домену дочірнього домену не можуть прочитати цей об’єкт безпосередньо з DC кореневого домену лісу.<sup>[[5]](#references)</sup> Якщо зловмисник також може прочитати `msDS-ManagedPasswordId` gMSA батьківського домену, GoldenGMSA може обчислити пароль цього облікового запису батьківського домену; фільтрація SID не перешкоджає цій криптографічній атаці.<sup>[[5]](#references)</sup>

```cmd
:: Run as SYSTEM on a writable child.example.local DC
GoldenGMSA.exe kdsinfo --forest child.example.local

:: Query target metadata in the parent, then combine both inputs
GoldenGMSA.exe gmsainfo --domain example.local
GoldenGMSA.exe compute --sid PARENT_GMSA_SID --domain example.local --forest child.example.local
```

## <span class="translation-source-anchor" id="detection-containment-and-recovery"></span>Виявлення, стримування та відновлення

* Налаштуйте SACL для контейнера **Master Root Keys**, успадкований об’єктами `msKds-ProvRootKey`, щоб відстежувати успішне читання `msKds-RootKeyData`. Якщо ввімкнено аудит доступу до служб каталогів, онлайн-вилучення призведе до появи події безпеки **4662**; досліджуйте дії суб’єктів, які не є очікуваними контролерами домену або операторами Tier-0. Також аудіюйте зміни цих SACL і ACL об’єктів кореневих ключів.<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>
* Атака з дочірнього домену на батьківський зчитує об’єкт KDS з локальної репліки скомпрометованого дочірнього DC, тому домен кореня лісу може не зафіксувати це читання. У батьківському домені аудіюйте успішне читання `msDS-ManagedPasswordId` (GUID схеми `0e78295a-c6d3-0a40-b491-d62251ffa0a6`) для об’єктів `msDS-GroupManagedServiceAccount` і досліджуйте читання, здійснені суб’єктами з іншого домену.<sup>[[5]](#references)</sup>
* Корелюйте доступ до об’єктів KDS із незвичними входами керованих облікових записів і сплесками помилок Kerberos/NTLM для облікових записів служб, що закінчуються на `$`. Обчислення офлайн після попередньої крадіжки бази даних або резервної копії не буде видимим для активного DC.<sup>[[1]](#references)[[3]](#references)</sup>
* Звичайної ротації паролів недостатньо після розкриття кореневого ключа. Поточна процедура відновлення Microsoft створює новий кореневий ключ KDS, перезапускає KDS на всіх відповідних DC і переводить уражені облікові записи на цей ключ. Якщо масштаб або час розкриття невідомі й чекати на безпечну ротацію неприйнятно, замініть усі gMSA, які використовували скомпрометований ключ; якщо масштаб відомий, Microsoft документує робочий процес авторитетного відновлення, щоб примусово виконати безпечну ротацію. Перш ніж видаляти старий ключ, перевірте новий GUID ключа в `msDS-ManagedPasswordId`.<sup>[[4]](#references)</sup>
* Розглядайте доступ до бази даних і резервних копій DC, реплікацію розділу Configuration та адміністрування кореневих ключів KDS як операції Tier-0. Зменшення значення `ManagedPasswordIntervalInDays` обмежує деякі вікна відновлення, але не відкликає вже скомпрометований кореневий ключ.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tooling"></span>Інструменти

* [`DSInternals`](https://github.com/MichaelGrafnetter/DSInternals) - офлайн-виведення ключів керованих облікових записів із резервної копії бази даних доступного для запису DC.<sup>[[7]](#references)</sup>
* [`Semperis/GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) - перерахування dMSA/gMSA, генерація ідентифікаторів, перевірка 1 024 кандидатів, обчислення пароля та перетворення NTLM/AES.<sup>[[3]](#references)</sup>
* [`Semperis/GoldenGMSA`](https://github.com/Semperis/GoldenGMSA/) - перерахування gMSA/KDS і обчислення паролів онлайн, офлайн і між доменами.<sup>[[2]](#references)</sup>
* [`Rubeus`](https://github.com/GhostPack/Rubeus) і [`Impacket`](https://github.com/fortra/impacket) - використовуйте або перевіряйте похідні ключі NTLM/AES під час авторизованого тестування.



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Golden dMSA — обхід автентифікації для делегованих керованих облікових записів служб](https://www.semperis.com/blog/golden-dmsa-what-is-dmsa-authentication-bypass/)
- [2] [Атаки на gMSA в Active Directory](https://www.semperis.com/blog/golden-gmsa-attack/)
- [3] [Репозиторій Semperis/GoldenDMSA на GitHub](https://github.com/Semperis/GoldenDMSA)
- [4] [Microsoft — Як відновитися після атаки Golden gMSA](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [5] [Фільтр SID як межа безпеки між доменами? Частина 5 — атака Golden gMSA через довіру](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [6] [SpecterOps — Вичавлюємо файли ntds.dit до останньої краплі](https://specterops.io/blog/2025/08/14/juicing-ntds-dit-files-last-drop-dsinternals-powershell-active-directory-offline-attacks/)
- [7] [DSInternals — документація Get-ADDBServiceAccount](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBServiceAccount.md)
{{#include ../../banners/hacktricks-training.md}}
