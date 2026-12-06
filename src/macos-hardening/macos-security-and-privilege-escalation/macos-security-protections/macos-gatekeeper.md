# <span class="translation-source-anchor" id="macos-gatekeeper--quarantine--xprotect"></span>Gatekeeper / Карантин / XProtect у macOS

{{#include ../../../banners/hacktricks-training.md}}


## Gatekeeper

**Gatekeeper** — це функція безпеки, розроблена для операційних систем Mac, яка має гарантувати, що користувачі **запускають у своїх системах лише надійне програмне забезпечення** . Вона працює, **перевіряючи програмне забезпечення** , яке користувач завантажує та намагається відкрити з **джерел поза App Store**, наприклад програму, плагін або інсталяційний пакет.

Ключовим механізмом Gatekeeper є процес **перевірки** . Він перевіряє, чи **підписане програмне забезпечення визнаним розробником**, гарантуючи його справжність. Крім того, система з’ясовує, чи **програмне забезпечення нотаризоване Apple**, підтверджуючи, що воно не містить відомого шкідливого вмісту та не було змінене після нотаризації.

Крім того, Gatekeeper посилює контроль користувача й безпеку, **запитуючи дозвіл на перше відкриття** завантаженого програмного забезпечення. Цей захист допомагає запобігти випадковому запуску потенційно небезпечного виконуваного коду, який користувачі могли помилково прийняти за нешкідливий файл даних.

### <span class="translation-source-anchor" id="application-signatures"></span>Підписи програм

Підписи програм, також відомі як підписи коду, є важливим складником інфраструктури безпеки Apple. Їх використовують, щоб **перевірити особу автора програмного забезпечення** (розробника) та переконатися, що код не було змінено з моменту останнього підписання.

Ось як це працює:

1. **Підписання програми:** Коли розробник готовий поширювати свою програму, він **підписує її за допомогою приватного ключа**. Цей приватний ключ пов’язаний із **сертифікатом, який Apple видає розробнику** під час реєстрації в Apple Developer Program. Підписання передбачає створення криптографічного хешу всіх складників програми та шифрування цього хешу приватним ключем розробника.
2. **Поширення програми:** Після цього підписану програму поширюють серед користувачів разом із сертифікатом розробника, що містить відповідний відкритий ключ.
3. **Перевірка програми:** Коли користувач завантажує програму й намагається її запустити, операційна система Mac використовує відкритий ключ із сертифіката розробника, щоб розшифрувати хеш. Потім вона повторно обчислює хеш на основі поточного стану програми та порівнює його з розшифрованим хешем. Якщо вони збігаються, це означає, що **програму не було змінено** після її підписання розробником, і система дозволяє її запуск.

Підписи програм є невід’ємною частиною технології Gatekeeper від Apple. Коли користувач намагається **відкрити програму, завантажену з інтернету**, Gatekeeper перевіряє її підпис. Якщо програму підписано сертифікатом, виданим Apple відомому розробнику, і код не було змінено, Gatekeeper дозволяє її запустити. Інакше система блокує програму й попереджає користувача.

Починаючи з macOS Catalina, **Gatekeeper також перевіряє, чи нотаризувала Apple програму** , додаючи ще один рівень захисту. Під час нотаризації програму перевіряють на наявність відомих проблем із безпекою та шкідливого коду. Якщо перевірку пройдено успішно, Apple додає до програми квиток, який може перевірити Gatekeeper.

#### <span class="translation-source-anchor" id="check-signatures"></span>Перевірка підписів

Під час перевірки зразка **шкідливого програмного забезпечення** слід завжди **перевіряти підпис** бінарного файла, адже **розробник** , який його підписав, уже може бути **пов’язаний** зі **шкідливим програмним забезпеченням.**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo
```

### <span class="translation-source-anchor" id="notarization"></span>Нотаризація

Процес нотаризації Apple є додатковим засобом захисту, який оберігає користувачів від потенційно шкідливого програмного забезпечення. Він передбачає, що **розробник подає свою програму на перевірку** до **служби нотаризації Apple**, яку не слід плутати з App Review. Ця служба — **автоматизована система** , яка перевіряє подане програмне забезпечення на наявність **шкідливого вмісту** та можливі проблеми з підписуванням коду.

Якщо програмне забезпечення **проходить** цю перевірку без зауважень, служба нотаризації створює квиток нотаризації. Після цього розробник має **додати цей квиток до свого програмного забезпечення** — цей процес називається «прикріпленням». Крім того, квиток нотаризації публікується в інтернеті, звідки його може отримати Gatekeeper — технологія безпеки Apple.

Під час першого встановлення або запуску програмного забезпечення користувачем наявність квитка нотаризації — прикріпленого до виконуваного файла чи доступного в інтернеті — **повідомляє Gatekeeper, що Apple нотаризувала програмне забезпечення**. У результаті Gatekeeper показує в діалоговому вікні першого запуску описове повідомлення про те, що Apple перевірила програмне забезпечення на наявність шкідливого вмісту. Цей процес підвищує впевненість користувачів у безпеці програмного забезпечення, яке вони встановлюють або запускають у своїх системах.

### <span class="translation-source-anchor" id="spctl--syspolicyd"></span>spctl і syspolicyd

> [!CAUTION]
> Зверніть увагу: починаючи з Sequoia, **`spctl`** більше не дає змоги змінювати конфігурацію Gatekeeper.

**`spctl`** — це інструмент командного рядка для перегляду переліку об’єктів Gatekeeper і взаємодії з ними (через повідомлення XPC зі службою `syspolicyd`). Наприклад, можна переглянути **стан** Gatekeeper за допомогою:

```bash
# Check the status
spctl --status
```

> [!CAUTION]
> Зверніть увагу: Gatekeeper перевіряє підписи лише у **файлів з атрибутом Quarantine**, а не в кожного файла.

Gatekeeper перевіряє, чи можна виконати двійковий файл, відповідно до **параметрів і підпису** :

<figure><img src="../../../images/image (1150).png" alt=""><figcaption></figcaption></figure>

**`syspolicyd`** — основна служба, відповідальна за забезпечення роботи Gatekeeper. Вона підтримує базу даних у `/var/db/SystemPolicy`, а код для роботи з [базою даних можна знайти тут](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/policydb.cpp) а [шаблон SQL — тут](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/syspolicy.sql). Зверніть увагу: база даних не захищена SIP і доступна для запису користувачеві root; база даних `/var/db/.SystemPolicy-default` використовується як початкова резервна копія на випадок пошкодження основної.

Крім того, пакети **`/var/db/gke.bundle`** і **`/var/db/gkopaque.bundle`** містять файли з правилами, які додаються до бази даних. Переглянути цю базу даних від імені користувача root можна за допомогою:

```bash
# Open database
sqlite3 /var/db/SystemPolicy

# Get allowed rules
SELECT requirement,allow,disabled,label from authority where label != 'GKE' and disabled=0;
requirement|allow|disabled|label
anchor apple generic and certificate 1[subject.CN] = "Apple Software Update Certification Authority"|1|0|Apple Installer
anchor apple|1|0|Apple System
anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists|1|0|Mac App Store
anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and (certificate leaf[field.1.2.840.113635.100.6.1.14] or certificate leaf[field.1.2.840.113635.100.6.1.13]) and notarized|1|0|Notarized Developer ID
[...]
```

**`syspolicyd`** також надає сервер XPC із різними операціями, як-от `assess`, `update`, `record` і `cancel`, які також доступні через API **`Security.framework` `SecAssessment*`** , а **`spctl`** фактично взаємодіє з **`syspolicyd`** через XPC.

Зверніть увагу, що перше правило закінчувалося на «**App Store**», а друге — на «**Developer ID**», і що на попередньому зображенні було **увімкнено запуск програм з App Store та від ідентифікованих розробників**.\
Якщо **змінити** це налаштування на App Store, правила «**Notarized Developer ID» зникнуть**.

Існують також тисячі правил **типу GKE** :

```bash
SELECT requirement,allow,disabled,label from authority where label = 'GKE' limit 5;
cdhash H"b40281d347dc574ae0850682f0fd1173aa2d0a39"|1|0|GKE
cdhash H"5fd63f5342ac0c7c0774ebcbecaf8787367c480f"|1|0|GKE
cdhash H"4317047eefac8125ce4d44cab0eb7b1dff29d19a"|1|0|GKE
cdhash H"0a71962e7a32f0c2b41ddb1fb8403f3420e1d861"|1|0|GKE
cdhash H"8d0d90ff23c3071211646c4c9c607cdb601cb18f"|1|0|GKE
```

Це хеші, отримані з:

- `/var/db/SystemPolicyConfiguration/gke.bundle/Contents/Resources/gke.auth`
- `/var/db/gke.bundle/Contents/Resources/gk.db`
- `/var/db/gkopaque.bundle/Contents/Resources/gkopaque.db`

Або можна переглянути попередню інформацію за допомогою:

```bash
sudo spctl --list
```

Параметри **`--master-disable`** і **`--global-disable`** утиліти **`spctl`** повністю **вимкнуть** ці перевірки підписів:

```bash
# Disable GateKeeper
spctl --global-disable
spctl --master-disable

# Enable it
spctl --global-enable
spctl --master-enable
```

Коли все буде повністю ввімкнено, з’явиться новий параметр:

<figure><img src="../../../images/image (1151).png" alt=""><figcaption></figcaption></figure>

Перевірити, чи **дозволить GateKeeper запустити програму** , можна за допомогою:

```bash
spctl --assess -v /Applications/App.app
```

У macOS 14 і новіших версіях **`syspolicy_check`** — це корисний засіб високорівневої перевірки пакета програми перед її розповсюдженням. Він надає корисніші діагностичні дані про довіру під час виконання, ніж звичайний результат `spctl`, хоча Apple і далі рекомендує тестувати реальний сценарій завантаження, розпакування та першого запуску, оскільки це також дає змогу перевірити поширення атрибута карантину.<sup>[[14]](#references)</sup>

```bash
# Check the complete app bundle before distribution
syspolicy_check distribution /path/to/App.app

# Keep the lower-level assessment when comparing policy outcomes
spctl --assess --type execute -vv /path/to/App.app
```

За допомогою цієї команди в GateKeeper можна додати нові правила, щоб дозволити запуск певних програм:

```bash
# Check if allowed - nop
spctl --assess -v /Applications/App.app
/Applications/App.app: rejected
source=no usable signature

# Add a label and allow this label in GateKeeper
sudo spctl --add --label "whitelist" /Applications/App.app
sudo spctl --enable --label "whitelist"

# Check again - yep
spctl --assess -v /Applications/App.app
/Applications/App.app: accepted
```

Що стосується **розширень ядра**, у папці `/var/db/SystemPolicyConfiguration` містяться файли зі списками kext, завантаження яких дозволено. Крім того, `spctl` має право `com.apple.private.iokit.nvram-csr`, оскільки може додавати нові попередньо схвалені розширення ядра, які також потрібно зберігати в NVRAM у ключі `kext-allowed-teams`.

#### <span class="translation-source-anchor" id="managing-gatekeeper-on-macos-15-sequoia-and-later"></span>Керування Gatekeeper у macOS 15 (Sequoia) та новіших версіях

- Давно відомий спосіб обходу через Finder — **Ctrl+Open / клацання правою кнопкою миші → Open** — більше не працює; після першого діалогового вікна з повідомленням про блокування користувачі мають явно дозволити запуск заблокованої програми через **Системні параметри → Приватність і безпека → Усе одно відкрити** .<sup>[[4]](#references)</sup>
- Команди `spctl --master-disable/--global-disable` більше не приймаються як зміни політики без нагляду. Операції зі зміни бази даних правил або глобального стану перевірки вважаються застарілими, тож використовуйте `spctl` для перевірки, а політику застосування налаштовуйте через інтерфейс або MDM.

Починаючи з macOS 15 Sequoia, кінцеві користувачі більше не можуть перемикати політику Gatekeeper за допомогою `spctl`. Керування здійснюється через «Системні параметри» або шляхом розгортання профілю конфігурації MDM із корисним навантаженням `com.apple.systempolicy.control`. Приклад фрагмента профілю, який дозволяє App Store і програми від ідентифікованих розробників (але не «Anywhere»):

<details>
<summary>Профіль MDM для дозволу App Store і програм від ідентифікованих розробників</summary>

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key>
      <string>com.apple.systempolicy.control</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>PayloadIdentifier</key>
      <string>com.example.gatekeeper</string>
      <key>EnableAssessment</key>
      <true/>
      <key>AllowIdentifiedDevelopers</key>
      <true/>
    </dict>
  </array>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadIdentifier</key>
  <string>com.example.profile.gatekeeper</string>
  <key>PayloadUUID</key>
  <string>00000000-0000-0000-0000-000000000000</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadDisplayName</key>
  <string>Gatekeeper</string>
</dict>
</plist>
```

</details>

### <span class="translation-source-anchor" id="quarantine-files"></span>Файли з атрибутом карантину

Під час **завантаження** програми або файлу певні **програми** macOS, як-от веббраузери чи поштові клієнти, **додають розширений атрибут файлу**, відомий як «**прапорець карантину**», до завантаженого файлу. Цей атрибут є засобом безпеки, який дає змогу **позначити файл** як отриманий із ненадійного джерела (інтернету) та такий, що може становити ризик. Однак не всі застосунки додають цей атрибут; наприклад, поширені клієнти BitTorrent зазвичай обходять цей процес.

**Наявність прапорця карантину сигналізує функції безпеки Gatekeeper у macOS, коли користувач намагається запустити файл**.

Якщо **прапорець карантину відсутній** (як у випадку з файлами, завантаженими за допомогою деяких клієнтів BitTorrent), **перевірки Gatekeeper можуть не виконуватися**. Тому користувачам слід бути обережними, відкриваючи файли, завантажені з менш надійних або невідомих джерел.

> [!NOTE] > **Перевірка** **дійсності** підписів коду — це **ресурсомісткий** процес, що передбачає створення криптографічних **хешів** коду та всіх ресурсів, які до нього входять. Крім того, перевірка дійсності сертифіката передбачає **онлайн-перевірку** на серверах Apple, щоб з’ясувати, чи не було його відкликано після видачі. З цих причин повна перевірка підпису коду та нотаріального засвідчення **недоцільна під час кожного запуску застосунку**.
>
> Тому ці перевірки **виконуються лише під час запуску застосунків з атрибутом карантину.**

> [!WARNING]
> Цей атрибут має **встановлювати застосунок, який створює або завантажує** файл.
>
> Однак для файлів, створених у пісочниці, цей атрибут установлюється для кожного такого файла. А застосунки без пісочниці можуть установити його самостійно або вказати ключ [**LSFileQuarantineEnabled**](https://developer.apple.com/documentation/bundleresources/information_property_list/lsfilequarantineenabled?language=objc) у **Info.plist** , завдяки чому система встановлюватиме розширений атрибут `com.apple.quarantine` для створених файлів,

Крім того, усі файли, створені процесом, що викликає **`qtn_proc_apply_to_self`** , поміщаються в карантин. А API **`qtn_file_apply_to_path`** додає атрибут карантину до вказаного шляху до файла.

Можна **перевірити його стан і ввімкнути або вимкнути** (потрібні права root) за допомогою:

```bash
spctl --status
assessments enabled

spctl --enable
spctl --disable
#You can also allow nee identifies to execute code using the binary "spctl"
```

Також можна **перевірити, чи має файл розширений атрибут карантину** за допомогою:

```bash
xattr file.png
com.apple.macl
com.apple.quarantine
```

Перевірте **значення** **розширених** **атрибутів** і з’ясуйте, який застосунок записав атрибут карантину, за допомогою:

```bash
xattr -l portada.png
com.apple.macl:
00000000  03 00 53 DA 55 1B AE 4C 4E 88 9D CA B7 5C 50 F3  |..S.U..LN.....P.|
00000010  16 94 03 00 27 63 64 97 98 FB 4F 02 84 F3 D0 DB  |....'cd...O.....|
00000020  89 53 C3 FC 03 00 27 63 64 97 98 FB 4F 02 84 F3  |.S....'cd...O...|
00000030  D0 DB 89 53 C3 FC 00 00 00 00 00 00 00 00 00 00  |...S............|
00000040  00 00 00 00 00 00 00 00                          |........|
00000048
com.apple.quarantine: 00C1;607842eb;Brave;F643CD5F-6071-46AB-83AB-390BA944DEC5
# 00c1 -- The user has been allowed to execute this file (QTN_FLAG_USER_APPROVED = 0x0040)
# 607842eb -- Timestamp
# Brave -- App
# F643CD5F-6071-46AB-83AB-390BA944DEC5 -- UID assigned to the file downloaded
```

Насправді процес «може встановлювати прапорці карантину для файлів, які він створює» (я вже пробував застосувати прапорець USER_APPROVED до створеного файла, але це не спрацювало):

<details>

<summary>Вихідний код: застосування прапорців карантину</summary>

```c
#include <stdio.h>
#include <stdlib.h>

enum qtn_flags {
    QTN_FLAG_DOWNLOAD = 0x0001,
    QTN_FLAG_SANDBOX = 0x0002,
    QTN_FLAG_HARD = 0x0004,
    QTN_FLAG_USER_APPROVED = 0x0040,
};

#define qtn_proc_alloc _qtn_proc_alloc
#define qtn_proc_apply_to_self _qtn_proc_apply_to_self
#define qtn_proc_free _qtn_proc_free
#define qtn_proc_init _qtn_proc_init
#define qtn_proc_init_with_self _qtn_proc_init_with_self
#define qtn_proc_set_flags _qtn_proc_set_flags
#define qtn_file_alloc _qtn_file_alloc
#define qtn_file_init_with_path _qtn_file_init_with_path
#define qtn_file_free _qtn_file_free
#define qtn_file_apply_to_path _qtn_file_apply_to_path
#define qtn_file_set_flags _qtn_file_set_flags
#define qtn_file_get_flags _qtn_file_get_flags
#define qtn_proc_set_identifier _qtn_proc_set_identifier

typedef struct _qtn_proc *qtn_proc_t;
typedef struct _qtn_file *qtn_file_t;

int qtn_proc_apply_to_self(qtn_proc_t);
void qtn_proc_init(qtn_proc_t);
int qtn_proc_init_with_self(qtn_proc_t);
int qtn_proc_set_flags(qtn_proc_t, uint32_t flags);
qtn_proc_t qtn_proc_alloc();
void qtn_proc_free(qtn_proc_t);
qtn_file_t qtn_file_alloc(void);
void qtn_file_free(qtn_file_t qf);
int qtn_file_set_flags(qtn_file_t qf, uint32_t flags);
uint32_t qtn_file_get_flags(qtn_file_t qf);
int qtn_file_apply_to_path(qtn_file_t qf, const char *path);
int qtn_file_init_with_path(qtn_file_t qf, const char *path);
int qtn_proc_set_identifier(qtn_proc_t qp, const char* bundleid);

int main() {

  qtn_proc_t qp = qtn_proc_alloc();
  qtn_proc_set_identifier(qp, "xyz.hacktricks.qa");
  qtn_proc_set_flags(qp, QTN_FLAG_DOWNLOAD | QTN_FLAG_USER_APPROVED);
  qtn_proc_apply_to_self(qp);
  qtn_proc_free(qp);

  FILE *fp;
  fp = fopen("thisisquarantined.txt", "w+");
  fprintf(fp, "Hello Quarantine\n");
  fclose(fp);

  return 0;

}
```

</details>

І **видалити** цей атрибут за допомогою:

```bash
xattr -d com.apple.quarantine portada.png
#You can also remove this attribute from every file with
find . -iname '*' -print0 | xargs -0 xattr -d com.apple.quarantine
```

А знайти всі файли в карантині можна за допомогою:

```bash
find / -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.quarantine"
```

Інформація про карантин також зберігається в централізованій базі даних, якою керує LaunchServices, у **`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`** ; завдяки цьому графічний інтерфейс може отримувати дані про походження файла. Крім того, застосунки, зацікавлені в приховуванні походження файлів, можуть перезаписати цю інформацію. Крім того, це можна зробити за допомогою API LaunchServices.

#### **libquarantine.dylib**

Ця бібліотека експортує кілька функцій, що дають змогу змінювати поля розширених атрибутів.

API `qtn_file_*` працюють із політиками карантину файлів, а API `qtn_proc_*` застосовуються до процесів (файлів, створених процесом). Неекспортовані функції `__qtn_syscall_quarantine*` застосовують політики: вони викликають `mac_syscall` із першим аргументом "Quarantine", надсилаючи запити до `Quarantine.kext`.

#### **Quarantine.kext**

Розширення ядра доступне лише через **кеш ядра в системі**; однак ви _можете_ завантажити **Kernel Debug Kit із** [**https://developer.apple.com/**](https://developer.apple.com/), який міститиме версію розширення із символами налагодження.

Це розширення ядра за допомогою MACF перехоплює кілька викликів, щоб відстежувати всі події життєвого циклу файлів: створення, відкриття, перейменування, створення жорстких посилань... навіть `setxattr`, щоб запобігти встановленню розширеного атрибута `com.apple.quarantine`.

Воно також використовує кілька MIB:

- `security.mac.qtn.sandbox_enforce`: примусове застосування карантину разом із Sandbox
- `security.mac.qtn.user_approved_exec`: процеси в карантині можуть виконувати лише схвалені файли

#### <span class="translation-source-anchor" id="provenance-xattr-ventura-and-later"></span>Атрибут xattr походження (Ventura і новіші версії)

У macOS 13 Ventura з’явився окремий механізм походження, який заповнюється під час першого дозволеного запуску програми, що перебуває в карантині.<sup>[[2]](#references)</sup> Створюються два артефакти:

- Атрибут xattr `com.apple.provenance` у каталозі пакета `.app` (бінарне значення фіксованого розміру, що містить первинний ключ і прапорці).
- Рядок у таблиці `provenance_tracking` бази даних ExecPolicy за адресою `/var/db/SystemPolicyConfiguration/ExecPolicy/`, у якому зберігаються cdhash програми та метадані.

Практичне використання:

```bash
# Inspect provenance xattr (if present)
xattr -p com.apple.provenance /Applications/Some.app | hexdump -C

# Observe Gatekeeper/provenance events in real time
log stream --style syslog --predicate 'process == "syspolicyd"'

# Retrieve historical Gatekeeper decisions for a specific bundle
log show --last 2d --style syslog --predicate 'process == "syspolicyd" && eventMessage CONTAINS[cd] "GK scan"'
```

### XProtect

XProtect — вбудована в macOS функція **захисту від шкідливого програмного забезпечення** . XProtect **перевіряє кожну програму під час першого запуску або після її зміни за своєю базою** відомого шкідливого програмного забезпечення та небезпечних типів файлів. Коли ви завантажуєте файл за допомогою певних програм, як-от Safari, Mail або Messages, XProtect автоматично сканує його. Якщо файл збігається з будь-яким відомим шкідливим програмним забезпеченням у базі даних, XProtect **не дозволить запустити файл** і попередить вас про загрозу.

Apple регулярно **оновлює базу даних XProtect** , додаючи визначення нових шкідливих програм, а ці оновлення автоматично завантажуються та встановлюються на вашому Mac. Завдяки цьому XProtect завжди має актуальні відомості про найновіші відомі загрози.

Однак варто зазначити, що **XProtect — це не повноцінне антивірусне рішення**. Воно перевіряє лише певний список відомих загроз і, на відміну від більшості антивірусних програм, не виконує сканування під час доступу.

Інформацію про останнє оновлення XProtect можна отримати, виконавши:

```bash
system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A 4 "XProtectPlistConfigData" | tail -n 5
```

XProtect розташовано в захищеному SIP місці: **/Library/Apple/System/Library/CoreServices/XProtect.bundle** . Усередині пакета можна знайти дані, які використовує XProtect:

- **`XProtect.bundle/Contents/Resources/LegacyEntitlementAllowlist.plist`**: дозволяє коду з цими cdhash використовувати застарілі права.
- **`XProtect.bundle/Contents/Resources/XProtect.meta.plist`**: список плагінів і розширень, завантаження яких заборонено за BundleID і TeamID, або для яких вказано мінімальну версію.
- **`XProtect.bundle/Contents/Resources/XProtect.yara`**: правила Yara для виявлення шкідливого програмного забезпечення.
- **`XProtect.bundle/Contents/Resources/gk.db`**: база даних SQLite3 із хешами заблокованих програм і TeamID.

Зверніть увагу, що в **`/Library/Apple/System/Library/CoreServices/XProtect.app`** є ще одна програма, пов’язана з XProtect, але вона не бере участі в роботі Gatekeeper.

> XProtect Remediator: У сучасних версіях macOS Apple постачає сканери на вимогу (XProtect Remediator), які періодично запускаються через launchd, щоб виявляти та усувати сімейства шкідливого ПЗ. Ці сканування можна переглянути в уніфікованих журналах:
>
> ```bash
> log show --last 2h --predicate 'subsystem == "com.apple.XProtectFramework" || category CONTAINS "XProtect"' --style syslog
> ```

### <span class="translation-source-anchor" id="not-gatekeeper"></span>Не Gatekeeper

> [!CAUTION]
> Зверніть увагу: Gatekeeper **не запускається щоразу** , коли ви запускаєте програму; лише _**AppleMobileFileIntegrity**_ (AMFI) **перевіряє підписи виконуваного коду** , коли ви запускаєте програму, яку Gatekeeper уже запускав і перевірив.

Отже, раніше можна було запустити програму, щоб Gatekeeper кешував її, а потім **змінити файли програми, які не є виконуваними** (наприклад, файли Electron asar або NIB), і, якщо не було інших засобів захисту, програму **запускали** зі **шкідливими** доповненнями.

Однак тепер це неможливо, оскільки macOS **не дозволяє змінювати файли** у пакетах програм. Тож, якщо спробувати атаку [Dirty NIB](../macos-proces-abuse/macos-dirty-nib.md), ви побачите, що скористатися нею більше неможливо: після запуску програми, щоб Gatekeeper кешував її, ви не зможете змінити пакет. А якщо, наприклад, перейменувати каталог Contents на NotCon (як зазначено в експлойті), а потім запустити основний виконуваний файл програми, щоб Gatekeeper кешував її, це спричинить помилку, і програма не запуститься.

Для тестування перехоплення dylib у завантаженому застосунку, яке залежить від збереження зовнішніх відносних шляхів, див. [символічне посилання на виконуваний файл і App Translocation](../macos-proces-abuse/macos-library-injection/#symlinked-executable-and-app-translocation).

## <span class="translation-source-anchor" id="gatekeeper-bypasses"></span>Обходи Gatekeeper

Будь-який спосіб обійти Gatekeeper (домогтися, щоб користувач завантажив щось і запустив це, хоча Gatekeeper мав би заборонити запуск) вважається вразливістю macOS. Ось кілька CVE, присвоєних технікам, які раніше давали змогу обійти Gatekeeper:

### [CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)

Було виявлено, що під час розпакування файлів за допомогою **Archive Utility** файли зі **шляхами довжиною понад 886 символів** не отримують розширений атрибут com.apple.quarantine. Через це такі файли ненавмисно можуть **обходити** перевірки безпеки Gatekeeper.<sup>[[5]](#references)</sup>

Докладніше див. [**оригінальний звіт**](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810).<sup>[[5]](#references)</sup>

### [CVE-2021-30990](https://ronmasas.com/posts/bypass-macos-gatekeeper)

Коли програму створено за допомогою **Automator**, відомості про те, що їй потрібно виконати, містяться у файлі `application.app/Contents/document.wflow`, а не у виконуваному файлі. Виконуваний файл — це лише універсальний двійковий файл Automator під назвою **Automator Application Stub**.

Отже, можна було налаштувати `application.app/Contents/MacOS/Automator\ Application\ Stub`, щоб він **посилався символічним посиланням на інший Automator Application Stub у системі** , і тоді він виконував би вміст `document.wflow` (ваш сценарій), **не запускаючи Gatekeeper** , оскільки фактичний виконуваний файл не має атрибута quarantine xattr.<sup>[[6]](#references)</sup>

Приклад очікуваного розташування: `/System/Library/CoreServices/Automator\ Application\ Stub.app/Contents/MacOS/Automator\ Application\ Stub`

Докладніше див. [**оригінальний звіт**](https://ronmasas.com/posts/bypass-macos-gatekeeper).<sup>[[6]](#references)</sup>

### [CVE-2022-22616](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)

Для цього обходу було створено ZIP-файл, у якому стискання програми починалося з `application.app/Contents`, а не з `application.app`. Отже, **атрибут quarantine** застосовувався до всіх **файлів із `application.app/Contents`** , але **не до `application.app`**, який перевіряв Gatekeeper, тому Gatekeeper вдавалося обійти: під час запуску `application.app` він **не мав атрибута quarantine.**<sup>[[7]](#references)</sup>

```bash
zip -r test.app/Contents test.zip
```

Перегляньте [**оригінальний звіт**](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/), щоб дізнатися більше.<sup>[[7]](#references)</sup>

### [CVE-2022-32910](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-32910)

Хоча компоненти відрізняються, експлуатація цієї вразливості дуже схожа на експлуатацію попередньої. У цьому випадку ми створимо Apple Archive з **`application.app/Contents`** , тож **`application.app` не отримає атрибут карантину** під час розпакування за допомогою **Утиліти архівування**.<sup>[[8]](#references)</sup>

```bash
aa archive -d test.app/Contents -o test.app.aar
```

Перегляньте [**оригінальний звіт**](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/), щоб дізнатися більше.<sup>[[8]](#references)</sup>

### [CVE-2022-42821](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)

ACL **`writeextattr`** можна використати, щоб заборонити будь-кому записувати атрибут у файл:

```bash
touch /tmp/no-attr
chmod +a "everyone deny writeextattr" /tmp/no-attr
xattr -w attrname vale /tmp/no-attr
xattr: [Errno 13] Permission denied: '/tmp/no-attr'
```

Про механізм `com.apple.acl.text`/AppleDouble і повне відтворення роботи sidecar-файлу див. у матеріалі [Відтворення обходу карантину ACL через AppleDouble](macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md). Варіант обходу Gatekeeper за допомогою ZIP-архіву застосунку використовує таку послідовність:

```bash
chmod +a "everyone deny write,writeattr,writeextattr" /tmp/test
ditto -c -k test test.zip
python3 -m http.server
# Download the zip from the browser and decompress it, the file should be without a quarantine xattr
```

Перегляньте [**оригінальний звіт**](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/), щоб дізнатися більше.<sup>[[9]](#references)</sup>

Зауважте, що це також можна було експлуатувати за допомогою AppleArchives:

```bash
mkdir app
touch app/test
chmod +a "everyone deny write,writeattr,writeextattr" app/test
aa archive -d app -o test.aar
```

### [CVE-2023-27943](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)

Було виявлено, що **Google Chrome не встановлював атрибут карантину** для завантажених файлів через певні внутрішні проблеми macOS.<sup>[[10]](#references)</sup>

### [CVE-2023-27951](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)

AppleDouble зберігає атрибути файлу в окремому файлі, назва якого починається з `._`; це дає змогу копіювати атрибути файлів **між комп’ютерами Mac**. Однак після розпакування файлу AppleDouble файл, назва якого починається з `._`, **не отримував атрибут карантину**.<sup>[[11]](#references)</sup>

```bash
mkdir test
echo a > test/a
echo b > test/b
echo ._a > test/._a
aa archive -d test/ -o test.aar

# If you download and decompress the resulting test.aar, test/._a won't have a quarantine attribute
```

Можливість створити файл, якому не буде встановлено атрибут карантину, дала змогу **обійти Gatekeeper.** Для цього потрібно було **створити файл образу диска (DMG) для застосунку** за домовленістю про іменування AppleDouble (додати на початку `._`) і створити **видимий файл як символічне посилання на цей прихований** файл без атрибута карантину.\
Коли **запускається файл DMG**, оскільки він не має атрибута карантину, він **обходить Gatekeeper**.

```bash
# Create an app bundle with the backdoor an call it app.app

echo "[+] creating disk image with app"
hdiutil create -srcfolder app.app app.dmg

echo "[+] creating directory and files"
mkdir
mkdir -p s/app
cp app.dmg s/app/._app.dmg
ln -s ._app.dmg s/app/app.dmg

echo "[+] compressing files"
aa archive -d s/ -o app.aar
```

### [CVE-2023-41067]

Apple виправила логічну помилку в LaunchServices у macOS Sonoma 14.0, удосконаливши перевірки. У публічному повідомленні лише зазначено, що застосунок міг обійти Gatekeeper, тож не робіть висновків про конкретний формат файла-переносника чи ланцюжок експлуатації лише на підставі запису CVE.<sup>[[13]](#references)</sup>

### [CVE-2024-27853]

Обхід Gatekeeper у macOS 14.4 (випущеній у березні 2024 року), спричинений обробкою шкідливих ZIP-архівів бібліотекою `libarchive`, давав змогу застосункам уникати перевірки. Оновіться до версії 14.4 або новішої, у якій Apple усунула цю проблему.<sup>[[1]](#references)</sup>

### [CVE-2024-44128](https://support.apple.com/en-us/121234)

Вбудований у завантажений застосунок **робочий процес швидкої дії Automator** міг запускатися без перевірки Gatekeeper, оскільки робочі процеси вважалися даними, а їх виконував допоміжний процес Automator поза звичайним шляхом запиту нотаріального засвідчення. Тому спеціально створений файл `.app`, що містить швидку дію для запуску скрипту оболонки (наприклад, у `Contents/PlugIns/*.workflow/Contents/document.wflow`), міг виконатися одразу після запуску. Apple додала додаткове діалогове вікно згоди та виправила шлях оцінювання у Ventura **13.7**, Sonoma **14.7** і Sequoia **15**.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quarantine-propagation-failures-at-extraction-and-copy-boundaries"></span>Збої передавання карантинного атрибута під час розпакування та копіювання

Дослідження 2024 року виявило прогалини в передаванні атрибута в протестованих версіях iZip (ZIP/TAR/7Z), Archiver (ARCHIVER/ZIP/TAR/7Z), BetterZip (ZIP/TAR/7Z), WinRAR (ZIP/TAR/7Z) і 7z Utility (DMG/ZIP/7Z); також було зафіксовано втрату атрибута під час копіювання з хоста до гостьової системи за допомогою VMware Tools. Згодом кілька постачальників оголосили про виправлення, тому розглядайте ці назви як підказки для **повторного тестування з урахуванням версій**, а не як постійний перелік вразливого програмного забезпечення. Та сама проблема межі довіри стосується й нативних сценаріїв Unix: `curl`/`scp` не додають карантинний атрибут, а консольні `tar`/`unzip` автоматично не успадковують його з архіву-контейнера.<sup>[[15]](#references)</sup>

Під час тестування на проникнення порівнюйте архів-контейнер і кінцеву програму після **кожного** переходу через браузер, поштовий клієнт, архіватор, образ диска, хмарну синхронізацію, спільну папку та копіювання у віртуальну машину. Явна відмова `spctl` не виправляє відсутній xattr: без карантинного атрибута звичайний шлях Gatekeeper під час першого відкриття може взагалі не запросити оцінювання.<sup>[[15]](#references)</sup>

```bash
# 1. Confirm the browser-downloaded carrier is quarantined
xattr -p com.apple.quarantine ./payload.zip

# 2. Extract/copy it through the application under test, then inspect the result
xattr -p com.apple.quarantine ./out/Payload.app || echo "QUARANTINE LOST"
spctl --assess --type execute -vv ./out/Payload.app

# 3. Enumerate every app bundle whose top-level directory lost the marker
find ./out -type d -name '*.app' -prune -exec sh -c \
  'for app do xattr -p com.apple.quarantine "$app" >/dev/null 2>&1 || echo "$app"; done' sh {} +
```

### <span class="translation-source-anchor" id="uchg-from-this-talk"></span>uchg (з цієї [доповіді](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf))

- Створіть каталог із програмою.
- Додайте до програми uchg.
- Стисніть програму у файл tar.gz.
- Надішліть файл tar.gz жертві.
- Жертва відкриває файл tar.gz і запускає програму.
- Gatekeeper не перевіряє програму.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="prevent-quarantine-xattr"></span>Запобігання додаванню xattr карантину

Якщо до пакета ".app" не додано xattr карантину, під час його запуску **Gatekeeper не спрацює**.

Див. [Трюки з файловою системою macOS](macos-fs-tricks/README.md#avoid-quarantine-xattrs-tricks): там описано примітиви на основі файлової системи, прапорців, ACL і AppleDouble, які можуть запобігти додаванню розширених атрибутів або видалити їх.





## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Безпека платформ Apple: про вміст оновлення безпеки macOS Sonoma 14.4 (містить CVE-2024-27853)](https://support.apple.com/en-us/HT214084)
- [2] [Eclectic Light: Як macOS тепер відстежує походження програм](https://eclecticlight.co/2023/05/10/how-macos-now-tracks-the-provenance-of-apps/)
- [3] [Apple: про вміст оновлення безпеки macOS Sonoma 14.7 / Ventura 13.7 (CVE-2024-44128)](https://support.apple.com/en-us/121234)
- [4] [MacRumors: macOS 15 Sequoia усуває обхід Gatekeeper через Control‑click «Відкрити»](https://www.macrumors.com/2024/08/06/macos-sequoia-gatekeeper-security-change/)
- [5] [WithSecure Labs: відкриття CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)
- [6] [CVE-2021-30990: обхід Gatekeeper у macOS](https://ronmasas.com/posts/bypass-macos-gatekeeper)
- [7] [Jamf Threat Labs виявила вразливість Safari, що дає змогу обійти Gatekeeper](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)
- [8] [Jamf Threat Labs виявила вразливість macOS Archive Utility, яка дає змогу обійти Gatekeeper (CVE-2022-32910)](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/)
- [9] [Ахіллесова п’ята Gatekeeper: виявлення вразливості macOS](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)
- [10] [F-Secure: виявлення обходу Gatekeeper (CVE-2023-27943)](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)
- [11] [Виявлення та повідомлення про експлойт для обходу Gatekeeper за допомогою Mac Monitor](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)
- [12] [CODE BLUE 2023: обхід механізмів безпеки та конфіденційності macOS — від Gatekeeper до System Integrity Protection (Koh Nakagawa)](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf)
- [13] [Apple: про вміст оновлення безпеки macOS Sonoma 14 (CVE-2023-41067)](https://support.apple.com/en-us/HT213940)
- [14] [Форуми розробників Apple: тестування нотаризованого продукту](https://developer.apple.com/forums/thread/130560)
- [15] [Unit 42: обхід Gatekeeper — виявлення слабких місць у механізмі безпеки macOS](https://unit42.paloaltonetworks.com/gatekeeper-bypass-macos/)
{{#include ../../../banners/hacktricks-training.md}}
