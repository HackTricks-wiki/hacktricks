# <span class="translation-source-anchor" id="macos-fs-tricks"></span>Трюки з ФС у macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="posix-permissions-combinations"></span>Комбінації дозволів POSIX

Для **каталогу** три біти дозволів означають не те саме, що для звичайного файла. `chmod(1)` називає біт виконання «**пошуком**», коли його застосовано до каталогу:<sup>[[2]](#references)</sup>

> `0100` Для файлів — дозволити власнику виконання. Для каталогів — дозволити власнику **шукати** в каталозі.

- **читання** — можна **перелічувати** записи каталогу (переглядати назви).
- **запис** — можна **створювати, перейменовувати й видаляти записи** в каталозі. Зверніть увагу: це властивість *батьківського* каталогу, а не файла: можна видалити файл, який не вдається прочитати чи змінити, якщо є дозвіл на запис у його батьківський каталог.
  - Щоб видалити **підкаталог** , він має бути порожнім, а для цього потрібні достатні права, щоб видалити все його вмістиме.
  - Якщо для каталогу встановлено **біт липкості** (`S_ISVTX`, як у `/tmp`), це обмежено: згідно з POSIX, процес може видаляти або перейменовувати в ньому файли лише за умови, що він є власником файла чи каталогу або має відповідні привілеї.<sup>[[1]](#references)</sup>
- **виконання / пошук** — дозволено **проходити** крізь каталог. Під час розв’язання шляху кожен компонент шукається «у каталозі, заданому попереднім компонентом», тож **втрата права пошуку для будь-якого компонента префікса шляху робить усе, що розташоване нижче, недоступним за шляхом**, навіть якщо кінцевий файл доступний для читання всім.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="dangerous-combinations"></span>Небезпечні комбінації

**Як перезаписати файл/каталог, власником якого є root**, але:

- Власник одного з батьківських **каталогів** у шляху — користувач
- Власник одного з батьківських **каталогів** у шляху — **група користувачів** із **правом запису**
- **Група** користувачів має право **запису** у **файл**

За будь-якої з наведених комбінацій зловмисник може **підставити** **символічне/жорстке посилання** за очікуваним шляхом, щоб отримати привілейований довільний доступ на запис.

### <span class="translation-source-anchor" id="folder-root-rx-special-case"></span>Особливий випадок: кореневий каталог R+X

Це безпосередньо випливає з наведеного вище правила розв’язання шляхів. Якщо **каталог надає права R+X лише root**, файли в ньому недоступні *за шляхом* усім іншим — але **біти дозволів самих файлів можуть бути доволі відкритими**. Перешкодою є лише каталог.

Тож будь-який механізм, який дає змогу винести файл **із цього каталогу** — привілейований процес, що **переміщує/перейменовує/копіює** шлях, вибраний зловмисником, у місце, крізь яке ви *можете* пройти, — перетворюється на засіб довільного читання без потреби обходити права самого файла:

```bash
# Reproduce the primitive locally
sudo mkdir -p /tmp/locked && sudo chmod 700 /tmp/locked
sudo sh -c 'echo secret > /tmp/locked/data.txt; chmod 644 /tmp/locked/data.txt'

ls -l /tmp/locked/data.txt   # Permission denied: cannot even stat through the directory
cat /tmp/locked/data.txt     # Permission denied

# The file itself is mode 644 - only the parent directory's search bit blocks you.
sudo ls -l /tmp/locked/
```

Шукайте привілейовані засоби переміщення файлів (інсталятори, програми ротації журналів, засоби збирання даних про аварійні завершення/діагностики, функції резервного копіювання та «експорту»), які приймають шлях до джерела від користувача з нижчими привілеями.

## <span class="translation-source-anchor" id="symbolic-link--hard-link"></span>Символічне / жорстке посилання

### <span class="translation-source-anchor" id="permissive-filefolder"></span>Файл/каталог із надмірно відкритими дозволами

Якщо привілейований процес записує дані у **файл** , який може **контролюватися** **користувачем із нижчими привілеями** або який користувач із нижчими привілеями міг **створити заздалегідь** . Користувач може просто **вказати на інший файл** за допомогою символічного або жорсткого посилання, і привілейований процес запише дані в цей файл.

Перевірте інші розділи, де зловмисник міг би **скористатися довільним записом для підвищення привілеїв**.

### <span class="translation-source-anchor" id="open-o_nofollow"></span>Відкрийте `O_NOFOLLOW`

Згідно з [`open(2)`](https://keith.github.io/xcode-man-pages/open.2.html): *«Якщо в масці використано `O_NOFOLLOW`, а цільовий файл, переданий до `open()`, є символічним посиланням, виклик `open()` завершиться помилкою».* Перевіряється лише **кінцевий** компонент — кожен **проміжний** компонент усе одно обробляється та переходить за посиланням. Отже, зловмисник усе ще може атакувати розробника, який «захистив» запис за допомогою `O_NOFOLLOW`, створивши символічне посилання в будь-якому **батьківському каталозі** цільового шляху.<sup>[[3]](#references)</sup>

На тій самій сторінці довідника описано прапорці, які справді усувають цю проблему:<sup>[[3]](#references)</sup>

- **`O_NOFOLLOW_ANY`** — *«якщо ... будь-який компонент шляху, переданого до `open()`, є символічним посиланням, виклик `open()` завершиться помилкою».*
- **`O_RESOLVE_BENEATH`** — *«якщо ... під час розв’язання вказаного шляху виходить за межі каталогу, пов’язаного з FD, виклик `openat()` завершиться помилкою».*

Інші варіанти — використовувати `openat()` відносно дескриптора каталогу (FD), який ви вже перевірили, або `realpath()` із повторною перевіркою; це решта способів запобігти підміні символічних посилань у проміжних компонентах шляху.

## .fileloc

Файли з розширенням **`.fileloc`** можуть вказувати на інші програми або виконувані файли, тож під час відкриття буде запущено саме цю програму чи файл.\
Приклад:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>URL</key>
    <string>file:///System/Applications/Calculator.app</string>
    <key>URLPrefix</key>
    <integer>0</integer>
</dict>
</plist>
```

## <span class="translation-source-anchor" id="file-descriptors"></span>Дескриптори файлів

### <span class="translation-source-anchor" id="leak-fd-no-o_cloexec"></span>Витік FD (без `O_CLOEXEC`)

Якщо виклик `open` не містить прапорця `O_CLOEXEC`, дочірній процес успадкує дескриптор файлу. Отже, якщо привілейований процес відкриє привілейований файл і запустить процес, контрольований зловмисником, той **успадкує FD привілейованого файлу**.

Класичний приклад — **LPE через `DYLD_PRINT_TO_FILE` в OS X 10.10** ([SektionEins](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html)):<sup>[[4]](#references)</sup>

- `dyld` враховував `DYLD_PRINT_TO_FILE=/path` навіть у **обмежених (suid root) бінарних файлах**, оскільки цю конкретну змінну обробляли поза `processDyldEnvironmentVariable()`.
- Він виконував `open(loggingPath, O_WRONLY | O_CREAT | O_APPEND, 0644)`, тож **створював файл, власником якого був root, за довільним шляхом**.
- FD **ніколи не закривався і не мав прапорця close-on-exec**, тому кожен дочірній процес бінарного файла suid успадковував **доступний для запису FD до файла, власником якого був root**.
- Наприклад, запуск `DYLD_PRINT_TO_FILE=/etc/target suid_binary`, а потім читання номера успадкованого FD у дочірньому процесі давали змогу довільно записувати у файли, власником яких був root; `fcntl(fd, F_SETFL, 0)` навіть скидав `O_APPEND`, даючи змогу перезаписувати файл замість дописування.

Така сама схема трапляється щоразу, коли привілейований процес відкриває файл **перед** запуском через `exec` чогось, що ви контролюєте (допоміжних утиліт, редакторів на зразок `crontab`, запущених через `$EDITOR`, файлів журналу чи налагодження, відкритих за шляхом зі змінної середовища тощо). Перелічіть успадковані FD за допомогою:

```bash
# From inside the child process
ls -l /dev/fd/
# or
lsof -p $$
```

Будь-який дескриптор із номером понад `2`, що вказує на файл, який ви не можете відкрити самостійно, дає змогу довільно записувати (або читати) дані.

## <span class="translation-source-anchor" id="avoid-quarantine-xattrs-tricks"></span>Уникайте трюків із quarantine xattrs

### <span class="translation-source-anchor" id="remove-it"></span>Видаліть його

```bash
xattr -d com.apple.quarantine /path/to/file_or_app
```

### <span class="translation-source-anchor" id="uchg--uchange--uimmutable-flag"></span>Прапорець uchg / uchange / uimmutable

Якщо файл/папка має цей незмінний атрибут, додати до нього xattr буде неможливо

```bash
echo asd > /tmp/asd
chflags uchg /tmp/asd # "chflags uchange /tmp/asd" or "chflags uimmutable /tmp/asd"
xattr -w com.apple.quarantine "" /tmp/asd
xattr: [Errno 1] Operation not permitted: '/tmp/asd'

ls -lO /tmp/asd
# check the "uchg" in the output
```

### <span class="translation-source-anchor" id="file-systems-without-xattr-support"></span>Файлові системи без підтримки xattr

Не кожна файлова система, яку може підключити macOS, нативно зберігає **розширені атрибути** . HFS+ і APFS їх підтримують; **FAT32, exFAT і (більшість) підключень NFS — ні** — macOS емулює їх, записуючи допоміжний файл **AppleDouble** з назвою `._<filename>` ([The Eclectic Light Company](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)).<sup>[[5]](#references)</sup>

Це важливо для карантину, оскільки xattr зберігається лише тоді, коли його можна записати **й прочитати назад** із того самого тому:

```bash
# Check whether a mount point round-trips xattrs at all
xattr -w com.apple.quarantine "0081;00000000;test;" /Volumes/SOMEUSB/file
xattr -p com.apple.quarantine /Volumes/SOMEUSB/file
ls -a /Volumes/SOMEUSB/          # look for the ._file AppleDouble companion
```

Якщо згодом том читається через шлях, який ігнорує супровідний файл `._` (або цей файл видалено чи очищено), файл надходить **без прапорця карантину** — і незаконтейнеризованої програми `.app` достатньо, щоб обійти App Sandbox, як описано в [Налагодження та обхід macOS Sandbox](../macos-sandbox/macos-sandbox-debug-and-bypass/README.md#bypassing-quarantine-attribute).

### <span class="translation-source-anchor" id="writeextattr-acl-and-appledouble-quarantine-behavior"></span>Поведінка writeextattr ACL і AppleDouble щодо карантину

Приклад ACL `writeextattr`, механізм AppleDouble `com.apple.acl.text`, а також етапи створення й перевірки допоміжного файла описано в [Відтворення обходу AppleDouble/ACL карантину](macos-appledouble-acl-quarantine-bypass.md).

## <span class="translation-source-anchor" id="bypass-signature-checks"></span>Обхід перевірок підпису

### <span class="translation-source-anchor" id="bypass-platform-binaries-checks"></span>Обхід перевірок платформних бінарних файлів

Деякі перевірки безпеки визначають, чи є бінарний файл **платформним**, наприклад, щоб дозволити підключення до служби XPC. Однак, як показано в матеріалі про обхід за посиланням https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/, цю перевірку можна обійти, отримавши платформний бінарний файл (наприклад, /bin/ls) і впровадивши експлойт через dyld за допомогою змінної середовища змінну `DYLD_INSERT_LIBRARIES`.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="bypass-flags-cs_require_lv-and-cs_forced_lv"></span>Обхід прапорців `CS_REQUIRE_LV` і `CS_FORCED_LV`

Бінарний файл, що виконується, може змінити власні прапорці, щоб обійти перевірки, наприклад, таким кодом:<sup>[[7]](#references)</sup>

```c
// Code from https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/
int pid = getpid();
NSString *exePath = NSProcessInfo.processInfo.arguments[0];

uint32_t status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
status |= 0x2000; // CS_REQUIRE_LV
csops(pid, 9, &status, 4); // CS_OPS_SET_STATUS

status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
NSLog(@"=====Inject successfully into %d(%@), csflags=0x%x", pid, exePath, status);
```



## <span class="translation-source-anchor" id="bypass-code-signatures"></span>Обхід підписів коду

Пакети містять файл **`_CodeSignature/CodeResources`** , у якому зберігається **хеш** кожного **файла** в **пакеті**. Зверніть увагу, що хеш CodeResources також **вбудовано у виконуваний файл**, тому його теж не можна змінювати.

Однак є файли, підпис яких не перевіряється: вони позначені ключем omit у plist, наприклад:

```xml
<dict>
...
	<key>rules</key>
	<dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
	</dict>
	<key>rules2</key>
...
		<key>^(.*/index.html)?\.DS_Store$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>2000</real>
		</dict>
...
		<key>^PkgInfo$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>20</real>
		</dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
</dict>
```

Підпис ресурсу можна обчислити з командного рядка за допомогою:

```bash
openssl dgst -binary -sha1 /System/Cryptexes/App/System/Applications/Safari.app/Contents/Resources/AppIcon.icns | openssl base64
```

## <span class="translation-source-anchor" id="mount-dmgs"></span>Підключення образів DMG

Користувач може підключити власний образ DMG, навіть поверх деяких наявних папок. Ось як можна створити власний пакет DMG із довільним вмістом:

```bash
# Create the volume
hdiutil create /private/tmp/tmp.dmg -size 2m -ov -volname CustomVolName -fs APFS 1>/dev/null
mkdir /private/tmp/mnt

# Mount it
hdiutil attach -mountpoint /private/tmp/mnt /private/tmp/tmp.dmg 1>/dev/null

# Add custom content to the volume
mkdir /private/tmp/mnt/custom_folder
echo "hello" > /private/tmp/mnt/custom_folder/custom_file

# Detach it
hdiutil detach /private/tmp/mnt 1>/dev/null

# Next time you mount it, it will have the custom content you wrote

# You can also create a dmg from an app using:
hdiutil create -srcfolder justsome.app justsome.dmg
```

Зазвичай macOS монтує диск, звертаючись до Mach-служби `com.apple.DiskArbitrarion.diskarbitrariond` (надається `/usr/libexec/diskarbitrationd`). Якщо додати параметр `-d` до plist-файлу LaunchDaemons і перезапустити службу, журнали зберігатимуться у файлі `/var/log/diskarbitrationd.log`.\
Однак можна використовувати такі інструменти, як `hdik` і `hdiutil`, щоб безпосередньо взаємодіяти з kext-модулем `com.apple.driver.DiskImages`.

## <span class="translation-source-anchor" id="arbitrary-writes"></span>Довільний запис

### <span class="translation-source-anchor" id="periodic-sh-scripts"></span>Періодичні shell-скрипти

Якщо ваш скрипт може інтерпретуватися як **shell-скрипт** , можна перезаписати shell-скрипт **`/etc/periodic/daily/999.local`** , який запускатиметься щодня.

Ви можете **імітувати** запуск цього скрипту за допомогою: **`sudo periodic daily`**

### <span class="translation-source-anchor" id="daemons"></span>Демони

Створіть довільний **LaunchDaemon** , наприклад **`/Library/LaunchDaemons/xyz.hacktricks.privesc.plist`** , із plist-файлом, який запускає довільний скрипт, наприклад:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
    <dict>
        <key>Label</key>
        <string>com.sample.Load</string>
        <key>ProgramArguments</key>
        <array>
            <string>/Applications/Scripts/privesc.sh</string>
        </array>
        <key>RunAtLoad</key>
        <true/>
    </dict>
</plist>
```

Просто створіть скрипт `/Applications/Scripts/privesc.sh` із **командами** , які потрібно виконати від імені root.

### <span class="translation-source-anchor" id="sudoers-file"></span>Файл sudoers

Якщо у вас є **можливість довільного запису**, ви можете створити файл у каталозі **`/etc/sudoers.d/`** , надавши собі привілеї **sudo** .

### <span class="translation-source-anchor" id="path-files"></span>Файли PATH

Файл **`/etc/paths`** — одне з основних джерел значень змінної середовища PATH. Для його перезапису потрібні права root, але якщо скрипт із **привілейованого процесу** виконує якусь **команду без повного шляху**, можливо, ви зможете її **перехопити** , змінивши цей файл.

Також можна записувати файли в **`/etc/paths.d`** , щоб додавати нові каталоги до змінної середовища `PATH`.

### cups-files.conf

Цей метод використано в [цьому описі](https://www.kandji.io/blog/macos-audit-story-part1).<sup>[[8]](#references)</sup>

Створіть файл `/etc/cups/cups-files.conf` із таким вмістом:

```
ErrorLog /etc/sudoers.d/lpe
LogFilePerm 777
<some junk>
```

Це створить файл `/etc/sudoers.d/lpe` із правами доступу 777. Зайвий текст наприкінці потрібен, щоб ініціювати створення журналу помилок.

Потім запишіть у `/etc/sudoers.d/lpe` необхідну конфігурацію для підвищення привілеїв, наприклад `%staff ALL=(ALL) NOPASSWD:ALL`.

Потім знову змініть файл `/etc/cups/cups-files.conf`, задавши `LogFilePerm 700`, щоб новий файл sudoers став дійсним, викликавши `cupsctl`.

### <span class="translation-source-anchor" id="sandbox-escape"></span>Вихід із пісочниці

Із пісочниці macOS можна вийти, маючи можливість довільного запису у файлову систему. Приклади наведено на сторінці [Автозапуск у macOS](../../../../macos-auto-start-locations.md), але поширений спосіб — створити файл налаштувань Terminal у `~/Library/Preferences/com.apple.Terminal.plist`, який запускає команду під час запуску, і викликати його за допомогою `open`.

## <span class="translation-source-anchor" id="generate-writable-files-as-other-users"></span>Створення файлів, доступних для запису, від імені інших користувачів

Дуже поширений примітив для підвищення привілеїв — змусити **привілейований процес створити для вас файл** у каталозі, який ви контролюєте, а потім зберегти **доступ на запис** до цього файла. Для цього потрібні дві умови:

1. Каталог, яким ви володієте (або в якому можете встановити **успадковуваний ACL**), щоб усе створене в ньому успадковувало ваші дозволи.
2. Привілейований процес або процес із `suid`, якому можна вказати, **де** створити файл — зазвичай через змінну середовища для налагодження чи журналювання, файл конфігурації або API XPC допоміжної програми.

Саме **успадковуваний ACL** дає змогу вам записувати у створений файл, хоча він належить іншому користувачеві. Прапорці успадкування `file_inherit` / `directory_inherit` задокументовано в [`chmod(1)`](https://keith.github.io/xcode-man-pages/chmod.1.html):<sup>[[2]](#references)</sup>

```bash
DIRNAME=/tmp/inherit_test
mkdir -p "$DIRNAME"

# file_inherit + directory_inherit => everything created inside is writable by me
chmod +a "$(whoami) allow read,write,append,execute,readattr,writeattr,readextattr,writeextattr,chown,delete,writesecurity,readsecurity,list,search,add_file,add_subdirectory,delete_child,file_inherit,directory_inherit" "$DIRNAME"

ls -lde "$DIRNAME"   # confirm the ACE is present
```

Тепер будь-який файл, створений привілейованим процесом у `$DIRNAME`, буде **доступний для запису вам**. Якщо цей каталог також є місцем, вміст якого згодом **виконується від імені root** (`/etc/periodic/*`, `/etc/cron.d`, `/etc/sudoers.d`, каталог LaunchDaemon тощо), це прямий шлях до підвищення привілеїв до root. Див. розділи [Файл Sudoers](#sudoers-file) і [cups-files.conf](#cups-filesconf) вище, щоб дізнатися, що записати, коли отримаєте файл.

Повний приклад ланцюжка «змінна середовища змушує процес root створити файл, а файловий дескриптор витікає до вас» див. вище в розділі [Витік файлового дескриптора (без `O_CLOEXEC`)](#leak-fd-no-o_cloexec).

## <span class="translation-source-anchor" id="posix-shared-memory"></span>Спільна пам’ять POSIX

**Спільна пам’ять POSIX** дає змогу процесам в операційних системах, сумісних із POSIX, отримувати доступ до спільної ділянки пам’яті, забезпечуючи швидший обмін даними порівняно з іншими методами міжпроцесної взаємодії. Для цього створюють або відкривають об’єкт спільної пам’яті за допомогою `shm_open()`, задають його розмір через `ftruncate()` і відображають його в адресний простір процесу за допомогою `mmap()`. Після цього процеси можуть безпосередньо читати цю ділянку пам’яті й записувати в неї. Щоб керувати одночасним доступом і запобігати пошкодженню даних, часто використовують механізми синхронізації, як-от м’ютекси або семафори. Зрештою процеси скасовують відображення спільної пам’яті й закривають її за допомогою `munmap()` і `close()`, а за бажанням видаляють об’єкт пам’яті за допомогою `shm_unlink()`. Ця система особливо ефективна для швидкого й продуктивного IPC у середовищах, де кільком процесам потрібен швидкий доступ до спільних даних.

<details>

<summary>Приклад коду виробника</summary>

```c
// gcc producer.c -o producer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Create the shared memory object
    int shm_fd = shm_open(name, O_CREAT | O_RDWR, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Configure the size of the shared memory object
    if (ftruncate(shm_fd, SIZE) == -1) {
        perror("ftruncate");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Write to the shared memory
    sprintf(ptr, "Hello from Producer!");

    // Unmap and close, but do not unlink
    munmap(ptr, SIZE);
    close(shm_fd);

    return 0;
}
```

</details>

<details>

<summary>Приклад коду споживача</summary>

```c
// gcc consumer.c -o consumer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Open the shared memory object
    int shm_fd = shm_open(name, O_RDONLY, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Read from the shared memory
    printf("Consumer received: %s\n", (char *)ptr);

    // Cleanup
    munmap(ptr, SIZE);
    close(shm_fd);
    shm_unlink(name); // Optionally unlink

    return 0;
}

```

</details>

## <span class="translation-source-anchor" id="macos-guarded-descriptors"></span>Захищені дескриптори macOS

**Захищені дескриптори macOS** — це функція безпеки, запроваджена в macOS для підвищення безпеки й надійності **операцій із файловими дескрипторами** в користувацьких програмах. Ці захищені дескриптори дають змогу пов’язувати з файловими дескрипторами певні обмеження, або «захисти», дотримання яких забезпечує ядро.

Ця функція особливо корисна для запобігання певним типам вразливостей безпеки, як-от **несанкціонований доступ до файлів** або **стани гонитви**. Такі вразливості виникають, наприклад, коли потік звертається до файлового дескриптора й надає **іншому вразливому потоку доступ до нього** , або коли файловий дескриптор **успадковується** вразливим дочірнім процесом. До цієї функціональності належать такі функції:

- `guarded_open_np`: відкриває файловий дескриптор із захистом
- `guarded_close_np`: закриває його
- `change_fdguard_np`: Змінити прапорці захисту дескриптора (навіть зняти захист)

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [POSIX.1-2024 — базові визначення, розд. 4 (права доступу до файлів, захист каталогів, розв’язання шляхів)](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap04.html)
- [2] [Сторінка довідки `chmod(1)`](https://keith.github.io/xcode-man-pages/chmod.1.html) (біт пошуку/виконання каталогу, прапорці успадкування ACL)
- [3] [Сторінка довідки `open(2)`](https://keith.github.io/xcode-man-pages/open.2.html) (`O_NOFOLLOW`, `O_NOFOLLOW_ANY`, `O_RESOLVE_BENEATH`)
- [4] [SektionEins — підвищення локальних привілеїв через DYLD_PRINT_TO_FILE в OS X 10.10](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html) (витік дескриптора файлу без close-on-exec)
- [5] [The Eclectic Light Company — Які файлові системи й хмарні служби зберігають розширені атрибути?](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)
- [7] [Mickey (Jhftss) — Нова ера обходу пісочниці macOS](https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/)
- [8] [Kandji — Виявлення вразливостей Apple: аудит diskarbitrationd і storagekitd, частина 1](https://www.kandji.io/blog/macos-audit-story-part1)

{{#include ../../../../banners/hacktricks-training.md}}
