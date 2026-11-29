# <span class="translation-source-anchor" id="forensics-linux"></span><span class="translation-source-anchor" id="linux-forensics"></span>Форензика Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Початковий збір інформації

### <span class="translation-source-anchor" id="базова-інформація"></span><span class="translation-source-anchor" id="basic-information"></span>Основна інформація

Насамперед рекомендується мати **USB-накопичувач** із **завідомо справними бінарними файлами та бібліотеками** (можна просто взяти Ubuntu й скопіювати каталоги _/bin_, _/sbin_, _/lib,_ і _/lib64_), потім змонтувати USB-накопичувач і змінити змінні середовища, щоб використовувати ці бінарні файли:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Після того як ви налаштували систему на використання надійних і відомих бінарних файлів, можна почати **збирати базову інформацію**:

```bash
date #Date and time (Clock may be skewed, Might be at a different timezone)
uname -a #OS info
ifconfig -a || ip a #Network interfaces (promiscuous mode?)
ps -ef #Running processes
netstat -anp #Proccess and ports
lsof -V #Open files
netstat -rn; route #Routing table
df; mount #Free space and mounted devices
free #Meam and swap space
w #Who is connected
last -Faiwx #Logins
lsmod #What is loaded
cat /etc/passwd #Unexpected data?
cat /etc/shadow #Unexpected data?
find /directory -type f -mtime -1 -print #Find modified files during the last minute in the directory
```

#### <span class="translation-source-anchor" id="suspicious-information"></span>Підозріла інформація

Збираючи базову інформацію, слід перевіряти незвичні ознаки, зокрема:

- **Процеси root** зазвичай мають невеликі PID, тому процес root із великим PID може викликати підозру
- Перевірте **зареєстровані входи** користувачів без оболонки у `/etc/passwd`
- Перевірте наявність **хешів паролів** у `/etc/shadow` для користувачів без оболонки

### <span class="translation-source-anchor" id="memory-dump"></span>Дамп пам’яті

Щоб отримати дамп пам’яті запущеної системи, рекомендовано використовувати [**LiME**](https://github.com/504ensicsLabs/LiME).\
Для його **компіляції** потрібне **те саме ядро**, яке використовує машина жертви.

> [!TIP]
> Пам’ятайте, що **не можна встановлювати LiME чи будь-що інше** на машину жертви, оскільки це внесе до неї низку змін

Отже, якщо у вас є ідентична версія Ubuntu, можна виконати `apt-get install lime-forensics-dkms`\
В інших випадках потрібно завантажити [**LiME**](https://github.com/504ensicsLabs/LiME) з GitHub і скомпілювати його з відповідними заголовками ядра. Щоб **отримати заголовки саме тієї версії ядра**, яку використовує машина жертви, можна просто **скопіювати каталог** `/lib/modules/<kernel version>` на свою машину, а потім **скомпілювати** LiME з використанням цих заголовків:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME підтримує 3 **формати**:

- Raw (усі сегменти об’єднані один за одним)
- Padded (те саме, що й Raw, але з нулями в правій частині)
- Lime (рекомендований формат із метаданими

LiME також можна використовувати, щоб **передавати дамп мережею** замість зберігання його в системі, вказавши, наприклад: `path=tcp:4444`

### <span class="translation-source-anchor" id="disk-imaging"></span>Створення образу диска

#### <span class="translation-source-anchor" id="вимкнення"></span><span class="translation-source-anchor" id="shutting-down"></span>Вимкнення системи

Перш за все, вам потрібно буде **вимкнути систему**. Це не завжди можливо, оскільки іноді система є робочим сервером, який компанія не може дозволити собі вимкнути.\
Є **2 способи** вимкнути систему: **звичайне вимкнення** та **«висмикування вилки з розетки»**. Перший спосіб дозволить **процесам завершитися у звичайному порядку**, а **файловій системі** — **синхронізуватися**, але водночас дасть змогу потенційному **шкідливому ПЗ** **знищити докази**. Висмикування вилки з розетки може призвести до **втрати частини інформації** (втрати будуть незначними, оскільки ми вже створили образ пам’яті) і **не дасть шкідливому ПЗ жодної можливості** щось із цим зробити. Тому, якщо ви **підозрюєте** наявність **шкідливого ПЗ**, просто виконайте в системі **команду** **`sync`** і висмикніть вилку з розетки.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Створення образу диска

Важливо пам’ятати: **перш ніж підключати свій комп’ютер до чогось, пов’язаного зі справою**, переконайтеся, що відповідний носій буде **змонтовано лише для читання**, щоб не змінити жодної інформації.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Попередній аналіз образу диска

Створення образу диска без додаткових даних.

```bash
#Find out if it's a disk image using "file" command
file disk.img
disk.img: Linux rev 1.0 ext4 filesystem data, UUID=59e7a736-9c90-4fab-ae35-1d6a28e5de27 (extents) (64bit) (large files) (huge files)

#Check which type of disk image it's
img_stat -t evidence.img
raw
#You can list supported types with
img_stat -i list
Supported image format types:
        raw (Single or split raw file (dd))
        aff (Advanced Forensic Format)
        afd (AFF Multiple File)
        afm (AFF with external metadata)
        afflib (All AFFLIB image formats (including beta ones))
        ewf (Expert Witness Format (EnCase))

#Data of the image
fsstat -i raw -f ext4 disk.img
FILE SYSTEM INFORMATION
--------------------------------------------
File System Type: Ext4
Volume Name:
Volume ID: 162850f203fd75afab4f1e4736a7e776

Last Written at: 2020-02-06 06:22:48 (UTC)
Last Checked at: 2020-02-06 06:15:09 (UTC)

Last Mounted at: 2020-02-06 06:15:18 (UTC)
Unmounted properly
Last mounted on: /mnt/disk0

Source OS: Linux
[...]

#ls inside the image
fls -i raw -f ext4 disk.img
d/d 11: lost+found
d/d 12: Documents
d/d 8193:       folder1
d/d 8194:       folder2
V/V 65537:      $OrphanFiles

#ls inside folder
fls -i raw -f ext4 disk.img 12
r/r 16: secret.txt

#cat file inside image
icat -i raw -f ext4 disk.img 16
ThisisTheMasterSecret
```

## <span class="translation-source-anchor" id="пошук-відомого-malware"></span><span class="translation-source-anchor" id="search-for-known-malware"></span>Пошук відомого шкідливого ПЗ

### <span class="translation-source-anchor" id="modified-system-files"></span>Змінені системні файли

Linux пропонує інструменти для перевірки цілісності системних компонентів, що вкрай важливо для виявлення потенційно проблемних файлів.<sup>[[1]](#references)</sup>

- **Системи на базі RedHat**: Використовуйте `rpm -Va` для комплексної перевірки.
- **Системи на базі Debian**: Використовуйте `dpkg --verify` для початкової перевірки, а потім `debsums | grep -v "OK$"` (після встановлення `debsums` за допомогою `apt-get install debsums`), щоб виявити проблеми.

### <span class="translation-source-anchor" id="засоби-виявлення-malwarerootkit"></span><span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Засоби виявлення шкідливого ПЗ та руткітів

Прочитайте наведену нижче сторінку, щоб дізнатися про інструменти, корисні для пошуку шкідливого ПЗ:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="пошук-встановлених-програм"></span><span class="translation-source-anchor" id="search-installed-programs"></span>Пошук установлених програм

Щоб ефективно шукати встановлені програми в системах Debian і RedHat, використовуйте системні журнали та бази даних разом із ручною перевіркою типових каталогів.<sup>[[1]](#references)</sup>

- У Debian перевірте _**`/var/lib/dpkg/status`**_ і _**`/var/log/dpkg.log`**_, щоб отримати відомості про встановлення пакетів, використовуючи `grep` для відбору потрібної інформації.
- Користувачі RedHat можуть виконати запит до бази даних RPM за допомогою `rpm -qa --root=/mntpath/var/lib/rpm`, щоб отримати список установлених пакетів.

Щоб виявити програми, встановлені вручну або поза цими менеджерами пакетів, перевірте такі каталоги, як _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ і _**`/sbin`**_. Поєднуйте перегляд вмісту каталогів із командами, специфічними для системи, щоб виявити виконувані файли, не пов’язані з відомими пакетами, і зробити пошук усіх установлених програм повнішим.

```bash
# Debian package and log details
cat /var/lib/dpkg/status | grep -E "Package:|Status:"
cat /var/log/dpkg.log | grep installed
# RedHat RPM database query
rpm -qa --root=/mntpath/var/lib/rpm
# Listing directories for manual installations
ls /usr/sbin /usr/bin /bin /sbin
# Identifying non-package executables (Debian)
find /sbin/ -exec dpkg -S {} \; | grep "no path found"
# Identifying non-package executables (RedHat)
find /sbin/ –exec rpm -qf {} \; | grep "is not"
# Find exacuable files
find / -type f -executable | grep <something>
```

## <span class="translation-source-anchor" id="відновлення-видалених-запущених-бінарних-файлів"></span><span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Відновлення видалених виконуваних файлів, які ще працюють

Уявіть процес, запущений із /tmp/exec, після чого файл було видалено. Його можна відновити.

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="тріаж-трасування-системних-викликів-за-допомогою-sqlite-та-fts5"></span><span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Аналіз трасування системних викликів за допомогою SQLite та FTS5

Якщо процес усе ще працює або його можна повторно запустити в лабораторному середовищі, **`strace`** дає змогу швидко отримати трасування його поведінки без модулів ядра чи повної телеметрії EDR. Для великих трасувань не читайте сирий журнал безпосередньо й не вставляйте його в LLM: збережіть його в базі даних **SQLite** і запитуйте лише мінімально необхідну частину.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> Під’єднання `strace` змінює часові характеристики процесу й може вплинути на стани гонитви або інші нестабільні помилки. За можливості відтворюйте поведінку на копії системи або в лабораторному середовищі.

### <span class="translation-source-anchor" id="збір"></span><span class="translation-source-anchor" id="capture"></span>Збирання трасування

Для нового процесу:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Для запущеного процесу:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Корисні параметри:

- `-ff`: відстежувати дочірні процеси й потоки та зберігати вивід окремо для кожного процесу
- `-ttt`: позначати час у форматі Unix для зручного зіставлення подій на часовій шкалі
- `-yy`: за можливості визначати шляхи до файлів або сокети, на які вказують файлові дескриптори
- `-s 4096`: не допускати обрізання довгих шляхів і аргументів-буферів

### <span class="translation-source-anchor" id="normalize"></span>Нормалізація

Практична схема: один рядок на кожен системний виклик і один рядок на кожен аргумент:

```sql
CREATE TABLE syscalls (
    id        INTEGER PRIMARY KEY,
    pid       INTEGER NOT NULL,
    timestamp REAL    NOT NULL,
    name      TEXT    NOT NULL,
    ret_val   INTEGER,
    errno     TEXT
);

CREATE TABLE syscall_args (
    id         INTEGER PRIMARY KEY,
    syscall_id INTEGER NOT NULL REFERENCES syscalls(id),
    position   INTEGER NOT NULL,
    raw        TEXT    NOT NULL,
    type       INTEGER NOT NULL
);
```

Це дає змогу не зводити різнорідні рядки системних викликів в одну широку таблицю та забезпечує передбачувані з’єднання таблиць під час сортування знахідок за пріоритетом.

### <span class="translation-source-anchor" id="індексуйте-текстові-аргументи-за-допомогою-fts5"></span><span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Індексуйте аргументи з великою кількістю тексту за допомогою FTS5

Наївний пошук шляхів за допомогою `LIKE "%...%"` стає дуже повільним на великих трасуваннях. Створіть індекс FTS5 для тексту аргументів і виконуйте пошук у ньому:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Приклад: відновити відомості про файлову активність у `/tmp`, не переглядаючи кожен рядок:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="дослідження-з-високою-інформативністю"></span><span class="translation-source-anchor" id="high-signal-investigations"></span>Розслідування за найінформативнішими ознаками

- **Підміна через PATH / фальшивий sudo**: шукайте операції запису та дії `chmod`/`rename` у `~/.local/bin/`, а потім зіставте їх із пізнішими викликами `execve` для назв, схожих на привілейовані команди, як-от `sudo`.
- **TOCTOU щодо тимчасових файлів**: відстежуйте той самий шлях `/tmp/...` у викликах `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` та `execve`, щоб виявити проміжки між перевіркою та використанням.
- **Першопричина збою**: зіставте `mmap` файлу з операціями запису або скорочення того самого inode/шляху іншим процесом, а потім перевірте послідовність сигналів і завершення процесу на наявність `SIGBUS`.
- **Відновлення мережевих адрес призначення**: фільтруйте `connect`, `sendto`, `sendmsg`, `recvfrom` та аргументи, пов’язані із сокетами, щоб отримати IP-адреси й порти віддалених вузлів.

### <span class="translation-source-anchor" id="аналіз-trace-за-допомогою-llm"></span><span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Аналіз трасування за допомогою LLM

Якщо ви хочете залучити LLM до аналізу, надайте їй доступ до SQLite **лише для читання** та повну схему бази даних. Дозвольте їй виконувати SQL-запити безпосередньо, замість того щоб обмежувати доступ до бази даних вузькоспеціалізованими допоміжними функціями. Зазвичай це краще працює для об’єднання таблиць, зіставлення подій у часі та пошуку за допомогою FTS.

Практичні правила:

- Залишайте базу даних доступною лише для читання, наприклад через `sqlite3 'file:trace.db?mode=ro'`.
- Надайте моделі приклади коректних запитів із `JOIN` та `FTS5 MATCH`.
- **Не** вставляйте в запит до моделі необроблені журнали `strace` розміром у кілька гігабайтів.
- Ставте конкретні запитання, наприклад:
  - "Перелічіть постійні файли, до яких ця програма виконувала запис."
  - "Чи створювала вона або замінювала виконувані файли в каталогах PATH, контрольованих користувачем?"
  - "Поясніть, чому це трасування завершується сигналом SIGBUS."

## <span class="translation-source-anchor" id="перевірка-розташувань-autostart"></span><span class="translation-source-anchor" id="inspect-autostart-locations"></span>Перевірка розташувань автозапуску

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Заплановані завдання

```bash
cat /var/spool/cron/crontabs/*  \
/var/spool/cron/atjobs \
/var/spool/anacron \
/etc/cron* \
/etc/at* \
/etc/anacrontab \
/etc/incron.d/* \
/var/spool/incron/* \

#MacOS
ls -l /usr/lib/cron/tabs/ /Library/LaunchAgents/ /Library/LaunchDaemons/ ~/Library/LaunchAgents/
```

#### <span class="translation-source-anchor" id="пошук-зловживання-cronanacron-через-0anacron-і-підозрілі-заглушки"></span><span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Пошук: зловживання Cron/Anacron через 0anacron і підозрілі файли-заглушки
Зловмисники часто змінюють файл-заглушку 0anacron, що міститься в кожному каталозі /etc/cron.*/, щоб забезпечити періодичне виконання.<sup>[[4]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-відкат-hardening-ssh-і-backdoor-shells"></span><span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Пошук: скасування посилення захисту SSH та оболонки з бекдором
Зміни в sshd_config та оболонках системних облікових записів часто вносять після експлуатації, щоб зберегти доступ.<sup>[[4]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="пошук-маркери-cloud-c2-dropboxcloudflare-tunnel"></span><span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Пошук: маркери хмарного C2 (Dropbox/Cloudflare Tunnel)
- Маячки Dropbox API зазвичай використовують api.dropboxapi.com або content.dropboxapi.com через HTTPS із токенами Authorization: Bearer.
  - Шукайте в proxy/Zeek/NetFlow неочікуваний вихідний трафік до Dropbox із серверів.
- Cloudflare Tunnel (`cloudflared`) забезпечує резервний канал C2 через вихідне з’єднання на порт 443.<sup>[[4]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Служби

Шляхи, за якими шкідливе ПЗ може бути встановлене як служба:

- **/etc/inittab**: Викликає скрипти ініціалізації, як-от rc.sysinit, які далі запускають скрипти автозапуску.
- **/etc/rc.d/** і **/etc/rc.boot/**: Містять скрипти запуску служб; другий каталог трапляється в старіших версіях Linux.
- **/etc/init.d/**: Використовується в деяких версіях Linux, як-от Debian, для зберігання скриптів автозапуску.
- Служби також можуть активуватися через **/etc/inetd.conf** або **/etc/xinetd/**, залежно від варіанта Linux.
- **/etc/systemd/system**: Каталог для скриптів керування системою та службами.
- **/etc/systemd/system/multi-user.target.wants/**: Містить посилання на служби, які мають запускатися на рівні виконання з підтримкою кількох користувачів.
- **/usr/local/etc/rc.d/**: Для власних служб або служб сторонніх розробників.
- **\~/.config/autostart/**: Для програм автоматичного запуску конкретного користувача; тут може ховатися шкідливе ПЗ, націлене на користувача.
- **/lib/systemd/system/**: Стандартні файли юнітів для всієї системи, надані встановленими пакетами.

#### <span class="translation-source-anchor" id="пошук-systemd-timers-і-transient-units"></span><span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Пошук: таймери systemd і тимчасові юніти

Механізми закріплення через systemd не обмежуються файлами `.service`. Дослідіть юніти `.timer`, юніти рівня користувача та **тимчасові юніти**, створені під час роботи.

```bash
# Enumerate timers and inspect referenced services
systemctl list-timers --all
systemctl cat <name>.timer
systemctl cat <name>.service

# Search common system and user paths
find /etc/systemd/system /run/systemd/system /usr/lib/systemd/system -maxdepth 3 \( -name '*.service' -o -name '*.timer' \) -ls
find /home -path '*/.config/systemd/user/*' -type f \( -name '*.service' -o -name '*.timer' \) -ls

# Transient units created via systemd-run often land here
find /run/systemd/transient -maxdepth 2 -type f -ls 2>/dev/null

# Pull execution history for a suspicious unit
journalctl -u <name>.service
journalctl _SYSTEMD_UNIT=<name>.service
```

Тимчасові юніти легко пропустити, оскільки `/run/systemd/transient/` є **непостійним**. Якщо ви збираєте образ працюючої системи, скопіюйте його до вимкнення.

### <span class="translation-source-anchor" id="kernel-modules"></span>Модулі ядра

Модулі ядра Linux, які шкідливе ПЗ часто використовує як компоненти руткітів, завантажуються під час запуску системи. Важливі для цих модулів каталоги та файли:

- **/lib/modules/$(uname -r)**: Містить модулі для поточної версії ядра.
- **/etc/modprobe.d**: Містить конфігураційні файли для керування завантаженням модулів.
- **/etc/modprobe** і **/etc/modprobe.conf**: Файли глобальних налаштувань модулів.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Інші місця автозапуску

Linux використовує різні файли для автоматичного запуску програм під час входу користувача в систему; у них може ховатися шкідливе ПЗ:

- **/etc/profile.d/**\*, **/etc/profile** і **/etc/bash.bashrc**: Виконуються під час входу будь-якого користувача.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** і **\~/.config/autostart**: Файли конкретного користувача, які використовуються під час його входу.
- **/etc/rc.local**: Виконується після запуску всіх системних служб, позначаючи завершення переходу до багатокористувацького середовища.

## <span class="translation-source-anchor" id="examine-logs"></span>Перевірка журналів

Системи Linux відстежують дії користувачів і системні події за допомогою різних файлів журналів. Ці журнали відіграють ключову роль у виявленні несанкціонованого доступу, зараження шкідливим ПЗ та інших інцидентів безпеки.<sup>[[2]](#references)</sup> До основних файлів журналів належать:

- **/var/log/syslog** (Debian) або **/var/log/messages** (RedHat): Зберігають загальносистемні повідомлення та відомості про події.
- **/var/log/auth.log** (Debian) або **/var/log/secure** (RedHat): Фіксують спроби автентифікації, успішні та невдалі входи.
  - Використовуйте `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log`, щоб відфільтрувати відповідні події автентифікації.
- **/var/log/boot.log**: Містить повідомлення про запуск системи.
- **/var/log/maillog** або **/var/log/mail.log**: Фіксують дії поштового сервера, що корисно для відстеження пов’язаних із поштою служб.
- **/var/log/kern.log**: Зберігає повідомлення ядра, зокрема про помилки та попередження.
- **/var/log/dmesg**: Містить повідомлення драйверів пристроїв.
- **/var/log/faillog**: Фіксує невдалі спроби входу, допомагаючи розслідувати порушення безпеки.
- **/var/log/cron**: Фіксує виконання завдань cron.
- **/var/log/daemon.log**: Відстежує роботу фонових служб.
- **/var/log/btmp**: Містить записи про невдалі спроби входу.
- **/var/log/httpd/**: Містить журнали помилок і доступу Apache HTTPD.
- **/var/log/mysqld.log** або **/var/log/mysql.log**: Фіксують роботу бази даних MySQL.
- **/var/log/xferlog**: Фіксує передавання файлів через FTP.
- **/var/log/**: Завжди перевіряйте, чи немає тут неочікуваних журналів.

> [!TIP]
> Під час вторгнення або інциденту зі шкідливим ПЗ системні журнали Linux і підсистеми аудиту можуть бути вимкнені, а журнали — видалені. Оскільки журнали систем Linux зазвичай містять одні з найкорисніших відомостей про зловмисні дії, зловмисники регулярно їх видаляють. Тому під час перевірки доступних файлів журналів важливо шукати пропуски або записи з порушеним порядком, які можуть свідчити про видалення чи втручання.

### <span class="translation-source-anchor" id="journald-triage-journalctl"></span>Первинний аналіз journald (`journalctl`)

На сучасних хостах Linux **журнал systemd** зазвичай є найціннішим джерелом відомостей про **виконання служб**, **події автентифікації**, **операції з пакетами** та **повідомлення ядра й простору користувача**. Під час реагування на працюючій системі намагайтеся зберегти як **постійний** журнал (`/var/log/journal/`), так і **журнал часу виконання** (`/run/log/journal/`), оскільки сліди короткочасної активності зловмисника можуть залишитися лише в останньому.<sup>[[5]](#references)</sup>

```bash
# List available boots and pivot around the suspicious one
journalctl --list-boots
journalctl -b -1

# Review a mounted image or copied journal directory offline
journalctl --directory /mnt/image/var/log/journal --list-boots
journalctl --directory /mnt/image/var/log/journal -b -1

# Inspect a single journal file and check integrity/corruption
journalctl --file system.journal --header
journalctl --file system.journal --verify

# High-signal filters
journalctl -u ssh.service
journalctl _SYSTEMD_UNIT=cron.service
journalctl _UID=0
journalctl _EXE=/usr/sbin/useradd
```

Корисні для первинного аналізу поля журналу: `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` і `MESSAGE`. Якщо journald налаштовано без постійного зберігання, очікуйте лише нещодавні дані в `/run/log/journal/`.

### <span class="translation-source-anchor" id="первинний-аналіз-audit-framework-auditd"></span><span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Первинний аналіз за допомогою підсистеми аудиту (`auditd`)

Якщо `auditd` увімкнено, надавайте йому перевагу щоразу, коли потрібно **встановити процес, відповідальний** за зміну файлів, виконання команд, активність входу в систему або встановлення пакетів.<sup>[[6]](#references)</sup>

```bash
# Fast summaries
aureport --start today --summary -i
aureport --start today --login --failed -i
aureport --start today --executable -i

# Search raw events
ausearch --start today -m EXECVE -i
ausearch --start today -ua 1000 -m USER_CMD,EXECVE -i
ausearch --start today -m SERVICE_START,SERVICE_STOP -i

# Software installation/update events (especially useful on RHEL-like systems)
ausearch -m SOFTWARE_UPDATE -i
```

Коли правила розгорнуто з ключами, відштовхуйтеся від них, а не шукайте в необроблених журналах за допомогою grep:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

**Linux зберігає історію команд для кожного користувача** у таких файлах:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_history

Крім того, команда `last -Faiwx` виводить список входів користувачів у систему. Перевірте його на наявність невідомих або неочікуваних входів.

Перевірте файли, які можуть надавати додаткові привілеї:

- Перегляньте `/etc/sudoers` на наявність неочікуваних привілеїв, які могли бути надані користувачам.
- Перегляньте `/etc/sudoers.d/` на наявність неочікуваних привілеїв, які могли бути надані користувачам.
- Перевірте `/etc/groups` на наявність незвичних записів про членство в групах або дозволів.
- Перевірте `/etc/passwd` на наявність незвичних записів про членство в групах або дозволів.

Деякі застосунки також створюють власні журнали:

- **SSH**: Перевірте _\~/.ssh/authorized_keys_ і _\~/.ssh/known_hosts_ на наявність несанкціонованих віддалених підключень.
- **Gnome Desktop**: Перегляньте _\~/.recently-used.xbel_, щоб знайти файли, до яких нещодавно зверталися через застосунки Gnome.
- **Firefox/Chrome**: Перевірте історію браузера та завантаження в _\~/.mozilla/firefox_ або _\~/.config/google-chrome_ на наявність підозрілої активності.
- **VIM**: Перегляньте _\~/.viminfo_, щоб отримати відомості про використання, зокрема шляхи до відкритих файлів та історію пошуку.
- **Open Office**: Перевірте, до яких документів нещодавно зверталися: це може вказувати на скомпрометовані файли.
- **FTP/SFTP**: Перегляньте журнали в _\~/.ftp_history_ або _\~/.sftp_history_ на наявність передач файлів, які могли бути несанкціонованими.
- **MySQL**: Дослідіть _\~/.mysql_history_ на наявність виконаних запитів MySQL, які можуть свідчити про несанкціоновані дії з базою даних.
- **Less**: Проаналізуйте _\~/.lesshst_, щоб з’ясувати історію використання, зокрема які файли переглядали та які команди виконували.
- **Git**: Перевірте _\~/.gitconfig_ і _.git/logs_ проєкту на наявність змін у репозиторіях.

### <span class="translation-source-anchor" id="логи-usb"></span><span class="translation-source-anchor" id="usb-logs"></span>Журнали USB

[**usbrip**](https://github.com/snovvcrash/usbrip) — невелика програма, написана повністю на Python 3, яка аналізує файли журналів Linux (`/var/log/syslog*` або `/var/log/messages*` залежно від дистрибутива), щоб створювати таблиці історії подій USB.

Важливо **знати про всі USB-пристрої, які використовувалися**, а якщо у вас є список дозволених USB-пристроїв, він допоможе виявити «випадки порушення» — використання USB-пристроїв, яких немає в цьому списку.

### <span class="translation-source-anchor" id="installation"></span>Встановлення

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Приклади

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Більше прикладів та інформації — у репозиторії GitHub: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="перевірка-облікових-записів-користувачів-і-активності-входу"></span><span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Перевірка облікових записів користувачів і входів у систему

Перевірте _**/etc/passwd**_, _**/etc/shadow**_ і **журнали безпеки** на наявність незвичних імен або облікових записів, створених чи використаних незадовго до або невдовзі після відомих несанкціонованих дій. Також перевірте, чи не було атак перебором паролів для sudo.\
Крім того, перевірте файли на кшталт _**/etc/sudoers**_ і _**/etc/groups**_ на наявність неочікуваних привілеїв, наданих користувачам.\
Нарешті, знайдіть облікові записи **без паролів** або з паролями, які **легко вгадати**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Дослідження файлової системи

### <span class="translation-source-anchor" id="аналіз-структур-файлової-системи-під-час-розслідування-malware"></span><span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Аналіз структури файлової системи під час розслідування інцидентів зі шкідливим ПЗ

Під час розслідування інцидентів зі шкідливим ПЗ структура файлової системи є важливим джерелом інформації: вона дає змогу встановити як послідовність подій, так і вміст шкідливого ПЗ. Однак автори шкідливого ПЗ розробляють методи, що ускладнюють такий аналіз, зокрема змінюють часові мітки файлів або не використовують файлову систему для зберігання даних.<sup>[[1]](#references)</sup>

Щоб протидіяти цим антифорензичним методам, необхідно:

- **Провести ретельний аналіз хронології подій** за допомогою таких інструментів, як **Autopsy** для візуалізації хронології подій або `mactime` зі **Sleuth Kit** для отримання докладних даних про неї.
- **Дослідити неочікувані скрипти** в системному $PATH, серед яких можуть бути shell- або PHP-скрипти, використані зловмисниками.
- **Перевірити `/dev` на наявність нетипових файлів**, оскільки зазвичай він містить спеціальні файли, але в ньому можуть бути й файли, пов’язані зі шкідливим ПЗ.
- **Шукати приховані файли або каталоги** з назвами на кшталт «.. » (дві крапки й пробіл) або «..^G» (дві крапки й керувальний символ G), які можуть приховувати шкідливий вміст.
- **Виявити файли з правами setuid root** за допомогою команди: `find / -user root -perm -04000 -print` Вона знаходить файли з підвищеними привілеями, якими можуть зловживати зловмисники.
- **Перевірити часові мітки видалення** в таблицях inode, щоб виявити масове видалення файлів, яке може вказувати на наявність руткітів або троянів.
- **Перевірити послідовні inode** на наявність інших шкідливих файлів поблизу вже виявленого, оскільки їх могли розмістити разом.
- **Перевірити поширені каталоги з виконуваними файлами** (_/bin_, _/sbin_) на наявність нещодавно змінених файлів, оскільки їх могло змінити шкідливе ПЗ.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Зверніть увагу, що **зловмисник** може **змінити** **час**, щоб **файли виглядали** **легітимними**, але він **не може** змінити **inode**. Якщо ви виявите, що **файл**, судячи з його часових позначок, було створено та змінено **одночасно** з рештою файлів у тій самій папці, але його **inode** має **неочікувано більший номер**, це означає, що **часові позначки цього файлу було змінено**.

### <span class="translation-source-anchor" id="швидке-сортування-за-inode"></span><span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Швидка перевірка з акцентом на inode

Якщо ви підозрюєте застосування методів приховування слідів, виконайте ці перевірки inode на ранньому етапі:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Якщо підозрілий inode міститься в образі або на пристрої з файловою системою EXT, перевірте метадані inode безпосередньо:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Корисні поля:
- **Links**: якщо `0`, жоден запис каталогу наразі не посилається на inode.
- **dtime**: час видалення, який встановлюється, коли inode відв’язують.
- **ctime/mtime**: допомагає співвіднести зміни метаданих і вмісту з хронологією інциденту.

### <span class="translation-source-anchor" id="capabilities-xattrs-і-userland-rootkits-на-основі-preload"></span><span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Можливості файлів, розширені атрибути та руткіти в просторі користувача на основі попереднього завантаження

Для закріплення в сучасних системах Linux часто уникають очевидних виконуваних файлів із `setuid` і натомість зловживають **можливостями файлів**, **розширеними атрибутами** та динамічним завантажувачем.

```bash
# Enumerate file capabilities (think cap_setuid, cap_sys_admin, cap_dac_override)
getcap -r / 2>/dev/null

# Inspect extended attributes on suspicious binaries and libraries
getfattr -d -m - /path/to/suspicious/file 2>/dev/null

# Global preload hook affecting every dynamically linked binary
cat /etc/ld.so.preload 2>/dev/null
stat /etc/ld.so.preload 2>/dev/null

# If a suspicious library is referenced, inspect its metadata and links
ls -lah /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib 2>/dev/null | grep -E '\\.so(\\.|$)'
ldd /bin/ls
```

Звертайте особливу увагу на бібліотеки, на які посилаються з **доступних для запису** шляхів, як-от `/tmp`, `/dev/shm`, `/var/tmp`, або з незвичних місць у `/usr/local/lib`. Також перевіряйте бінарні файли з призначеними capabilities, які не належать до стандартних пакетів, і зіставляйте їх із результатами перевірки пакетів (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="порівняння-файлів-різних-версій-файлової-системи"></span><span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Порівняння файлів у різних версіях файлової системи

### <span class="translation-source-anchor" id="підсумок-порівняння-версій-файлової-системи"></span><span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Огляд порівняння версій файлової системи

Щоб порівняти версії файлової системи та точно визначити зміни, ми використовуємо спрощені команди `git diff`:<sup>[[3]](#references)</sup>

- **Щоб знайти нові файли**, порівняйте два каталоги:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Для зміненого вмісту**, перелічіть зміни, ігноруючи окремі рядки:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Для виявлення видалених файлів**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Параметри фільтрації** (`--diff-filter`) допомагають обмежити результати певними типами змін, як-от додані (`A`), видалені (`D`) або змінені (`M`) файли.
  - `A`: Додані файли
  - `C`: Скопійовані файли
  - `D`: Видалені файли
  - `M`: Змінені файли
  - `R`: Перейменовані файли
  - `T`: Зміни типу (наприклад, файл став символічним посиланням)
  - `U`: Файли з невирішеними конфліктами злиття
  - `X`: Файли невідомого типу
  - `B`: Пошкоджені файли

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Польовий посібник із форензики шкідливого ПЗ для систем Linux: польові посібники з цифрової форензики — розділ 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [Пояснення журналів Linux](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [Документація git diff — параметр --diff-filter](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary — застосування патчів для закріплення: як шкідливе ПЗ DripDropper для Linux поширюється хмарою](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Форензичний аналіз журналів Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 — аудит системи](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [Знайомтеся з Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [Розширення SQLite FTS5](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
