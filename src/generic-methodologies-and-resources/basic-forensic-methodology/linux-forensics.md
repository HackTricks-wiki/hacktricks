# <span class="translation-source-anchor" id="linux-forensics"></span>Криміналістичний аналіз Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Виберіть за доказами або завданням

| Доказ або завдання | Почніть звідси |
| --- | --- |
| Працююча система Linux | [Збір первинної інформації](#initial-information-gathering) |
| Неочікувані програми або мапи BPF | [Телеметрія eBPF і пошук руткітів](#ebpf-telemetry-and-rootkit-hunting) |
| Системні журнали або файли журналів автентифікації | [Аналіз журналів Linux](linux-log-analysis.md#system-and-authentication-log-files) |
| Журнали systemd: активні або скопійовані | [Збереження журналів і автономний перегляд](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| Записи аудиту | [Атрибуція в auditd і пошук за ключами](linux-log-analysis.md#audit-framework-triage-auditd) |
| Трасування системних викликів процесу | [Первинний аналіз за допомогою strace, SQLite і FTS5](#syscall-trace-triage-with-sqlite-and-fts5) |
| Образ диска | [Попередній аналіз образу диска](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Збір первинної інформації

### <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

Перш за все, рекомендується мати **USB-носій** із **перевіреними бінарними файлами та бібліотеками** (можна просто завантажити Ubuntu і скопіювати папки _/bin_, _/sbin_, _/lib,_ та _/lib64_), а потім підключити USB-носій, і змінити змінні середовища, щоб використовувати ці бінарні файли:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Після налаштування системи на використання перевірених бінарних файлів можна почати **збирати базову інформацію**:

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

Збираючи основну інформацію, слід перевіряти на наявність підозрілих речей, наприклад:

- **Процеси root** зазвичай мають низькі значення PID, тож якщо ви виявили процес root із великим PID, це може викликати підозру
- Перевірте **зареєстровані облікові записи** користувачів без оболонки у файлі `/etc/passwd`
- Перевірте **хеші паролів** у файлі `/etc/shadow` для користувачів без оболонки

### <span class="translation-source-anchor" id="memory-dump"></span>Дамп пам’яті

Щоб отримати дані пам’яті запущеної системи, рекомендується використовувати [**LiME**](https://github.com/504ensicsLabs/LiME).\
Щоб його **скомпілювати** , потрібно використовувати **те саме ядро** , що й на машині-жертві.

> [!TIP]
> Пам’ятайте, що **не можна встановлювати LiME чи будь-що інше** на машину-жертву, оскільки це призведе до численних змін у ній

Отже, якщо у вас є ідентична версія Ubuntu, можна виконати `apt-get install lime-forensics-dkms`\
В інших випадках потрібно завантажити [**LiME**](https://github.com/504ensicsLabs/LiME) з GitHub і скомпілювати його з відповідними заголовками ядра. Щоб **отримати точні заголовки ядра** машини-жертви, можна просто **скопіювати каталог** `/lib/modules/<kernel version>` на свою машину, а потім **скомпілювати** LiME, використовуючи їх:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME підтримує 3 **формати**:

- Raw (усі сегменти об’єднано)
- Padded (як Raw, але з нулями у відповідних бітах)
- Lime (рекомендований формат із метаданими

LiME також можна використовувати, щоб **надсилати дамп через мережу** , а не зберігати його в системі, наприклад, так: `path=tcp:4444`

Для аналізу отриманого образу системної пам’яті перейдіть до [символів і профілів ОС у Volatility](memory-dump-analysis/volatility-cheatsheet.md#os-profiles).

### <span class="translation-source-anchor" id="disk-imaging"></span>Створення образу диска

#### <span class="translation-source-anchor" id="shutting-down"></span>Завершення роботи

Перш за все, потрібно **завершити роботу системи**. Це не завжди можливо, оскільки іноді система може бути робочим сервером, який компанія не може дозволити собі вимкнути.\
Є **2 способи** завершити роботу системи: **звичайне вимкнення** та вимкнення шляхом **«висмикування шнура»**. Перший спосіб дасть змогу **процесам завершитися у звичайному режимі** , а **файловій системі** — **синхронізуватися**, але також надасть можливість **шкідливому ПЗ** **знищити докази**. Підхід із «висмикуванням шнура» може призвести до **певної втрати інформації** (втратиться небагато, оскільки ми вже зняли образ пам’яті), а **шкідливе ПЗ не матиме жодної можливості** щось із цим зробити. Тому, якщо ви **підозрюєте** , що може бути **шкідливе програмне забезпечення**, просто виконайте в системі **команду** **`sync`** і висмикніть шнур.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Створення образу диска

Важливо зазначити, що **перш ніж підключати комп’ютер до будь-чого, пов’язаного зі справою**, потрібно переконатися, що він буде **змонтований лише для читання** , щоб уникнути зміни будь-яких даних.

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

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Пошук відомого шкідливого ПЗ

### <span class="translation-source-anchor" id="modified-system-files"></span>Змінені системні файли

Linux пропонує інструменти для перевірки цілісності системних компонентів, що вкрай важливо для виявлення потенційно проблемних файлів.<sup>[[1]](#references)</sup>

- **Системи на базі RedHat**: скористайтеся `rpm -Va` для комплексної перевірки.
- **Системи на базі Debian**: виконайте початкову перевірку за допомогою `dpkg --verify`, а потім запустіть `debsums | grep -v "OK$"` (після встановлення `debsums` командою `apt-get install debsums`), щоб виявити проблеми.

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>Телеметрія eBPF і пошук руткітів

Дослідження руткітів виявили як імпланти на основі eBPF, як-от TripleCross, так і бекдори на основі BPF, як-от варіанти BPFDoor. Розглядайте неочікувані програми BPF, підключення або мапи як зачіпки для розслідування, а не як доказ компрометації.<sup>[[8]](#references)[[9]](#references)</sup> Створіть базовий профіль авторизованих систем за допомогою `bpftool` або `eBPFmon`: `bpftool` може перелічувати програми й мапи, виводити інструкції програм і запитувати підтримувані функції, тоді як eBPFmon відображає цю інформацію в текстовому інтерфейсі користувача.<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

```bash
#Enumerate all eBPF programs, attach points, owning PIDs and map IDs
sudo bpftool prog

#Inspect suspicious bytecode + helper calls (replace 835 with the target program id)
sudo bpftool prog dump xlated id 835 | less

#List and dump program maps to reveal covert sockets/credentials (replace 104 accordingly)
sudo bpftool map show id 104
sudo bpftool map dump id 104 | hexdump -C

#Verify kernel feature support before loading/patching custom probes
sudo bpftool feature probe | less

#TUI wrapper that tracks program/map diffs in real time (wraps bpftool perf/net output)
sudo ebpfmon
```

Зіставте вивід `bpftool` з очікуваними підключеннями NIC/cgroup; раптово виявлена програма `xdp` або `kprobe`, що належить неавторизованому PID, є зачіпкою для розслідування, а не остаточним доказом впровадженого корисного навантаження.<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Засоби виявлення шкідливого ПЗ і руткітів

Перейдіть на цю сторінку, щоб дізнатися про інструменти, які можуть допомогти знайти шкідливе ПЗ:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Пошук установлених програм

Щоб ефективно шукати встановлені програми в системах Debian і RedHat, розгляньте можливість використання системних журналів і баз даних разом із ручною перевіркою типових каталогів.<sup>[[1]](#references)</sup>

- У Debian перевірте _**`/var/lib/dpkg/status`**_ і _**`/var/log/dpkg.log`**_ , щоб отримати відомості про встановлення пакетів, використовуючи `grep` для фільтрування потрібної інформації.
- Користувачі RedHat можуть запитати базу даних RPM за допомогою `rpm -qa --root=/mntpath/var/lib/rpm`, щоб переглянути список установлених пакетів.

Щоб знайти програмне забезпечення, встановлене вручну або поза цими менеджерами пакетів, перевірте такі каталоги, як _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ і _**`/sbin`**_. Поєднайте списки файлів у каталогах із командами для конкретної системи, щоб виявити виконувані файли, не пов’язані з відомими пакетами, і повніше знайти всі встановлені програми.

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

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Відновлення видалених запущених двійкових файлів

Уявіть процес, який виконувався з /tmp/exec, а потім був видалений. Його можна витягти

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Тріаж трас системних викликів за допомогою SQLite і FTS5

Якщо процес ще працює або його можна повторно запустити в лабораторному середовищі, **`strace`** допоможе швидко отримати трасу його поведінки без модулів ядра чи повної телеметрії EDR. Для великих трас не читайте безпосередньо необроблений журнал і не вставляйте його в LLM: збережіть його в базі даних **SQLite** і запитуйте лише мінімально необхідну підмножину даних.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> Приєднання `strace` змінює таймінг процесу й може вплинути на умови змагання або інші нестабільні помилки. Якщо можливо, відтворюйте проблему на копії системи або в лабораторному середовищі.

### <span class="translation-source-anchor" id="capture"></span>Збирання даних

Для нового процесу:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Для активного процесу:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Корисні параметри:

- `-ff`: відстежувати дочірні процеси й потоки та зберігати вивід для кожного процесу окремо
- `-ttt`: мітки часу в форматі Unix для зручного зіставлення подій на часовій шкалі
- `-yy`: за можливості визначати шляхи до файлів і сокетів, пов’язаних із файловими дескрипторами
- `-s 4096`: не обрізати довгі шляхи й аргументи з буферами

### <span class="translation-source-anchor" id="normalize"></span>Нормалізація

Практична схема передбачає один рядок на системний виклик і один рядок на аргумент:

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

Так не доведеться зводити різнорідні рядки системних викликів до однієї широкої таблиці, а об’єднання таблиць під час тріажу залишатимуться передбачуваними.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Індексуйте текстові аргументи за допомогою FTS5

Наївний пошук шляхів за допомогою `LIKE "%...%"` на великих трасах працює дуже повільно. Створіть індекс FTS5 для тексту аргументів і шукайте в ньому:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Приклад: знайти активність із файлами в `/tmp`, не скануючи кожен рядок:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>Розслідування з високою інформативністю

- **Перехоплення PATH / фальшивий sudo**: шукайте операції запису та активність `chmod`/`rename` у `~/.local/bin/`, а потім зіставте їх із подальшим викликом `execve` для назв, схожих на привілейовані, наприклад `sudo`.
- **TOCTOU для тимчасових файлів**: відстежуйте той самий шлях `/tmp/...` у викликах `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` і `execve`, щоб виявити проміжки між перевіркою та використанням.
- **Першопричина аварійного завершення**: зіставте `mmap` файла з його записуванням або обрізанням іншим процесом за тим самим inode чи шляхом, а потім перевірте послідовність сигналів і завершення на наявність `SIGBUS`.
- **Відновлення адреси призначення мережі**: фільтруйте `connect`, `sendto`, `sendmsg`, `recvfrom` та аргументи, пов’язані із сокетами, щоб отримати IP-адреси й порти вузлів.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Аналіз трасування за допомогою LLM

Якщо ви хочете залучити LLM, надайте їй **доступ лише для читання** до SQLite і повну схему бази даних. Дозвольте виконувати довільні SQL-запити замість того, щоб приховувати базу за вузькоспеціалізованими допоміжними функціями. Зазвичай це краще працює для об’єднань, часової кореляції та пошуку FTS.

Практичні правила:

- Зробіть базу даних доступною лише для читання, наприклад за допомогою `sqlite3 'file:trace.db?mode=ro'`.
- Наведіть моделі приклади коректних запитів `JOIN` і `FTS5 MATCH`.
- **Не** вставляйте в запит необроблені журнали `strace` розміром у кілька ГБ.
- Ставте конкретні запитання, наприклад:
  - «Перелічіть файли, які ця програма зберігає постійно».
  - «Чи створила вона виконувані файли або замінила їх у каталогах PATH, контрольованих користувачем?»
  - «Поясніть, чому це трасування завершується сигналом SIGBUS».

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Перевірте місця автозапуску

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

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Пошук: зловживання Cron/Anacron через 0anacron і підозрілі заглушки
Зловмисники часто редагують заглушку 0anacron у кожному каталозі /etc/cron.*, щоб забезпечити періодичне виконання.<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Пошук: скасування посилення захисту SSH і оболонки-бекдори
Зміни в sshd_config і оболонках системних облікових записів часто вносять після експлуатації вразливості, щоб зберегти доступ.<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Пошук: маркери хмарного C2 (Dropbox/Cloudflare Tunnel)
- Сигнали Dropbox API зазвичай надсилаються через HTTPS до api.dropboxapi.com або content.dropboxapi.com з токенами Authorization: Bearer.
  - Шукайте в даних проксі-сервера, Zeek або NetFlow неочікувані вихідні з’єднання із серверів до Dropbox.
- Cloudflare Tunnel (`cloudflared`) забезпечує резервний C2 через вихідний порт 443.<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Служби

Шляхи, за якими шкідливе програмне забезпечення може встановлюватися як служба:

- **/etc/inittab**: викликає скрипти ініціалізації, як-от rc.sysinit, які передають керування подальшим скриптам запуску.
- **/etc/rc.d/** і **/etc/rc.boot/**: містять сценарії запуску служб; другий каталог трапляється у старіших версіях Linux.
- **/etc/init.d/**: використовується в деяких версіях Linux, наприклад Debian, для зберігання сценаріїв запуску.
- Служби також можна активувати через **/etc/inetd.conf** або **/etc/xinetd/** — залежно від варіанта Linux.
- **/etc/systemd/system**: каталог зі сценаріями менеджера системи та служб.
- **/etc/systemd/system/multi-user.target.wants/**: містить посилання на служби, які мають запускатися в багатокористувацькому режимі.
- **/usr/local/etc/rc.d/**: для власних служб або служб сторонніх розробників.
- **\~/.config/autostart/**: для автоматичного запуску програм користувача; цей каталог може слугувати сховком для шкідливого ПЗ, націленого на користувача.
- **/lib/systemd/system/**: системні файли модулів за замовчуванням, що постачаються зі встановленими пакетами.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Пошук: таймери systemd і тимчасові модулі

Механізм закріплення в системі за допомогою systemd не обмежується файлами `.service`. Перевірте модулі `.timer`, модулі рівня користувача та **тимчасові модулі** , створені під час виконання.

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

Тимчасові модулі легко не помітити, оскільки `/run/systemd/transient/` є **непостійним**. Якщо ви збираєте образ працюючої системи, скопіюйте його до вимкнення.

### <span class="translation-source-anchor" id="kernel-modules"></span>Модулі ядра

Модулі ядра Linux, які зловмисне ПЗ часто використовує як компоненти руткітів, завантажуються під час запуску системи. До важливих для цих модулів каталогів і файлів належать:

- **/lib/modules/$(uname -r)**: містить модулі для поточної версії ядра.
- **/etc/modprobe.d**: містить файли конфігурації для керування завантаженням модулів.
- **/etc/modprobe** і **/etc/modprobe.conf**: файли глобальних налаштувань модулів.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Інші місця автоматичного запуску

У Linux використовуються різні файли для автоматичного запуску програм під час входу користувача в систему; у них може переховуватися шкідливе ПЗ:

- **/etc/profile.d/**\*, **/etc/profile** і **/etc/bash.bashrc**: виконуються під час входу будь-якого користувача.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** і **\~/.config/autostart**: файли користувача, що виконуються під час його входу в систему.
- **/etc/rc.local**: виконується після запуску всіх системних служб, що позначає завершення переходу до багатокористувацького середовища.

## <span class="translation-source-anchor" id="examine-logs"></span>Перегляд журналів

Для аналізу системних журналів і журналів автентифікації, journald, auditd, історії команд і програм, а також історії подій USB див. [аналіз журналів Linux](linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Перевірка облікових записів користувачів і дій із входу в систему

Перевірте _**/etc/passwd**_, _**/etc/shadow**_ і **журнали безпеки** на наявність незвичних імен або облікових записів, створених та/або використаних незадовго до чи після відомих несанкціонованих подій. Також перевірте, чи не було спроб брутфорсу sudo.\
Крім того, перевірте такі файли, як _**/etc/sudoers**_ і _**/etc/groups**_ , на наявність неочікуваних привілеїв, наданих користувачам.\
Нарешті, пошукайте облікові записи **без паролів** або з **легко вгадуваними** паролями.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Перевірка файлової системи

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Аналіз структур файлової системи під час розслідування шкідливого ПЗ

Під час розслідування інцидентів зі шкідливим ПЗ структура файлової системи є важливим джерелом інформації: вона розкриває як послідовність подій, так і вміст шкідливого ПЗ. Однак автори шкідливого ПЗ розробляють методи, що ускладнюють такий аналіз, наприклад змінюють часові мітки файлів або уникають використання файлової системи для зберігання даних.<sup>[[1]](#references)</sup>

Щоб протидіяти цим методам приховування слідів, необхідно:

- **Провести ретельний аналіз часової шкали** за допомогою таких інструментів, як **Autopsy** для візуалізації подій або **Sleuth Kit** із `mactime` для отримання детальних даних часової шкали.
- **Перевірити неочікувані скрипти** у змінній $PATH системи, зокрема скрипти оболонки або PHP, які могли використовувати зловмисники.
- **Перевірити `/dev` на наявність нетипових файлів**, оскільки зазвичай там містяться спеціальні файли, але там можуть бути й файли, пов’язані зі шкідливим ПЗ.
- **Пошукати приховані файли або каталоги** з назвами на кшталт «.. » (дві крапки й пробіл) або «..^G» (дві крапки й символ керування G), які можуть приховувати шкідливий вміст.
- **Знайти файли setuid root** за допомогою команди: `find / -user root -perm -04000 -print` Вона знаходить файли з підвищеними правами, якими можуть скористатися зловмисники.
- **Переглянути часові мітки видалення** у таблицях inode, щоб виявити масове видалення файлів, яке може свідчити про наявність руткітів або троянів.
- **Перевірити сусідні inode** на наявність файлів зі шкідливим вмістом після виявлення одного такого файла, оскільки їх могли розмістити поруч.
- **Перевірити типові каталоги з виконуваними файлами** (_/bin_, _/sbin_) на наявність нещодавно змінених файлів, оскільки їх могло змінити шкідливе ПЗ.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Зверніть увагу: **зловмисник** може **змінити** **час** , щоб **файли здавалися** **справжніми**, але він **не може** змінити **inode**. Якщо ви виявите, що **файл** вказує, що його було створено й змінено **одночасно** з рештою файлів у тій самій папці, але його **inode** **неочікувано більший**, отже, **часові мітки цього файла було змінено**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Швидке сортування за inode

Якщо ви підозрюєте застосування методів приховування слідів, на ранньому етапі виконайте такі перевірки inode:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Якщо підозрілий inode міститься в образі або на пристрої з файловою системою EXT, безпосередньо перевірте його метадані:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Корисні поля:
- **Links**: якщо значення дорівнює `0`, жоден запис каталогу наразі не посилається на цей inode.
- **dtime**: мітка часу видалення, встановлена під час від’єднання inode.
- **ctime/mtime**: допомагають зіставити зміни метаданих і вмісту з хронологією інциденту.

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capabilities, розширені атрибути та руткіти користувацького простору на основі preload

Сучасні механізми закріплення в Linux часто уникають очевидних бінарних файлів `setuid` і натомість зловживають **можливостями файлів**, **розширеними атрибутами** та динамічним завантажувачем.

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

Звертайте особливу увагу на бібліотеки, на які посилаються з **доступних для запису** шляхів, як-от `/tmp`, `/dev/shm`, `/var/tmp` або незвичних розташувань у `/usr/local/lib`. Також перевіряйте бінарні файли з capabilities, що не належать до жодного звичайного пакета, і зіставляйте їх із результатами перевірки пакетів (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Порівняння версій файлової системи

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Підсумок порівняння версій файлової системи

Щоб порівняти версії файлової системи й визначити зміни, ми використовуємо спрощені команди `git diff`:<sup>[[2]](#references)</sup>

- **Щоб знайти нові файли**, порівняйте два каталоги:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Щоб знайти змінений вміст**, виведіть список змін, ігноруючи певні рядки:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Щоб виявити видалені файли**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Параметри фільтрування** (`--diff-filter`) допомагають обмежити результати конкретними змінами, наприклад доданими (`A`), видаленими (`D`) або зміненими (`M`) файлами.
  - `A`: додані файли
  - `C`: скопійовані файли
  - `D`: видалені файли
  - `M`: змінені файли
  - `R`: перейменовані файли
  - `T`: зміни типу (наприклад, файл на символічне посилання)
  - `U`: незлиті файли
  - `X`: невідомі файли
  - `B`: пошкоджені файли

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Практичний посібник із криміналістичного аналізу шкідливого ПЗ для систем Linux: посібники з цифрової криміналістики — розділ 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary — виправлення для закріплення: як шкідливе ПЗ DripDropper для Linux поширюється у хмарі](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [Привітайтеся з Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [Розширення SQLite FTS5](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon: новий інструмент для дослідження застосунків eBPF і взаємодії з ними](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs: BPFdoor у телекомунікаційних мережах](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [Документація BPF — документація ядра Linux](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
