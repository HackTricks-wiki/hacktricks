# <span class="translation-source-anchor" id="linux-forensics"></span>Uchunguzi wa Kidijitali wa Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Chagua kulingana na ushahidi au kazi

| Ushahidi au kazi | Anzia hapa |
| --- | --- |
| Mfumo wa Linux unaoendesha | [Kukusanya taarifa za awali](#initial-information-gathering) |
| Programu au ramani za BPF zisizotarajiwa | [Ufuatiliaji wa eBPF na kutafuta rootkit](#ebpf-telemetry-and-rootkit-hunting) |
| Faili za kumbukumbu za mfumo au uthibitishaji | [Uchambuzi wa kumbukumbu za Linux](linux-log-analysis.md#system-and-authentication-log-files) |
| Majarida ya systemd, ya moja kwa moja au yaliyonakiliwa | [Kuhifadhi majarida na kuyakagua nje ya mtandao](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| Rekodi za ukaguzi | [Uhusishaji wa auditd na utafutaji kwa funguo](linux-log-analysis.md#audit-framework-triage-auditd) |
| Ufuatiliaji wa miito ya mfumo wa mchakato | [Uchunguzi wa awali wa strace, SQLite na FTS5](#syscall-trace-triage-with-sqlite-and-fts5) |
| Picha ya diski | [Uchambuzi wa awali wa picha ya diski](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Kukusanya Taarifa za Awali

### <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

Kwanza kabisa, inapendekezwa kuwa na **USB** yenye **programu tekelezi na maktaba zinazojulikana kuwa salama** (unaweza tu kupata Ubuntu na kunakili folda _/bin_, _/sbin_, _/lib,_ na _/lib64_), kisha uunganishe USB, na urekebishe vigezo vya mazingira ili kutumia programu hizo tekelezi:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Baada ya kusanidi mfumo utumie programu tekelezi zinazojulikana kuwa salama, unaweza kuanza **kutoa taarifa za msingi**:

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

#### <span class="translation-source-anchor" id="suspicious-information"></span>Taarifa zinazotiliwa shaka

Unapopata taarifa za msingi, unapaswa kuangalia mambo yasiyo ya kawaida kama vile:

- **Michakato ya root** kwa kawaida hutumia PID ndogo, kwa hiyo ukipata mchakato wa root wenye PID kubwa unaweza kuwa na shaka
- Angalia **akaunti za watumiaji zilizosajiliwa** wasio na shell ndani ya `/etc/passwd`
- Angalia **hashi za nywila** ndani ya `/etc/shadow` za watumiaji wasio na shell

### <span class="translation-source-anchor" id="memory-dump"></span>Dampo la kumbukumbu

Ili kupata kumbukumbu ya mfumo unaoendesha, inapendekezwa kutumia [**LiME**](https://github.com/504ensicsLabs/LiME).\
Ili **kuikompaili** , unahitaji kutumia **kernel ileile** ambayo mashine ya mwathiriwa inatumia.

> [!TIP]
> Kumbuka kwamba **huwezi kusakinisha LiME au kitu kingine chochote** kwenye mashine ya mwathiriwa, kwani kufanya hivyo kutaleta mabadiliko kadhaa ndani yake

Kwa hiyo, ikiwa una toleo linalofanana kabisa la Ubuntu, unaweza kutumia `apt-get install lime-forensics-dkms`\
Katika hali nyingine, unahitaji kupakua [**LiME**](https://github.com/504ensicsLabs/LiME) kutoka GitHub na kuikompaili kwa kutumia vichwa sahihi vya kernel. Ili **kupata vichwa halisi vya kernel** vya mashine ya mwathiriwa, unaweza tu **kunakili saraka** `/lib/modules/<kernel version>` kwenye mashine yako, kisha **ukompaili** LiME ukitumia hivyo:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME inatumia **miundo** 3:

- Raw (kila sehemu imeunganishwa pamoja)
- Padded (sawa na raw, lakini ikiwa na sufuri kwenye biti za kulia)
- Lime (muundo unaopendekezwa wenye metadata

LiME pia inaweza kutumiwa **kutuma dampo kupitia mtandao** badala ya kulihifadhi kwenye mfumo, kwa kutumia kitu kama: `path=tcp:4444`

Kwa uchanganuzi wa picha ya kumbukumbu ya mfumo iliyopatikana, endelea na [Alama na wasifu za mfumo wa uendeshaji wa Volatility](memory-dump-analysis/volatility-cheatsheet.md#os-profiles).

### <span class="translation-source-anchor" id="disk-imaging"></span>Kuunda taswira ya diski

#### <span class="translation-source-anchor" id="shutting-down"></span>Kuzima

Kwanza kabisa, utahitaji **kuzima mfumo**. Hili haliwezekani kila wakati, kwa kuwa wakati mwingine mfumo huwa seva ya uzalishaji ambayo kampuni haiwezi kumudu kuizima.\
Kuna **njia 2** za kuzima mfumo: **kuzima kawaida** na **kuzima kwa kung'oa plagi**. Njia ya kwanza huruhusu **michakato kukoma kama kawaida** na **mfumo wa faili** **kusawazishwa**, lakini pia huruhusu **programu hasidi** zinazoweza kuwapo **kuharibu ushahidi**. Mbinu ya “kung'oa plagi” inaweza kusababisha **upotevu fulani wa taarifa** (si taarifa nyingi zitapotea kwa kuwa tayari tumepiga taswira ya kumbukumbu) na **programu hasidi haitapata fursa yoyote** ya kufanya lolote kuihusu. Kwa hiyo, ikiwa **unashuku** kuwa kunaweza kuwa na **programu hasidi**, tekeleza tu **`sync`** **amri** kwenye mfumo na ung'oe plagi.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Kupiga taswira ya diski

Ni muhimu kutambua kwamba **kabla ya kuunganisha kompyuta yako na kitu chochote kinachohusiana na kesi**, unahitaji kuhakikisha kuwa **imewekwa katika hali ya kusoma pekee** ili kuepuka kubadilisha taarifa yoyote.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Uchambuzi wa awali wa taswira ya diski

Kuchukua taswira ya diski bila kuongeza data zaidi.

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

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Tafuta programu hasidi zinazojulikana

### <span class="translation-source-anchor" id="modified-system-files"></span>Faili za mfumo zilizobadilishwa

Linux ina zana za kuhakikisha uadilifu wa vipengele vya mfumo, jambo muhimu katika kutambua faili zinazoweza kusababisha matatizo.<sup>[[1]](#references)</sup>

- **Mifumo inayotegemea RedHat**: Tumia `rpm -Va` kufanya ukaguzi wa kina.
- **Mifumo inayotegemea Debian**: Tumia `dpkg --verify` kwa uhakiki wa awali, kisha `debsums | grep -v "OK$"` (baada ya kusakinisha `debsums` kwa kutumia `apt-get install debsums`) ili kutambua matatizo yoyote.

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>Ufuatiliaji wa eBPF na utafutaji wa rootkit

Utafiti kuhusu rootkit umeonyesha kuwepo kwa vipandikizi vinavyotegemea eBPF kama TripleCross, na milango ya nyuma inayotegemea BPF kama vibadala vya BPFDoor. Chukulia programu, viambatisho au ramani za BPF zisizotarajiwa kama vidokezo vya uchunguzi badala ya ushahidi wa uvamizi.<sup>[[8]](#references)[[9]](#references)</sup> Weka mifumo iliyoidhinishwa katika hali ya msingi kwa kutumia `bpftool` au `eBPFmon`: `bpftool` inaweza kuorodhesha programu na ramani, kutoa maelekezo ya programu, na kuuliza vipengele vinavyotumika, huku eBPFmon ikiwasilisha taarifa hiyo katika kiolesura cha TUI.<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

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

Linganisha matokeo ya `bpftool` na viambatisho vinavyotarajiwa vya NIC/cgroup; programu ya ghafla ya `xdp` au `kprobe` inayomilikiwa na PID isiyoidhinishwa ni kidokezo cha uchunguzi, si uthibitisho wa mwisho wa kuwa na mzigo wa msimbo uliodungwa.<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Zana za kutambua programu hasidi/rootkit

Soma ukurasa ufuatao ili ujifunze kuhusu zana zinazoweza kusaidia kupata programu hasidi:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Tafuta programu zilizosakinishwa

Ili kutafuta kwa ufanisi programu zilizosakinishwa kwenye mifumo ya Debian na RedHat, zingatia kutumia kumbukumbu na hifadhidata za mfumo pamoja na ukaguzi wa mikono kwenye saraka zinazotumika mara nyingi.<sup>[[1]](#references)</sup>

- Kwa Debian, kagua _**`/var/lib/dpkg/status`**_ na _**`/var/log/dpkg.log`**_ ili kupata maelezo kuhusu usakinishaji wa vifurushi vya programu, ukitumia `grep` kuchuja taarifa mahususi.
- Watumiaji wa RedHat wanaweza kuuliza hifadhidata ya RPM kwa kutumia `rpm -qa --root=/mntpath/var/lib/rpm` ili kuorodhesha vifurushi vilivyosakinishwa.

Ili kugundua programu zilizosakinishwa kwa mikono au nje ya mifumo hii ya usimamizi wa vifurushi, chunguza saraka kama _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_, na _**`/sbin`**_. Changanya orodha za saraka na amri mahususi za mfumo ili kutambua programu zinazotekelezeka ambazo hazihusiani na vifurushi vinavyojulikana, na hivyo kupanua utafutaji wako wa programu zote zilizosakinishwa.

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

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Rejesha programu za jozi zinazoendeshwa zilizofutwa

Fikiria mchakato uliotekelezwa kutoka /tmp/exec kisha ukafutwa. Inawezekana kuurejesha

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Uchambuzi wa Kwanza wa Ufuatiliaji wa Syscall kwa SQLite na FTS5

Mchakato unapokuwa bado unaendeshwa au unaweza kutekelezwa tena kwenye maabara, **`strace`** inaweza kutoa ufuatiliaji wa haraka wa tabia bila kuhitaji moduli za kernel au telemetry kamili ya EDR. Kwa ufuatiliaji mkubwa, epuka kusoma logi ghafi moja kwa moja au kuibandika kwenye LLM: ihifadhi kwenye hifadhidata ya **SQLite** na uulize tu sehemu ndogo kabisa unayohitaji.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> Kuambatisha `strace` hubadilisha muda wa mchakato na kunaweza kuathiri hali za mashindano au hitilafu nyingine nyeti. Ikiwezekana, pendelea kuiga hali hiyo kwenye mfumo wa nakala/maabara.

### <span class="translation-source-anchor" id="capture"></span>Nasa

Kwa mchakato mpya:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Kwa mchakato unaoendelea:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Chaguo muhimu:

- `-ff`: fuatilia forks/threads na uhifadhi matokeo tofauti kwa kila mchakato
- `-ttt`: mihuri ya muda ya epoch kwa ulinganishaji rahisi wa ratiba ya matukio
- `-yy`: tambua njia za faili/soketi zinazohusishwa na file descriptor inapowezekana
- `-s 4096`: hifadhi hoja ndefu za njia na bafa zisiondolewe sehemu za mwisho

### <span class="translation-source-anchor" id="normalize"></span>Sanifisha

Muundo wa vitendo ni kuwa na safu moja kwa kila syscall na safu moja kwa kila hoja:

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

Hii huepusha kujaribu kubana mistari ya syscall yenye maumbo tofauti katika jedwali moja pana na kufanya miunganisho ibaki yenye kutabirika wakati wa uchunguzi wa awali.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Faharasa hoja zenye maandishi mengi kwa kutumia FTS5

Utafutaji wa kawaida wa njia kwa kutumia `LIKE "%...%"` huwa wa polepole sana kwenye ufuatiliaji mkubwa. Unda faharasa ya FTS5 ya maandishi ya hoja na utafute humo badala yake:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Mfano: rejesha shughuli za faili ndani ya `/tmp` bila kuchanganua kila safu:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>Uchunguzi wenye ishara nyingi

- **Kutekwa kwa PATH / sudo bandia**: tafuta shughuli za kuandika na `chmod`/`rename` ndani ya `~/.local/bin/`, kisha linganisha na `execve` za baadaye za majina yanayoonekana kuwa na ruhusa za juu kama vile `sudo`.
- **TOCTOU kwenye faili za muda**: fuatilia njia ileile ya `/tmp/...` katika `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink`, na `execve` ili kubaini mianya kati ya ukaguzi na matumizi.
- **Chanzo kikuu cha kuanguka**: linganisha `mmap` ya faili na uandishi au ufupishaji wa inode/njia ileile na mchakato mwingine, kisha chunguza mfuatano wa ishara/kutoka kwa mchakato ili kubaini `SIGBUS`.
- **Urejeshaji wa anwani lengwa za mtandao**: chuja `connect`, `sendto`, `sendmsg`, `recvfrom`, na hoja zinazohusiana na soketi ili kutoa anwani za IP na milango ya wenzao.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Uchambuzi wa ufuatiliaji kwa msaada wa LLM

Ukitaka LLM ikusaidie, toa muunganisho wa SQLite wa **kusoma pekee** na uipe skima nzima. Iruhusu itoe SQL ghafi badala ya kuficha hifadhidata nyuma ya vitendaji saidizi vyenye uwezo finyu. Kwa kawaida, hii hufanya kazi vizuri zaidi kwa JOIN, ulinganishaji wa matukio kwa wakati, na utafutaji wa FTS.

Kanuni za vitendo:

- Weka hifadhidata katika hali ya kusoma pekee, kwa mfano kwa kutumia `sqlite3 'file:trace.db?mode=ro'`.
- Ipe modeli mifano ya hoja halali za `JOIN` na `FTS5 MATCH`.
- **Usi** bandike kumbukumbu ghafi za `strace` za gigabaiti nyingi kwenye kidokezo.
- Uliza maswali mahususi kama:
  - "Orodhesha faili zinazoendelea ambazo programu hii iliandika."
  - "Je, iliunda au kubadilisha vitekelezo katika saraka za PATH zinazodhibitiwa na mtumiaji?"
  - "Eleza kwa nini ufuatiliaji huu unaishia kwa SIGBUS."

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Kagua maeneo ya uanzishaji otomatiki

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Kazi Zilizopangwa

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

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Uwindaji: Matumizi mabaya ya Cron/Anacron kupitia 0anacron na programu-fiche zinazotiliwa shaka
Wavamizi mara nyingi huhariri programu-fiche ya 0anacron iliyo katika kila saraka ya /etc/cron.*/ ili kuhakikisha inatekelezwa mara kwa mara.<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Uwindaji: Kurejesha nyuma uimarishaji wa SSH na makasha ya mlango wa nyuma
Mabadiliko katika sshd_config na makasha ya akaunti za mfumo ni mbinu za kawaida baada ya uvamizi ili kuhifadhi ufikiaji.<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Uwindaji: Viashiria vya C2 ya wingu (Dropbox/Cloudflare Tunnel)
- Mawasiliano ya mara kwa mara ya Dropbox API kwa kawaida hutumia api.dropboxapi.com au content.dropboxapi.com kupitia HTTPS pamoja na tokeni za Authorization: Bearer.
  - Tafuta katika proksi/Zeek/NetFlow ili kubaini trafiki ya kutoka ya Dropbox isiyotarajiwa kutoka kwenye seva.
- Cloudflare Tunnel (`cloudflared`) hutoa njia mbadala ya C2 kupitia trafiki ya kutoka kwenye mlango 443.<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Huduma

Njia ambazo programu hasidi inaweza kusakinishwa kama huduma:

- **/etc/inittab**: Huita hati za uanzishaji kama rc.sysinit, ambazo huelekeza zaidi kwenye hati za kuwasha mfumo.
- **/etc/rc.d/** na **/etc/rc.boot/**: Zina hati za kuanzisha huduma; ya pili hupatikana katika matoleo ya zamani ya Linux.
- **/etc/init.d/**: Hutumiwa katika baadhi ya matoleo ya Linux, kama Debian, kuhifadhi hati za kuanzisha mfumo.
- Huduma zinaweza pia kuwashwa kupitia **/etc/inetd.conf** au **/etc/xinetd/**, kutegemea toleo la Linux.
- **/etc/systemd/system**: Saraka ya hati za mfumo na za kidhibiti huduma.
- **/etc/systemd/system/multi-user.target.wants/**: Ina viungo vya huduma zinazopaswa kuwashwa katika kiwango cha uendeshaji cha watumiaji wengi.
- **/usr/local/etc/rc.d/**: Kwa huduma maalum au za wahusika wengine.
- **\~/.config/autostart/**: Kwa programu zinazowashwa kiotomatiki mahususi kwa mtumiaji; zinaweza kutumiwa kuficha programu hasidi zinazolenga watumiaji.
- **/lib/systemd/system/**: Faili chaguomsingi za vitengo vya mfumo mzima zinazotolewa na vifurushi vilivyosakinishwa.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Chunguza: vipima muda vya systemd na vitengo vya muda mfupi

Uendelezaji wa kudumu wa systemd hauishii kwenye faili za `.service`. Chunguza vitengo vya `.timer`, vitengo vya kiwango cha mtumiaji na **vitengo vya muda mfupi** vinavyoundwa wakati wa utekelezaji.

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

Ni rahisi kukosa vitengo vya muda mfupi kwa sababu `/run/systemd/transient/` **haidumu**. Ikiwa unakusanya picha ya mfumo unaoendelea kufanya kazi, nakili yaliyomo kabla ya kuzima.

### <span class="translation-source-anchor" id="kernel-modules"></span>Moduli za Kernel

Moduli za kernel ya Linux, ambazo programu hasidi mara nyingi hutumia kama vipengele vya rootkit, hupakiwa mfumo unapowashwa. Saraka na faili muhimu kwa moduli hizi ni pamoja na:

- **/lib/modules/$(uname -r)**: Huhifadhi moduli za toleo la kernel linaloendesha.
- **/etc/modprobe.d**: Ina faili za usanidi zinazodhibiti upakiaji wa moduli.
- **/etc/modprobe** na **/etc/modprobe.conf**: Faili za mipangilio ya moduli ya jumla.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Maeneo Mengine ya Kuanzisha Kiotomatiki

Linux hutumia faili mbalimbali kutekeleza programu kiotomatiki mtumiaji anapoingia, na huenda faili hizo zikawa na programu hasidi:

- **/etc/profile.d/**\*, **/etc/profile**, na **/etc/bash.bashrc**: Hutekelezwa mtumiaji yeyote anapoingia.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile**, na **\~/.config/autostart**: Faili mahususi za mtumiaji zinazoendeshwa mtumiaji huyo anapoingia.
- **/etc/rc.local**: Huendeshwa baada ya huduma zote za mfumo kuanza, na kuashiria mwisho wa mpito kuelekea mazingira ya watumiaji wengi.

## <span class="translation-source-anchor" id="examine-logs"></span>Chunguza Kumbukumbu

Kwa kumbukumbu za mfumo na uthibitishaji, journald, auditd, historia za amri na programu, pamoja na historia ya matukio ya USB, tumia [uchanganuzi wa kumbukumbu za Linux](linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Kagua Akaunti za Watumiaji na Shughuli za Kuingia

Chunguza _**/etc/passwd**_, _**/etc/shadow**_ na **kumbukumbu za usalama** ili kubaini majina yasiyo ya kawaida au akaunti zilizoundwa na/au kutumiwa karibu na matukio yanayojulikana ya ufikiaji usioidhinishwa. Pia, kagua uwezekano wa mashambulizi ya kubahatisha nenosiri la sudo.\
Zaidi ya hayo, kagua faili kama _**/etc/sudoers**_ na _**/etc/groups**_ ili kubaini ruhusa zisizotarajiwa walizopewa watumiaji.\
Mwisho, tafuta akaunti zenye **nenosiri tupu** au nenosiri **rahisi kukisia** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Chunguza Mfumo wa Faili

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Kuchanganua Miundo ya Mfumo wa Faili katika Uchunguzi wa Programu Hasidi

Wakati wa kuchunguza matukio ya programu hasidi, muundo wa mfumo wa faili ni chanzo muhimu cha taarifa, unaofichua mfuatano wa matukio na maudhui ya programu hasidi. Hata hivyo, waandishi wa programu hasidi wanabuni mbinu za kuzuia uchanganuzi huu, kama vile kurekebisha mihuri ya muda ya faili au kuepuka mfumo wa faili kwa ajili ya kuhifadhi data.<sup>[[1]](#references)</sup>

Ili kukabiliana na mbinu hizi za kuficha ushahidi wa kidijitali, ni muhimu:

- **Kufanya uchanganuzi wa kina wa ratiba ya matukio** kwa kutumia zana kama **Autopsy** ili kuonyesha ratiba za matukio au **Sleuth Kit's** `mactime` kwa data ya kina ya ratiba ya matukio.
- **Kuchunguza hati-mkono zisizotarajiwa** katika $PATH ya mfumo, ambazo zinaweza kujumuisha hati-mkono za shell au PHP zinazotumiwa na washambuliaji.
- **Chunguza `/dev` ili kutafuta faili zisizo za kawaida**, kwa kuwa kwa kawaida huwa na faili maalum, lakini huenda zikawa na faili zinazohusiana na programu hasidi.
- **Tafuta faili au saraka zilizofichwa** zenye majina kama ".. " (nukta nukta nafasi) au "..^G" (nukta nukta Control-G), ambazo zinaweza kuficha maudhui hasidi.
- **Bainisha faili za setuid root** kwa kutumia amri: `find / -user root -perm -04000 -print` Amri hii hupata faili zenye ruhusa zilizoinuliwa, ambazo washambuliaji wanaweza kuzitumia vibaya.
- **Kagua mihuri ya muda ya ufutaji** katika majedwali ya inode ili kubaini ufutaji wa faili kwa wingi, ambao unaweza kuashiria uwepo wa rootkit au trojan.
- **Kagua inode zinazofuatana** ili kutafuta faili hasidi zilizo karibu baada ya kubaini moja, kwa kuwa huenda ziliwekwa pamoja.
- **Kagua saraka za kawaida za programu jozi** (_/bin_, _/sbin_) ili kubaini faili zilizorekebishwa hivi karibuni, kwa kuwa huenda zimebadilishwa na programu hasidi.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Kumbuka kwamba **mshambuliaji** anaweza **kurekebisha** **muda** ili kufanya **faili zionekane** **halali**, lakini **hawezi** kurekebisha **inode**. Ukigundua kuwa **faili** inaonyesha kwamba iliundwa na kurekebishwa **wakati uleule** na faili nyingine katika folda hiyo, lakini **inode** ni **kubwa isivyotarajiwa**, basi **mihuri ya muda ya faili hiyo ilirekebishwa**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Uchunguzi wa haraka unaolenga inode

Ikiwa unashuku kufichwa kwa ushahidi wa kidijitali, fanya ukaguzi huu unaolenga inode mapema:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Ikiwa inode inayotia shaka iko kwenye picha/kifaa cha mfumo wa faili wa EXT, kagua metadata ya inode moja kwa moja:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Sehemu muhimu:
- **Viungo**: ikiwa ni `0`, hakuna ingizo la saraka linalorejelea inode hiyo kwa sasa.
- **dtime**: muhuri wa kufutwa unaowekwa inode ilipoondolewa kiungo.
- **ctime/mtime**: husaidia kuoanisha mabadiliko ya metadata/maudhui na ratiba ya matukio ya tukio.

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capabilities, sifa za ziada na rootkit za userland zinazotegemea preload

Uendelevu wa kisasa wa Linux mara nyingi huepuka faili za jozi za `setuid` zilizo wazi na badala yake hutumia vibaya **uwezo wa faili**, **sifa zilizopanuliwa** na kipakiaji cha maktaba zinazobadilika.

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

Zingatia hasa maktaba zinazorejelewa kutoka kwenye njia **zinazoweza kuandikika** kama vile `/tmp`, `/dev/shm`, `/var/tmp`, au maeneo yasiyo ya kawaida ndani ya `/usr/local/lib`. Pia angalia faili za jozi zenye uwezo zilizo nje ya umiliki wa kawaida wa vifurushi na zilinganishe na matokeo ya uthibitishaji wa vifurushi (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Linganisha faili katika matoleo tofauti ya mfumo wa faili

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Muhtasari wa Ulinganisho wa Matoleo ya Mfumo wa Faili

Ili kulinganisha matoleo ya mfumo wa faili na kubaini mabadiliko, tunatumia amri rahisi za `git diff`:<sup>[[2]](#references)</sup>

- **Ili kupata faili mpya**, linganisha saraka mbili:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Kwa maudhui yaliyorekebishwa**, orodhesha mabadiliko huku ukipuuza mistari mahususi:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Ili kutambua faili zilizofutwa**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Chaguo za kuchuja** (`--diff-filter`) husaidia kubana matokeo kwa mabadiliko mahususi kama vile faili zilizoongezwa (`A`), zilizofutwa (`D`) au zilizorekebishwa (`M`).
  - `A`: Faili zilizoongezwa
  - `C`: Faili zilizonakiliwa
  - `D`: Faili zilizofutwa
  - `M`: Faili zilizorekebishwa
  - `R`: Faili zilizopewa majina mapya
  - `T`: Mabadiliko ya aina (kwa mfano, faili kuwa kiungo cha mfano)
  - `U`: Faili ambazo hazijaunganishwa
  - `X`: Faili zisizojulikana
  - `B`: Faili zilizoharibika

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Mwongozo wa Uchunguzi wa Kiforensiki wa Programu Hasidi kwa Mifumo ya Linux: Miongozo ya Uchunguzi wa Kiforensiki wa Kidijitali – Sura ya 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary – Kuweka viraka kwa ajili ya kudumu: Jinsi programu hasidi ya DripDropper Linux inavyosambaa kwenye wingu](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [Salimia Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [Kiendelezi cha SQLite FTS5](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon: Zana mpya ya kuchunguza na kuingiliana na programu za eBPF](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs: BPFdoor katika mitandao ya mawasiliano](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [Nyaraka za BPF — Nyaraka za Kernel ya Linux](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
