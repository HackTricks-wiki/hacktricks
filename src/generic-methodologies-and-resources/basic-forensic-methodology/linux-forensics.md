# <span class="translation-source-anchor" id="linux-forensics"></span>Forensiki za Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Ukusanyaji wa Taarifa za Awali

### <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

Kwanza kabisa, inapendekezwa kuwa na **USB** yenye **faili za binary na maktaba zinazojulikana kuwa salama ndani yake** (unaweza kuchukua ubuntu na kunakili folda _/bin_, _/sbin_, _/lib,_ na _/lib64_), kisha uunganishe USB kwenye mfumo na ubadilishe vigeu vya mazingira ili kutumia faili hizo za binary:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Baada ya kusanidi mfumo utumie binaries nzuri na zinazojulikana, unaweza kuanza **kukusanya taarifa za msingi**:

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

#### <span class="translation-source-anchor" id="taarifa-za-kutiliwa-shaka"></span><span class="translation-source-anchor" id="suspicious-information"></span>Taarifa zinazotia shaka

Unapokusanya taarifa za msingi, unapaswa kuangalia mambo yasiyo ya kawaida kama:

- **Michakato ya root** kwa kawaida huendeshwa ikiwa na PID ndogo, kwa hivyo ukipata mchakato wa root wenye PID kubwa, unaweza kushuku kuwa kuna tatizo
- Angalia **uingiaji uliosajiliwa** wa watumiaji wasio na shell ndani ya `/etc/passwd`
- Angalia **hash za nywila** ndani ya `/etc/shadow` kwa watumiaji wasio na shell

### <span class="translation-source-anchor" id="memory-dump"></span>Nakala ya Kumbukumbu

Ili kupata kumbukumbu ya mfumo unaoendesha kazi, inapendekezwa kutumia [**LiME**](https://github.com/504ensicsLabs/LiME).\
Ili **kuikompaili**, unahitaji kutumia **kernel ileile** inayotumiwa na mashine ya mhanga.

> [!TIP]
> Kumbuka kwamba **huwezi kusakinisha LiME au kitu kingine chochote** kwenye mashine ya mhanga kwa sababu kitafanya mabadiliko kadhaa kwenye mashine hiyo

Kwa hiyo, ikiwa una toleo linalofanana kabisa la Ubuntu, unaweza kutumia `apt-get install lime-forensics-dkms`\
Katika hali nyingine, unahitaji kupakua [**LiME**](https://github.com/504ensicsLabs/LiME) kutoka GitHub na kuikompaili kwa kutumia faili sahihi za vichwa vya kernel. Ili **kupata faili za vichwa vya kernel zinazolingana kabisa** na za mashine ya mhanga, unaweza **kunakili saraka** `/lib/modules/<kernel version>` kwenye mashine yako, kisha **kuikompaili** LiME kwa kuzitumia:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME inasaidia **miundo** 3:

- Raw (kila sehemu imeunganishwa na zinazofuata)
- Padded (sawa na raw, lakini ina sifuri kwenye biti za upande wa kulia)
- Lime (muundo unaopendekezwa wenye metadata

LiME pia inaweza kutumika **kutuma dump kupitia mtandao** badala ya kuihifadhi kwenye mfumo, kwa kutumia kitu kama: `path=tcp:4444`

### <span class="translation-source-anchor" id="disk-imaging"></span>Kutengeneza taswira ya diski

#### <span class="translation-source-anchor" id="kuzima"></span><span class="translation-source-anchor" id="shutting-down"></span>Kuzima mfumo

Kwanza kabisa, utahitaji **kuzima mfumo**. Hili haliwezekani kila wakati, kwa sababu wakati mwingine mfumo utakuwa seva ya uzalishaji ambayo kampuni haiwezi kumudu kuizima.\
Kuna **njia 2** za kuzima mfumo: **kuzima kwa kawaida** na **kuzima kwa "kuchomoa plagi"**. Njia ya kwanza itaruhusu **michakato kusitishwa kama kawaida** na **mfumo wa faili** **kusawazishwa**, lakini pia itaruhusu **malware** inayoweza kuwepo **kuharibu ushahidi**. Mbinu ya "kuchomoa plagi" inaweza kusababisha **upotevu fulani wa taarifa** (si taarifa nyingi zitakazopotea, kwa kuwa tayari tumechukua taswira ya kumbukumbu), na **malware haitakuwa na fursa yoyote** ya kuchukua hatua. Kwa hiyo, ikiwa **unashuku** kwamba huenda kuna **malware**, tekeleza tu **amri** **`sync`** kwenye mfumo na uchomoe plagi.

#### <span class="translation-source-anchor" id="kuchukua-image-ya-disk"></span><span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Kuchukua taswira ya diski

Ni muhimu kutambua kwamba **kabla ya kuunganisha kompyuta yako na kitu chochote kinachohusiana na kesi**, unahitaji kuhakikisha kwamba kitaunganishwa **kwa hali ya kusoma pekee** ili kuepuka kubadilisha taarifa yoyote.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="uchambuzi-wa-awali-wa-disk-image"></span><span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Uchambuzi wa awali wa taswira ya diski

Kutengeneza taswira ya taswira ya diski bila data zaidi.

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

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Tafuta Malware inayojulikana

### <span class="translation-source-anchor" id="faili-za-mfumo-zilizorekebishwa"></span><span class="translation-source-anchor" id="modified-system-files"></span>Faili za Mfumo Zilizobadilishwa

Linux ina zana za kuhakikisha uadilifu wa vipengele vya mfumo, jambo muhimu katika kugundua faili zinazoweza kuwa na matatizo.<sup>[[1]](#references)</sup>

- **Mifumo inayotegemea RedHat**: Tumia `rpm -Va` kufanya ukaguzi wa kina.
- **Mifumo inayotegemea Debian**: Tumia `dpkg --verify` kwa uthibitishaji wa awali, ikifuatiwa na `debsums | grep -v "OK$"` (baada ya kusakinisha `debsums` kwa kutumia `apt-get install debsums`) ili kubaini matatizo yoyote.

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Zana za Kugundua Malware/Rootkit

Soma ukurasa ufuatao ili kujifunza kuhusu zana zinazoweza kusaidia kupata malware:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Tafuta programu zilizosakinishwa

Ili kutafuta kwa ufanisi programu zilizosakinishwa kwenye mifumo ya Debian na RedHat, tumia kumbukumbu na hifadhidata za mfumo pamoja na ukaguzi wa moja kwa moja katika saraka za kawaida.<sup>[[1]](#references)</sup>

- Kwa Debian, kagua _**`/var/lib/dpkg/status`**_ na _**`/var/log/dpkg.log`**_ ili kupata maelezo kuhusu usakinishaji wa vifurushi, ukitumia `grep` kuchuja taarifa mahususi.
- Watumiaji wa RedHat wanaweza kuuliza hifadhidata ya RPM kwa kutumia `rpm -qa --root=/mntpath/var/lib/rpm` ili kuorodhesha vifurushi vilivyosakinishwa.

Ili kugundua programu zilizosakinishwa kwa mikono au nje ya wasimamizi hawa wa vifurushi, chunguza saraka kama _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_, na _**`/sbin`**_. Changanya orodha za yaliyomo kwenye saraka na amri mahususi za mfumo ili kutambua faili zinazotekelezeka ambazo hazihusiani na vifurushi vinavyojulikana, na hivyo kuboresha utafutaji wako wa programu zote zilizosakinishwa.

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

## <span class="translation-source-anchor" id="kurejesha-binary-zinazoendeshwa-zilizofutwa"></span><span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Kurejesha Faili Binafsi za Programu Zinazoendelea Kufanya Kazi Zilizofutwa

Fikiria mchakato ulioanzishwa kutoka /tmp/exec na kisha faili lake likafutwa. Inawezekana kulitoa.

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="uchambuzi-wa-syscall-trace-kwa-sqlite-na-fts5"></span><span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Uchambuzi wa Awali wa Ufuatiliaji wa Syscall kwa SQLite na FTS5

Mchakato unapokuwa bado unaendelea au unaweza kuendeshwa tena katika mazingira ya majaribio, **`strace`** inaweza kutoa rekodi ya haraka ya tabia bila kuhitaji moduli za kernel au data kamili ya ufuatiliaji ya EDR. Kwa rekodi kubwa za ufuatiliaji, epuka kusoma logi ghafi moja kwa moja au kuiweka kwenye LLM: ihifadhi katika hifadhidata ya **SQLite** na uulize sehemu ndogo tu unayohitaji.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> Kuambatisha `strace` hubadilisha muda wa utekelezaji wa mchakato na kunaweza kuathiri hali za ushindani au hitilafu nyingine zinazotegemea sana muda. Inapowezekana, pendelea kurudia jaribio kwenye nakala ya mfumo au katika mazingira ya majaribio.

### <span class="translation-source-anchor" id="kukusanya"></span><span class="translation-source-anchor" id="capture"></span>Kunasa

Kwa mchakato mpya:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Kwa mchakato unaoendelea:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Chaguo muhimu:

- `-ff`: fuatilia michakato na threads zinazotokana na fork, na weka matokeo ya kila mchakato kivyake
- `-ttt`: tumia mihuri ya muda ya epoch ili kurahisisha ulinganishaji wa matukio kwenye ratiba ya matukio
- `-yy`: tambua njia za faili au soketi zinazohusishwa na file descriptors inapowezekana
- `-s 4096`: zuia hoja ndefu za njia na buffer zisikatwe

### <span class="translation-source-anchor" id="kusawazisha"></span><span class="translation-source-anchor" id="normalize"></span>Sawazisha

Schema inayofaa kwa matumizi ni kuwa na mstari mmoja kwa kila syscall na mstari mmoja kwa kila hoja:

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

Hii huepusha kujaribu kubana mistari ya syscall yenye miundo tofauti katika jedwali moja pana na hufanya miunganisho ya data iwe ya kutabirika wakati wa uchunguzi wa awali.

### <span class="translation-source-anchor" id="index-maandishi-yenye-hoja-nyingi-kwa-fts5"></span><span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Unda faharasa ya hoja zenye maandishi mengi kwa kutumia FTS5

Utafutaji wa njia za faili kwa mbinu rahisi ukitumia `LIKE "%...%"` huwa wa polepole sana kwenye rekodi kubwa za ufuatiliaji. Badala yake, unda faharasa ya FTS5 kwa maandishi ya hoja na uitumie kutafuta:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Mfano: rejesha shughuli za faili chini ya `/tmp` bila kuchanganua kila safu:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="uchunguzi-wenye-ishara-muhimu"></span><span class="translation-source-anchor" id="high-signal-investigations"></span>Uchunguzi wenye viashiria muhimu

- **Utekaji wa PATH / sudo bandia**: tafuta uandishi wa faili na shughuli za `chmod`/`rename` chini ya `~/.local/bin/`, kisha linganisha na `execve` za baadaye za majina yanayoonekana kuwa ya programu zenye ruhusa maalum, kama `sudo`.
- **TOCTOU kwenye faili za muda**: tumia njia ileile ya `/tmp/...` kama kiunganishi katika `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink`, na `execve` ili kutambua mianya kati ya ukaguzi na matumizi.
- **Chanzo kikuu cha hitilafu ya programu**: linganisha `mmap` ya faili na uandishi au ufupishaji wa inode/njia hiyo hiyo unaofanywa na mchakato mwingine, kisha kagua mfuatano wa signal na exit kwa `SIGBUS`.
- **Kubaini upya anwani za mtandao zilizolengwa**: chuja `connect`, `sendto`, `sendmsg`, `recvfrom`, na hoja zinazohusiana na socket ili kutoa IP na port za upande wa pili wa muunganisho.

### <span class="translation-source-anchor" id="uchambuzi-wa-trace-kwa-msaada-wa-llm"></span><span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Uchambuzi wa trace unaosaidiwa na LLM

Ikiwa unataka LLM ikusaidie, ipatie muunganisho wa SQLite wa **kusoma pekee** na schema nzima. Iruhusu itoe SQL moja kwa moja badala ya kuweka database nyuma ya vitendakazi saidizi vyenye uwezo finyu. Kwa kawaida, njia hii hufanya kazi vizuri zaidi kwa joins, kulinganisha matukio kwa wakati, na utafutaji wa FTS.

Kanuni za vitendo:

- Hakikisha database ni ya kusoma pekee, kwa mfano kwa kutumia `sqlite3 'file:trace.db?mode=ro'`.
- Ipe modeli mifano ya hoja halali za `JOIN` na `FTS5 MATCH`.
- **Usibandike** log ghafi za `strace` zenye ukubwa wa GB nyingi kwenye prompt.
- Uliza maswali mahususi kama:
  - "Orodhesha faili zinazobaki baada ya programu hii kumaliza ambazo iliandika."
  - "Je, iliunda au kubadilisha executable katika saraka za PATH zinazodhibitiwa na mtumiaji?"
  - "Eleza kwa nini trace hii inaishia kwenye SIGBUS."

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Kagua maeneo ya Autostart

### <span class="translation-source-anchor" id="kazi-zilizopangwa"></span><span class="translation-source-anchor" id="scheduled-tasks"></span>Kazi Zilizoratibiwa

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

#### <span class="translation-source-anchor" id="uwindaji-matumizi-mabaya-ya-cronanacron-kupitia-0anacron-na-stubs-zinazotiliwa-shaka"></span><span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Uwindaji: Matumizi mabaya ya Cron/Anacron kupitia 0anacron na stub zinazotia shaka
Washambuliaji mara nyingi huhariri stub ya 0anacron iliyopo chini ya kila saraka ya /etc/cron.*/ ili kuhakikisha inatekelezwa mara kwa mara.<sup>[[4]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="utafutaji-kurejesha-ugumu-wa-ssh-na-shells-za-backdoor"></span><span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Uwindaji: Kubatilishwa kwa uimarishaji wa SSH na shell za backdoor
Mabadiliko kwenye sshd_config na shell za akaunti za mfumo ni ya kawaida baada ya unyonyaji wa udhaifu ili kudumisha ufikiaji.<sup>[[4]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-alama-za-cloud-c2-dropboxcloudflare-tunnel"></span><span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Utafutaji: Viashiria vya Cloud C2 (Dropbox/Cloudflare Tunnel)
- Beacons za Dropbox API kwa kawaida hutumia api.dropboxapi.com au content.dropboxapi.com kupitia HTTPS zikiwa na tokeni za Authorization: Bearer.
  - Tafuta katika proxy/Zeek/NetFlow trafiki isiyotarajiwa inayotoka kwenye seva kwenda Dropbox.
- Cloudflare Tunnel (`cloudflared`) hutoa C2 ya akiba kupitia muunganisho unaotoka kwenye port 443.<sup>[[4]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Huduma

Njia za faili ambako malware inaweza kusakinishwa kama huduma:

- **/etc/inittab**: Huita hati za uanzishaji kama rc.sysinit, ambazo huelekeza zaidi kwenye hati za kuanza kwa mfumo.
- **/etc/rc.d/** na **/etc/rc.boot/**: Zina hati za kuanzisha huduma; ya pili hupatikana katika matoleo ya zamani ya Linux.
- **/etc/init.d/**: Hutumika katika baadhi ya matoleo ya Linux kama Debian kuhifadhi hati za kuanza kwa mfumo.
- Huduma pia zinaweza kuwashwa kupitia **/etc/inetd.conf** au **/etc/xinetd/**, kutegemea aina ya Linux.
- **/etc/systemd/system**: Saraka ya hati za msimamizi wa mfumo na huduma.
- **/etc/systemd/system/multi-user.target.wants/**: Ina viungo vya huduma zinazopaswa kuanzishwa katika kiwango cha uendeshaji cha watumiaji wengi.
- **/usr/local/etc/rc.d/**: Kwa huduma maalum au za wahusika wengine.
- **\~/.config/autostart/**: Kwa programu za mtumiaji mahususi zinazoanza kiotomatiki, ambayo inaweza kuwa sehemu ya kujificha kwa malware inayomlenga mtumiaji.
- **/lib/systemd/system/**: Faili chaguomsingi za unit za mfumo mzima zinazotolewa na vifurushi vilivyosakinishwa.

#### <span class="translation-source-anchor" id="utafutaji-systemd-timers-na-transient-units"></span><span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Uwindaji: vipima muda vya systemd na unit za muda

Mbinu ya kudumisha uwepo kupitia systemd haiishii kwenye faili za `.service`. Chunguza unit za `.timer`, unit za kiwango cha mtumiaji, na **unit za muda** zinazoundwa wakati mfumo unaendelea kufanya kazi.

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

Vitengo vya muda mfupi ni rahisi kuvipuuza kwa sababu `/run/systemd/transient/` **haidumu**. Ikiwa unakusanya picha ya mfumo ukiwa unaendelea kufanya kazi, ichukue kabla ya kuuzima.

### <span class="translation-source-anchor" id="kernel-modules"></span>Moduli za Kernel

Moduli za kernel ya Linux, ambazo mara nyingi hutumiwa na programu hasidi kama sehemu za rootkit, hupakiwa mfumo unapoanza. Saraka na faili muhimu kwa moduli hizi ni pamoja na:

- **/lib/modules/$(uname -r)**: Huhifadhi moduli za toleo la kernel linaloendeshwa.
- **/etc/modprobe.d**: Ina faili za usanidi zinazodhibiti upakiaji wa moduli.
- **/etc/modprobe** na **/etc/modprobe.conf**: Faili za mipangilio ya moduli inayotumika kwa mfumo mzima.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Maeneo Mengine ya Kuanzisha Programu Kiotomatiki

Linux hutumia faili mbalimbali kutekeleza programu kiotomatiki mtumiaji anapoingia, na faili hizo zinaweza kuwa na programu hasidi:

- **/etc/profile.d/**\*, **/etc/profile**, na **/etc/bash.bashrc**: Hutekelezwa mtumiaji yeyote anapoingia.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile**, na **\~/.config/autostart**: Faili maalumu kwa kila mtumiaji zinazotekelezwa anapoingia.
- **/etc/rc.local**: Hutekelezwa baada ya huduma zote za mfumo kuanza, ikiashiria mwisho wa mpito kuelekea mazingira yenye watumiaji wengi.

## <span class="translation-source-anchor" id="examine-logs"></span>Chunguza Kumbukumbu za Matukio

Mifumo ya Linux hufuatilia shughuli za watumiaji na matukio ya mfumo kupitia faili mbalimbali za kumbukumbu. Kumbukumbu hizi ni muhimu sana katika kutambua ufikiaji usioidhinishwa, maambukizi ya programu hasidi, na matukio mengine ya usalama.<sup>[[2]](#references)</sup> Faili muhimu za kumbukumbu ni pamoja na:

- **/var/log/syslog** (Debian) au **/var/log/messages** (RedHat): Hurekodi ujumbe na shughuli za mfumo mzima.
- **/var/log/auth.log** (Debian) au **/var/log/secure** (RedHat): Hurekodi majaribio ya uthibitishaji, pamoja na kuingia kulikofanikiwa na kulikoshindikana.
  - Tumia `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` kuchuja matukio husika ya uthibitishaji.
- **/var/log/boot.log**: Ina ujumbe wa kuanza kwa mfumo.
- **/var/log/maillog** au **/var/log/mail.log**: Hurekodi shughuli za seva ya barua pepe, na ni muhimu kwa kufuatilia huduma zinazohusiana na barua pepe.
- **/var/log/kern.log**: Huhifadhi ujumbe wa kernel, ikiwemo hitilafu na maonyo.
- **/var/log/dmesg**: Huhifadhi ujumbe wa viendeshaji vya vifaa.
- **/var/log/faillog**: Hurekodi majaribio ya kuingia yaliyoshindikana, na kusaidia katika uchunguzi wa uvunjaji wa usalama.
- **/var/log/cron**: Hurekodi utekelezaji wa kazi za cron.
- **/var/log/daemon.log**: Hufuatilia shughuli za huduma zinazoendeshwa chinichini.
- **/var/log/btmp**: Huhifadhi taarifa za majaribio ya kuingia yaliyoshindikana.
- **/var/log/httpd/**: Ina kumbukumbu za hitilafu na ufikiaji za Apache HTTPD.
- **/var/log/mysqld.log** au **/var/log/mysql.log**: Hurekodi shughuli za hifadhidata ya MySQL.
- **/var/log/xferlog**: Hurekodi uhamishaji wa faili kupitia FTP.
- **/var/log/**: Kagua hapa kila mara ili kubaini kumbukumbu zisizotarajiwa.

> [!TIP]
> Kumbukumbu za mfumo wa Linux na mifumo ya ukaguzi inaweza kuzimwa au kufutwa wakati wa uvamizi au tukio linalohusisha programu hasidi. Kwa sababu kumbukumbu za mifumo ya Linux kwa kawaida huwa na baadhi ya taarifa muhimu zaidi kuhusu shughuli hasidi, wavamizi huzifuta mara kwa mara. Kwa hiyo, unapochunguza faili za kumbukumbu zilizopo, ni muhimu kutafuta mapengo au maingizo yasiyofuata mpangilio wa wakati, ambayo yanaweza kuashiria kufutwa kwa taarifa au kuchezewa kwa kumbukumbu.

### <span class="translation-source-anchor" id="journald-triage-journalctl"></span>Uchunguzi wa awali wa Journald (`journalctl`)

Kwenye mifumo ya kisasa ya Linux, **journal ya systemd** kwa kawaida ndiyo chanzo chenye thamani kubwa zaidi cha taarifa kuhusu **utekelezaji wa huduma**, **matukio ya uthibitishaji**, **shughuli za vifurushi**, na **ujumbe wa kernel na programu za nafasi ya mtumiaji**. Wakati wa kushughulikia tukio kwenye mfumo unaoendelea kufanya kazi, jaribu kuhifadhi journal **ya kudumu** (`/var/log/journal/`) na journal **ya wakati wa uendeshaji** (`/run/log/journal/`), kwa sababu huenda shughuli za muda mfupi za mshambuliaji zikapatikana kwenye ya pili pekee.<sup>[[5]](#references)</sup>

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

Sehemu muhimu za journal kwa uchunguzi wa awali ni `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID`, na `MESSAGE`. Ikiwa journald ilisanidiwa bila hifadhi ya kudumu, tarajia data za hivi karibuni pekee chini ya `/run/log/journal/`.

### <span class="translation-source-anchor" id="uchunguzi-wa-awali-wa-audit-framework-auditd"></span><span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Uchunguzi wa awali wa mfumo wa ukaguzi (`auditd`)

Ikiwa `auditd` imewashwa, ipendelee kila unapohitaji **kubainisha mchakato unaohusika** na mabadiliko ya faili, utekelezaji wa amri, shughuli za kuingia, au usakinishaji wa vifurushi.<sup>[[6]](#references)</sup>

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

Sheria zilipotumika zikiwa na funguo, anza uchunguzi kutoka kwa hizo badala ya kutafuta kwenye kumbukumbu ghafi kwa grep:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

**Linux huhifadhi historia ya amri kwa kila mtumiaji**, iliyohifadhiwa katika:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_history

Zaidi ya hayo, amri ya `last -Faiwx` hutoa orodha ya kuingia kwa watumiaji. Ichunguze ili kubaini kuingia kusikojulikana au kusikotarajiwa.

Kagua faili zinazoweza kutoa haki za ziada:

- Kagua `/etc/sudoers` ili kubaini haki za mtumiaji zisizotarajiwa ambazo huenda zilitolewa.
- Kagua `/etc/sudoers.d/` ili kubaini haki za mtumiaji zisizotarajiwa ambazo huenda zilitolewa.
- Chunguza `/etc/groups` ili kutambua uanachama wowote wa makundi au ruhusa zisizo za kawaida.
- Chunguza `/etc/passwd` ili kutambua uanachama wowote wa makundi au ruhusa zisizo za kawaida.

Baadhi ya programu pia hutengeneza logi zake zenyewe:

- **SSH**: Chunguza _\~/.ssh/authorized_keys_ na _\~/.ssh/known_hosts_ ili kubaini miunganisho ya mbali isiyoidhinishwa.
- **Gnome Desktop**: Angalia _\~/.recently-used.xbel_ ili kuona faili zilizofunguliwa hivi karibuni kupitia programu za Gnome.
- **Firefox/Chrome**: Kagua historia ya kivinjari na vipakuliwa katika _\~/.mozilla/firefox_ au _\~/.config/google-chrome_ ili kubaini shughuli za kutia shaka.
- **VIM**: Kagua _\~/.viminfo_ ili kuona maelezo ya matumizi, kama vile njia za faili zilizofunguliwa na historia ya utafutaji.
- **Open Office**: Kagua ufunguaji wa nyaraka wa hivi karibuni ambao unaweza kuashiria faili zilizodukuliwa.
- **FTP/SFTP**: Kagua logi katika _\~/.ftp_history_ au _\~/.sftp_history_ ili kubaini uhamishaji wa faili ambao huenda haukuidhinishwa.
- **MySQL**: Chunguza _\~/.mysql_history_ ili kuona hoja za MySQL zilizotekelezwa, ambazo zinaweza kufichua shughuli zisizoidhinishwa kwenye hifadhidata.
- **Less**: Changanua _\~/.lesshst_ ili kuona historia ya matumizi, ikiwemo faili zilizotazamwa na amri zilizotekelezwa.
- **Git**: Chunguza _\~/.gitconfig_ na _.git/logs_ za mradi ili kubaini mabadiliko kwenye hazina.

### <span class="translation-source-anchor" id="usb-logs"></span>Logi za USB

[**usbrip**](https://github.com/snovvcrash/usbrip) ni programu ndogo iliyoandikwa kwa Python 3 pekee, ambayo huchanganua faili za logi za Linux (`/var/log/syslog*` au `/var/log/messages*` kutegemea distro) ili kuunda majedwali ya historia ya matukio ya USB.

Inafaa **kujua USB zote zilizotumika**, na itakuwa na manufaa zaidi ikiwa una orodha ya USB zilizoidhinishwa ili kubaini “matukio ya ukiukaji” (matumizi ya USB ambazo hazimo kwenye orodha hiyo).

### <span class="translation-source-anchor" id="installation"></span>Usakinishaji

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Mifano

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Mifano zaidi na taarifa zaidi kwenye github: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="kagua-akaunti-za-watumiaji-na-shughuli-za-logon"></span><span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Kagua Akaunti za Watumiaji na Shughuli za Kuingia

Chunguza _**/etc/passwd**_, _**/etc/shadow**_ na **kumbukumbu za usalama** ili kubaini majina yasiyo ya kawaida au akaunti zilizoundwa au kutumiwa karibu na wakati wa matukio yanayojulikana ya ufikiaji usioidhinishwa. Pia, angalia uwezekano wa mashambulizi ya brute-force dhidi ya sudo.\
Zaidi ya hayo, kagua faili kama _**/etc/sudoers**_ na _**/etc/groups**_ ili kubaini haki zisizotarajiwa walizopewa watumiaji.\
Hatimaye, tafuta akaunti zenye **hakuna nenosiri** au zenye manenosiri **rahisi kukisiwa**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="chunguza-file-system"></span><span class="translation-source-anchor" id="examine-file-system"></span>Chunguza Mfumo wa Faili

### <span class="translation-source-anchor" id="kuchanganua-miundo-ya-file-system-katika-uchunguzi-wa-malware"></span><span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Kuchanganua Miundo ya Mfumo wa Faili katika Uchunguzi wa Malware

Wakati wa kuchunguza matukio ya malware, muundo wa mfumo wa faili ni chanzo muhimu cha taarifa kinachofichua mfuatano wa matukio na maudhui ya malware. Hata hivyo, watengenezaji wa malware wanabuni mbinu za kuzuia uchanganuzi huu, kama vile kubadilisha mihuri ya muda ya faili au kuepuka kutumia mfumo wa faili kuhifadhi data.<sup>[[1]](#references)</sup>

Ili kukabiliana na mbinu hizi za kupinga uchunguzi wa kidijitali, ni muhimu:

- **Fanya uchanganuzi wa kina wa ratiba ya matukio** kwa kutumia zana kama **Autopsy** kuonyesha ratiba za matukio au `mactime` ya **Sleuth Kit** kupata data ya kina ya ratiba ya matukio.
- **Chunguza script zisizotarajiwa** katika $PATH ya mfumo, ambazo zinaweza kujumuisha script za shell au PHP zinazotumiwa na washambuliaji.
- **Chunguza `/dev` ili kutafuta faili zisizo za kawaida**, kwa kuwa kwa kawaida ina faili maalum, lakini inaweza kuwa na faili zinazohusiana na malware.
- **Tafuta faili au saraka zilizofichwa** zenye majina kama ".. " (nukta nukta nafasi) au "..^G" (nukta nukta control-G), ambazo zinaweza kuficha maudhui hasidi.
- **Tambua faili za setuid root** kwa kutumia amri: `find / -user root -perm -04000 -print` Hii hutafuta faili zenye ruhusa za juu, ambazo zinaweza kutumiwa vibaya na washambuliaji.
- **Kagua mihuri ya muda ya kufutwa** katika jedwali za inode ili kubaini kufutwa kwa faili nyingi kwa pamoja, jambo linaloweza kuashiria uwepo wa rootkits au trojans.
- **Chunguza inode zinazofuatana** ili kutafuta faili hasidi zilizo karibu baada ya kutambua faili moja, kwa kuwa huenda ziliwekwa pamoja.
- **Kagua saraka za kawaida za binary** (_/bin_, _/sbin_) ili kutafuta faili zilizobadilishwa hivi karibuni, kwa kuwa huenda zilibadilishwa na malware.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Kumbuka kwamba **mshambuliaji** anaweza **kubadilisha** **muda** ili kufanya **faili zionekane** **halali**, lakini **hawezi** kubadilisha **inode**. Ukigundua kwamba **faili** linaonyesha kuwa liliundwa na kurekebishwa kwa **wakati uleule** kama faili mengine katika folda hiyo, lakini **inode** yake ni **kubwa kuliko ilivyotarajiwa**, basi **mihuri ya muda ya faili hilo ilibadilishwa**.

### <span class="translation-source-anchor" id="ukaguzi-wa-haraka-unaolenga-inode"></span><span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Uchunguzi wa haraka unaolenga inode

Ikiwa unashuku mbinu za kuficha ushahidi wa kidijitali, fanya ukaguzi huu unaolenga inode mapema:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Inode inayotia shaka inapokuwa kwenye taswira au kifaa cha mfumo wa faili wa EXT, kagua metadata ya inode moja kwa moja:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Sehemu muhimu:
- **Viungo**: ikiwa `0`, hakuna ingizo la saraka linalorejelea inode kwa sasa.
- **dtime**: muhuri wa muda wa kufutwa unaowekwa inode inapoondolewa kiungo.
- **ctime/mtime**: husaidia kuoanisha mabadiliko ya metadata/maudhui na mfuatano wa matukio ya tukio la usalama.

### <span class="translation-source-anchor" id="capabilities-xattrs-na-preload-based-userland-rootkits"></span><span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Uwezo, xattrs, na rootkit za nafasi ya mtumiaji zinazotegemea preload

Mbinu za kisasa za kudumisha ufikiaji kwenye Linux mara nyingi huepuka faili za programu za `setuid` zilizo wazi na badala yake hutumia vibaya **uwezo wa faili**, **sifa zilizopanuliwa**, na kipakiaji chenye nguvu.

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

Zingatia hasa maktaba zinazorejelewa kutoka njia **zinazoweza kuandikwa** kama `/tmp`, `/dev/shm`, `/var/tmp`, au maeneo yasiyo ya kawaida chini ya `/usr/local/lib`. Pia kagua faili za binary zenye capabilities ambazo hazimilikiwi na vifurushi vya kawaida, na linganisha matokeo yake na matokeo ya uthibitishaji wa vifurushi (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Linganisha faili za matoleo tofauti ya mfumo wa faili

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Muhtasari wa Ulinganishaji wa Matoleo ya Mfumo wa Faili

Ili kulinganisha matoleo ya mfumo wa faili na kubaini mabadiliko mahususi, tunatumia amri za `git diff` zilizorahisishwa:<sup>[[3]](#references)</sup>

- **Ili kupata faili mpya**, linganisha saraka mbili:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Kwa maudhui yaliyobadilishwa**, orodhesha mabadiliko huku ukipuuza mistari mahususi:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Ili kugundua faili zilizofutwa**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Chaguo za kuchuja** (`--diff-filter`) husaidia kupunguza matokeo hadi mabadiliko mahususi, kama vile faili zilizoongezwa (`A`), zilizofutwa (`D`), au zilizorekebishwa (`M`).
  - `A`: Faili zilizoongezwa
  - `C`: Faili zilizonakiliwa
  - `D`: Faili zilizofutwa
  - `M`: Faili zilizorekebishwa
  - `R`: Faili zilizobadilishwa majina
  - `T`: Mabadiliko ya aina (k.m., faili kuwa symlink)
  - `U`: Faili ambazo hazijaunganishwa
  - `X`: Faili zisizojulikana
  - `B`: Faili zenye hitilafu

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Mwongozo wa Uwanjani wa Uchunguzi wa Kiforensiki wa Malware kwa Mifumo ya Linux: Miongozo ya Uwanjani ya Uchunguzi wa Kiforensiki wa Kidijitali – Sura ya 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [Maelezo kuhusu Logi za Linux](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [Nyaraka za git diff – chaguo la --diff-filter](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary – Kuweka viraka kwa ajili ya kudumisha uwepo: Jinsi malware ya Linux ya DripDropper inavyoenea kwenye cloud](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Uchambuzi wa Kiforensiki wa Journal za Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 - Ukaguzi wa mfumo](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [Msalimie Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [Kiendelezi cha SQLite FTS5](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
