# <span class="translation-source-anchor" id="linux-forensics"></span>Linux-forensika

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Kies volgens bewyse of taak

| Bewyse of taak | Begin hier |
| --- | --- |
| Linux-gasheer wat loop | [Aanvanklike inligtinginsameling](#initial-information-gathering) |
| Onverwagte BPF-programme of -kaarte | [eBPF-telemetrie en soektog na rootkits](#ebpf-telemetry-and-rootkit-hunting) |
| Stelsel- of verifikasieloglêers | [Linux-logontleding](linux-log-analysis.md#system-and-authentication-log-files) |
| Systemd-joernale, regstreeks of gekopieer | [Bewaring van joernale en vanlyn inspeksie](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| Ouditrekords | [auditd-toeskrywing en soektogte volgens sleutel](linux-log-analysis.md#audit-framework-triage-auditd) |
| Proses se stelseloproepnasporing | [strace-, SQLite- en FTS5-triage](#syscall-trace-triage-with-sqlite-and-fts5) |
| Skyfbeeld | [Voorontleding van skyfbeeld](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Aanvanklike inligtinginsameling

### <span class="translation-source-anchor" id="basic-information"></span>Basiese inligting

Eerstens word dit aanbeveel om ’n **USB** te hê met **betroubare, bekende programme en biblioteke daarop** (jy kan bloot Ubuntu kry en die vouers _/bin_, _/sbin_, _/lib,_ en _/lib64_ kopieer), en dan die USB te koppel, en die omgewingsveranderlikes aan te pas om daardie programme te gebruik:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Sodra jy die stelsel opgestel het om betroubare, bekende programme te gebruik, kan jy **begin om basiese inligting in te samel**:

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

#### <span class="translation-source-anchor" id="suspicious-information"></span>Verdagte inligting

Terwyl jy die basiese inligting insamel, moet jy nagaan vir vreemde dinge soos:

- **Wortelprosesse** loop gewoonlik met lae PID’s, so as jy ’n wortelproses met ’n hoë PID vind, kan jy dit verdink
- Gaan die **geregistreerde aanmeldings** na van gebruikers sonder ’n dop in `/etc/passwd`
- Gaan na vir **wagwoord-hashes** in `/etc/shadow` vir gebruikers sonder ’n dop

### <span class="translation-source-anchor" id="memory-dump"></span>Geheuestorting

Om die geheue van die lopende stelsel te bekom, word dit aanbeveel om [**LiME**](https://github.com/504ensicsLabs/LiME) te gebruik.\
Om dit te **bou** , moet jy dieselfde **kern** gebruik as die een waarop die slagoffermasjien loop.

> [!TIP]
> Onthou dat jy **nie LiME of enigiets anders** op die slagoffermasjien mag installeer nie, want dit sal verskeie veranderinge daaraan aanbring

As jy dus ’n identiese weergawe van Ubuntu het, kan jy `apt-get install lime-forensics-dkms` gebruik\
In ander gevalle moet jy [**LiME**](https://github.com/504ensicsLabs/LiME) van GitHub aflaai en dit met die korrekte kernopskrifte bou. Om die **presiese kernopskrifte** van die slagoffermasjien te bekom, kan jy eenvoudig die gids `/lib/modules/<kernel version>` na jou masjien **kopieer** en dan LiME daarmee **bou** :

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME ondersteun 3 **formate**:

- Rou (elke segment aaneengeskakel)
- Gepolster (soos rou, maar met nulle in die regte bisse)
- Lime (aanbevole formaat met metadata

LiME kan ook gebruik word om die **storting oor die netwerk te stuur** in plaas daarvan om dit op die stelsel te stoor, deur iets soos: `path=tcp:4444` te gebruik

Vir die ontleding van die verkrygde stelselgeheuebeeld, gaan voort met [Volatility-bedryfstelselsimbole en -profiele](memory-dump-analysis/volatility-cheatsheet.md#os-profiles).

### <span class="translation-source-anchor" id="disk-imaging"></span>Skyfbeeldskepping

#### <span class="translation-source-anchor" id="shutting-down"></span>Afskakeling

Eerstens moet jy die **stelsel afskakel**. Dit is nie altyd ’n opsie nie, aangesien die stelsel soms ’n produksiebediener is wat die maatskappy nie kan bekostig om af te skakel nie.\
Daar is **2 maniere** om die stelsel af te skakel: ’n **normale afskakeling** en ’n **afskakeling deur die kragprop uit te trek**. Die eerste manier laat die **prosesse soos gewoonlik eindig** en die **lêerstelsel** **sinchroniseer**, maar gee moontlike **wanware** ook die geleentheid om **bewyse te vernietig**. Die benadering om die prop uit te trek, kan **’n bietjie inligtingverlies** veroorsaak (nie veel inligting sal verlore gaan nie, aangesien ons reeds ’n beeld van die geheue geneem het) en die **wanware sal geen kans hê** om enigiets daaraan te doen nie. As jy dus **vermoed** dat daar **wanware** kan wees, voer eenvoudig die **`sync`** -**opdrag** op die stelsel uit en trek die prop uit.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Neem ’n beeld van die skyf

Dit is belangrik om daarop te let dat **voordat jy jou rekenaar aan enigiets wat met die saak verband hou, koppel**, jy moet seker maak dat dit **as leesalleen gemonteer** gaan word om te voorkom dat enige inligting verander word.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Voorafontleding van skyfbeeld

Skep ’n skyfbeeld sonder verdere data.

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

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Soek na bekende wanware

### <span class="translation-source-anchor" id="modified-system-files"></span>Gewysigde stelsellêers

Linux bied nutsmiddels om die integriteit van stelselkomponente te verseker, wat noodsaaklik is om moontlik problematiese lêers op te spoor.<sup>[[1]](#references)</sup>

- **RedHat-gebaseerde stelsels**: Gebruik `rpm -Va` vir ’n omvattende kontrole.
- **Debian-gebaseerde stelsels**: Gebruik `dpkg --verify` vir aanvanklike verifikasie, gevolg deur `debsums | grep -v "OK$"` (nadat `debsums` met `apt-get install debsums` geïnstalleer is) om enige probleme te identifiseer.

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>eBPF-telemetrie en opsporing van rootkits

Rootkit-navorsing het sowel eBPF-gebaseerde inplantings soos TripleCross as BPF-gebaseerde agterdeure soos BPFDoor-variante aangetoon. Beskou onverwagte BPF-programme, aanhegsels of kaarte as leidrade vir ondersoek eerder as bewys van ’n inbraak.<sup>[[8]](#references)[[9]](#references)</sup> Stel ’n basislyn vir gemagtigde stelsels op met `bpftool` of `eBPFmon`: `bpftool` kan programme en kaarte lys, programinstruksies uitdump en ondersteunde kenmerke navraag doen, terwyl eBPFmon dié inligting in ’n TUI vertoon.<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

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

Vergelyk die `bpftool`-uitset met verwagte NIC-/cgroup-aanhegsels; ’n skielike `xdp`- of `kprobe`-program wat deur ’n PID besit word wat nie goedgekeur is nie, is ’n leidraad vir ondersoek, nie afdoende bewys van ’n ingevoegde loonvrag nie.<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Wanware-/rootkit-opsporingsnutsmiddels

Lees die volgende bladsy om meer te wete te kom oor nutsmiddels wat nuttig kan wees om wanware op te spoor:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Soek na geïnstalleerde programme

Om doeltreffend na geïnstalleerde programme op Debian- en RedHat-stelsels te soek, kan jy stelsellogboeke en databasisse saam met handmatige kontroles in algemene gidse gebruik.<sup>[[1]](#references)</sup>

- Vir Debian, ondersoek _**`/var/lib/dpkg/status`**_ en _**`/var/log/dpkg.log`**_ om besonderhede oor pakket- installasies te bekom, deur `grep` te gebruik om vir spesifieke inligting te filtreer.
- RedHat-gebruikers kan die RPM-databasis met `rpm -qa --root=/mntpath/var/lib/rpm` raadpleeg om geïnstalleerde pakkette te lys.

Om sagteware op te spoor wat handmatig of buite hierdie pakketbestuurders geïnstalleer is, ondersoek gidse soos _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ en _**`/sbin`**_. Kombineer gidslyste met stelselspesifieke opdragte om uitvoerbare lêers te identifiseer wat nie met bekende pakkette geassosieer word nie, en brei so jou soektog na alle geïnstalleerde programme uit.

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

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Herstel geskrapte lopende binaries

Stel jou ’n proses voor wat vanaf /tmp/exec uitgevoer en daarna verwyder is. Dit is moontlik om dit te onttrek

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Syscall-nasporingstriage met SQLite en FTS5

Wanneer ’n proses steeds loop of in ’n laboratorium heruitgevoer kan word, kan **`strace`** vinnig ’n gedragsnasporing verskaf sonder dat kernmodules of volledige EDR-telemetrie nodig is. Vir groot nasporings, moenie die rou log direk lees of in ’n LLM plak nie: stoor dit in ’n **SQLite** -databasis en doen navrae vir net die kleinste nodige deel.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> As jy `strace` aanheg, verander dit die proses se tydsberekening en kan dit wedrenvoorwaardes of ander brose foute beïnvloed. Probeer waar moontlik die probleem op ’n kopie-/laboratoriumstelsel reproduseer.

### <span class="translation-source-anchor" id="capture"></span>Vaslegging

Vir ’n nuwe proses:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Vir ’n lewendige proses:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Nuttige opsies:

- `-ff`: volg afsplitsings/drade en hou afsonderlike uitvoerlêers per proses
- `-ttt`: tydstempels in epogformaat vir maklike tydlynkorrelasie
- `-yy`: bepaal waar moontlik die lêers en sokkets waarheen lêerbeskrywers verwys
- `-s 4096`: voorkom dat lang pad- en bufferargumente afgekap word

### <span class="translation-source-anchor" id="normalize"></span>Normaliseer

’n Praktiese skema is een ry per syscall en een ry per argument:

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

Dit voorkom dat heterogene syscall-reëls in ’n enkele breë tabel platgeslaan moet word en maak aansluitings voorspelbaar tydens triage.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Indekseer teksryke argumente met FTS5

Eenvoudige padsoektogte met `LIKE "%...%"` raak baie stadig op groot nasporings. Skep ’n FTS5-indeks vir argumentteks en soek eerder daarin:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Voorbeeld: herwin lêeraktiwiteit onder `/tmp` sonder om elke ry te skandeer:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>Ondersoeke met sterk aanduidings

- **PATH-kaping / vals sudo**: soek na skryfaksies en `chmod`/`rename`-aktiwiteit onder `~/.local/bin/`, en korreleer dit dan met latere `execve` van name wat na bevoorregte opdragte lyk, soos `sudo`.
- **TOCTOU met tydelike lêers**: volg dieselfde `/tmp/...`-pad deur `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` en `execve` om gapings tussen kontrole en gebruik te identifiseer.
- **Oorsaak van ineenstorting**: korreleer `mmap` van ’n lêer met skryfaksies na of afkapping van dieselfde inode/pad deur ’n ander proses, en ondersoek dan die sein-/uitgangsvolgorde vir `SIGBUS`.
- **Herstel van netwerkbestemmings**: filtreer `connect`, `sendto`, `sendmsg`, `recvfrom` en sokketverwante argumente om eweknie-IP-adresse en poorte te onttrek.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Spoorontleding met LLM-bystand

As jy ’n LLM wil laat help, gee dit ’n **leesalleen-** SQLite-handvatsel en die volledige skema. Laat dit rou SQL uitvoer eerder as om die databasis agter beperkte hulpfunksies weg te steek. Dit werk gewoonlik beter vir verbindings, temporele korrelasie en FTS-opsoeke.

Praktiese reëls:

- Hou die databasis leesalleen, byvoorbeeld met `sqlite3 'file:trace.db?mode=ro'`.
- Gee die model voorbeelde van geldige `JOIN`- en `FTS5 MATCH`-navrae.
- **Moenie** rou `strace`-logboeke van verskeie GB in die prompt plak nie.
- Stel doelgerigte vrae, soos:
  - "Lys die volgehoue lêers wat deur hierdie program geskryf is."
  - "Het dit uitvoerbare lêers in PATH-gidse geskep of vervang wat deur die gebruiker beheer word?"
  - "Verduidelik waarom hierdie spoor met SIGBUS eindig."

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Ondersoek outomatiese beginliggings

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Geskeduleerde take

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

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Soek: Misbruik van Cron/Anacron via 0anacron en verdagte stompe
Aanvallers wysig dikwels die 0anacron-stomp in elke /etc/cron.*/-gids om periodieke uitvoering te verseker.<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Soek: Terugdraai van SSH-verharding en agterdeur-doppe
Veranderinge aan sshd_config en stelselnutsdoppies is algemene na-uitbuitingstegnieke om toegang te behou.<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Soek: Wolk-C2-merkers (Dropbox/Cloudflare Tunnel)
- Dropbox-API-seinboeie gebruik tipies api.dropboxapi.com of content.dropboxapi.com oor HTTPS met Authorization: Bearer-tokens.
  - Soek in proxy-/Zeek-/NetFlow-data na onverwagte Dropbox-uitgaande verkeer vanaf bedieners.
- Cloudflare Tunnel (`cloudflared`) bied rugsteun-C2 oor uitgaande 443.<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Dienste

Paaie waar ’n wanwareprogram as ’n diens geïnstalleer kan word:

- **/etc/inittab**: Roep inisialisering-skripte soos rc.sysinit aan, wat na verdere opstarts­kripte verwys.
- **/etc/rc.d/** en **/etc/rc.boot/**: Bevat skrifte vir diensopstart; laasgenoemde kom in ouer Linux-weergawes voor.
- **/etc/init.d/**: Word in sekere Linux-weergawes, soos Debian, gebruik om opstarts skrifte te stoor.
- Dienste kan ook via **/etc/inetd.conf** of **/etc/xinetd/** geaktiveer word, afhangend van die Linux-variant.
- **/etc/systemd/system**: ’n Gids vir stelsel- en diensbestuurderskrifte.
- **/etc/systemd/system/multi-user.target.wants/**: Bevat skakels na dienste wat in ’n meergebruikervlak begin moet word.
- **/usr/local/etc/rc.d/**: Vir pasgemaakte dienste of derdeparty-dienste.
- **\~/.config/autostart/**: Vir outomatiese opstarttoepassings wat gebruikerspesifiek is; dit kan ’n wegsteekplek vir wanware wat op gebruikers gerig is, wees.
- **/lib/systemd/system/**: Stelselwye verstek-eenheidlêers wat deur geïnstalleerde pakkette verskaf word.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Soek: systemd-tydskakelaars en tydelike eenhede

Systemd-volharding is nie beperk tot `.service`-lêers nie. Ondersoek `.timer`-eenhede, eenhede op gebruikersvlak en **tydelike eenhede** wat tydens looptyd geskep word.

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

Tydelike eenhede is maklik om mis te kyk omdat `/run/systemd/transient/` **nie-volhardend** is. As jy ’n lewendige beeld versamel, neem dit voor afskakeling af.

### <span class="translation-source-anchor" id="kernel-modules"></span>Kernelnugte

Linux-kernelmodules, wat dikwels deur wanware as rootkit-komponente gebruik word, word tydens stelselselflaai gelaai. Die gidse en lêers wat vir hierdie modules noodsaaklik is, sluit in:

- **/lib/modules/$(uname -r)**: Bevat modules vir die weergawe van die kernel wat tans loop.
- **/etc/modprobe.d**: Bevat konfigurasielêers om die laai van modules te beheer.
- **/etc/modprobe** en **/etc/modprobe.conf**: Lêers vir globale module-instellings.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Ander outomatiese opstartliggings

Linux gebruik verskeie lêers om programme outomaties uit te voer wanneer ’n gebruiker aanmeld; hierdie lêers kan moontlik wanware bevat:

- **/etc/profile.d/**\*, **/etc/profile** en **/etc/bash.bashrc**: Word vir enige gebruiker se aanmelding uitgevoer.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** en **\~/.config/autostart**: Gebruikerspesifieke lêers wat uitgevoer word wanneer hulle aanmeld.
- **/etc/rc.local**: Word uitgevoer nadat alle stelseldienste begin het en dui die einde van die oorgang na ’n meergebruikeromgewing aan.

## <span class="translation-source-anchor" id="examine-logs"></span>Ondersoek logs

Vir stelsel- en stawingslogs, journald, auditd, opdrag- en toepassinggeskiedenisse, en USB-gebeurtenisgeskiedenis, gebruik [Linux-logontleding](linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Hersien gebruikersrekeninge en aanmeldaktiwiteite

Ondersoek die _**/etc/passwd**_, _**/etc/shadow**_ en **sekuriteitslogboeke** vir ongewone name of rekeninge wat geskep en/of gebruik is kort voor of ná bekende ongemagtigde gebeurtenisse. Kyk ook vir moontlike brute-force-aanvalle op sudo.\
Gaan ook lêers soos _**/etc/sudoers**_ en _**/etc/groups**_ na vir onverwagte voorregte wat aan gebruikers toegeken is.\
Soek laastens na rekeninge met **geen wagwoorde nie** of **maklik raaiende** wagwoorde.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Ondersoek die lêerstelsel

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Ontleding van lêerstelselstrukture in malware-ondersoeke

Wanneer malware-voorvalle ondersoek word, is die lêerstelsel se struktuur ’n belangrike bron van inligting wat sowel die volgorde van gebeurtenisse as die malware se inhoud blootlê. Malware-outeurs ontwikkel egter tegnieke om hierdie ontleding te belemmer, soos om lêertydstempels te verander of die lêerstelsel vir databerging te vermy.<sup>[[1]](#references)</sup>

Om hierdie anti-forensiese metodes teë te werk, is dit noodsaaklik om:

- **’n Deeglike tydlynontleding uit te voer** met nutsmiddels soos **Autopsy** om gebeurtenistydlyne te visualiseer, of **Sleuth Kit se** `mactime` vir gedetailleerde tydlyndata.
- **Onverwagte skripte te ondersoek** in die stelsel se $PATH, wat dop- of PHP-skripte kan insluit wat deur aanvallers gebruik word.
- **`/dev` vir atipiese lêers te ondersoek**, aangesien dit tradisioneel spesiale lêers bevat, maar ook malware-verwante lêers kan huisves.
- **Na versteekte lêers of gidse te soek** met name soos ".. " (twee punte en ’n spasie) of "..^G" (twee punte en kontrole-G), wat kwaadwillige inhoud kan verberg.
- **Setuid-root-lêers te identifiseer** met die opdrag: `find / -user root -perm -04000 -print` Dit vind lêers met verhoogde toestemmings, wat deur aanvallers misbruik kan word.
- **Skraptydstempels** in inodetabelle na te gaan om massa-uitwissing van lêers op te spoor, wat moontlik op die teenwoordigheid van rootkits of trojane dui.
- **Aangrensende inodes te inspekteer** vir nabygeleë kwaadwillige lêers nadat een geïdentifiseer is, aangesien hulle saam geplaas kon gewees het.
- **Algemene binêre gidse na te gaan** (_/bin_, _/sbin_) vir onlangs gewysigde lêers, aangesien malware dit dalk verander het.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Let daarop dat ’n **aanvaller** die **tyd** kan **verander** sodat **lêers** **wettig** voorkom, maar hy **kan nie** die **inode** verander nie. As jy vind dat ’n **lêer** aandui dat dit op **dieselfde tyd** as die ander lêers in dieselfde vouer geskep en gewysig is, maar die **inode** **onverwags groter** is, is die **tydstempels van daardie lêer gewysig**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Vinnige inode-gefokusde triage

As jy anti-forensiese metodes vermoed, voer hierdie inode-gefokusde kontroles vroeg uit:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Wanneer ’n verdagte inode op ’n EXT-lêerstelselbeeld/-toestel is, inspekteer die inodemetadata direk:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Nuttige velde:
- **Skakels**: as `0`, verwys geen gidstoegang tans na die inode nie.
- **dtime**: tydstempel vir verwydering wat gestel word wanneer die inode ontkoppel is.
- **ctime/mtime**: help om veranderinge aan metadata en inhoud met die voorvaltydlyn te korreleer.

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capabilities, uitgebreide eienskappe en gebruikersland-rootkits wat op preload berus

Moderne Linux-volharding vermy dikwels ooglopende `setuid`-binêre lêers en misbruik eerder **lêervermoëns**, **uitgebreide eienskappe** en die dinamiese laaier.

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

Gee spesiale aandag aan biblioteke waarna verwys word vanuit **skryfbare** paaie soos `/tmp`, `/dev/shm`, `/var/tmp` of vreemde liggings onder `/usr/local/lib`. Kyk ook vir binêre lêers met capabilities buite normale pakketbesit en korreleer dit met die resultate van pakketverifikasie (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Vergelyk lêers van verskillende lêerstelselweergawes

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Opsomming van lêerstelselweergawevergelyking

Om lêerstelselweergawes te vergelyk en veranderinge vas te stel, gebruik ons vereenvoudigde `git diff`-opdragte:<sup>[[2]](#references)</sup>

- **Om nuwe lêers te vind**, vergelyk twee gidse:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Vir gewysigde inhoud**, lys veranderinge terwyl spesifieke reëls geïgnoreer word:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Om verwyderde lêers op te spoor**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Filteropsies** (`--diff-filter`) help om die soektog te beperk tot spesifieke veranderinge, soos bygevoegde (`A`), verwyderde (`D`) of gewysigde (`M`) lêers.
  - `A`: Bygevoegde lêers
  - `C`: Gekopieerde lêers
  - `D`: Verwyderde lêers
  - `M`: Gewysigde lêers
  - `R`: Hernoemde lêers
  - `T`: Tipeveranderinge (bv. lêer na simboliese skakel)
  - `U`: Onsaamgevoegde lêers
  - `X`: Onbekende lêers
  - `B`: Beskadigde lêers

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Veldgids vir malware-forensiese ondersoeke van Linux-stelsels: Digitale forensiese veldgidse – Hoofstuk 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary – Patching vir volharding: Hoe DripDropper Linux-wanware deur die wolk beweeg](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [Groet Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [SQLite FTS5-uitbreiding](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon: ’n Nuwe hulpmiddel om eBPF-toepassings te verken en daarmee interaksie te hê](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs: BPFdoor in telekommunikasienetwerke](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [BPF-dokumentasie — Linux-kerneldokumentasie](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
