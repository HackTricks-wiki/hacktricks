# <span class="translation-source-anchor" id="linux-forensics"></span>Linux-forensika

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="aanvanklike-insameling-van-inligting"></span><span class="translation-source-anchor" id="initial-information-gathering"></span>Aanvanklike inligtingsinsameling

### <span class="translation-source-anchor" id="basic-information"></span>Basiese inligting

Eerstens word dit aanbeveel om ’n **USB-stokkie** met **bekende, betroubare binêre lêers en biblioteke daarop** te hê (jy kan eenvoudig Ubuntu kry en die vouers _/bin_, _/sbin_, _/lib,_ en _/lib64_ kopieer), dan die USB-stokkie monteer en die omgewingsveranderlikes wysig om daardie binêre lêers te gebruik:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Sodra jy die stelsel opgestel het om goeie, bekende uitvoerbare lêers te gebruik, kan jy begin om **basiese inligting te onttrek**:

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

#### <span class="translation-source-anchor" id="verdachte-inligting"></span><span class="translation-source-anchor" id="suspicious-information"></span>Verdagte inligting

Terwyl jy die basiese inligting insamel, moet jy op die uitkyk wees vir ongewone dinge soos:

- **Root-prosesse** loop gewoonlik met lae PID's, so as jy 'n root-proses met 'n hoë PID kry, kan dit verdag wees
- Gaan **geregistreerde aanmeldings** na van gebruikers sonder 'n shell in `/etc/passwd`
- Gaan na vir **wagwoord-hashes** in `/etc/shadow` vir gebruikers sonder 'n shell

### <span class="translation-source-anchor" id="memory-dump"></span>Geheuestorting

Om die geheue van die lopende stelsel te verkry, word dit aanbeveel om [**LiME**](https://github.com/504ensicsLabs/LiME) te gebruik.\
Om dit te **kompileer**, moet jy **dieselfde kern** gebruik as die een wat die slagoffermasjien gebruik.

> [!TIP]
> Onthou dat jy **nie LiME of enigiets anders op die slagoffermasjien kan installeer nie**, aangesien dit verskeie veranderinge daaraan sal aanbring

Dus, as jy ’n identiese weergawe van Ubuntu het, kan jy `apt-get install lime-forensics-dkms` gebruik.\
In ander gevalle moet jy [**LiME**](https://github.com/504ensicsLabs/LiME) van GitHub aflaai en dit met die korrekte kernel-headers kompileer. Om die **presiese kernel-headers te bekom** van die slagoffermasjien, kan jy eenvoudig die gids `/lib/modules/<kernel version>` na jou masjien **kopieer**, en dan LiME daarmee **kompileer**:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME ondersteun 3 **formate**:

- Rou (elke segment word aanmekaar geheg)
- Opgevul (dieselfde as rou, maar met nulle in die regterbisse)
- Lime (aanbevole formaat met metadata

LiME kan ook gebruik word om **die geheuestorting oor die netwerk te stuur** in plaas daarvan om dit op die stelsel te stoor, met iets soos: `path=tcp:4444`

### <span class="translation-source-anchor" id="skyfbeelding"></span><span class="translation-source-anchor" id="disk-imaging"></span>Skyfbeeldvaslegging

#### <span class="translation-source-anchor" id="shutting-down"></span>Afskakeling

Eerstens sal jy **die stelsel moet afskakel**. Dit is nie altyd ’n opsie nie, aangesien die stelsel soms ’n produksiebediener sal wees wat die maatskappy nie kan bekostig om af te skakel nie.\
Daar is **2 maniere** om die stelsel af te skakel: ’n **normale afskakeling** en ’n **“trek die prop uit”-afskakeling**. Die eerste een sal die **prosesse toelaat om soos gewoonlik te eindig** en die **lêerstelsel** toelaat om **gesinchroniseer te word**, maar dit sal ook moontlike **wanware** toelaat om **bewyse te vernietig**. Die “trek die prop uit”-benadering kan **’n mate van inligtingverlies** meebring (nie veel inligting sal verlore gaan nie, aangesien ons reeds ’n beeld van die geheue geneem het), en die **wanware sal geen geleentheid hê** om enigiets daaraan te doen nie. Daarom, as jy **vermoed** dat daar **wanware** kan wees, voer bloot die **`sync`**-**opdrag** op die stelsel uit en trek die prop uit.

#### <span class="translation-source-anchor" id="neem-n-beeld-van-die-skyf"></span><span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Neem van ’n beeld van die skyf

Dit is belangrik om daarop te let dat jy, **voordat jy jou rekenaar aan enigiets wat met die saak verband hou koppel**, seker moet maak dat dit **slegs vir lees gemonteer** sal word om te voorkom dat enige inligting gewysig word.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="vooraf-analise-van-skyfbeeld"></span><span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Voorontleding van ’n skyfbeeld

Die skep van ’n skyfbeeld sonder enige verdere data.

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

## <span class="translation-source-anchor" id="soek-na-bekende-malware"></span><span class="translation-source-anchor" id="search-for-known-malware"></span>Soek na bekende wanware

### <span class="translation-source-anchor" id="modified-system-files"></span>Gewysigde stelsellêers

Linux bied gereedskap om die integriteit van stelselkomponente te verifieer, wat noodsaaklik is om moontlik problematiese lêers raak te sien.<sup>[[1]](#references)</sup>

- **RedHat-gebaseerde stelsels**: Gebruik `rpm -Va` vir ’n omvattende kontrole.
- **Debian-gebaseerde stelsels**: Gebruik `dpkg --verify` vir aanvanklike verifikasie, gevolg deur `debsums | grep -v "OK$"` (nadat `debsums` met `apt-get install debsums` geïnstalleer is) om enige probleme te identifiseer.

### <span class="translation-source-anchor" id="malwarerootkit-verklikkers"></span><span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Wanware-/rootkit-opspoorders

Lees die volgende bladsy om meer te wete te kom oor gereedskap wat nuttig kan wees om wanware op te spoor:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="soek-geïnstalleerde-programme"></span><span class="translation-source-anchor" id="search-installed-programs"></span>Soek na geïnstalleerde programme

Om doeltreffend na geïnstalleerde programme op Debian- en RedHat-stelsels te soek, oorweeg dit om stelsellogboeke en databasisse saam met handmatige kontroles in algemene gidse te gebruik.<sup>[[1]](#references)</sup>

- Op Debian, ondersoek _**`/var/lib/dpkg/status`**_ en _**`/var/log/dpkg.log`**_ om besonderhede oor pakketinstallasies te verkry, en gebruik `grep` om vir spesifieke inligting te filtreer.
- RedHat-gebruikers kan die RPM-databasis met `rpm -qa --root=/mntpath/var/lib/rpm` navraag doen om geïnstalleerde pakkette te lys.

Om sagteware op te spoor wat handmatig of buite hierdie pakketbestuurders geïnstalleer is, ondersoek gidse soos _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ en _**`/sbin`**_. Kombineer gidslyste met stelselspesifieke opdragte om uitvoerbare lêers te identifiseer wat nie met bekende pakkette geassosieer word nie, en maak so jou soektog na alle geïnstalleerde programme meer omvattend.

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

## <span class="translation-source-anchor" id="herwinning-van-geskrapte-lopende-binaries"></span><span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Herwin geskrapte lopende binêre lêers

Stel jou ’n proses voor wat vanaf /tmp/exec uitgevoer en daarna geskrap is. Dit is moontlik om dit te onttrek

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-met-sqlite-en-fts5"></span><span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Triëring van stelseloproepnasporings met SQLite en FTS5

Wanneer ’n proses nog loop of weer in ’n laboratorium uitgevoer kan word, kan **`strace`** vinnig ’n spoor van sy gedrag verskaf sonder dat kernmodules of volledige EDR-telemetrie nodig is. Vir groot nasporings moet jy vermy om die rou log direk te lees of dit in ’n LLM te plak: stoor dit in ’n **SQLite**-databasis en bevraagteken slegs die kleinste deelversameling wat jy nodig het.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> Om `strace` aan ’n proses te koppel, verander die proses se tydsberekening en kan wedlooptoestande of ander sensitiewe foute beïnvloed. Verkies om dit waar moontlik op ’n kopie of laboratoriumstelsel te reproduseer.

### <span class="translation-source-anchor" id="capture"></span>Vaslegging

Vir ’n nuwe proses:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Vir 'n lewendige proses:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Nuttige opsies:

- `-ff`: volg afsplitsings/drade en hou afsonderlike uitvoer per proses
- `-ttt`: epoch-tydstempels vir maklike korrelasie op ’n tydlyn
- `-yy`: herlei lêerbeskrywers waar moontlik na die onderliggende paaie/sokke
- `-s 4096`: voorkom dat lang pad- en bufferargumente afgekap word

### <span class="translation-source-anchor" id="normalize"></span>Normaliseer

’n Praktiese skema gebruik een ry per stelseloproep en een ry per argument:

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

Dit voorkom dat uiteenlopende syscall-lyne in ’n enkele breë tabel platgeslaan word, en hou koppelings voorspelbaar tydens triage.

### <span class="translation-source-anchor" id="indekseer-teks-swaar-argumente-met-fts5"></span><span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Indekseer teksintensiewe argumente met FTS5

Eenvoudige padsoektogte met `LIKE "%...%"` raak baie stadig op groot spore. Skep eerder ’n FTS5-indeks vir argumentteks en soek daarin:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Voorbeeld: herstel lêeraktiwiteit onder `/tmp` sonder om elke ry te deursoek:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="hoësein-ondersoeke"></span><span class="translation-source-anchor" id="high-signal-investigations"></span>Ondersoeke met sterk aanwysings

- **PATH-kaping / vals sudo**: soek na skryfaksies en `chmod`-/`rename`-aktiwiteit onder `~/.local/bin/`, en bring dit dan in verband met latere `execve`-aanroepe met name wat op bevoorregte programme dui, soos `sudo`.
- **TOCTOU op tydelike lêers**: volg dieselfde `/tmp/...`-pad deur `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` en `execve` om gapings tussen kontrolering en gebruik te identifiseer.
- **Oorsaak van ’n programineenstorting**: bring `mmap` van ’n lêer in verband met skryfaksies na, of afkapping van, dieselfde inode/pad deur ’n ander proses, en ondersoek dan die sein- en afsluitvolgorde vir `SIGBUS`.
- **Herwinning van netwerkbestemmings**: filtreer `connect`, `sendto`, `sendmsg`, `recvfrom` en sokverwante argumente om die IP-adresse en poorte van die ander eindpunte te onttrek.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>LLM-gesteunde spooranalise

As jy ’n LLM wil laat help, gee dit toegang tot ’n **leesalleen** SQLite-verbinding en voorsien die volledige skema. Laat dit rou SQL-navrae uitvoer in plaas daarvan om die databasis agter beperkte hulpfunksies te plaas. Dit werk gewoonlik beter vir koppeling van tabelle, tydsgebaseerde korrelasie en FTS-opsoeke.

Praktiese reëls:

- Hou die databasis leesalleen, byvoorbeeld met `sqlite3 'file:trace.db?mode=ro'`.
- Gee die model voorbeelde van geldige `JOIN`- en `FTS5 MATCH`-navrae.
- Moet **nie** rou `strace`-logboeke van verskeie GB in die prompt plak nie.
- Vra gerigte vrae soos:
  - "Lys persistente lêers waarna hierdie program geskryf het."
  - "Het dit uitvoerbare lêers in gebruikergekontroleerde PATH-gidse geskep of vervang?"
  - "Verduidelik waarom hierdie spoor op SIGBUS eindig."

## <span class="translation-source-anchor" id="inspekteer-autostart-liggings"></span><span class="translation-source-anchor" id="inspect-autostart-locations"></span>Ondersoek outomatiese opstartliggings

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

#### <span class="translation-source-anchor" id="soektog-cronanacron-misbruik-via-0anacron-en-verdagte-stubs"></span><span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Soektog: Misbruik van Cron/Anacron via 0anacron en verdagte stomplêers
Aanvallers wysig dikwels die 0anacron-stomplêer wat in elke /etc/cron.*/-gids voorkom om periodieke uitvoering te verseker.<sup>[[4]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="soektog-ssh-hardening-rollback-en-backdoor-shells"></span><span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Soektog: Terugrol van SSH-verharding en agterdeur-shells
Veranderinge aan sshd_config en die shells van stelselrekeninge is algemeen ná uitbuiting om toegang te behou.<sup>[[4]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="soektog-cloud-c2-merkers-dropboxcloudflare-tunnel"></span><span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Soek na: Wolk-C2-merkers (Dropbox/Cloudflare Tunnel)
- Dropbox-API-bakens gebruik gewoonlik api.dropboxapi.com of content.dropboxapi.com via HTTPS met Authorization: Bearer-tokens.
  - Soek in proxy-/Zeek-/NetFlow-data na onverwagte uitgaande Dropbox-verkeer vanaf bedieners.
- Cloudflare Tunnel (`cloudflared`) bied rugsteun-C2 via uitgaande poort 443.<sup>[[4]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Dienste

Paaie waar malware as ’n diens geïnstalleer kan word:

- **/etc/inittab**: Roep inisialiseringskripte soos rc.sysinit aan, wat op hul beurt na opstartskripte verwys.
- **/etc/rc.d/** en **/etc/rc.boot/**: Bevat skripte om dienste te begin; laasgenoemde kom in ouer Linux-weergawes voor.
- **/etc/init.d/**: Word in sekere Linux-weergawes, soos Debian, gebruik om opstartskripte te stoor.
- Dienste kan ook via **/etc/inetd.conf** of **/etc/xinetd/** geaktiveer word, afhangend van die Linux-variant.
- **/etc/systemd/system**: ’n Gids vir stelsel- en diensbestuurderskripte.
- **/etc/systemd/system/multi-user.target.wants/**: Bevat skakels na dienste wat in ’n multigebruiker-loopvlak begin moet word.
- **/usr/local/etc/rc.d/**: Vir pasgemaakte of derdepartydienste.
- **\~/.config/autostart/**: Vir gebruikerspesifieke toepassings wat outomaties begin, wat ’n wegkruipplek vir malware gerig op gebruikers kan wees.
- **/lib/systemd/system/**: Stelselwye verstek-eenheidlêers wat deur geïnstalleerde pakkette verskaf word.

#### <span class="translation-source-anchor" id="ondersoek-systemd-timers-en-transient-units"></span><span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Soektog: systemd-tydhouers en tydelike eenhede

Volgehoue toegang via systemd is nie tot `.service`-lêers beperk nie. Ondersoek `.timer`-eenhede, gebruikervlak-eenhede en **tydelike eenhede** wat tydens looptyd geskep word.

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

Tydelike eenhede word maklik misgekyk omdat `/run/systemd/transient/` **nie-persistent** is. As jy ’n beeld van ’n aktiewe stelsel insamel, kry dit voor die stelsel afgeskakel word.

### <span class="translation-source-anchor" id="kernel-modules"></span>Kernmodules

Linux-kernmodules, wat dikwels deur wanware as rootkit-komponente gebruik word, word tydens stelselselflaai gelaai. Die gidse en lêers wat vir hierdie modules van kritieke belang is, sluit die volgende in:

- **/lib/modules/$(uname -r)**: Bevat modules vir die lopende kernweergawe.
- **/etc/modprobe.d**: Bevat konfigurasielêers om die laai van modules te beheer.
- **/etc/modprobe** en **/etc/modprobe.conf**: Lêers vir globale module-instellings.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Ander outomatiese beginliggings

Linux gebruik verskeie lêers om programme outomaties uit te voer wanneer ’n gebruiker aanmeld; hierdie lêers kan moontlik wanware huisves:

- **/etc/profile.d/**\*, **/etc/profile** en **/etc/bash.bashrc**: Word uitgevoer wanneer enige gebruiker aanmeld.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** en **\~/.config/autostart**: Gebruikerspesifieke lêers wat loop wanneer die betrokke gebruiker aanmeld.
- **/etc/rc.local**: Loop nadat alle stelseldienste begin het en dui die einde van die oorgang na ’n multigebruikeromgewing aan.

## <span class="translation-source-anchor" id="examine-logs"></span>Ondersoek loglêers

Linux-stelsels hou gebruikersaktiwiteite en stelselgebeure deur middel van verskeie loglêers dop. Hierdie loglêers is noodsaaklik om ongemagtigde toegang, wanware-infeksies en ander sekuriteitsinsidente te identifiseer.<sup>[[2]](#references)</sup> Belangrike loglêers sluit die volgende in:

- **/var/log/syslog** (Debian) of **/var/log/messages** (RedHat): Teken stelselwye boodskappe en aktiwiteite aan.
- **/var/log/auth.log** (Debian) of **/var/log/secure** (RedHat): Teken verifikasiepogings en geslaagde en mislukte aanmeldings aan.
  - Gebruik `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` om relevante verifikasiegebeure te filtreer.
- **/var/log/boot.log**: Bevat boodskappe oor stelselselflaai.
- **/var/log/maillog** of **/var/log/mail.log**: Teken e-posbedieneraktiwiteite aan en is nuttig om e-posverwante dienste na te spoor.
- **/var/log/kern.log**: Stoor kernboodskappe, insluitend foute en waarskuwings.
- **/var/log/dmesg**: Bevat toesteldrywerboodskappe.
- **/var/log/faillog**: Teken mislukte aanmeldpogings aan en help met ondersoeke na sekuriteitsbreuke.
- **/var/log/cron**: Teken die uitvoering van cron-take aan.
- **/var/log/daemon.log**: Hou agtergronddiensaktiwiteite dop.
- **/var/log/btmp**: Dokumenteer mislukte aanmeldpogings.
- **/var/log/httpd/**: Bevat Apache HTTPD-fout- en toegangsloglêers.
- **/var/log/mysqld.log** of **/var/log/mysql.log**: Teken MySQL-databasisaktiwiteite aan.
- **/var/log/xferlog**: Teken FTP-lêeroordragte aan.
- **/var/log/**: Gaan altyd hier na vir onverwagte loglêers.

> [!TIP]
> Linux-stelselloglêers en ouditsubstelsels kan tydens ’n indringings- of wanware-insident gedeaktiveer of uitgevee word. Omdat loglêers op Linux-stelsels oor die algemeen van die nuttigste inligting oor kwaadwillige aktiwiteite bevat, vee indringers dit gereeld uit. Wanneer beskikbare loglêers ondersoek word, is dit dus belangrik om na gapings of inskrywings wat nie in volgorde is nie, te soek, aangesien dit op uitwissing of peutery kan dui.

### <span class="translation-source-anchor" id="journald-triage-journalctl"></span>Journald-voorlopige ondersoek (`journalctl`)

Op moderne Linux-gashere is die **systemd-joernaal** gewoonlik die waardevolste bron vir **diensuitvoering**, **verifikasiegebeure**, **pakketbewerkings** en **kern- en gebruikersruimteboodskappe**. Probeer tydens ’n ondersoek op ’n aktiewe stelsel om sowel die **persistente** joernaal (`/var/log/journal/`) as die **looptyd**-joernaal (`/run/log/journal/`) te bewaar, aangesien kortstondige aanvalleraktiwiteit moontlik net in laasgenoemde voorkom.<sup>[[5]](#references)</sup>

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

Nuttige joernaalvelde vir triage sluit `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` en `MESSAGE` in. As journald sonder volgehoue berging opgestel is, verwag slegs onlangse data onder `/run/log/journal/`.

### <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Ouditraamwerk-triage (`auditd`)

As `auditd` geaktiveer is, gebruik dit by voorkeur wanneer jy **proses-toeskrywing** vir lêerveranderings, opdraguitvoering, aanmeldaktiwiteit of pakketinstallasie nodig het.<sup>[[6]](#references)</sup>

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

Wanneer reëls met sleutels ontplooi is, gebruik die sleutels as vertrekpunt in plaas daarvan om rou loglêers met grep te deursoek:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

**Linux hou ’n opdraggeskiedenis vir elke gebruiker by**, wat gestoor word in:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_history

Verder verskaf die `last -Faiwx`-opdrag ’n lys van gebruikersaanmeldings. Gaan dit na vir onbekende of onverwagte aanmeldings.

Gaan lêers na wat bykomende voorregte kan verleen:

- Gaan `/etc/sudoers` na vir onverwagte gebruikersvoorregte wat moontlik verleen is.
- Gaan `/etc/sudoers.d/` na vir onverwagte gebruikersvoorregte wat moontlik verleen is.
- Ondersoek `/etc/groups` om enige ongewone groeplidmaatskappe of toestemmings te identifiseer.
- Ondersoek `/etc/passwd` om enige ongewone groeplidmaatskappe of toestemmings te identifiseer.

Sommige toepassings genereer ook hul eie logboeke:

- **SSH**: Ondersoek _\~/.ssh/authorized_keys_ en _\~/.ssh/known_hosts_ vir ongemagtigde afgeleë verbindings.
- **Gnome Desktop**: Kyk in _\~/.recently-used.xbel_ vir lêers wat onlangs deur Gnome-toepassings oopgemaak is.
- **Firefox/Chrome**: Gaan blaaiergeskiedenis en aflaaie in _\~/.mozilla/firefox_ of _\~/.config/google-chrome_ na vir verdagte aktiwiteite.
- **VIM**: Gaan _\~/.viminfo_ na vir gebruiksbesonderhede, soos lêerpaaie wat gebruik is en soekgeskiedenis.
- **Open Office**: Gaan onlangse toegang tot dokumente na wat op gekompromitteerde lêers kan dui.
- **FTP/SFTP**: Gaan logboeke in _\~/.ftp_history_ of _\~/.sftp_history_ na vir lêeroordragte wat moontlik ongemagtig was.
- **MySQL**: Ondersoek _\~/.mysql_history_ vir MySQL-navrae wat uitgevoer is en moontlik ongemagtigde databasisaktiwiteite openbaar.
- **Less**: Ontleed _\~/.lesshst_ vir gebruiksgeskiedenis, insluitend lêers wat bekyk is en opdragte wat uitgevoer is.
- **Git**: Ondersoek _\~/.gitconfig_ en die projek se _.git/logs_ vir veranderinge aan bewaarplekke.

### <span class="translation-source-anchor" id="usb-logs"></span>USB-logboeke

[**usbrip**](https://github.com/snovvcrash/usbrip) is ’n klein sagtewareprogram wat volledig in Python 3 geskryf is en Linux-loglêers (`/var/log/syslog*` of `/var/log/messages*`, afhangend van die verspreiding) ontleed om tabelle van USB-gebeurtenisgeskiedenis saam te stel.

Dit is nuttig om **te weet watter USB-toestelle almal gebruik is**, en dit sal nog nuttiger wees as jy ’n lys van gemagtigde USB-toestelle het om “oortredingsgebeurtenisse” te vind (die gebruik van USB-toestelle wat nie op daardie lys is nie).

### <span class="translation-source-anchor" id="installation"></span>Installasie

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Voorbeelde

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Meer voorbeelde en inligting in die GitHub-bewaarplek: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="hersien-gebruikersrekeninge-en-aanmeldingsaktiwiteite"></span><span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Hersien gebruikersrekeninge en aanmeldaktiwiteite

Ondersoek _**/etc/passwd**_, _**/etc/shadow**_ en **sekuriteitslogboeke** vir ongewone name of rekeninge wat kort voor of ná bekende ongemagtigde gebeurtenisse geskep of gebruik is. Kontroleer ook vir moontlike brute-force-aanvalle op sudo.\
Kontroleer verder lêers soos _**/etc/sudoers**_ en _**/etc/groups**_ vir onverwagte voorregte wat aan gebruikers toegeken is.\
Soek laastens na rekeninge met **geen wagwoorde nie** of **maklik raaibare** wagwoorde.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ondersoek-lêerstelsel"></span><span class="translation-source-anchor" id="examine-file-system"></span>Ondersoek die lêerstelsel

### <span class="translation-source-anchor" id="ontleding-van-lêerstelselstrukture-in-malware-ondersoeke"></span><span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Ontleding van lêerstelselstrukture tydens wanware-ondersoeke

Wanneer wanwarevoorvalle ondersoek word, is die struktuur van die lêerstelsel ’n belangrike bron van inligting: dit kan sowel die volgorde van gebeure as die inhoud van die wanware openbaar. Wanwareskrywers ontwikkel egter tegnieke om hierdie ontleding te bemoeilik, soos om lêertydstempels te wysig of die lêerstelsel nie vir databerging te gebruik nie.<sup>[[1]](#references)</sup>

Om hierdie antiforensiese metodes teen te werk, is dit noodsaaklik om:

- **’n Deeglike tydlynontleding uit te voer** met hulpmiddels soos **Autopsy** om gebeurtenistydlyne te visualiseer, of **Sleuth Kit se** `mactime` vir gedetailleerde tydlyndata.
- **Onverwagte skripte te ondersoek** in die stelsel se $PATH, wat shell- of PHP-skripte kan insluit wat deur aanvallers gebruik word.
- **`/dev` vir atipiese lêers te ondersoek**, aangesien dit tradisioneel spesiale lêers bevat, maar ook wanwareverwante lêers kan huisves.
- **Na versteekte lêers of gidse te soek** met name soos ".. " (punt punt spasie) of "..^G" (punt punt beheer-G), wat kwaadwillige inhoud kan verberg.
- **Setuid-root-lêers te identifiseer** met die opdrag: `find / -user root -perm -04000 -print` Dit vind lêers met verhoogde regte wat deur aanvallers misbruik kan word.
- **Skraptydstempels na te gaan** in inode-tabelle om grootskaalse lêerskrapings op te spoor, wat moontlik op die teenwoordigheid van rootkits of trojane dui.
- **Opeenvolgende inodes te ondersoek** vir nabygeleë kwaadwillige lêers nadat een geïdentifiseer is, aangesien hulle moontlik saam geplaas is.
- **Algemene gidse vir uitvoerbare lêers na te gaan** (_/bin_, _/sbin_) vir lêers wat onlangs gewysig is, aangesien wanware hulle kon verander het.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Let daarop dat ’n **aanvaller** die **tyd** kan **verander** om **lêers** **eg** te laat **lyk**, maar hy kan nie die **inode** verander nie. As jy vind dat ’n **lêer** aandui dat dit op **dieselfde tyd** as die res van die lêers in dieselfde vouer geskep en gewysig is, maar die **inode** is **onverwags groter**, dan is die **tydstempels van daardie lêer gewysig**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Vinnige inode-gefokusde triage

As jy anti-forensika vermoed, voer hierdie inode-gefokusde kontroles vroegtydig uit:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Wanneer ’n verdagte inode op ’n EXT-lêerstelselbeeld of -toestel voorkom, ondersoek die inode-metagegewens direk:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Nuttige velde:
- **Skakels**: as dit `0` is, verwys geen gidsinskrywing tans na die inode nie.
- **dtime**: tydstempel van skrapping wat gestel word wanneer die inode ontkoppel is.
- **ctime/mtime**: help om veranderinge aan metadata en inhoud met die voorvaltydlyn te korreleer.

### <span class="translation-source-anchor" id="capabilities-xattrs-en-preload-gebaseerde-userland-rootkits"></span><span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Vermoëns, xattrs en gebruikersruimte-rootkits wat op vooraflaai berus

Moderne Linux-persistensie vermy dikwels opvallende `setuid`-uitvoerbare lêers en misbruik eerder **lêervermoëns**, **uitgebreide attribute** en die dinamiese laaier.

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

Let veral op biblioteke waarna verwys word vanaf **skryfbare** paaie soos `/tmp`, `/dev/shm`, `/var/tmp`, of ongewone liggings onder `/usr/local/lib`. Kyk ook vir uitvoerbare lêers met capabilities wat nie aan gewone pakkette behoort nie, en korreleer dit met die resultate van pakketverifikasie (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Vergelyk lêers van verskillende lêerstelselweergawes

### <span class="translation-source-anchor" id="opsomming-van-lêerstelselweergawevergelyking"></span><span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Opsomming van die vergelyking van lêerstelselweergawes

Om lêerstelselweergawes te vergelyk en veranderinge presies te bepaal, gebruik ons vereenvoudigde `git diff`-opdragte:<sup>[[3]](#references)</sup>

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

- **Filteropsies** (`--diff-filter`) help om die resultate tot spesifieke veranderinge te beperk, soos lêers wat bygevoeg (`A`), geskrap (`D`) of gewysig (`M`) is.
  - `A`: Bygevoegde lêers
  - `C`: Gekopieerde lêers
  - `D`: Geskrapte lêers
  - `M`: Gewysigde lêers
  - `R`: Herbenoemde lêers
  - `T`: Tipeveranderinge (bv. van lêer na simboliese skakel)
  - `U`: Lêers met onopgeloste samevoegings
  - `X`: Onbekende lêers
  - `B`: Gebreekte lêers

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Veldgids vir forensiese ondersoek van malware op Linux-stelsels: Veldgidse vir digitale forensiese ondersoek – Hoofstuk 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [Linux-loglêers verduidelik](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [git diff-dokumentasie – --diff-filter-opsie](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary – Regstelling vir volgehoue toegang: Hoe DripDropper-Linux-malware deur die wolk beweeg](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Forensiese ontleding van Linux-joernale](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 - Oudit van die stelsel](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [Sê hallo vir Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [SQLite FTS5-uitbreiding](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
