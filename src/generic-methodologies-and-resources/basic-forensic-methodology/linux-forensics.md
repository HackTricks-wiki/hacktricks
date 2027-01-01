# <span class="translation-source-anchor" id="linux-forensics"></span>Forenzika Linuxa

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Izaberite prema dokazima ili zadatku

| Dokaz ili zadatak | Počnite ovde |
| --- | --- |
| Linux host koji radi | [Prikupljanje početnih informacija](#initial-information-gathering) |
| Neočekivani BPF programi ili mape | [eBPF telemetrija i potraga za rootkitovima](#ebpf-telemetry-and-rootkit-hunting) |
| Sistemske ili autentifikacione datoteke dnevnika | [Analiza Linux dnevnika](linux-log-analysis.md#system-and-authentication-log-files) |
| Systemd dnevnici, aktivni ili kopirani | [Čuvanje dnevnika i pregled van mreže](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| Revizorski zapisi | [atribucija u auditd-u i pretrage po ključu](linux-log-analysis.md#audit-framework-triage-auditd) |
| Trag sistemskih poziva procesa | [strace, SQLite i trijaža pomoću FTS5](#syscall-trace-triage-with-sqlite-and-fts5) |
| Slika diska | [Prethodna analiza slike diska](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Prikupljanje početnih informacija

### <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

Pre svega, preporučuje se da imate neki **USB** sa **proverenim binarnim datotekama i bibliotekama** (možete jednostavno preuzeti Ubuntu i kopirati fascikle _/bin_, _/sbin_, _/lib,_ i _/lib64_), a zatim priključiti USB, i izmeniti promenljive okruženja kako bi koristile te binarne datoteke:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Kada podesite sistem da koristi proverene binarne datoteke, možete početi sa **izvlačenjem osnovnih informacija**:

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

#### <span class="translation-source-anchor" id="suspicious-information"></span>Sumnjive informacije

Dok prikupljate osnovne informacije, obratite pažnju na neobične stvari, kao što su:

- **Root procesi** obično imaju nizak PID, pa ako pronađete root proces s visokim PID-om, možete posumnjati
- Proverite **registrovane prijave** korisnika bez ljuske u datoteci `/etc/passwd`
- Proverite **heševe lozinki** u datoteci `/etc/shadow` za korisnike bez ljuske

### <span class="translation-source-anchor" id="memory-dump"></span>Dump memorije

Da biste preuzeli sadržaj memorije sistema koji je u radu, preporučuje se da koristite [**LiME**](https://github.com/504ensicsLabs/LiME).\
Da biste ga **preveli** , morate koristiti **isto jezgro** koje koristi i žrtvina mašina.

> [!TIP]
> Imajte na umu da **ne možete da instalirate LiME niti bilo šta drugo** na žrtvinu mašinu, jer bi to dovelo do više izmena na njoj

Dakle, ako imate identičnu verziju Ubuntua, možete koristiti `apt-get install lime-forensics-dkms`\
U drugim slučajevima, morate da preuzmete [**LiME**](https://github.com/504ensicsLabs/LiME) sa GitHub-a i prevedete ga pomoću odgovarajućih zaglavlja jezgra. Da biste **preuzeli tačna zaglavlja jezgra** žrtvine mašine, možete jednostavno **kopirati direktorijum** `/lib/modules/<kernel version>` na svoju mašinu, a zatim **prevesti** LiME pomoću njih:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME podržava 3 **formata**:

- Raw (svi segmenti spojeni u celinu)
- Padded (isto kao raw, ali sa nulama u odgovarajućim bitovima)
- Lime (preporučeni format sa metapodacima

LiME može da se koristi i za **slanje dumpa putem mreže** , umesto njegovog čuvanja na sistemu, pomoću nečega poput: `path=tcp:4444`

Za analizu stečene slike sistemske memorije, nastavite sa [OS simbolima i profilima za Volatility](memory-dump-analysis/volatility-cheatsheet.md#os-profiles).

### <span class="translation-source-anchor" id="disk-imaging"></span>Pravljenje slike diska

#### <span class="translation-source-anchor" id="shutting-down"></span>Isključivanje

Pre svega, moraćete da **isključite sistem**. To nije uvek moguće, jer sistem ponekad može biti produkcioni server koji kompanija ne može sebi da priušti da isključi.\
Postoje **2 načina** za isključivanje sistema: **uobičajeno isključivanje** i isključivanje **„čupanjem kabla“**. Prvi način omogućava da se **procesi normalno završe** i da se **fajl-sistem** **sinhronizuje**, ali takođe pruža mogućnost **malveru** da **uništi dokaze**. Pristup „čupanjem kabla“ može dovesti do **gubitka određenih informacija** (neće se izgubiti mnogo informacija jer smo već napravili sliku memorije), a **malver neće imati priliku** da bilo šta preduzme. Dakle, ako **sumnjate** da možda postoji **malver**, samo izvršite **`sync`** **komandu** na sistemu i izvucite kabl.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Pravljenje slike diska

Važno je napomenuti da **pre nego što povežete računar sa bilo čim povezanim sa slučajem**, morate biti sigurni da će biti **montiran samo za čitanje** kako biste izbegli menjanje bilo kakvih podataka.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Preliminarna analiza slike diska

Pravljenje slike diska bez dodatnih podataka.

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

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Potražite poznati zlonamerni softver

### <span class="translation-source-anchor" id="modified-system-files"></span>Izmenjene sistemske datoteke

Linux nudi alate za proveru integriteta sistemskih komponenti, što je ključno za otkrivanje potencijalno problematičnih datoteka.<sup>[[1]](#references)</sup>

- **Sistemi zasnovani na RedHat-u**: Koristite `rpm -Va` za sveobuhvatnu proveru.
- **Sistemi zasnovani na Debian-u**: Pokrenite `dpkg --verify` radi početne provere, a zatim `debsums | grep -v "OK$"` (nakon instaliranja paketa `debsums` pomoću komande `apt-get install debsums`) da biste utvrdili postoje li problemi.

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>eBPF telemetrija i potraga za rootkit-ovima

Istraživanja rootkit-ova pokazala su postojanje implantata zasnovanih na eBPF-u, kao što je TripleCross, i pozadinskih vrata zasnovanih na BPF-u, kao što su varijante BPFDoor-a. Neočekivane BPF programe, veze ili mape tretirajte kao tragove za istragu, a ne kao dokaz kompromitovanja.<sup>[[8]](#references)[[9]](#references)</sup> Napravite osnovni pregled ovlašćenih sistema pomoću alata `bpftool` ili `eBPFmon`: Alat `bpftool` može da izlista programe i mape, izlista instrukcije programa i proveri podržane funkcije, dok eBPFmon prikazuje te informacije u tekstualnom korisničkom interfejsu.<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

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

Uporedite izlaz alata `bpftool` sa očekivanim vezama za NIC/cgroup; iznenadna pojava programa `xdp` ili `kprobe` u vlasništvu neodobrenog PID-a predstavlja trag za istragu, a ne konačan dokaz ubrizganog korisnog sadržaja.<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Alati za otkrivanje zlonamernog softvera i rootkit-ova

Pročitajte sledeću stranicu da biste saznali više o alatima koji mogu biti korisni za pronalaženje zlonamernog softvera:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Pretraživanje instaliranih programa

Za efikasno pretraživanje instaliranih programa na sistemima Debian i RedHat, razmotrite korišćenje sistemskih dnevnika i baza podataka, uz ručnu proveru u uobičajenim direktorijumima.<sup>[[1]](#references)</sup>

- Za Debian pregledajte _**`/var/lib/dpkg/status`**_ i _**`/var/log/dpkg.log`**_ da biste preuzeli detalje o instalacijama paketa, koristeći `grep` za filtriranje određenih informacija.
- Korisnici sistema RedHat mogu da upite RPM bazu podataka pomoću komande `rpm -qa --root=/mntpath/var/lib/rpm` kako bi izlistali instalirane pakete.

Da biste otkrili softver instaliran ručno ili izvan ovih menadžera paketa, pregledajte direktorijume kao što su _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ i _**`/sbin`**_. Kombinujte izlistavanja direktorijuma sa komandama specifičnim za sistem da biste prepoznali izvršne datoteke koje nisu povezane sa poznatim paketima i tako poboljšali pretragu svih instaliranih programa.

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

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Oporavak obrisanih binarnih datoteka koje su u upotrebi

Zamislite proces koji je pokrenut iz direktorijuma /tmp/exec, a zatim obrisan. Moguće ga je izdvojiti

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Trijaža traga sistemskih poziva pomoću SQLite-a i FTS5

Kada proces još uvek radi ili može ponovo da se pokrene u laboratorijskom okruženju, **`strace`** može brzo da zabeleži njegovo ponašanje, bez potrebe za modulima jezgra ili potpunom telemetrijom EDR-a. Kod velikih tragova, nemojte direktno čitati sirovi dnevnik niti ga lepiti u LLM: smestite ga u bazu podataka **SQLite** i upitima izdvojite samo najmanji potreban podskup.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> Povezivanje alata `strace` s procesom menja njegovo vremensko ponašanje i može uticati na trke ili druge teško reproduktivne greške. Kad god je moguće, ponovite postupak na kopiji ili u laboratorijskom sistemu.

### <span class="translation-source-anchor" id="capture"></span>Hvatanje

Za novi proces:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Za aktivni proces:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Korisne opcije:

- `-ff`: prati račvanja/niti i čuva izlaz za svaki proces zasebno
- `-ttt`: vremenske oznake epohe za jednostavno povezivanje događaja na vremenskoj liniji
- `-yy`: razrešava deskriptore datoteka u putanje do pozadinskih datoteka/utičnica kad god je moguće
- `-s 4096`: sprečava skraćivanje dugih putanja i argumenata bafera

### <span class="translation-source-anchor" id="normalize"></span>Normalizacija

Praktična šema ima jedan red po sistemskom pozivu i jedan red po argumentu:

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

Time se izbegava pokušaj svođenja heterogenih redova sistemskih poziva na jednu široku tabelu, a spajanja tokom trijaže ostaju predvidiva.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Indeksirajte tekstualne argumente pomoću FTS5

Naivno traženje putanja pomoću `LIKE "%...%"` postaje veoma sporo na velikim tragovima. Napravite FTS5 indeks za tekst argumenata i pretražujte njega umesto toga:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Primer: pronađite aktivnost nad datotekama u direktorijumu `/tmp`, a da ne skenirate svaki red:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>Istrage sa mnogo korisnih signala

- **Otmica putanje / lažni sudo**: potražite upise i aktivnosti `chmod`/`rename` u direktorijumu `~/.local/bin/`, a zatim ih povežite s kasnijim pozivima `execve` za imena koja deluju privilegovano, kao što je `sudo`.
- **TOCTOU nad privremenim datotekama**: pratite istu putanju `/tmp/...` kroz pozive `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` i `execve` da biste otkrili vremenske praznine između provere i upotrebe.
- **Osnovni uzrok pada**: povežite poziv `mmap` nad datotekom s upisima ili skraćivanjem iste inode datoteke/putanje od strane drugog procesa, a zatim pregledajte redosled signala i izlaska procesa u potrazi za `SIGBUS`.
- **Oporavak odredišta mrežne komunikacije**: filtrirajte `connect`, `sendto`, `sendmsg`, `recvfrom` i argumente povezane sa soketima da biste izdvojili IP adrese i portove drugih strana.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Analiza tragova uz pomoć LLM-a

Ako želite da vam LLM pomogne, omogućite mu pristup SQLite bazi samo za čitanje kroz **read-only** vezu i dajte mu celu šemu. Neka izvršava sirove SQL upite umesto da bazu obavijate uskim pomoćnim funkcijama. To obično bolje funkcioniše za spajanja, vremensku korelaciju i FTS pretrage.

Praktična pravila:

- Ostavite bazu samo za čitanje, na primer pomoću `sqlite3 'file:trace.db?mode=ro'`.
- Dajte modelu primere ispravnih upita `JOIN` i `FTS5 MATCH`.
- **Nemojte** lepiti sirove `strace` dnevnike veličine više gigabajta u prompt.
- Postavljajte konkretna pitanja, kao što su:
  - „Navedite trajne datoteke koje je ovaj program upisao.“
  - „Da li je kreirao ili zamenio izvršne datoteke u direktorijumima PATH koje kontrolišu korisnici?“
  - „Objasnite zašto se ovaj trag završava greškom SIGBUS.“

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Pregledajte lokacije za automatsko pokretanje

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Planirani zadaci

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

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Istraga: zloupotreba Cron/Anacron-a preko 0anacron-a i sumnjivih pomoćnih skripti
Napadači često uređuju pomoćnu skriptu 0anacron koja se nalazi u svakom direktorijumu /etc/cron.*/ kako bi obezbedili periodično izvršavanje.<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Istraga: vraćanje SSH podešavanja na manje bezbedna i skrivene ljuske
Izmene datoteke sshd_config i ljuski sistemskih naloga česta su posteksploataciona taktika za očuvanje pristupa.<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Istraga: indikatori Cloud C2 komunikacije (Dropbox/Cloudflare Tunnel)
- Dropbox API signali obično koriste api.dropboxapi.com ili content.dropboxapi.com preko HTTPS-a, uz tokene Authorization: Bearer.
  - U proxy, Zeek ili NetFlow podacima potražite neočekivani odlazni saobraćaj ka Dropbox-u sa servera.
- Cloudflare Tunnel (`cloudflared`) obezbeđuje rezervni C2 kanal preko odlaznog saobraćaja na portu 443.<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Servisi

Putanje na koje zlonamerni softver može biti instaliran kao servis:

- **/etc/inittab**: Poziva skripte za inicijalizaciju kao što je rc.sysinit, koje zatim upućuju na dodatne skripte za pokretanje.
- **/etc/rc.d/** и **/etc/rc.boot/**: садрже скрипте за покретање сервиса; овај други директоријум налази се у старијим верзијама Линукса.
- **/etc/init.d/**: користи се у неким верзијама Линукса, попут Дебијана, за чување скрипти за покретање.
- Сервиси се такође могу активирати преко **/etc/inetd.conf** или **/etc/xinetd/**, у зависности од варијанте Линукса.
- **/etc/systemd/system**: директоријум за скрипте управљача системом и сервисима.
- **/etc/systemd/system/multi-user.target.wants/**: садржи везе до сервиса које треба покренути у вишекорисничком режиму рада.
- **/usr/local/etc/rc.d/**: за прилагођене сервисе или сервисе трећих страна.
- **\~/.config/autostart/**: за апликације које се аутоматски покрећу за одређеног корисника; може послужити као скровиште за злонамерни софтвер усмерен на корисника.
- **/lib/systemd/system/**: подразумеване системске датотеке јединица које испоручују инсталирани пакети.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Потражите: systemd тајмере и пролазне јединице

systemd постојаност не ограничава се на датотеке `.service`. Истражите јединице `.timer`, јединице на нивоу корисника и **пролазне јединице** које се креирају током извршавања.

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

Пролазне јединице се лако превиде јер `/run/systemd/transient/` није **постојан**. Ако прикупљате слику система уживо, преузмите је пре гашења.

### <span class="translation-source-anchor" id="kernel-modules"></span>Модули језгра

Модули Линукс језгра, које злонамерни софтвер често користи као компоненте руткита, учитавају се при покретању система. Директоријуми и датотеке кључни за ове модуле обухватају:

- **/lib/modules/$(uname -r)**: садржи модуле за верзију језгра која је у покрету.
- **/etc/modprobe.d**: садржи конфигурационе датотеке за управљање учитавањем модула.
- **/etc/modprobe** и **/etc/modprobe.conf**: датотеке са глобалним подешавањима модула.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Друге локације за аутоматско покретање

Линукс користи разне датотеке за аутоматско покретање програма при пријављивању корисника, у којима се потенцијално може крити злонамерни софтвер:

- **/etc/profile.d/**\*, **/etc/profile** и **/etc/bash.bashrc**: извршавају се при пријављивању било ког корисника.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** и **\~/.config/autostart**: датотеке за појединачне кориснике које се покрећу када се они пријаве.
- **/etc/rc.local**: покреће се након покретања свих системских сервиса и означава крај преласка у вишекорисничко окружење.

## <span class="translation-source-anchor" id="examine-logs"></span>Прегледајте евиденције

За системске евиденције и евиденције аутентификације, journald, auditd, историју команди и апликација и историју USB догађаја, погледајте [анализу Линукс евиденција](linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Прегледајте корисничке налоге и активности пријављивања

Pregledajte _**/etc/passwd**_, _**/etc/shadow**_ i **bezbednosne dnevnike** da biste pronašli neuobičajena imena ili naloge koji su kreirani i/ili korišćeni u bliskoj vremenskoj vezi s poznatim neovlašćenim događajima. Takođe proverite da li je bilo mogućih napada grubom silom na sudo.\
Pored toga, proverite datoteke kao što su _**/etc/sudoers**_ i _**/etc/groups**_ da biste pronašli neočekivano dodeljene privilegije korisnicima.\
Na kraju, potražite naloge **bez lozinke** ili sa **lozinkama koje je lako pogoditi** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Pregledajte sistem datoteka

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Analiza struktura sistema datoteka u istrazi zlonamernog softvera

Prilikom istrage incidenata sa zlonamernim softverom, struktura sistema datoteka predstavlja ključan izvor informacija koji otkriva i redosled događaja i sadržaj zlonamernog softvera. Međutim, autori zlonamernog softvera razvijaju tehnike za ometanje ove analize, kao što su menjanje vremenskih oznaka datoteka ili izbegavanje sistema datoteka za skladištenje podataka.<sup>[[1]](#references)</sup>

Da biste se suprotstavili ovim anti-forenzičkim metodama, neophodno je da:

- **Sprovedete detaljnu analizu vremenske linije** pomoću alata kao što je **Autopsy** za vizuelizaciju vremenskih linija događaja ili **Sleuth Kit** -ovog alata `mactime` za detaljne podatke o vremenskoj liniji.
- **Istražite neočekivane skripte** u sistemskoj promenljivoj $PATH, koje mogu da obuhvataju shell ili PHP skripte koje koriste napadači.
- **Pregledajte `/dev` i potražite netipične datoteke**, jer se tu tradicionalno nalaze posebne datoteke, ali mogu biti smeštene i datoteke povezane sa zlonamernim softverom.
- **Potražite skrivene datoteke ili direktorijume** sa imenima kao što su ".. " (dve tačke i razmak) ili "..^G" (dve tačke i kontrolni znak G), koji mogu da prikrivaju zlonameran sadržaj.
- **Pronađite datoteke setuid root** pomoću komande: `find / -user root -perm -04000 -print` Ova komanda pronalazi datoteke sa povišenim dozvolama koje napadači mogu zloupotrebiti.
- **Pregledajte vremenske oznake brisanja** u tabelama inode-a da biste otkrili masovno brisanje datoteka, što može ukazivati na prisustvo rootkit-ova ili trojanaca.
- **Pregledajte uzastopne inode-ove** u potrazi za obližnjim zlonamernim datotekama nakon što identifikujete jednu, jer su možda postavljene zajedno.
- **Proverite uobičajene direktorijume sa binarnim datotekama** (_/bin_, _/sbin_) i potražite nedavno izmenjene datoteke, jer ih je možda izmenio zlonamerni softver.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Imajte na umu da **napadač** može da **izmeni** **vreme** kako bi **datoteke izgledale** **legitimno**, ali on **ne može** da izmeni **inode**. Ako utvrdite da **datoteka** pokazuje da je kreirana i izmenjena u **isto vreme** kao i ostale datoteke u istom direktorijumu, ali je **inode** **neočekivano veći**, onda su **vremenske oznake te datoteke izmenjene**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Brza trijaža fokusirana na inode-ove

Ako sumnjate na anti-forenziku, rano sprovedite ove provere fokusirane na inode-ove:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Ako se sumnjivi inode nalazi na slici ili uređaju sa EXT sistemom datoteka, direktno pregledajte metapodatke inode-a:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Korisna polja:
- **Veze**: ako je vrednost `0`, nijedan unos direktorijuma trenutno ne upućuje na inode.
- **dtime**: vremenska oznaka brisanja koja se postavlja kada se inode ukloni sa veze.
- **ctime/mtime**: pomaže u povezivanju promena metapodataka/sadržaja sa vremenskom linijom incidenta.

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capabilities, xattrs i korisnički rootkit-i zasnovani na preload-u

Savremena Linux postojanost često izbegava očigledne `setuid` binarne datoteke i umesto toga zloupotrebljava **mogućnosti datoteka**, **proširene atribute** i dinamički učitavač.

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

Obratite posebnu pažnju na biblioteke koje se navode u **zapisivim** putanjama kao što su `/tmp`, `/dev/shm`, `/var/tmp` ili neobičnim lokacijama unutar `/usr/local/lib`. Proverite i binarne datoteke sa mogućnostima koje nisu u vlasništvu uobičajenih paketa i uporedite ih sa rezultatima verifikacije paketa (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Uporedite verzije različitih datotečnih sistema

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Sažetak poređenja verzija datotečnog sistema

Za poređenje verzija datotečnog sistema i utvrđivanje promena koristimo pojednostavljene komande `git diff`:<sup>[[2]](#references)</sup>

- **Da biste pronašli nove datoteke**, uporedite dva direktorijuma:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Za izmenjeni sadržaj**, izlistajte promene zanemarujući određene redove:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Da biste otkrili obrisane datoteke**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Opcije filtriranja** (`--diff-filter`) pomažu da suzite prikaz na određene promene, kao što su dodate (`A`), obrisane (`D`) ili izmenjene (`M`) datoteke.
  - `A`: Dodate datoteke
  - `C`: Kopirane datoteke
  - `D`: Obrisane datoteke
  - `M`: Izmenjene datoteke
  - `R`: Preimenovane datoteke
  - `T`: Promene tipa (npr. datoteka u simboličku vezu)
  - `U`: Nespojene datoteke
  - `X`: Nepoznate datoteke
  - `B`: Oštećene datoteke

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Terenski vodič za forenziku zlonamernog softvera na Linux sistemima: Terenski vodiči za digitalnu forenziku – Poglavlje 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary – Закрпљивање ради постојаности: како се злонамерни софтвер DripDropper за Linux шири кроз облак](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [Поздравite se sa Pajkom!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [SQLite FTS5 ekstenzija](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon: novi alat za istraživanje i interakciju sa eBPF aplikacijama](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs: BPFdoor u telekomunikacionim mrežama](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [BPF dokumentacija — dokumentacija Linux kernela](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
