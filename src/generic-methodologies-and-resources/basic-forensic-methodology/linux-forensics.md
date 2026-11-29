# <span class="translation-source-anchor" id="linux-forensics"></span>Linux forenzika

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Početno prikupljanje informacija

### <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

Pre svega, preporučuje se da imate **USB** sa **pouzdanim binarnim datotekama i bibliotekama na njemu** (možete jednostavno preuzeti Ubuntu i kopirati direktorijume _/bin_, _/sbin_, _/lib,_ i _/lib64_), zatim priključiti USB i izmeniti promenljive okruženja tako da se koriste te binarne datoteke:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Kada konfigurišete sistem tako da koristi pouzdane i poznate binarne datoteke, možete početi da **izvlačite neke osnovne informacije**:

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

Dok prikupljate osnovne informacije, trebalo bi da proverite da li postoje neobične stvari, kao što su:

- **Root procesi** obično rade sa niskim PID-ovima, pa ako pronađete root proces sa visokim PID-om, to može biti razlog za sumnju
- Proverite **zabeležene prijave** korisnika bez shell-a unutar `/etc/passwd`
- Proverite da li postoje **hash vrednosti lozinki** unutar `/etc/shadow` za korisnike bez shell-a

### <span class="translation-source-anchor" id="memory-dump"></span>Ispis memorije

Da biste pribavili sadržaj memorije sistema koji radi, preporučuje se upotreba [**LiME**](https://github.com/504ensicsLabs/LiME).\
Da biste ga **kompajlirali**, morate koristiti **isto jezgro** koje koristi računar žrtve.

> [!TIP]
> Imajte na umu da **ne smete instalirati LiME niti bilo šta drugo** na računar žrtve, jer bi to izazvalo više promena na njemu

Dakle, ako imate identičnu verziju Ubuntu-a, možete koristiti `apt-get install lime-forensics-dkms`\
U ostalim slučajevima, potrebno je da preuzmete [**LiME**](https://github.com/504ensicsLabs/LiME) sa GitHub-a i kompajlirate ga koristeći odgovarajuća zaglavlja jezgra. Da biste **pribavili zaglavlja tačno onog jezgra** koje koristi računar žrtve, možete jednostavno **kopirati direktorijum** `/lib/modules/<kernel version>` na svoj računar, a zatim pomoću njih **kompajlirati** LiME:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME podržava 3 **formata**:

- Raw (svi segmenti spojeni jedan za drugim)
- Padded (isto kao Raw, ali sa nulama u desnim bitovima)
- Lime (preporučeni format sa metapodacima

LiME se može koristiti i za **slanje ispisa memorije preko mreže**, umesto za njegovo čuvanje na sistemu, pomoću nečega poput: `path=tcp:4444`

### <span class="translation-source-anchor" id="disk-imaging"></span>Pravljenje slike diska

#### <span class="translation-source-anchor" id="isključivanje"></span><span class="translation-source-anchor" id="shutting-down"></span>Isključivanje sistema

Pre svega, moraćete da **isključite sistem**. To nije uvek moguće, jer sistem ponekad može biti produkcioni server koji kompanija ne može sebi da priušti da isključi.\
Postoje **2 načina** da se sistem isključi: **normalno isključivanje** i **„izvlačenje utikača“**. Prvi način omogućava da se **procesi završe na uobičajen način** i da se **sistem datoteka** **sinhronizuje**, ali mogućem **malveru** daje priliku i da **uništi dokaze**. Pristup „izvlačenja utikača“ može dovesti do **određenog gubitka informacija** (neće se izgubiti mnogo informacija jer smo već napravili sliku memorije), a **malver neće imati nikakvu priliku** da bilo šta preduzme. Zato, ako **sumnjate** da postoji **malver**, jednostavno izvršite **`sync`** **komandu** na sistemu i izvucite utikač.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Pravljenje slike diska

Važno je napomenuti da, **pre nego što svoj računar povežete sa bilo čim što je povezano sa slučajem**, morate biti sigurni da će to biti **montirano samo za čitanje** kako biste izbegli izmenu bilo kakvih informacija.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="prethodna-analiza-slike-diska"></span><span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Predanaliza slike diska

Izrada slike diska bez dodatnih podataka.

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

## <span class="translation-source-anchor" id="pretraga-poznatog-malware-a"></span><span class="translation-source-anchor" id="search-for-known-malware"></span>Potraga za poznatim malverom

### <span class="translation-source-anchor" id="modified-system-files"></span>Izmenjene sistemske datoteke

Linux nudi alate za proveru integriteta sistemskih komponenti, što je ključno za otkrivanje potencijalno problematičnih datoteka.<sup>[[1]](#references)</sup>

- **Sistemi zasnovani na RedHat-u**: Koristite `rpm -Va` za sveobuhvatnu proveru.
- **Sistemi zasnovani na Debian-u**: Koristite `dpkg --verify` za početnu proveru, a zatim `debsums | grep -v "OK$"` (nakon što instalirate `debsums` pomoću `apt-get install debsums`) da biste otkrili eventualne probleme.

### <span class="translation-source-anchor" id="detektori-malware-arootkit-a"></span><span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Detektori malvera i rootkit-a

Pročitajte sledeću stranicu da biste saznali više o alatima koji mogu pomoći u pronalaženju malvera:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Pretraga instaliranih programa

Da biste efikasno pronašli instalirane programe na sistemima zasnovanim na Debian-u i RedHat-u, koristite sistemske evidencije i baze podataka uz ručne provere u uobičajenim direktorijumima.<sup>[[1]](#references)</sup>

- Na sistemima zasnovanim na Debian-u pregledajte _**`/var/lib/dpkg/status`**_ i _**`/var/log/dpkg.log`**_ da biste pronašli podatke o instalaciji paketa, a koristite `grep` da biste izdvojili određene informacije.
- Korisnici sistema zasnovanih na RedHat-u mogu da pretraže RPM bazu podataka pomoću `rpm -qa --root=/mntpath/var/lib/rpm` kako bi izlistali instalirane pakete.

Da biste otkrili softver instaliran ručno ili izvan ovih upravljača paketima, pregledajte direktorijume kao što su _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ i _**`/sbin`**_. Kombinujte spiskove sadržaja direktorijuma s komandama specifičnim za sistem da biste identifikovali izvršne datoteke koje nisu povezane s poznatim paketima i tako temeljitije pretražili sve instalirane programe.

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

## <span class="translation-source-anchor" id="oporavak-obrisanih-pokrenutih-binarnih-datoteka"></span><span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Oporavak obrisanih binarnih datoteka koje su i dalje pokrenute

Zamislite proces koji je pokrenut iz /tmp/exec, nakon čega je ta datoteka obrisana. Moguće je izdvojiti je.

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="trijaža-tragova-sistemskih-poziva-sa-sqlite-i-fts5"></span><span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Trijaža tragova sistemskih poziva pomoću SQLite-a i FTS5

Kada je proces još uvek pokrenut ili se može ponovo pokrenuti u laboratorijskom okruženju, **`strace`** može brzo da pruži uvid u njegovo ponašanje bez potrebe za modulima kernela ili potpunom EDR telemetrijom. Kod velikih tragova nemojte čitati sirovi log direktno niti ga nalepiti u LLM: sačuvajte ga u **SQLite** bazi podataka i upitima izdvojite samo najmanji skup podataka koji vam je potreban.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> Priključivanje `strace` menja vremenski tok procesa i može uticati na uslove trke ili druge osetljive greške. Kad god je moguće, radije ponovite postupak na kopiji sistema ili u laboratorijskom okruženju.

### <span class="translation-source-anchor" id="capture"></span>Prikupljanje

Za novi proces:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Za aktivan proces:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Korisne opcije:

- `-ff`: pratite forkove/niti i čuvajte izlaz za svaki proces zasebno
- `-ttt`: koristite vremenske oznake u epoch formatu radi lakšeg povezivanja događaja na vremenskoj liniji
- `-yy`: kad god je moguće, razrešite deskriptore datoteka u putanje ili sokete na koje se odnose
- `-s 4096`: sprečite skraćivanje dugih putanja i argumenata koji sadrže bafere

### <span class="translation-source-anchor" id="normalize"></span>Normalizacija

Praktična šema sadrži po jedan red za svaki sistemski poziv i po jedan red za svaki argument:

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

Ovim se izbegava svođenje heterogenih redova sistemskih poziva na jednu široku tabelu, a povezivanje podataka tokom trijaže ostaje predvidljivo.

### <span class="translation-source-anchor" id="indeksirajte-tekstualne-argumente-pomoću-fts5"></span><span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Indeksirajte argumente sa mnogo teksta pomoću FTS5

Naivno traženje putanja pomoću `LIKE "%...%"` postaje veoma sporo pri radu s velikim tragovima. Napravite FTS5 indeks za tekst argumenata i pretražujte njega umesto toga:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Primer: rekonstruišite aktivnost datoteka u okviru `/tmp` bez pregledanja svakog reda:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="visokosignalne-istrage"></span><span class="translation-source-anchor" id="high-signal-investigations"></span>Istrage sa snažnim pokazateljima

- **Preotimanje PATH-a / lažni sudo**: potražite upise i aktivnosti `chmod`/`rename` pod `~/.local/bin/`, a zatim ih povežite s kasnijim `execve` naziva koji deluju kao da pripadaju privilegovanim programima, kao što je `sudo`.
- **TOCTOU kod privremenih datoteka**: pratite istu putanju `/tmp/...` kroz `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` i `execve` da biste utvrdili razmake između provere i upotrebe.
- **Osnovni uzrok pada**: povežite `mmap` datoteke s upisima u isti inode ili na istu putanju, odnosno sa skraćivanjem te datoteke od strane drugog procesa, a zatim pregledajte redosled signala i završetka procesa za `SIGBUS`.
- **Otkrivanje mrežnog odredišta**: filtrirajte `connect`, `sendto`, `sendmsg`, `recvfrom` i argumente povezane sa soketima da biste izdvojili IP adrese i portove druge strane.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Analiza traga uz pomoć LLM-a

Ako želite da vam LLM pomogne, omogućite mu **pristup samo za čitanje** SQLite baze i dajte mu kompletnu šemu. Dozvolite mu da izvršava sirove SQL upite umesto da bazu ograničite na usko definisane pomoćne funkcije. To obično daje bolje rezultate pri spajanju tabela, vremenskoj korelaciji i FTS pretragama.

Praktična pravila:

- Zadržite bazu u režimu samo za čitanje, na primer pomoću `sqlite3 'file:trace.db?mode=ro'`.
- Dajte modelu primere ispravnih upita `JOIN` i `FTS5 MATCH`.
- **Nemojte** unositi sirove `strace` logove od više gigabajta u prompt.
- Postavljajte usmerena pitanja kao što su:
  - "Navedi trajne datoteke u koje je ovaj program upisivao."
  - "Da li je kreirao ili zamenio izvršne datoteke u PATH direktorijumima koje korisnik može da kontroliše?"
  - "Objasni zašto se ovaj trag završava signalom SIGBUS."

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Pregled lokacija za automatsko pokretanje

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Zakazani zadaci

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

#### <span class="translation-source-anchor" id="istraga-zloupotreba-cronanacron-putem-0anacron-i-sumnjivih-stub-ova"></span><span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Potraga: Zloupotreba Cron/Anacron-a putem 0anacron-a i sumnjivih stub datoteka
Napadači često menjaju stub datoteku 0anacron koja se nalazi u svakom direktorijumu /etc/cron.*/ kako bi obezbedili periodično izvršavanje.<sup>[[4]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="potraga-rollback-ssh-hardening-a-i-backdoor-shell-ovi"></span><span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Potraga: poništavanje SSH bezbednosnih podešavanja i backdoor komandne ljuske
Izmene u sshd_config i komandnim ljuskama sistemskih naloga česte su nakon eksploatacije radi očuvanja pristupa.<sup>[[4]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="potraga-cloud-c2-indikatori-dropboxcloudflare-tunnel"></span><span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Potraga: indikatori C2 u oblaku (Dropbox/Cloudflare Tunnel)
- Dropbox API beacon poruke obično koriste api.dropboxapi.com ili content.dropboxapi.com preko HTTPS-a, uz tokene tipa Authorization: Bearer.
  - Potražite neočekivani odlazni Dropbox saobraćaj sa servera u proxy/Zeek/NetFlow podacima.
- Cloudflare Tunnel (`cloudflared`) obezbeđuje rezervni C2 preko odlazne veze na portu 443.<sup>[[4]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Servisi

Putanje na kojima zlonamerni softver može biti instaliran kao servis:

- **/etc/inittab**: Poziva inicijalizacione skripte kao što je rc.sysinit, koje zatim upućuju na skripte za pokretanje.
- **/etc/rc.d/** i **/etc/rc.boot/**: Sadrže skripte za pokretanje servisa; druga putanja se nalazi u starijim verzijama Linuxa.
- **/etc/init.d/**: Koristi se u određenim verzijama Linuxa, kao što je Debian, za čuvanje skripti za pokretanje.
- Servisi se mogu aktivirati i preko **/etc/inetd.conf** ili **/etc/xinetd/**, u zavisnosti od varijante Linuxa.
- **/etc/systemd/system**: Direktorijum za skripte za upravljanje sistemom i servisima.
- **/etc/systemd/system/multi-user.target.wants/**: Sadrži veze ka servisima koje treba pokrenuti na nivou izvršavanja za više korisnika.
- **/usr/local/etc/rc.d/**: Za prilagođene servise ili servise trećih strana.
- **\~/.config/autostart/**: Za aplikacije koje se automatski pokreću za određenog korisnika; može poslužiti kao mesto za skrivanje zlonamernog softvera usmerenog na tog korisnika.
- **/lib/systemd/system/**: Podrazumevane datoteke jedinica za ceo sistem koje obezbeđuju instalirani paketi.

#### <span class="translation-source-anchor" id="provera-systemd-timers-i-transient-units"></span><span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Potraga: systemd tajmeri i privremene jedinice

Održavanje prisustva pomoću systemd-a nije ograničeno na `.service` datoteke. Istražite `.timer` jedinice, jedinice na korisničkom nivou i **privremene jedinice** kreirane tokom rada.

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

Привремене јединице лако је превидети јер је `/run/systemd/transient/` **непостојан**. Ако прикупљате снимак активног система, сачувајте га пре искључивања.

### <span class="translation-source-anchor" id="kernel-modules"></span>Модули језгра

Модули Linux језгра, које малвер често користи као компоненте rootkit-а, учитавају се при покретању система. Директоријуми и датотеке важни за ове модуле обухватају:

- **/lib/modules/$(uname -r)**: Садржи модуле за верзију језгра која се тренутно извршава.
- **/etc/modprobe.d**: Садржи конфигурационе датотеке за управљање учитавањем модула.
- **/etc/modprobe** и **/etc/modprobe.conf**: Датотеке за глобална подешавања модула.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Друга места аутоматског покретања

Linux користи различите датотеке за аутоматско извршавање програма када се корисник пријави, а у њима се потенцијално може налазити малвер:

- **/etc/profile.d/**\*, **/etc/profile** и **/etc/bash.bashrc**: Извршавају се при пријави било ког корисника.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** и **\~/.config/autostart**: Датотеке специфичне за корисника које се извршавају када се он пријави.
- **/etc/rc.local**: Извршава се након покретања свих системских сервиса и означава крај преласка у вишекорисничко окружење.

## <span class="translation-source-anchor" id="examine-logs"></span>Прегледајте логове

Linux системи бележе активности корисника и системске догађаје у различитим лог датотекама. Ови логови су од пресудног значаја за откривање неовлашћеног приступа, инфекција малвером и других безбедносних инцидената.<sup>[[2]](#references)</sup> Кључне лог датотеке обухватају:

- **/var/log/syslog** (Debian) или **/var/log/messages** (RedHat): Бележе поруке и активности на нивоу целог система.
- **/var/log/auth.log** (Debian) или **/var/log/secure** (RedHat): Бележе покушаје аутентификације, као и успешне и неуспешне пријаве.
  - Користите `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` за филтрирање релевантних догађаја аутентификације.
- **/var/log/boot.log**: Садржи поруке о покретању система.
- **/var/log/maillog** или **/var/log/mail.log**: Бележе активности сервера е-поште и корисни су за праћење сервиса повезаних са е-поштом.
- **/var/log/kern.log**: Чува поруке језгра, укључујући грешке и упозорења.
- **/var/log/dmesg**: Садржи поруке управљачких програма уређаја.
- **/var/log/faillog**: Бележи неуспешне покушаје пријаве и помаже у истраживању безбедносних пробоја.
- **/var/log/cron**: Бележи извршавања cron задатака.
- **/var/log/daemon.log**: Прати активности сервиса који раде у позадини.
- **/var/log/btmp**: Бележи неуспешне покушаје пријаве.
- **/var/log/httpd/**: Садржи Apache HTTPD логове грешака и приступа.
- **/var/log/mysqld.log** или **/var/log/mysql.log**: Бележе активности MySQL базе података.
- **/var/log/xferlog**: Бележи преносе датотека путем FTP-а.
- **/var/log/**: Увек проверите да ли се овде налазе неочекивани логови.

> [!TIP]
> Системски логови и подсистеми за ревизију на Linux-у могу бити онемогућени или обрисани током упада или инцидента с малвером. Пошто логови на Linux системима углавном садрже неке од најкориснијих информација о злонамерним активностима, нападачи их редовно бришу. Зато је при прегледу доступних лог датотека важно тражити празнине или записе који нису хронолошки поређани, јер то може указивати на брисање или неовлашћено мењање.

### <span class="translation-source-anchor" id="journald-triage-journalctl"></span>Почетна анализа Journald-а (`journalctl`)

На савременим Linux рачунарима, **systemd журнал** је обично највреднији извор информација о **извршавању сервиса**, **догађајима аутентификације**, **операцијама с пакетима** и **порукама језгра и корисничког простора**. Током реаговања на активном систему, покушајте да сачувате и **трајни** журнал (`/var/log/journal/`) и журнал **током рада** (`/run/log/journal/`), јер краткотрајна активност нападача може постојати само у овом другом.<sup>[[5]](#references)</sup>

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

Korisna polja žurnala za trijažu obuhvataju `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` i `MESSAGE`. Ako je journald konfigurisan bez trajnog skladištenja, očekujte samo nedavne podatke u `/run/log/journal/`.

### <span class="translation-source-anchor" id="trijaža-audit-framework-a-auditd"></span><span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Trijaža audit okvira (`auditd`)

Ako je `auditd` omogućen, dajte mu prednost kad god treba **utvrditi koji je proces odgovoran** za izmene datoteka, izvršavanje komandi, aktivnosti prijavljivanja ili instalaciju paketa.<sup>[[6]](#references)</sup>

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

Kada su pravila postavljena sa ključevima, krenite od njih umesto da pretražujete sirove logove pomoću grep-a:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

**Linux čuva istoriju komandi za svakog korisnika**, koja se nalazi u:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_history

Pored toga, komanda `last -Faiwx` prikazuje spisak prijavljivanja korisnika. Proverite da li na njemu ima nepoznatih ili neočekivanih prijavljivanja.

Proverite datoteke koje mogu da dodele dodatne privilegije:

- Pregledajte `/etc/sudoers` da biste otkrili neočekivane korisničke privilegije koje su možda dodeljene.
- Pregledajte `/etc/sudoers.d/` da biste otkrili neočekivane korisničke privilegije koje su možda dodeljene.
- Pregledajte `/etc/groups` da biste otkrili neuobičajena članstva u grupama ili dozvole.
- Pregledajte `/etc/passwd` da biste otkrili neuobičajena članstva u grupama ili dozvole.

Neke aplikacije takođe generišu sopstvene logove:

- **SSH**: Pregledajte _\~/.ssh/authorized_keys_ i _\~/.ssh/known_hosts_ radi otkrivanja neovlašćenih udaljenih veza.
- **Gnome Desktop**: Proverite _\~/.recently-used.xbel_ za datoteke kojima je nedavno pristupano putem Gnome aplikacija.
- **Firefox/Chrome**: Proverite istoriju pregledača i preuzimanja u _\~/.mozilla/firefox_ ili _\~/.config/google-chrome_ radi otkrivanja sumnjivih aktivnosti.
- **VIM**: Pregledajte _\~/.viminfo_ za detalje o korišćenju, kao što su putanje datoteka kojima je pristupano i istorija pretrage.
- **Open Office**: Proverite nedavno pristupane dokumente, što može ukazivati na kompromitovane datoteke.
- **FTP/SFTP**: Pregledajte logove u _\~/.ftp_history_ ili _\~/.sftp_history_ radi otkrivanja prenosa datoteka koji možda nisu bili ovlašćeni.
- **MySQL**: Ispitajte _\~/.mysql_history_ za izvršene MySQL upite, koji mogu otkriti neovlašćene aktivnosti u bazi podataka.
- **Less**: Analizirajte _\~/.lesshst_ za istoriju korišćenja, uključujući pregledane datoteke i izvršene komande.
- **Git**: Pregledajte _\~/.gitconfig_ i projektne _.git/logs_ radi otkrivanja izmena u repozitorijumima.

### <span class="translation-source-anchor" id="usb-logs"></span>USB logovi

[**usbrip**](https://github.com/snovvcrash/usbrip) je mali program napisan u čistom Python-u 3 koji parsira Linux log datoteke (`/var/log/syslog*` ili `/var/log/messages*`, u zavisnosti od distribucije) kako bi sastavio tabele istorije USB događaja.

Korisno je **znati koji su sve USB uređaji korišćeni**, a još korisnije je ako imate spisak odobrenih USB uređaja kako biste otkrili „događaje kršenja pravila” (upotrebu USB uređaja koji nisu na tom spisku).

### <span class="translation-source-anchor" id="installation"></span>Instalacija

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Primeri

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Više primera i informacija nalazi se na GitHubu: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Pregled korisničkih naloga i aktivnosti prijavljivanja

Pregledajte _**/etc/passwd**_, _**/etc/shadow**_ i **bezbednosne evidencije** kako biste pronašli neuobičajena imena ili naloge koji su napravljeni ili korišćeni neposredno pre ili posle poznatih neovlašćenih događaja. Proverite i da li je bilo pokušaja napada grubom silom na sudo.\
Pored toga, proverite datoteke kao što su _**/etc/sudoers**_ i _**/etc/groups**_ da biste utvrdili da li su korisnicima dodeljene neočekivane privilegije.\
Na kraju, potražite naloge **bez lozinki** ili sa lozinkama koje je **lako pogoditi**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ispitivanje-sistema-datoteka"></span><span class="translation-source-anchor" id="examine-file-system"></span>Pregled sistema datoteka

### <span class="translation-source-anchor" id="analiza-struktura-sistema-datoteka-u-istrazi-malvera"></span><span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Analiza struktura sistema datoteka pri istraživanju malvera

Pri istraživanju incidenata povezanih sa malverom, struktura sistema datoteka predstavlja ključan izvor informacija: otkriva i redosled događaja i sadržaj malvera. Međutim, autori malvera razvijaju tehnike koje otežavaju ovu analizu, kao što su menjanje vremenskih oznaka datoteka ili izbegavanje čuvanja podataka u sistemu datoteka.<sup>[[1]](#references)</sup>

Da biste se suprotstavili ovim antiforenzičkim metodama, neophodno je da:

- **Sprovedete temeljnu analizu vremenskog sledа** koristeći alate kao što je **Autopsy** za vizuelizaciju vremenskog sleda događaja ili `mactime` iz paketa **Sleuth Kit** za detaljne podatke o vremenskom sledu.
- **Istražite neočekivane skripte** u sistemskoj promenljivoj $PATH, koje mogu obuhvatati shell ili PHP skripte koje koriste napadači.
- **Pregledate `/dev` u potrazi za netipičnim datotekama**, jer tradicionalno sadrži specijalne datoteke, ali se u njemu mogu nalaziti i datoteke povezane sa malverom.
- **Potražite skrivene datoteke ili direktorijume** sa imenima kao što su ".. " (tačka tačka razmak) ili "..^G" (tačka tačka kontrolni znak G), iza kojih se može kriti zlonameran sadržaj.
- **Pronađete setuid root datoteke** pomoću komande: `find / -user root -perm -04000 -print` Ona pronalazi datoteke sa povišenim privilegijama, koje napadači mogu zloupotrebiti.
- **Pregledate vremenske oznake brisanja** u inode tabelama da biste uočili masovno brisanje datoteka, što može ukazivati na prisustvo rootkitova ili trojanaca.
- **Proverite uzastopne inode zapise** u potrazi za obližnjim zlonamernim datotekama nakon što pronađete jednu, jer su možda smeštene zajedno.
- **Proverite uobičajene direktorijume sa izvršnim datotekama** (_/bin_, _/sbin_) u potrazi za nedavno izmenjenim datotekama, jer ih je malver možda izmenio.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Imajte na umu da **napadač** može da **izmeni** **vreme** kako bi **datoteke izgledale** **legitimno**, ali **ne može** da izmeni **inode**. Ako utvrdite da je **datoteka**, prema prikazanim podacima, napravljena i izmenjena u **isto vreme** kao i ostale datoteke u istoj fascikli, ali je njen **inode** **neočekivano veći**, onda su **vremenske oznake te datoteke izmenjene**.

### <span class="translation-source-anchor" id="brza-trijaža-usmerena-na-inode"></span><span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Brza provera usmerena na inode

Ako sumnjate na prikrivanje tragova, obavite ove provere usmerene na inode što pre:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Kada se sumnjivi inode nalazi na slici EXT sistema datoteka ili na EXT uređaju, pregledajte metapodatke inode-a direktno:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Korisna polja:
- **Veze**: ako je `0`, nijedan unos u direktorijumu trenutno ne upućuje na inode.
- **dtime**: vremenska oznaka brisanja, postavljena kada je uklonjena veza ka inode-u.
- **ctime/mtime**: pomaže da se promene metapodataka i sadržaja povežu s vremenskim tokom incidenta.

### <span class="translation-source-anchor" id="capabilities-xattrs-i-preload-based-userland-rootkits"></span><span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Sposobnosti, prošireni atributi i rootkitovi u korisničkom prostoru zasnovani na prelo učitavanju

Na modernom Linuxu mehanizmi za održavanje pristupa često izbegavaju upadljive `setuid` binarne datoteke i umesto toga zloupotrebljavaju **sposobnosti datoteka**, **proširene atribute** i dinamički učitavač.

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

Obratite posebnu pažnju na biblioteke koje se učitavaju sa putanja na kojima je **dozvoljen upis**, kao što su `/tmp`, `/dev/shm`, `/var/tmp`, ili sa neuobičajenih lokacija unutar `/usr/local/lib`. Proverite i binarne datoteke sa dodeljenim capabilities koje nisu pod uobičajenim upravljanjem paketa i uporedite nalaze sa rezultatima provere paketa (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="poređenje-različitih-verzija-filesystema"></span><span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Poređenje datoteka iz različitih verzija sistema datoteka

### <span class="translation-source-anchor" id="sažetak-poređenja-verzija-filesystema"></span><span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Sažetak poređenja verzija sistema datoteka

Da bismo uporedili verzije sistema datoteka i utvrdili tačne izmene, koristimo pojednostavljene `git diff` komande:<sup>[[3]](#references)</sup>

- **Da biste pronašli nove datoteke**, uporedite dva direktorijuma:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Za izmenjeni sadržaj**, navedite izmene uz ignorisanje određenih redova:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Za otkrivanje obrisanih datoteka**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Opcije filtriranja** (`--diff-filter`) pomažu da se prikaz suzi na određene promene, kao što su dodate (`A`), obrisane (`D`) ili izmenjene (`M`) datoteke.
  - `A`: Dodate datoteke
  - `C`: Kopirane datoteke
  - `D`: Obrisane datoteke
  - `M`: Izmenjene datoteke
  - `R`: Preimenovane datoteke
  - `T`: Promene tipa (npr. iz datoteke u simboličku vezu)
  - `U`: Datoteke sa nerešenim spajanjem
  - `X`: Nepoznate datoteke
  - `B`: Oštećene datoteke

## <span class="translation-source-anchor" id="литература"></span><span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Terenski vodič za forenzičku analizu malvera na Linux sistemima: Terenski vodiči za digitalnu forenziku – Poglavlje 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [Objašnjenje Linux dnevnika](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [Dokumentacija za git diff – opcija --diff-filter](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary – Zakrpe radi održavanja prisustva: Kako se Linux malver DripDropper kreće kroz oblak](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Forenzička analiza Linux journal dnevnika](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 - Revizija sistema](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [Pozdravite Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [SQLite FTS5 proširenje](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
