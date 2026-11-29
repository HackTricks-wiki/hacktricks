# <span class="translation-source-anchor" id="linux-forensics"></span>Linux-Forensik

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Erste Informationssammlung

### <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

Zunächst empfiehlt es sich, einen **USB-Stick** mit **bekanntermaßen vertrauenswürdigen Binärdateien und Bibliotheken** bereitzuhalten (du kannst einfach Ubuntu nehmen und die Verzeichnisse _/bin_, _/sbin_, _/lib,_ und _/lib64_ kopieren). Binde anschließend den USB-Stick ein und passe die Umgebungsvariablen so an, dass diese Binärdateien verwendet werden:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Sobald du das System so konfiguriert hast, dass es bekannte und vertrauenswürdige Binärdateien verwendet, kannst du damit beginnen, **einige grundlegende Informationen zu extrahieren**:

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

#### <span class="translation-source-anchor" id="suspicious-information"></span>Verdächtige Informationen

Beim Erfassen der grundlegenden Informationen solltest du auf ungewöhnliche Dinge achten, zum Beispiel:

- **Root-Prozesse** laufen normalerweise mit niedrigen PIDs. Wenn du also einen Root-Prozess mit einer hohen PID findest, kann das verdächtig sein.
- Prüfe **registrierte Anmeldungen** von Benutzern ohne Shell in `/etc/passwd`
- Prüfe auf **Passwort-Hashes** in `/etc/shadow` für Benutzer ohne Shell

### <span class="translation-source-anchor" id="memory-dump"></span>Speicherabbild

Um ein Abbild des Arbeitsspeichers des laufenden Systems zu erstellen, empfiehlt sich [**LiME**](https://github.com/504ensicsLabs/LiME).\
Um es zu **kompilieren**, musst du denselben **Kernel** verwenden, den auch der Rechner des Opfers verwendet.

> [!TIP]
> Denk daran, dass du **LiME oder irgendetwas anderes nicht installieren darfst** auf dem Rechner des Opfers, da dies mehrere Änderungen daran vornehmen würde.

Wenn du also eine identische Ubuntu-Version hast, kannst du `apt-get install lime-forensics-dkms` verwenden.\
In anderen Fällen musst du [**LiME**](https://github.com/504ensicsLabs/LiME) von GitHub herunterladen und mit den passenden Kernel-Headern kompilieren. Um die **exakten Kernel-Header** des Opferrechners zu erhalten, kannst du einfach **das Verzeichnis kopieren**: `/lib/modules/<kernel version>`. Kopiere es auf deinen Rechner und **kompiliere** LiME damit:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME unterstützt 3 **Formate**:

- Raw (alle Segmente aneinandergehängt)
- Padded (wie Raw, aber mit Nullen in den entsprechenden Bits)
- Lime (empfohlenes Format mit Metadaten

LiME kann auch verwendet werden, um **den Dump über das Netzwerk zu senden**, statt ihn auf dem System zu speichern, beispielsweise mit: `path=tcp:4444`

### <span class="translation-source-anchor" id="datenträger-imaging"></span><span class="translation-source-anchor" id="disk-imaging"></span>Datenträgerabbild erstellen

#### <span class="translation-source-anchor" id="shutting-down"></span>Herunterfahren

Zunächst musst du **das System herunterfahren**. Das ist nicht immer möglich, da es sich bei dem System mitunter um einen Produktivserver handelt, dessen Abschaltung sich das Unternehmen nicht leisten kann.\
Es gibt **2 Möglichkeiten**, das System herunterzufahren: ein **normales Herunterfahren** und das **„Ziehen des Steckers“**. Bei der ersten können die **Prozesse wie üblich beendet** und das **Dateisystem** **synchronisiert** werden; sie gibt aber auch möglicher **Malware** die Gelegenheit, **Beweismittel zu vernichten**. Beim „Ziehen des Steckers“ kann es zu **einem gewissen Informationsverlust** kommen (viele Informationen gehen nicht verloren, da wir bereits ein Abbild des Arbeitsspeichers erstellt haben), und die **Malware hat keine Gelegenheit**, noch etwas zu unternehmen. Wenn du also **vermutest**, dass **Malware** vorhanden sein könnte, führe auf dem System einfach den **`sync`**-**Befehl** aus und ziehe den Stecker.

#### <span class="translation-source-anchor" id="erstellen-eines-abbilds-des-datenträgers"></span><span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Ein Abbild des Datenträgers erstellen

Wichtig ist: **Bevor du deinen Computer mit irgendetwas verbindest, das mit dem Fall zu tun hat**, musst du sicherstellen, dass es **schreibgeschützt eingebunden** wird, damit keine Informationen verändert werden.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="vorab-analyse-eines-disk-images"></span><span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Vorabanalyse eines Festplattenabbilds

Erstellen eines Abbilds von einem Festplattenabbild ohne weitere Daten.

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

## <span class="translation-source-anchor" id="suche-nach-bekannter-malware"></span><span class="translation-source-anchor" id="search-for-known-malware"></span>Nach bekannter Malware suchen

### <span class="translation-source-anchor" id="geänderte-systemdateien"></span><span class="translation-source-anchor" id="modified-system-files"></span>Veränderte Systemdateien

Linux bietet Werkzeuge zur Überprüfung der Integrität von Systemkomponenten. Das ist entscheidend, um potenziell problematische Dateien zu erkennen.<sup>[[1]](#references)</sup>

- **RedHat-basierte Systeme**: Verwende `rpm -Va` für eine umfassende Überprüfung.
- **Debian-basierte Systeme**: Verwende `dpkg --verify` für eine erste Überprüfung, gefolgt von `debsums | grep -v "OK$"` (nach der Installation von `debsums` mit `apt-get install debsums`), um mögliche Probleme zu erkennen.

### <span class="translation-source-anchor" id="malwarerootkit-detektoren"></span><span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Malware-/Rootkit-Detektoren

Auf der folgenden Seite findest du Informationen über Werkzeuge, die bei der Suche nach Malware hilfreich sein können:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="suche-nach-installierten-programmen"></span><span class="translation-source-anchor" id="search-installed-programs"></span>Nach installierten Programmen suchen

Um sowohl auf Debian- als auch auf RedHat-Systemen gezielt nach installierten Programmen zu suchen, solltest du neben manuellen Prüfungen in gängigen Verzeichnissen auch Systemprotokolle und Datenbanken nutzen.<sup>[[1]](#references)</sup>

- Untersuche unter Debian _**`/var/lib/dpkg/status`**_ und _**`/var/log/dpkg.log`**_, um Einzelheiten zu Paketinstallationen zu erhalten, und verwende `grep`, um nach bestimmten Informationen zu filtern.
- RedHat-Nutzer können die RPM-Datenbank mit `rpm -qa --root=/mntpath/var/lib/rpm` abfragen, um installierte Pakete aufzulisten.

Um Software aufzuspüren, die manuell oder außerhalb dieser Paketmanager installiert wurde, durchsuche Verzeichnisse wie _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ und _**`/sbin`**_. Kombiniere Verzeichnisauflistungen mit systemspezifischen Befehlen, um ausführbare Dateien zu identifizieren, die keinem bekannten Paket zugeordnet sind, und so möglichst alle installierten Programme zu finden.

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

## <span class="translation-source-anchor" id="gelöschte-laufende-binärdateien-wiederherstellen"></span><span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Gelöschte, noch laufende Binärdateien wiederherstellen

Stellen Sie sich einen Prozess vor, der aus /tmp/exec gestartet wurde und dessen Binärdatei anschließend gelöscht wurde. Sie lässt sich wiederherstellen.

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Syscall-Trace-Triage mit SQLite und FTS5

Wenn ein Prozess noch läuft oder in einer Laborumgebung erneut ausgeführt werden kann, liefert **`strace`** schnell einen Trace seines Verhaltens, ohne dass Kernelmodule oder vollständige EDR-Telemetrie erforderlich sind. Bei großen Traces sollten Sie weder das Rohprotokoll direkt lesen noch es in ein LLM einfügen: Speichern Sie es in einer **SQLite**-Datenbank und fragen Sie nur die kleinste benötigte Teilmenge ab.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> Das Anhängen von `strace` verändert das Timing des Prozesses und kann Race Conditions oder andere empfindliche Fehler beeinflussen. Reproduzieren Sie das Verhalten nach Möglichkeit auf einer Kopie oder einem Laborsystem.

### <span class="translation-source-anchor" id="capture"></span>Aufzeichnung

Für einen neuen Prozess:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Für einen laufenden Prozess:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Nützliche Optionen:

- `-ff`: Forks/Threads verfolgen und Ausgaben pro Prozess getrennt halten
- `-ttt`: Epoch-Zeitstempel für eine einfache Korrelation mit der Zeitleiste
- `-yy`: Dateideskriptoren nach Möglichkeit den zugrunde liegenden Pfaden/Sockets zuordnen
- `-s 4096`: verhindern, dass lange Pfad- und Pufferargumente abgeschnitten werden

### <span class="translation-source-anchor" id="normalize"></span>Normalisieren

Ein praktikables Schema umfasst eine Zeile pro Systemaufruf und eine Zeile pro Argument:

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

So wird vermieden, heterogene Syscall-Zeilen in eine einzige breite Tabelle zu pressen, und Verknüpfungen bleiben bei der Triage vorhersehbar.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Textlastige Argumente mit FTS5 indizieren

Die einfache Pfadsuche mit `LIKE "%...%"` wird bei großen Traces sehr langsam. Erstelle stattdessen einen FTS5-Index für den Argumenttext und durchsuche ihn:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Beispiel: Dateiaktivitäten unter `/tmp` rekonstruieren, ohne jede Zeile zu durchsuchen:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>Untersuchungen mit hoher Aussagekraft

- **PATH-Hijacking / gefälschtes sudo**: Suche nach Schreibvorgängen und `chmod`/`rename`-Aktivitäten unter `~/.local/bin/` und korreliere sie anschließend mit späteren `execve` von Namen, die wie privilegierte Programme aussehen, etwa `sudo`.
- **TOCTOU bei temporären Dateien**: Untersuche denselben `/tmp/...`-Pfad über `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` und `execve` hinweg, um Lücken zwischen Prüfung und Verwendung zu erkennen.
- **Ursache eines Absturzes**: Korreliere `mmap` einer Datei mit Schreibvorgängen oder einer Kürzung desselben Inodes/Pfads durch einen anderen Prozess und untersuche dann die Signal- und Beendigungssequenz auf `SIGBUS`.
- **Rekonstruktion von Netzwerkzielen**: Filtere `connect`, `sendto`, `sendmsg`, `recvfrom` und Socket-bezogene Argumente, um die IP-Adressen und Ports der Gegenstellen zu extrahieren.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>LLM-gestützte Trace-Analyse

Wenn du ein LLM zur Unterstützung einsetzen möchtest, stelle ihm einen **schreibgeschützten** SQLite-Zugriff und das vollständige Schema bereit. Lass es direkt SQL-Abfragen ausführen, statt die Datenbank hinter eng begrenzten Hilfsfunktionen zu kapseln. Das funktioniert für Joins, zeitliche Korrelationen und FTS-Abfragen in der Regel besser.

Praktische Regeln:

- Halte die Datenbank schreibgeschützt, beispielsweise mit `sqlite3 'file:trace.db?mode=ro'`.
- Gib dem Modell Beispiele für gültige `JOIN`- und `FTS5 MATCH`-Abfragen.
- Füge **keine** rohen, mehrere GB großen `strace`-Logs in den Prompt ein.
- Stelle gezielte Fragen wie:
  - „Liste die dauerhaft gespeicherten Dateien auf, die dieses Programm geschrieben hat.“
  - „Hat es ausführbare Dateien in benutzerkontrollierten PATH-Verzeichnissen erstellt oder ersetzt?“
  - „Erkläre, warum dieser Trace mit SIGBUS endet.“

## <span class="translation-source-anchor" id="autostart-speicherorte-untersuchen"></span><span class="translation-source-anchor" id="inspect-autostart-locations"></span>Autostart-Orte untersuchen

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Geplante Aufgaben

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

#### <span class="translation-source-anchor" id="suche-cronanacron-missbrauch-über-0anacron-und-verdächtige-stub-dateien"></span><span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Suche: Missbrauch von Cron/Anacron über 0anacron und verdächtige Stubs
Angreifer bearbeiten häufig den 0anacron-Stub in jedem Verzeichnis unter /etc/cron.*/, um eine regelmäßige Ausführung sicherzustellen.<sup>[[4]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="suche-ssh-hardening-rollback-und-backdoor-shells"></span><span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Suche nach: Rücknahme der SSH-Härtung und Backdoor-Shells
Änderungen an sshd_config und den Shells von Systemkonten sind nach einer Kompromittierung üblich, um den Zugriff aufrechtzuerhalten.<sup>[[4]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="suche-cloud-c2-marker-dropboxcloudflare-tunnel"></span><span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Suche: Cloud-C2-Indikatoren (Dropbox/Cloudflare Tunnel)
- Dropbox-API-Beacons verwenden typischerweise api.dropboxapi.com oder content.dropboxapi.com über HTTPS mit Authorization: Bearer-Tokens.
  - Suche in Proxy-/Zeek-/NetFlow-Daten nach unerwarteten ausgehenden Dropbox-Verbindungen von Servern.
- Cloudflare Tunnel (`cloudflared`) bietet einen Backup-C2-Kanal über ausgehende Verbindungen auf Port 443.<sup>[[4]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Dienste

Pfade, über die Malware als Dienst installiert werden könnte:

- **/etc/inittab**: Ruft Initialisierungsskripte wie rc.sysinit auf, die wiederum auf Startskripte verweisen.
- **/etc/rc.d/** und **/etc/rc.boot/**: Enthalten Skripte zum Starten von Diensten; Letzteres ist in älteren Linux-Versionen zu finden.
- **/etc/init.d/**: Wird in bestimmten Linux-Versionen wie Debian zum Speichern von Startskripten verwendet.
- Dienste können je nach Linux-Variante auch über **/etc/inetd.conf** oder **/etc/xinetd/** aktiviert werden.
- **/etc/systemd/system**: Ein Verzeichnis für Skripte des System- und Dienstemanagers.
- **/etc/systemd/system/multi-user.target.wants/**: Enthält Links zu Diensten, die in einem Mehrbenutzer-Runlevel gestartet werden sollen.
- **/usr/local/etc/rc.d/**: Für benutzerdefinierte Dienste oder Dienste von Drittanbietern.
- **\~/.config/autostart/**: Für benutzerspezifische Anwendungen, die automatisch gestartet werden; hier könnte sich auf Benutzer ausgerichtete Malware verbergen.
- **/lib/systemd/system/**: Systemweite Standard-Unit-Dateien, die von installierten Paketen bereitgestellt werden.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-und-transient-units"></span><span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Suche: systemd-Timer und transiente Units

Systemd-Persistenz beschränkt sich nicht auf `.service`-Dateien. Untersuche `.timer`-Units, Units auf Benutzerebene und **transiente Units**, die zur Laufzeit erstellt werden.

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

Transiente Units werden leicht übersehen, weil `/run/systemd/transient/` **nicht persistent** ist. Wenn Sie ein Live-Abbild erstellen, sichern Sie es vor dem Herunterfahren.

### <span class="translation-source-anchor" id="kernel-modules"></span>Kernelmodule

Linux-Kernelmodule werden häufig von Malware als Rootkit-Komponenten genutzt und beim Systemstart geladen. Zu den für diese Module wichtigen Verzeichnissen und Dateien gehören:

- **/lib/modules/$(uname -r)**: Enthält Module für die laufende Kernelversion.
- **/etc/modprobe.d**: Enthält Konfigurationsdateien zur Steuerung des Ladens von Modulen.
- **/etc/modprobe** und **/etc/modprobe.conf**: Dateien für globale Moduleinstellungen.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Weitere Autostart-Orte

Linux verwendet verschiedene Dateien, um beim Anmelden eines Benutzers automatisch Programme auszuführen. Auch Malware kann sich dort verbergen:

- **/etc/profile.d/**\*, **/etc/profile** und **/etc/bash.bashrc**: Werden bei der Anmeldung jedes Benutzers ausgeführt.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** und **\~/.config/autostart**: Benutzerspezifische Dateien, die bei der Anmeldung des jeweiligen Benutzers ausgeführt werden.
- **/etc/rc.local**: Wird ausgeführt, nachdem alle Systemdienste gestartet wurden, und markiert das Ende des Übergangs in eine Mehrbenutzerumgebung.

## <span class="translation-source-anchor" id="examine-logs"></span>Logs untersuchen

Linux-Systeme erfassen Benutzeraktivitäten und Systemereignisse in verschiedenen Logdateien. Diese Logs sind entscheidend, um unbefugte Zugriffe, Malware-Infektionen und andere Sicherheitsvorfälle zu erkennen.<sup>[[2]](#references)</sup> Zu den wichtigen Logdateien gehören:

- **/var/log/syslog** (Debian) oder **/var/log/messages** (RedHat): Erfassen systemweite Meldungen und Aktivitäten.
- **/var/log/auth.log** (Debian) oder **/var/log/secure** (RedHat): Erfassen Authentifizierungsversuche sowie erfolgreiche und fehlgeschlagene Anmeldungen.
  - Verwenden Sie `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log`, um relevante Authentifizierungsereignisse zu filtern.
- **/var/log/boot.log**: Enthält Meldungen zum Systemstart.
- **/var/log/maillog** oder **/var/log/mail.log**: Protokollieren Aktivitäten des E-Mail-Servers und sind nützlich, um E-Mail-bezogene Dienste nachzuverfolgen.
- **/var/log/kern.log**: Speichert Kernelmeldungen, einschließlich Fehlern und Warnungen.
- **/var/log/dmesg**: Enthält Meldungen von Gerätetreibern.
- **/var/log/faillog**: Erfasst fehlgeschlagene Anmeldeversuche und hilft bei der Untersuchung von Sicherheitsverletzungen.
- **/var/log/cron**: Protokolliert die Ausführung von Cron-Jobs.
- **/var/log/daemon.log**: Erfasst Aktivitäten von Hintergrunddiensten.
- **/var/log/btmp**: Dokumentiert fehlgeschlagene Anmeldeversuche.
- **/var/log/httpd/**: Enthält Fehler- und Zugriffslogs von Apache HTTPD.
- **/var/log/mysqld.log** oder **/var/log/mysql.log**: Protokollieren Aktivitäten der MySQL-Datenbank.
- **/var/log/xferlog**: Erfasst FTP-Dateiübertragungen.
- **/var/log/**: Prüfen Sie hier immer, ob unerwartete Logs vorhanden sind.

> [!TIP]
> Linux-Systemlogs und Audit-Subsysteme können bei einem Einbruch oder Malware-Vorfall deaktiviert oder gelöscht werden. Da Logs auf Linux-Systemen in der Regel einige der nützlichsten Informationen über bösartige Aktivitäten enthalten, löschen Eindringlinge sie regelmäßig. Achten Sie deshalb bei der Untersuchung verfügbarer Logdateien auf Lücken oder Einträge in falscher Reihenfolge, die auf eine Löschung oder Manipulation hindeuten könnten.

### Journald-Triage (`journalctl`)

Auf modernen Linux-Hosts ist das **systemd-Journal** in der Regel die wertvollste Quelle für **die Ausführung von Diensten**, **Authentifizierungsereignisse**, **Paketoperationen** und **Kernel- und Userspace-Meldungen**. Versuchen Sie während der Live-Analyse, sowohl das **persistente** Journal (`/var/log/journal/`) als auch das **Laufzeit-Journal** (`/run/log/journal/`) zu sichern, da kurzzeitige Aktivitäten eines Angreifers möglicherweise nur in Letzterem vorhanden sind.<sup>[[5]](#references)</sup>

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

Nützliche Journal-Felder für die Triage sind `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` und `MESSAGE`. Wenn journald ohne persistente Speicherung konfiguriert wurde, sind unter `/run/log/journal/` nur neuere Daten zu erwarten.

### <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Triage des Audit-Frameworks (`auditd`)

Wenn `auditd` aktiviert ist, verwenden Sie es bevorzugt, wenn Sie eine **Zuordnung zu Prozessen** für Dateiänderungen, Befehlsausführungen, Anmeldeaktivitäten oder Paketinstallationen benötigen.<sup>[[6]](#references)</sup>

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

Wenn Regeln mit Schlüsseln bereitgestellt wurden, nutze diese als Ausgangspunkt, anstatt rohe Logs mit grep zu durchsuchen:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

**Linux führt für jeden Benutzer einen Befehlsverlauf**, der an folgenden Orten gespeichert wird:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_history

Außerdem liefert der Befehl `last -Faiwx` eine Liste der Benutzeranmeldungen. Prüfe sie auf unbekannte oder unerwartete Anmeldungen.

Prüfe Dateien, die zusätzliche Berechtigungen gewähren können:

- Prüfe `/etc/sudoers` auf unerwartete Berechtigungen, die Benutzern möglicherweise gewährt wurden.
- Prüfe `/etc/sudoers.d/` auf unerwartete Berechtigungen, die Benutzern möglicherweise gewährt wurden.
- Untersuche `/etc/groups`, um ungewöhnliche Gruppenzugehörigkeiten oder Berechtigungen zu erkennen.
- Untersuche `/etc/passwd`, um ungewöhnliche Gruppenzugehörigkeiten oder Berechtigungen zu erkennen.

Einige Anwendungen erstellen außerdem eigene Protokolle:

- **SSH**: Untersuche _\~/.ssh/authorized_keys_ und _\~/.ssh/known_hosts_ auf nicht autorisierte Remote-Verbindungen.
- **Gnome Desktop**: Sieh in _\~/.recently-used.xbel_ nach Dateien, auf die kürzlich über Gnome-Anwendungen zugegriffen wurde.
- **Firefox/Chrome**: Prüfe Browserverlauf und Downloads in _\~/.mozilla/firefox_ oder _\~/.config/google-chrome_ auf verdächtige Aktivitäten.
- **VIM**: Prüfe _\~/.viminfo_ auf Nutzungsdetails wie aufgerufene Dateipfade und den Suchverlauf.
- **Open Office**: Prüfe, auf welche Dokumente kürzlich zugegriffen wurde, da dies auf kompromittierte Dateien hindeuten kann.
- **FTP/SFTP**: Prüfe die Protokolle in _\~/.ftp_history_ oder _\~/.sftp_history_ auf möglicherweise nicht autorisierte Dateiübertragungen.
- **MySQL**: Untersuche _\~/.mysql_history_ auf ausgeführte MySQL-Abfragen, die möglicherweise nicht autorisierte Datenbankaktivitäten offenlegen.
- **Less**: Analysiere _\~/.lesshst_ auf den Nutzungsverlauf, einschließlich angesehener Dateien und ausgeführter Befehle.
- **Git**: Untersuche _\~/.gitconfig_ und die _.git/logs_ von Projekten auf Änderungen an Repositories.

### <span class="translation-source-anchor" id="usb-logs"></span>USB-Protokolle

[**usbrip**](https://github.com/snovvcrash/usbrip) ist ein kleines, vollständig in Python 3 geschriebenes Programm, das Linux-Protokolldateien (`/var/log/syslog*` oder `/var/log/messages*`, je nach Distribution) auswertet, um Tabellen zum Verlauf von USB-Ereignissen zu erstellen.

Es ist interessant, **alle verwendeten USB-Geräte zu kennen**, und noch nützlicher ist es, eine Liste autorisierter USB-Geräte zu haben, um „Regelverstöße“ zu finden (die Verwendung von USB-Geräten, die nicht auf dieser Liste stehen).

### Installation

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Beispiele

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Weitere Beispiele und Informationen im GitHub-Repository: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Benutzerkonten und Anmeldeaktivitäten überprüfen

Untersuchen Sie _**/etc/passwd**_, _**/etc/shadow**_ und die **Sicherheitsprotokolle** auf ungewöhnliche Namen oder Konten, die kurz vor oder nach bekannten unbefugten Aktivitäten erstellt oder verwendet wurden. Prüfen Sie auch, ob es zu Sudo-Brute-Force-Angriffen gekommen sein könnte.\
Überprüfen Sie außerdem Dateien wie _**/etc/sudoers**_ und _**/etc/groups**_ auf unerwartete Berechtigungen, die Benutzern erteilt wurden.\
Suchen Sie schließlich nach Konten mit **keinen Passwörtern** oder **leicht zu erratenden** Passwörtern.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Dateisystem untersuchen

### <span class="translation-source-anchor" id="analyse-von-dateisystemstrukturen-bei-der-malware-untersuchung"></span><span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Dateisystemstrukturen bei der Untersuchung von Malware analysieren

Bei der Untersuchung von Malware-Vorfällen ist die Struktur des Dateisystems eine wichtige Informationsquelle: Sie gibt sowohl Aufschluss über den Ablauf der Ereignisse als auch über den Inhalt der Malware. Malware-Autoren entwickeln jedoch Techniken, die diese Analyse erschweren, etwa indem sie Dateizeitstempel verändern oder das Dateisystem nicht zur Datenspeicherung verwenden.<sup>[[1]](#references)</sup>

Um diesen Anti-Forensik-Methoden entgegenzuwirken, ist es wichtig, Folgendes zu tun:

- **Eine gründliche Timeline-Analyse durchführen** – mit Tools wie **Autopsy** zur Visualisierung zeitlicher Ereignisabläufe oder mit `mactime` aus dem **Sleuth Kit** für detaillierte Timeline-Daten.
- **Unerwartete Skripte untersuchen**, die sich im $PATH des Systems befinden, darunter möglicherweise Shell- oder PHP-Skripte, die von Angreifern verwendet werden.
- **`/dev` auf untypische Dateien untersuchen**, da sich dort üblicherweise spezielle Dateien befinden, aber auch Dateien mit Bezug zu Malware abgelegt sein können.
- **Nach versteckten Dateien oder Verzeichnissen suchen**, deren Namen beispielsweise „.. “ (Punkt Punkt Leerzeichen) oder „..^G“ (Punkt Punkt Strg-G) lauten und die schädliche Inhalte verbergen könnten.
- **Setuid-Root-Dateien identifizieren** – mit dem Befehl: `find / -user root -perm -04000 -print` Dadurch werden Dateien mit erhöhten Berechtigungen gefunden, die Angreifer missbrauchen könnten.
- **Löschzeitstempel in Inode-Tabellen überprüfen**, um massenhaftes Löschen von Dateien zu erkennen, das möglicherweise auf Rootkits oder Trojaner hinweist.
- **Aufeinanderfolgende Inodes untersuchen**, nachdem eine schädliche Datei identifiziert wurde, um weitere schädliche Dateien in ihrer Nähe zu finden, da sie möglicherweise zusammen abgelegt wurden.
- **Gängige Verzeichnisse für Binärdateien überprüfen** (_/bin_, _/sbin_) und nach kürzlich geänderten Dateien suchen, da diese durch Malware verändert worden sein könnten.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Beachten Sie, dass ein **Angreifer** die **Zeit** **ändern** kann, um **Dateien** **legitim** erscheinen zu lassen, aber die **Inode** **nicht** verändern kann. Wenn Sie feststellen, dass eine **Datei** angibt, zur **gleichen Zeit** wie die übrigen Dateien im selben Ordner erstellt und verändert worden zu sein, die **Inode** aber **unerwartet größer** ist, dann **wurden die Zeitstempel dieser Datei verändert**.

### <span class="translation-source-anchor" id="schnelle-auf-inodes-fokussierte-triage"></span><span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Schnelle Triage mit Schwerpunkt auf Inodes

Wenn Sie Anti-Forensik vermuten, führen Sie diese Inode-bezogenen Prüfungen frühzeitig durch:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Wenn sich ein verdächtiger Inode auf einem EXT-Dateisystemabbild oder -gerät befindet, untersuche die Inode-Metadaten direkt:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Nützliche Felder:
- **Links**: Wenn `0`, verweist derzeit kein Verzeichniseintrag auf den Inode.
- **dtime**: Löschzeitstempel, der gesetzt wird, wenn die Verknüpfung des Inodes aufgehoben wurde.
- **ctime/mtime**: Hilft, Änderungen an Metadaten und Inhalten mit dem zeitlichen Ablauf des Vorfalls in Verbindung zu bringen.

### <span class="translation-source-anchor" id="capabilities-xattrs-und-auf-preload-basierende-userland-rootkits"></span><span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capabilities, xattrs und Preload-basierte Userland-Rootkits

Moderne Persistenzmechanismen unter Linux vermeiden oft auffällige `setuid`-Binärdateien und missbrauchen stattdessen **Datei-Capabilities**, **erweiterte Attribute** und den dynamischen Loader.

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

Achte besonders auf Bibliotheken, die aus **beschreibbaren** Pfaden wie `/tmp`, `/dev/shm`, `/var/tmp` oder ungewöhnlichen Orten unter `/usr/local/lib` geladen werden. Prüfe außerdem Binärdateien mit Capabilities, die nicht zu regulär verwalteten Paketen gehören, und gleiche die Ergebnisse mit denen der Paketüberprüfung ab (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="vergleich-von-dateien-verschiedener-dateisystemversionen"></span><span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Dateien aus verschiedenen Dateisystemversionen vergleichen

### <span class="translation-source-anchor" id="zusammenfassung-des-versionsvergleichs-von-dateisystemen"></span><span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Zusammenfassung des Vergleichs von Dateisystemversionen

Um Dateisystemversionen zu vergleichen und Änderungen genau zu bestimmen, verwenden wir vereinfachte `git diff`-Befehle:<sup>[[3]](#references)</sup>

- **Um neue Dateien zu finden**, vergleiche zwei Verzeichnisse:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Für geänderte Inhalte** Änderungen auflisten und dabei bestimmte Zeilen ignorieren:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Um gelöschte Dateien zu erkennen**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Filteroptionen** (`--diff-filter`) helfen dabei, die Anzeige auf bestimmte Änderungen einzugrenzen, etwa hinzugefügte (`A`), gelöschte (`D`) oder geänderte (`M`) Dateien.
  - `A`: Hinzugefügte Dateien
  - `C`: Kopierte Dateien
  - `D`: Gelöschte Dateien
  - `M`: Geänderte Dateien
  - `R`: Umbenannte Dateien
  - `T`: Typänderungen (z. B. von einer Datei zu einem symbolischen Link)
  - `U`: Dateien mit nicht zusammengeführten Änderungen
  - `X`: Unbekannte Dateien
  - `B`: Beschädigte Dateien

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Praxisleitfaden zur Malware-Forensik für Linux-Systeme: Leitfäden zur digitalen Forensik – Kapitel 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [Linux-Logs erklärt](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [git diff-Dokumentation – Option --diff-filter](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary – Patching für Persistenz: Wie sich die Linux-Malware DripDropper durch die Cloud bewegt](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Forensische Analyse von Linux-Journalen](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 – Auditierung des Systems](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [Sag Hallo zu Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [SQLite-FTS5-Erweiterung](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
