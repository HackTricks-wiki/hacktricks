# <span class="translation-source-anchor" id="linux-forensics"></span>Linux-Forensik

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Nach Beweismitteln oder Aufgabe auswählen

| Beweis oder Aufgabe | Hier starten |
| --- | --- |
| Laufender Linux-Host | [Erste Informationsbeschaffung](#initial-information-gathering) |
| Unerwartete BPF-Programme oder -Maps | [eBPF-Telemetrie und Rootkit-Suche](#ebpf-telemetry-and-rootkit-hunting) |
| System- oder Authentifizierungsprotokolldateien | [Analyse von Linux-Protokollen](linux-log-analysis.md#system-and-authentication-log-files) |
| Systemd-Journale, live oder kopiert | [Journale sichern und offline untersuchen](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| Audit-Datensätze | [Zuordnung und schlüsselbasierte Suche mit auditd](linux-log-analysis.md#audit-framework-triage-auditd) |
| Systemaufruf-Trace eines Prozesses | [Erste Analyse mit strace, SQLite und FTS5](#syscall-trace-triage-with-sqlite-and-fts5) |
| Datenträgerabbild | [Vorab-Analyse eines Datenträgerabbilds](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Erste Informationsbeschaffung

### <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

Zunächst empfiehlt es sich, einen **USB-Stick** mit **bekanntermaßen zuverlässigen Binärdateien und Bibliotheken** bereitzuhalten (du kannst einfach Ubuntu nehmen und die Ordner _/bin_, _/sbin_, _/lib,_ und _/lib64_ kopieren), dann den USB-Stick einhängen, und die Umgebungsvariablen so ändern, dass diese Binärdateien verwendet werden:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Sobald du das System so konfiguriert hast, dass es zuverlässige und bekannte Binärdateien verwendet, kannst du mit dem **Zusammentragen einiger grundlegender Informationen** beginnen:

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

Bei der Erfassung der grundlegenden Informationen sollten Sie auf ungewöhnliche Dinge achten, wie etwa:

- **Root-Prozesse** laufen normalerweise mit niedrigen PIDs. Wenn Sie also einen Root-Prozess mit einer hohen PID finden, können Sie Verdacht schöpfen.
- Prüfen Sie die **registrierten Logins** von Benutzern ohne Shell in `/etc/passwd`
- Prüfen Sie **Passwort-Hashes** in `/etc/shadow` für Benutzer ohne Shell

### <span class="translation-source-anchor" id="memory-dump"></span>Speicherabbild

Um den Speicher des laufenden Systems zu erfassen, empfiehlt es sich, [**LiME**](https://github.com/504ensicsLabs/LiME) zu verwenden.\
Um es zu **kompilieren** , müssen Sie denselben **Kernel** verwenden, den auch der Rechner des Opfers nutzt.

> [!TIP]
> Beachten Sie, dass Sie **LiME oder irgendetwas anderes nicht** auf dem Rechner des Opfers installieren dürfen, da dies mehrere Änderungen daran vornehmen würde

Wenn Sie also über eine identische Ubuntu-Version verfügen, können Sie `apt-get install lime-forensics-dkms` verwenden\
In anderen Fällen müssen Sie [**LiME**](https://github.com/504ensicsLabs/LiME) von GitHub herunterladen und mit den passenden Kernel-Headern kompilieren. Um die **exakten Kernel-Header** des Opferrechners zu erhalten, können Sie einfach das Verzeichnis `/lib/modules/<kernel version>` auf Ihren Rechner **kopieren** und LiME anschließend damit **kompilieren** :

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME unterstützt 3 **Formate**:

- Raw (alle Segmente aneinandergefügt)
- Padded (wie Raw, jedoch mit Nullen in den passenden Bits)
- Lime (empfohlenes Format mit Metadaten

LiME kann auch verwendet werden, um das **Abbild über das Netzwerk zu senden** , anstatt es mit etwas wie `path=tcp:4444` auf dem System zu speichern

Fahren Sie mit der [Volatility-Betriebssystem-Symbole und -Profile](memory-dump-analysis/volatility-cheatsheet.md#os-profiles) fort, um das erfasste Abbild des Arbeitsspeichers zu analysieren.

### <span class="translation-source-anchor" id="disk-imaging"></span>Datenträgerabbild

#### <span class="translation-source-anchor" id="shutting-down"></span>Herunterfahren

Zunächst müssen Sie das **System herunterfahren**. Das ist nicht immer möglich, da es sich manchmal um einen Produktionsserver handelt, den sich das Unternehmen nicht leisten kann herunterzufahren.\
Es gibt **zwei Möglichkeiten** , das System herunterzufahren: ein **normales Herunterfahren** und ein Herunterfahren durch **„den Stecker ziehen“**. Beim ersten können die **Prozesse wie gewohnt beendet** und das **Dateisystem** **synchronisiert** werden. Dadurch erhält die mögliche **Malware** jedoch auch die Gelegenheit, **Beweise zu vernichten**. Beim „Steckerziehen“ kann es zu **einem gewissen Informationsverlust** kommen (es geht jedoch nicht viel verloren, da wir bereits ein Speicherabbild erstellt haben), und die **Malware hat keine Gelegenheit** , etwas dagegen zu unternehmen. Wenn Sie also **vermuten** , dass **Malware** vorhanden sein könnte, führen Sie einfach den Befehl **`sync`** **aus** und ziehen Sie den Stecker.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Ein Abbild des Datenträgers erstellen

Es ist wichtig zu beachten: **Bevor Sie Ihren Computer mit irgendetwas verbinden, das mit dem Fall zu tun hat**, müssen Sie sicherstellen, dass er **schreibgeschützt eingebunden** wird, damit keine Informationen verändert werden.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Vorabanalyse von Datenträgerabbildern

Ein Datenträgerabbild ohne zusätzliche Daten erstellen.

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

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Nach bekannter Malware suchen

### <span class="translation-source-anchor" id="modified-system-files"></span>Veränderte Systemdateien

Linux bietet Tools zur Überprüfung der Integrität von Systemkomponenten – entscheidend, um potenziell problematische Dateien aufzuspüren.<sup>[[1]](#references)</sup>

- **RedHat-basierte Systeme**: Verwenden Sie `rpm -Va` für eine umfassende Überprüfung.
- **Debian-basierte Systeme**: Führen Sie zunächst `dpkg --verify` aus, gefolgt von `debsums | grep -v "OK$"` (nach der Installation von `debsums` mit `apt-get install debsums`), um mögliche Probleme zu erkennen.

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>eBPF-Telemetrie und Rootkit-Suche

Die Rootkit-Forschung hat sowohl eBPF-basierte Implantate wie TripleCross als auch BPF-basierte Hintertüren wie BPFDoor-Varianten nachgewiesen. Behandeln Sie unerwartete BPF-Programme, -Anhänge oder -Maps als Ansatzpunkte für Untersuchungen und nicht als Beweis für eine Kompromittierung.<sup>[[8]](#references)[[9]](#references)</sup> Erstellen Sie mit `bpftool` oder `eBPFmon` eine Baseline für autorisierte Systeme: `bpftool` kann Programme und Maps auflisten, Programmanweisungen ausgeben und unterstützte Funktionen abfragen; eBPFmon stellt diese Informationen in einer TUI dar.<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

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

Vergleichen Sie die Ausgabe von `bpftool` mit den erwarteten NIC-/cgroup-Anbindungen. Ein plötzlich auftretendes `xdp`- oder `kprobe`-Programm, das einem nicht genehmigten PID gehört, ist ein Ansatzpunkt für Untersuchungen, aber kein schlüssiger Beweis für eine injizierte Payload.<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Malware-/Rootkit-Detektoren

Lesen Sie die folgende Seite, um mehr über Tools zu erfahren, mit denen sich Malware finden lässt:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Installierte Programme suchen

Um installierte Programme sowohl auf Debian- als auch auf RedHat-Systemen effektiv zu finden, sollten Sie Systemprotokolle und Datenbanken heranziehen und zusätzlich manuelle Prüfungen in gängigen Verzeichnissen durchführen.<sup>[[1]](#references)</sup>

- Prüfen Sie unter Debian _**`/var/lib/dpkg/status`**_ und _**`/var/log/dpkg.log`**_ , um Einzelheiten zu Paket- installationen abzurufen. Verwenden Sie `grep`, um nach bestimmten Informationen zu filtern.
- RedHat-Benutzer können die RPM-Datenbank mit `rpm -qa --root=/mntpath/var/lib/rpm` abfragen, um installierte Pakete aufzulisten.

Um Software zu finden, die manuell oder außerhalb dieser Paketverwaltungen installiert wurde, untersuchen Sie Verzeichnisse wie _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ und _**`/sbin`**_. Kombinieren Sie Verzeichnisauflistungen mit systemspezifischen Befehlen, um ausführbare Dateien zu identifizieren, die keinem bekannten Paket zugeordnet sind. So können Sie Ihre Suche auf alle installierten Programme ausweiten.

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

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Gelöschte, noch laufende Binärdateien wiederherstellen

Stell dir einen Prozess vor, der aus /tmp/exec ausgeführt und anschließend gelöscht wurde. Möglicherweise lässt er sich extrahieren

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Syscall-Trace-Triage mit SQLite und FTS5

Wenn ein Prozess noch läuft oder sich in einer Laborumgebung erneut ausführen lässt, kann **`strace`** schnell sein Verhalten aufzeichnen, ohne dass Kernel-Module oder vollständige EDR-Telemetrie erforderlich sind. Bei großen Traces solltest du vermeiden, das Rohprotokoll direkt zu lesen oder in ein LLM einzufügen: Speichere es in einer **SQLite** -Datenbank und frage nur die minimale Teilmenge ab, die du benötigst.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> Das Anhängen von `strace` verändert das Prozess-Timing und kann sich auf Race Conditions oder andere fragile Fehler auswirken. Wenn möglich, solltest du die Reproduktion auf einer Kopie oder einem Laborsystem durchführen.

### <span class="translation-source-anchor" id="capture"></span>Aufzeichnen

Für einen neuen Prozess:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Für einen laufenden Prozess:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Nützliche Optionen:

- `-ff`: Forks/Threads verfolgen und Ausgaben pro Prozess speichern
- `-ttt`: Zeitstempel im Epoch-Format für eine einfache zeitliche Korrelation
- `-yy`: Dateideskriptoren nach Möglichkeit den zugrunde liegenden Pfaden/Sockets zuordnen
- `-s 4096`: Verhindert die Kürzung langer Pfad- und Pufferargumente

### <span class="translation-source-anchor" id="normalize"></span>Normalisieren

Ein praktisches Schema besteht aus einer Zeile pro Syscall und einer Zeile pro Argument:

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

So muss man nicht versuchen, heterogene Syscall-Zeilen in einer einzigen breiten Tabelle zusammenzuführen, und Joins bleiben während der Triage vorhersehbar.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Textlastige Argumente mit FTS5 indizieren

Die naive Suche nach Pfaden mit `LIKE "%...%"` wird bei großen Traces sehr langsam. Erstelle einen FTS5-Index für Argumenttexte und durchsuche stattdessen diesen:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Beispiel: Dateiaktivitäten unter `/tmp` ermitteln, ohne jede Zeile zu durchsuchen:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>Untersuchungen mit aussagekräftigen Hinweisen

- **PATH-Hijacking / gefälschtes sudo**: Suche nach Schreibvorgängen sowie Aktivitäten mit `chmod`/`rename` unter `~/.local/bin/` und korreliere sie anschließend mit späteren `execve`-Aufrufen von Namen, die auf erhöhte Rechte hindeuten, etwa `sudo`.
- **TOCTOU bei temporären Dateien**: Verfolge denselben Pfad `/tmp/...` über `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` und `execve`, um Lücken zwischen Prüfung und Verwendung zu identifizieren.
- **Ursache eines Absturzes**: Korreliere ein `mmap` einer Datei mit Schreibvorgängen oder einer Kürzung derselben Inode bzw. desselben Pfads durch einen anderen Prozess und untersuche anschließend die Signal-/Exit-Sequenz auf `SIGBUS`.
- **Wiederherstellung von Netzwerkzielen**: Filtern Sie `connect`, `sendto`, `sendmsg`, `recvfrom` und socketbezogene Argumente, um IP-Adressen und Ports der Kommunikationspartner zu ermitteln.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>LLM-gestützte Trace-Analyse

Wenn Sie ein LLM zur Unterstützung einsetzen möchten, stellen Sie ihm einen **schreibgeschützten** SQLite-Zugriff bereit und geben Sie ihm das vollständige Schema. Lassen Sie es direkt SQL-Abfragen ausführen, anstatt die Datenbank hinter eng gefassten Hilfsfunktionen zu verbergen. Das funktioniert bei Joins, zeitlicher Korrelation und FTS-Abfragen in der Regel besser.

Praktische Regeln:

- Halten Sie die Datenbank schreibgeschützt, zum Beispiel mit `sqlite3 'file:trace.db?mode=ro'`.
- Geben Sie dem Modell Beispiele für gültige `JOIN`- und `FTS5 MATCH`-Abfragen.
- Fügen Sie **keine** rohen `strace`-Protokolle mit mehreren GB in den Prompt ein.
- Stellen Sie gezielte Fragen, zum Beispiel:
  - „Liste die dauerhaften Dateien auf, die dieses Programm geschrieben hat.“
  - „Hat es ausführbare Dateien in PATH-Verzeichnissen erstellt oder ersetzt, die von Benutzern kontrolliert werden?“
  - „Erkläre, warum dieser Trace mit SIGBUS endet.“

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Autostart-Verzeichnisse untersuchen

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

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Suche: Missbrauch von Cron/Anacron über 0anacron und verdächtige Stubs
Angreifer bearbeiten häufig den Stub 0anacron, der sich in jedem Verzeichnis /etc/cron.*/ befindet, um eine regelmäßige Ausführung sicherzustellen.<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Suche: Zurücksetzen der SSH-Härtung und Backdoor-Shells
Änderungen an sshd_config und den Shells von Systemkonten sind nach einer Kompromittierung häufig, um den Zugriff aufrechtzuerhalten.<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Suche: Cloud-C2-Marker (Dropbox/Cloudflare Tunnel)
- Dropbox-API-Beacons verwenden üblicherweise api.dropboxapi.com oder content.dropboxapi.com über HTTPS mit Bearer-Tokens im Authorization-Header.
  - Suchen Sie in Proxy-, Zeek- und NetFlow-Daten nach unerwartetem ausgehendem Dropbox-Datenverkehr von Servern.
- Cloudflare Tunnel (`cloudflared`) bietet ein alternatives C2 über ausgehende Verbindungen auf Port 443.<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Dienste

Pfade, unter denen Malware als Dienst installiert werden kann:

- **/etc/inittab**: Ruft Initialisierungsskripte wie rc.sysinit auf und leitet so die weitere Ausführung an Startskripte weiter.
- **/etc/rc.d/** und **/etc/rc.boot/**: Enthalten Skripte zum Starten von Diensten; letzteres Verzeichnis findet sich in älteren Linux-Versionen.
- **/etc/init.d/**: Wird in bestimmten Linux-Versionen wie Debian zum Speichern von Startskripten verwendet.
- Dienste können je nach Linux-Variante auch über **/etc/inetd.conf** oder **/etc/xinetd/** aktiviert werden.
- **/etc/systemd/system**: Ein Verzeichnis für Skripte des System- und Dienstmanagers.
- **/etc/systemd/system/multi-user.target.wants/**: Enthält Verknüpfungen zu Diensten, die in einem Mehrbenutzer-Runlevel gestartet werden sollen.
- **/usr/local/etc/rc.d/**: Für benutzerdefinierte Dienste oder Dienste von Drittanbietern.
- **\~/.config/autostart/**: Für benutzerspezifische Anwendungen, die automatisch gestartet werden; kann ein Versteck für auf Benutzer abzielende Malware sein.
- **/lib/systemd/system/**: Systemweit gültige Standard-Unit-Dateien, die von installierten Paketen bereitgestellt werden.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Aufspüren: systemd-Timer und transiente Units

Die Persistenz von systemd beschränkt sich nicht auf `.service`-Dateien. Untersuchen Sie `.timer`-Units, Units auf Benutzerebene und **transiente Units** , die zur Laufzeit erstellt werden.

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

Transiente Units werden leicht übersehen, da `/run/systemd/transient/` **nicht persistent** ist. Wenn Sie ein Live-Abbild erfassen, sichern Sie es vor dem Herunterfahren.

### <span class="translation-source-anchor" id="kernel-modules"></span>Kernelmodule

Linux-Kernelmodule, die häufig von Malware als Rootkit-Komponenten eingesetzt werden, werden beim Systemstart geladen. Zu den für diese Module wichtigen Verzeichnissen und Dateien gehören:

- **/lib/modules/$(uname -r)**: Enthält Module für die laufende Kernelversion.
- **/etc/modprobe.d**: Enthält Konfigurationsdateien zur Steuerung des Ladens von Modulen.
- **/etc/modprobe** und **/etc/modprobe.conf**: Dateien mit globalen Moduleinstellungen.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Weitere Autostartorte

Linux verwendet verschiedene Dateien, um Programme automatisch bei der Benutzeranmeldung auszuführen, die möglicherweise Malware enthalten:

- **/etc/profile.d/**\*, **/etc/profile** und **/etc/bash.bashrc**: Werden bei der Anmeldung beliebiger Benutzer ausgeführt.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** und **\~/.config/autostart**: Benutzerspezifische Dateien, die bei der jeweiligen Anmeldung ausgeführt werden.
- **/etc/rc.local**: Wird ausgeführt, nachdem alle Systemdienste gestartet wurden, und markiert das Ende des Übergangs zu einer Mehrbenutzerumgebung.

## <span class="translation-source-anchor" id="examine-logs"></span>Protokolle untersuchen

Informationen zu System- und Authentifizierungsprotokollen, journald, auditd, Befehls- und Anwendungshistorien sowie zum Verlauf von USB-Ereignissen finden Sie unter [Linux-Protokollanalyse](linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Benutzerkonten und Anmeldeaktivitäten überprüfen

Untersuchen Sie _**/etc/passwd**_, _**/etc/shadow**_ und **Sicherheitsprotokolle** auf ungewöhnliche Namen oder Konten, die in zeitlicher Nähe zu bekannten unbefugten Ereignissen angelegt und/oder verwendet wurden. Prüfen Sie außerdem auf mögliche Brute-Force-Angriffe auf sudo.\
Überprüfen Sie zudem Dateien wie _**/etc/sudoers**_ und _**/etc/groups**_ auf unerwartete Berechtigungen, die Benutzern erteilt wurden.\
Suchen Sie schließlich nach Konten mit **keinem Passwort** oder **leicht zu erratenden** Passwörtern.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Dateisystem untersuchen

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Analyse von Dateisystemstrukturen bei der Malware-Untersuchung

Bei der Untersuchung von Malware-Vorfällen ist die Struktur des Dateisystems eine wichtige Informationsquelle, die sowohl den Ablauf der Ereignisse als auch den Inhalt der Malware offenbart. Malware-Autoren entwickeln jedoch Techniken, um diese Analyse zu erschweren, etwa indem sie Dateizeitstempel ändern oder das Dateisystem zur Datenspeicherung umgehen.<sup>[[1]](#references)</sup>

Um diesen Anti-Forensik-Methoden entgegenzuwirken, ist Folgendes wichtig:

- **Führen Sie eine gründliche Zeitleistenanalyse durch** , und verwenden Sie Tools wie **Autopsy** zur Visualisierung von Ereigniszeitleisten oder **Sleuth Kits** `mactime` für detaillierte Zeitleistendaten.
- **Untersuchen Sie unerwartete Skripte** im $PATH des Systems, darunter möglicherweise Shell- oder PHP-Skripte, die von Angreifern verwendet werden.
- **Untersuchen Sie `/dev` auf ungewöhnliche Dateien**, da dieses Verzeichnis traditionell spezielle Dateien enthält, aber auch Malware-bezogene Dateien beherbergen kann.
- **Suchen Sie nach versteckten Dateien oder Verzeichnissen** mit Namen wie „.. “ (zwei Punkte und ein Leerzeichen) oder „..^G“ (zwei Punkte und Steuerzeichen G), die schädliche Inhalte verbergen könnten.
- **Ermitteln Sie setuid-root-Dateien** mit dem Befehl: `find / -user root -perm -04000 -print` Damit werden Dateien mit erweiterten Berechtigungen gefunden, die von Angreifern missbraucht werden könnten.
- **Überprüfen Sie Löschzeitstempel** in Inode-Tabellen, um umfangreiche Dateilöschungen zu erkennen, die möglicherweise auf Rootkits oder Trojaner hindeuten.
- **Untersuchen Sie aufeinanderfolgende Inodes** auf weitere schädliche Dateien in der Nähe eines identifizierten Fundes, da diese gemeinsam abgelegt worden sein könnten.
- **Überprüfen Sie gängige Verzeichnisse für Binärdateien** (_/bin_, _/sbin_) auf kürzlich geänderte Dateien, da diese von Malware verändert worden sein könnten.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Beachten Sie, dass ein **Angreifer** den **Zeitstempel** **ändern** kann, damit **Dateien** **legitim erscheinen**, aber er kann den **Inode** nicht **ändern**. Wenn eine **Datei** darauf hinweist, dass sie zur **gleichen Zeit** wie die übrigen Dateien im selben Ordner erstellt und geändert wurde, der **Inode** jedoch **unerwartet groß** ist, wurden die **Zeitstempel dieser Datei geändert**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Schnelle Triage mit Fokus auf Inodes

Wenn Sie Anti-Forensik vermuten, führen Sie frühzeitig diese Prüfungen mit Fokus auf Inodes durch:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Befindet sich ein verdächtiger Inode auf einem EXT-Dateisystemabbild oder -gerät, untersuchen Sie die Inode-Metadaten direkt:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Nützliche Felder:
- **Verknüpfungen**: Wenn der Wert `0` ist, verweist derzeit kein Verzeichniseintrag auf den Inode.
- **dtime**: Löschzeitstempel, der gesetzt wird, wenn der Inode entfernt wurde.
- **ctime/mtime**: helfen dabei, Änderungen an Metadaten und Inhalten mit dem Zeitverlauf des Vorfalls abzugleichen.

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capabilities, erweiterte Attribute und Userland-Rootkits auf Basis von Preloading

Moderne Linux-Persistenzmechanismen umgehen häufig offensichtliche `setuid`-Binärdateien und missbrauchen stattdessen **Datei-Capabilities**, **erweiterte Attribute** und den dynamischen Loader.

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

Achten Sie besonders auf Bibliotheken, auf die von **beschreibbaren** Pfaden wie `/tmp`, `/dev/shm`, `/var/tmp` oder ungewöhnlichen Speicherorten unter `/usr/local/lib` verwiesen wird. Prüfen Sie außerdem, ob Binärdateien mit Capabilities außerhalb der üblichen Paketverwaltung liegen, und gleichen Sie sie mit den Ergebnissen der Paketüberprüfung ab (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Dateien verschiedener Dateisystemversionen vergleichen

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Zusammenfassung zum Vergleich von Dateisystemversionen

Um Dateisystemversionen zu vergleichen und Änderungen genau zu ermitteln, verwenden wir vereinfachte `git diff`-Befehle:<sup>[[2]](#references)</sup>

- **Neue Dateien finden**: zwei Verzeichnisse vergleichen:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Geänderte Inhalte**: Änderungen auflisten und bestimmte Zeilen ignorieren:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Gelöschte Dateien erkennen**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Filteroptionen** (`--diff-filter`) helfen dabei, die Suche auf bestimmte Änderungen einzugrenzen, etwa hinzugefügte (`A`), gelöschte (`D`) oder geänderte (`M`) Dateien.
  - `A`: Hinzugefügte Dateien
  - `C`: Kopierte Dateien
  - `D`: Gelöschte Dateien
  - `M`: Geänderte Dateien
  - `R`: Umbenannte Dateien
  - `T`: Typänderungen (z. B. Datei zu symbolischem Link)
  - `U`: Nicht zusammengeführte Dateien
  - `X`: Unbekannte Dateien
  - `B`: Beschädigte Dateien

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Malware-Forensikleitfaden für Linux-Systeme: Leitfäden zur digitalen Forensik – Kapitel 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary – Patches für Persistenz: Wie die Linux-Malware DripDropper sich in der Cloud verbreitet](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [Begrüße Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [SQLite-FTS5-Erweiterung](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon: Ein neues Tool zum Erkunden und Interagieren mit eBPF-Anwendungen](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs: BPFdoor in Telekommunikationsnetzen](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [BPF-Dokumentation — Linux-Kernel-Dokumentation](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
