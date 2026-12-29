# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Linux-Protokollanalyse (syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Verwenden Sie dieses Kapitel für Linux-System- und Authentifizierungsprotokolle, kopierte systemd-Journale, Audit-Datensätze, Befehlsverläufe und den Verlauf von USB-Ereignissen. Für die Erfassung auf einem aktiven Host, Arbeitsspeicher, Dateisystembeweise und die Suche nach Rootkits verwenden Sie [Linux-Forensik](linux-forensics.md#initial-information-gathering).

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>System- und Authentifizierungsprotokolldateien

Linux-Systeme protokollieren Benutzeraktivitäten und Systemereignisse in verschiedenen Protokolldateien. Diese Protokolle sind entscheidend, um unbefugten Zugriff, Malware-Infektionen und andere Sicherheitsvorfälle zu erkennen.<sup>[[1]](#references)</sup> Zu den wichtigsten Protokolldateien gehören:

- **/var/log/syslog** (Debian) oder **/var/log/messages** (Red Hat): Erfasst systemweite Meldungen und Aktivitäten.
- **/var/log/auth.log** (Debian) oder **/var/log/secure** (Red Hat): Zeichnet erfolgreiche und fehlgeschlagene Authentifizierungsversuche auf.
  - Verwenden Sie `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log`, um relevante Authentifizierungsereignisse zu filtern.
- **/var/log/boot.log**: Enthält Meldungen zum Systemstart.
- **/var/log/maillog** oder **/var/log/mail.log**: Protokolliert die Aktivitäten des E-Mail-Servers und ist nützlich, um E-Mail-bezogene Dienste nachzuverfolgen.
- **/var/log/kern.log**: Speichert Kernelmeldungen, einschließlich Fehlern und Warnungen.
- **/var/log/dmesg**: Enthält Meldungen zu Gerätetreibern.
- **/var/log/faillog**: Zeichnet fehlgeschlagene Anmeldeversuche auf und unterstützt so Untersuchungen von Sicherheitsverletzungen.
- **/var/log/cron**: Protokolliert die Ausführung von Cron-Jobs.
- **/var/log/daemon.log**: Zeichnet Aktivitäten von Hintergrunddiensten auf.
- **/var/log/btmp**: Dokumentiert fehlgeschlagene Anmeldeversuche.
- **/var/log/httpd/**: Enthält Apache-HTTPD-Fehler- und Zugriffsprotokolle.
- **/var/log/mysqld.log** oder **/var/log/mysql.log**: Protokolliert Aktivitäten der MySQL-Datenbank.
- **/var/log/xferlog**: Zeichnet FTP-Dateiübertragungen auf.
- **/var/log/**: Prüfen Sie diesen Ordner stets auf unerwartete Protokolle.

> [!TIP]
> Linux-Systemprotokolle und Audit-Subsysteme können bei einem Eindringen oder Malware-Vorfall deaktiviert oder gelöscht werden. Da Linux-Systemprotokolle in der Regel einige der nützlichsten Informationen über bösartige Aktivitäten enthalten, löschen Angreifer sie regelmäßig. Daher ist es bei der Untersuchung verfügbarer Protokolldateien wichtig, auf Lücken oder Einträge in falscher Reihenfolge zu achten, die auf eine Löschung oder Manipulation hindeuten könnten.

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>Triage des systemd-Journals (`journalctl`)

Auf modernen Linux-Hosts ist das **systemd-Journal** in der Regel die wertvollste Quelle für **Dienstausführungen**, **Authentifizierungsereignisse**, **Paketoperationen** und **Kernel- und Userspace-Meldungen**. Versuchen Sie während der Live-Reaktion, sowohl das **persistente** Journal (`/var/log/journal/`) als auch das **Laufzeit-Journal** (`/run/log/journal/`) zu sichern, da kurzlebige Aktivitäten von Angreifern möglicherweise nur im Letzteren vorhanden sind.<sup>[[2]](#references)</sup>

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

Zu den nützlichen Journal-Feldern für die erste Analyse gehören `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` und `MESSAGE`. Wenn journald ohne persistenten Speicher konfiguriert wurde, sind unter `/run/log/journal/` nur aktuelle Daten zu erwarten.

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>Filtern, JSON-Export und Journalgröße

`journalctl` liest strukturierte Einträge aus `systemd-journald` und unterstützt das Filtern nach Boot, Priorität, Unit, UID und relativer Zeit. Kombinieren Sie diese Filter mit der JSON-Ausgabe, wenn Sie Beweise sichern oder vergleichen müssen; das Filtern allein beweist nicht, dass Protokolle nicht manipuliert wurden.<sup>[[4]](#references)[[5]](#references)</sup>

```bash
journalctl --list-boots                                #Enumerate boot IDs with timestamps
journalctl -b -1 -p err -o short-iso                   #Previous boot only, severity >= err
journalctl -u nginx.service --since="2025-06-01 01:00" --until="2025-06-01 02:00"
journalctl -u ssh.service -f | grep "Failed password"  #Live brute-force monitoring
journalctl _UID=0 --output=json-pretty --since "1 hour ago"
journalctl --disk-usage                               #Quickly show journal size
sudo journalctl --vacuum-size=1G --vacuum-time=7days   #Trim only after taking evidence
journalctl --no-pager --since="2025-06-01" --until="2025-06-10" > system_logs_2025-06-01_to_06-10.log
```

Verwenden Sie `--grep 'Invalid user' --case-sensitive` oder `-k` (nur Kernelmeldungen), wenn Sie die Filter eingrenzen müssen. Beachten Sie außerdem, dass sich die Selektoren `_PID`, `_SYSTEMD_UNIT`, `_HOSTNAME` und `_TRANSPORT` für gezielte Untersuchungen kombinieren lassen.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Erste Analyse mit dem Audit-Framework (`auditd`)

Wenn `auditd` aktiviert ist, sollten Sie es bevorzugt verwenden, wenn Sie eine **Zuordnung zu Prozessen** bei Dateiänderungen, Befehlsausführungen, Anmeldeaktivitäten oder Paketinstallationen benötigen.<sup>[[3]](#references)</sup>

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

Wenn Regeln mit Schlüsseln eingerichtet wurden, gehen Sie von diesen aus, statt die Rohprotokolle zu durchsuchen:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>Benutzer- und Anwendungsverlauf

**Linux führt für jeden Benutzer einen Befehlsverlauf**, der an folgenden Orten gespeichert wird:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_Verlauf

Der Befehl `last -Faiwx` zeigt außerdem eine Liste der Benutzeranmeldungen an. Prüfen Sie sie auf unbekannte oder unerwartete Anmeldungen.

Prüfen Sie Dateien, die zusätzliche Berechtigungen gewähren können:

- Prüfen Sie `/etc/sudoers` auf unerwartete Benutzerberechtigungen, die möglicherweise gewährt wurden.
- Prüfen Sie `/etc/sudoers.d/` auf unerwartete Benutzerberechtigungen, die möglicherweise gewährt wurden.
- Prüfen Sie `/etc/groups`, um ungewöhnliche Gruppenzugehörigkeiten oder Berechtigungen zu erkennen.
- Prüfen Sie `/etc/passwd`, um ungewöhnliche Gruppenzugehörigkeiten oder Berechtigungen zu erkennen.

Einige Anwendungen erzeugen auch eigene Protokolle:

- **SSH**: Untersuchen Sie _\~/.ssh/authorized_keys_ und _\~/.ssh/known_hosts_ auf nicht autorisierte Remote-Verbindungen.
- **Gnome Desktop**: Prüfen Sie _\~/.recently-used.xbel_ auf Dateien, auf die kürzlich über Gnome-Anwendungen zugegriffen wurde.
- **Firefox/Chrome**: Prüfen Sie den Browserverlauf und die Downloads unter _\~/.mozilla/firefox_ oder _\~/.config/google-chrome_ auf verdächtige Aktivitäten.
- **VIM**: Prüfen Sie _\~/.viminfo_ auf Nutzungsdetails, etwa aufgerufene Dateipfade und den Suchverlauf.
- **Open Office**: Prüfen Sie, ob kürzlich auf Dokumente zugegriffen wurde, was auf kompromittierte Dateien hindeuten könnte.
- **FTP/SFTP**: Prüfen Sie die Protokolle unter _\~/.ftp_history_ oder _\~/.sftp_history_ auf möglicherweise nicht autorisierte Dateiübertragungen.
- **MySQL**: Untersuchen Sie _\~/.mysql_history_ auf ausgeführte MySQL-Abfragen, die möglicherweise nicht autorisierte Datenbankaktivitäten offenlegen.
- **Less**: Analysieren Sie _\~/.lesshst_ auf den Nutzungsverlauf, einschließlich angesehener Dateien und ausgeführter Befehle.
- **Git**: Untersuchen Sie _\~/.gitconfig_ und _.git/logs_ des Projekts auf Änderungen an Repositories.

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>USB-Ereignisverlauf (`usbrip`)

[**usbrip**](https://github.com/snovvcrash/usbrip) ist ein kleines, vollständig in Python 3 geschriebenes Programm, das Linux-Protokolldateien (`/var/log/syslog*` oder `/var/log/messages*`, je nach Distribution) auswertet, um Tabellen zum USB-Ereignisverlauf zu erstellen.

Es ist interessant, **alle verwendeten USB-Geräte zu kennen** . Noch nützlicher ist es, wenn Sie über eine Liste autorisierter USB-Geräte verfügen, um „Verstöße“ zu erkennen (die Verwendung von USB-Geräten, die nicht in dieser Liste enthalten sind).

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

Weitere Beispiele und Informationen finden Sie auf GitHub: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Linux-Protokolle erklärt](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Forensische Analyse von Linux-Journalen](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 – Überwachung des Systems](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [So verwenden Sie den Befehl journalctl zum Anzeigen von Linux-Protokollen](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) – Linux-Handbuchseite](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
