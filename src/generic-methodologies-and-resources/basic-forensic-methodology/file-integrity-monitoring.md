# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>Dateiintegritätsüberwachung

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>Grundlage

Eine Baseline besteht darin, einen Snapshot bestimmter Teile eines Systems zu erstellen, um **ihn mit einem künftigen Zustand zu vergleichen und Änderungen hervorzuheben**.

So können Sie beispielsweise den Hash jeder Datei des Dateisystems berechnen und speichern, um herauszufinden, welche Dateien geändert wurden.\
Das lässt sich auch für angelegte Benutzerkonten, laufende Prozesse, laufende Dienste und alles andere tun, was sich kaum oder gar nicht ändern sollte.

Eine **nützliche Baseline** erfasst normalerweise mehr als nur einen Hashwert: Auch Berechtigungen, Eigentümer, Gruppe, Zeitstempel, Inode, Symlink-Ziel, ACLs und ausgewählte erweiterte Attribute sollten nachverfolgt werden.<sup>[[4]](#references)</sup> Aus Sicht der Bedrohungssuche hilft dies, **Manipulationen ausschließlich an Berechtigungen**, **atomaren Dateiaustausch** und **Persistenz durch geänderte Dienst-/Unit-Dateien** zu erkennen – selbst wenn sich der Inhalts-Hash nicht als Erstes ändert.

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>Dateiintegritätsüberwachung

Die Dateiintegritätsüberwachung (FIM) ist eine wichtige Sicherheitstechnik, die IT-Umgebungen und Daten schützt, indem sie Änderungen an Dateien nachverfolgt. Sie kombiniert üblicherweise:<sup>[[1]](#references)[[3]](#references)</sup>

1. **Baseline-Vergleich:** Metadaten und kryptografische Prüfsummen (vorzugsweise `SHA-256` oder besser) für künftige Vergleiche speichern.
2. **Echtzeitbenachrichtigungen:** Betriebssystemeigene Datei-Ereignisse abonnieren, um zu erfahren, **welche Datei wann geändert wurde und idealerweise, welcher Prozess bzw. Benutzer darauf zugegriffen hat**.
3. **Regelmäßiger erneuter Scan:** Nach Neustarts, verlorenen Ereignissen, Ausfällen von Agents oder gezielten Aktivitäten zur Spurenbeseitigung erneut Gewissheit schaffen.

Bei der Bedrohungssuche ist FIM in der Regel nützlicher, wenn sie sich auf **Pfade mit hohem Schutzbedarf** konzentriert, etwa:

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- `systemd`-Units, Cron-Verzeichnisse, SSH-Material, PAM-Module, Web-Stammverzeichnisse
- Windows-Persistenzpfade, Dienst-Binärdateien, Dateien geplanter Aufgaben, Autostartordner
- Beschreibbare Container-Schichten und per Bind-Mount eingebundene Secrets/Konfigurationen

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>Echtzeit-Backends und blinde Flecken

### Linux

Das Erfassungs-Backend ist wichtig:<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify` / `fsnotify`**: einfach und weit verbreitet, aber die Überwachungslimits können ausgeschöpft werden, und manche Sonderfälle werden übersehen.
- **`auditd` / Audit-Framework**: besser geeignet, wenn Sie wissen müssen, **wer die Datei geändert hat** (Login-UID, Prozess-ID und Prozessname).
- **`eBPF` / `kprobes`**: neuere Optionen, die von modernen FIM-Stacks verwendet werden, um Ereignisse anzureichern und einige betriebliche Probleme herkömmlicher `inotify`-Deployments zu verringern.

Einige praktische Fallstricke:<sup>[[1]](#references)[[5]](#references)</sup>

- Wenn ein Programm eine Datei durch `write temp -> rename` **ersetzt** , ist die Überwachung der Datei selbst möglicherweise nicht mehr sinnvoll. **Überwachen Sie das übergeordnete Verzeichnis**, nicht nur die Datei.
- Auf `inotify` basierende Collector können bei **riesigen Verzeichnisbäumen**, **Aktivitäten mit Hardlinks** oder nach dem **Löschen einer überwachten Datei** Ereignisse übersehen oder beeinträchtigt werden.
- Sehr große rekursive Überwachungssätze können unbemerkt fehlschlagen, wenn `fs.inotify.max_user_watches`, `max_user_instances` oder `max_queued_events` zu niedrig eingestellt sind.
- Bei der Überwachung auf Basis von `inotify` sind Netzwerkdateisysteme ein blinder Fleck, da Änderungen aus der Ferne nicht gemeldet werden.

Beispiel für eine Basiskonfiguration und deren Überprüfung mit AIDE:<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

Beispiel für eine `osquery`-FIM-Konfiguration mit Fokus auf Persistenzpfade von Angreifern:<sup>[[1]](#references)</sup>

```json
{
  "schedule": {
    "fim": {
      "query": "SELECT * FROM file_events;",
      "interval": 300,
      "removed": false
    }
  },
  "file_paths": {
    "etc": ["/etc/%%"],
    "systemd": ["/etc/systemd/system/%%", "/usr/lib/systemd/system/%%"],
    "ssh": ["/root/.ssh/%%", "/home/%/.ssh/%%"]
  }
}
```

Wenn Sie **Prozesszuordnung** statt nur Änderungen auf Pfadebene benötigen, bevorzugen Sie auditgestützte Telemetrie wie `osquery` `process_file_events` oder den `whodata`-Modus von Wazuh.<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring`: Syscall-Telemetrie ist keine FIM

Unter modernen Linux-Systemen ist die Überwachung von `openat(2)`, `write(2)` oder anderen Syscall-Einstiegspunkten **nicht gleichbedeutend mit der Überwachung des resultierenden Dateisystemvorgangs**. Der Proof of Concept **Curing** aus dem Jahr 2025 reihte Datei- und Netzwerkanfragen über `io_uring` ein. Daher ging Prozess-Telemetrie bei Produkten oder Richtlinien verloren, die nur an die entsprechenden Syscall-Einstiegspunkte einzelner Vorgänge angehängt waren. Bei denselben Tests erkannte eine pfadbezogene FIM-Komponente weiterhin Dateiänderungen. Das zeigt, dass es sich um einen **blinden Fleck aufgrund der Platzierung von Hooks** handelt, nicht um eine Umgehung von Berechtigungen oder eine Möglichkeit, jedes FIM-Backend auszutricksen.<sup>[[10]](#references)</sup>

Wenn Sie einen Sensor validieren, ändern Sie dieselbe Canary-Datei über mehrere Wege: normales `write`, `mmap` + `msync`, `truncate`, `sendfile`/`copy_file_range`, atomarer Austausch und `io_uring`. Prüfen Sie nicht nur, ob eine Abweichung des endgültigen Hashwerts erkannt wird, sondern auch, ob im Ereignis der verantwortliche Prozess, Container/Cgroup, im Namespace sichtbare Pfad, Inode und das Umbenennungspaar erhalten bleiben. Ein fehlendes Echtzeitereignis, auf das eine Abweichung beim periodischen Scan folgt, muss als **Telemetrieverlust** behandelt werden und nicht als routinemäßige, unerklärte Änderung.<sup>[[10]](#references)[[11]](#references)</sup>

Bei der Überwachung auf eBPF-Basis sollten Sie gängige Kernel-Durchsetzungspunkte gegenüber einer Liste von Syscall-Einstiegsprobes bevorzugen. Beispielsweise verwendet die Dateizugriffsrichtlinie von Tetragon `security_file_permission`, um gewöhnliche E/A, `sendfile`, `copy_file_range`, AIO und `io_uring` abzudecken. Speicherabbildungen werden separat über `security_mmap_file` und Größenänderungen über `security_path_truncate` abgedeckt. Dies veranschaulicht auch, warum ein einzelner Hook selten eine vollständige Abdeckung bietet.<sup>[[11]](#references)</sup>

### Windows

Unter Windows ist FIM leistungsfähiger, wenn Sie **Änderungsjournale** mit **hochauflösender Prozess-/Datei-Telemetrie** kombinieren:<sup>[[6]](#references)[[7]](#references)</sup>

- Das **NTFS-USN-Journal** bietet ein persistentes, volumenbezogenes Protokoll von Dateiänderungen.
- **Sysmon-Ereignis-ID 11** ist nützlich, um Dateierstellungen und -überschreibungen zu erfassen.
- **Sysmon-Ereignis-ID 2** hilft bei der Erkennung von **Timestomping**.
- **Sysmon-Ereignis-ID 15** ist nützlich für **benannte alternative Datenströme (ADS)** , etwa `Zone.Identifier` oder verborgene Payload-Datenströme.

Beispiele für eine schnelle USN-Triage:<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

Weitere Ideen zu forensischen Gegenmaßnahmen rund um **Zeitstempelmanipulation**, **ADS-Missbrauch** und **USN-Manipulation** finden Sie unter [Anti-Forensische Techniken](anti-forensic-techniques.md).

### <span class="translation-source-anchor" id="containers"></span>Container

Container-FIM verfehlt häufig den tatsächlichen Schreibpfad. Bei Docker `overlay2` kombiniert das Container-Dateisystem schreibgeschützte `lowerdir`-Ebenen des Images mit einer beschreibbaren **oberen Ebene** (`upperdir`/`diff`); Schreibvorgänge an Image-Dateien werden in diese obere Ebene kopiert.<sup>[[8]](#references)</sup> Daher:

- Die Überwachung ausschließlich von Pfaden **innerhalb** eines kurzlebigen Containers erfasst möglicherweise keine Änderungen, nachdem der Container neu erstellt wurde.
- Die Überwachung des **Host-Pfads** , der der beschreibbaren Ebene zugrunde liegt, oder des betreffenden per Bind-Mount eingebundenen Volumes ist oft nützlicher.
- FIM auf Image-Ebenen unterscheidet sich von FIM auf dem Dateisystem des laufenden Containers.

Informationen zu Snapshot-Vergleichen während einer Untersuchung finden Sie unter [Analyse von Änderungen an Docker-Containern und -Images](docker-forensics.md#container-modification).

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>Auf Angreifer ausgerichtete Hunting-Hinweise

- Verfolgen Sie **Dienstdefinitionen** und **Aufgabenplaner** genauso sorgfältig wie Binärdateien. Angreifer erreichen Persistenz oft, indem sie eine Unit-Datei, einen Cron-Eintrag oder eine Aufgaben-XML-Datei ändern, statt `/bin/sshd` zu patchen.
- Ein Inhalts-Hash allein reicht nicht aus. Viele Kompromittierungen zeigen sich zuerst durch **Abweichungen bei Eigentümer, Modus, erweiterten Attributen oder ACLs**.
- Wenn Sie einen fortgeschrittenen Angriff vermuten, tun Sie beides: **FIM in Echtzeit** für aktuelle Aktivitäten und einen **Vergleich mit einer Offline-Baseline** von vertrauenswürdigen Medien.
- Wenn der Angreifer Root-Rechte oder Zugriff auf den Kernel hat, betrachten Sie den FIM-Agenten und seine Datenbank als nicht vertrauenswürdig. Speichern Sie Protokolle und Baselines nach Möglichkeit remote oder auf schreibgeschützten Medien.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Werkzeuge

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh-Dateiintegritätsüberwachung / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).<sup>[[3]](#references)</sup>
- [Modul zur Dateiintegrität von Elastic Auditbeat](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Dateiintegritätsüberwachung mit osquery](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [Linux nachverfolgen: Anwendungsfall für die Dateiintegritätsüberwachung (Elastic)](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Wazuh-Dateiintegritätsüberwachung (Syscheck- und whodata-Modus)](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [AIDE-Handbuch, Version 0.16.2](https://aide.github.io/doc/)
- [5] [Linux-Handbuchseite zu inotify(7)](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [OverlayFS-Speichertreiber](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Erweiterte Einstellungen für Wazuh FIM](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [io_uring-Rootkit umgeht Linux-Sicherheitstools (ARMO)](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [Dateizugriff über Dateinamen: synchrone, asynchrone, gemappte und Trunkierungspfade abdecken (Tetragon)](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
