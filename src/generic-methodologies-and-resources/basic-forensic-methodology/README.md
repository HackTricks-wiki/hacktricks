# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Grundlegende forensische Methodik

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Nach Beweisart auswählen

Verwenden Sie den Abschnitt **Digitale Forensik** in der Buchnavigation oder wählen Sie einen Einstiegspunkt passend zu den Beweisen, die Ihnen bereits vorliegen. Die folgenden Abschnitte verweisen außerdem auf plattformspezifische Artefakte und Malware-Analysen.

| Beweis oder Aufgabe | Hier starten |
| --- | --- |
| Gerät oder Datenträgerabbild, das erstellt werden soll | [Datenträgerabbilder erstellen und überprüfen](image-acquisition-and-mount.md#acquisition) |
| Abbild, das zur Untersuchung eingebunden werden soll | [Abbilder einbinden und mit nicht vertrauenswürdigen Dateisystemen umgehen](image-acquisition-and-mount.md#mount) |
| Arbeitsspeicher eines Live-Systems erfassen | [Einstiegspunkte für die Arbeitsspeichererfassung je Plattform](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| Speicherabbild | [Analyse von Speicherabbildern und Volatility](memory-dump-analysis/README.md#volatility) |
| Kleines Speicherabbild eines Absturzes | [Untersuchung von Minidump-Absturzberichten](memory-dump-analysis/README.md#mini-dump-crash-report) |
| Netzwerkaufzeichnung | [PCAP untersuchen und Informationen extrahieren](pcap-inspection/README.md#extract-information) |
| Zeek-Protokolle | [Analyse von Zeek-Verbindungs- und DNS-Protokollen](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Belege aus dem Windows-Dateisystem, aus Anwendungen oder der Registrierung | [Katalog der Windows-Artefakte](windows-forensics/README.md#choose-by-evidence-type) |
| Windows-Ereignisprotokolle (EVTX) | [Protokollspeicherorte, Viewer und Ereignisanalyse](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Linux-System-/Authentifizierungsprotokolle und -verläufe | [Linux-Protokolldateien und Verlaufsartefakte](linux-log-analysis.md#system-and-authentication-log-files) |
| Linux-systemd-Journale oder Audit-Datensätze | [Journal-Aufbewahrung, Offline-Prüfung und Filterung](linux-log-analysis.md#systemd-journal-triage-journalctl); [auditd-Zuordnung und schlüsselbasierte Suchvorgänge](linux-log-analysis.md#audit-framework-triage-auditd) |
| Dateiänderungen oder Abweichungen von der Baseline | [Dateiintegritätsüberwachung (FIM) und Baseline-Vergleich](file-integrity-monitoring.md#baseline) |
| Wiederhergestelltes Artefakt einer Anwendung oder eines Dateiformats | [Anwendungsspezifische und dateitypspezifische Untersuchung](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>Erstellen und Einbinden eines Images


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>Malware-Analyse

Das **ist nicht unbedingt der erste Schritt, den du ausführen musst, sobald du das Image hast**. Du kannst diese Malware-Analysetechniken aber auch unabhängig davon einsetzen, wenn dir eine Datei, ein Dateisystem-Image, ein Speicherabbild, ein PCAP usw. vorliegt. Es ist also gut, sich **diese Schritte einzuprägen**]:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>Untersuchung eines Images

Wenn dir ein **forensisches Image** eines Geräts vorliegt, kannst du mit der **Analyse der Partitionen und des verwendeten Dateisystems** sowie der **Wiederherstellung** potenziell **interessanter Dateien** (auch gelöschter) beginnen. Hier erfährst du, wie:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

Je nach verwendetem Betriebssystem und sogar Plattform sollten unterschiedliche interessante Artefakte gesucht werden:


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

Informationen zu einem gesperrten Android-Gerät, Akquisitionswegen und Speicherabbildern findest du unter [Android-Forensik](android-forensics.md).

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>Detaillierte Untersuchung bestimmter Dateitypen und Software

Wenn du eine sehr **verdächtige** **Datei** hast, können je nach **Dateityp und Software** , mit der sie erstellt wurde, verschiedene **Tricks** hilfreich sein.\
Auf der folgenden Seite findest du einige interessante Tricks:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

Verwende bei einem Bild, einer Audio- oder Dokumentdatei oder einer anderen wiederhergestellten Datei, in der sich Daten verbergen könnten, den [Steganografie-Triage-Workflow](../../stego/workflow/README.md#quick-triage-checklist), bevor du formatspezifische Extraktionsverfahren anwendest.

Besonders erwähnen möchte ich die Seite:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>Untersuchung von Speicherabbildern


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Untersuchung von PCAP-Dateien


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**Anti-Forensik-Techniken**

Behalte den möglichen Einsatz von Anti-Forensik-Techniken im Hinterkopf:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>Dateiintegritätsüberwachung und Baselines


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Quellen

{{#include ../../banners/hacktricks-training.md}}
