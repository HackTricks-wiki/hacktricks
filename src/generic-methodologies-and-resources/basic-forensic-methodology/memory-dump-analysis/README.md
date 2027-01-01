# <span class="translation-source-anchor" id="memory-dump-analysis"></span>Analyse von Speicherabbildern

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Nach Beweismitteln oder Aufgabe auswählen

Wählen Sie einen Analysepfad für die Beweise, die Ihnen bereits vorliegen, oder folgen Sie den plattformspezifischen Links zur Erfassung. Voraussetzungen und Einschränkungen der Erfassung sind in den jeweiligen Workflows aufgeführt.

| Beweis oder Aufgabe | Hier starten |
| --- | --- |
| Erstelltes Abbild des Systemspeichers | [Volatility – Überblick](#volatility) und [Betriebssystem-Symbole und Profile](volatility-cheatsheet.md#os-profiles) |
| Kleines Speicherabbild eines Absturzes | [Untersuchung von Minidump-Absturzberichten](#mini-dump-crash-report) |
| Speicher eines laufenden Linux-Systems erfassen | [LiME-Erfassung, passende Kernel-Header und Ausgabeformate](../linux-forensics.md#memory-dump) |
| Physischen Speicher eines Android-Geräts erfassen | [LiME-Erfassung und Voraussetzungen für Gerät und Kernel](../android-forensics.md#memory) |
| Physischen Speicher eines unterstützten älteren Intel Mac erfassen | [osxpmem-Workflow und Einschränkungen bei modernen macOS-Versionen](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| Core-Dump eines macOS-Prozesses erstellen | [Prozess-Dump mit LLDB und Voraussetzungen für das Anhängen](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| Heap-/VM-Snapshot unter macOS erstellen oder untersuchen | [`.memgraph`-Erstellung, Offline-Analyse und differenzielle Erstbewertung](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatility ist ein Open-Source-Framework zur Analyse von Speicherabbildern**. Dieses Python-Tool analysiert Speicherabbilder aus externen Quellen oder von VMware-VMs und identifiziert anhand des Betriebssystemprofils des Abbilds Daten wie Prozesse und Passwörter. Dank seiner Plugins lässt es sich erweitern und ist dadurch vielseitig für forensische Untersuchungen einsetzbar.<sup>[[1]](#references)[[2]](#references)</sup>

[**Hier finden Sie einen Spickzettel**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>Mini-Dump-Absturzbericht

Wenn der Dump klein ist (nur einige KB, vielleicht ein paar MB), handelt es sich möglicherweise um einen Mini-Dump-Absturzbericht und nicht um einen vollständigen Speicherauszug.<sup>[[3]](#references)</sup>

![Volatility – Mini-Dump-Absturzbericht: Eine kleine Dump-Datei, die als Mini-Dump-Absturzbericht identifiziert wurde](<../../../images/image (532).png>)

Wenn Visual Studio installiert ist, können Sie diese Datei öffnen, um grundlegende Informationen wie Prozessnamen, Architektur, Ausnahmedetails und geladene Module anzuzeigen:<sup>[[4]](#references)</sup>

![Volatility – Mini-Dump-Absturzbericht: Wenn Visual Studio installiert ist, können Sie diese Datei öffnen und einige grundlegende Informationen wie Prozessnamen, Architektur, Ausnahmeinformationen und ... abrufen](<../../../images/image (263).png>)

Sie können auch die Ausnahme untersuchen und die Disassemblierung des Moduls anzeigen.<sup>[[4]](#references)</sup>

![Aktionsbereich von Visual Studio für Minidumps mit Optionen zum nativen Debuggen und Festlegen von Symbolpfaden](<../../../images/image (142).png>)

![Disassemblierung von Anweisungen aus der Minidump-Ausnahme in Visual Studio](<../../../images/image (610).png>)

Jedenfalls ist Visual Studio nicht das beste Werkzeug für eine eingehende Analyse des Dumps.

Sie sollten ihn mit **IDA** oder **Radare** **öffnen** , um ihn **eingehend** zu untersuchen.

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>Zugehörige PCAP-Beweise

Beginnen Sie damit, im PCAP nach **Malware** zu **suchen** . Verwenden Sie die unter [**Malwareanalyse**](../malware-analysis.md) erwähnten **Werkzeuge** .

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Volatility Framework](https://github.com/volatilityfoundation/volatility)
- [2] [Volatility: Verwendung](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [Minidump-Dateien](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Dump-Dateien im Visual-Studio-Debugger verwenden](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
