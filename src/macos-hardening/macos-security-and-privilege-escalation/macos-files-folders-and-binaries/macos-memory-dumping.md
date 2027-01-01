# <span class="translation-source-anchor" id="macos-memory-dumping"></span>Speicherauslesung unter macOS

{{#include ../../../banners/hacktricks-training.md}}

Für erfasste Abbilder des Systemspeichers oder kleine Crash-Dumps verwenden Sie den [plattformübergreifenden Index zur Speicheranalyse](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task). Auf dieser Seite finden Sie die Erfassung unter macOS sowie die Untersuchung von Prozessen und Heaps zusammengefasst.

## <span class="translation-source-anchor" id="memory-artifacts"></span>Speicherartefakte

### <span class="translation-source-anchor" id="swap-files"></span>Auslagerungsdateien

Auslagerungsdateien wie `/private/var/vm/swapfile0` dienen als **Cache, wenn der physische Speicher voll ist**. Wenn im physischen Speicher kein Platz mehr ist, werden die Daten in eine Auslagerungsdatei übertragen und bei Bedarf wieder in den physischen Speicher zurückgeholt. Es können mehrere Auslagerungsdateien vorhanden sein, etwa mit den Namen swapfile0, swapfile1 und so weiter.

### <span class="translation-source-anchor" id="hibernate-image"></span>Ruhezustandsabbild

Die Datei unter `/private/var/vm/sleepimage` ist für den **Ruhezustand** von entscheidender Bedeutung. **Wenn OS X in den Ruhezustand wechselt, werden Speicherdaten in dieser Datei abgelegt**. Beim Aufwecken des Computers ruft das System die Speicherdaten aus dieser Datei ab, sodass die Benutzerin oder der Benutzer dort weitermachen kann, wo sie oder er aufgehört hat.

Auf modernen macOS-Systemen ist diese Datei normalerweise verschlüsselt, was eine Wiederherstellung erschwert.

- Mit dem Befehl `sysctl vm.swapusage` lässt sich prüfen, ob die sleepimage-Datei verschlüsselt ist.

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>Protokolle zur Speicherauslastung

Ein weiteres speicherbezogenes Artefakt unter macOS ist das **Protokoll zur Speicherauslastung**. Diese Protokolle enthalten Informationen zur Speichernutzung und zu Ereignissen im Zusammenhang mit der Speicherauslastung und können dabei helfen, nachzuvollziehen, wie das System den Speicher im Laufe der Zeit verwaltet hat. Ältere Versionen speichern relevante Dateien möglicherweise unter `/var/log`; aktuelle Versionen stellen Informationen zur Speicherauslastung auch über das einheitliche Protokoll und Diagnoseberichte bereit.

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>Speicher mit osxpmem auslesen

Um den physischen Speicher unter unterstützten älteren macOS-Versionen auszulesen, können Sie [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip) verwenden.

**Hinweis**: Dies ist mittlerweile größtenteils ein **veralteter Arbeitsablauf** . `osxpmem` setzt das Laden einer Kernel-Erweiterung voraus; das Projekt [Rekall](https://github.com/google/rekall) ist archiviert, die neueste Version stammt aus dem Jahr **2017**, und die veröffentlichte Binärdatei ist für **Intel-Macs** vorgesehen. In aktuellen macOS-Versionen wird die vollständige RAM-Erfassung per Kernel-Erweiterung, insbesondere auf **Apple-Silicon**-Systemen, üblicherweise durch moderne Beschränkungen für Kernel-Erweiterungen, SIP und Anforderungen an die Plattformsignierung verhindert. In der Praxis führt dies auf modernen Systemen häufiger zu einem **prozessbezogenen Speicherabbild** statt zu einem Abbild des gesamten RAM.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

Wenn dieser Fehler auftritt: `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` So lässt er sich beheben:

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

**Andere Fehler** lassen sich möglicherweise beheben, indem Sie das **Laden der Kernel-Erweiterung zulassen** unter „Sicherheit & Datenschutz --> Allgemein“ und sie einfach **zulassen** .

Mit dieser **Einzeilenanweisung** können Sie die Anwendung herunterladen, die Kernel-Erweiterung laden und den Speicher auslesen:

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>Laufende Prozesse mit LLDB auslesen

Bei **neueren macOS-Versionen** ist es in der Regel am praktikabelsten, den Arbeitsspeicher eines **bestimmten Prozesses** auszulesen, anstatt den gesamten physischen Speicher als Image zu sichern.

LLDB kann eine Mach-O-Core-Datei von einem laufenden Zielprozess speichern:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

Standardmäßig wird dabei in der Regel ein **schlanker Core-Dump** erstellt. So weisen Sie LLDB an, den gesamten zugeordneten Prozessspeicher einzubeziehen:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

Nützliche Befehle zur Vorbereitung des Dumps:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

Das reicht in der Regel aus, wenn Sie Folgendes wiederherstellen möchten:

- Entschlüsselte Konfigurationsblobs
- Im Arbeitsspeicher befindliche Tokens, Cookies oder Zugangsdaten
- Unverschlüsselte Geheimnisse, die nur im Ruhezustand geschützt sind
- Entschlüsselte Mach-O-Speicherseiten nach dem Entpacken, durch JIT oder zur Laufzeit vorgenommene Änderungen

Wenn das Ziel durch die **gehärtete Laufzeitumgebung** geschützt ist oder `taskgated` das Anhängen verweigert, benötigen Sie üblicherweise eine der folgenden Voraussetzungen:

- Das Ziel enthält **`get-task-allow`**
- Ihr Debugger ist mit der passenden **Debugger-Berechtigung** signiert
- Sie sind **root** , und beim Ziel handelt es sich um einen nicht gehärteten Drittanbieterprozess

Weitere Informationen zum Erlangen eines Task-Ports und zu dessen Verwendung:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>Schnelle Prüfungen vor dem Anhängen

Prüfen Sie zunächst kurz, ob sich das Ziel realistisch **auslesen** lässt, bevor Sie Zeit in LLDB/Frida investieren:

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

In der Praxis bedeutet das in der Regel:

- Eine Drittanbieter-App, die mit **`get-task-allow`** ausgeliefert wurde, lässt sich oft direkt mit LLDB auslesen. Der resultierende Dump kann TCC-geschützte Daten offenlegen, auf die die App bereits zugegriffen hat.<sup>[[1]](#references)</sup>
- Ein **gehärtetes** Ziel ohne `get-task-allow` weist Anhänge üblicherweise zurück, selbst als `root` – es sei denn, Sie haben die Kontrolle über die betreffenden Debugger-Berechtigungen oder den Richtlinienpfad.
- Nicht gehärtete Drittanbieterprozesse sind nach wie vor die einfachsten Ziele für `lldb`, `vmmap`, Frida oder eigene `task_for_pid`/`vm_read`-Leser.

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>Nach auslesbaren verschachtelten Hilfsprogrammen suchen

Bei neueren Untersuchungen notarisierter macOS-Apps findet sich **`get-task-allow`** immer wieder statt in der ausführbaren Datei der Haupt-GUI. Wenn eine Anwendung auf oberster Ebene gehärtet wirkt, sollten Sie ihre **XPC-Dienste**, **Anmeldeobjekte**, **Hilfsprogramme** und mitgelieferten CLIs auflisten, bevor Sie aufgeben:

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

Eine verschachtelte ausführbare Datei mit `get-task-allow` ist oft der einfachste Ansatzpunkt, um sich mit `lldb` anzuhängen, einen Core-Dump zu erstellen oder den Arbeitsspeicher mithilfe eines eigenen `task_for_pid`-Clients auszulesen – selbst wenn die Hauptanwendung besser gehärtet ist.

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Selektive Dumps mit Frida oder Userland-Tools

Wenn ein vollständiger Core-Dump zu viele Daten enthält, geht es oft schneller, nur **interessante lesbare Speicherbereiche** auszulesen. Frida ist besonders nützlich, da es sich gut für die **gezielte Extraktion** eignet, sobald Sie sich an den Prozess anhängen können.

Vorgehensweise:

1. Lesbare/schreibbare Speicherbereiche auflisten
2. Nach Modul, Heap, Stack oder anonymem Speicher filtern
3. Nur die Bereiche auslesen, die mögliche Zeichenfolgen, Schlüssel, Protobufs, plist-/XML-Blobs oder entschlüsselten Code bzw. Daten enthalten

Minimales Frida-Beispiel zum Auslesen aller lesbaren anonymen Speicherbereiche:

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

Das ist nützlich, wenn Sie riesige Core-Dateien vermeiden und nur Folgendes erfassen möchten:

- Heap-Speicherblöcke der App mit Geheimnissen
- Anonyme Speicherbereiche, die von benutzerdefinierten Packern oder Loadern erstellt wurden
- JIT-/entpackte Codeseiten nach einer Änderung der Schutzrechte

Wenn das Ziel während des Auslesens weiterhin Speicher **reserviert und freigibt** , verwenden Sie für instabile Bereiche bevorzugt Fridas **`readVolatile()`** -Primitive anstelle von `readByteArray()`. Das ist langsamer, verhindert aber, dass der Zielprozess beendet wird, wenn eine Seite während des Lesevorgangs unlesbar wird. Bei größeren Erfassungen ist es außerdem oft sauberer, Datenblöcke mit `send(..., data)` zurückzustreamen und sie auf der Controller-Seite zu komprimieren, statt Tausende kleiner Dateien im Zielprozess anzulegen.

Ältere Userland-Tools wie [`readmem`](https://github.com/gdbinit/readmem) gibt es ebenfalls, sie eignen sich jedoch hauptsächlich als **Quellcode-Referenzen** für Dumps im Stil von `task_for_pid`/`vm_read` und werden für moderne Apple-Silicon-Workflows nicht gut gepflegt.

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>Heap-/VM-Snapshots mit `.memgraph`

Wenn Sie sich hauptsächlich für **Heap-Objekte**, die **Herkunft von Speicherreservierungen** oder einen Snapshot interessieren, der auf einen anderen Rechner übertragen werden kann, ist eine `.memgraph` oft praktischer als ein riesiger Mach-O-Core-Dump. Mit dem Tool `leaks` lässt sich eine solche Datei aus einem laufenden Prozess erstellen:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

Analysieren Sie die Datei anschließend offline mit den standardmäßigen Apple-Tools:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

`stringdups` ist der Hauptgrund dafür, eine Erfassung mit `-fullContent` aufzubewahren, da in einer minimalen `.memgraph` die Beschriftungen fehlen, die den Speicherinhalt beschreiben.

Das ist besonders nützlich, wenn:

- Sie einen **kleineren, leichter teilbaren Snapshot** statt eines vollständigen Core-Dumps möchten
- `MallocStackLogging` aktiviert war und Sie **Allokations-Backtraces** benötigen
- Sie bereits eine **interessante Heap-Adresse** kennen und mit `malloc_history` weiterarbeiten möchten
- Sie eine schnelle **VM-/Heap-Übersicht** benötigen, bevor Sie entscheiden, ob sich der Aufwand eines vollständigen Dumps lohnt

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>Differenzielle Memgraph-Triage

Wenn du kontrollierst, wie das Ziel gestartet wird, aktiviere vor dem Start das **historische Allokations-Logging** , damit spätere Snapshots nützliche Allokations- und Freigabe-Backtraces enthalten:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

Erstelle dann Snapshots rund um die interessante Aktion und vergleiche sie offline:

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

So lassen sich **Objekte nach der Authentifizierung**, **große `CFData`-Puffer** oder **anonyme VM-Bereiche** isolieren, die erst nach einer Entschlüsselungs-, Entpackungs- oder Geheimnisabrufphase auftreten.

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Swift-lastige Ziele: `swift-inspect`

Bei Anwendungen, die hochwertige Daten in **Swift-Laufzeitobjekten** speichern, kann `swift-inspect` eine gute Ergänzung zu LLDB oder Frida sein. Statt zuerst alles zu dumpen, kannst du bestimmte Swift-Laufzeitstrukturen in einem laufenden Prozess abfragen:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

Das ist nützlich, um Folgendes zu identifizieren:

- Große Swift-Arrays, die interessante Daten puffern
- Metadaten-Allokationen, die zur Laufzeit geladene Typen erkennen lassen
- Swift-Concurrency-Zustand (`Task`, Actor- und Thread-Beziehungen), bevor ein gezielterer Dump erstellt wird

Weitere Informationen zur objektbezogenen Laufzeit-Triage, sobald du den Prozess untersuchen kannst, findest du [auf der entsprechenden Seite zu Objekten im Speicher](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).

## <span class="translation-source-anchor" id="quick-triage-notes"></span>Kurze Hinweise zur Triage

- `sysctl vm.swapusage` ist nach wie vor eine schnelle Möglichkeit, die **Swap-Nutzung** und eine mögliche **Verschlüsselung** des Swaps zu überprüfen.
- `sleepimage` ist vor allem für Szenarien mit **Ruhezustand/sicherem Ruhezustand** relevant. Moderne Systeme schützen es jedoch häufig, daher sollte es als **zu prüfende Artefaktquelle** betrachtet werden und nicht als zuverlässiger Erfassungspfad.
- Bei aktuellen macOS-Versionen ist ein **Dump auf Prozessebene** in der Regel realistischer als ein **vollständiges Abbild des physischen Speichers** , sofern du nicht die Boot-Richtlinie, den SIP-Status und das Laden von Kexts kontrollierst.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Erlauben oder nicht erlauben? Eine macOS-Sicherheitsanalyse von get-task-allow](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [Manpage zu leaks(1)](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
