# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>macOS-Apps – Untersuchen, Debuggen und Fuzzing

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>Statische Analyse

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool, objdump und nm

```bash
otool -L /bin/ls #List dynamically linked libraries
otool -tv /bin/ps #Decompile application
```

```bash
objdump -m --dylibs-used /bin/ls #List dynamically linked libraries
objdump -m -h /bin/ls # Get headers information
objdump -m --syms /bin/ls # Check if the symbol table exists to get function names
objdump -m --full-contents /bin/ls # Dump every section
objdump -d /bin/ls # Dissasemble the binary
objdump --disassemble-symbols=_hello --x86-asm-syntax=intel toolsdemo #Disassemble a function using intel flavour
```

```bash
nm -m ./tccd # List of symbols
```

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (früher jtool2)

Sie können [**Disarm hier herunterladen**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> Beachten Sie, dass **`disarm`** auch mit komprimierten IM4P-Dateien (wie `kernelcache`) arbeiten und nur die erforderlichen Teile extrahieren oder sogar den benötigten Teil analysieren kann, ohne ihn zu extrahieren.

```bash
export JCOLOR=1
ARCH=arm64e disarm -c -i -I --signature /path/bin # Get bin info and signature
ARCH=arm64e disarm -c -l /path/bin # Get binary sections
ARCH=arm64e disarm -c -L /path/bin # Get binary commands (dependencies included)
ARCH=arm64e disarm -c -S /path/bin # Get symbols (func names, strings...)
ARCH=arm64e disarm -c -d /path/bin # Get disasembled

disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache
JDEBUG=1 disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache with debug info
disarm -r "code signature" /bin/ps # Check code signature of a binary
disarm -e "code signature" /bin/ps # Extract code signature of a binary
```


### Codesign / ldid

> [!TIP]
> **`Codesign`** ist in **macOS** zu finden, während **`ldid`** in **iOS** zu finden ist.

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo

# Get signature info
ldid -h <binary>

# Get entitlements
ldid -e <binary>

# Change entilements
## /tmp/entl.xml is a XML file with the new entitlements to add
ldid -S/tmp/entl.xml <binary>
```

### SuspiciousPackage

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) ist ein nützliches Tool, um **.pkg** -Dateien (Installationspakete) zu untersuchen und vor der Installation zu sehen, was sie enthalten.\
Diese Installationsprogramme enthalten Bash-Skripte namens `preinstall` und `postinstall`, die Malware-Autoren häufig missbrauchen, um **die** **Malware** **dauerhaft zu verankern**.

### hdiutil

Dieses Tool **bindet** Apple-Disk-Images (`.dmg`-Dateien) ein, damit sie untersucht werden können, bevor etwas ausgeführt wird:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

Es wird unter `/Volumes` eingehängt.

### <span class="translation-source-anchor" id="packed-binaries"></span>Gepackte Binärdateien

- Auf hohe Entropie prüfen
- Die Zeichenfolgen überprüfen (gibt es fast keine verständlichen Zeichenfolgen, ist die Datei gepackt)
- Der UPX-Packer für macOS erzeugt einen Abschnitt namens `__XHDR`.

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Statische Objective-C-Analyse

### <span class="translation-source-anchor" id="metadata"></span>Metadaten

> [!CAUTION]
> Beachten Sie, dass in Objective-C geschriebene Programme ihre Klassendeklarationen **beibehalten** , **wenn** sie in [Mach-O-Binärdateien](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md) **kompiliert** werden. Solche Klassendeklarationen **enthalten** den Namen und den Typ von:

- Den definierten Schnittstellen
- Den Schnittstellenmethoden
- Die Instanzvariablen der Schnittstelle
- Die definierten Protokolle

Beachten Sie, dass diese Namen verschleiert werden können, um das Reverse Engineering der Binärdatei zu erschweren.

### <span class="translation-source-anchor" id="function-calling"></span>Funktionsaufruf

Wenn eine Funktion in einer Binärdatei aufgerufen wird, die Objective-C verwendet, ruft der kompilierte Code nicht diese Funktion auf, sondern **`objc_msgSend`**. Diese ruft dann die endgültige Funktion auf:

![Metadaten – Funktionsaufruf: Wenn eine Funktion in einer Binärdatei aufgerufen wird, die Objective-C verwendet, ruft der kompilierte Code nicht diese Funktion auf, sondern objc msgSend . Diese ruft dann …](<../../../images/image (305).png>)

Die Parameter, die diese Funktion erwartet, sind:

- Der erste Parameter (**self**) ist „ein Zeiger auf die **Instanz der Klasse, die die Nachricht empfangen soll**“. Einfacher ausgedrückt: Es ist das Objekt, auf dem die Methode aufgerufen wird. Wenn es sich um eine Klassenmethode handelt, ist dies eine Instanz des Klassenobjekts (als Ganzes); bei einer Instanzmethode hingegen verweist self auf eine instanziierte Instanz der Klasse als Objekt.
- Der zweite Parameter (**op**) ist „der Selektor der Methode, die die Nachricht verarbeitet“. Einfacher ausgedrückt ist dies einfach der **Name der Methode.**
- Die übrigen Parameter sind alle **von der Methode benötigten Werte** (op).

Auf dieser Seite erfahren Sie, wie Sie diese Informationen mit **`lldb` unter ARM64 ganz einfach abrufen** :


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Argument**      | **Register**                                                    | **(für) objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **1. Argument**  | **rdi**                                                         | **self: Objekt, auf dem die Methode aufgerufen wird** |
| **2. Argument**  | **rsi**                                                         | **op: Name der Methode**                             |
| **3. Argument**  | **rdx**                                                         | **1. Argument der Methode**                         |
| **4. Argument**  | **rcx**                                                         | **2. Argument der Methode**                         |
| **5. Argument**  | **r8**                                                          | **3. Argument der Methode**                         |
| **6. Argument**  | **r9**                                                          | **4. Argument der Methode**                         |
| **7. Argument und weitere** | <p><strong>rsp+</strong><br><strong>(auf dem Stack)</strong></p> | **5. Argument der Methode und weitere**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Objective-C-Metadaten ausgeben

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump) ist ein Tool zum Ausgeben von Klasseninformationen aus Objective-C-Binärdateien. Laut GitHub ist es für dylibs gedacht, funktioniert aber auch mit ausführbaren Dateien.

```bash
./dynadump dump /path/to/bin
```

Zum Zeitpunkt der Erstellung dieses Textes ist dies **derzeit das Tool, das am besten funktioniert**.

#### <span class="translation-source-anchor" id="regular-tools"></span>Übliche Tools

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/) ist das ursprüngliche Tool zum Generieren von Deklarationen für Klassen, Kategorien und Protokolle in formatiertem Objective-C-Code.

Es ist veraltet und wird nicht mehr gepflegt, daher funktioniert es wahrscheinlich nicht richtig.

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump) ist ein modernes, plattformübergreifendes Tool zum Ausgeben von Objective-C-Klassen. Im Vergleich zu bestehenden Tools kann iCDump unabhängig vom Apple-Ökosystem ausgeführt werden und bietet Python-Bindings.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Statische Swift-Analyse

Bei Swift-Binärdateien lassen sich aufgrund der Objective-C-Kompatibilität manchmal Deklarationen mit [class-dump](https://github.com/nygard/class-dump/) extrahieren, aber nicht immer.

Mit den Befehlen **`jtool -l`** oder **`otool -l`** lassen sich mehrere Abschnitte finden, deren Namen mit dem Präfix **`__swift5`** beginnen:

```bash
jtool2 -l /Applications/Stocks.app/Contents/MacOS/Stocks
LC 00: LC_SEGMENT_64              Mem: 0x000000000-0x100000000    __PAGEZERO
LC 01: LC_SEGMENT_64              Mem: 0x100000000-0x100028000    __TEXT
    [...]
    Mem: 0x100026630-0x100026d54        __TEXT.__swift5_typeref
    Mem: 0x100026d60-0x100027061        __TEXT.__swift5_reflstr
    Mem: 0x100027064-0x1000274cc        __TEXT.__swift5_fieldmd
    Mem: 0x1000274cc-0x100027608        __TEXT.__swift5_capture
    [...]
```

Weitere Informationen zu den [**in diesen Abschnitten gespeicherten Informationen finden Sie in diesem Blogbeitrag**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

Außerdem können **Swift-Binärdateien Symbole enthalten** (Bibliotheken müssen beispielsweise Symbole speichern, damit ihre Funktionen aufgerufen werden können). Die **Symbole enthalten üblicherweise Informationen zum Funktionsnamen** und zu Attributen, allerdings in einer unschönen Form. Deshalb sind sie sehr nützlich, und es gibt sogenannte „**Demangler“** , die den ursprünglichen Namen wiederherstellen können:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>Dynamische Analyse

> [!WARNING]
> **Deaktiviere SIP nicht standardmäßig als Debugging-Schritt.** Entwicklungsversionen mit `com.apple.security.get-task-allow` lassen sich bei aktiviertem SIP debuggen. Prüfe das Ziel mit `codesign -d --entitlements :- /path/to/binary`, bevor du LLDB verwendest. Eine Debugger-Berechtigung allein ermöglicht keinen Zugriff auf durch SIP geschützte Ziele.<sup>[[15]](#references)</sup>
>
> Bei einer bereitgestellten App mit gehärteter Laufzeitumgebung fehlt normalerweise `get-task-allow`, und das Anhängen eines Debuggers wird verhindert. Verwende nach Möglichkeit eine vom Entwickler bereitgestellte Debug-Version; das erneute Signieren einer entbehrlichen Kopie kann das zu untersuchende Verhalten verändern. Wenn für ein geschütztes Ziel SIP deaktiviert werden muss, verwende dafür einen dedizierten Testcomputer oder eine VM und keinen Computer, auf den du angewiesen bist.<sup>[[16]](#references)</sup>
>
> Frühere Hinweise zu einem geschützten Ziel in einer isolierten Testumgebung führten folgende Alternativen auf:
>
> Beachte, dass zum Debuggen von Binärdateien SIP deaktiviert werden muss (`csrutil disable` oder `csrutil enable --without debug`), oder dass die Binärdateien in einen temporären Ordner kopiert und die Signatur entfernt werden muss mit `codesign --remove-signature <binary-path>` oder das Debuggen der Binärdatei zugelassen werden muss (du kannst [dieses Skript](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b) verwenden)
>
> Dies ist keine allgemeine SIP-Anforderung: Verwende vorzugsweise eine Debug-Version und beachte, dass das Kopieren oder Ändern einer Signatur das zu untersuchende Verhalten verändern kann.

> [!WARNING]
> Beachte, dass zum **Instrumentieren von Systembinärdateien** (wie `cloudconfigurationd`) unter macOS **SIP deaktiviert sein muss** (das Entfernen der Signatur allein reicht nicht aus).

### APIs

macOS stellt einige interessante APIs bereit, die Informationen zu Prozessen liefern:

- `proc_info`: Dies ist die wichtigste Schnittstelle und liefert zahlreiche Informationen zu jedem Prozess. Um Informationen zu anderen Prozessen abzurufen, benötigst du Root-Rechte, aber keine speziellen Berechtigungen oder Mach-Ports.
- `libsysmon.dylib`: Stellt Prozessinformationen über XPC-Funktionen bereit; Aufrufer benötigen jedoch die Berechtigung `com.apple.sysmond.client`.

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshots und Microstackshots

**Stackshot-Aufnahmen** sind eine Technik zum Erfassen des Prozesszustands, einschließlich der Aufrufstapel aller laufenden Threads. Das ist besonders nützlich für das Debugging, die Leistungsanalyse und das Verständnis des Systemverhaltens zu einem bestimmten Zeitpunkt. Unter iOS und macOS lassen sich Stackshot-Aufnahmen mit verschiedenen Werkzeugen und Methoden erstellen, beispielsweise mit den Tools **`sample`** und **`spindump`**.

### Sysdiagnose

Dieses Tool (`/usr/bini/ysdiagnose`) sammelt im Wesentlichen zahlreiche Informationen von deinem Computer, indem es Dutzende verschiedener Befehle wie `ps`, `zprint` … ausführt.

Es muss als **root** ausgeführt werden, und der Daemon `/usr/libexec/sysdiagnosed` verfügt über sehr interessante Berechtigungen wie `com.apple.system-task-ports` und `get-task-allow`.

Seine plist-Datei befindet sich unter `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist`; darin sind drei MachServices deklariert:

- `com.apple.sysdiagnose.CacheDelete`: Löscht alte Archive in /var/rmp
- `com.apple.sysdiagnose.kernel.ipc`: Spezialport 23 (Kernel)
- `com.apple.sysdiagnose.service.xpc`: Schnittstelle im Benutzermodus über die Obj-C-Klasse `Libsysdiagnose`. Drei Argumente können in einem Dictionary übergeben werden (`compress`, `display`, `run`).

### <span class="translation-source-anchor" id="unified-logs"></span>Einheitliche Protokolle

macOS erstellt umfangreiche Protokolle, die bei der Analyse des Verhaltens einer Anwendung hilfreich sind.

Einige Protokollfelder enthalten das Tag `<private>`, um Informationen zu verbergen, anhand derer sich Benutzer oder Geräte identifizieren lassen. In älteren Anleitungen wird manchmal beschrieben, wie man ein Zertifikat installiert, um diese Felder sichtbar zu machen. Aktuelle Debugging-Empfehlungen verwenden stattdessen ein ausdrücklich auf den nötigen Umfang begrenztes Konfigurationsprofil mit `Enable-Private-Data` oder `OSLogPreferences` für einzelne Apps, und das Verhalten kann je nach Subsystem und macOS-Version variieren. Die früheren Hinweise zu Zertifikaten und Profilen sind in den Referenzen enthalten. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>Linkes Fenster

Im linken Fenster von Hopper lassen sich die Symbole (**Labels**) der Binärdatei, die Liste der Prozeduren und Funktionen (**Proc**) sowie die Zeichenketten (**Str**) anzeigen. Das sind nicht alle Zeichenketten, sondern nur diejenigen, die in verschiedenen Bereichen der Mach-O-Datei definiert sind (wie _cstring oder_ `objc_methname`).

#### <span class="translation-source-anchor" id="middle-panel"></span>Mittleres Fenster

Im mittleren Fenster wird der **disassemblierte Code** angezeigt. Du kannst ihn als **Roh-Disassemblierung** , als **Graph**, als **dekompilierten Code** oder als **Binärdaten** anzeigen, indem du auf das jeweilige Symbol klickst:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

Wenn du mit der rechten Maustaste auf ein Codeobjekt klickst, kannst du **Verweise auf dieses Objekt und von diesem Objekt aus** anzeigen oder sogar dessen Namen ändern (das funktioniert nicht im dekompilierten Pseudocode):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

Außerdem kannst du **unten im mittleren Fenster Python-Befehle eingeben**.

#### <span class="translation-source-anchor" id="right-panel"></span>Rechtes Fenster

Im rechten Fenster findest du interessante Informationen wie den **Navigationsverlauf** (damit du weißt, wie du zur aktuellen Ansicht gelangt bist), den **Aufrufgraphen**, in dem du alle **Funktionen sehen kannst, die diese Funktion aufrufen** , sowie alle Funktionen, die **von dieser Funktion aufgerufen werden**, und Informationen zu **lokalen Variablen** .

### dtrace

Es ermöglicht Benutzern den Zugriff auf Anwendungen auf einer extrem **niedrigen Ebene** und bietet ihnen eine Möglichkeit, **Programme** zu **verfolgen** und sogar ihren Ausführungsablauf zu ändern. DTrace verwendet **Probes** , die **im gesamten Kernel platziert** sind, etwa am Anfang und Ende von Systemaufrufen.

DTrace verwendet die Funktion **`dtrace_probe_create`** , um für jeden Systemaufruf eine Probe zu erstellen. Diese Probes können am **Eintritts- und Austrittspunkt jedes Systemaufrufs** ausgelöst werden. Die Interaktion mit DTrace erfolgt über /dev/dtrace, das nur dem Root-Benutzer zur Verfügung steht.<sup>[[1]](#references)</sup>

> [!TIP]
> Um DTrace zu aktivieren, ohne den SIP-Schutz vollständig zu deaktivieren, können Sie im Wiederherstellungsmodus Folgendes ausführen: `csrutil enable --without dtrace`
>
> Sie können auch Binärdateien, die **Sie kompiliert haben**, mit **`dtrace`** oder **`dtruss`** untersuchen.

Die verfügbaren Probes von dtrace lassen sich wie folgt anzeigen:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

Der Name einer Probe besteht aus vier Teilen: Anbieter, Modul, Funktion und Name (`fbt:mach_kernel:ptrace:entry`). Wenn Sie einen Teil des Namens nicht angeben, behandelt DTrace diesen Teil als Platzhalter.

Um DTrace so zu konfigurieren, dass Probes aktiviert und die bei ihrer Auslösung auszuführenden Aktionen festgelegt werden, benötigen wir die Sprache D.

Eine ausführlichere Erläuterung und weitere Beispiele finden Sie unter [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>Beispiele

Führen Sie `man -k dtrace` aus, um die **verfügbaren DTrace-Skripte** aufzulisten. Beispiel: `sudo dtruss -n binary`

- Inline

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- Skript

```bash
syscall:::entry
/pid == $1/
{
}

#Log every syscall of a PID
sudo dtrace -s script.d 1234
```

```bash
syscall::open:entry
{
    printf("%s(%s)", probefunc, copyinstr(arg0));
}
syscall::close:entry
{
        printf("%s(%d)\n", probefunc, arg0);
}

#Log files opened and closed by a process
sudo dtrace -s b.d -c "cat /etc/hosts"
```

```bash
syscall:::entry
{
        ;
}
syscall:::return
{
        printf("=%d\n", arg1);
}

#Log sys calls with values
sudo dtrace -s syscalls_info.d -c "cat /etc/hosts"
```

### dtruss

```bash
dtruss -c ls #Get syscalls of ls
dtruss -c -p 1000 #get syscalls of PID 1000
```

### kdebug

Dies ist eine Kernel-Tracing-Einrichtung. Die dokumentierten Codes finden Sie in **`/usr/share/misc/trace.codes`**.

Tools wie `latency`, `sc_usage`, `fs_usage` und `trace` verwenden es intern.

Für die Schnittstelle zu `kdebug` wird `sysctl` im Namensraum `kern.kdebug` verwendet. Die zu verwendenden MIBs finden sich in `sys/sysctl.h`; die Funktionen sind in `bsd/kern/kdebug.c` implementiert.

Für die Interaktion mit kdebug über einen eigenen Client sind dies üblicherweise die Schritte:

- Vorhandene Einstellungen mit KERN_KDSETREMOVE entfernen
- Trace mit KERN_KDSETBUF und KERN_KDSETUP einrichten
- Mit KERN_KDGETBUF die Anzahl der Puffereinträge ermitteln
- Den eigenen Client mit KERN_KDPINDEX aus dem Trace entfernen
- Tracing mit KERN_KDENABLE aktivieren
- Den Puffer mit KERN_KDREADTR auslesen
- Um jeden Thread seinem Prozess zuzuordnen, KERN_KDTHRMAP aufrufen.

Um diese Informationen zu erhalten, können Sie das Apple-Tool **`trace`** oder das benutzerdefinierte Tool [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html). verwenden.

**Beachten Sie, dass Kdebug immer nur einem Nutzer gleichzeitig zur Verfügung steht.** Daher kann immer nur ein Tool mit k-debug-Unterstützung gleichzeitig ausgeführt werden.

### ktrace

Die `ktrace_*`-APIs stammen aus `libktrace.dylib`, das die APIs von `Kdebug` umschließt. Ein Client kann dann einfach `ktrace_session_create` und `ktrace_events_[single/class]` aufrufen, um Callbacks für bestimmte Codes einzurichten, und anschließend mit `ktrace_start` die Sitzung starten.

Dieses Tool können Sie auch bei **aktiviertem SIP** verwenden.

Als Clients können Sie das Dienstprogramm `ktrace` verwenden:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Oder `tailspin`.

### kperf

Dieses Tool dient dem Profiling auf Kernel-Ebene und basiert auf `Kdebug`-Callouts.

Grundsätzlich wird die globale Variable `kernel_debug_active` überprüft. Ist sie gesetzt, ruft sie `kperf_kdebug_handler` mit dem `Kdebug`-Code und der Adresse des aufrufenden Kernel-Frames auf. Stimmt der `Kdebug`-Code mit einem der ausgewählten Codes überein, werden die als Bitmap konfigurierten „Aktionen“ abgerufen (die Optionen finden Sie unter `osfmk/kperf/action.h`).

Kperf verfügt außerdem über eine Sysctl-MIB-Tabelle: (als root) `sysctl kperf`. Der Code hierfür befindet sich in `osfmk/kperf/kperfbsd.c`.

Außerdem ist eine Teilmenge der Kperf-Funktionen in `kpc` enthalten, das Informationen zu den Performance-Zählern der Maschine bereitstellt.

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) ist ein sehr nützliches Tool, um prozessbezogene Aktionen zu überprüfen, die ein Prozess ausführt (zum Beispiel, um zu überwachen, welche neuen Prozesse ein Prozess erstellt).

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) ist ein Tool, das die Beziehungen zwischen Prozessen ausgibt.\
Sie müssen Ihren Mac mit einem Befehl wie **`sudo eslogger fork exec rename create > cap.json`** überwachen (das Terminal, das diesen Befehl startet, benötigt FDA). Anschließend können Sie die JSON-Datei in dieses Tool laden, um alle Beziehungen anzuzeigen:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) überwacht Dateiaktionen wie das Erstellen, Ändern und Löschen von Dateien.

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) ist ein GUI-Tool mit einer Oberfläche und Bedienung, die Windows-Nutzer möglicherweise von Microsoft Sysinternals’ _Procmon_ kennen. Mit diesem Tool lassen sich verschiedene Ereignistypen aufzeichnen und die Aufzeichnung starten und stoppen. Die Ereignisse können nach Kategorien wie Datei, Prozess, Netzwerk usw. gefiltert werden. Außerdem können die aufgezeichneten Ereignisse im JSON-Format gespeichert werden.

### Apple Instruments

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) gehört zu den Entwicklerwerkzeugen von Xcode und dient dazu, die Anwendungsleistung zu überwachen, Speicherlecks zu erkennen und Dateisystemaktivitäten nachzuverfolgen.

![Crescendo – Apple Instruments: Apple Instruments gehört zu den Entwicklerwerkzeugen von Xcode und dient dazu, die Anwendungsleistung zu überwachen, Speicherlecks zu erkennen und Dateisystemaktivitäten nachzuverfolgen](<../../../images/image (1138).png>)

### fs_usage

Ermöglicht es, Aktionen von Prozessen nachzuverfolgen:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) ist nützlich, um die von einer Binärdatei verwendeten **Bibliotheken** anzuzeigen, die verwendeten **Dateien** und die **Netzwerk** verbindungen.\
Außerdem überprüft das Tool die Binärprozesse mit **virustotal** und zeigt Informationen zur Binärdatei an.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

In [**diesem Blogbeitrag**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html) finden Sie ein Beispiel dafür, wie sich ein laufender Daemon **debuggen lässt** , der **`PT_DENY_ATTACH`** verwendet hat, um das Debuggen zu verhindern, selbst wenn SIP deaktiviert war.<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` ist eine Darwin-spezifische `ptrace(2)`-Anfrage mit dem Wert **31** (`0x1f`); die übrigen Argumente werden ignoriert. Ein Prozess kann sie direkt und ohne Fork aufrufen, um späteres Tracing durch den Elternprozess zu verhindern.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>XNU-Zustand und Reihenfolge der Aufrufe

Das Ergebnis hängt davon ab, welche `ptrace`-Anfrage XNU zuerst erreicht:<sup>[[11]](#references)[[12]](#references)</sup>

- **LLDB verbindet sich zuerst:** `debugserver` verwendet `PT_ATTACHEXC`; XNU wandelt die Anfrage in `PT_ATTACH` um, führt die Autorisierungsprüfung `KAUTH_PROCESS_CANTRACE` durch und setzt beim Zielprozess `P_LTRACED`. Ein nachfolgendes `PT_DENY_ATTACH` erkennt dieses Flag und beendet den Zielprozess mit `W_EXITCODE(ENOTSUP, 0)`; LLDB zeigt dies normalerweise als Status **45** (`0x2d`) an.
- **Der Zielprozess verweigert zuerst:** XNU setzt `P_LNOATTACH`. Ein späterer Verbindungsversuch wird von der Autorisierung für das Prozesstracing abgelehnt; im Fehlerpfad des Verbindungsversuchs wird `P_LNOATTACH` erkannt und `SIGSEGV` an den verbindungsaufbauenden Prozess gesendet. In LLDB kann dies als verlorene Verbindung zu `debugserver` erscheinen.

Um diese Abläufe zu unterscheiden, aktivieren Sie die Protokollierung von `debugserver`, bevor Sie den Prozess starten oder eine Verbindung herstellen, und prüfen Sie dessen `ptrace`-Anfragen:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>Statische Erkennung und Umgehung bei ARM64

Suchen Sie bei einem nicht verschleierten ARM64-Mach-O nach dem importierten `_ptrace`-Stub und überprüfen Sie die Aufrufstellen. Das erste ganzzahlige Argument wird in `w0` übergeben. Daher ist die Anti-Debugging-Anfrage an dieser Befehlsfolge direkt erkennbar. Das Fehlen des Imports ist kein eindeutiger Beweis, da Code `ptrace` dynamisch auflösen kann. Ein importiertes `_sysctl` kann ebenfalls auf Anti-Debugging-Prüfungen hindeuten, auch wenn es ebenfalls dynamisch aufgelöst werden kann.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

Im gezeigten Beispiel ändert das Patchen des Immediate-Werts von `0x1f` zu `0x0` die Anfrage in `PT_TRACE_ME` und ermöglicht es dem Programm, unter LLDB weiterzulaufen. Dies ist eine **für dieses Beispiel spezifische Umgehung**, kein allgemeiner No-op: Prüfe die Rückgabewertprüfungen und den Kontrollfluss des Aufrufers, bevor du entscheidest, ob du die Anfrage änderst, den Aufruf überspringst oder eine erfolgreiche Rückgabe erzwingst.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** ist das **De-facto-Tool** für das **Debugging** von **macOS**-Binärdateien.

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

Du kannst in lldb die Intel-Syntax festlegen, indem du in deinem Home-Ordner eine Datei namens **`.lldbinit`** mit folgender Zeile erstellst:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> Speichere innerhalb von lldb einen Prozess mit `process save-core` als Core-Dump.

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>Befehl</strong> (lldb)</td><td><strong>Beschreibung</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>Startet die Ausführung, die fortgesetzt wird, bis ein Haltepunkt erreicht wird oder der Prozess beendet wird.</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>Startet die Ausführung und hält am Einstiegspunkt an.</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>Setzt die Ausführung des debugten Prozesses fort.</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>Führt die nächste Anweisung aus. Dieser Befehl überspringt Funktionsaufrufe.</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>Führt die nächste Anweisung aus. Anders als der Befehl <code>nexti</code> führt dieser Befehl in Funktionsaufrufe hinein.</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>Führt die restlichen Anweisungen in der aktuellen Funktion (dem aktuellen Frame) aus, kehrt zurück und hält an.</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>Hält die Ausführung an. Wenn der Prozess gestartet (<code>r</code>) oder fortgesetzt (<code>c</code>) wurde, hält er dadurch an der Stelle an, an der er gerade ausgeführt wird.</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # Jede Funktion namens main</p>
<p><code>b &lt;binname&gt;`main</code> # Hauptfunktion der Binärdatei</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Hauptfunktion der angegebenen Binärdatei</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Jede NSFileManager-Methode</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Haltepunkt in allen Funktionen dieser Bibliothek</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Haltepunktliste</p>
<p><code>br e/dis &lt;num&gt;</code> # Aktivieren/Deaktivieren des Haltepunkts</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # Hilfe zum Haltepunktbefehl anzeigen</p>
<p><code>help memory write</code> # Hilfe zum Schreiben in den Speicher anzeigen</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>Den Speicher als nullterminierte Zeichenfolge anzeigen.</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>Den Speicher als Assembleranweisung anzeigen.</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>Den Speicher als Byte anzeigen.</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>Damit wird das vom Parameter referenzierte Objekt ausgegeben.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>Die meisten Apple-Objective-C-APIs oder -Methoden geben Objekte zurück und sollten daher mit dem Befehl „print object“ (<code>po</code>) angezeigt werden. Wenn <code>po</code> keine aussagekräftige Ausgabe liefert, verwenden Sie <code>x/b</code>.</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # AAAA an dieser Adresse schreiben<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # AAAA an der Adresse schreiben
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # Aktuelle Funktion disassemblieren</p>
<p><code>dis -n &lt;funcname&gt;</code> # Eine Funktion disassemblieren</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Eine Funktion disassemblieren<br>
<code>dis -c 6</code> # Sechs Zeilen disassemblieren<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Von einer Adresse bis zur anderen disassemblieren<br>
<code>dis -p -c 4</code> # Mit der Disassemblierung an der aktuellen Adresse beginnen</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # Ein Array aus drei Komponenten im Register <code>x1</code> untersuchen</td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>Eine Speicherübersicht des aktuellen Prozesses ausgeben.</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # Die Adresse jedes Symbols aus CoreNLP abrufen</td></tr>
</tbody>
</table>

> [!TIP]
> Beim Aufruf der Funktion **`objc_sendMsg`** enthält das Register **rsi** den **Methodennamen** als nullterminierte („C“-)Zeichenfolge. So gibst du den Namen über lldb aus:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### Anti-Dynamic-Analysis

#### <span class="translation-source-anchor" id="vm-detection"></span>VM-Erkennung

- Der Befehl **`sysctl hw.model`** gibt auf physischer Hardware normalerweise eine Mac-Modellkennung zurück und kann in einer VM einen anderen Wert liefern.<sup>[[3]](#references)</sup>
- Indem sie mit den Werten von **`hw.logicalcpu`** und **`hw.physicalcpu`** experimentieren, versuchen manche Schadprogramme, eine VM zu erkennen.<sup>[[4]](#references)</sup>
- Ein Loader kann bei der Suche nach einer VM vor dem Entpacken der nächsten Stufe auch über `sysctl` die Werte von `kern.hv_vmm_present` und `machdep.cpu.brand_string` abfragen. Diese Prüfungen ergänzen die weiter unten beschriebene Prüfung, ob ein Debugger angehängt ist, ersetzen sie jedoch nicht.<sup>[[20]](#references)</sup>
- Manche Schadprogramme können außerdem anhand der MAC-Adresse (00:50:56) **erkennen** , ob der Rechner auf **VMware** basiert.
- Es ist auch möglich, mit einfachem Code wie diesem festzustellen, **ob ein Prozess debuggt wird** :
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- Es kann auch den Systemaufruf `ptrace` mit dem Flag `PT_DENY_ATTACH` aufrufen. Dadurch wird verhindert, dass ein Debugger angehängt wird und den Prozess verfolgt. Im Abschnitt [PT_DENY_ATTACH](#page-title) findest du Informationen zum reihenfolgeabhängigen Verhalten von XNU, zur Protokollierung durch `debugserver` und zum ARM64-Patching-Ablauf.<sup>[[7]](#references)[[12]](#references)</sup>
- Es kann auch den Systemaufruf **`ptrace`** mit dem Flag **`PT_DENY_ATTACH`** aufrufen. Im Abschnitt [PT_DENY_ATTACH](#page-title) findest du Informationen zum reihenfolgeabhängigen Verhalten von XNU, zur Protokollierung durch `debugserver` und zum ARM64-Patching-Ablauf.<sup>[[7]](#references)[[12]](#references)</sup>
  - Du kannst prüfen, ob die Funktion **`sysctl`** oder **`ptrace`** **importiert** wird (das Schadprogramm könnte sie jedoch dynamisch importieren).
  - Wie in dieser Analyse beschrieben, „[Umgehung von Anti-Debugging-Techniken: macOS-ptrace-Varianten](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)“:<sup>[[7]](#references)</sup>\
    „_Die Meldung Process # exited with **status = 45 (0x0000002d)** ist normalerweise ein eindeutiges Zeichen dafür, dass das Debug-Ziel **PT_DENY_ATTACH** verwendet._“
#### <span class="translation-source-anchor" id="fork-process-handoff"></span>`fork()`-Prozessübergabe

Ein Prozess kann einem Debugger entgehen, der weiterhin an die ursprüngliche PID angehängt ist: Dazu ruft er beim Start `fork()` auf, beendet den Elternprozess (`fork()` gibt eine positive PID des Kindprozesses zurück) und führt die geschützte Logik nur im Kindprozess fort (`fork()` gibt `0` zurück). Die Auflösung von `fork` mit `dlsym(RTLD_DEFAULT, "fork")` entfernt auch die direkte Aufrufstelle von `_fork`, doch dies ist nur ein Hindernis für die Analyse: Die Symbolnamen-Zeichenfolge und der Datenfluss der dynamischen Auflösung bleiben in der Mach-O-Binärdatei sichtbar.<sup>[[13]](#references)[[14]](#references)</sup>

Unter arm64 lässt sich dieses Muster anhand des Datenflusses statt anhand fester Adressen erkennen: Die ersten beiden Argumente für `dlsym` werden in `x0` und `x1` übergeben, `RTLD_DEFAULT` kann als `-2` erscheinen (zum Beispiel `movn x0, #1`), und ein `adrp`/`add`-Paar erzeugt häufig die Adresse der Zeichenfolge `"fork"`. Verfolgen Sie nach dem `bl` zum `dlsym`-Stub den zurückgegebenen Zeiger von `x0` über dessen Nullprüfung und Speicherung bis zu einem späteren indirekten `blr`. Verfolgen Sie dann das Ergebnis von `fork()` in `w0`: Der Wert null führt zur Fortsetzung des Kindprozesses, positive Werte und `-1` dagegen zum Pfad des Elternprozesses beziehungsweise zum Fehlerpfad.<sup>[[13]](#references)[[14]](#references)</sup>

Eine statische Umgehung besteht darin, den indirekten Aufruf zu unterdrücken und die vorhandene Ergebnisprüfung so zu erzwingen, dass sie den Pfad des Kindprozesses nimmt. Wenn der Compiler beispielsweise die unten gezeigte Sequenz generiert hat, patchen Sie `blr` und die Ergebnisspeicherung zu `nop`, setzen Sie ein synthetisches Ergebnis von null und behalten Sie die Vergleichs- und Verzweigungslogik bei. Die Anwendung läuft dann unter der ursprünglichen PID weiter, ohne einen Kindprozess zu erstellen; die Instruktionsregister und Verzweigungsziele müssen an den analysierten Build angepasst werden.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## Core-Dumps

Core-Dumps werden erstellt, wenn:

- Das sysctl `kern.coredump` auf 1 gesetzt ist (Standardwert).
- Der Prozess nicht suid/sgid ist oder `kern.sugid_coredump` auf 1 gesetzt ist (Standardwert ist 0).
- Das Limit `AS_CORE` den Vorgang zulässt. Die Erstellung von Core-Dumps lässt sich mit `ulimit -c 0` unterbinden und mit `ulimit -c unlimited` wieder aktivieren.

In diesen Fällen werden die Core-Dumps entsprechend dem sysctl `kern.corefile` erzeugt und normalerweise unter `/cores/core/.%P` gespeichert.

## Fuzzing

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrash **analysiert abstürzende Prozesse und speichert einen Absturzbericht auf der Festplatte**. Ein Absturzbericht enthält Informationen, die **einem Entwickler dabei helfen können, die Ursache eines Absturzes zu diagnostizieren** .\
Für Anwendungen und andere Prozesse, die **im launchd-Kontext eines Benutzers ausgeführt werden**, läuft ReportCrash als LaunchAgent und speichert Absturzberichte im Verzeichnis `~/Library/Logs/DiagnosticReports/` des Benutzers.\
Für Daemons, andere Prozesse, die **im systemweiten launchd-Kontext ausgeführt werden** , und weitere privilegierte Prozesse läuft ReportCrash als LaunchDaemon und speichert Absturzberichte im systemweiten Verzeichnis `/Library/Logs/DiagnosticReports`.

Wenn Sie nicht möchten, dass Absturzberichte **an Apple gesendet werden** , können Sie dies deaktivieren. Andernfalls können Absturzberichte hilfreich sein, um **herauszufinden, warum ein Server abgestürzt ist**.

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>Ruhezustand

Verhindern Sie beim Fuzzing unter macOS, dass der Mac in den Ruhezustand wechselt:

- systemsetup -setsleep Nie
- pmset, Systemeinstellungen
- [KeepingYouAwake](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>SSH-Verbindungsabbruch

Wenn du über eine SSH-Verbindung fuzzst, solltest du sicherstellen, dass die Sitzung nicht abbricht. Ändere dazu die Datei sshd_config wie folgt:

- TCPKeepAlive Yes
- ClientAliveInterval 0
- ClientAliveCountMax 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>Interne Handler

**Auf der folgenden Seite** erfährst du, wie du herausfindest, welche App für die **Verarbeitung des angegebenen Schemas oder Protokolls** zuständig ist:


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>Netzwerkprozesse auflisten

Damit lassen sich Prozesse finden, die Netzwerkdaten verwalten:

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

Oder verwende `netstat` oder `lsof`

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>Zustandsbehaftetes Mach-IPC-Fuzzing

Von privilegierten Daemons bereitgestellte Mach-Dienste eignen sich als Fuzzing-Ziele, wenn ein nicht privilegierter oder sandboxbeschränkter Client ein Senderecht erlangen kann. Beginne mit dem `MachServices`-Eintrag des Daemons in launchd und verwende den [MIG-Analyse-Workflow](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md), um Nachrichten-IDs den Handlern zuzuordnen. Bevor du Bytes veränderst, setze einen Haltepunkt in der MIG-Serverroutine, während ein normaler Client den Dienst nutzt, und speichere gültige Anfragenachrichten als Seed-Eingaben. Behalte erforderliche Header-Felder, Nachrichtengrößen und die Anordnung der Deskriptoren bei, damit die Mutationen den Handler erreichen, statt sofort bei der Verteilung zu scheitern.<sup>[[17]](#references)</sup>

Viele Handler hängen von vorherigen Aufrufen ab. Lass den Harness den Dienstzustand initialisieren und verarbeite dann jede Fuzzing-Eingabe als Folge von **Operationen samt Argumenten**: Sende Einrichtungsanfragen (etwa zum Öffnen oder Erstellen), behalte zurückgegebene Kennungen und verwende sie in späteren Anfragen. So kann das Coverage-Feedback Zustandsübergänge erkunden, statt wiederholt an einer Prüfung auf nicht initialisierte Objekte hängen zu bleiben.<sup>[[17]](#references)</sup>

Bei einem Closed-Source-Ziel kann ein In-Process-Harness, das die MIG-Dispatch-Routine aufruft, mit Jackalope/TinyInst instrumentiert werden. Der [CoreAudioFuzz-Harness](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) ist eine konkrete Implementierung und kein sofort einsetzbarer Harness für andere Dienste.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Überprüfe jeden Absturz über den echten IPC-Pfad.** Ein Direct-Dispatch-Harness überspringt die Kernel-Validierung von Mach-Nachrichten und kann zu falsch positiven Ergebnissen führen, insbesondere wenn ungültige Out-of-Line-Speicherbereiche (OOL) oder Portdeskriptoren übergeben werden. Weise im Harness gültigen OOL-Speicher zu und spiele den minimierten Testfall anschließend mit `mach_msg` von einem Client mit dem ursprünglichen Dienstzugriff erneut ab. Überprüfe, ob der Daemon weiterhin abstürzt.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>Fuzzer

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

Funktioniert mit CLI-Tools

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

Es „**funktioniert einfach**“ mit vielen macOS-GUI-Tools. Einige Anwendungen haben zusätzliche Anforderungen, etwa eindeutige Dateinamen, eine bestimmte Dateiendung oder das Lesen von Dateien aus ihrem Sandbox-Container (`~/Library/Containers/com.apple.Safari/Data`).

Einige Beispiele:

```bash
# iBooks
litefuzz -l -c "/System/Applications/Books.app/Contents/MacOS/Books FUZZ" -i files/epub -o crashes/ibooks -t /Users/test/Library/Containers/com.apple.iBooksX/Data/tmp -x 10 -n 100000 -ez

# -l : Local
# -c : cmdline with FUZZ word (if not stdin is used)
# -i : input directory or file
# -o : Dir to output crashes
# -t : Dir to output runtime fuzzing artifacts
# -x : Tmeout for the run (default is 1)
# -n : Num of fuzzing iterations (default is 1)
# -e : enable second round fuzzing where any crashes found are reused as inputs
# -z : enable malloc debug helpers

# Font Book
litefuzz -l -c "/System/Applications/Font Book.app/Contents/MacOS/Font Book FUZZ" -i input/fonts -o crashes/font-book -x 2 -n 500000 -ez

# smbutil (using pcap capture)
litefuzz -lk -c "smbutil view smb://localhost:4455" -a tcp://localhost:4455 -i input/mac-smb-resp -p -n 100000 -z

# screensharingd (using pcap capture)
litefuzz -s -a tcp://localhost:5900 -i input/screenshared-session --reportcrash screensharingd -p -n 100000
```

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>Weitere Informationen zum Fuzzing unter macOS

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Incident Response unter OS X: Skripting und Analyse](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown – Summer of Fuzz: MacOS – DEF CON 29 AppSec Village](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [Die Kunst der Mac-Malware, Band I: Analyse](https://taomm.org/)
- [4] [No Starch Press – Die Kunst der Mac-Malware: Leitfaden zur Analyse schädlicher Software](https://nostarch.com/art-mac-malware)
- [5] [knight.sc – in diesem Blogbeitrag in diesem Abschnitt gespeicherte Informationen](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc – Apple-Binärdateien debuggen, die Pt Deny Attach verwenden](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com – Anti-Debugging-Techniken umgehen: macOS-ptrace-Varianten](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Apple Developer Forums – Strukturierte Xcode-Protokolle und `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User – Private Daten im vereinheitlichten macOS-Protokoll anzeigen](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Apple XNU: Definitionen der `ptrace.h`-Anfragen](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Apple XNU: Implementierung von `ptrace` in `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society – Interna von ptrace: Wie das Anhängen eines Debuggers verhindert wird](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples – fork-Beispiele](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society – Anti-Debugging-Technik mit dlsym und fork](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple – Berechtigung für Debugging-Tools](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Apple Developer Forums – Eine gehärtete Drittanbieter-App debuggen](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero – Die Schallmauer durchbrechen, Teil I: CoreAudio mit Mach-Nachrichten fuzzing](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero – CoreAudioFuzz-Harness](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero – Jackalope-Fuzzer](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist – Eine neue Version des MacSync-macOS-Stealers zielt auf Krypto-Enthusiasten und Entwickler ab](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
