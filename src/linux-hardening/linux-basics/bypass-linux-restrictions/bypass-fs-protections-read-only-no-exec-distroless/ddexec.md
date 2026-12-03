# DDexec / EverythingExec

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="context"></span>Hintergrund

Linux führt Programme normalerweise aus ausführbaren Dateien aus, die auf einem Datenträger oder im Speicher abgelegt sind. Eine ausführbare Datei lässt sich anhand ihres Pfadnamens oder Dateideskriptors identifizieren, sodass ein gewöhnlicher Dateisystempfad nicht immer erforderlich ist.<sup>[[2]](#references)</sup>

DDexec / EverythingExec nutzt den Speicher eines **bereits laufenden Prozesses**. Die Seite [Linux Fileless Execution](../../../post-exploitation/linux-fileless-execution.md) behandelt die Ausführung aus anonymen Dateien sowie die zugehörige Erkennung und forensische Erfassung; die Übersicht [Memory Bypasses](index.html#memory-bypasses) verweist außerdem auf MemExec und Memdlopen.<sup>[[1]](#references)</sup>

Diese Technik ermöglicht es, **gängige Schutzmaßnahmen wie Schreibschutz, noexec, Dateinamen-Whitelisting und Hash-Whitelisting zu umgehen**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dependencies"></span>Abhängigkeiten

Damit das endgültige Skript funktioniert, ist es auf die folgenden Tools angewiesen. Sie müssen auf dem angegriffenen System verfügbar sein (standardmäßig sind sie praktisch überall zu finden):

```
dd
bash | zsh | ash (busybox)
head
tail
cut
grep
od
readlink
wc
tr
base64
```

## <span class="translation-source-anchor" id="the-technique"></span>Die Technik

Wenn Sie den Speicher eines Prozesses beliebig verändern können, können Sie ihn übernehmen. Damit lässt sich ein bereits laufender Prozess kapern und durch ein anderes Programm ersetzen. Das können wir entweder mit dem Systemaufruf `ptrace()` erreichen (dazu müssen Sie Systemaufrufe ausführen können oder gdb muss auf dem System verfügbar sein) oder, was interessanter ist, indem wir in `/proc/$pid/mem` schreiben.<sup>[[1]](#references)</sup>

Die Datei `/proc/$pid/mem` bildet den gesamten Adressraum eines Prozesses eins zu eins ab (_z. B._ von `0x0000000000000000` bis `0x7ffffffffffff000` auf x86-64). Das bedeutet, dass das Lesen oder Schreiben in diese Datei am Offset `x` dem Lesen oder Ändern des Inhalts an der virtuellen Adresse `x` entspricht.

Nun müssen wir uns vier grundlegenden Problemen stellen:

- Im Allgemeinen dürfen nur Root und der Eigentümer der Datei sie ändern.
- ASLR.
- Wenn wir versuchen, eine Adresse zu lesen oder zu beschreiben, die nicht im Adressraum des Programms abgebildet ist, erhalten wir einen E/A-Fehler.

Für diese Probleme gibt es Lösungen, die zwar nicht perfekt, aber brauchbar sind:

- Die meisten Shell-Interpreter ermöglichen das Erstellen von Dateideskriptoren, die anschließend an Kindprozesse vererbt werden. Wir können einen Dateideskriptor mit Schreibberechtigung auf die Datei `mem` der Shell zeigen lassen … dann können Kindprozesse, die diesen Dateideskriptor verwenden, den Speicher der Shell ändern.
- ASLR ist nicht einmal ein Problem: Wir können die Datei `maps` der Shell oder eine andere Datei aus procfs überprüfen, um Informationen über den Adressraum des Prozesses zu erhalten.
- Wir müssen also mit `lseek()` in der Datei navigieren. In der Shell ist das nur mit dem berüchtigten `dd` möglich.

### <span class="translation-source-anchor" id="in-more-detail"></span>Im Detail

Die Schritte sind relativ einfach und erfordern keinerlei Fachkenntnisse, um sie zu verstehen:<sup>[[1]](#references)</sup>

- Analysiere die Binärdatei, die wir ausführen wollen, sowie den Loader, um herauszufinden, welche Speicherabbildungen sie benötigen. Erstelle dann einen „Shellcode“, der grob gesagt dieselben Schritte ausführt wie der Kernel bei jedem Aufruf von `execve()`:
  - Erstellen Sie diese Zuordnungen.
  - Lesen Sie die Binärdateien hinein.
  - Richten Sie die Berechtigungen ein.
  - Initialisieren Sie schließlich den Stack mit den Argumenten für das Programm und platzieren Sie den Hilfsvektor (den der Loader benötigt).
  - Springen Sie in den Loader und lassen Sie ihn den Rest erledigen (die vom Programm benötigten Bibliotheken laden).
- Ermitteln Sie aus der Datei `syscall` die Adresse, zu der der Prozess nach dem gerade ausgeführten Systemaufruf zurückkehrt.
- Überschreiben Sie diese Stelle, die ausführbar sein wird, mit unserem Shellcode (über `mem` können wir schreibgeschützte Seiten ändern).
- Übergeben Sie das Programm, das wir ausführen möchten, an die Standardeingabe des Prozesses (es wird vom genannten „Shell“-Code mit `read()` eingelesen).
- Ab diesem Punkt ist es Aufgabe des Loaders, die für unser Programm erforderlichen Bibliotheken zu laden und zu ihm zu springen.

**Sehen Sie sich das Tool an unter** [**https://github.com/arget13/DDexec**](https://github.com/arget13/DDexec).<sup>[[1]](#references)</sup>

## EverythingExec

Es gibt mehrere Alternativen zu `dd`. Eine davon, `tail`, ist derzeit das Standardprogramm, mit dem die Datei `mem` per `lseek()` durchlaufen wird (das war der einzige Grund für die Verwendung von `dd`). Zu diesen Alternativen gehören:<sup>[[1]](#references)</sup>

```bash
tail
hexdump
cmp
xxd
```

Wenn Sie die Variable `SEEKER` festlegen, können Sie das verwendete Suchprogramm ändern, _z. B._:

```bash
SEEKER=cmp bash ddexec.sh ls -l <<< $(base64 -w0 /bin/ls)
```

Wenn Sie ein weiteres gültiges Suchprogramm finden, das im Skript nicht implementiert ist, können Sie es dennoch verwenden, indem Sie die Variable `SEEKER_ARGS` festlegen:

```bash
SEEKER=xxd SEEKER_ARGS='-s $offset' zsh ddexec.sh ls -l <<< $(base64 -w0 /bin/ls)
```

Blockieren Sie dies, EDRs.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [DDexec: Eine Technik, um Binärdateien unter Linux dateilos und unauffällig auszuführen](https://github.com/arget13/DDexec)
- [2] [execveat(2) – Linux-Handbuchseite](https://manpages.debian.org/trixie/manpages-dev/execveat.2.en.html)

{{#include ../../../../banners/hacktricks-training.md}}
