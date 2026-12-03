# <span class="translation-source-anchor" id="fuzzing-methodology"></span>Fuzzing-Methodik

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mutational-grammar-fuzzing-coverage-vs-semantics"></span>Mutationsbasiertes Grammatik-Fuzzing: Abdeckung vs. Semantik

Beim **mutationsbasierten Grammatik-Fuzzing** werden Eingaben mutiert und bleiben dabei **grammatikkonform**. Im abdeckungsgesteuerten Modus werden nur Samples als Corpus-Seeds gespeichert, die **neue Abdeckung** auslösen. Bei **Sprachzielen** (Parsern, Interpretern, Engines) können so Bugs übersehen werden, die **semantische Datenflussketten** erfordern, bei denen die Ausgabe eines Konstrukts zur Eingabe eines anderen wird.<sup>[[1]](#references)</sup>

**Fehlermodus:** Der Fuzzer findet Seeds, die einzeln `document()` und `generate-id()` (oder ähnliche Primitive) ausführen, aber **den verketteten Datenfluss nicht erhalten**. Dadurch wird das „dem Bug näher liegende“ Sample verworfen, weil es keine zusätzliche Abdeckung erzielt. Bei **3 oder mehr abhängigen Schritten** wird die zufällige Rekombination aufwendig, und das Abdeckungsfeedback steuert die Suche nicht.<sup>[[1]](#references)</sup>

**Folgerung:** Ziehen Sie bei Abhängigkeiten-lastigen Grammatiken in Betracht, **mutationsbasierte und generative Phasen zu kombinieren** oder die Generierung auf Muster der **Funktionsverkettung** auszurichten (nicht nur auf die Abdeckung).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="corpus-diversity-pitfalls"></span>Fallstricke bei der Corpus-Diversität

Abdeckungsgesteuerte Mutation ist **gierig**: Ein Sample mit neuer Abdeckung wird sofort gespeichert und behält dabei oft große, unveränderte Bereiche. Mit der Zeit bestehen Corpora aus **nahezu identischen Duplikaten** und weisen nur eine geringe strukturelle Vielfalt auf. Aggressive Minimierung kann nützlichen Kontext entfernen. Ein praktikabler Kompromiss ist daher eine **grammatikbewusste Minimierung** , die **bei Erreichen einer Mindest-Tokenzahl stoppt** (Rauschen reduzieren und zugleich genügend umgebende Struktur erhalten, damit sich das Sample weiterhin gut mutieren lässt).<sup>[[1]](#references)</sup>

Eine praktische Corpus-Regel für mutationsbasiertes Fuzzing lautet: **Bevorzugen Sie eine kleine Menge strukturell unterschiedlicher Seeds, die die Abdeckung maximieren** , statt eines großen Haufens nahezu identischer Duplikate. In der Praxis bedeutet das meist Folgendes.<sup>[[1]](#references)[[3]](#references)</sup>

- Beginnen Sie mit **realen Samples** (öffentlichen Corpora, durch Crawling erfassten Daten, aufgezeichnetem Datenverkehr oder Dateisammlungen aus dem Ökosystem des Ziels).
- Reduzieren Sie sie mithilfe einer **abdeckungsbasierten Corpus-Minimierung** , statt jedes gültige Sample aufzubewahren.
- Halten Sie Seeds **klein genug** , damit Mutationen sinnvolle Felder treffen, statt die meisten Zyklen mit irrelevanten Bytes zu verbringen.
- Führen Sie nach größeren Änderungen am Harness oder an der Instrumentierung die Corpus-Minimierung erneut aus, da sich das „beste“ Corpus ändert, wenn sich die Erreichbarkeit ändert.

## <span class="translation-source-anchor" id="large-generated-programs-and-timeout-bias"></span>Große generierte Programme und Timeout-Verzerrung

Beim Fuzzing von Compilern und Interpretern muss eine Eingabe möglicherweise eine **Größenschwelle für den generierten Code** überschreiten, statt einen neuen Parser-Zweig zu erreichen. Im V8-[Beispiel mit dem Offset des Exception-Handlers](../binary-exploitation/chrome-exploiting.md#exception-handler-offsets-narrower-than-maximum-bytecode-size) musste ein gültiger Testfall über 256 MiB Bytecode umfassen, bevor der abgeschnittene Handler-Offset relevant wurde. Wiederholte `yield*`-Konstrukte konnten diese Grenze erreichen, doch das Kompilieren des Testfalls dauerte in einem Debug-Build mehrere Sekunden. Präferenzen für kleine Eingaben und kurze Timeouts bei der Ausführung können diese Fehlerklasse benachteiligen, selbst wenn die Grammatikabdeckung hoch ist. Prüfen Sie bei gepackten Offsets oder anderen längenabhängigen Metadaten Größenschwellen und Timeout-Richtlinien getrennt voneinander. Diese Empfehlung für die Kampagne ist eine Schlussfolgerung aus dem beschriebenen Fehlermodus.<sup>[[29]](#references)</sup>

## <span class="translation-source-anchor" id="comparison-aware-mutation-for-magic-values"></span>Vergleichsbewusste Mutation für magische Werte

Ein häufiger Grund dafür, dass Fuzzer stagnieren, ist nicht die Syntax, sondern **schwer zu überwindende Vergleiche**: Magic Bytes, Längenprüfungen, Enum-Zeichenfolgen, Prüfsummen oder Parser-Dispatch-Werte, die durch `memcmp`, Switch-Tabellen oder Ketten von Vergleichen abgesichert sind. Reine Zufallsmutationen verschwenden Zyklen damit, diese Werte Byte für Byte zu erraten.

Verwenden Sie für solche Ziele **Vergleichs-Tracing** (zum Beispiel Workflows im Stil von AFL++ `CMPLOG` / Redqueen), damit der Fuzzer Operanden fehlgeschlagener Vergleiche beobachten und Mutationen auf Werte ausrichten kann, die diese Vergleiche bestehen.<sup>[[3]](#references)</sup>

```bash
./configure --cc=afl-clang-fast
make
cp ./target ./target.afl

make clean
AFL_LLVM_CMPLOG=1 ./configure --cc=afl-clang-fast
make
cp ./target ./target.cmplog

afl-fuzz -i in -o out -c ./target.cmplog -- ./target.afl @@
```

**Praktische Hinweise:**

- Das ist besonders nützlich, wenn das Ziel tiefer liegende Logik hinter **Dateisignaturen**, **Protokollverben**, **Typ-Tags** oder **versionsabhängigen Feature-Bits** verbirgt.
- Kombinieren Sie dies mit **Wörterbüchern** , die aus realen Beispielen, Protokollspezifikationen oder Debug-Protokollen extrahiert wurden. Ein kleines Wörterbuch mit Grammatik-Tokens, Chunk-Namen, Verben und Trennzeichen ist oft wertvoller als eine riesige allgemeine Wortliste.
- Wenn das Ziel viele aufeinanderfolgende Prüfungen durchführt, lösen Sie zuerst die frühesten „Magic“-Vergleiche und minimieren Sie anschließend den resultierenden Korpus erneut, damit spätere Stufen mit bereits gültigen Präfixen beginnen.

## <span class="translation-source-anchor" id="fuzzing-file-apis-that-hide-a-filename-language"></span>Datei-APIs fuzzing, die eine Dateinamensprache verbergen

Ein Parameter namens `filename`, `path` oder `URL` kann ein Einstiegspunkt für einen Interpreter sein und nicht bloß eine wörtliche Dateisuche. Zum Beispiel wertet die Extended Filename Syntax (EFS) von CFITSIO Selektoren in eckigen Klammern, Zeilen-/Pixelausdrücke, berechnete Spalten, Histogramme und Transformationen aus, bevor sie das geöffnete Objekt zurückgibt; einige Formen erstellen außerdem temporäre Kopien. Ordnen Sie bei der Analyse der Angriffsfläche jede Öffnen-/Import-API als **Literalpfad** oder **interpretierten Pfad** ein und fuzzing Sie anschließend den Produktionseinstiegspunkt, den Anwendungen tatsächlich aufrufen.<sup>[[20]](#references)[[22]](#references)</sup>

Informationen zu den daraus entstehenden SSRF-, Dateikopier- und Protokollhandler-Primitiven sowie zu sichereren Literalpfad-APIs finden Sie unter [Mini-Sprachen in Dateinamen als SSRF-/Datei-Primitiven](../pentesting-web/ssrf-server-side-request-forgery/index.html#filename-mini-languages-as-ssrffile-primitives-cfitsio-efs).<sup>[[20]](#references)</sup>

### <span class="translation-source-anchor" id="keep-the-backing-object-separate-from-the-fuzzed-program"></span>Trennen Sie das zugrunde liegende Objekt vom gefuzzzten Programm

Wenn die Grammatik in einem Dateinamensuffix steckt, wird der Parser übersehen, wenn nur die Bytes der referenzierten Datei mutiert werden. Ein kleines Harness kann stattdessen einen Testfall als Zeichenfolge einlesen und an die interpretierte Öffnen-API übergeben; die CFITSIO-Kampagne erreichte die meisten EFS-Parser und -Auswerter, indem sie `fits_open_file()` im schreibgeschützten Modus aufrief. Halten Sie gültige zugrunde liegende Dateien separat bereit, damit sich Mutationen auf die Selektor-/Ausdruckssprache konzentrieren können, statt ständig den Basispfad zu beschädigen.<sup>[[22]](#references)</sup>

Verwenden Sie Seeds, die jeweils eine andere Grammatikfamilie erreichen, und erstellen Sie anschließend aus der Spezifikation und dem Lexer-/Parser-Quellcode ein kompaktes Wörterbuch. Wenn die Abdeckung stagniert, während Eingaben immer wieder im selben Syntaxfehlerpfad scheitern, bewahren Sie gültige Präfixe und ergänzen Sie Trennzeichen, Operatoren, Schlüsselwörter, Funktionsnamen und repräsentative Feldnamen, anstatt lediglich die Zeit für Zufallsmutationen zu erhöhen.<sup>[[22]](#references)</sup>

Führen Sie das Harness mit dem Grammatik-Wörterbuch aus, zum Beispiel:<sup>[[3]](#references)[[22]](#references)</sup>

```bash
afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@
```

### <span class="translation-source-anchor" id="contain-read-only-harness-side-effects"></span>Nebenwirkungen des schreibgeschützten Harnesses eindämmen

Ein schreibgeschütztes Bibliotheks-Flag garantiert keine testfallbedingte Nebenwirkungsfreiheit: Die Dateinamensprache kann die Eingabe umschreiben, Ausgabedateien erstellen oder temporäre Objekte materialisieren. Die CFITSIO-Kampagne zerstörte anfangs Seed-Dateien und hinterließ unerwartete Dateien im Dateisystem, sodass Bereinigung und Isolation erforderlich waren.<sup>[[22]](#references)</sup>

- Geben Sie jedem Worker ein entbehrliches Arbeitsverzeichnis und ein privates temporäres Verzeichnis.
- Stellen Sie Kopien kanonischer zugrunde liegender Dateien bereit; lassen Sie das Ziel niemals die einzige Korpus-Kopie verändern.
- Deaktivieren Sie den Netzwerkzugriff, sofern Remote-Backends nicht ausdrücklich das Ziel sind, und beschränken Sie beschreibbare Pfade mithilfe eines Containers, eines Mount-Namespace oder einer gleichwertigen Sandbox.
- Setzen Sie das Verzeichnis nach jeder Ausführung oder jedem Worker-Durchlauf zurück und behandeln Sie unerwartete Änderungen am Dateisystem als zusätzliche Befunde.

### <span class="translation-source-anchor" id="crash-to-patch-to-fuzz-loop"></span>Schleife aus Absturz, Patch und Fuzzing

Gruppieren Sie Abstürze vor der Reparatur, damit aus Tausenden Artefakten nicht Tausende Patch-Aufgaben werden. Bei der CFITSIO-Bewertung reduzierte AFLTriage die ursprüngliche Absturzmenge auf einige wenige Ursachen; die daraus entstandene Sicherheitsmeldung zeigt verschiedene Fehler, darunter fehlerhafte Prüfungen der Zielgröße, veraltete Zeiger nach `realloc()`, Rechenfehler und unsichere Parser-Bereinigungspfade.<sup>[[21]](#references)[[22]](#references)</sup>

1. Minimieren Sie eine repräsentative Eingabe pro Gruppe und reproduzieren Sie den Fehler mit AddressSanitizer.
2. Dokumentieren Sie den genauen fehlerhaften Zugriff, die Quellcodeposition, den Verlauf von Speicherzuweisungen und -freigaben sowie den Parserzustand, durch den die Invariante verletzt wurde.
3. Wenden Sie einen eng begrenzten Patch-Kandidaten an und erstellen Sie den Build mit denselben Instrumentierungen für Coverage und Sanitizer neu.
4. Spielen Sie den ursprünglichen Reproducer **und jede Eingabe aus seiner Gruppe** erneut ab; aktivieren Sie außerdem die Lecksuche, da eine Korrektur von Speicherfehlern die Speicherverwaltung auf einem Fehlerpfad beeinträchtigen kann.
5. Führen Sie Funktionstests mit echten Dateien aus und setzen Sie dann den Fuzzing-Lauf mit der angesammelten Queue fort (oder importieren Sie diese Queue erneut, wenn die Engine nach einer Änderung der Binärdatei ein neues Ausgabeverzeichnis benötigt).
6. Wiederholen Sie den Vorgang: Wird der erste oberflächliche Absturz beseitigt, können vorhandene Seeds oft einen tieferen Parserzustand erreichen.

Ein LLM kann Schritt 2 beschleunigen und einen Entwurf für Schritt 3 liefern, wenn es die abstürzende Eingabe, den Sanitizer-Bericht, den Harness und den relevanten Quellcode erhält; sein Patch bleibt jedoch unvertrauenswürdig. Ob die Reparatur akzeptiert wird, entscheiden die erneute Ausführung mit dem Sanitizer und die Regressionstests – nicht die Erklärung des Modells.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="richer-feedback-when-edge-coverage-collapses-different-paths"></span>Umfassenderes Feedback, wenn die Edge-Coverage unterschiedliche Pfade zusammenfasst

Die normale Edge-Coverage kann zwei Ausführungen nicht unterscheiden, die denselben Helper über unterschiedliche Aufrufer durchlaufen oder in einer Funktion unterschiedliche Kombinationen von Verzweigungen nehmen. Das ist bei gemeinsam genutzten Decodern, Protokoll-Dispatchern und Interpreter-Helpern wichtig, bei denen der **Pfad** zu einer Kante den aktiven Zustand bestimmt. Jeden Aufrufkontext naiv zu erfassen, ist ebenfalls riskant: Coverage-Map und Queue können enorm anwachsen. Die Forschung zu kontextsensitive Fuzzing empfiehlt daher, nur vielversprechende Kontexte genauer zu betrachten, statt den gesamten Aufrufgraphen als kontextsensitiv zu behandeln.<sup>[[14]](#references)</sup>

Neuere AFL++-Builds bieten zusätzlich zur normalen Edge-Coverage eine **Ball-Larus-Pfad-Coverage pro Funktion** . Dabei wird jedem azyklischen Pfad durch eine Funktion ein Feature zugewiesen; Schleifenrückkanten werden entfernt. So unterscheidet dieses Feedback Kombinationen von Verzweigungen, jedoch **nicht die Anzahl der Schleifendurchläufe**. Beginnen Sie mit der lockeren Stufe `1` und beschränken Sie strengere Modi anschließend auf verdächtigen Parser- oder Zustandsautomaten-Code, da die Anzahl der Pfade exponentiell wachsen kann.<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-fast
export CXX=afl-clang-fast++
export AFL_LLVM_PATH=1                 # 1=relaxed, 2=restricted, 3=strict
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

Bei einem Helper, der von vielen sicherheitsrelevanten Stellen aufgerufen wird, kann der LTO-Modus jeden Funktionspfad mit seiner unmittelbaren Aufrufstelle kombinieren:<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-lto
export CXX=afl-clang-lto++
export AFL_LLVM_LTO_CALLER=1
export AFL_LLVM_LTO_PATH=1
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

**Hinweise zur Kampagne:** Setzen Sie umfassenderes Feedback mit Bedacht ein und überwachen Sie die Kosten für Coverage-Map und Queue.<sup>[[13]](#references)[[14]](#references)</sup>

- Führen Sie parallel eine Instanz mit gewöhnlicher Edge-Coverage aus; umfassenderes Feedback ist nur dann nützlich, wenn die zusätzlichen Kosten für Queue und Map die Anzahl der Ausführungen pro Sekunde nicht beeinträchtigen.
- Verwenden Sie `AFL_LLVM_ALLOWLIST`, um die Instrumentierung von Pfaden und Aufrufern einzuschränken, wenn große, template-lastige Bibliotheken oder generischer Hilfscode die Map dominieren.
- Funktionen mit übermäßig vielen azyklischen Pfaden können von AFL++ übersprungen werden; Warnungen während der Kompilierung sind ein Hinweis darauf, dass das Ziel auf eine Zulassungsliste gesetzt oder eine weniger strenge Stufe verwendet werden sollte.
- Caller- und Pfadabdeckung unterstützt nur eine Aufruftiefe. Kombinieren Sie sie nicht mit tieferen Kontextstapeln.
- Pfad-IDs können sich zwischen großen LLVM-Versionen ändern. Verwenden Sie während eines Fuzzing-Durchlaufs eine unveränderte Toolchain und synchronisieren Sie PATH-basierte Korpora nicht so, als wären ihre Feature-IDs über verschiedene Builds hinweg stabil.
- Dieses Feedback ergänzt `CMPLOG`: Die Vergleichsverfolgung ermittelt, **welcher Wert eine Schutzbedingung erfüllt**, während Pfad-/Aufrufer-Feedback festhält, **welcher Weg und welche Zweigkombination dorthin geführt haben**.

## <span class="translation-source-anchor" id="stateful-fuzzing-sequences-are-seeds"></span>Zustandsbehaftetes Fuzzing: Sequenzen sind Seeds

Bei **Protokollen**, **authentifizierten Arbeitsabläufen** und **mehrstufigen Parsern** ist die interessante Einheit oft kein einzelner Datenblock, sondern eine **Nachrichtensequenz**. Das gesamte Transkript in eine Datei zu schreiben und blind zu mutieren, ist meist ineffizient, da der Fuzzer jeden Schritt gleichermaßen verändert, selbst wenn nur die spätere Nachricht den anfälligen Zustand erreicht.<sup>[[4]](#references)</sup>

Effektiver ist es, die **Sequenz selbst als Seed** zu behandeln und den **beobachtbaren Zustand** (Antwortcodes, Protokollzustände, Parserphasen, zurückgegebene Objekttypen) als zusätzliches Feedback zu verwenden.<sup>[[4]](#references)</sup>

- Behalten Sie **gültige Nachrichten am Anfang der Sequenz** unverändert bei und konzentrieren Sie Mutationen auf die Nachricht, die den **Übergang auslöst** .
- Speichern Sie Kennungen und vom Server erzeugte Werte aus früheren Antworten zwischen, wenn der nächste Schritt davon abhängt.
- Bevorzugen Sie Mutationen und das Zusammenfügen einzelner Nachrichten, statt das gesamte serialisierte Transkript als undurchsichtigen Datenblock zu mutieren.
- Wenn das Protokoll aussagekräftige Antwortcodes liefert, verwenden Sie diese als **kostengünstigen Zustandsindikator** , um Sequenzen zu priorisieren, die weiter vorankommen.

Aus demselben Grund bleiben authentifizierte Fehler, verborgene Übergänge oder Parserfehler, die „erst nach dem Handshake“ auftreten, beim herkömmlichen dateibasierten Fuzzing oft unentdeckt: Der Fuzzer muss **Reihenfolge, Zustand und Abhängigkeiten** bewahren, nicht nur die Struktur.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="android-binder-multi-client-driver-fuzzing"></span>Android Binder: Fuzzing eines Treibers mit mehreren Clients

Eine hohe Kantenabdeckung kann IPC-Treiberfehler dennoch übersehen, da die Abdeckung nichts über **Objektbesitz, Referenzzähler, ausstehende Nachrichten, die Reihenfolge der Bereinigung oder Thread-Interleavings** aussagt. Die Seite [Interna von Android Binder IPC](../binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.md) behandelt das Treiberobjektmodell; dieses Beispiel konzentriert sich auf das Fuzzer-Harness. Android Binder ist ein gutes Anschauungsmodell: Es reicht nicht aus, sowohl die Allokations- als auch die Freigabepfade zu erreichen, wenn der Fuzzer nicht mehrere Prozesse dazu bringen kann, in der erforderlichen Reihenfolge auf dasselbe Kernelobjekt zuzugreifen.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="model-the-protocol-not-isolated-ioctl-buffers"></span>Das Protokoll modellieren, nicht isolierte `ioctl`-Puffer

Stellen Sie einen Testfall als geordnete Grammatik aus **Clientidentität + Operation + strukturierte Argumente** dar. Der Binder-LKL-Fuzzer verwendet Protobuf und `libprotobuf-mutator` sowie einen persistenten Kontextmanager-Client und zwei gewöhnliche Clients. Ein semantisches Harness bewahrt dann die Beziehungen, die durch blinde Byte-Mutationen zerstört würden.<sup>[[15]](#references)</sup>

- Speichern Sie Werte aus früheren Operationen zwischen. `BC_FREE_BUFFER` muss beispielsweise einen Transaktionspuffer-Zeiger wiederverwenden, der von einem vorherigen `ioctl` zurückgegeben wurde.
- Erzeugen Sie gültige Standardantworten, damit synchrone Transaktionen abgeschlossen werden können und spätere Operationen erreichbar bleiben.
- Weisen Sie unmögliche Übergänge zurück, etwa Transaktionen an sich selbst oder mehrere ausstehende Transaktionen an dasselbe Ziel.
- Den Bootstrap-Zustand nur einmal außerhalb des Resets pro Eingabe initialisieren. Binder erlaubt pro Start nur eine Registrierung mit `BINDER_SET_CONTEXT_MGR`; würde dieser Client wiederholt zerstört und neu erstellt, wären spätere Eingaben ungültig.

Eine nützliche Vorlage für ein Lifetime-Race besteht darin, einen Client ein Objekt übertragen zu lassen, die Bereinigung eines Threads oder Prozesses zu starten und gleichzeitig den empfangenden Client den Transaktionspuffer freigeben zu lassen. Im Beispiel CVE-2020-0423 konnte eine Übertragung vom Typ `BINDER_TYPE_WEAK_BINDER`, gefolgt von einem `BINDER_THREAD_EXIT`, der mit `BC_FREE_BUFFER` konkurrierte, ein eingebettetes `binder_work` freigeben, während der Bereinigungspfad des beendenden Threads es noch verwendete.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="reintroduce-controlled-interleavings-in-a-userspace-kernel"></span>Kontrollierte Interleavings in einem Userspace-Kernel wieder einführen

Die [Linux Kernel Library (LKL)](https://github.com/lkl/linux) bindet den echten Kernelcode in einen Userspace-Harness ein und stellt dessen Syscall-Schnittstelle über `lkl_syscall` bereit. So lassen sich Protobuf-Zustand, Coverage und KASAN problemlos in einem Prozess koordinieren. Normalerweise führt LKL einen Syscall jedoch aus, ohne dass ein anderer Kernel-Thread ihn unterbricht. Füge für Race-Kampagnen an ausgewählten Grenzen zwischen Sperren und Entsperren sowie an Lifetime-Grenzen `schedule()`-Punkte ein und lass den Harness bei jeder Yield-Operation zufällig den nächsten Client auswählen. Halte diese Punkte gezielt, da jeder einzelne den Suchraum für die Ablaufplanung vergrößert. Der von den Forschern beschriebene Zufalls-Scheduler ist **nicht** Teil des vorgelagerten Binder-Fuzzers.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="build-and-replay-serialized-regression-seeds"></span>Serialisierte Regression-Seeds erstellen und erneut ausführen

Der vorgelagerte Harness bindet eine kompatible Version von `libprotobuf-mutator` ein, aktiviert mit `LKL_FUZZING=1` die LKL-Fuzzing-Instrumentierung und KASAN und aktiviert für Binder mit `MMU=1` die Option `CONFIG_MMU`.<sup>[[16]](#references)</sup>

```bash
PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  tools/lkl/scripts/libprotobuf-mutator-build.sh

make -C tools/lkl LKL_FUZZING=1 MMU=1 \
  PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  clean-conf fuzzers -j"$(nproc)"
```

Nachdem du eine absichtlich verwundbare Revision ausgecheckt oder die vorgelagert dokumentierten Rollback-Patches angewendet hast, kann ein serialisierter Seed den gesamten Zustandsübergang über mehrere Clients reproduzieren, ohne ihn in einem improvisierten C-Proof-of-Concept rekonstruieren zu müssen:<sup>[[16]](#references)</sup>

```bash
tools/lkl/fuzzers/binder/binder-fuzzer \
  tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
```

Betrachte den resultierenden KASAN-Use-after-free als Bestätigung dafür, dass der Seed den verwundbaren Lifetime-Pfad erreicht hat. Er demonstriert **nicht** die später erforderlichen Primitive für die Ausführung von Kernelcode oder eine Rechteausweitung.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="single-machine-diversity-trick-jackalope-style"></span>Trick für Vielfalt auf einem einzelnen Rechner (nach Art von Jackalope)

Eine praktische Möglichkeit, **generative Neuartigkeit** mit **der Wiederverwendung von Coverage** zu kombinieren, besteht darin, **kurzlebige Worker neu zu starten** , während ein Server dauerhaft läuft. Jeder Worker startet mit einem leeren Corpus, synchronisiert nach `T` Sekunden, läuft weitere `T` Sekunden mit dem zusammengeführten Corpus, synchronisiert erneut und wird anschließend beendet. So entstehen **bei jeder Generation neue Strukturen** , während die angesammelte Coverage weiterhin genutzt wird.<sup>[[1]](#references)[[2]](#references)</sup>

**Server:**

```bash
/path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout
```

**Aufeinanderfolgende Worker (Beispielschleife):**

<details>
<summary>Neustartschleife für Jackalope-Worker</summary>

```python
import subprocess
import time

T = 3600

while True:
  subprocess.run(["rm", "-rf", "workerout"])
  p = subprocess.Popen([
      "/path/to/fuzzer",
      "-grammar", "grammar.txt",
      "-instrumentation", "sancov",
      "-in", "empty",
      "-out", "workerout",
      "-t", "1000",
      "-delivery", "shmem",
      "-iterations", "10000",
      "-mute_child",
      "-nthreads", "6",
      "-server", "127.0.0.1:8337",
      "-server_update_interval", str(T),
      "--", "./harness", "-m", "@@",
  ])
  time.sleep(T * 2)
  p.kill()
```

</details>

**Hinweise:**

- `-in empty` erzwingt für jede Generation ein **neues Corpus** .
- `-server_update_interval T` simuliert eine **verzögerte Synchronisierung** (zuerst Neuartigkeit, später Wiederverwendung).
- Im Grammar-Fuzzing-Modus wird **die anfängliche Synchronisierung mit dem Server standardmäßig übersprungen** (`-skip_initial_server_sync` ist nicht erforderlich).
- Das optimale `T` ist **zielabhängig**; am besten funktioniert meist ein Wechsel, nachdem der Worker den Großteil der „einfachen“ Coverage gefunden hat.

## <span class="translation-source-anchor" id="snapshot-fuzzing-for-hard-to-harness-targets"></span>Snapshot-Fuzzing für schwer zu instrumentierende Ziele

Wenn der Code, den Sie testen möchten, erst **nach einem hohen Einrichtungsaufwand** erreichbar ist (etwa nach dem Starten einer VM, dem Abschließen einer Anmeldung, dem Empfang eines Pakets, dem Parsen eines Containers oder dem Initialisieren eines Dienstes), ist **Snapshot-Fuzzing** eine nützliche Alternative: den bereiten Prozess- oder VM-Zustand erfassen, jeden Testfall in den Eingabepfad des Ziels einspeisen, bis zum Absturz oder Timeout ausführen und den Snapshot wiederherstellen. Dadurch müssen Initialisierung oder Protokollpräfixe nicht wiederholt werden. Das ist nützlich für **Netzwerkdienste**, **Firmware**, **Angriffsflächen nach der Authentifizierung** und **binäre Ziele**.<sup>[[9]](#references)[[10]](#references)</sup>

1. Führen Sie das Ziel aus, bis der interessante Zustand erreicht ist.
2. Erstellen Sie an diesem Punkt einen Snapshot von **Speicher und Registern** .
3. Schreiben Sie für jeden Testfall die mutierte Eingabe direkt in den relevanten Gast- oder Prozesspuffer.
4. Führen Sie die Ausführung bis zu einem Absturz, Timeout oder Reset fort.
5. Stellen Sie den Snapshot wieder her; bei VM-Zielen sollten Sie, sofern unterstützt, nur die **geänderten Seiten** wiederherstellen, und wiederholen Sie den Vorgang.

Platzieren Sie den Snapshot so nah wie praktikabel am ersten aufwendigen Parse- oder Dispatch-Schritt, beispielsweise nach einem `recv`/`read` oder einer Paketdeserialisierung, und erfassen Sie den vom Ziel verwendeten Eingabepuffer. Dies entspricht dem Prinzip der adaptiven Platzierung: Der Snapshot wird tiefer in die Eingabeverarbeitung verschoben, um wiederholte Arbeit zu vermeiden.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="incremental-snapshots-for-protocol-states"></span>Inkrementelle Snapshots für Protokollzustände

Ein fester Snapshot vermeidet zwar Einrichtungsaufwand, erkundet aber nicht automatisch Übergänge, für die mehrere gültige Nachrichten erforderlich sind. Ein LibAFL-Qemu-Harness kann Schreibzugriffe auf ein Protokollzustandsfeld überwachen und bei einer Zustandsänderung einen neuen Snapshot speichern. Im [libslirp-TCP-Harness](https://github.com/quarkslab/slirp_snapshots_stateful) überwacht es `tcpcb.t_state`, hasht Zustands- und Antwortflags, um doppelte Snapshots zu erkennen, und speichert geänderte Seiten relativ zu einem übergeordneten Snapshot. Vor der Mutation der nächsten strukturierten Nachricht stellt es den ausgewählten Snapshot über die Kette seiner übergeordneten Snapshots wieder her. Der Testfall enthält eine `SnapshotId` und generierte Eingabebytes (`gen_bytes`); der Snapshot-Manager verwaltet die für die Wiedergabe erforderliche Beziehung zum übergeordneten Snapshot.<sup>[[27]](#references)[[28]](#references)</sup>

Das User-Mode-`SnapshotModule` von LibAFL-Qemu speichert Speicherzuordnungen und den Zielspeicher, aber keine CPU-Register. Bewahren Sie diese bei Bedarf separat auf. Der beschriebene Manager unterstützt einen einzelnen Snapshot-Stammbaum und kann Snapshot-IDs nicht zwischen Workern gemeinsam nutzen. Auch der Mehrfach-Snapshot-Modus kann den QASAN-Shadow-State nicht direkt wiederverwenden. Für die Offline-Triage rekonstruieren Sie die Eingabekette in einem separaten instrumentierten Prozess. Bei Verwendung von `AsanHostModule` und `DrCovModule` führt `fuzzer.evaluate_input` die erforderlichen `pre_exec`/`post_exec`-Callbacks aus; `qemu.run` allein tut dies nicht.<sup>[[27]](#references)[[28]](#references)</sup>

### <span class="translation-source-anchor" id="catch-logical-ring-buffer-overreads"></span>Logische Ringpuffer-Überläufe erkennen

Ein Lesezugriff über die *Anzahl gültiger Daten* eines Puffers hinaus kann innerhalb seiner Speicherzuweisung bleiben und der gewöhnlichen ASAN-Erkennung entgehen. Das [Beispiel mit dringenden Daten in libslirp](../binary-exploitation/qemu-kvm-vm-escape-chains.md#tcp-urgent-pointer-vs-valid-ring-buffer-bytes) läuft außerdem bei einer vorzeichenlosen Byteanzahl unter. Wenn der Quellcode verfügbar ist, kann eine Instrumentierung für Überläufe vorzeichenbehafteter/vorzeichenloser Ganzzahlen diesen Nebeneffekt erkennen; unterscheide absichtliche Überläufe von TCP-Sequenznummern, bevor du Meldungen unterdrückst. Ein stärkerer, vorgeschlagener Orakelmechanismus besteht darin, die benutzerdefinierte Ringpuffer-Speicherzuweisung zu vergiften, nur gültige Bereiche freizugeben, während der interne Allocator fortschreitet, und freigegebene Bereiche erneut zu vergiften. LibAFL-Qemu stellt eine ASAN-Poisoning-API für Ziele bereit, bei denen eine Instrumentierung des Quellcodes unpraktikabel ist.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="linux-kernel-race-exploration-with-maccconc"></span>Race-Conditions im Linux-Kernel mit MAccConc untersuchen

[MAccConc](https://github.com/googleprojectzero/MAccConc) macht zeitkritische Race-Conditions im Linux-Kernel zu wiederholbaren Speicherzugriffsplänen. Das Tool kann Zwei-Kontext-Ausführungen vom Typ **A-B-A** automatisch aufzählen oder Analysten über eine Terminal-Benutzeroberfläche bzw. GUI Reihenfolgebedingungen vorgeben lassen. Dies ist ein experimentelles Forschungswerkzeug und kein vollständiger Nebenläufigkeits-Fuzzer: Derzeit benötigt es LLVM 23+ und den gepatchten Kernel des Projekts; die Befehlszeilenwerkzeuge unterstützen zwei Test-Threads, und die vorgeschlagene Fuzzing-Schicht für Userspace ist nicht implementiert.<sup>[[17]](#references)[[18]](#references)</sup>

### <span class="translation-source-anchor" id="collect-cross-context-communication-points"></span>Kommunikationspunkte zwischen Ausführungskontexten erfassen

Erstelle den instrumentierten Kernel mit KASAN-Outline-Callbacks und der gepatchten KCOV-Unterstützung für Speicheraufzeichnungen. Die Projekt-README empfiehlt außerdem, die Optimierung für Geschwisteraufrufe zu deaktivieren, damit Aufrufstapel verwendbar bleiben.<sup>[[17]](#references)[[18]](#references)</sup>

```text
CONFIG_KASAN=y
CONFIG_KASAN_OUTLINE=y
CONFIG_KCOV=y
CONFIG_KCOV_EXT_RECORDS=y
CONFIG_KCOV_MEMORY=y
CONFIG_KALLSYMS_ALL=y
CONFIG_DEBUG_INFO_DWARF5=y
CONFIG_PREEMPT=y
CONFIG_RANDOMIZE_BASE=n
```

```bash
export KCFLAGS="-fno-optimize-sibling-calls -mllvm -sanitizer-coverage-prune-blocks=false"
```

Der KASAN-Outline-Modus (`asan-instrumentation-with-call-threshold=0`) wandelt instrumentierte Zugriffe in Hilfsfunktionsaufrufe um. Die MAccConc-Kernel-Patches deaktivieren `asan-opt-same-temp`, damit aufeinanderfolgende Zugriffe nicht zusammengeführt werden; deaktiviere auch die Optimierung `asan-opt-globals`, wenn Race-Conditions bei globalen Variablen sichtbar sein müssen. KCOV überträgt die resultierenden Aufzeichnungen an den Userspace. Vergleiche Zugriffe aus verschiedenen Ausführungskontexten und behalte Paare bei, deren Bytebereiche sich überschneiden und bei denen mindestens eine Seite schreibt; behandle `kfree()` ebenfalls als Schreibzugriff, damit auch Änderungen der Objektlebensdauer als Kandidaten infrage kommen.<sup>[[17]](#references)</sup>

Bei Arbeiten, die den auslösenden Task verlassen, etwa der Paketverarbeitung oder RCU-Callbacks, muss das Subsystem ein KCOV-Handle für Remote-Coverage weitergeben. Upstream-Remote-KCOV ist optional und steht nicht automatisch für beliebige Hintergrundarbeiten zur Verfügung; eine fehlende Weitergabe kann daher eine reale Interaktion unsichtbar machen.<sup>[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="identify-the-same-dynamic-access-on-every-run"></span>Denselben dynamischen Zugriff bei jedem Durchlauf identifizieren

Wiederhole den Test nicht anhand einer konkreten Heap-Adresse, die sich nach jeder Speicherzuweisung ändern kann, und auch nicht nur anhand einer Instruktionsadresse, die innerhalb von Hilfsfunktionen wie `memcpy()` und `spin_lock()` mehrdeutig ist. MAccConc verwendet einen **Aufrufstapel mit Zählwerten**: Jeder Frame identifiziert einen aufgerufenen Unterprogrammcode sowie die Anzahl seiner Aufrufe innerhalb des Aufrufers; das letzte Element identifiziert die Speicherzugriffs-Instruktion. SanitizerCoverage-Aufzeichnungen zu Funktionsaufrufen und -rückgaben ermöglichen es dem Userspace, diese dynamische Kennung zu rekonstruieren, die trotz geänderter Adressen und nicht zusammenhängender Kontrollflussänderungen stabil bleibt.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="convert-candidate-pairs-into-forced-schedules"></span>Kandidatenpaare in erzwungene Ausführungspläne umwandeln

Das gepatchte `KCOV_SET_DI`-Ioctl verknüpft eine um einen Zähler ergänzte Zugriffskennung mit einer Aktion für ein gemeinsam genutztes Flag.<sup>[[17]](#references)</sup>

| Aktion | Semantik |
| --- | --- |
| `DI_STACK_WAKE_PRE` | Flag *N* unmittelbar vor dem ausgewählten Zugriff setzen. |
| `DI_STACK_WAIT` | Vor dem ausgewählten Zugriff warten, bis Flag *N* gesetzt ist oder das konfigurierte Zeitlimit abläuft. |
| `DI_STACK_WAKE_POST` | Flag *N* unmittelbar nach dem ausgewählten Zugriff setzen. |

Für eine partielle **A-happens-before-B** -Nebenbedingung `DI_STACK_WAKE_POST` an A und `DI_STACK_WAIT` an B mit demselben Flag anhängen. Bei einem vollständig festgelegten Ablauf mit zwei Kontexten B zunächst blockieren; anschließend weckt A B auf und wartet am ersten Übergabepunkt. B führt beim nächsten Übergang die umgekehrte Operation aus. Letzteres entspricht einem deterministischen Kontextwechsel und wird vom automatischen A-B-A-Explorer verwendet.<sup>[[17]](#references)</sup>

Für einen minimalen Testlauf den Testfall mit den vier Hooks (`test_setup`, zwei Thread-Funktionen und `test_end`) als Shared Library kompilieren, einen nicht eingeschränkten Trace erfassen und anschließend A-B-A-Kandidaten durchlaufen oder manuelle Nebenbedingungen um verdächtige Zugriffe ergänzen.<sup>[[18]](#references)</sup>

```bash
cc -shared -fPIC -o testcase.so testcase.c
./kcov-autorace ./testcase.so
# or interactively:
./kcov-terminal ./testcase.so
```

Zeitüberschreitungen getrennt von erfolgreichen Umordnungen betrachten: Eine angeforderte Reihenfolge ist möglicherweise unmöglich, weil eine Sperre oder eine Abhängigkeit bei Initialisierung/Veröffentlichung verhindert, dass der zweite Kontext seinen Einspeisepunkt erreicht. Auch die blinden Flecken von KASAN beachten: Direkte Stack-Zugriffe werden normalerweise nicht gehookt, sofern sie nicht außerhalb der Grenzen liegen könnten; globale Variablen werden bei der Standardoptimierung ausgelassen, und aktuelle Compiler können ASAN- und TSAN-Hooks nicht gleichzeitig erzeugen. Schließlich verliert der Prototyp bei einem Panic des Gasts seinen KCOV-Puffer. Daher sollte eine unabhängige Crash-Konsole bzw. ein unabhängiger Crash-Orakel verfügbar sein.<sup>[[17]](#references)</sup>

Für zukünftiges nebenläufigkeitsgesteuertes Fuzzing Zugriffsübersichten für Speicher pro Eingabe oder Systemaufruf aufzeichnen, Operationen paaren, die kontextübergreifende Kommunikationspunkte bilden würden, und anschließend nur diese Kombinationen untersuchen. VM-Snapshots stabilisieren globalen Zustand und Adressen; ohne Snapshots können Metadaten zum Allokationsort Objekte über mehrere Läufe hinweg abstrahieren. Dies ist eine vorgeschlagene Erweiterung und keine Funktion der aktuellen MAccConc-Userspace-Tools.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="harness-introspection-find-shallow-fuzzers-early"></span>Harness-Introspektion: Flache Fuzzer frühzeitig erkennen

Wenn ein Testlauf ins Stocken gerät, liegt das Problem oft nicht am Mutator, sondern am **Harness**. Mit **Introspektion von Erreichbarkeit und Coverage** lassen sich Funktionen finden, die vom Fuzzing-Ziel aus statisch erreichbar sind, aber dynamisch selten oder gar nicht abgedeckt werden. Diese Funktionen weisen gewöhnlich auf eines von drei Problemen hin.<sup>[[12]](#references)</sup>

- Das Harness steigt zu spät oder zu früh in das Ziel ein.
- Im Seed-Korpus fehlt eine ganze Funktionsfamilie.
- Das Ziel benötigt tatsächlich ein **zweites Harness** anstelle eines überladenen „Alles-erledigen“-Harness.

Bei Workflows im Stil von OSS-Fuzz/ClusterFuzz kann Fuzz Introspector die statische Erreichbarkeit mit der Laufzeit-Coverage vergleichen und Berichte aus einem zeitlich begrenzten Lauf oder einem öffentlichen Korpus erstellen.<sup>[[12]](#references)</sup>

```bash
python3 infra/helper.py introspector libdwarf --seconds=30
python3 infra/helper.py introspector libdwarf --public-corpora
```

Verwenden Sie den Bericht, um zu entscheiden, ob Sie einen neuen Harness für einen noch nicht getesteten Parserpfad hinzufügen, den Korpus für ein bestimmtes Feature erweitern oder einen monolithischen Harness in kleinere Einstiegspunkte aufteilen sollten.

## <span class="translation-source-anchor" id="graph-first-fuzz-target-selection-and-mutation-triage"></span>Fuzzing-Ziele graphenbasiert auswählen und Mutationsüberlebende priorisieren

Wenn Ihnen bereits **Ergebnisse der statischen Analyse**, **Überlebende des Mutationstests** und **Coverage-Berichte** vorliegen, sollten Sie diese nicht als voneinander unabhängige Listen priorisieren. Erstellen Sie zunächst einen **Aufrufgraphen** , ergänzen Sie die Knoten um Angaben zur **zyklomatischen Komplexität**, zur **Erreichbarkeit über Einstiegspunkte bzw. nicht vertrauenswürdige Eingaben** sowie zu externen Befunden und stellen Sie dann Fragen zum Graphen.<sup>[[5]](#references)[[6]](#references)</sup>

- Welche Funktionen mit hoher Komplexität sind von nicht vertrauenswürdigen Eingaben aus erreichbar?
- Welche Mutationsüberlebenden liegen auf Pfaden von Parsern und Handlern zu sicherheitskritischem Code?
- Welche Funktionen sind architektonische Engpässe mit ungewöhnlich großem **Schadensradius**?

So lassen sich in der Regel bessere Fuzzing-Ziele finden als allein anhand der „geringsten Abdeckung“. Ein Parser oder Decoder mit **hoher Komplexität** und bestätigter **Erreichbarkeit von außen** ist ein aussichtsreicherer Kandidat für einen Harness als ein isolierter interner Helfer mit geringer Abdeckung, aber ohne vom Angreifer kontrollierbaren Pfad.

### <span class="translation-source-anchor" id="practical-triage-workflow"></span>Praktischer Triage-Ablauf

1. Erstellen Sie aus der Codebasis einen **Codegraphen** und ermitteln Sie für jede Funktion Komplexitäts- und Verzweigungsmetriken.
2. Erfassen Sie **Einstiegspunkte** , die vom Angreifer kontrollierte Eingaben annehmen: Request-Handler, Decoder, Importer, Protokollparser sowie CLI- und Datei-Reader.
3. Führen Sie **Pfadabfragen** von diesen Einstiegspunkten zu den infrage kommenden Funktionen aus, um erreichbare Angriffsflächen von totem oder ausschließlich internem Code zu unterscheiden.
4. Priorisieren Sie Knoten, die Folgendes vereinen:
   - hohe **zyklomatische Komplexität**
   - bestätigte **Erreichbarkeit über nicht vertrauenswürdige Eingaben**
   - großer **Schadensradius** oder viele nachgelagerte Abhängigkeiten
   - ergänzende Belege wie **SARIF** -Befunde, Prüfvermerke oder Mutationsüberlebende
5. Schreiben Sie zuerst gezielte Harnesses für die am höchsten bewerteten Knoten, insbesondere für **Parser und Codecs** wie Hex-, Base64-, IP- und Nachrichtendecoder.

### <span class="translation-source-anchor" id="mutation-survivors-equivalent-vs-actionable"></span>Mutationsüberlebende: äquivalent oder relevant?

Mutationstests liefern oft eine unübersichtliche Liste von Überlebenden. Bevor Sie jeden Überlebenden als Sicherheitslücke einstufen, sollten Sie den Graphen nutzen und Folgendes fragen:

- Ist die mutierte Funktion über einen vom Angreifer kontrollierten Einstiegspunkt erreichbar?
- Sind alle Aufrufpfade durch stärkere Invarianten eingeschränkt als die mutierte Prüfung?
- Befindet sich der Knoten in totem Code, rein formatierungsbezogener Logik oder in einem arithmetischen bzw. Parserpfad mit großen Auswirkungen?

Überlebende, die weiterhin unerreichbar oder strukturell eingeschränkt sind, sind oft **äquivalente Mutanten**. Überlebende, die **erreichbar** sind und **Grenzbedingungen**, **Überlauf-/Übertragswege** oder **sicherheitskritische Arithmetik bzw. Parsing** berühren, sollten übernommen werden in:

- neue Fuzzing-Harnesses
- direkte Eigenschafts-/Invarianten-Tests
- gezielte Grenzfall-Testvektoren

### <span class="translation-source-anchor" id="correlate-external-findings-onto-the-graph"></span>Externe Befunde dem Graphen zuordnen

Wenn Ihre SAST-Pipeline **SARIF** exportiert, ordnen Sie Befunde anhand von **Datei + Zeilenbereich** den Graphknoten zu und verwenden Sie den Graphen, um die Auswirkungen weiter zu untersuchen.<sup>[[6]](#references)</sup>

- den **Wirkungsradius** der markierten Funktion berechnen
- prüfen, ob der Befund auf einem Pfad von einem Einstiegspunkt liegt
- nahe beieinanderliegende Befunde gruppieren, die zum selben Engpass zusammenlaufen

Das ist hilfreich, wenn Sie entscheiden, ob Sie Zeit fürs Fuzzing einer bestimmten Funktion aufwenden sollten: Ein Knoten, der **erreichbar** und **komplex** ist und für den bereits **SAST-Treffer** vorliegen, ist oft ein besseres Ziel als ein lediglich komplexer Knoten ohne Angreiferpfad.

Beispiel-Workflow mit Trailmark.<sup>[[6]](#references)</sup>

```bash
uv pip install trailmark
trailmark analyze --complexity 10 path/to/project
```

```python
from trailmark.query.api import QueryEngine

engine = QueryEngine.from_directory("path/to/project", language="c")
engine.preanalysis()
engine.complexity_hotspots(10)
engine.paths_between("handle_request", "parse_ipv6")
```

Die entscheidende Methodik ist die Schnittmenge: **Komplexität x Exposition x Auswirkung**. Verwenden Sie den Graphen, um Fuzzing-Ziele mit dem höchsten erwarteten Sicherheitswert auszuwählen, und nutzen Sie anschließend überlebende Mutationen, um zu entscheiden, welche Grenzen und Invarianten Ihr Harness gezielt testen muss.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="differential-fuzzing-of-cryptographic-key-encodings"></span>Differenzielles Fuzzing kryptografischer Schlüsselcodierungen

Beginnen Sie mit gültigen serialisierten Schlüsseln oder standardisierten Testvektoren. Verändern Sie codierte Felder, ohne die Länge und Struktur zu beschädigen, die zum Erreichen der Import- und Operationspfade erforderlich sind, und übergeben Sie dann dieselben Bytes an unabhängige Implementierungen. Vergleichen Sie Akzeptanz und Fehler. Für randomisierte Signaturen und Chiffretexte benötigen Sie Korrektheitsorakel statt eines Byte-für-Byte-Vergleichs: Verifizieren Sie Signaturen oder vergleichen Sie die gemeinsamen Geheimnisse eines Kapselungs-/Entkapselungs-Roundtrips. Testvektoren belegen die Konformität für bekannte Fälle; differenzielle Mutation untersucht darüber hinaus fehlerhafte Codierungen.<sup>[[23]](#references)[[26]](#references)</sup>

Verwenden Sie für diese Schlüsselformate formatspezifische Orakel:<sup>[[24]](#references)[[25]](#references)[[26]](#references)</sup>

- **Erweiterte ML-DSA-Signaturschlüssel:** Verändern Sie gepackte Koeffizienten von `s1` oder `s2` so, dass sie außerhalb von `[-η, η]` liegen, während der Schlüssel weiterhin geparst werden kann. Prüfen Sie, ob der Import oder die Signierung den Schlüssel zurückweist und ob eine daraus erzeugte Signatur verifiziert werden kann. Unterschiede bei der Akzeptanz allein stellen keine Verstöße gegen Normen dar, da FIPS 204 keine zusätzlichen Prüfungen privater Schlüssel vorschreibt. Siehe den [Mechanismus der bedingten Datenpreisgabe](../crypto/public-key/#malformed-ml-dsa-signing-keys-and-rejection-sampling-leakage).
- **ML-KEM-Schlüsselpaare:** Unterscheiden Sie die vorgeschriebenen Prüfungen des Kapselungsschlüssels und der Entkapselungseingabe von der optionalen paarweisen Konsistenzprüfung (PCT) eines importierten Schlüsselpaars. Kapseln Sie mit dem öffentlichen Schlüssel, entkapseln Sie mit dem privaten Schlüssel und vergleichen Sie die gemeinsamen Geheimnisse; eine Abweichung kann verschlüsselte Kommunikation beeinträchtigen, selbst wenn die einzelnen Schlüssel die Eingabeprüfungen bestehen. Prüfen Sie, ob die API Eingaben während der Operation oder über einen separaten Aufruf validiert; libcrux stellt `validate_public_key(pk)` und `validate_private_key(sk, ct)` bereit, die eine PCT nicht ersetzen.
- **Rohe XMSS-/XMSSMT-Schlüssel:** Testen Sie serialisierte **Signatur- und Verifikationsschlüssel** über verschiedene Parametersätze hinweg auf Roundtrips, nicht nur Operationen mit Schlüsseln im Speicher. XMSS und XMSSMT haben getrennte Vier-Byte-OID-Namensräume. Ein Parser, der nur OIDs auswertet und zuerst XMSS versucht, kann daher einen kollidierenden XMSSMT-Schlüssel falsch klassifizieren und den Import ablehnen. Der gemeldete RustCrypto-Parser veranschaulicht einen Interoperabilitäts-/Verfügbarkeitsfehler, keine Signaturfälschung.

## <span class="translation-source-anchor" id="go-fuzzing-with-gosentry-stronger-engine-typed-inputs-and-differential-checks"></span>Fuzzing in Go mit gosentry: leistungsfähigere Engine, typisierte Eingaben und Differenzialprüfungen

Wenn ein Go-Ziel bereits über einen nativen `testing.F`-Harness verfügt, besteht ein praktischer Upgrade-Pfad darin, denselben Harness mit [gosentry](https://github.com/trailofbits/gosentry) auszuführen – einer geforkten Go-Toolchain, die `go test -fuzz` beibehält, aber das Backend durch **LibAFL** ersetzt.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true
```

Das ist nützlich, wenn der native Go-Fuzzer bei **schwierigen Vergleichen**, **typisierten Eingaben** oder **parserlastigen Formaten** ins Stocken gerät. Die Methodik bleibt dieselbe:

- Verwenden Sie weiterhin `f.Add(...)` für Seeds und `f.Fuzz(...)` für den Callback.
- Verwenden Sie denselben Harness, führen Sie ihn aber mit gosentrys `go`-Binärdatei statt mit der Standard-Toolchain aus.
- Behandeln Sie die resultierende Kampagne wie einen normalen, coverage-gesteuerten Lauf, allerdings mit LibAFL-Scheduling und -Mutationen sowie besseren ergänzenden Detektoren.

### <span class="translation-source-anchor" id="turn-silent-failures-into-fuzz-findings"></span>Stille Fehler in Fuzzing-Befunde verwandeln

Ein wiederkehrendes Problem bei Go-Sicherheitsanalysen ist, dass gefährliches Verhalten standardmäßig oft **nicht** zu einem Absturz führt. Mit gosentry können Sie mehrere Arten von „schlechten, aber stillen“ Zuständen als Befunde erfassen.<sup>[[7]](#references)[[8]](#references)</sup>

- `--panic-on=pkg.Func,...`, damit ausgewählte Logging-/Fehlerpfade wie Abstürze behandelt werden (nützlich für Codepfade im Stil von `log.Fatal`, die andernfalls nur protokollieren und fortfahren).
- `--catch-races=true`, um neu entdeckte Queue-Einträge mit dem Go-Race-Detector erneut auszuführen.
- `--catch-leaks=true`, um neue Queue-Einträge mit `goleak` erneut auszuführen und bei Goroutine-Leaks abzubrechen.
- Die Hang-Behandlung von LibAFL erfasst **Endlosschleifen / sehr langsame Eingaben** als Fuzzing-Befunde, statt sie als Timeouts verschwinden zu lassen.
- Arithmetische Überlaufprüfungen sind standardmäßig integriert; zusätzlich sind optionale Abschneideprüfungen per Instrumentierung im Stil von go-panikint verfügbar.

Das ist besonders wertvoll für Ziele, bei denen die Sicherheitsauswirkung eher ein **Parserfehler ohne Panic**, ein **Nebenläufigkeitsfehler** oder ein **DoS-bedingter Hänger** als eine Speicherbeschädigung ist.

### <span class="translation-source-anchor" id="struct-aware-fuzzing-for-typed-go-apis"></span>Strukturbewusstes Fuzzing für typisierte Go-APIs

Natives Go-Fuzzing erwartet hauptsächlich Skalare wie `[]byte`, `string` und Zahlen. Wenn der getestete Code typisierte Objekte verarbeitet, kann gosentry direkt **zusammengesetzte Werte** fuzzingtesten (Structs, Slices, Arrays, Pointer) und dabei weiterhin die zugrunde liegenden Bytes mutieren.<sup>[[7]](#references)[[8]](#references)</sup>

```go
type Input struct {
    Data []byte
    S    string
    N    int
}

func FuzzStructInput(f *testing.F) {
    f.Add(Input{Data: []byte("hello"), S: "world", N: 42})
    f.Fuzz(func(t *testing.T, in Input) {
        Process(in)
    })
}
```

Verwenden Sie das, wenn ein eigens fürs Fuzzing erstelltes Fake-Wire-Format Logikfehler hinter Parsing-Code verbergen würde, der nur im Harness existiert. Für differenzielle oder grammatikbasierte Kampagnen lassen Sie die Harness-Eingabe stattdessen ein einzelnes `[]byte` oder `string` sein und parsen innerhalb des Callbacks.

### <span class="translation-source-anchor" id="grammar-based-fuzzing-for-parsers-and-protocol-inputs"></span>Grammatikbasiertes Fuzzing für Parser und Protokolleingaben

Für Parser, Formate und Eingabesprachen kann gosentry **Nautilus-Grammatik-Fuzzing** auf Basis von LibAFL ausführen. Die Grammatik ist ein JSON-Array mit Produktionsregeln, und der Harness sollte in der Regel ein einzelnes Argument vom Typ `[]byte` oder `string` entgegennehmen.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json --focus-on-new-code=false
```

Hinweise zur Methodik:

- Verwenden Sie den Grammatikmodus, wenn Mutationen auf Byte-Ebene größtenteils bereits an frühen Syntaxprüfungen scheitern.
- Konzentrieren Sie die Grammatik auf die **sicherheitsrelevante Teilmenge** der Sprache/des Protokolls, statt die vollständige Spezifikation abzubilden.
- Verwenden Sie große Grenzwerte in Terminals und Nichtterminals, um Integer-, Längen- und Zustandsautomaten-Grenzfälle zu belasten.
- Der Grammatikmodus hält Eingaben grammatikalisch gültig, aber das Ziel erhält weiterhin **Bytes/Strings**; Parsing und semantische Prüfungen bleiben daher im instrumentierten Code.

### <span class="translation-source-anchor" id="differential-fuzzing-compare-implementations-not-just-crashes"></span>Differential Fuzzing: Implementierungen vergleichen, nicht nur Abstürze

Ein bewährtes Muster für Go-Ökosysteme ist **grammatikbasiertes Differential Fuzzing**: gültige strukturierte Eingaben generieren und zwei Parsern, Clients oder Zustandsübergangs-Engines zuführen.<sup>[[7]](#references)[[8]](#references)</sup>

```go
f.Fuzz(func(t *testing.T, data []byte) {
    gotA, errA := ParseA(data)
    gotB, errB := ParseB(data)
    if (errA == nil) != (errB == nil) {
        t.Fatalf("parser disagreement: A=%v B=%v", errA, errB)
    }
    _ = gotA
    _ = gotB
})
```

Folgendes gilt als Fund:

- Eine Implementierung löst eine Panic aus, während die andere die Eingabe ordnungsgemäß zurückweist
- Abweichungen bei der Annahme oder Zurückweisung von Eingaben
- Unterschiedliche Parse-Bäume oder dekodierte Objekte
- Abweichende Zustandsübergänge, Nonces, Kontostände oder Zustandswurzeln

So lassen sich praktisch **Konsensabweichungen**, **Parser-Mehrdeutigkeiten** und **Abweichungen zwischen Spezifikation und Implementierung** finden, die beim reinen Crash-Fuzzing oft unentdeckt bleiben.

{{#ref}}
proof-assistant-formal-verification-security.md
{{#endref}}

### <span class="translation-source-anchor" id="reuse-the-campaign-corpus-for-coverage-reporting"></span>Kampagnenkorpus für die Coverage-Berichterstattung wiederverwenden

Spielen Sie nach einer Kampagne das gespeicherte Warteschlangenkorpus erneut ab, um einen Go-Coverage-Bericht zu erstellen, ohne ein separates Korpus manuell exportieren zu müssen.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --generate-coverage .
```

Führen Sie den Befehl im **selben Paket** und mit demselben **`-fuzz`-Ziel** aus, damit gosentry den richtigen zwischengespeicherten Kampagnenstatus auflöst.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Mutational Grammar Fuzzing](https://projectzero.google/2026/03/mutational-grammar-fuzzing.html)
- [2] [Jackalope](https://github.com/googleprojectzero/Jackalope)
- [3] [AFL++: Fuzzing im Detail](https://aflplus.plus/docs/fuzzing_in_depth/)
- [4] [AFLNet fünf Jahre später: Coverage-gesteuertes Protokoll-Fuzzing](https://arxiv.org/abs/2412.20324)
- [5] [Trailmark verwandelt Code in Graphen](https://blog.trailofbits.com/2026/04/23/trailmark-turns-code-into-graphs/)
- [6] [trailofbits/trailmark](https://github.com/trailofbits/trailmark)
- [7] [Dem Go-Fuzzing fehlte die Hälfte des Werkzeugkastens. Wir haben die Toolchain geforkt, um das zu ändern.](https://blog.trailofbits.com/2026/05/12/go-fuzzing-was-missing-half-the-toolkit.-we-forked-the-toolchain-to-fix-it./)
- [8] [trailofbits/gosentry](https://github.com/trailofbits/gosentry)
- [9] [SNPSFuzzer: Ein schneller Greybox-Fuzzer für zustandsbehaftete Netzwerkprotokolle mithilfe von Snapshots](https://arxiv.org/abs/2202.03643)
- [10] [Keine Grammatik, kein Problem: Fuzzing des Linux-Kernels ohne Systemaufrufbeschreibungen](https://seclab.bu.edu/papers/FuzzNG-ndss2023.pdf)
- [11] [Snappy: effizientes Fuzzing mit adaptiven und veränderbaren Snapshots](https://project-theseus.nl/publication/2022/snappy/)
- [12] [Fuzz Introspector](https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/)
- [13] [AFL++-LLVM-Instrumentierung: Pfad- und Aufruferabdeckung](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.llvm.md)
- [14] [Prädiktives kontextsensitive Fuzzing](https://www.ndss-symposium.org/ndss-paper/predictive-context-sensitive-fuzzing/)
- [15] [Android Offensive Security Blog – Binder-Fuzzing](https://androidoffsec.withgoogle.com/posts/binder-fuzzing/)
- [16] [LKL-Android-Binder-Fuzzer – Dokumentation zu Build und Regressionstestsamen](https://github.com/lkl/linux/blob/master/tools/lkl/fuzzers/binder/README.md)
- [17] [MAccConc: Untersuchung von Race Conditions im Linux-Kernel mit kontrollierten Speicherzugriffsverschachtelungen](https://projectzero.google/2026/09/maccconc-race-condition.html)
- [18] [googleprojectzero/MAccConc](https://github.com/googleprojectzero/MAccConc)
- [19] [KCOV: Codeabdeckung für Fuzzing](https://docs.kernel.org/dev-tools/kcov.html)
- [20] [Erweiterte Dateinamensyntax von CFITSIO](https://heasarc.gsfc.nasa.gov/docs/software/fitsio/filters.html)
- [21] [Doyensec-Sicherheitshinweis: CFITSIO Q4 2025](https://www.doyensec.com/resources/Doyensec_Advisory_CFITSIO_Q42025.pdf)
- [22] [Fuzzing der erweiterten Dateinamensyntax von CFITSIO: 16 Speicher-Sicherheitslücken und Codex-gestützte Triage](https://blog.doyensec.com/2026/04/20/cfitsio-fuzzing.html)
- [23] [Differenzielles Fuzzing für Kryptografie](https://blog.quarkslab.com/differential-fuzzing-for-cryptography.html)
- [24] [NIST FIPS 203: Standard für ein gitterbasiertes Schlüsselkapselungsverfahren](https://doi.org/10.6028/NIST.FIPS.203)
- [25] [XMSSMT-OID-Parsingfehler – RustCrypto-Issue Nr. 1442](https://github.com/RustCrypto/signatures/issues/1442)
- [26] [Stand der Implementierungen postquantenkryptografischer Verfahren](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
- [27] [Mit Snapshots zu CVE-2026-9539](http://blog.quarkslab.com/snapshotting-our-way-to-cve-2026-9539.html)
- [28] [Quarkslab slirp_snapshots_stateful](https://github.com/quarkslab/slirp_snapshots_stateful)
- [29] [Project Zero – Fuzzer vs. KI: Vergleich von Fuzzilli und BigSleep für JavaScript-Engines](https://projectzero.google/2026/10/fuzzing-v-AI.html)

{{#include ../banners/hacktricks-training.md}}
