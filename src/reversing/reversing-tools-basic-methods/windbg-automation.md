# <span class="translation-source-anchor" id="windbg-automation-for-targeted-instrumentation"></span>WinDbg-Automatisierung für gezielte Instrumentierung

{{#include ../../banners/hacktricks-training.md}}

WinDbg und WinDbgX können Debuggerbefehle beim Start, bei Ausnahmen und beim Auslösen von Haltepunkten ausführen. So kann eine Fuzzing- oder Reverse-Engineering-Sitzung den Zustand nur entlang eines durch Eingaben gesteuerten Pfads erfassen, statt bei jedem Ereignis manuell anzuhalten.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="start-at-a-useful-exception"></span>Mit einer aussagekräftigen Ausnahme beginnen

`-c` führt Befehle beim ersten Haltepunkt des Debuggers aus. Hänge `;g` an, um nach der Einrichtung fortzufahren. Bei einem unbeaufsichtigten Lauf mit WinDbg Classic schreibt `-logo` das Befehlsfenster in eine Protokolldatei, `-Q` deaktiviert das automatische Speichern des Arbeitsbereichs und `-G` ignoriert den letzten Haltepunkt, sodass die Sitzung endet, wenn das Zielprogramm beendet wird. WinDbgX akzeptiert ebenfalls `-c`; anschließend werden die konfigurierten Startbefehle ausgeführt.<sup>[[1]](#references)[[7]](#references)</sup>

```text
windbg.exe -c "sxd av;g" -logo C:\logs\triage.txt C:\path\target.exe
```

Bei Zugriffsverletzungen **hält `sxe av` beim ersten Durchlauf an**, **überspringt `sxd av` den ersten Durchlauf, hält aber beim nicht behandelten zweiten Durchlauf an**, und **ignoriert `sxi av` beide Durchläufe**. Die Beschreibungen von `sxi`/`sxd` im Artikel sind hier vertauscht: Microsoft dokumentiert `sxd` als Filter für den zweiten Durchlauf und `sxi` als „Ignorieren“. Verwende `-c` für einen Befehl beim ersten Durchlauf und `-c2` für einen Befehl beim zweiten Durchlauf; ein Handler für `-c` beim ersten Durchlauf wird nicht allein dadurch zu einem Handler für den zweiten Durchlauf, dass der Filter `sxd` lautet. Prüfe mit `sx` die aktiven Filter.<sup>[[1]](#references)[[2]](#references)</sup>

```text
sxd -c2 "r;kv;!analyze -v" av
sxe -c "lm" ld
```

Der erste Befehl erfasst Register, einen Stacktrace und eine Ausnahmeanalyse ausschließlich bei einer nicht behandelten Zugriffsverletzung. Der zweite führt `lm` aus, wenn ein Modul geladen wird. Ereignisse für Haltepunkte (`bp`), das Laden von Modulen (`ld`) und Zugriffsverletzungen (`av`) haben unterschiedliche Lebenszyklen. Ignoriere daher `bp` nicht global, wenn du auf Debugger-Haltepunkte angewiesen bist.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="gate-expensive-breakpoints-with-a-controlled-trigger"></span>Aufwendige Haltepunkte mit einem kontrollierten Auslöser aktivieren

Wähle eine für Skripte sichtbare oder anderweitig durch Eingaben steuerbare Funktion, die unmittelbar vor dem interessierenden Pfad aufgerufen werden kann. Richte **Aktionshaltepunkte** für die zu untersuchenden Aufrufe des Allokators, Parsers oder der API ein. Deaktiviere sie anhand ihrer IDs mit `bd`. Richte einen **Auslöser-Haltepunkt** ein, dessen angehängter Befehl diese IDs mit `be` aktiviert und dann mit `g` fortfährt; ein zweiter kontrollierter Auslöser kann sie anschließend wieder deaktivieren. Prüfe die IDs mit `bl`, bevor du den Auslöser einrichtest, da sie von der Reihenfolge abhängen, in der die Haltepunkte erstellt wurden. So lassen sich einfache Kontrollpunkte von aufwendiger Ablaufverfolgung trennen, und Änderungen am Timing sowie am Heap-Layout des Zielprogramms werden begrenzt.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

Nachdem die beiden Symbole aufgelöst wurden, sieht das Befehlsschema wie folgt aus. Ersetze die Symbole in eckigen Klammern und die von `bl` zurückgegebene ID des Aktionshaltepunktes; gehe nicht davon aus, dass sie null ist.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

```text
bp <action-symbol> "r;g"
bl
bd <action-id>
bp <trigger-symbol> "be <action-id>;g"
```

Befehle für Aktionshaltepunkte können `@$ip` und `%y` (symbolisierte Adresse) ausgeben, ausgewählte Argumente oder Speicherbereiche anzeigen und anschließend fortfahren. Wenn ein bedingter Haltepunkt nur Zeiger in einem ausgewählten Bereich protokolliert, prüfe zuerst, ob der Bereich die Testeingabe tatsächlich abdeckt. Bei einer falschen Bedingung gehen Belege unbemerkt verloren.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="find-a-trigger-with-symbols"></span>Mit Symbolen einen Auslöser finden

Durchsuche alle geladenen Module, wenn das Implementierungsmodul unbekannt ist. `bm` setzt Haltepunkte für jedes passende Symbol; rufe die für Skripte sichtbare Funktion auf und prüfe, welcher Haltepunkt ausgelöst wird. Beispielsweise ruft der Quelltext `Math.cos(0)` im untersuchten Renderer auf, nicht einfach in irgendeinem Browserprozess.<sup>[[1]](#references)[[5]](#references)</sup>

```text
x *!*math*cos*
bm *edge*!*math*cos* ".printf \"%y called\n\", @$ip;g"
g
```

Sobald ein Treffer die genaue Funktion identifiziert, verwenden Sie `lm a <symbol>`, um das zugehörige Image zu ermitteln, und `? <symbol> - <module>`, um einen modulrelativen Offset zu berechnen. WinDbg kann für eine ausführbare Datei und eine DLL denselben kurzen Modulnamen anzeigen. Überprüfen Sie daher den Imagepfad, bevor Sie den Offset in einem anderen Prozess verwenden. Grenzen Sie die Wildcard-Haltepunkte auf das verifizierte Symbol ein, um den Overhead zu vermeiden.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="find-a-candidate-without-symbols"></span>Einen Kandidaten ohne Symbole finden

Corelans Frida-basiertes `corelan_trigscan.py` durchsucht ein ausgewähltes Prozessmodul nach Mustern für Gleitkomma-, SSE-, AVX- und trigonometrische Befehle. Das Skript gibt WinDbg-Haltepunktbefehle in `corelan_trigscan.bps` und kleineren nummerierten `.bps`-Dateien aus. Führen Sie es mit Python und `frida-tools` für das Ziel aus, **ohne dass ein weiterer Debugger angehängt ist**; hängen Sie anschließend WinDbg an denselben Prozess bzw. dasselbe Modul an und laden Sie eine überschaubare Haltepunktgruppe.<sup>[[1]](#references)[[6]](#references)</sup>

```text
py -3.9-64 corelan_trigscan.py -p msedge.exe -m msedge.dll --min-density 0.5 --min-relevant 50 --min-total 20 --min-trig 1
$$><C:\logs\msedge.dll\corelan_trigscan_0001.bps
```

Prüfen Sie bei einem bekannten modulrelativen Offset, ob er die Schwellenwerte erfüllt, bevor Sie alle ausgegebenen Haltepunkte importieren:<sup>[[1]](#references)[[6]](#references)</sup>

```text
py -3.9-64 corelan_trigscan.py -p msedge.exe -m msedge.dll --min-density 0.15 --min-relevant 8 --min-total 45 --check-offset 00e13dc0 --min-icall 1
```

`--min-density` bezeichnet die Dichte relevanter Befehle, `--min-relevant` und `--min-total` legen Mindestzahlen für Befehle fest, und `--min-trig` verlangt deutliche trigonometrische Signale. Wenn eine bekannte Funktion nicht gefunden wird, übergeben Sie ihren **modulrelativen** Offset an `--check-offset`, um Prolog, Dichte, Zähler und indirekte Aufrufe zu untersuchen. Ein dünner Wrapper kann eine geringe Dichte und keinen trigonometrischen Befehl aufweisen. Senken Sie die Schwellenwerte und verwenden Sie bei der Suche nach Wrappern die tatsächliche Option des Skripts `--min-icall 1` (nicht `--min-ical`); direkte Aufrufziele werden analysiert, indirekten Zielen kann jedoch nicht zuverlässig gefolgt werden. Kleinere Gruppen mit `--splitsize` sind hilfreich, wenn viele generierte Haltepunkte WinDbg verlangsamen. Ein Kandidat gilt erst dann als verifiziert, wenn die vorgesehene Eingabe seinen Haltepunkt auslöst.<sup>[[1]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="small-debugger-programs-and-pykd"></span>Kleine Debuggerprogramme und PyKD

Verwenden Sie `.if`, wenn eine Bedingung zuverlässig ist, `.foreach`, um durch Leerzeichen getrennte Ausgaben zu durchlaufen, und `.for` mit Pseudoregistern, um Speicher oder Strukturen zu durchlaufen. `.foreach` erhält die Spalten **nicht** : Ausgaben von `lm` mit variabler Breite sind beispielsweise eine ungeeignete Eingabe, während `lm 1m` pro Token einen Modulnamen liefert. Protokollieren Sie zunächst ungefilterte Daten, wenn eine vermutete Bedingung den fehlerhaften Pfad verbergen könnte.<sup>[[1]](#references)</sup>

```text
.foreach (mod { lm 1m }) { .echo ${mod} }
r $t0 = 0
.for ( ; @$t0 < 5 ; r $t0 = @$t0 + 1 ) { .printf "i = %d\n", @$t0 }
```

Mit `as name value` erstellte Aliase sind Textersetzungen und keine typisierten Variablen. `al` listet sie auf, `ad name` löscht einen Alias, und `${name}` erzwingt eine eindeutige Expansion. Vermeiden Sie Namen wie `bp`, `x` oder `r`, da ein Alias einen integrierten Befehl überschreiben kann. MASM-Ausdrücke eignen sich für Zeigerarithmetik wie `poi(@$t0)`; mit `@@c++(...)` lassen sich bei vorhandenen Symbolen typisierte Felder abrufen, sodass fest codierte Struktur-Offsets vermieden werden.<sup>[[1]](#references)</sup>

Legen Sie längere Befehlsfolgen in einer Befehlsdatei ab. `$$><filename` fügt Zeilen zu einem einzigen Befehlsblock zusammen und ermöglicht einen nachfolgenden, durch Semikolon getrennten Debuggerbefehl. Mehrzeilige Kontrollstrukturen können dennoch fehleranfällig sein; schreiben Sie jede `.if`- oder `.for`-Anweisung in eine Zeile. Dieselbe Datei kann beim Start über `-c` aufgerufen werden.<sup>[[1]](#references)[[8]](#references)</sup>

Für Logik, die sich in der Befehlssprache nur umständlich umsetzen lässt, stellt PyKD Python typisierte Strukturen, Register, Speicher und Debugger-Ausgaben bereit. Zum Beispiel greift `pykd.typedVar("ntdll!_PEB", pykd.getCurrentProcess())` auf PEB-Felder zu, `pykd.loadBytes(address, size)` liest Speicher, und `pykd.dbgCommand("lm")` gibt Debugger-Ausgaben zum Parsen zurück. Verwenden Sie für möglicherweise nicht terminierte Daten vorzugsweise begrenzte Lesevorgänge mit `loadChars`/`loadWChars` anstelle unbegrenzter Zeichenfolgenlesevorgänge. PyKDs `disasm(address).asm(instruction)` **schreibt assemblierte Bytes an diese Adresse**. Sichern Sie daher den ursprünglichen Speicher und stellen Sie ihn wieder her, wenn Sie die Methode in einem laufenden Prozess zum Abrufen von Opcodes verwenden.<sup>[[1]](#references)</sup>

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Corelan: Debugging – WinDBG(X)-Automatisierung und Skripterstellung – Teil 1](https://corelan.be/index.php/2026/04/17/debugging-windbgx-automation-scripting-part-1)
- [2] [Microsoft: sx, sxd, sxe, sxi, sxn, sxr, sx- (Ausnahmen festlegen)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [3] [Microsoft: be (Haltepunkt aktivieren)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/be--breakpoint-enable-)
- [4] [Microsoft: bd (Haltepunkt deaktivieren)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/bd--breakpoint-disable-)
- [5] [Microsoft: bp, bu, bm (Haltepunkt festlegen)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/bp--bu--bm--set-breakpoint-)
- [6] [Corelan trigscan-Quellcode](https://github.com/corelan/blogposts/blob/main/debugging/scripts/frida/corelan_trigscan.py)
- [7] [Microsoft: WinDbg-Befehlszeilenoptionen](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/windbg-command-line-options)
- [8] [Microsoft: Skriptdatei ausführen](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-----------------------a---run-script-file-)
