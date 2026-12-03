# Cheat Engine

{{#include ../../banners/hacktricks-training.md}}

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) ist ein nützliches Programm, um herauszufinden, wo wichtige Werte im Speicher eines laufenden Spiels abgelegt sind, und sie zu ändern.\
Wenn du das Programm herunterlädst und startest, wird dir ein **Tutorial** zur Verwendung des Tools **angezeigt** . Wenn du lernen möchtest, wie man das Tool benutzt, solltest du es unbedingt absolvieren.

## <span class="translation-source-anchor" id="what-are-you-searching"></span>Wonach suchst du?

![Cheat Engine – Wonach suchst du?: Wonach suchst du?](<../../images/image (762).png>)

Dieses Tool ist sehr nützlich, um herauszufinden, **wo ein bestimmter Wert** (meist eine Zahl) eines Programms **im Speicher gespeichert ist** .\
**Zahlen** werden normalerweise als **4-Byte-Werte** gespeichert, aber du kannst sie auch als **Double** oder **Float** finden. Oder du suchst vielleicht nach etwas, das **keine Zahl ist**. Deshalb musst du unbedingt **auswählen** , wonach du **suchen möchtest**:

![Cheat Engine – Wonach suchst du?: Zahlen werden normalerweise als 4-Byte-Werte gespeichert, aber du kannst sie auch als Double oder Float finden. Oder du suchst vielleicht nach etwas …](<../../images/image (324).png>)

Außerdem kannst du verschiedene **Sucharten** **angeben** :

![Cheat Engine – Wonach suchst du?: Außerdem kannst du verschiedene Sucharten angeben](<../../images/image (311).png>)

Du kannst auch das Kästchen aktivieren, um **das Spiel während des Durchsuchens des Speichers anzuhalten**:

![Cheat Engine – Wonach suchst du?: Du kannst auch das Kästchen aktivieren, um das Spiel während des Durchsuchens des Speichers anzuhalten](<../../images/image (1052).png>)

### <span class="translation-source-anchor" id="hotkeys"></span>Tastenkombinationen

Unter _**Bearbeiten --> Einstellungen --> Tastenkombinationen**_ kannst du verschiedene **Tastenkombinationen** für unterschiedliche Zwecke festlegen, zum Beispiel zum **Anhalten** des **Spiels** (was sehr nützlich ist, wenn du irgendwann den Speicher durchsuchen möchtest). Es gibt noch weitere Optionen:

![Wonach suchst du? – Tastenkombinationen: Unter Bearbeiten -- Einstellungen -- Tastenkombinationen kannst du verschiedene Tastenkombinationen für unterschiedliche Zwecke festlegen, zum Beispiel zum Anhalten des Spiels (was sehr nützlich ist, wenn du irgendwann …](<../../images/image (864).png>)

## <span class="translation-source-anchor" id="modifying-the-value"></span>Wert ändern

Sobald du **herausgefunden hast** , wo sich der **Wert** befindet, nach dem du **suchst** (mehr dazu in den folgenden Schritten), kannst du ihn **ändern** , indem du doppelt darauf und anschließend doppelt auf seinen Wert klickst:

![Tastenkombinationen – Wert ändern: Sobald du herausgefunden hast, wo sich der Wert befindet, nach dem du suchst (mehr dazu in den folgenden Schritten), kannst du ihn ändern, indem du doppelt darauf und anschließend doppelt …](<../../images/image (563).png>)

Und schließlich **das Kästchen markieren** , damit die Änderung im Speicher vorgenommen wird:

![Tastenkombinationen – Wert ändern: Und schließlich das Kästchen markieren, damit die Änderung im Speicher vorgenommen wird](<../../images/image (385).png>)

Die **Änderung** wird sofort im **Speicher** **übernommen** (beachte, dass der Wert **im Spiel erst dann aktualisiert wird**, wenn das Spiel ihn erneut verwendet).

## <span class="translation-source-anchor" id="searching-the-value"></span>Nach dem Wert suchen

Nehmen wir also an, es gibt einen wichtigen Wert (wie das Leben deines Spielcharakters), den du verbessern möchtest, und du suchst diesen Wert im Speicher.

### <span class="translation-source-anchor" id="through-a-known-change"></span>Durch eine bekannte Änderung

Angenommen, du suchst nach dem Wert 100: Du **führst einen Scan durch** , um diesen Wert zu finden, und erhältst viele Treffer:

![Wertsuche – Durch eine bekannte Änderung: Angenommen, du suchst nach dem Wert 100: Du führst einen Scan durch, um diesen Wert zu finden, und erhältst viele Treffer](<../../images/image (108).png>)

Dann unternimmst du etwas, damit sich der **Wert ändert**, **beendest** das Spiel und **führst** einen **nächsten Scan** durch:

![Wertsuche – Durch eine bekannte Änderung: Dann unternimmst du etwas, damit sich der Wert ändert, beendest das Spiel und führst einen nächsten Scan durch](<../../images/image (684).png>)

Cheat Engine sucht nach den **Werten** , die **von 100 auf den neuen Wert geändert wurden**. Glückwunsch, du hast die **Adresse** des gesuchten Werts **gefunden** und kannst sie jetzt ändern.\
_Wenn noch mehrere Werte übrig sind, ändere den Wert erneut und führe einen weiteren „nächsten Scan“ durch, um die Adressen herauszufiltern._

### <span class="translation-source-anchor" id="unknown-value-known-change"></span>Unbekannter Wert, bekannte Änderung

Wenn du in diesem Szenario **den Wert nicht kennst** , aber weißt, **wie du ihn ändern kannst** (und sogar, um wie viel), kannst du nach deiner Zahl suchen.

Führe zunächst einen Scan vom Typ „**Unbekannter Startwert**“ durch:

![Durch eine bekannte Änderung – Unbekannter Wert, bekannte Änderung: Führe zunächst einen Scan vom Typ „Unbekannter Startwert“ durch](<../../images/image (890).png>)

Ändere dann den Wert, gib an, **wie** sich der **Wert** **geändert hat** (in meinem Fall wurde er um 1 verringert) und führe einen **nächsten Scan** durch:

![Durch eine bekannte Änderung – Unbekannter Wert, bekannte Änderung: Ändere dann den Wert, gib an, wie sich der Wert geändert hat (in meinem Fall wurde er um 1 verringert) und führe einen nächsten Scan durch](<../../images/image (371).png>)

Dir werden **alle Werte angezeigt, die sich auf die ausgewählte Weise geändert haben**:

![Durch eine bekannte Änderung – Unbekannter Wert, bekannte Änderung: Dir werden alle Werte angezeigt, die sich auf die ausgewählte Weise geändert haben](<../../images/image (569).png>)

Sobald du deinen Wert gefunden hast, kannst du ihn ändern.

Beachte, dass es **viele mögliche Änderungen** gibt und du diese **Schritte beliebig oft wiederholen kannst** , um die Ergebnisse herauszufiltern:

![Durch eine bekannte Änderung – Unbekannter Wert, bekannte Änderung: Beachte, dass es viele mögliche Änderungen gibt und du diese Schritte beliebig oft wiederholen kannst, um die Ergebnisse herauszufiltern](<../../images/image (574).png>)

### <span class="translation-source-anchor" id="random-memory-address---finding-the-code"></span>Zufällige Speicheradresse – Den Code finden

Bisher haben wir gelernt, wie man eine Adresse findet, an der ein Wert gespeichert ist. Es ist jedoch sehr wahrscheinlich, dass sich diese Adresse **bei verschiedenen Spielstarts an unterschiedlichen Stellen im Speicher befindet**. Finden wir also heraus, wie wir diese Adresse immer wieder finden können.

Finde mithilfe einiger der genannten Tricks die Adresse, an der dein aktuelles Spiel den wichtigen Wert speichert. Klicke dann (du kannst das Spiel vorher beenden) mit der **rechten Maustaste** auf die gefundene **Adresse** und wähle „**Herausfinden, worauf diese Adresse zugreift**“ oder „**Herausfinden, was an diese Adresse schreibt**“:

![Unbekannter Wert, bekannte Änderung – Zufällige Speicheradresse – Den Code finden: Finde mithilfe einiger der genannten Tricks die Adresse, an der dein aktuelles Spiel den wichtigen Wert speichert. Dann …](<../../images/image (1067).png>)

Die **erste Option** ist nützlich, um herauszufinden, welche **Teile** des **Codes** diese **Adresse** **verwenden** (was für weitere Dinge nützlich ist, zum Beispiel **zu wissen, wo du den Code** des Spiels ändern kannst).\
Die **zweite Option** ist **spezifischer** und in diesem Fall hilfreicher, da wir wissen möchten, **von wo aus dieser Wert geschrieben wird**.

Sobald du eine dieser Optionen ausgewählt hast, wird der **Debugger** an das Programm **angehängt** , und ein neues **leeres Fenster** wird angezeigt. Nun **spiele** das **Spiel** und **ändere** diesen **Wert** (ohne das Spiel neu zu starten). Das **Fenster** sollte nun mit den **Adressen** **gefüllt** sein, die den **Wert** **ändern** :

![Unbekannter Wert, bekannte Änderung – Zufällige Speicheradresse – Code finden: Sobald du eine dieser Optionen ausgewählt hast, wird der Debugger an das Programm angehängt, und ein neues leeres Fenster wird angezeigt …](<../../images/image (91).png>)

Nachdem du nun die Adresse gefunden hast, die den Wert ändert, kannst du den **Code nach Belieben ändern** (mit Cheat Engine kannst du ihn ganz schnell durch NOPs ersetzen):

![Unbekannter Wert, bekannte Änderung – Zufällige Speicheradresse – Code finden: Nachdem du nun die Adresse gefunden hast, die den Wert ändert, kannst du den Code nach Belieben ändern (Cheat Engine …](<../../images/image (1057).png>)

Du kannst den Code also so ändern, dass er deinen Wert nicht beeinflusst oder ihn immer positiv beeinflusst.

### <span class="translation-source-anchor" id="random-memory-address---finding-the-pointer"></span>Zufällige Speicheradresse – Zeiger finden

Finde anhand der vorherigen Schritte heraus, wo sich der gewünschte Wert befindet. Ermittle dann mit „**Herausfinden, was in diese Adresse schreibt**“, welche Adresse diesen Wert schreibt, und doppelklicke darauf, um die Disassemblierungsansicht zu öffnen:

![Zufällige Speicheradresse – Code finden – Zufällige Speicheradresse – Zeiger finden: Finde anhand der vorherigen Schritte heraus, wo sich der gewünschte Wert befindet. Ermittle dann mit „Herausfinden, was …](<../../images/image (1039).png>)

Führe dann eine neue Suche durch und **suche nach dem Hexadezimalwert zwischen „\[]“** (in diesem Fall dem Wert von $edx):

![Zufällige Speicheradresse – Code finden – Zufällige Speicheradresse – Zeiger finden: Führe dann eine neue Suche durch und suche nach dem Hexadezimalwert zwischen „ ()“ (in diesem Fall dem Wert von $edx)](<../../images/image (994).png>)

(_Wenn mehrere angezeigt werden, brauchst du normalerweise die mit der kleinsten Adresse_)\
Jetzt haben wir den Zeiger gef**unden, der den für uns wichtigen Wert ändern wird**.

Klicke auf „**Adresse manuell hinzufügen**“:

![Zufällige Speicheradresse – Code finden – Zufällige Speicheradresse – Zeiger finden: Klicke auf „Adresse manuell hinzufügen“](<../../images/image (990).png>)

Klicke nun auf das Kontrollkästchen „Pointer“ und gib die gefundene Adresse in das Textfeld ein (in diesem Beispiel lautete die gefundene Adresse im vorherigen Bild „Tutorial-i386.exe“+2426B0):

![Zufällige Speicheradresse – Code finden – Zufällige Speicheradresse – Zeiger finden: Klicke nun auf das Kontrollkästchen „Pointer“ und gib die gefundene Adresse in das Textfeld ein (in diesem Beispiel …](<../../images/image (392).png>)

(Beachte, dass die erste „Adresse“ automatisch anhand der eingegebenen Zeigeradresse ausgefüllt wird.)

Klicke auf „OK“, um einen neuen Zeiger zu erstellen:

![Zufällige Speicheradresse – Code finden – Zufällige Speicheradresse – Zeiger finden: Klicke auf „OK“, um einen neuen Zeiger zu erstellen](<../../images/image (308).png>)

Wenn du nun diesen Wert änderst, änderst du jedes Mal den **wichtigen Wert, selbst wenn die Speicheradresse, an der sich der Wert befindet, eine andere ist.**

### <span class="translation-source-anchor" id="code-injection"></span>Code-Injektion

Code-Injektion ist eine Technik, bei der du ein Stück Code in den Zielprozess einschleust und die Codeausführung anschließend so umleitest, dass dein eigener Code ausgeführt wird (zum Beispiel, damit du Punkte bekommst, statt sie zu verlieren).

Stell dir vor, du hast die Adresse gefunden, an der dem Leben deines Spielers 1 abgezogen wird:

![Zufällige Speicheradresse – Zeiger finden – Code-Injektion: Stell dir vor, du hast die Adresse gefunden, an der dem Leben deines Spielers 1 abgezogen wird](<../../images/image (203).png>)

Klicke auf „Disassembler anzeigen“, um den **disassemblierten Code** anzuzeigen.\
Klicke dann auf **STRG+A** , um das Fenster „Auto Assemble“ zu öffnen, und wähle _**Vorlage --> Code-Injektion**_ aus.

![Zufällige Speicheradresse – Zeiger finden – Code-Injektion: Klicke dann auf STRG+A, um das Fenster „Auto Assemble“ zu öffnen, und wähle Vorlage -- Code-Injektion aus](<../../images/image (902).png>)

Gib die **Adresse der Anweisung ein, die du ändern möchtest** (sie wird normalerweise automatisch ausgefüllt):

![Zufällige Speicheradresse – Zeiger finden – Code-Injektion: Gib die Adresse der Anweisung ein, die du ändern möchtest (sie wird normalerweise automatisch ausgefüllt)](<../../images/image (744).png>)

Eine Vorlage wird erstellt:

![Zufällige Speicheradresse – Zeiger finden – Code-Injektion: Eine Vorlage wird erstellt](<../../images/image (944).png>)

Füge nun deinen neuen Assemblercode in den Abschnitt „**newmem**“ ein und entferne den Originalcode aus „**originalcode**“, wenn er nicht ausgeführt werden soll. In diesem Beispiel fügt der eingeschleuste Code 2 Punkte hinzu, statt 1 abzuziehen:

![Zufällige Speicheradresse – Zeiger finden – Code-Injektion: Füge nun deinen neuen Assemblercode in den Abschnitt „ newmem “ ein und entferne den Originalcode aus „ originalcode “, wenn er nicht ausgeführt werden soll …](<../../images/image (521).png>)

**Klicke auf „Ausführen“ und so weiter. Dein Code sollte dann in das Programm eingeschleust werden und das Verhalten der Funktion ändern.!**

## <span class="translation-source-anchor" id="relocation-safe-code-injection-with-aob-signatures"></span>Relokationssichere Code-Injektion mit AOB-Signaturen

Ein Skript, das `game.exe+123456` einhängt, kann nach der Aktivierung von ASLR oder einem Softwareupdate fehlschlagen. Eine **Array-of-Bytes-Signatur (AOB-Signatur)** findet die Anweisung stattdessen anhand des umgebenden Maschinencodes. Verwende `aobscanmodule`, um die Suche auf ein Modul zu beschränken. Die Signatur muss lang genug sein, damit sie nur einen Treffer liefert. Verwende Platzhalter für Relokationsbytes, Adressen und andere Bytes, die sich ändern können. Verwende keine Platzhalter für die gesamte Anweisung, die du wiederherstellen musst.<sup>[[4]](#references)</sup>

Wähle in der Speicheransicht die Anweisung aus und verwende **Tools → Auto Assemble → Vorlage → AOB-Injektion**. Der generierte Block `[DISABLE]` ist wichtig. Er muss alle überschriebenen Bytes wiederherstellen und die Speicherreservierung freigeben.<sup>[[4]](#references)</sup>

<details>
<summary>Minimales Grundgerüst für eine x64-AOB-Injektion</summary>

```asm
[ENABLE]
aobscanmodule(INJECT,game.exe,F3 0F 11 83 A0 00 00 00 48 8B)
alloc(newmem,1024,INJECT)
label(return)
registersymbol(INJECT)
newmem:
  movss [rbx+000000A0],xmm0
  jmp return
INJECT:
  jmp newmem
  nop
  nop
  nop
return:
[DISABLE]
INJECT:
  db F3 0F 11 83 A0 00 00 00
unregistersymbol(INJECT)
dealloc(newmem)
```

</details>

Überprüfe vor dem Aktivieren des Skripts Folgendes:

1. Die AOB liefert **eine** Adresse. Wenn sie mehrere Adressen liefert, füge auf beiden Seiten stabile Anweisungen hinzu.
2. Der Sprung ersetzt vollständige Anweisungen. Teilen Sie niemals eine Anweisung auf.
3. Der zugewiesene Speicherbereich ist über den generierten Sprung erreichbar. Unter x64 kann für einen Sprung über eine große Distanz eine 14-Byte-Anweisung erforderlich sein.
4. Der eingeschleuste Code bewahrt Register, Flags und die vom ursprünglichen Funktionsaufruf erwartete Stack-Ausrichtung.
5. Der Deaktivierungsblock stellt exakt die ursprünglichen Bytes wieder her. Testen Sie das Aktivieren und Deaktivieren mehrere Male, bevor Sie die Tabelle speichern.

## <span class="translation-source-anchor" id="reliable-pointer-workflow"></span>Zuverlässiger Workflow für Pointer

Ein in einem Durchlauf gefundener Pointer ist lediglich ein Kandidat. Erstellen Sie Pointer-Maps in mehreren frischen Ausführungen und führen Sie den Scan mit allen Maps erneut durch. Starten Sie das Zielprogramm zwischen den Erfassungen neu, damit sich ASLR und Heap-Zuweisungen ändern. Bevorzugen Sie Pfade, deren Basis ein Modul oder ein anderes stabiles Symbol ist. Verwerfen Sie Pfade, die nur mit einem bestimmten Spielstand, Level oder einer bestimmten Objektinstanz funktionieren.

Der Filter **Pointer muss mit bestimmten Offsets enden** und seine Abweichungsoption können nützliche Pfade beibehalten, wenn sich ein benachbartes Feld zwischen Builds verschiebt. Mit Version 7.5 wurde diese Abweichungssteuerung ebenfalls eingeführt. Es handelt sich um einen Filter, nicht um einen Beweis dafür, dass eine Pointer-Kette stabil ist.<sup>[[1]](#references)</sup>

Wenn sich eine Struktur zu häufig verschiebt, um sie per Pointer-Scan zu finden, hooken Sie die Anweisung, die auf sie zugreift. Erfassen Sie den aktuellen Objekt-Pointer aus einem Register in einem zugewiesenen Symbol. Das ist bei Entity-Listen und verwalteten Objekten oft zuverlässiger.

## <span class="translation-source-anchor" id="tracing-code-instead-of-scanning-values"></span>Code nachverfolgen statt Werte scannen

Verwenden Sie **Ermitteln, was in diese Adresse schreibt** , wenn der Wert direkt geändert wird. Verwenden Sie **Ermitteln, was auf diese Adresse zugreift** , wenn Sie das zugehörige Objekt benötigen oder der Schreibvorgang über kopierte Daten erfolgt. Lösen Sie im Zielprogramm nur eine Aktion aus. Vergleichen Sie anschließend die Anzahl der Treffer und den Registerzustand.

**Ultimap 2** verwendet Intel Processor Trace auf unterstützten Intel-CPUs. Es zeichnet den ausgeführten Kontrollfluss mit weniger Unterbrechungen auf, als wenn jede Anweisung einzeln durchlaufen wird. Filtern Sie nach Code, der während der interessanten Aktion ausgeführt wurde, und entfernen Sie Code, der auch während einer Leerlaufaufzeichnung ausgeführt wurde. Intel PT ist keine Tarnfunktion. Das Zielprogramm kann weiterhin das Tracing, Timing-Änderungen oder Cheat Engine selbst erkennen.<sup>[[1]](#references)</sup>

Cheat Engine 7.5 hat außerdem eine von Windows bereitgestellte Intel-PT-Schnittstelle hinzugefügt. Der ältere, auf DBVM basierende Ultimap-Modus und der Intel-PT-Modus haben unterschiedliche Hardware- und Betriebssystemanforderungen. Gehen Sie nicht davon aus, dass eine DBVM-fähige CPU auch Intel PT unterstützt.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="debugger-and-breakpoint-selection"></span>Debugger und Breakpoints auswählen

Wählen Sie den am wenigsten invasiven Debugger, der funktioniert:

- **Windows-Debugger** ist einfach, erzeugt aber normale Debug-Ereignisse. Anti-Debugging-Prüfungen können ihn erkennen.
- **VEH-Debugger** behandelt Breakpoints über einen Vectored Exception Handler. Er umgeht einige einfache Debugger-Prüfungen, ist aber nicht unsichtbar.
- **Hardware-Breakpoints** verändern die Anweisungsbytes nicht, aber x86/x64 stellt nur wenige Debug-Register-Slots bereit.
- **Software-Breakpoints** ersetzen ein Byte durch `INT3`. Sie sind leicht zu erkennen und können mit Integritätsprüfungen in Konflikt geraten.
- **DBVM-Debugger** verlagert einige Vorgänge unter das Gastbetriebssystem. Er verfügt über deutlich mehr Berechtigungen und kann den Host zum Absturz bringen, wenn er falsch konfiguriert ist.

Cheat Engine 7.5 kann einen Ein-Byte-Sprung verwenden, der auf einem Ausnahmehandler und `INT3` basiert, wenn nicht genug Platz für einen normalen relativen Sprung vorhanden ist. Behandle ihn wie einen Software-HBreakpoint. Überprüfe den Ausnahmeablauf und gehe nicht davon aus, dass dadurch Anti-Tamper-Prüfungen umgangen werden.<sup>[[1]](#references)</sup>

DBVM ist ein Hypervisor, kein allgemeiner Unsichtbarkeitsschalter. Verwende ihn nur in einer entbehrlichen Laborumgebung. Setze seine Steuerschnittstelle keinem nicht vertrauenswürdigen Code aus. Kernel-Anti-Cheat- und Endpoint-Produkte können den Treiber, den Hypervisor-Status oder den veränderten Speicher weiterhin erkennen.

## <span class="translation-source-anchor" id="managed-runtimes-and-recent-7677-features"></span>Verwaltete Laufzeitumgebungen und neuere Funktionen in 7.6/7.7

Bei Mono-, IL2CPP-, .NET- und Java-Zielen solltest du, sofern verfügbar, Laufzeitmetadaten blinden Scans vorziehen. Öffne **Mono → Mono-Funktionen aktivieren** oder das entsprechende Fenster mit Laufzeitinformationen. Ermittle zuerst die Klasse, das Feld oder die Methode. Verwende anschließend die native Disassemblierung, wenn die verwaltete Methode JIT-kompiliert wurde.

Die Versionen der 7.6-Reihe ergänzten `AOBSCANEX` für Signaturen, die ausschließlich ausführbaren Speicher betreffen, eine Debuggerschnittstelle für `gdbserver`, die Untersuchung von Java-Metadaten, eine schnellere IL2CPP-Aufzählung sowie eine Pointer-Scan-Option, die das obere Pointer-Byte ignoriert, das beim ARM-Memory-Tagging verwendet wird. Die Versionen der 7.7-Reihe ergänzten native Linux-Builds, `HOOK`/`UNHOOK`, `aobscanfunction`, eine bessere Suche nach generischen Mono-Methoden, eine verbesserte Unterstützung von PDB-Strukturen und die grundlegende Analyse von Unreal-Engine-Strukturen.<sup>[[3]](#references)</sup>

Diese Ergänzungen ermöglichen einen nützlichen Arbeitsablauf:

1. Ermittle anhand der Metadaten eine verwaltete Methode oder ein statisches Feld.
2. Verfolge oder disassembliere den nativen Code, der für diese Methode erzeugt wurde.
3. Verwende `AOBSCANEX` oder `aobscanfunction`, um eine stabile ausführbare Signatur zu finden.
4. Erstelle einen reversiblen Hook. Bewahre die ursprünglichen Anweisungen auf und überprüfe, ob das Deaktivieren funktioniert.
5. Überprüfe die Signatur nach jedem Update des Ziels erneut. Ein erfolgreicher Treffer garantiert nicht, dass die umgebende Logik noch dieselbe Bedeutung hat.

## <span class="translation-source-anchor" id="remote-targets-with-ceserver"></span>Remote-Ziele mit `ceserver`

`ceserver` stellt der Cheat-Engine-GUI Funktionen zur Prozessauflistung, zum Speicherzugriff und zum Debuggen bereit. Offizielle Builds gibt es für Linux und Android. Führe auf dem Zielsystem die passende Architektur aus und stelle über den Tab **Netzwerk** eine Verbindung her. Unter Android vermeidet die Weiterleitung des Standardports, dass er im Netzwerk offengelegt wird:<sup>[[3]](#references)</sup>

```bash
adb push ceserver_arm64 /data/local/tmp/ceserver
adb shell 'su -c "chmod 700 /data/local/tmp/ceserver && /data/local/tmp/ceserver"'
adb forward tcp:52736 tcp:52736
```

Die Drittanbieter-Brücke `frida-ceserver` kann für iOS-Ziele eine mit Cheat Engine kompatible Schnittstelle bereitstellen. Sie ist nicht der offizielle `ceserver`, und die unterstützten Vorgänge können abweichen.<sup>[[2]](#references)</sup>

Gehe davon aus, dass das Protokoll Zugriff auf Debugger-Ebene gewährt. Binde es an Loopback oder sichere es durch einen SSH-/ADB-Tunnel ab. Setze TCP-Port 52736 niemals einem nicht vertrauenswürdigen Netzwerk aus. Beende den Server nach Ende der Sitzung.

## <span class="translation-source-anchor" id="operational-safety"></span>Sicherer Betrieb

Greife nur auf Software zu, die dir gehört oder die du testen darfst. Führe Cheat Engine nicht neben einem Online-Spiel oder einem Produktivsystem aus. Speicherschreibvorgänge, injizierter Code, Treiber und DBVM können das Ziel zum Absturz bringen oder beschädigen.<sup>[[3]](#references)</sup>

Lade Builds von der offiziellen Website herunter oder kompiliere den veröffentlichten Quellcode. Sicherheitsprodukte stufen Speichereditoren, Debugger und deren Treiber häufig als Hack-Tools ein. Deaktiviere den Schutz des Hosts nicht vollständig. Verwende eine dedizierte VM oder einen Laborhost und überprüfe das Artefakt vor der Ausführung.<sup>[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Versionshinweise zu Cheat Engine 7.5](https://github.com/cheat-engine/cheat-engine/releases/tag/7.5)
- [2] [frida-ceserver-Brücke für Remote-Ziele](https://github.com/gmh5225/frida-ceserver)
- [3] [Offizielle Versionsmeldungen zu Cheat Engine](https://www.cheatengine.org/)
- [4] [Cheat-Engine-Wiki: Auto-Assembler-AOBs](https://wiki.cheatengine.org/index.php?title=Tutorials:AOBs)
{{#include ../../banners/hacktricks-training.md}}
