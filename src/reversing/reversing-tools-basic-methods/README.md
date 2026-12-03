# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>Reverse-Engineering-Tools und grundlegende Methoden

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>ImGui-basierte Reverse-Engineering-Tools

Software:

- ReverseKit: [https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>WinDbg-Automatisierung im Benutzermodus

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Analyse von Makros in Office-Dokumenten

Untersuchen Sie bei verdächtigen Office-Dokumenten [VBA-Makro-Junkcode und verborgene UserForm-Steuerelemente](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms).

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Windows-Steuerfluss durch Ausnahmen

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## Windows-Kernel-Debugging

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## Wasm-Decompiler / Wat-Compiler

Online:

- Verwenden Sie [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html), um von Wasm (Binärformat) nach Wat (Klartext) zu **dekompilieren**
- Verwenden Sie [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/), um von Wat nach Wasm zu **kompilieren**
- Zur Dekompilierung können Sie auch [web-wasmdec](https://wwwg.github.io/web-wasmdec/) ausprobieren.

Software:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Node.js-/V8-Bytecode-Cache

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>Virtualisierte Payloads und benutzerdefinierte VMs

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## .NET-Decompiler

### [dotPeek](https://www.jetbrains.com/decompiler/)

dotPeek ist ein Decompiler, der **mehrere Formate dekompiliert und untersucht**, darunter **Bibliotheken** (.dll), **Windows-Metadatendateien** (.winmd) und **ausführbare Dateien** (.exe). Nach der Dekompilierung kann eine Assembly als Visual-Studio-Projekt (.csproj) gespeichert werden.

Der Vorteil dabei ist, dass sich Zeit sparen lässt, wenn verlorener Quellcode aus einer Legacy-Assembly wiederhergestellt werden muss. Darüber hinaus bietet dotPeek eine praktische Navigation durch den dekompilierten Code und ist damit eines der idealen Tools für die **Analyse von Xamarin-Algorithmen.**

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

Mit einem umfassenden Add-in-Modell und einer API, mit der sich das Tool genau an Ihre Anforderungen anpassen lässt, spart .NET Reflector Zeit und vereinfacht die Entwicklung. Werfen wir einen Blick auf die zahlreichen Reverse-Engineering-Funktionen dieses Tools:

- Gibt Aufschluss darüber, wie Daten durch eine Bibliothek oder Komponente fließen
- Gibt Einblick in die Implementierung und Verwendung von .NET-Sprachen und -Frameworks
- Findet undokumentierte und nicht offengelegte Funktionen, um mehr aus den verwendeten APIs und Technologien herauszuholen.
- Findet Abhängigkeiten und verschiedene Assemblies
- Spürt den genauen Ort von Fehlern in Ihrem Code, in Drittanbieterkomponenten und Bibliotheken auf.
- Ermöglicht das Debuggen im Quellcode des gesamten .NET-Codes, mit dem Sie arbeiten.

### [ILSpy](https://github.com/icsharpcode/ILSpy) & [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[ILSpy-Plugin für Visual Studio Code](https://github.com/icsharpcode/ilspy-vscode): Sie können es unter jedem Betriebssystem verwenden (Sie können es direkt über VS Code installieren; Sie müssen das Git-Repository nicht herunterladen. Klicken Sie auf **Erweiterungen** und **suchen Sie nach ILSpy**).\
Wenn Sie erneut **dekompilieren**, **ändern** und **kompilieren** möchten, können Sie [**dnSpy**](https://github.com/dnSpy/dnSpy/releases) oder einen aktiv gepflegten Fork davon verwenden, [**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases). (Klicken Sie mit der **rechten Maustaste auf „Modify Method“** , um etwas innerhalb einer Funktion zu ändern).

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>Ausführungsfreie verwaltete Untersuchung mit REA

Mit **REA** lassen sich PE/CLI-Metadaten und CIL untersuchen, ohne die Assembly zu laden. Beginnen Sie mit der Identität des Artefakts und prüfen Sie anschließend die Member und deklarierten nativen Grenzen. Das ist hilfreich, wenn Sie verdächtige Aufrufe untersuchen, bevor Sie einen Decompiler verwenden oder das Programm ausführen.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

Für den Versionsvergleich verwendet `compare_managed_members` die Identität des rohen CIL/der Signatur und Fingerabdrücke dekodierter Anweisungen, statt Metadatentoken als buildübergreifend stabil zu behandeln. Eine P/Invoke-Deklaration beweist nicht, dass nativer Code ausgeführt wurde. `verify_managed_native_boundaries` benötigt übereinstimmende native Exporte oder Funktionsnachweise, um diese Grenze zu überprüfen. Bewahren Sie den Artefakt-Hash, die MVID und nicht aufgelöste Zuordnungen zusammen mit dem Ergebnis auf.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>Protokollierung mit DNSpy

Damit **DNSpy Informationen in einer Datei protokolliert**, können Sie diesen Codeausschnitt verwenden:

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>Debuggen mit DNSpy

Um Code mit DNSpy zu debuggen, müssen Sie:

Ändern Sie zunächst die **Assembly-Attribute** im Zusammenhang mit dem **Debuggen**:

![Protokollierung mit DNSpy – Debuggen mit DNSpy: Ändern Sie zunächst die Assembly-Attribute im Zusammenhang mit dem Debuggen](<../../images/image (973).png>)

From:

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

To:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

Klicken Sie anschließend auf **Kompilieren**:

![Protokollierung mit DNSpy – Debuggen mit DNSpy: Klicken Sie anschließend auf „Kompilieren“](<../../images/image (314) (1).png>)

Speichern Sie dann die neue Datei über _**Datei >> Modul speichern...**_:

![Protokollierung mit DNSpy – Debuggen mit DNSpy: Speichern Sie dann die neue Datei über „Datei – Modul speichern“](<../../images/image (602).png>)

Das ist notwendig, denn andernfalls werden zur **Laufzeit** mehrere **Optimierungen** auf den Code angewendet. Dadurch kann es passieren, dass beim Debuggen ein **Haltepunkt nie erreicht wird** oder einige **Variablen nicht vorhanden sind**.

Wenn Ihre .NET-Anwendung dann von **IIS** **ausgeführt** wird, können Sie sie mit folgendem Befehl **neu starten** :

```
iisreset /noforce
```

Um mit dem Debuggen zu beginnen, schließen Sie anschließend alle geöffneten Dateien und wählen Sie im **Debuggen-Tab** die Option **„An Prozess anfügen...“**:

![DNSpy-Protokollierung – DNSpy-Debugging: Um mit dem Debuggen zu beginnen, schließen Sie zunächst alle geöffneten Dateien und wählen Sie im Tab „Debug“ die Option „Attach to Process“ aus](<../../images/image (318).png>)

Wählen Sie dann **w3wp.exe** aus, um eine Verbindung mit dem **IIS-Server** herzustellen, und klicken Sie auf **Attach**:

![DNSpy-Protokollierung – DNSpy-Debugging: Wählen Sie dann w3wp.exe aus, um eine Verbindung mit dem IIS-Server herzustellen, und klicken Sie auf Attach](<../../images/image (113).png>)

Nachdem wir nun den Prozess debuggen, ist es an der Zeit, ihn anzuhalten und alle Module zu laden. Klicken Sie zuerst auf _Debug >> Break All_ und dann auf _**Debug >> Windows >> Modules**_:

![DNSpy-Protokollierung – DNSpy-Debugging: Nachdem wir nun den Prozess debuggen, ist es an der Zeit, ihn anzuhalten und alle Module zu laden. Klicken Sie zuerst auf Debug Break All und dann auf Debug Windows Modules](<../../images/image (132).png>)

![DNSpy-Protokollierung – DNSpy-Debugging: Nachdem wir nun den Prozess debuggen, ist es an der Zeit, ihn anzuhalten und alle Module zu laden. Klicken Sie zuerst auf Debug Break All und dann auf Debug Windows Modules](<../../images/image (834).png>)

Klicken Sie unter **Modules** auf ein beliebiges Modul und wählen Sie **Open All Modules** aus:

![DNSpy-Protokollierung – DNSpy-Debugging: Klicken Sie auf ein beliebiges Modul unter Modules und wählen Sie Open All Modules aus](<../../images/image (922).png>)

Klicken Sie mit der rechten Maustaste auf ein beliebiges Modul im **Assembly Explorer** und klicken Sie auf **Sort Assemblies**:

![DNSpy-Protokollierung – DNSpy-Debugging: Klicken Sie mit der rechten Maustaste auf ein beliebiges Modul im Assembly Explorer und klicken Sie auf Sort Assemblies](<../../images/image (339).png>)

## Java-Decompiler

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>DLLs debuggen

### <span class="translation-source-anchor" id="using-ida"></span>IDA verwenden

- **rundll32 laden** (64-Bit in C:\Windows\System32\rundll32.exe und 32-Bit in C:\Windows\SysWOW64\rundll32.exe)
- Den **Windbg-Debugger** auswählen
- „**Beim Laden/Entladen einer Bibliothek anhalten**“ auswählen

![DLLs debuggen – IDA verwenden: „Beim Laden/Entladen einer Bibliothek anhalten“ auswählen](<../../images/image (868).png>)

- Die **Parameter** der Ausführung konfigurieren, indem Sie den **Pfad zur DLL** und die aufzurufende Funktion angeben:

![DLLs debuggen – IDA verwenden: Konfigurieren Sie die Parameter der Ausführung, indem Sie den Pfad zur DLL und die aufzurufende Funktion angeben](<../../images/image (704).png>)

Wenn Sie dann mit dem Debuggen beginnen, **wird die Ausführung beim Laden jeder DLL angehalten**. Wenn rundll32 Ihre DLL lädt, wird die Ausführung angehalten.

Diese Methode hält bei Modul-Ladeereignissen an. Den Einstiegspunkt der geladenen DLL zu erreichen, ist jedoch weniger direkt als mit dem unten beschriebenen x64dbg-Workflow.

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>x64dbg/x32dbg verwenden

- **rundll32 laden** (64-Bit in C:\Windows\System32\rundll32.exe und 32-Bit in C:\Windows\SysWOW64\rundll32.exe)
- **Die Befehlszeile ändern** (_Datei --> Befehlszeile ändern_ ) und den Pfad zur DLL sowie die aufzurufende Funktion festlegen, zum Beispiel: „C:\Windows\SysWOW64\rundll32.exe“ „Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll“,DLLMain
- Ändern Sie _Options --> Settings_ und wählen Sie „**DLL Entry**“ aus.
- **Starten Sie dann die Ausführung**. Der Debugger hält bei jedem DLL-Einstiegspunkt an. Irgendwann **halten Sie am Einstiegspunkt Ihrer DLL an**. Suchen Sie von dort aus einfach nach den Stellen, an denen Sie einen Haltepunkt setzen möchten.

Beachten Sie: Wenn die Ausführung in win64dbg aus irgendeinem Grund angehalten wird, sehen Sie **in welchem Code Sie sich befinden** , oben im Fenster von **win64dbg**:

![IDA verwenden – x64dbg/x32dbg verwenden: Beachten Sie: Wenn die Ausführung in win64dbg aus irgendeinem Grund angehalten wird, sehen Sie oben im Fenster von win64dbg, in welchem Code Sie sich befinden](<../../images/image (842).png>)

Diese Anzeige bestätigt, dass die Ausführung innerhalb der DLL angehalten wurde, die Sie debuggen möchten.

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>GUI-Anwendungen / Videospiele

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) ist ein nützliches Programm, um herauszufinden, wo wichtige Werte im Speicher eines laufenden Spiels abgelegt sind, und sie zu ändern. Weitere Informationen:


{{#ref}}
cheat-engine.md
{{#endref}}

[**PiNCE**](https://github.com/korcankaraokcu/PINCE) ist ein Frontend- und Reverse-Engineering-Tool für den GNU Project Debugger (GDB), das auf Spiele ausgerichtet ist. Es lässt sich jedoch für alle möglichen Aufgaben rund um Reverse Engineering verwenden.

[**Decompiler Explorer**](https://dogbolt.org/) ist ein webbasiertes Frontend für verschiedene Decompiler. Mit diesem Webdienst können Sie die Ausgabe verschiedener Decompiler für kleine ausführbare Dateien vergleichen.

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Godot-PCK-Entschlüsselung und Wiederherstellung von Projekten

Bei einem verbreiteten Godot-Spiel finden Sie die PCK-Datei entweder als eigenständige `.pck`-Datei, als angehängtes oder eingebettetes ausführbares Paket oder im Verzeichnis `assets` einer APK. [gore](https://github.com/figurophobia/gore) kann das Paket untersuchen und extrahieren, während für die vollständige Wiederherstellung von Skripten und Ressourcen GDRE Tools benötigt werden (`gore setup` installiert sie; alternativ können Sie `--gdre` verwenden). Für diesen Arbeitsablauf unterstützt das Tool die Godot-4.x-PCK-Formate v2–v4. Es kann v1-Header erkennen, benötigt für v1 aber einen bereitgestellten Schlüssel.<sup>[[25]](#references)</sup>

Für die automatische Schlüsselwiederherstellung wird eine verschlüsselte Dateitabelle benötigt. Sind nur die Dateiinhalte verschlüsselt, geben Sie stattdessen einen bekannten Schlüssel an. Eine fehlgeschlagene Wiederherstellung beweist nicht, dass ein Paket unverschlüsselt ist.<sup>[[28]](#references)</sup>

Die Schlüsselsuche ist **kein** AES-256-Schlüsselraumangriff. Eine verschlüsselte Dateitabelle gibt den MD5-Hash ihres Klartexts, die Klartextlänge, den IV und den AES-256-CFB-Chiffretext preis.<sup>[[27]](#references)</sup> `gore` testet 32 Byte lange Bereiche der ausführbaren Spieldatei oder benachbarter Dateien als mögliche Schlüssel. Es filtert Kandidaten anhand plausibler Längen und Präfixe der entschlüsselten Pfade, und bestätigt Treffer beim Binärscan, indem es die gesamte Tabelle entschlüsselt und ihren MD5-Hash überprüft.<sup>[[26]](#references)[[28]](#references)</sup> Zuerst durchsucht es initialisierte PE-/ELF-Datenabschnitte und greift anschließend auf einen Scan der gesamten Datei zurück; `--scan` fügt weitere Kandidatendateien hinzu.<sup>[[28]](#references)</sup>

Wird kein eingebetteter Schlüssel gefunden, wird eine kleine integrierte Passwortliste ausprobiert; mit `--wordlist` können weitere Kandidaten angegeben werden. Jedes Passwort wird als vom Passwort abgeleitete Schlüsselrepräsentation der Engine, als mit Nullen aufgefüllter Literalwert oder als Schlüssel mit 64 Hexadezimalzeichen getestet. Anders als Treffer beim Binärscan bestehen Treffer aus der Wortliste in dieser Implementierung lediglich den Filter für die Pfadstruktur. Bestätigen Sie sie, indem Sie das Paket öffnen und die extrahierten Assets überprüfen.<sup>[[26]](#references)[[28]](#references)</sup>

Wenn das Spielartefakt lokal verfügbar ist, wählen Sie die für die Analyse erforderliche Stufe. `recover` ruft GDRE auf, um ein Projekt wiederherzustellen, das sich öffnen lässt; `extract` entpackt hingegen nur die Rohdateien. `key` gibt einen möglichen Schlüssel aus, der mit einem anderen Tool verwendet werden kann.<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>Beleggestützte native Analyse mit REA

**REA** stellt Hopper-, Ghidra- und IDA-Analysen über CLI und MCP bereit. Erfordert Node.js 22.x (mindestens 22.19), 24.x (mindestens 24.11) oder 26+ sowie npm. Konfigurieren Sie zuerst einen vorhandenen nativen Provider; prüfen Sie `rea providers --json` und wählen Sie explizit einen Provider aus, wenn mehrere das Ziel unterstützen. Verwenden Sie unten anstelle von `0x1000` einen beobachteten Funktionsnamen oder eine Adresse aus dem Inventar.<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

Beginnen Sie mit einer Feature-Zeichenfolge oder einem Symbol, verfolgen Sie Referenzen und Aufrufer und untersuchen Sie anschließend mit `rea decompile` das Dossier und den Pseudocode der ausgewählten Funktion. REA bindet eine Sitzung an den ausgewählten Provider, statt ihn nach einem Fehler stillschweigend zu ersetzen. Für wiederholbare Abfragen verwendet `--snapshot PATH` nur dann vorhandene Daten erneut, wenn Artefaktbytes, Provider, Einstellungen, Vorgang und Parameter übereinstimmen; ein Snapshot ist ein lokaler Cache und keine gespeicherte Provider-Datenbank. Bewahren Sie die zurückgegebenen Belege und explizit als unbekannt gekennzeichneten Angaben, statt erschlossene Pfade oder Decompiler-Text als Originalquellcode zu behandeln.<sup>[[16]](#references)[[18]](#references)</sup>

JavaScript-/Electron-Einstiegspunkte, die zu nativen Add-ons führen, finden Sie unter [Electron-Desktop-Apps](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea).

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>Skriptgesteuerte IDA- und Ghidra-Analyse mit lokaler TCP-Bridge

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge) läuft innerhalb einer **bereits geöffneten** IDA-Datenbank oder eines Ghidra-CodeBrowser-Programms und ermöglicht einem separaten Skript, diese Analysedatenbank abzufragen und zu ändern. Führen Sie `ID_Server.py` über die Python-CLI von IDA aus (`import ID_Server`) oder `Ghidra_Server.py` über den Script Manager von Ghidra. IDA bindet ab Port `5073` an `127.0.0.1` und durchsucht höhere Ports. Das aktuelle Ghidra-Skript startet an Port `5093` und versucht zehn Ports bis einschließlich `5102`; sein Java-Socket bindet an die Wildcard-Adresse, nicht nur an Loopback. Prüfen Sie vor dem Verbinden den von der Instanz ausgegebenen Port. Anders als ein Headless-Analyzer arbeitet diese Bridge mit dem Programm, das derzeit in dieser GUI-Instanz geöffnet ist.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Senden Sie **pro Verbindung genau einen Befehl mit abschließendem Zeilenumbruch** und lesen Sie die Antwort bis zum Zeilenumbruch. Das Ergebnis ist normalerweise JSON. Wenn Sie beispielsweise eine importierte API gefunden haben, die für einen Eingabepfad relevant ist, ermittelt `IMPORTXREF` deren Aufrufstellen; `DECOMP_XREF` dekompiliert anschließend stapelweise die Aufrufer einer ausgewählten Adresse. Mit `FUNC` untersuchen Sie eine Funktion, während `PCODE` die Zwischendarstellung des Decompilers zurückgibt. Verwenden Sie die Adresse aus der aktiven Datenbank und nicht eine aus einem anders rebasierten Binärprogramm kopierte Adresse. Das Beispiel unten verwendet den Standardport von IDA; für Ghidra verwenden Sie den von dessen Skript ausgegebenen Port.<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

Über denselben Kanal lässt sich **die Analysedatenbank ändern**: `RENAME_FUNC`, `RETYPE`, `SETCONV`, `DEFSTRUCT`/`SETFIELD`, `MAKEFUNC` und `PATCH` ändern Namen, Typen, Strukturdefinitionen, Funktionsgrenzen oder gespeicherte Bytes. `PATCH` ist eine Änderung an der Datenbank und **kein** Beleg für einen Patch in einem laufenden Prozess. Für keinen der beiden Listener wird eine Authentifizierung dokumentiert. IDA ist auf Loopback beschränkt, Ghidra kann jedoch über Netzwerkschnittstellen erreichbar sein; beschränken Sie daher den Zugriff auf den Ghidra-Listener. `QUIT` beendet beide Listener, und IDA stellt außerdem `ida_bridge_stop()` bereit.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## <span class="translation-source-anchor" id="arm--mips"></span>ARM und MIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## Shellcodes

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>Shellcode mit BlobRunner debuggen

[**BlobRunner**](https://github.com/OALabs/BlobRunner) weist dem **Shellcode** Speicher zu, gibt dessen **Speicheradresse** aus und hält die Ausführung an.\
Hängen Sie einen Debugger wie IDA oder x64dbg an, setzen Sie an der ausgegebenen Adresse einen Haltepunkt und setzen Sie die Ausführung fort, um den Shellcode zu debuggen.

Auf der GitHub-Seite mit den Releases finden Sie ZIP-Dateien mit den kompilierten Versionen: [https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
Eine leicht modifizierte Version von BlobRunner finden Sie unter folgendem Link. Um das Programm zu kompilieren, müssen Sie lediglich **in Visual Studio Code ein C/C++-Projekt erstellen, den Code kopieren und einfügen und das Projekt erstellen**.


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>Shellcode mit jmp2it debuggen

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4) funktioniert ähnlich wie BlobRunner. Es weist dem Shellcode Speicher zu und gerät dann in eine Endlosschleife. Hängen Sie den Debugger an, setzen Sie die Ausführung für **2–5 Sekunden** fort und halten Sie sie innerhalb dieser Schleife an. Steppen Sie dann bis zum folgenden Aufruf, der die Ausführung an den zugewiesenen Shellcode übergibt.

![Debugger in jmp2its Endlosschleife angehalten, unmittelbar vor dem Aufruf des zugewiesenen Shellcodes](<../../images/image (509).png>)

Eine kompilierte Version von [jmp2it finden Sie auf der Releases-Seite](https://github.com/adamkramer/jmp2it/releases/).

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>Shellcode mit Cutter debuggen

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0) ist die grafische Oberfläche von radare. Mit Cutter können Sie den Shellcode emulieren und dynamisch untersuchen.

Beachten Sie, dass Cutter die Optionen „Open File“ und „Open Shellcode“ bietet. In meinem Fall wurde der Shellcode korrekt dekompiliert, als ich ihn als Datei öffnete, aber nicht, als ich ihn als Shellcode öffnete:

![Cutter zeigt unterschiedliche Analyseergebnisse beim Öffnen derselben Bytes als Datei oder als Shellcode](<../../images/image (562).png>)

Um die Emulation an der gewünschten Stelle zu starten, setzen Sie dort einen Haltepunkt. Offenbar startet Cutter die Emulation dann automatisch an dieser Stelle:

![Haltepunkt am gewünschten Einstiegspunkt des Shellcodes setzen, bevor die Cutter-Emulation gestartet wird](<../../images/image (589).png>)

![Cutter-Emulator am ausgewählten Shellcode-Haltepunkt angehalten](<../../images/image (387).png>)

Den Stack können Sie sich beispielsweise in einem Hexdump ansehen:

![Den emulierten Shellcode-Stack im Hexdump von Cutter anzeigen](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>Shellcode deobfuskieren und ausgeführte Funktionen ermitteln

Probieren Sie [**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152) aus.\
Das Tool zeigt Ihnen unter anderem, **welche Funktionen** der Shellcode verwendet und ob er sich im Speicher selbst **dekodiert** .

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

scDbg verfügt außerdem über einen grafischen Launcher, mit dem Sie die gewünschten Optionen auswählen und den Shellcode ausführen können.

![Grafischer scDbg-Launcher zur Auswahl von Shellcode-Emulations- und Tracing-Optionen](<../../images/image (258).png>)

Mit der Option **Create Dump** wird der endgültige Shellcode ausgegeben, wenn er zur Laufzeit im Speicher geändert wird (nützlich, um den dekodierten Shellcode herunterzuladen). Der **Start-Offset** kann nützlich sein, um den Shellcode ab einem bestimmten Offset zu starten. Mit der Option **Debug Shell** können Sie den Shellcode über das scDbg-Terminal debuggen (ich finde jedoch eine der zuvor erläuterten Optionen dafür besser, da Sie dann Ida oder x64dbg verwenden können).

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>Disassemblieren mit CyberChef

Laden Sie Ihre Shellcode-Datei als Eingabe hoch und verwenden Sie das folgende Rezept, um sie zu dekompilieren: [https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>MBA-Verschleierung rückgängig machen

Bei der Verschleierung mit **Mixed Boolean-Arithmetic (MBA)** werden einfache Ausdrücke wie `x + y` hinter Formeln verborgen, die arithmetische (`+`, `-`, `*`) und bitweise Operatoren (`&`, `|`, `^`, `~`, Verschiebungen) kombinieren. Wichtig ist, dass diese Identitäten in der Regel nur bei **Modulararithmetik mit fester Bitbreite** gelten; Überträge und Überläufe sind daher relevant:

```c
(x ^ y) + 2 * (x & y) == x + y
```

Wenn Sie solche Ausdrücke mit allgemeinen Algebra-Werkzeugen vereinfachen, kann leicht ein falsches Ergebnis herauskommen, weil die Semantik der Bitbreite nicht berücksichtigt wurde.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>Praktischer Arbeitsablauf

1. **Behalten Sie die ursprüngliche Bitbreite bei** , die aus dem angehobenen Code, der IR oder der Decompiler-Ausgabe stammt (`8/16/32/64` Bit).
2. **Klassifizieren Sie den Ausdruck** , bevor Sie versuchen, ihn zu vereinfachen:
   - **Linear**: gewichtete Summen bitweiser Atome
   - **Semilinear**: linearer Ausdruck plus konstante Masken, etwa `x & 0xFF`
   - **Polynomiell**: Produkte kommen vor
   - **Gemischt**: Produkte und bitweise Logik sind miteinander verschachtelt, oft mit wiederholten Teilausdrücken
3. **Überprüfen Sie jede mögliche Umformung** durch zufällige Tests oder einen SMT-Beweis. Lässt sich die Äquivalenz nicht nachweisen, behalten Sie den ursprünglichen Ausdruck bei, statt zu raten.

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>Abgeflachte Kontrollflüsse mit einem begrenzten Ausführungsausschnitt umgehen

Das vollständige Kontrollflussdiagramm wiederherzustellen, ist oft unnötig. Bei abgeflachtem Kontrollfluss, undurchsichtigen Prädikaten, großen Dispatchern oder MBA-lastigem Code sollten Sie den Verweisen von verschlüsselten Datenblöcken und Ausgabepuffern zu der kleinsten Routine folgen, die diese transformiert. Reproduzieren Sie anschließend nur diesen Datenausschnitt oder führen Sie ihn unabhängig aus. Der Dispatcher ist für die Lösung nicht erforderlich, wenn sich der relevante Zustand direkt initialisieren lässt.<sup>[[7]](#references)</sup>

Ein praktischer Arbeitsablauf sieht so aus:<sup>[[7]](#references)</sup>

1. Inventarisieren Sie ausführbare und Datensektionen, Relokationen und Querverweise. Geben Sie mögliche Tabellen aus `.rodata` aus und bewahren Sie dabei Byte-Reihenfolge und Elementbreite.
2. Ermitteln Sie die letzte Routine, die den Klartext oder den Ausgabepuffer schreibt. Dokumentieren Sie ihre Eingaben, referenzierten Tabellen, importierten Aufrufe und den erforderlichen globalen Zustand.
3. Übertragen Sie nur diese Operationen in ein Python-Modell mit fester Breite. Wenn der Ausschnitt weiterhin von zu viel Zustand abhängt, rufen Sie die Routine mit Unicorn, QEMU oder einem Debugger auf und fangen Sie irrelevante Importe ab, statt das gesamte Programm zu emulieren.
4. Prüfen Sie, ob der Extraktor seine Ausgabe tatsächlich aus der bereitgestellten Binärdatei ableitet: Entfernen Sie stille Rückfalloptionen, durchsuchen Sie die Binärdatei nach eingebetteten Antworten und testen Sie den Extraktor mit unbekannten Builds, in denen Zeichenfolgen, Schlüssel, Bezeichner, Layouts und Verschleierungssamen geändert wurden.

Nützliche Befehle für einen ersten Durchlauf sind:<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>MBA-Ausdrücke erkennen, die als Konstanten getarnt sind

Ein scheinbar eingabeabhängiger Byteausdruck kann seine Eingabe vollständig eliminieren. Werten Sie nach dem Extrahieren der Tabellen den Ausdruck über den gesamten 8-Bit-Wertebereich aus. Eine einelementige Ausgabemenge beweist, dass das Byte konstant ist, ohne dass die umgebende Zustandsmaschine rekonstruiert werden muss.<sup>[[7]](#references)</sup>

```python
def mba(a, b, c, d, e, x):
    return ((((a | (~x & 0xff)) & c) +
             ((x | b) & d)) ^ e) & 0xff

decoded = bytearray()
for row in zip(A, B, C, D, E):
    outputs = {mba(*row, x) for x in range(256)}
    if len(outputs) != 1:
        raise ValueError("expression depends on x")
    decoded.append(outputs.pop())
print(decoded)
```

Behalten Sie die abschließende Maske bei, da die ursprüngliche Addition einen Überlauf bei Bytebreite aufweist. Fragen Sie für einen größeren Wertebereich einen SMT-Solver, ob `f(x1) != f(x2)` für zwei symbolische Eingaben gleicher Breite erfüllbar ist: `unsat` beweist die Invarianz, während `sat` ein Gegenbeispiel liefert und bedeutet, dass die Eingabe nicht verworfen werden kann.<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>Umgebungsgebundene Dekodierung erkennen

Anti-Analyse-Prüfungen müssen weder einen Sprung auslösen noch zum Absturz führen. Ein Decoder kann ein Sensorergebnis in ein Schlüsselbit, eine Konstante eines opaken Prädikats oder den Zustand eines abgeflachten Dispatchers einmischen, normal fortfahren und in einem Emulator plausibel wirkenden, aber falschen Klartext erzeugen. Daher reicht es nicht aus, nur sichtbare Fehlerzweige zu patchen. Verfolgen Sie Datenabhängigkeiten von Umgebungsprüfungen bis in den Decoderzustand, vergleichen Sie denselben Ausschnitt auf dem Originalgerät und im Emulator, und testen Sie, wie sich das Erzwingen jedes Sensorergebnisses auf den endgültigen Puffer auswirkt.<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA) ist ein praktischer MBA-Vereinfacher für die Malwareanalyse und das Reverse Engineering geschützter Binärdateien. Er klassifiziert den Ausdruck und leitet ihn durch spezialisierte Verarbeitungspipelines, statt auf alles einen einzigen allgemeinen Umschreibungsdurchlauf anzuwenden.<sup>[[2]](#references)</sup>

Schnelle Anwendung:

```bash
# Recover arithmetic from a logic-heavy MBA
cobra-cli --mba "(x&y)+(x|y)"
# x + y

# Preserve fixed-width wraparound semantics
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
# x

# Ask CoBRA to prove the rewrite with Z3
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

Nützliche Anwendungsfälle:

- **Lineares MBA**: CoBRA wertet den Ausdruck mit booleschen Eingaben aus, leitet eine Signatur ab und führt mehrere Rekonstruktionsverfahren parallel aus, etwa Mustererkennung, ANF-Umwandlung und Koeffizienteninterpolation.
- **Semilineares MBA**: Konstantenmaskierte Atome werden mithilfe einer nach Bits partitionierten Rekonstruktion wiederhergestellt, sodass die maskierten Bereiche korrekt bleiben.
- **Polynomiales/gemischtes MBA**: Produkte werden in Kerne zerlegt, und wiederholte Teilausdrücke können vor der Vereinfachung der äußeren Relation in temporäre Variablen ausgelagert werden.

Beispiel für eine gemischte Identität, deren Rekonstruktion sich häufig lohnt:

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

Dies lässt sich vereinfachen zu:

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>Hinweise zum Reverse Engineering

- Führen Sie CoBRA vorzugsweise mit **angehobenen IR-Ausdrücken** oder der Decompiler-Ausgabe aus, nachdem Sie die genaue Berechnung isoliert haben.
- Verwenden Sie `--bitwidth` explizit, wenn der Ausdruck aus maskierter Arithmetik oder schmalen Registern stammt.
- Wenn Sie einen stärkeren Beweisschritt benötigen, sehen Sie sich hier die lokalen Z3-Hinweise an:


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- CoBRA wird auch als **LLVM-Pass-Plugin** (`libCobraPass.so`) ausgeliefert. Es ist nützlich, wenn Sie MBA-lastiges LLVM-IR vor späteren Analyse-Pässen normalisieren möchten.
- Nicht unterstützte, übertragsabhängige Residuen aus gemischten Domänen sollten als Signal verstanden werden, den ursprünglichen Ausdruck beizubehalten und den Übertragspfad manuell zu analysieren.

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>XOR-Zustandsbasierte Kontrollflussabflachung rückgängig machen

Ein OLLVM-artiger Abflacher kann den Zustand des aktuellen Basisblocks in zwei 64-Bit-Registern speichern und ihn am Dispatcher per XOR rekonstruieren. Jeder ursprüngliche Block schreibt das Registerpaar für seinen Folgezustand und springt zurück zum Dispatcher. Ein bedingter Block kann `CMOVcc` verwenden, um eine Hälfte des Paars abhängig von den CPU-Flags zu ersetzen. Wer also nur sichtbaren Sprunganweisungen folgt, übersieht die beiden Nachfolger. Im Gegensatz zu einem Dispatcher mit indirektem Sprung kann diese Form durchgehend direkte Rücksprünge verwenden.<sup>[[19]](#references)[[20]](#references)</sup>

Um den Graphen wiederherzustellen, identifizieren Sie den Vergleichsbaum des Dispatchers und die beiden Zustandsregister, ordnen Sie jedem verglichenen XOR-Zustand seinen Zielblock zu und verfolgen Sie dann die erreichbaren Schreibzugriffe auf das Registerpaar in jedem ursprünglichen Block. Berücksichtigen Sie bei bedingten Schreibzugriffen die Anweisung, die die Flags setzt, sowie beide Ergebnisse von `CMOVcc`. Schreiben Sie den Dispatcher-Ausgang jedes Blocks in seinen aufgelösten direkten Nachfolger oder bedingten Sprung um; danach ist der Dispatcher unerreichbar, ohne dass die Binärdatei gepatcht werden muss. Dies ist ein Ansatz für den vollständigen CFG. Wenn nur ein einzelner Decoder relevant ist, ist der oben beschriebene [Workflow mit einem engen Ausführungsslice](#bypass-flattened-control-flow-with-a-narrow-execution-slice) möglicherweise schneller.<sup>[[19]](#references)[[20]](#references)</sup>

[DispatchThis](https://github.com/YungBinary/DispatchThis) automatisiert diese Form in Binary Ninja. Kopieren Sie `plugins/DispatchThis` in das Benutzer-Plugin-Verzeichnis von Binary Ninja und starten Sie das Programm neu. Öffnen Sie für die betroffene Funktion **Funktionseinstellungen** und wählen Sie `OLLVM_XOR_64`. Falls die Analyse nicht startet, verwenden Sie **Analyse → Alle Funktionen erneut analysieren**. Dieser Modus schreibt MLIL-Kontrollflusskanten um, nicht die Bytes der Datei, und benötigt weder Z3 noch den Auflöser für indirekte Sprünge. Der Modus wurde mit Binary Ninja 5.3.9757+ getestet. Er entfernt nicht die toten Zustands-Schreibzugriffe in den einzelnen Blöcken. Verwechseln Sie diese daher nicht mit weiterhin aktiven Übergängen.<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

Dieser Obfuskator ersetzt Programmanweisungen durch auf `mov` basierende Befehlssequenzen und verändert den Kontrollfluss mithilfe von Signal- und Ausnahmebehandlung. Weitere Details:

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

Bei unterstützten Binärdateien kann [demovfuscator](https://github.com/kirschju/demovfuscator) das Ergebnis deobfuskieren. Das Tool hat mehrere Abhängigkeiten.

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

Und [Keystone installieren](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md) (`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`)

Wenn Sie an einem **CTF teilnehmen, kann dieser Workaround zum Finden der Flagge** sehr nützlich sein: [https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

Um den **Einstiegspunkt** zu finden, suche nach Funktionen mit `::main`, wie hier:

![Einen Rust-Einstiegspunkt in Ghidra finden, indem nach Funktionsnamen mit doppeltem Doppelpunkt und main gesucht wird](<../../images/image (1080).png>)

In diesem Fall hieß die Binärdatei authenticator, daher ist ziemlich offensichtlich, dass dies die interessante main-Funktion ist.\
Suche im **Internet** nach dem **Namen** der aufgerufenen **Funktionen** , um mehr über ihre **Eingaben** und **Ausgaben** zu erfahren.

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>Rust-Strings aus ELF-Firmware wiederherstellen

In **Rust-ELF** -Binärdateien werden viele statische Strings nicht als nullterminierte Zeiger im C-Stil referenziert. Ein häufiges `rustc`-Layout ist ein **Zeiger-/Längen-Tupel** in **`.data.rel.ro`** , das auf den eigentlichen String-Datenblock in **`.rodata`** verweist:

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

Das bedeutet, dass `strings` oder die Standardanalyse von Ghidra benachbarte Strings zusammenführen oder Querverweise vollständig übersehen können.<sup>[[3]](#references)</sup>

Kurzanleitung:

```bash
readelf -S <bin>
objdump -h <bin>
```

1. Ermittle die virtuelle Adresse und Größe von **`.rodata`**.
2. Gehe **`.data.rel.ro`** Wort für Wort durch.
3. Behandle jeden Wert innerhalb des Adressbereichs von `.rodata` als möglichen String-Zeiger.
4. Behandle das nächste Wort als mögliche Länge.
5. Wende Plausibilitätsfilter an (behalte beispielsweise Längen zwischen **4** und **100** Bytes bei).
6. Lies genau `length` Bytes aus `.rodata`, anstatt bis `0x00` zu scannen.

Minimale Extraktionslogik:

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

Das ist besonders beim Reverse Engineering von Firmware nützlich, denn wiederhergestellte Rust-Strings geben oft Aufschluss über **HTTP-Routen, RPC-Namen, Logmeldungen, Assertions, Dateinamen, Konfigurationsschlüssel, Befehls-Handler und Authentifizierungslogik**.

Wenn Ghidra diese Strings übersieht, führe ein benutzerdefiniertes Skript/Plugin aus, das dieselbe Heuristik anwendet und String-Daten an den referenzierten `.rodata`-Offsets anlegt. Die veröffentlichten Tools `rust-strings` und `RustStrings.py` von Pen Test Partners sind gute Vorlagen, um die Idee an andere **Wortbreiten, Byte-Reihenfolgen und Abschnittslayouts** anzupassen.<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## **Delphi**

Für mit Delphi kompilierte Binärdateien kannst du [https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR) verwenden

Wenn du eine Delphi-Binärdatei zurückentwickeln musst, empfehle ich dir das IDA-Plugin [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi)

Drücke in IDA **Alt+F7** , um ein Python-Plugin zu laden, und wähle anschließend die Plugin-Datei aus.

Dieses Plugin führt die Binärdatei aus und löst die Funktionsnamen zu Beginn des Debuggings dynamisch auf. Drücke nach dem Start des Debuggings erneut auf die Schaltfläche „Start“ (die grüne oder f9), und am Anfang des eigentlichen Codes wird ein Breakpoint ausgelöst.

Wenn Sie in der grafischen Anwendung auf eine Schaltfläche klicken, kann der Debugger in der von dieser Schaltfläche aufgerufenen Funktion anhalten.

## <span class="translation-source-anchor" id="golang"></span>Go

Bei gewöhnlichen Go-Binärdateien kann [IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) Laufzeitstrukturen wiederherstellen und Funktionsnamen in IDA verbessern. Laden Sie das Python-Plugin mit **Alt+F7**.

Wenn Sie eine Golang-Binärdatei zurückentwickeln müssen, würde ich Ihnen empfehlen, das IDA-Plugin [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) zu verwenden.

Drücken Sie in IDA **Alt+F7** , um ein Python-Plugin zu laden, und wählen Sie anschließend die Plugin-Datei aus.

Dadurch werden die Funktionsnamen aufgelöst.

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>Metadaten ohne Symboltabelle wiederherstellen

Auch eine bereinigte Go-Programmdatei benötigt Laufzeitmetadaten, um Programmzähler den Funktionen zuzuordnen. [GoReSym](https://github.com/mandiant/GoReSym) findet und parst mithilfe von aus der Go-Laufzeit abgeleitetem Code Strukturen wie `pclntab` und `moduledata`. Damit lassen sich Funktionsgrenzen, Namen, Quellpfade, Typen und Build-Details wiederherstellen, ohne auf die herkömmliche Symboltabelle angewiesen zu sein.<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

Ein Obfuskator kann diese Strukturen intakt lassen und gleichzeitig die wiederhergestellten Namen ersetzen. Garble beispielsweise hasht Bezeichner und Paketpfade und entfernt Build-, Modul- und Debug-Informationen.<sup>[[12]](#references)</sup> Das obfuskierte Pakettoken muss bei allen Funktionen dieses Pakets identisch bleiben. Gruppieren Sie Funktionen nach dem wiederholt auftretenden Token, leiten Sie anhand der aufgerufenen Funktionen, Zeichenfolgen und APIs ein Paket ab und übertragen Sie diese Paketbezeichnung anschließend auf die gesamte Gruppe.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>Garble-Namen mit GoResolver wiederherstellen

[GoResolver](https://github.com/volexity/GoResolver) kombiniert die Extraktion von Laufzeitsymbolen mit der Erzeugung sauberer Referenzen und dem Abgleich von Kontrollflussgraphen (CFGs). Gehen Sie dabei wie folgt vor:<sup>[[10]](#references)[[13]](#references)</sup>

1. **Compiler-Version ermitteln.** Prüfen Sie zuerst `BuildInfo` und eingebettete Versionszeichenfolgen. Falls der Obfuskator sie entfernt hat, vergleichen Sie Teile der mitgelieferten Go-Laufzeit mit Laufzeitreferenzen für verschiedene Versionen. In den Tests von Volexity reichten etwa `2%` der Laufzeit aus, um die Go-Hauptversionen zu unterscheiden. Betrachten Sie dies als empirische Optimierung, nicht als allgemeingültigen Schwellenwert.<sup>[[13]](#references)</sup>
2. **Vergleichsreferenzen erstellen.** Erzeugen Sie saubere Binärdateien für die ermittelte Go-Version, die Zielarchitektur und wahrscheinliche Bibliotheken. Ein passendes Toolchain reduziert Unterschiede in den compilererzeugten CFGs.<sup>[[10]](#references)[[13]](#references)</sup>
3. **Funktionen vergleichen.** GoGrapher gleicht Funktions-CFGs ab und gibt normalisierte Werte von `0.0` bis `1.0` aus. Der Abgleich von Basisblöcken beruht auf einem gewichteten Vergleich ähnlicher Instruktionen. Übereinstimmungen mit hoher Zuverlässigkeit ordnen randomisierte Funktionen der sauberen Implementierung zu. Weniger zuverlässige Übereinstimmungen können dennoch ein Paket oder Modul identifizieren.<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **Überprüfen und importieren.** Bestätigen Sie die vorgeschlagenen Namen anhand von Aufrufbeziehungen, Konstanten, Zeichenfolgen und Seiteneffekten und importieren Sie anschließend den JSON-Bericht mit dem GoResolver-Plugin für IDA oder Ghidra.<sup>[[10]](#references)[[13]](#references)</sup>

Installieren Sie die Toolchain und führen Sie den kombinierten Extraktor und Graph-Matcher aus:<sup>[[10]](#references)</sup>

```bash
python3 -m venv goresolver-env
source goresolver-env/bin/activate
pip install goresolver

# Automatic Go-version detection and reference selection
goresolver resolve -o report.json /path/to/sample.exe

# Override the version/libraries and confidence threshold when known
goresolver resolve -v go1.23.4 -l os/exec net/http \
  -t 0.9 -o report.json /path/to/sample.exe
```

Der standardmäßige Schwellenwert für signifikante Treffer ist `0.9`. Mit den Schaltern `--extract` und `--graph` lässt sich jeweils eine der beiden Phasen isolieren. Standardmäßig werden jedoch beide ausgeführt, da sich die wiederhergestellten Laufzeitmetadaten und die CFG-Informationen ergänzen.<sup>[[10]](#references)</sup> CFG-Bewertungen sind heuristisch: Inlining, Build-Flags sowie Unterschiede bei Architektur und Bibliotheksversionen können die Graphstruktur verändern. Lassen Sie daher nicht aufgelöste Funktionen unverändert, statt ihnen Namen mit geringer Zuverlässigkeit zuzuweisen.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>Die Go-Stringtabelle wiederherstellen

Go-Binärdateien enthalten die String-Bytes aller eingebundenen Pakete in einer zusammenhängenden Tabelle. Die Einträge sind nicht NUL-terminiert, und Laufzeitstrukturen geben weder die Basisadresse noch die Größe der Tabelle preis. Der Compiler ordnet die Einträge jedoch unter allen Betriebssystemen und Architekturen zunächst nach Länge und anschließend alphabetisch. Sobald ein Eintrag gefunden wurde, kann ein Analyst daher die benachbarten Einträge durchgehen und mithilfe von Datenquerverweisen Strings dem Code zuordnen.<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor) automatisiert diesen Arbeitsablauf in IDA Pro und Ghidra. Warten Sie zunächst, bis die automatische Analyse abgeschlossen ist, da das Plugin auf Datenquerverweisen beruht. Als Standardanker dient der Laufzeit-String `entersyscall`. Anschließend kann das Tool in beide Richtungen suchen, die wiederhergestellten Strings in der Datenbank definieren und eine JSON-Zuordnung von Strings zu den referenzierenden Funktionen exportieren.<sup>[[14]](#references)</sup>

Filtern Sie den Bericht nach dem Paket der referenzierenden Funktion, um Anwendungscode oder Schadcode von den eingebundenen Bibliotheken zu trennen. Mit dieser Technik lassen sich Literale nicht wiederherstellen, die durch Verschleierung zerstört wurden, etwa durch die Transformation `-literals` von Garble. Sie kann jedoch weiterhin Laufzeit-Strings organisieren, die nicht verschleiert wurden.<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>Go-Laufzeittypen wiederherstellen

Go bettet Laufzeit-Typinformationen ein, die beispielsweise von der Garbage Collection verwendet werden. Wenn Build-Informationen entfernt wurden oder der Disassembler diese Metadaten nicht interpretiert, können Anweisungen so aussehen, als würden sie beliebige Datenadressen laden, und der Zielbereich bleibt untypisiert. Durch die Wiederherstellung der Metadaten werden diese Adressen zu lesbaren Typreferenzen, und die Möglichkeiten des Pakets lassen sich leichter nachvollziehen.<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver) kann Symbole extrahieren und Laufzeittypen analysieren, um einen JSON-Bericht zu erstellen. Die aktuelle CLI verwendet den Unterbefehl `resolve`:<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

Mit der Option `-y`/`--types` wird die Typanalyse aktiviert. Importieren Sie den Bericht mit dem IDA-Pro- oder Ghidra-Plugin von GoResolver, um die wiederhergestellten Typen zu definieren und ihre Referenzen in der Analysedatenbank anzuwenden. Im mit dieser Funktion eingeführten Berichtsformat bleiben die Felder für die RTTI-Adresse und die wiederhergestellten Typen null, wenn `-y` weggelassen wird.<sup>[[10]](#references)[[15]](#references)</sup>

GoResolver unterstützt PE-, ELF- und Mach-O-Dateien für x86, AMD64, ARM und ARM64. Derselbe Arbeitsablauf lässt sich daher auf Go-Binärdateien aus Windows, Linux und macOS anwenden.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>Kompiliertes Python

Auf dieser Seite erfahren Sie, wie Sie den Python-Code aus einer als ELF/EXE kompilierten Python-Binärdatei extrahieren:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## <span class="translation-source-anchor" id="gba---game-boy-advance"></span>GBA – Game Boy Advance

Wenn du die **Binärdatei** eines GBA-Spiels hast, kannst du verschiedene Tools verwenden, um es zu **emulieren** und zu **debuggen** :

- [**no$gba**](https://problemkaputt.de/gba.htm) (_Debug-Version herunterladen_) – Enthält einen Debugger mit Benutzeroberfläche
- [**mgba** ](https://mgba.io)– Enthält einen Debugger für die Befehlszeile
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) – Ghidra-Plugin
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) – Ghidra-Plugin

In [**no$gba**](https://problemkaputt.de/gba.htm) kannst du unter _**Options --> Emulation Setup --> Controls**_ sehen, wie du die **Tasten** des Game Boy Advance drückst

![no$gba-Steuerungskonfiguration mit den Tastenbelegungen des Game Boy Advance](<../../images/image (581).png>)

Beim Drücken hat jede **Taste einen Wert** , anhand dessen sie identifiziert wird:

```
A = 1
B = 2
SELECT = 4
START = 8
RIGHT = 16
LEFT = 32
UP = 64
DOWN = 128
R = 256
L = 256
```

Bei dieser Art von Programm ist also interessant, **wie das Programm die Benutzereingabe verarbeitet**. An der Adresse **0x4000130** findest du die häufig verwendete Funktion: **KEYINPUT**.

![Ghidra-Ansicht einer GBA-Binärdatei mit einem Verweis auf KEYINPUT an der Adresse 0x4000130](<../../images/image (447).png>)

Im vorherigen Bild siehst du, dass die Funktion von **FUN_080015a8** aufgerufen wird (Adressen: _0x080015fa_ und _0x080017ac_).

In dieser Funktion, nach einigen Initialisierungsoperationen (die nicht wichtig sind):

```c
void FUN_080015a8(void)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  ushort uVar4;
  int iVar5;
  ushort *puVar6;
  undefined *local_2c;

  DISPCNT = 0x1140;
  FUN_08000a74();
  FUN_08000ce4(1);
  DISPCNT = 0x404;
  FUN_08000dd0(&DAT_02009584,0x6000000,&DAT_030000dc);
  FUN_08000354(&DAT_030000dc,0x3c);
  uVar4 = DAT_030004d8;
```

Diesen Code findet man:

```c
  do {
    DAT_030004da = uVar4; //This is the last key pressed
    DAT_030004d8 = KEYINPUT | 0xfc00;
    puVar6 = &DAT_0200b03c;
    uVar4 = DAT_030004d8;
    do {
      uVar2 = DAT_030004dc;
      uVar1 = *puVar6;
      if ((uVar1 & DAT_030004da & ~uVar4) != 0) {
```

Die letzte if-Anweisung prüft, ob **`uVar4`** zu den **zuletzt gedrückten Tasten** gehört und nicht die aktuelle Taste ist – das entspricht dem Loslassen einer Taste (die aktuelle Taste wird in **`uVar1`** gespeichert).

```c
        if (uVar1 == 4) {
          DAT_030000d4 = 0;
          uVar3 = FUN_08001c24(DAT_030004dc);
          FUN_08001868(uVar2,0,uVar3);
          DAT_05000000 = 0x1483;
          FUN_08001844(&DAT_0200ba18);
          FUN_08001844(&DAT_0200ba20,&DAT_0200ba40);
          DAT_030000d8 = 0;
          uVar4 = DAT_030004d8;
        }
        else {
          if (uVar1 == 8) {
            if (DAT_030000d8 == 0xf3) {
              DISPCNT = 0x404;
              FUN_08000dd0(&DAT_02008aac,0x6000000,&DAT_030000dc);
              FUN_08000354(&DAT_030000dc,0x3c);
              uVar4 = DAT_030004d8;
            }
          }
          else {
            if (DAT_030000d4 < 8) {
              DAT_030000d4 = DAT_030000d4 + 1;
              FUN_08000864();
              if (uVar1 == 0x10) {
                DAT_030000d8 = DAT_030000d8 + 0x3a;
```

Im vorherigen Code siehst du, dass **uVar1** (der Speicherort des **Werts der gedrückten Taste** ) mit einigen Werten verglichen wird:

- Zuerst wird es mit dem **Wert 4** verglichen (der **SELECT** -Taste): Bei dieser Challenge löscht diese Taste den Bildschirm
- Dann wird der Wert mit **8** verglichen (der **START** -Taste); bei dieser Challenge wird in diesem Pfad geprüft, ob der eingegebene Code gültig ist.
  - In diesem Fall wird die Variable **`DAT_030000d8`** mit 0xf3 verglichen. Sind die Werte gleich, wird Code ausgeführt.
- In allen anderen Fällen wird ein Zähler (`DAT_030000d4`) geprüft und erhöht.\
 Solange der Zähler kleiner als 8 ist, werden die Werte der gedrückten Tasten in `DAT_030000d8` aufsummiert.

Bei dieser Challenge musstest du also, wenn du die Werte der Tasten kanntest, **eine Kombination mit weniger als 8 Tasten drücken, deren Summe 0xf3 ergibt.**

**Quelle für dieses Tutorial:** [archivierter Lösungsbericht zur Nostalgia-Challenge](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/).<sup>[[6]](#references)</sup>

## Game Boy


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>Kurse

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD) (Binäre Deobfuskation)

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [MBA-Verschleierung mit CoBRA vereinfachen](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [CoBRA-Repository von Trail of Bits](https://github.com/trailofbits/CoBRA)
- [3] [Rust-Strings dekodieren – Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/reverse-engineering – rust-strings](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering – RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [Nostalgie – GBA-Reversing-Tutorial (archiviert)](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [KI-gestütztes Reverse Engineering vereiteln – oder es zumindest versuchen](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] [Ein Ansatz zum Vergleich von Kontrollflussgraphen auf Basis des Abgleichs von Basisblöcken](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [Mandiant GoReSym](https://github.com/mandiant/GoReSym)
- [10] [Volexitys GoResolver-Repository](https://github.com/volexity/GoResolver)
- [11] [Volexity GoGrapher](https://github.com/volexity/GoGrapher)
- [12] [Garble-Verschleierungsmechanismus](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver: Golang-Binärdateien mithilfe der Ähnlichkeit von Kontrollflussgraphen automatisch deobfuskieren](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Volexitys GoStringExtractor-Repository](https://github.com/volexity/GoStringExtractor)
- [15] [Go Get 'Em: Aktualisierungen der Golang-Tools von Volexity](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA: Alles reverse engineeren](https://github.com/morluto/rea)
- [17] [REA-Analyse von Managed Code](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [REA-CLI- und Evidence-Leitfaden](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis: Workflow zum Aufheben der Kontrollfluss-Entflechtung in Binary Ninja](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire: PaperCut-MF-Zero-Day-Einbruch, Java-Loader, Web-Shell und AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [README der IDA-Ghidra-Bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [Implementierung des IDA-Bridge-Servers](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Implementierung des Ghidra-Bridge-Servers](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle – InetSocketAddress(int) bindet an die Platzhalteradresse](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore: Toolkit für Godot-Reverse-Engineering](https://github.com/figurophobia/gore)
- [26] [Implementierung der Schlüsselwiederherstellung in gore](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [Format verschlüsselter Blobs in gore](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [Implementierung der gore-Befehle und -Wiederherstellung](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
