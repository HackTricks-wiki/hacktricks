# Mythic

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-mythic"></span>Was ist Mythic?

Mythic ist ein modulares, kollaboratives Open-Source-Command-and-Control-Framework (C2), das für Red Teaming entwickelt wurde. Es ermöglicht Operatoren, Agents (Payloads) auf verschiedenen Betriebssystemen, darunter Windows, Linux und macOS, zu verwalten und bereitzustellen. Mythic bietet eine Browser-Benutzeroberfläche für die Aufgabenverteilung an mehrere Operatoren, die Dateiverwaltung, das SOCKS-/rpfwd-Management und die Payload-Generierung.

Anders als monolithische Frameworks enthält das Mythic-Repository selbst **keine** Payload-Typen oder C2-Profile. Agents, Wrapper und C2-Profile werden üblicherweise als externe Komponenten installiert und können unabhängig vom Mythic-Kern aktualisiert werden.

### Installation

Folgen Sie zur Installation von Mythic den Anweisungen im offiziellen **[Mythic-Repository](https://github.com/its-a-feature/Mythic)**. Ein üblicher Bootstrap-Befehl im Mythic-Verzeichnis lautet:

```bash
sudo make
sudo ./mythic-cli start
```

Wenn Mythic bereits läuft, können Sie normalerweise mit `./mythic-cli install github ...` einen neuen Agent oder ein neues Profil hinzufügen und anschließend entweder Mythic neu starten oder die neue Komponente direkt starten.

### <span class="translation-source-anchor" id="agents"></span>Agenten

Mythic unterstützt mehrere Agents. Dabei handelt es sich um die **Payloads, die Aufgaben auf den kompromittierten Systemen ausführen**. Jeder Agent kann an bestimmte Anforderungen angepasst werden und auf verschiedenen Betriebssystemen laufen.

Standardmäßig sind in Mythic keine Agents installiert. Die Open-Source-Agents der Community finden Sie unter [**https://github.com/MythicAgents**](https://github.com/MythicAgents), und die [**Funktionsmatrix der Community**](https://mythicmeta.github.io/overview/agent_matrix.html) ist hilfreich, um schnell zu prüfen, welche Betriebssysteme, Payload-Formate, Wrapper und C2-Profile unterstützt werden.<sup>[[1]](#references)</sup>

Um einen Agent aus dieser Organisation zu installieren, können Sie Folgendes ausführen:

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/<agent-name>
sudo ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
sudo -E ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

Die Variante `sudo -E` ist nützlich, wenn Sie die Installation in einer Umgebung ohne Root-Rechte durchführen. Mit dem vorherigen Befehl können Sie auch dann neue Agents hinzufügen, wenn Mythic bereits läuft.

### <span class="translation-source-anchor" id="c2-profiles"></span>C2-Profile

C2-Profile in Mythic legen fest, **wie Agents mit dem Mythic-Server kommunizieren**. Sie definieren das Kommunikationsprotokoll, die Verschlüsselungsmethoden und weitere Einstellungen. C2-Profile lassen sich über die Mythic-Weboberfläche erstellen und verwalten.

Standardmäßig wird Mythic ohne Profile installiert. Einige Profile lassen sich jedoch aus dem Repository [**https://github.com/MythicC2Profiles**](https://github.com/MythicC2Profiles) herunterladen, indem Sie Folgendes ausführen:

```bash
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/<c2-profile>
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
```

Aktuelle Profile, die für Operatoren relevant sind:

- [`http`](https://github.com/MythicC2Profiles/http): einfacher asynchroner GET-/POST-Datenverkehr.
- [`httpx`](https://github.com/MythicC2Profiles/httpx): flexiblerer HTTP-Datenverkehr mit mehreren Callback-Domains, Failover-/Round-Robin-Rotation, benutzerdefinierten Headern und Abfrageparametern sowie Nachrichtentransformationen (`base64`, `base64url`, `xor`, `netbios`, `prepend`, `append`), die auf Cookies, Header, Abfrageparameter oder den Nachrichtentext angewendet werden.
- [`dynamichttp`](https://github.com/MythicC2Profiles/dynamichttp): HTTP-Nachrichtenformung auf Basis von JSON/TOML, wenn das statische Profil `http` zu leicht erkennbar ist.

### <span class="translation-source-anchor" id="current-platform-notes"></span>Aktuelle Hinweise zu Plattformen

- Viele öffentliche Agents und Profile werden mittlerweile mit vorgefertigten Remote-Container-Images installiert.
  Wenn Sie eine Komponente forken oder lokal patchen und Mythic weiterhin das alte
  Verhalten verwendet, prüfen Sie die generierten `.env`-Einträge für `*_REMOTE_IMAGE`,
  `*_USE_BUILD_CONTEXT` und `*_USE_VOLUME`; meist sorgt das Aktivieren von
  `*_USE_BUILD_CONTEXT="true"` dafür, dass Mythic mit Ihrem lokalen Docker-Kontext neu baut,
  statt unbemerkt das Remote-Image wiederzuverwenden.
- Browser-Skripte sind für Operatoren eine der nützlichsten Funktionen zur Verbesserung der Bedienbarkeit von Mythic
  : Sie können rohe Befehlsausgaben in Tabellen, Screenshot
  -Viewer, Download-Links, Such-Links und Schaltflächen umwandeln, die direkt über die Benutzeroberfläche weitere
  Aufgaben auslösen. In aktuellen Mythic-Builds kann jeder Operator
  eigene Skripte verwenden, sie global oder pro Aufgabe aktivieren und erhält die besten Ergebnisse,
  wenn Agents strukturierte JSON-Daten statt Klartext zurückgeben. Das ist besonders
  bei wiederkehrenden Arbeitsabläufen mit `ls`, `ps`, Triage und Dateibrowsern nützlich.<sup>[[4]](#references)[[6]](#references)</sup>
- Neuere Mythic-Builds unterstützen außerdem interaktive Aufgaben und Push-C2-Muster,
  die bei PTY-/SOCKS-/rpfwd-intensiven
  Operationen den Bedarf an `sleep 0`-Abfragen verringern. Wenn ein Agent/Profil dies unterstützt, ist das normalerweise ressourcenschonender,
  als den Server mit ständigen Check-ins zu bombardieren, nur um einen interaktiven
  Kanal nutzbar zu halten.<sup>[[3]](#references)</sup>
- Aktuelle Mythic-Builder aus der 3.4-Ära sind kontextsensitiver, als ältere Anleitungen
  vermuten lassen: Build-Parameter können jetzt gruppiert oder abhängig vom ausgewählten Betriebssystem
  oder anderen Build-Optionen ausgeblendet werden. Payload-Typen können angeben, ob sie
  mehrere C2-Profile oder mehrere Instanzen desselben C2 in einem Build unterstützen, und
  C2-Parameterabweichungen ermöglichen es einem Agent, Felder auszublenden, die er nicht tatsächlich
  implementiert. Das ist wichtig, wenn Sie zwischen `http`, `httpx`, `smb`,
  `tcp` und `websocket` wechseln, denn die sicheren/gültigen Build-Optionen sind kein
  starres statisches Formular mehr.<sup>[[5]](#references)</sup>
- Wenn Sie ein benutzerdefiniertes Agent-/Profil-Paar erstellen und Mythics
  JSON-Nachrichtenformat oder die standardmäßige Verschlüsselung über die Leitung nicht verwenden möchten, nutzen Sie einen
  `translation_container`: Mythic entfernt die UUID und übergibt den verschlüsselten Blob sowie
  das Schlüsselmaterial über gRPC an den Translator und erwartet agent-native Bytes
  zurück. So lassen sich Binärprotokolle, benutzerdefinierte Framing-Verfahren oder
  agentenseitige Verschlüsselung unterstützen, ohne den gesamten Server umzuschreiben.
- Denken Sie daran, dass verknüpfte/P2P-Callbacks nicht nur Aufgaben weiterleiten. Mythics
  `get_tasking`-Ablauf kann auch Antworten sowie `delegates`, `socks`,
  `rpfwd` und `interactive`-Daten übertragen. In der Praxis kann ein einzelner Egress-Callback innere Callbacks und Pivot-Kanäle
  in derselben Abfrageschleife bedienen. Wenn die untergeordneten
  Agents selbst regelmäßig Check-ins durchführen, verhindert `get_delegate_tasks=false`, dass der
  übergeordnete Callback versehentlich die in der Warteschlange des inneren Callbacks liegenden Jobs abruft.

### Wrapper-Payloads

Mit Wrapper-Payloads können Sie dieselbe Agent-Logik beibehalten und zugleich die Darstellung ändern, in der die Payload auf der Festplatte geliefert oder gespeichert wird.

- `service_wrapper`: Wandelt eine andere Payload in eine ausführbare Windows-Dienstdatei um. Das ist nützlich, wenn der Ausführungspfad eine gültige Dienstdatei erfordert.
- `scarecrow_wrapper`: Verpackt kompatiblen Shellcode mit dem ScareCrow-Loader und erzeugt loadergestützte Ausgaben wie EXE/DLL/CPL.

## [Apollo-Agent](https://github.com/MythicAgents/Apollo)

Apollo ist ein in C# geschriebener Windows-Agent, der das .NET Framework 4.0 verwendet und für den Einsatz in Schulungsangeboten von SpecterOps entwickelt wurde.<sup>[[2]](#references)</sup>

Installieren Sie ihn mit:

```bash
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes"></span>Hinweise zu aktuellen Builds und Profilen

- Apollo kann derzeit `WinExe`-, `Shellcode`-, `Service`- und `Source`-Payloads erzeugen.
- Zu den häufig verwendeten Apollo-Profilen gehören `http`, `httpx`, `smb`, `tcp` und `websocket`.
- `httpx` ist in der Regel die flexiblere Option, wenn du Domain-Rotation, Proxy-Unterstützung, eine benutzerdefinierte Nachrichtenplatzierung und Nachrichtentransformationen benötigst, anstelle des älteren statischen `http`-Profils.
- Apollo ist einer der funktionsreichsten Community-Agents und bietet derzeit Mythic-seitige Integrationen wie Browser-Skripte, Datei-/Prozessbrowser-Ansichten, Screenshots, Keylogging, SOCKS, rpfwd, Push C2 und P2P-Routing.
- Apollo unterstützt Wrapper-Payloads wie `service_wrapper` und `scarecrow_wrapper`.
- Apollo unterstützt das dynamische Laden von Befehlen. Dadurch kannst du die anfängliche Payload schlank halten und später zusätzliche Befehle oder Forge-Module laden, anstatt bei der ersten Kompilierung alle Funktionen nach der Ausnutzung einzubauen.
- Bei der Generierung von Shellcode-Ausgaben bietet Apollos aktueller Builder außerdem Donut-Formatoptionen (`Binary`, `Base64`, `C`, `Ruby`, `Python`, `Powershell`, `C#`, `Hex`) und Donut-Bypass-Verhalten (`None`, `Abort on fail`, `Continue on fail`). Das ist nützlich, wenn das Ziel darin besteht, den Shellcode anschließend mit `service_wrapper`, `scarecrow_wrapper` oder einem benutzerdefinierten Loader neu zu verpacken.
- `register_file` und `register_assembly` sind die Staging-Primitiven für `execute_assembly`, `execute_pe`, `inline_assembly`, `execute_coff`, `powershell_import` und `powerpick`. In aktuellen Apollo-Builds werden diese bereitgestellten Artefakte clientseitig als durch DPAPI geschützte AES256-Blobs zwischengespeichert.
- Die Ergebnisse von `ls` und `ps` lassen sich besonders gut in Mythics Browser-Skripte sowie den Datei-/Prozessbrowser integrieren, wodurch die Triage durch Operatoren bei kollaborativen Einsätzen deutlich schneller wird.
- Apollos Fork-and-Run-Aufträge übernehmen ihre Einstellungen für den Opferprozess von
  `spawnto_x86` / `spawnto_x64`, die Auswahl des Elternprozesses von `ppid` und
  verwenden anschließend das aktuell ausgewählte Injektionsprimitiv. In der Praxis bedeutet das,
  dass deine OPSEC-Einstellungen für einen Befehl häufig zugleich `execute_assembly`,
  `powerpick`, `mimikatz`, `pth`, `dcsync`, `execute_pe` und `spawn`
  beeinflussen.
- Zu den derzeit dokumentierten Apollo-Injektions-Backends gehören `CreateRemoteThread`,
  `QueueUserAPC` (Early-Bird-Stil) und `NtCreateThreadEx` über Systemaufrufe. Verwende
  `get_injection_techniques` vor auffälligen Aktionen nach der Ausnutzung und
  `set_injection_technique`, wenn du von einem Primitiv wechseln musst, das
  nicht zum Ziel oder zum auszuführenden Befehl passt.
- `blockdlls` wirkt sich nur auf Opferprozesse aus, die für Aufträge nach der Ausnutzung erstellt werden.
  Zusammen mit einem weniger verdächtigen Ziel für `spawnto_x64` als dem standardmäßigen
  nackten `rundll32.exe` ist dies eine der einfachsten Änderungen auf Apollo-Seite,
  die sich vor Aufträgen mit viel Assembly oder PowerShell vornehmen lassen.

### <span class="translation-source-anchor" id="detection-aware-net-agent-build-pipeline"></span>Erkennungsbewusste Build-Pipeline für .NET-Agents

Ein Erkennungsbewusster Apollo-Fork sollte als **Problem des gesamten Build-Systems** betrachtet werden, nicht als abschließender Schritt mit `obfuscate.exe`. Diese Fallstudie ergänzt die allgemeine [Methodik zur Umgehung von Virenschutz](av-bypass.md) und die [Tools zur .NET-Inspektion](../reversing/reversing-tools-basic-methods/README.md): Änderungen an Wire-Identifiers, IL-Metadaten, der Paketierung von Abhängigkeiten, Reflektion und dynamisch kompilierten Aufgaben bilden eine gemeinsame Kompatibilitätsgrenze.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="yara-aware-protocol-mutation"></span>YARA-bewusste Protokollmutation

Prüfe öffentliche Datei-/Speicherregeln, bevor du den Code änderst. So trifft beispielsweise Elastic-Regel `Multi_Trojan_Mythic_4beb7e17` zu, wenn beliebige **7 von 11** Mythic-JSON-/Aktionszeichenfolgen vorhanden sind, darunter `task_id`, `post_response`, `c2_profile`, `get_tasking` und `get_delegate_tasks`. Das Umbenennen ausreichend vieler Felder kann diese Schwelle unterschreiten, doch es handelt sich dabei um Protokollwerte und nicht um kosmetische Symbole: Agent und entsprechende Server-/Profilimplementierung müssen gemeinsam geändert werden.<sup>[[7]](#references)[[8]](#references)</sup>

Damit wird nur eine statische Merkmalsgruppe entfernt. Check-in-Taktung, Nachrichtenform, Aufgaben-/Antwortfluss und die Rekonstruktion von Zeichenfolgen zur Laufzeit können weiterhin Verhaltens- oder Speicherindikatoren sein; daher solltest du sowohl das erstellte Artefakt als auch einen tatsächlich ausgelösten Callback prüfen, statt einen sauberen Zeichenfolgenscan als Erfolg zu werten.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="merge-before-applying-global-transforms"></span>Vor globalen Transformationen zusammenführen

Das Einbetten von Ressourcen mit Tools wie Costura belässt die Begleitassemblys als komprimierte Ressourcen. Ein Obfuscator, der nur das äußere Modul verarbeitet, übersieht daher deren Typnamen und Metadaten; werden die einzelnen DLLs unabhängig voneinander obfuskiert, können stattdessen inkompatible Namen für assemblyübergreifende Verträge entstehen. Führen Sie die Build-Ausgaben zuerst auf IL-Ebene zusammen (zum Beispiel mit [ILRepack](https://github.com/gluck/il-repack)) und wenden Sie anschließend eine einzige Umbenennungszuordnung auf das resultierende Modul an.<sup>[[8]](#references)</sup>

```text
agent.exe + dependency DLLs
          -> ILRepack -> merged.exe
          -> dnlib IL/metadata transforms
          -> AsmResolver PE/resource patching
          -> final payload
```

Ein benutzerdefinierter Verarbeitungsschritt kann [dnlib](https://github.com/0xd4d/dnlib) für Transformationen von verwaltetem IL und Metadaten sowie [AsmResolver](https://github.com/Washi1337/AsmResolver) für das Patchen von PE-Dateien und Ressourcen nach dem Schreiben verwenden. In der Fallstudie wurden geeignete `ldstr`-Anweisungen in Aufrufe mit Integer-Token und Entschlüsselungsroutine umgewandelt, die durch einen neuen 16-Byte-Rolling-XOR-Schlüssel gestützt wurden. Symbole und Namespaces wurden dabei auf plausible, an Unternehmen angelehnte Namen statt auf kurze sequenzielle Bezeichner abgebildet. Weitere Verarbeitungsschritte entfernten ausgewählte Compiler-/Debugger-Attribute, bereinigten Verweise auf Zusammenführung und Einbettung, benannten Ressourcen um und passten Versionsinformationen an. Erzeugen Sie für jeden unabhängigen Build neue Namen, neuen Dead Code und neues Verschlüsselungsmaterial: Geänderte Chiffretexte beseitigen stabile Bytes, aber eine stabile Entschlüsselungsroutine oder ein erkennbares Transformationsmuster ist selbst eine Signatur.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="keep-dynamic-tasks-synchronized-with-the-payload"></span>Dynamische Tasks mit der Payload synchronisieren

Apollo kann Task-Quellcode serverseitig kompilieren, die DLL-Bytes senden und sie mit `Assembly.Load()` laden. Sobald die öffentlichen Typen des Basis-Agenten umbenannt sind, lassen sich später gegen die ursprüngliche API kompilierte Tasks nicht mehr auflösen. Betrachten Sie die exportierte Umbenennungszuordnung als ein payloadspezifisches ABI-Artefakt:<sup>[[8]](#references)</sup>

1. Binden Sie die Zuordnung und den Typkontext an die genaue Payload-/Build-Kennung.
2. Rufen Sie für jeden Task-Build diese Zuordnung ab und schreiben Sie einen temporären Quellcodebaum um.
3. Schreiben Sie nur aufgelöste Verweise auf Namespaces, Typen, verschachtelte/generische Typen, Felder und Eigenschaften um und kompilieren Sie anschließend gegen die obfuskierte zusammengeführte Assembly.
4. Weisen Sie fehlende oder nicht übereinstimmende Zuordnungen vor der Task-Übermittlung zurück und führen Sie nach der Kompilierung einen Initialisierungstest aus.

Eine blinde globale Ersetzung ist unsicher, da ein Bezeichner auch in einer Zeichenfolge, einer lokalen Deklaration, einem Memberzugriff, einem Framework-Typ oder einem unabhängigen Namespace vorkommen kann. Wenn ein Text-/Regex-Umschreiber beibehalten wird, müssen diese Kontexte ausdrücklich geschützt und Regressionstests durchgeführt werden, sobald sich das Schema der Zuordnung oder ein Umbenennungsschritt ändert.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="make-reflection-contracts-namespace-independent"></span>Reflexionsverträge unabhängig von Namespaces gestalten

Ermittlungscode, der `t.FullName.StartsWith("Tasks.")` prüft, macht den Namespace zu einer Voraussetzung und scheitert nach einer Neuzuordnung der Namespaces. Ermitteln Sie Typen stattdessen anhand einer stabilen Typbeziehung. Behalten Sie die Klassennamen der Befehle bei, falls für die Dispatch-Logik weiterhin `t.Name` verwendet wird:<sup>[[8]](#references)</sup>

```csharp
foreach (Type t in _tasksAsm.GetExportedTypes())
{
    if (t.IsSubclassOf(typeof(Tasking)) && !t.IsAbstract)
        _loadedTaskTypes[t.Name] = t;
}
```

Führen Sie eine ausdrückliche Zulassungsliste der reflexionssichtbaren Namen, Serializer-Felder, Einstiegspunkte und assemblyübergreifenden APIs, die nicht umbenannt werden dürfen. Dekompilieren Sie das Ergebnis abschließend mit ILSpy/dnSpy, scannen Sie sowohl Datei- als auch Speicherdarstellungen und testen Sie jeden Befehls-/Loader-Pfad in einem EDR-Labor; Ein Build, der erfolgreich startet, kann dennoch Tasks enthalten, die durch die Umbenennung beschädigt wurden, oder Verhaltensweisen, die erst bei der Ausführung erkannt werden.<sup>[[8]](#references)</sup>

Dieser Agent verfügt über viele Befehle und ähnelt dadurch stark dem Beacon von Cobalt Strike, bietet aber einige zusätzliche Funktionen. Dazu gehören:

### <span class="translation-source-anchor" id="common-actions"></span>Häufige Aktionen

- `cat`: Gibt den Inhalt einer Datei aus
- `cd`: Ändert das aktuelle Arbeitsverzeichnis
- `cp`: Eine Datei von einem Speicherort zu einem anderen kopieren
- `ls`: Listet Dateien und Verzeichnisse im aktuellen Verzeichnis oder im angegebenen Pfad auf
- `ifconfig`: Zeigt Netzwerkadapter und Schnittstellen an
- `netstat`: Zeigt Informationen zu TCP- und UDP-Verbindungen an
- `pwd`: Gibt das aktuelle Arbeitsverzeichnis aus
- `ps`: Listet die laufenden Prozesse auf dem Zielsystem auf (mit zusätzlichen Informationen)
- `jobs`: Listet alle laufenden Aufträge auf, die mit lang laufenden Aufgaben verbunden sind
- `download`: Eine Datei vom Zielsystem auf den lokalen Rechner herunterladen
- `upload`: Lädt eine Datei vom lokalen Rechner auf das Zielsystem hoch
- `reg_query`: Fragt Registrierungsschlüssel und -werte auf dem Zielsystem ab
- `reg_write_value`: Schreibt einen neuen Wert in einen angegebenen Registrierungsschlüssel
- `sleep`: Ändert das Schlafintervall des Agents, das bestimmt, wie oft er sich beim Mythic-Server meldet
- Und viele weitere: Verwenden Sie `help`, um die vollständige Liste der verfügbaren Befehle anzuzeigen.

### <span class="translation-source-anchor" id="privilege-escalation"></span>Rechteausweitung

- `getprivs`: Aktiviert so viele Berechtigungen wie möglich für das Token des aktuellen Threads
- `getsystem`: Öffnet ein Handle für winlogon und dupliziert das Token, wodurch die Berechtigungen effektiv auf die SYSTEM-Ebene erweitert werden
- `make_token`: Erstellt eine neue Anmeldesitzung und weist sie dem Agent zu, sodass er einen anderen Benutzer imitieren kann
- `steal_token`: Stiehlt ein primäres Token aus einem anderen Prozess, sodass der Agent den Benutzer dieses Prozesses imitieren kann
- `pth`: Pass-the-Hash-Angriff, mit dem sich der Agent mithilfe des NTLM-Hashes eines Benutzers authentifizieren kann, ohne das Klartextpasswort zu benötigen
- `mimikatz`: Führt Mimikatz-Befehle aus, um Anmeldedaten, Hashes und andere vertrauliche Informationen aus dem Arbeitsspeicher oder der SAM-Datenbank auszulesen
- `rev2self`: Setzt das Token des Agents auf sein primäres Token zurück und setzt so die Berechtigungen effektiv auf das ursprüngliche Niveau zurück
- `ppid`: Ändert den übergeordneten Prozess für Post-Exploitation-Aufträge, indem eine neue übergeordnete Prozess-ID angegeben wird, und ermöglicht so eine bessere Kontrolle über den Ausführungskontext des Auftrags
- `printspoofer`: Führt PrintSpoofer-Befehle aus, um Sicherheitsmaßnahmen des Druckwarteschlangendienstes zu umgehen und so eine Rechteausweitung oder Codeausführung zu ermöglichen
- `dcsync`: Kerberos-Schlüssel eines Benutzers mit dem lokalen Rechner synchronisieren, um Offline-Passwort-Cracking oder weitere Angriffe zu ermöglichen
- `ticket_cache_add`: Ein Kerberos-Ticket zur aktuellen oder einer angegebenen Anmeldesitzung hinzufügen, um die Wiederverwendung des Tickets oder eine Identitätsübernahme zu ermöglichen

### <span class="translation-source-anchor" id="process-execution"></span>Prozessausführung

- `assembly_inject`: Ermöglicht das Einschleusen eines .NET-Assemblyloaders in einen Remote-Prozess
- `blockdlls`: Verhindert, dass nicht von Microsoft signierte DLLs in Post-Exploitation-Aufgaben geladen werden
- `execute_assembly`: Führt ein .NET-Assembly im Kontext des Agents aus
- `execute_coff`: Führt eine COFF-Datei im Arbeitsspeicher aus und ermöglicht so die Ausführung kompilierten Codes im Arbeitsspeicher
- `execute_pe`: Führt eine nicht verwaltete ausführbare Datei (PE) aus
- `keylog_inject`: Schleust einen Keylogger in einen anderen Prozess ein und überträgt die Tastenanschläge in die Keylog-Ansicht von Mythic
- `screenshot` / `screenshot_inject`: Erfasst den aktuellen Desktop direkt oder
  durch Einschleusen eines Screenshot-Assemblies in einen Zielprozess bzw. eine Zielsitzung
- `get_injection_techniques`: Zeigt die verfügbaren Injektionstechniken und die derzeit ausgewählte Technik an
- `inline_assembly`: Führt ein .NET-Assembly in einer kurzlebigen AppDomain aus und ermöglicht so die temporäre Ausführung von Code, ohne den Hauptprozess des Agents zu beeinträchtigen
- `register_assembly`: Registriert ein .NET-Assembly zur späteren Ausführung
- `register_file`: Registriert eine Datei im Agent-Cache zur späteren Verwendung mit `execute_*` oder für PowerShell-Aufgaben
- `run`: Führt eine Binärdatei auf dem Zielsystem aus und verwendet dabei den PATH des Systems, um die ausführbare Datei zu finden
- `set_injection_technique`: Ändert die Injektionsprimitive, die von Post-Exploitation-Aufgaben verwendet wird
- `shinject`: Schleust Shellcode in einen Remote-Prozess ein und ermöglicht so die Ausführung beliebigen Codes im Arbeitsspeicher
- `inject`: Schleust den Agent-Shellcode in einen Remote-Prozess ein und ermöglicht so die Ausführung des Agent-Codes im Arbeitsspeicher
- `spawn`: Startet eine neue Agent-Sitzung in der angegebenen ausführbaren Datei und ermöglicht so die Ausführung von Shellcode in einem neuen Prozess
- `spawnto_x64` und `spawnto_x86`: Ändert die Standardbinärdatei, die bei Post-Exploitation-Aufgaben verwendet wird, in einen angegebenen Pfad, statt `rundll32.exe` ohne Parameter zu verwenden, was sehr auffällig ist.

### Mythic Forge

Damit können **COFF-/BOF-Dateien geladen** werden – aus der Mythic Forge, einem Repository vorkompilierter Payloads und Tools, die auf dem Zielsystem ausgeführt werden können. Mit all den ladbaren Befehlen lassen sich gängige Aktionen ausführen, indem sie im aktuellen Agent-Prozess als BOFs ausgeführt werden (in der Regel mit besserer OPSEC als beim Starten eines separaten Prozesses).

Beginne mit der Installation:

```bash
./mythic-cli install github https://github.com/MythicAgents/forge.git
```

Verwenden Sie anschließend `forge_collections`, um die COFF-/BOF-Module aus der Mythic Forge anzuzeigen, damit Sie sie auswählen und zur Ausführung in den Speicher des Agents laden können. Standardmäßig werden Apollo die folgenden zwei Sammlungen hinzugefügt:

- `forge_collections {"collectionName":"SharpCollection"}`
- `forge_collections {"collectionName":"SliverArmory"}`

Nach dem Laden eines Moduls erscheint es in der Liste als weiterer Befehl, etwa `forge_bof_sa-whoami` oder `forge_bof_sa-netuser`.

Beachten Sie bei BOFs, dass Forge **nicht** einfach eine einzelne flache Argumentzeichenfolge
 an Apollo übergibt. Stattdessen ordnet es die BOF-Parameter dem typisierten Array-Format von Mythic zu und leitet sie anschließend an den `execute_coff`-Ablauf von Apollo weiter. Wenn sich ein über Forge geladenes BOF ungewöhnlich verhält, prüfen Sie die erwarteten BOF-Argumenttypen bzw. den Einstiegspunkt und nicht nur die eingegebene Befehlszeile. Beachten Sie außerdem, dass der neuere BOF-Loader von Apollo die Argumentverarbeitung im Vergleich zu deutlich älteren Builds aus der 2.3.1-Ära geändert hat. Veraltete BOFs oder alte Sammlungen können daher allein daran scheitern, dass sich die Erwartungen an die Marshalling-Verarbeitung geändert haben.

### <span class="translation-source-anchor" id="powershell--scripting-execution"></span>PowerShell- und Skriptausführung

- `powershell_import`: Importiert ein neues PowerShell-Skript (.ps1) in den Agent-Cache, damit es später ausgeführt werden kann
- `powershell`: Führt einen PowerShell-Befehl im Kontext des Agents aus und ermöglicht so fortgeschrittene Skripterstellung und Automatisierung
- `powerpick`: Injiziert eine PowerShell-Loader-Assembly in einen Opferprozess und führt einen PowerShell-Befehl aus (ohne PowerShell-Protokollierung).
- `psinject`: Führt PowerShell in einem angegebenen Prozess aus und ermöglicht so die gezielte Ausführung von Skripten im Kontext eines anderen Prozesses
- `shell`: Führt einen Shell-Befehl im Kontext des Agents aus, ähnlich wie bei der Ausführung eines Befehls in cmd.exe

### <span class="translation-source-anchor" id="lateral-movement"></span>Laterale Bewegung

- `jump_psexec`: Verwendet die PsExec-Technik, um sich lateral auf einen neuen Host zu bewegen, indem zunächst die ausführbare Datei des Apollo-Agents (apollo.exe) kopiert und anschließend ausgeführt wird.
- `jump_wmi`: Verwendet die WMI-Technik, um sich lateral auf einen neuen Host zu bewegen, indem zunächst die ausführbare Datei des Apollo-Agents (apollo.exe) kopiert und anschließend ausgeführt wird.
- `link` und `unlink`: Erstellen und trennen P2P-Verbindungen (z. B. über SMB/TCP) zwischen Callbacks.
- `wmiexecute`: Führt mit WMI einen Befehl auf dem lokalen oder einem angegebenen Remotesystem aus, optional mit Anmeldedaten zur Identitätsübernahme.
- `net_dclist`: Ruft eine Liste der Domänencontroller für die angegebene Domäne ab. Dies ist hilfreich, um potenzielle Ziele für laterale Bewegungen zu ermitteln.
- `net_localgroup`: Listet die lokalen Gruppen auf dem angegebenen Computer auf. Wird kein Computer angegeben, wird localhost verwendet.
- `net_localgroup_member`: Ruft die Mitgliedschaften einer angegebenen lokalen Gruppe auf dem lokalen oder einem Remotecomputer ab und ermöglicht so die Aufzählung der Benutzer in bestimmten Gruppen.
- `net_shares`: Listet die Remote-Freigaben und deren Zugänglichkeit auf dem angegebenen Computer auf. Dies ist hilfreich, um potenzielle Ziele für laterale Bewegungen zu ermitteln.
- `socks`: Aktiviert einen SOCKS-5-konformen Proxy im Zielnetzwerk und ermöglicht so das Tunneln von Datenverkehr über den kompromittierten Host. Kompatibel mit Tools wie proxychains.
- `rpfwd`: Lauscht auf einem angegebenen Port des Zielhosts und leitet den Datenverkehr über Mythic an eine Remote-IP-Adresse und einen Remote-Port weiter. So wird der Fernzugriff auf Dienste im Zielnetzwerk ermöglicht.
- `listpipes`: Listet alle Named Pipes auf dem lokalen System auf. Dies kann für laterale Bewegungen oder die Rechteausweitung durch Interaktion mit IPC-Mechanismen nützlich sein.

Informationen zu den Low-Level-WMI-Ausführungsprimitiven, die von `jump_wmi` oder `wmiexecute` verwendet werden, finden Sie unter [WmiExec](lateral-movement/wmiexec.md). Allgemeinere Pivoting-Muster finden Sie unter [Tunneling und Portweiterleitung](../generic-hacking/tunneling-and-port-forwarding.md).

### <span class="translation-source-anchor" id="miscellaneous-commands"></span>Verschiedene Befehle
- `help`: Zeigt detaillierte Informationen zu bestimmten Befehlen oder allgemeine Informationen zu allen verfügbaren Befehlen im Agent an.
- `clear`: Markiert Aufgaben als „gelöscht“, sodass sie nicht von Agents übernommen werden können. Sie können `all` angeben, um alle Aufgaben zu löschen, oder `task Num`, um eine bestimmte Aufgabe zu löschen.  


## [Poseidon-Agent](https://github.com/MythicAgents/poseidon)

Poseidon ist ein in Go geschriebener Agent, der zu ausführbaren Dateien für **Linux und macOS** kompiliert wird.

```bash
./mythic-cli install github https://github.com/MythicAgents/poseidon.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes-1"></span>Hinweise zu aktuellen Builds und Profilen

- Aktuelle Poseidon-Builds zielen auf Linux und macOS sowohl auf `x86_64` als auch auf `arm64` ab.
- Zu den unterstützten Ausgabeformaten gehören native ausführbare Dateien sowie Ausgaben im Stil von Shared Libraries wie `dylib` und `so`.
- Poseidon unterstützt `http`, `websocket`, `tcp` und `dynamichttp`. Die aktuellen Builder bieten außerdem Einstellungen für mehrere Egress-Verbindungen wie `egress_order` und Failover-Schwellenwerte.
- Poseidons aktuelle Fähigkeitsmetadaten führen außerdem Browserskripte, Browserintegration für Dateien und Prozesse, interaktive Aufgabensteuerung, Keylogging, Screenshots, Push C2, SOCKS, rpfwd und P2P auf. Damit eignet sich Poseidon als echter Pivot-Knoten unter Linux/macOS und nicht nur als einfache Remote-Shell.
- Build-Optionen wie `proxy_bypass` und `garble` sollten Sie berücksichtigen, wenn Sie entweder ein unauffälligeres Netzwerkverhalten oder zusätzliche Verschleierung von Go-Binärdateien benötigen.
- `pty` ist einer der nützlichsten neueren Komfortbefehle für den Betrieb unter Linux/macOS
  , da er ein interaktives PTY öffnet und einen Mythic-seitigen
  Port für umfassendere Terminalinteraktionen bereitstellen kann, ohne auf den älteren Befehl `sleep 0` zurückgreifen zu müssen.
  + SOCKS-Workaround.
- Poseidons aktuelle Dokumentation ist besonders für macOS-lastige
  Tradecraft interessant: `jxa` führt JavaScript for Automation im Arbeitsspeicher aus,
  `screencapture` erstellt einen Schnappschuss des angemeldeten Desktops, und `clipboard_monitor` überträgt laufend Änderungen an der Zwischenablage.Änderungen an der Zwischenablage, `execute_library` lädt eine lokale dylib und ruft eine
  Funktion daraus auf, und `libinject` zwingt einen Remote-Prozess, eine auf der Festplatte gespeicherte
  dylib zu laden.
- Bei lang laufenden Aufträgen sollten Sie beachten, dass Poseidon Aufgaben nach der Kompromittierung
  in Goroutines/Threads ausführt, die kooperativ statt hart abbrechbar sind. In der
  Dokumentation wird außerdem ausdrücklich darauf hingewiesen, dass es derzeit keine integrierte
  Verschleierung des Agents gibt. Daher ist Tradecraft auf Build- und Profilebene wichtiger als bei stark
  verschleierten kommerziellen Implantaten.

Spezifisches macOS-Tradecraft für Mythic-gestützte Operationen, den Missbrauch von JAMF oder MDM-als-C2-Konzepte finden Sie unter [Red Teaming unter macOS](../macos-hardening/macos-red-teaming/README.md).

Unter Linux oder macOS stehen einige interessante Befehle zur Verfügung:

### <span class="translation-source-anchor" id="common-actions-1"></span>Häufige Aktionen

- `cat`: Gibt den Inhalt einer Datei aus
- `cd`: Ändert das aktuelle Arbeitsverzeichnis
- `chmod`: Ändert die Berechtigungen einer Datei
- `config`: Aktuelle Konfiguration und Hostinformationen anzeigen
- `cp`: Eine Datei von einem Speicherort zu einem anderen kopieren
- `curl`: Eine einzelne Webanfrage mit optionalen Headern und Methode ausführen
- `upload`: Eine Datei auf das Zielsystem hochladen
- `download`: Eine Datei vom Zielsystem auf den lokalen Rechner herunterladen
- Und vieles mehr

### <span class="translation-source-anchor" id="search-sensitive-information"></span>Nach vertraulichen Informationen suchen

- `triagedirectory`: Interessante Dateien in einem Verzeichnis auf einem Host finden, etwa vertrauliche Dateien oder Zugangsdaten.
- `getenv`: Alle aktuellen Umgebungsvariablen abrufen.

### <span class="translation-source-anchor" id="macos-specific-tradecraft"></span>macOS-spezifische Tradecraft

- `jxa`: JavaScript for Automation direkt im Arbeitsspeicher über `OSAScript` ausführen. Das ist nützlich für native Post-Exploitation unter macOS, ohne separate Skriptdateien abzulegen.
- `clipboard_monitor`: Die Zwischenablage abfragen und Änderungen an Mythic melden,
  praktisch für Workflows zum Diebstahl von Zugangsdaten oder Tokens, die auf Kopieren und Einfügen beruhen.
- `screencapture`: Den Desktop des Benutzers unter macOS aufnehmen.
- `execute_library`: Eine dylib von der Festplatte laden und eine bestimmte exportierte Funktion aufrufen.
- `libinject`: Einen Shellcode-Stub einschleusen, der einen anderen macOS-Prozess dazu zwingt, eine dylib von der Festplatte zu laden.
- `persist_launchd`: Direkt über den Agenten eine Persistenz als LaunchAgent / LaunchDaemon einrichten.

### <span class="translation-source-anchor" id="move-laterally"></span>Lateral bewegen

- `ssh`: Mit den angegebenen Zugangsdaten per SSH eine Verbindung zum Host herstellen und ein PTY öffnen, ohne ssh zu starten.
- `sshauth`: Mit den angegebenen Zugangsdaten per SSH eine Verbindung zu den angegebenen Hosts herstellen. Damit können Sie auch einen bestimmten Befehl auf den Remote-Hosts per SSH ausführen oder Dateien per SCP übertragen.
- `link_tcp`: Über TCP eine Verbindung zu einem anderen Agenten herstellen und so eine direkte Kommunikation zwischen Agenten ermöglichen.
- `link_webshell`: Über das P2P-Profil der Webshell eine Verbindung zu einem Agenten herstellen und so den Fernzugriff auf dessen Weboberfläche ermöglichen.
- `rpfwd`: Eine Reverse-Portweiterleitung starten oder stoppen, um den Fernzugriff auf Dienste im Zielnetzwerk zu ermöglichen.
- `socks`: Einen SOCKS5-Proxy im Zielnetzwerk starten oder stoppen, um Datenverkehr über den kompromittierten Host zu tunneln. Kompatibel mit Tools wie proxychains.
- `portscan`: Hosts auf offene Ports scannen, um potenzielle Ziele für laterale Bewegungen oder weitere Angriffe zu identifizieren.

### <span class="translation-source-anchor" id="process-execution-1"></span>Prozessausführung

- `shell`: Einen einzelnen Shell-Befehl über /bin/sh ausführen und so Befehle direkt auf dem Zielsystem ausführen.
- `run`: Einen Befehl mit Argumenten von der Festplatte ausführen und so Binärdateien oder Skripte auf dem Zielsystem starten.
- `pty`: Eine interaktive PTY öffnen, um direkt mit der Shell auf dem Zielsystem zu interagieren.

## <span class="translation-source-anchor" id="sage-supervised-tasking-through-mythic"></span>Sage: überwachte Aufgabensteuerung über Mythic

[Sage](https://github.com/MythicAgents/sage) ist ein Mythic-Chat-Container, kein Implantat und kein Tool für den Erstzugriff. Es erfordert Mythic v4.0.15 oder höher sowie Zugangsdaten für einen Modellanbieter oder einen OpenAI-kompatiblen Endpunkt. Zielaktionen erfordern außerdem einen aktiven Payload-Callback. Installieren Sie Sage aus dem Mythic-Verzeichnis, erstellen Sie einen Chat-Kanal mit dem Modell `Sage` und konfigurieren Sie das Modell und die Zugangsdaten. Beginnen Sie im schreibgeschützten Modus `conversation`; wechseln Sie erst dann zu `supervised`, wenn Sie bereit sind, Aufgaben freizugeben.<sup>[[9]](#references)[[10]](#references)</sup>

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/sage
```

Verwenden Sie für einen autorisierten, zielorientierten AD-Vorgang folgenden Ablauf:<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

1. Vergewissern Sie sich, dass der vorgesehene Callback aktiv ist. Verbinden Sie BloodHound, wenn Sage [Angriffspfade](active-directory-methodology/bloodhound.md) abfragen soll; der überwachte Chat funktioniert auch ohne diese Verbindung. Die Funktion `collect-graph` erfasst Verzeichnisdaten über einen Callback und importiert sie in BloodHound; die automatisierte Erfassung erfordert jedoch ein unterstütztes Payload-Profil. Dokumentiert sind die Profile Apollo und Merlin; nur Apollo wurde live qualifiziert.
2. Stellen Sie den Kanal auf `supervised` ein und verwenden Sie `/goal <scoped objective>`, um ein Ziel über mehrere Anfragen hinweg beizubehalten. Prüfen Sie bei einer direkten Aufgabe den Callback, den Befehl und die Argumente auf der Mythic-Freigabekarte. Eine Funktionskarte kann mehrere zugrunde liegende Mythic-Aufgaben freigeben. Prüfen Sie daher vor der Annahme ihren Umfang. Mit „Ablehnen“ wird die Aktion übersprungen; über „Antworten“ geben Sie Hinweise für einen neuen Vorschlag.
3. Prüfen Sie nach jedem Schritt `/state`. Sage kennzeichnet eine Funktion nur dann als erreicht, wenn ein Verifikator sie mit Mythic-Aufgabenausgaben, Dateien, Zugangsdaten oder Callback-Datensätzen oder mit durch den Payload erfassten BloodHound-Daten verknüpfen kann. Eine ausstehende Zeile erfüllt nicht die Voraussetzung für eine spätere Funktion. Erreicht eine freigegebene Aufgabe ihre Wartefrist, ohne dass eine Ausgabe bestätigt wurde, prüfen Sie vor der Freigabe eines erneuten Versuchs die Mythic-Aufgaben-ID; das Ergebnis ist weiterhin unbekannt.

Sage ermittelt installierte Agents und deren Befehlsschemata direkt aus Mythic, sodass für direkte Aufgaben kein festgelegter Payload erforderlich ist. Sage prüft den vorgeschlagenen Befehl anhand der geladenen Befehle und des Parameterschemas des Callbacks. Automatisierte Funktionen hängen weiterhin von payloadspezifischen Adaptern ab; das Auffinden eines Befehls belegt nicht, dass jede Funktion mit diesem Agent funktioniert.<sup>[[9]](#references)[[10]](#references)</sup> Ein geändertes Schema oder eine geänderte Zuordnung registrierter Dateien verhindert die direkte Aufgabe, bis sie erneut freigegeben wurde. Das Kanal-Token benötigt außerdem den passenden Mythic-Scope (`task.write` beispielsweise für Tasking), andernfalls wird das geschützte Tool deaktiviert.<sup>[[9]](#references)[[11]](#references)</sup>

Sages Fähigkeitsschicht wählt Aktionen anhand des beobachteten Zustands von Mythic und BloodHound aus und protokolliert Auswirkungen erst nach der Überprüfung. Die Fähigkeiten `gpo-controlled-system-exec`, `adcs-esc-certificate-enroll` und `dcsync-account` erfordern weiterhin die entsprechenden Zugriffsrechte; sie ersetzen nicht die Voraussetzungen für den zugrunde liegenden [Missbrauch von GPOs](active-directory-methodology/acl-persistence-abuse/#sharpgpoabuse---abuse-gpo), [AD CS](active-directory-methodology/ad-certificates.md) oder [DCSync](active-directory-methodology/dcsync.md).<sup>[[9]](#references)[[11]](#references)</sup>

Lege für toolgestützte Aktionen eine genehmigte Binärdatei im Ablageverzeichnis `Payload_Type/sage/tools/` von Sage ab. `/tools staged` listet die verfügbaren Dateien auf. Im überwachten Modus kann Sage eine fehlende Datei mit `file.write` im Operationsdateispeicher von Mythic ablegen, ohne dass dafür eine separate Genehmigungskarte erforderlich ist; die Datei wird dadurch weder in einen Callback hochgeladen noch auf einem Ziel ausgeführt. Für eine spätere Callback-Aufgabe ist eine Genehmigung erforderlich.<sup>[[9]](#references)[[11]](#references)</sup>

Im Modus `auto` entfällt die Genehmigung für einzelne Aktionen; dieser Modus wurde bislang nur in einem GOAD-Labor erprobt. Ein Kanalziel im Modus `supervised` hebt Genehmigungspflichten **nicht** auf.<sup>[[9]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Funktionsmatrix für Mythic Community Agent](https://mythicmeta.github.io/overview/agent_matrix.html)
- [2] [Apollo-README](https://github.com/MythicAgents/Apollo/blob/master/README.md)
- [3] [Mythic v3.2: Highlights – interaktive Aufgabenverteilung, Push-C2 und dynamischer Dateibrowser](https://posts.specterops.io/mythic-v3-2-highlights-interactive-tasking-push-c2-and-dynamic-file-browser-7035065e2b3d)
- [4] [Browserskripte – Mythic-Dokumentation](https://docs.mythic-c2.net/operational-pieces/browser-scripts)
- [5] [Mythic 3.3->3.4: Aktualisierungen](https://docs.mythic-c2.net/updating/mythic-3.3-greater-than-3.4-updates)
- [6] [Red-Team-Operationen mit Mythics verborgenen Schätzen transformieren: Browserscripting](https://specterops.io/blog/2025/08/21/transforming-red-team-ops-with-mythics-hidden-gems-browser-scripting/)
- [7] [Elastic-Schutzartefakte: Multi_Trojan_Mythic-YARA-Regeln](https://github.com/elastic/protections-artifacts/blob/main/yara/rules/Multi_Trojan_Mythic.yar)
- [8] [Vom Fork zum Framework: Was uns die Modifikation von Apollo über Agent-Invasionen lehrte](https://bishopfox.com/blog/from-fork-to-framework-what-modifying-apollo-taught-us-about-agent-invasion)
- [9] [Sage-README](https://github.com/MythicAgents/sage)
- [10] [Sage: KI für den Betrieb bei angenommenem Sicherheitsvorfall, integriert in Mythic](https://specterops.io/blog/2026/11/10/sage-ai-for-assumed-breach-operations-built-into-mythic/)
- [11] [Referenz zu Sage-Tools und -Funktionen](https://github.com/MythicAgents/sage/blob/main/docs/reference/TOOLS_AND_CAPABILITIES.md)
