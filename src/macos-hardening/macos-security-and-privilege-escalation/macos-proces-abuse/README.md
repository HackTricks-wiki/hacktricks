# <span class="translation-source-anchor" id="macos-process-abuse"></span>Missbrauch von Prozessen unter macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>Grundlegende Informationen zu Prozessen

Ein Prozess ist eine Instanz einer ausgeführten ausführbaren Datei. Prozesse führen jedoch keinen Code aus; das tun Threads. Daher **sind Prozesse lediglich Container für ausgeführte Threads** und stellen Speicher, Deskriptoren, Ports, Berechtigungen usw. bereit.

Traditionell wurden Prozesse innerhalb anderer Prozesse gestartet (außer PID 1), indem **`fork`** aufgerufen wurde. Dadurch wurde eine exakte Kopie des aktuellen Prozesses erstellt, und anschließend rief der **Kindprozess** normalerweise **`execve`** auf, um die neue ausführbare Datei zu laden und auszuführen. Anschließend wurde **`vfork`** eingeführt, um diesen Vorgang ohne Speicherkopien zu beschleunigen.\
Dann wurde **`posix_spawn`** eingeführt, das **`vfork`** und **`execve`** in einem Aufruf kombiniert und Flags akzeptiert:

- `POSIX_SPAWN_RESETIDS`: Effektive IDs auf reale IDs zurücksetzen
- `POSIX_SPAWN_SETPGROUP`: Prozessgruppenzugehörigkeit festlegen
- `POSUX_SPAWN_SETSIGDEF`: Standardverhalten für Signale festlegen
- `POSIX_SPAWN_SETSIGMASK`: Signalmaske festlegen
- `POSIX_SPAWN_SETEXEC`: Im selben Prozess ausführen (wie `execve`, jedoch mit mehr Optionen)
- `POSIX_SPAWN_START_SUSPENDED`: Angehalten starten
- `_POSIX_SPAWN_DISABLE_ASLR`: Ohne ASLR starten
- `_POSIX_SPAWN_NANO_ALLOCATOR:` Den Nano-Allocator von libmalloc verwenden
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` `rwx` für Datensegmente zulassen
- `POSIX_SPAWN_CLOEXEC_DEFAULT`: Beim Aufruf von exec(2) standardmäßig alle Dateibeschreibungen schließen
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` Hohe Bits des ASLR-Slides randomisieren

Außerdem akzeptiert `posix_spawn` **`posix_spawnattr`** -Einstellungen, die Aspekte des gestarteten Prozesses steuern, sowie **`posix_spawn_file_actions`** -Einträge, die Dateideskriptoren ändern.

Wenn ein Prozess beendet wird, sendet er den **Rückgabecode an den Elternprozess** (wenn der Elternprozess beendet wurde, ist der neue Elternprozess PID 1) mit dem Signal `SIGCHLD`. Der Elternprozess muss diesen Wert mit `wait4()` oder `waitid()` abrufen. Bis dahin bleibt das Kind im Zombie-Zustand: Es wird weiterhin aufgelistet, verbraucht aber keine Ressourcen.

### <span class="translation-source-anchor" id="pids"></span>Prozess-IDs

PIDs (Prozesskennungen) identifizieren jeweils einen eindeutigen Prozess. In XNU sind **PIDs** **64 Bit** groß, steigen monoton an und **laufen niemals über** (um Missbrauch zu verhindern).

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>Prozessgruppen, Sitzungen und Coalitions

**Prozesse** können in **Gruppen** zusammengefasst werden, um ihre Verwaltung zu erleichtern. Beispielsweise gehören Befehle in einem Shellskript zur selben Prozessgruppe, sodass es möglich ist, sie mit **einem Signal gemeinsam anzusprechen** , zum Beispiel mit kill.\
Prozesse lassen sich auch **in Sitzungen gruppieren**. Wenn ein Prozess eine Sitzung startet (`setsid(2)`), werden die Kindprozesse dieser Sitzung zugeordnet, sofern sie nicht selbst eine Sitzung starten.

Koalitionen sind eine weitere Möglichkeit, Prozesse in Darwin zu gruppieren. Wenn ein Prozess einer Koalition beitritt, kann er auf Poolressourcen zugreifen, ein Ledger gemeinsam nutzen oder von Jetsam betroffen sein. Koalitionen haben verschiedene Rollen: Leader, XPC-Dienst und Extension.

### <span class="translation-source-anchor" id="credentials--personae"></span>Anmeldedaten und Personas

Jeder Prozess besitzt **Anmeldedaten** , die **seine Berechtigungen** im System festlegen. Jeder Prozess hat eine primäre `uid` und eine primäre `gid` (kann aber mehreren Gruppen angehören).\
Benutzer- und Gruppen-ID lassen sich auch ändern, wenn die Binärdatei das `setuid/setgid`-Bit gesetzt hat.\
Es gibt mehrere Funktionen, um **neue UIDs/GIDs festzulegen**.

Der Systemaufruf **`persona`** stellt einen **alternativen** Satz von **Anmeldedaten** bereit. Die Übernahme einer Persona setzt deren UID, GID und Gruppenmitgliedschaften **auf einmal**. Im [**Quellcode**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h) lässt sich folgende Struktur finden:

```c
struct kpersona_info { uint32_t persona_info_version;
    uid_t    persona_id; /* overlaps with UID */
    int      persona_type;
    gid_t    persona_gid;
    uint32_t persona_ngroups;
    gid_t    persona_groups[NGROUPS];
    uid_t    persona_gmuid;
    char     persona_name[MAXLOGNAME + 1];

    /* TODO: MAC policies?! */
}
```

## <span class="translation-source-anchor" id="threads-basic-information"></span>Grundlegende Informationen zu Threads

1. **POSIX-Threads (pthreads):** macOS unterstützt POSIX-Threads (`pthreads`), die Teil einer standardisierten Threading-API für C/C++ sind. Die Implementierung von pthreads in macOS befindet sich in `/usr/lib/system/libsystem_pthread.dylib` und stammt aus dem öffentlich verfügbaren Projekt `libpthread`. Diese Bibliothek stellt die erforderlichen Funktionen zum Erstellen und Verwalten von Threads bereit.
2. **Threads erstellen:** Mit der Funktion `pthread_create()` werden neue Threads erstellt. Intern ruft diese Funktion `bsdthread_create()` auf, einen Systemaufruf auf niedrigerer Ebene, der spezifisch für den XNU-Kernel ist (auf dem macOS basiert). Dieser Systemaufruf übernimmt verschiedene Flags, die von `pthread_attr` (Attributen) abgeleitet werden und das Verhalten des Threads festlegen, darunter Planungsrichtlinien und die Stackgröße.
   - **Standard-Stackgröße:** Die Standard-Stackgröße für neue Threads beträgt 512 KB. Das reicht für typische Vorgänge aus, lässt sich aber über Threadattribute anpassen, wenn mehr oder weniger Speicherplatz benötigt wird.
3. **Thread-Initialisierung:** Die Funktion `__pthread_init()` ist während der Thread-Einrichtung entscheidend. Sie verwendet das Argument `env[]`, um Umgebungsvariablen auszulesen, die Angaben zum Speicherort und zur Größe des Stacks enthalten können.

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>Thread-Beendigung in macOS

1. **Threads beenden:** Threads werden üblicherweise durch den Aufruf von `pthread_exit()` beendet. Diese Funktion ermöglicht es einem Thread, sich ordnungsgemäß zu beenden, erforderliche Aufräumarbeiten durchzuführen und einen Rückgabewert an alle Threads zu übermitteln, die auf ihn warten.
2. **Thread-Bereinigung:** Beim Aufruf von `pthread_exit()` wird die Funktion `pthread_terminate()` aufgerufen, die alle zugehörigen Thread-Strukturen entfernt. Sie gibt Mach-Thread-Ports frei (Mach ist das Kommunikationssubsystem im XNU-Kernel) und ruft `bsdthread_terminate` auf, einen Systemaufruf, der die mit dem Thread verbundenen Strukturen auf Kernel-Ebene entfernt.

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>Synchronisationsmechanismen

Um den Zugriff auf gemeinsam genutzte Ressourcen zu verwalten und Race Conditions zu vermeiden, stellt macOS verschiedene Synchronisationsprimitiven bereit. Diese sind in Multithreading-Umgebungen entscheidend, um die Datenintegrität und die Systemstabilität sicherzustellen:

1. **Mutexe:**
   - **Regulärer Mutex (Signatur: 0x4D555458):** Standard-Mutex mit einem Speicherbedarf von 60 Byte (56 Byte für den Mutex und 4 Byte für die Signatur).
   - **Schneller Mutex (Signatur: 0x4d55545A):** Ähnlich wie ein regulärer Mutex, aber für schnellere Operationen optimiert; ebenfalls 60 Byte groß.
2. **Bedingungsvariablen:**
   - Dienen dazu, auf das Eintreten bestimmter Bedingungen zu warten. Sie sind 44 Byte groß (40 Byte plus eine 4-Byte-Signatur).
   - **Attribute von Bedingungsvariablen (Signatur: 0x434e4441):** Konfigurationsattribute für Bedingungsvariablen, 12 Byte groß.
3. **Once-Variable (Signatur: 0x4f4e4345):**
   - Stellt sicher, dass ein Initialisierungscode nur einmal ausgeführt wird. Sie ist 12 Byte groß.
4. **Leseschreibsperren:**
   - Ermöglichen gleichzeitig mehreren Lesern oder jeweils einem einzelnen Schreiber den Zugriff und erleichtern so den effizienten Zugriff auf gemeinsam genutzte Daten.
   - **Leseschreibsperre (Signatur: 0x52574c4b):** 196 Byte groß.
   - **Attribute von Leseschreibsperren (Signatur: 0x52574c41):** Attribute für Leseschreibsperren, 20 Byte groß.

> [!TIP]
> Die letzten 4 Byte dieser Objekte dienen dazu, Überläufe zu erkennen.

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>Thread-lokale Variablen (TLV)

**Thread-lokale Variablen (TLV)** werden im Kontext von Mach-O-Dateien (dem Format für ausführbare Dateien unter macOS) verwendet, um Variablen zu deklarieren, die in einer Multithread-Anwendung für **jeden Thread** spezifisch sind. Dadurch verfügt jeder Thread über eine eigene Instanz einer Variablen. So lassen sich Konflikte vermeiden und die Datenintegrität wahren, ohne explizite Synchronisationsmechanismen wie Mutexes zu benötigen.

In C und verwandten Sprachen kannst du mit dem Schlüsselwort **`__thread`** eine thread-lokale Variable deklarieren. So funktioniert es in deinem Beispiel:

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

Dieser Codeausschnitt definiert `tlv_var` als thread-lokale Variable. Jeder Thread, der diesen Code ausführt, verfügt über eine eigene `tlv_var`. Änderungen, die ein Thread an `tlv_var` vornimmt, wirken sich nicht auf `tlv_var` in einem anderen Thread aus.

In der Mach-O-Binärdatei sind die Daten zu thread-lokalen Variablen in bestimmten Abschnitten organisiert:

- **`__DATA.__thread_vars`**: Dieser Abschnitt enthält Metadaten zu den thread-lokalen Variablen, etwa ihre Typen und ihren Initialisierungsstatus.
- **`__DATA.__thread_bss`**: Dieser Abschnitt wird für thread-lokale Variablen verwendet, die nicht explizit initialisiert wurden. Er ist Teil des Speichers, der für nullinitialisierte Daten reserviert ist.

Mach-O bietet außerdem eine spezielle API namens **`tlv_atexit`** , um thread-lokale Variablen beim Beenden eines Threads zu verwalten. Mit dieser API kannst du **Destruktoren registrieren** – spezielle Funktionen, die thread-lokale Daten bereinigen, wenn ein Thread beendet wird.

### <span class="translation-source-anchor" id="threading-priorities"></span>Threading-Prioritäten

Um Thread-Prioritäten zu verstehen, muss man sich ansehen, wie das Betriebssystem entscheidet, welche Threads wann ausgeführt werden. Diese Entscheidung wird durch die jedem Thread zugewiesene Prioritätsstufe beeinflusst. In macOS und Unix-ähnlichen Systemen wird dies mithilfe von Konzepten wie `nice`, `renice` und Quality-of-Service-Klassen (QoS) umgesetzt.

#### <span class="translation-source-anchor" id="nice-and-renice"></span>Nice und Renice

1. **Gut:**
   - Der `nice`-Wert eines Prozesses ist eine Zahl, die seine Priorität beeinflusst. Jeder Prozess hat einen Nice-Wert zwischen -20 (höchste Priorität) und 19 (niedrigste Priorität). Der Standardwert bei der Erstellung eines Prozesses ist üblicherweise 0.
   - Ein niedrigerer Nice-Wert (näher an -20) macht einen Prozess „eigennütziger“ und verschafft ihm im Vergleich zu anderen Prozessen mit höheren Nice-Werten mehr CPU-Zeit.
2. **Priorität ändern:**
   - `renice` ist ein Befehl, mit dem sich der Nice-Wert eines bereits laufenden Prozesses ändern lässt. Damit kann die Priorität von Prozessen dynamisch angepasst und ihre CPU-Zuteilung anhand neuer Nice-Werte erhöht oder verringert werden.
   - Wenn ein Prozess beispielsweise vorübergehend mehr CPU-Ressourcen benötigt, kann man seinen Nice-Wert mit `renice` senken.

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>Quality-of-Service-Klassen (QoS)

QoS-Klassen sind ein modernerer Ansatz zur Verwaltung von Thread-Prioritäten, insbesondere in Systemen wie macOS, die **Grand Central Dispatch (GCD)** unterstützen. Mit QoS-Klassen können Entwickler Arbeit je nach Bedeutung oder Dringlichkeit in verschiedene Stufen **einteilen** . macOS verwaltet die Thread-Priorisierung automatisch anhand dieser QoS-Klassen:

1. **Interaktiv für den Benutzer:**
   - Diese Klasse gilt für Aufgaben, die gerade mit dem Benutzer interagieren oder sofortige Ergebnisse erfordern, um eine gute Benutzererfahrung zu gewährleisten. Diese Aufgaben erhalten die höchste Priorität, damit die Benutzeroberfläche reaktionsfähig bleibt (z. B. Animationen oder Ereignisverarbeitung).
2. **Vom Benutzer initiiert:**
   - Aufgaben, die der Benutzer startet und bei denen er sofortige Ergebnisse erwartet, etwa das Öffnen eines Dokuments oder ein Klick auf eine Schaltfläche, der Berechnungen erfordert. Sie haben eine hohe Priorität, liegen aber unter den interaktiven Aufgaben.
3. **Dienstprogramme:**
   - Diese Aufgaben laufen über längere Zeit und zeigen typischerweise eine Fortschrittsanzeige (z. B. beim Herunterladen von Dateien oder Importieren von Daten). Sie haben eine niedrigere Priorität als vom Benutzer initiierte Aufgaben und müssen nicht sofort abgeschlossen werden.
4. **Hintergrund:**
   - Diese Klasse gilt für Aufgaben, die im Hintergrund ausgeführt werden und für den Benutzer nicht sichtbar sind. Dazu gehören etwa Indizierung, Synchronisierung oder Sicherungen. Sie haben die niedrigste Priorität und wirken sich nur minimal auf die Systemleistung aus.

Bei der Verwendung von QoS-Klassen müssen Entwickler keine genauen Prioritätswerte verwalten, sondern können sich auf die Art der Aufgabe konzentrieren. Das System optimiert die CPU-Ressourcen entsprechend.

Darüber hinaus gibt es verschiedene **Thread-Scheduling-Richtlinien** , mit denen sich eine Reihe von Scheduling-Parametern festlegen lässt, die der Scheduler berücksichtigt. Dies ist mit `thread_policy_[set/get]` möglich. Das kann bei Angriffen mit Race Conditions nützlich sein.

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>Missbrauch von Prozessen unter macOS

macOS bietet zahlreiche Mechanismen, mit denen **Prozesse interagieren, kommunizieren und Daten gemeinsam nutzen können**. Obwohl diese Mechanismen für den normalen Systembetrieb unverzichtbar sind, können Angreifer sie für Injection, Codeausführung oder Datenzugriff missbrauchen.

### <span class="translation-source-anchor" id="library-injection"></span>Bibliotheksinjektion

Bei der Bibliotheksinjektion **zwingt ein Angreifer einen Prozess, eine schädliche Bibliothek zu laden**. Nach der Injektion wird die Bibliothek im Kontext des Zielprozesses ausgeführt und verschafft dem Angreifer dieselben Berechtigungen und Zugriffsrechte wie dem Prozess.


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>Reflective Mach-O-Laden

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>Funktions-Hooking

Beim Funktions-Hooking werden **Funktionsaufrufe abgefangen** oder Nachrichten innerhalb eines Softwarecodes abgefangen. Durch das Hooking von Funktionen kann ein Angreifer **das Verhalten** eines Prozesses ändern, vertrauliche Daten beobachten oder sogar den Ausführungsablauf kontrollieren.


{{#ref}}
macos-function-hooking.md
{{#endref}}

### ARM64/ARM64e-Call-Stack-Spoofing

Diese Seite behandelt ARM64-Unwind-Metadaten, arm64e-PAC-Beschränkungen und synthetische Aufrufketten.

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>Interprozesskommunikation

Interprozesskommunikation (IPC) bezeichnet verschiedene Methoden, mit denen getrennte Prozesse **Daten gemeinsam nutzen und austauschen**. IPC ist zwar für viele legitime Anwendungen grundlegend, kann aber auch missbraucht werden, um die Prozessisolierung zu umgehen, vertrauliche Informationen preiszugeben oder nicht autorisierte Aktionen auszuführen.


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Injektion in Electron-Anwendungen

Electron-Anwendungen, die mit bestimmten Umgebungsvariablen ausgeführt werden, können für Prozessinjektionen anfällig sein:


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Chromium-Injektion

Mit den Flags `--load-extension` und `--use-fake-ui-for-media-stream` lässt sich ein **Man-in-the-Browser-Angriff** ausführen, mit dem Tastatureingaben, Datenverkehr und Cookies gestohlen sowie Skripte in Seiten eingeschleust werden können …:


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### Dirty NIB

NIB-Dateien **definieren Elemente der Benutzeroberfläche (UI)** und deren Interaktionen innerhalb einer Anwendung. Sie können jedoch **beliebige Befehle ausführen** , und **Gatekeeper verhindert nicht** , dass eine bereits ausgeführte Anwendung erneut ausgeführt wird, wenn eine **NIB-Datei geändert wurde**. Daher könnten sie dazu verwendet werden, beliebige Programme beliebige Befehle ausführen zu lassen:


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Injektion in Java-Anwendungen

JVM-Optionen lassen sich über **`_JAVA_OPTIONS`**, **`JAVA_TOOL_OPTIONS`** oder **`JDK_JAVA_OPTIONS`** injizieren, um vor dem Start der Anwendung einen Java- oder nativen Agenten zu laden.


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Node.js-Injektion

**`NODE_OPTIONS`** lädt JavaScript eines Angreifers vorab über `--require` (Datei) oder `--import data:text/javascript,…` (dateilos, Node ≥ 20.6); **`NODE_REPL_EXTERNAL_MODULE`** lädt ein Modul in eine interaktive REPL, und **`ELECTRON_RUN_AS_NODE`** aktiviert all dies in Electron-Binärdateien erneut.

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>.Net-Anwendungsinjektion

Code lässt sich über **`DOTNET_STARTUP_HOOKS`** vor `Main` in .NET-Anwendungen injizieren oder durch den Missbrauch der .NET-Debugging-Funktionalität, sofern deren Voraussetzungen erfüllt sind.


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### Shell-Injection

Nicht-interaktive Bash liest **`BASH_ENV`**; interaktive POSIX-Shells lesen **`ENV`**; zsh liest **`$ZDOTDIR/.zshenv`**; und fish liest Konfigurationsdateien aus **`XDG_CONFIG_HOME`** oder **`XDG_DATA_DIRS`**. Jede davon kann vor dem vorgesehenen Befehl eine kontrollierte Startdatei ausführen. Bash führt außerdem eine Befehlsersetzung in **`PS4`** aus, sobald xtrace aktiviert ist (z. B. durch geerbtes **`SHELLOPTS=xtrace`**):

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

Wenn ein privilegierter Dienst einen Dateisystem-Ereignispfad in einen Shell-Befehl einfügt, siehe [Dateisystempfade, die an eine Root-Shell übergeben werden](../macos-privilege-escalation.md#filesystem-paths-passed-to-a-root-shell). Dies ist von der Injection in Shell-Startdateien zu unterscheiden.

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>Befehls-Smuggling über die Shell-Standardeingabe

Wird `/bin/zsh -s` gestartet, liest die Shell ein Programm von der Standardeingabe. Wenn ein Downloader daher ein nicht vertrauenswürdiges strukturiertes Dokument ungeprüft in die Standardeingabe des Kindprozesses kopiert, wird das gesamte Dokument zu Shell-Quellcode. Bei einem beobachteten Loader wurde eine öffentliche iCalendar-Datei zeilenweise über eine anonyme Pipe zugeführt. Kalendermetadaten schlugen als Befehle fehl, doch zsh fuhr fort, bis es ausführbare Zeilen erreichte, die nach `DESCRIPTION:` eingefügt waren. Diese Zeilen luden das nächste Anwendungspaket herunter und starteten es. Der erwartete Inhaltstyp und das vertrauenswürdige Hosting des Trägers machten dies nicht sicher; die gefährliche Grenze war die Übergabe seiner Bytes an einen Interpreter.<sup>[[5]](#references)</sup>

Verwandte Schritte werden unter [Mach-O-Overlays](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md), [Gatekeeper und Quarantäne](../macos-security-protections/macos-gatekeeper.md) sowie [macOS-Autostart-Orten](../../macos-auto-start-locations.md) behandelt.

### PHP-Injection

Mit **`PHPRC`** oder **`PHP_INI_SCAN_DIR`** lässt sich eine kontrollierte PHP-Konfiguration laden, deren **`auto_prepend_file`** vor dem Ziels script ausgeführt wird.

[PHP-Konfiguration und Startup-Injection über `auto_prepend_file`](macos-interpreter-startup-file-injection.md#php-startup-configuration).

### Lua-Injection

Der eigenständige Lua-Interpreter führt Code oder eine `@file`-Angabe aus **`LUA_INIT`** (oder der versionsspezifischen Variante) aus, bevor er das Ziels script verarbeitet.

[Lua-Startup-Injection über `LUA_INIT` (Datei und Inline-Code)](macos-interpreter-startup-file-injection.md#lua-startup-code).

### R-Injection

**`R_PROFILE_USER`** und **`R_PROFILE`** leiten auf Startprofile mit R-Code um. Mit **`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** und einem R-Bibliothekspfad kann stattdessen ein installiertes Paket automatisch geladen werden.

[R-Startprofile und Paketladen](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### Julia-Injection

**`JULIA_DEPOT_PATH`** leitet das Depot um, dessen `config/startup.jl` automatisch ausgeführt wird.

[Julia-Injektion über `JULIA_DEPOT_PATH` und `startup.jl`](macos-interpreter-startup-file-injection.md#julia-startup-depot).

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>Erlang- und Elixir-Injektion

**`ERL_AFLAGS`**, **`ERL_FLAGS`** oder **`ERL_ZFLAGS`** können einen Erlang-VM-Ausdruck mit **`-eval`** einschleusen, ohne eine Payload- datei zu benötigen; Elixir-Workloads starten häufig dieselbe VM.

[Injektion über Erlang-/Elixir-VM-Flags](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>GNU-Octave-Injektion

**`OCTAVE_SITE_INITFILE`** und **`OCTAVE_VERSION_INITFILE`** leiten die Octave-Startskripte um.

[Injektion über GNU-Octave-Startdateien](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files).

### <span class="translation-source-anchor" id="powershell-injection"></span>PowerShell-Injektion

`pwsh` ist eine plattformübergreifende .NET-App. Daher ermöglichen mehrere Umgebungsvariablen die Ausführung vor dem Befehl: **`XDG_CONFIG_HOME`** leitet die Profilskripte um, die beim Start ausgeführt werden, **`PSModulePath`** kapert das automatische Laden von Modulen (eine platzierte `.psm1`-Datei wird beim Import ausgeführt und kann integrierte Cmdlets überschreiben), und die .NET-Variablen **`CORECLR_PROFILER`**/**`COR_PROFILER`** sowie **`DOTNET_STARTUP_HOOKS`** laden Angreifercode in den Prozess, bevor `Main` ausgeführt wird.

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Perl-Injektion

Prüfe verschiedene Möglichkeiten, ein Perl-Skript beliebigen Code ausführen zu lassen:


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Ruby-Injektion

Es ist auch möglich, Ruby-Umgebungsvariablen (**`RUBYOPT`**, **`RUBYLIB`**) auszunutzen, um beliebige Skripte beliebigen Code ausführen zu lassen:


[Ruby-Ladeoptionen `RUBYOPT`/`RUBYLIB`](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Python-Injektion

Die Standardbibliotheks-Kette **`PYTHONWARNINGS`** und **`BROWSER`** kann während der Verarbeitung von Warnungsfiltern einen Befehl ausführen. Eine dateibasierte Alternative platziert `sitecustomize.py` in **`PYTHONPATH`** , sodass die normale Initialisierung von `site` die Datei vor dem Zielskript importiert. **`PYTHONBREAKPOINT`** führt eine ausgewählte aufrufbare Funktion/ein Modul aus, wenn der Code `breakpoint()` erreicht.

Unter CPython 3.13+ kann **`PYTHONINSPECT`** außerdem eine **`PYTHONSTARTUP`** -Datei nach einem Skript ausführen, wenn PyREPL auf einem Terminal startet.<sup>[[6]](#references)</sup>

Beachte, dass mit **`pyinstaller`** kompilierte ausführbare Dateien diese Umgebungsvariablen nicht verwenden, selbst wenn sie mit einem eingebetteten Python ausgeführt werden.

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Vim-/Neovim-Injektion

**`VIMINIT`** (und sein `EXINIT`-Fallback) werden bei einem normalen Start als Ex-Befehle ausgeführt. Daher ermöglichen `:!cmd` / `:call system(...)` die Ausführung von Code, wenn ein Opfer Vim/Neovim mit einer kontrollierten Umgebung öffnet:

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

Außerdem installiert Homebrew Python häufig unter `/opt/homebrew`, wo Mitglieder der lokalen Gruppe `admin` den Starter möglicherweise ersetzen können. Das ist eine Manipulation über eine beschreibbare Binärdatei und keine Injection über Umgebungsvariablen; überprüfe Eigentümer und ACLs, bevor du dies als ausnutzbar einstufst.


## <span class="translation-source-anchor" id="detection"></span>Erkennung

### <span class="translation-source-anchor" id="shield"></span>Schutz

[**Shield**](https://github.com/theevilbit/Shield) ist eine Open-Source-Anwendung auf Basis von **EndpointSecurity**, die Prozessinjection erkennt und blockiert. Sie ist eine gute Referenz dafür, welche Signale über Endpoint Security beobachtbar sind, da sie bei Folgendem Alarm schlägt:<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- **Umgebungsvariablen zur Injection** beim Prozessstart: `DYLD_INSERT_LIBRARIES`, `CFNETWORK_LIBRARY_PATH`, `RAWCAMERA_BUNDLE_PATH` und `ELECTRON_RUN_AS_NODE`.
- **Aufrufe von `task_for_pid`** — ein Prozess fordert den Task-Port eines anderen Prozesses an, was Voraussetzung dafür ist, Code in diesen einzuschleusen.
- **Electron-Debugging-Argumente** — `--inspect`, `--inspect-brk` und `--remote-debugging-port`, mit denen eine Electron-App im Debug-Modus gestartet wird und jeder eine Verbindung herstellen und darin Code ausführen kann.<sup>[[3]](#references)</sup>
- **Erstellen von Symlinks/Hardlinks über Berechtigungsstufen hinweg** — die klassische Methode: „Als normaler Benutzer einen Link anlegen und auf einen privilegierten Speicherort verweisen lassen“. Beachte, dass **Symlinks zwar erkannt, aber nicht blockiert werden können**: EndpointSecurity stellt das Linkziel vor dem Erstellen nicht bereit.

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>Aufrufe durch andere Prozesse

In [**diesem Blogbeitrag**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html) erfährst du, wie sich die Funktion **`task_name_for_pid`** verwenden lässt, um Informationen über andere **Prozesse zu erhalten, die Code in einen Prozess einschleusen** , und anschließend Informationen über diesen anderen Prozess abzurufen.<sup>[[4]](#references)</sup>

Beachte, dass du zum Aufrufen dieser Funktion dieselbe **UID** wie der Prozess oder **Root** haben musst (und sie liefert Informationen über den Prozess, bietet aber keine Möglichkeit, Code einzuschleusen).

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Shield — Open Source zur Erkennung von Prozessinjection unter macOS (GitHub)](https://github.com/theevilbit/Shield)
- [2] [Apple Developer — EndpointSecurity-Framework](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew – Warum Electron-Apps deine Geheimnisse nicht vertraulich speichern können: die Option --inspect](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight – Erkennung von Task-Manipulationen](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist – Eine neue Version des MacSync-MacOS-Infostealers hat es auf Krypto-Enthusiasten und Entwickler abgesehen](https://securelist.com/macsync-new-version/121383/)
- [6] [Python-Befehlszeile und Umgebung — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
