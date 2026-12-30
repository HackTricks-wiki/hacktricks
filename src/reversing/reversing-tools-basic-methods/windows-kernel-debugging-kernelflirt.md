# <span class="translation-source-anchor" id="windows-kernel-debugging-with-kernelflirt"></span>Windows-Kernel-Debugging mit KernelFlirt

{{#include ../../banners/hacktricks-training.md}}

KernelFlirt ist ein Windows-x64-Debugger für kontrollierte Reverse-Engineering-Labs. Eine WPF-Oberfläche auf dem Host oder `KfConsole.exe` sendet Befehle an `KfRelay.exe` in einer testsignierten Windows-VM. Das Relay wandelt sie in `DeviceIoControl`-Anforderungen für `KernelFlirt.sys` um. Dieser Treiber stellt Funktionen für Speicher, Register, Breakpoints, Ausführungssteuerung und Kernelmodule bereit. Der Treiber verändert außerdem den Kernel-Debugging-Pfad mithilfe eines Inline-Hooks für `KdpStub`/`KdTrap`. Verwenden Sie ihn daher nur in einer entbehrlichen VM.<sup>[[1]](#references)</sup>

```text
Host UI / KfConsole
        |
        | TCP 31337 (CMD + debug-event channels)
        v
KfRelay.exe -- DeviceIoControl/IOCTL --> KernelFlirt.sys
        ^
        |
KfLoader.exe -- SCM load/unload/status
```

Das Relay ist eine privilegierte Debugging-Grenze und kein gewöhnlicher Remotedienst. Belassen Sie TCP `31337` in einem isolierten Host-only-Netzwerk und machen Sie den testsignierten Treiber oder das Relay niemals in einem nicht vertrauenswürdigen Netzwerk zugänglich.<sup>[[1]](#references)</sup>

Wählen Sie im [Index zur Windows-Kernel-Forschung](../../binary-exploitation/windows-kernel-exploitation/README.md) eine Aufgabe zur Treiberforschung aus. Verwandte Techniken zur Windows-Exploitation:

{{#ref}}
../../binary-exploitation/windows-exploiting-basic-guide-oscp-lvl.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="lab-setup-and-first-stop"></span>Lab einrichten und erster Halt

Für den Build werden Windows 10/11 x64, Visual Studio 2022 mit C++, WDK 10.0.26100.0 oder höher und .NET 9 benötigt. Laden Sie den Treiber und das Relay in der VM und stellen Sie dann vom Host aus eine Verbindung her. Über die Benutzeroberfläche kann eine EXE- oder SYS-Datei auf dem Remotecomputer geöffnet werden; in der Ansicht **Kernelmodule** lassen sich Breakpoints in bereits geladene Treiber setzen.<sup>[[1]](#references)</sup>

```bat
:: VM
KfLoader.exe load
KfLoader.exe status
KfRelay.exe

:: Host
KernelFlirt.exe
:: Connect -> <VM-IP>
```

Verwenden Sie nach Abschluss des Labs `KfLoader.exe unload`. Die Konsole unterstützt eine nicht verbundene REPL, den direkten Zugriff auf ein lokales Gerät und den Relay-Zugriff. Nur im Relay-Modus wird der unten beschriebene deterministische `open`-Workflow unterstützt.<sup>[[2]](#references)</sup>

```bat
KfConsole.exe
KfConsole.exe local
KfConsole.exe 10.100.102.6
KfConsole.exe 10.100.102.6:31337
```

Ein minimaler Konsolen-Workflow sieht so aus:<sup>[[2]](#references)</sup>

```text
connect 10.100.102.6:31337
open C:\Temp\target.exe
bp ntdll!NtCreateFile if rcx != 0
g
u rip 8
dq rsp 8
r
detach
```

Adressen sind Ausdrücke. Zahlen ohne Präfix sind hexadezimal. Ausdrücke können Register, arithmetische Operationen, Dereferenzierungen wie `[rsp]` und Symbole wie `ntdll!NtCreateFile` enthalten. Symbol-Breakpoints sollten erst nach `open` oder `attach` gesetzt werden, wenn die Module ermittelt und ihre PDBs geladen wurden.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="deterministic-entry-point-trapping-with-eb-fe"></span>Deterministisches Abfangen am Einstiegspunkt mit `EB FE`

Beim Relay-seitigen Aufruf von `open` wird das Ziel angehalten erstellt, die ursprünglichen Bytes am Einstiegspunkt werden gespeichert und `EB FE` wird geschrieben. Anschließend wird der Einstiegsthread fortgesetzt und so lange geprüft, bis sein Instruktionszeiger diese Adresse erreicht. `EB FE` ist ein zwei Byte langer relativer Sprung zurück zu sich selbst, sodass die Ausführung abgefangen wird, ohne auf die Zustellung einer Debug-Ausnahme im Benutzermodus angewiesen zu sein. Anschließend stellt das Relay die ursprünglichen Bytes wieder her und lässt das Ziel am Einstiegspunkt angehalten.<sup>[[2]](#references)</sup>

Dieses Muster ist auch nützlich, wenn ein früher Loader-Pfad beobachtet werden muss, bevor die normale Debugger-Einrichtung abgeschlossen ist.<sup>[[2]](#references)</sup>

1. Erstellen Sie den Prozess angehalten und ermitteln Sie nach dem Abbilden des Images dessen tatsächlichen Einstiegspunkt.
2. Speichern Sie die ursprünglichen Bytes am Einstiegspunkt und ersetzen Sie sie durch die zweibyte Selbstschleife.
3. Setzen Sie den Einstiegsthread fort und prüfen Sie seinen Instruktionszeiger so lange, bis er die gepatchte Adresse erreicht.
4. Halten Sie das Ziel an und stellen Sie die exakt ursprünglichen Bytes wieder her, bevor Sie mit der Analyse fortfahren.

Diese Technik greift bewusst stark in den Prozess ein. Wird der Debugger oder das Relay vor der Wiederherstellung beendet, kann das Ziel in einer Endlosschleife hängen bleiben. Der lokale Modus von KernelFlirt unterstützt kein Relay-seitiges Patchen des Einstiegspunkts. Starten Sie den Prozess manuell und verwenden Sie stattdessen `attach <pid>`.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="choose-the-breakpoint-primitive"></span>Breakpoint-Mechanismus auswählen

KernelFlirt stellt mehrere Breakpoint-Mechanismen mit unterschiedlichen Nebenwirkungen bereit. Mit den folgenden Befehlen kann ein Analyst zwischen den Mechanismen wechseln, wenn gepackter Code sich selbst umschreibt, ausführbare Seiten schreibgeschützt sind oder Software-Breakpoint-Bytes auf Integrität geprüft werden.<sup>[[1]](#references)[[2]](#references)</sup>

| Primitiv | Befehl | Mechanismus und Verwendung |
| --- | --- | --- |
| Software | `bp <expr>` | Durch MDL abgesichertes `INT3`; kann RX-`.text`-Seiten instrumentieren |
| Bedingte Software | `bp <expr> if <condition>` | Wird bei jedem Treffer ausgewertet und setzt die Ausführung bei „false“ unbemerkt fort |
| Hardwareausführung | `ba e1 <expr>` | Verwendet eines der Register DR0–DR3, ohne Codebytes zu ändern |
| Hardwaredaten | `ba w4 <expr>` / `ba r8 <expr>` | Überwacht Schreib- oder Lese-/Schreibzugriffe auf 1, 2, 4 oder 8 Bytes |
| Guard-Seite | `bm <expr> [size]` | Verwendet `PAGE_GUARD` für einen Haltepunkt auf einem Speicherbereich |
| Temporär | `g <expr>`, `p` oder `o` | Hilfshaltepunkt für „Run to Address“, „Step Over“ und „Step Out“ |

Verwende `bl`, um Software-, Hardware-, Speicher- und temporäre Einträge zu unterscheiden, und `bc <address|handle|all>`, um sie zu entfernen. Hardware-Slots sind knapp und gelten über den Zustand der Debug-Register, während Guard-Seiten einen größeren Bereich abdecken, aber auch bei nicht zusammenhängenden Zugriffen auf dieselbe Seite ausgelöst werden.

## <span class="translation-source-anchor" id="native-x64-versus-wow64-stepping"></span>Einzelschritt bei nativem x64 und WoW64

Beim nativen x64-Einzelschritt wird das Trap-Flag des Prozessors über `IOCTL_KF_SINGLE_STEP` gesetzt. „Step Over“ dekodiert die aktuelle Anweisung und setzt temporäre Haltepunkte an ihren möglichen Folgeadressen. „Step Out“ liest die Rücksprungadresse von der Spitze des aktuellen Stacks. Am Prolog einer Funktion kann diese Stack-Annahme falsch sein; bevorzuge daher einen bekannten internen Haltepunkt.<sup>[[2]](#references)</sup>

Der Hook `KdTrap` fängt 32-Bit-Ausnahmen nicht auf dieselbe Weise ab. Bei WoW64-Zielen dekodiert der Debugger die Anweisung mit Iced, schreibt `EB FE` an die berechnete nächste `EIP`-Adresse und fragt die Befehlszeiger der Threads wiederholt ab. Folglich ist `g <address>` für WoW64 nicht verfügbar, und ein einfaches `g` blockiert die Konsole, bis ein Haltepunkt erreicht wird. Setzen Sie zuerst einen erreichbaren Haltepunkt und vermeiden Sie einen unbegrenzten Lauf, da `Ctrl+C` die Konsole beendet, anstatt die Abfrage abzubrechen.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="memory-register-and-symbol-assisted-analysis"></span>Analyse mit Speicher-, Register- und Symbolunterstützung

Die Konsole kann einen symbolischen Stopp mit einer Speicherprüfung und einem kontrollierten Patch kombinieren. Suchaufrufe unterstützen Byte-Platzhalter, ASCII oder UTF-16 und sind auf 4 MB sowie höchstens 256 gemeldete Treffer begrenzt. Die Zuweisungs- und Schutzbefehle entsprechen den Allocate-, Free- und Protect-IOCTLs des Treibers.<sup>[[2]](#references)</sup>

```text
s 7ff700000000 100000 48 8b ?? c3
s 7ff700000000 100000 "MZ"
d rip 40
r rax
r rip=module!Function+5
e rip 90 90
.alloc 1000 rwx
.protect <addr> 1000 rx
.free <addr>
```

Beim Laden von PDB-Dateien wird das PE-Debugverzeichnis jedes Remote-Moduls ausgelesen, dessen RSDS-Kennung extrahiert, die passende PDB-Datei über DbgHelp/SymSrv gefunden und überprüft, ob sie als PDB geladen wurde. Legen Sie private PDB-Dateien neben dem Ziel auf dem Relay-Rechner ab oder fügen Sie ihr Verzeichnis auf dem Host zu `_NT_SYMBOL_PATH` hinzu.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="kernel-backed-anti-debug-state-changes"></span>Kernelgestützte Änderungen am Anti-Debug-Status

Der Kernelzugriff ermöglicht dem Debugger, Indikatoren zu entfernen, die ein Debugger im Benutzermodus nicht zuverlässig verbergen kann. Nehmen Sie jeweils nur eine Änderung vor, überprüfen Sie die Zielabfrage und setzen Sie den entsprechenden Hook zurück, bevor Sie die Sitzung beenden.<sup>[[2]](#references)</sup>

```text
!peb
ad clr_debug_port
ad clr_thread_hide
ad ntqsi on
ad spoof on
stats
ad spoof off
ad ntqsi off
```

- `clr_debug_port` löscht `EPROCESS.DebugPort`.
- `clr_thread_hide` entfernt `HideFromDebugger` aus den Zielthreads.
- `ntqsi on` täuscht die Klasse `0x23` (`SystemKernelDebuggerInformation`) von `NtQuerySystemInformation` vor.
- `spoof on` sorgt dafür, dass Lesezugriffe im Benutzermodus auf `KUSER_SHARED_DATA.KdDebuggerEnabled` den Wert „false“ sehen, während der für den Trap-Mechanismus erforderliche Kernelstatus erhalten bleibt.
- `stats` überprüft Hook-Zähler und den aufgezeichneten Status von `KiDebugRoutine`, `KdpStub` und `KdTrap`.

Diese Vorgänge ändern den Prozess- und Kernelstatus. Ein Absturz, ein veralteter Inline-Hook, ein falscher Struktur-Offset oder eine nicht abgeschlossene Wiederherstellung des Patches kann die VM destabilisieren. Daher sind Snapshots und eine isolierte Umgebung mit aktiviertem Testmodus zwingend erforderlich.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [KernelFlirt-Repository und Hauptdokumentation](https://github.com/AkaTorich/KernelFlirt)
- [2] [Referenz zur KernelFlirt-Konsole](https://github.com/AkaTorich/KernelFlirt/blob/main/docs/cli.md)

{{#include ../../banners/hacktricks-training.md}}
