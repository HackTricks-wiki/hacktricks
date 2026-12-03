# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Windows-Ausnahmebehandlungsfluss und Anti-Debugging

{{#include ../banners/hacktricks-training.md}}

Ein geschütztes Windows-Programm kann eine absichtlich ausgelöste Ausnahme als Verzweigung verwenden: Die fehlerauslösende Anweisung ist nur der Einstiegspunkt zu einem Handler, der die nächste Adresse im Benutzercode auswählt. Dadurch werden Kanten in der linearen Disassemblierung verborgen und der nächste Schritt in die Ausnahmebehandlung verlagert.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>Die Ausnahmebehandlung ist entscheidend

Ein an den Prozess angehängter Debugger erhält eine Ausnahme als **First-Chance** -Ereignis, bevor die Anwendungshandler aufgerufen werden. Gibt er das Ereignis als unbehandelt weiter, durchsucht Windows die Handler des Prozesses. Gibt es keinen Handler für die Ausnahme, kehrt sie als **Last-Chance**-Ereignis zum Debugger zurück. Ein Debugger, der ein Breakpoint- oder Einzelschritt-Ereignis abfängt, kann daher beeinflussen, ob der Handler des Programms ausgeführt wird.<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)` registriert einen prozessweiten VEH am Anfang der Vektorliste. Er wird vor dem stapelbasierten SEH ausgeführt. Eine spätere Registrierung mit höchster Priorität kann jedoch einen anderen Handler davor platzieren. Mit `EXCEPTION_CONTINUE_SEARCH` wird die Ausnahme anderen Handlern überlassen; mit `EXCEPTION_CONTINUE_EXECUTION` wird die Ausführung anhand des gespeicherten `CONTEXT` fortgesetzt, einschließlich etwaiger Registeränderungen des Handlers.<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

Das klassische x86-SEH verwendet an den Stack gebundene Registrierungen, die sich mit `!exchain` untersuchen lassen. Bei nativem x64 werden `RUNTIME_FUNCTION`-Einträge in `.pdata` mit Unwind-Daten in `.xdata` verwendet, nicht diese x86-Kette. Wende den [x86-SEH-Überschreibungsablauf](../binary-exploitation/stack-overflow/windows-seh-overflow.md) nicht auf einen nativen x64-Prozess an.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>Einen Fehler in eine Kontrollflusskante umwandeln

Beispielsweise kann ein Divisor von null absichtlich `EXCEPTION_INT_DIVIDE_BY_ZERO` auslösen, statt einen Fehler darzustellen. Der Handler muss die Ausnahme und die Fehleradresse erkennen und dann `ContextRecord->Rip` (oder auf x86 `Eip`) auf eine gültige Fortsetzungsadresse setzen, bevor er `EXCEPTION_CONTINUE_EXECUTION` zurückgibt.<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

Der Handler-Kern unten setzt voraus, dass `fault_site` und `continuation` bekannte Adressen im selben Kontrollflusskontext sind. Eine reale Implementierung muss den erwarteten Stack und die Register erhalten und darf nicht an derselben fehlerauslösenden Anweisung fortfahren, da sonst der Fehler erneut auftritt.<sup>[[7]](#references)</sup>

```c
if (e->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO &&
    e->ExceptionRecord->ExceptionAddress == fault_site) {
#ifdef _M_X64
    e->ContextRecord->Rip = (DWORD64)continuation;
#else
    e->ContextRecord->Eip = (DWORD)continuation;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
return EXCEPTION_CONTINUE_SEARCH;
```

Derselbe Mechanismus kann einen absichtlich ausgelösten `INT3`/`__debugbreak()` (`EXCEPTION_BREAKPOINT`) abfangen und die Ausführung umleiten. Erhöhe `Rip` **nicht** blind, um „den Breakpoint zu überspringen“: Die gespeicherte Adresse und die erforderliche Anpassung hängen von der Falle, der Anweisungscodierung und dem Verhalten des Debuggers ab. Vergleiche `ExceptionRecord->ExceptionAddress` mit dem gespeicherten Instruction Pointer und disassembliere die Bytes, bevor du die Fortsetzungsadresse auswählst.<sup>[[8]](#references)</sup> Der [Vectored-Overloading-Loader](../binary-exploitation/windows-vectored-overloading.md) ist ein separates Beispiel für Hardware-Breakpoints, bei dem der Rückgabestatus eines Loader-Systemaufrufs geändert wird.

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>Seitengestützte Materialisierung bei Fehlern

Ein VEH kann einen Seitenfehler in einen **Lazy Loader** verwandeln, nicht nur in einen Sprung. Reserviere einen privaten Image-Bereich mit nicht festgeschriebenen Seiten oder – sofern unterstützt – mit gemappten Schutzseiten. Erstelle vor dem Ausführen des Images einen Index der Relokationsstellen und IAT-Thunks nach Zielseite. Bei einem Fehler innerhalb dieses Bereichs schreibt der Handler die betroffene Seite fest oder macht sie beschreibbar, kopiert die Abschnittsbytes, wendet die Relokationen und Importe dieser Seite an, setzt ihren endgültigen Schutz und gibt `EXCEPTION_CONTINUE_EXECUTION` zurück. Die ursprüngliche Anweisung wird erneut ausgeführt; **verschieben Sie** `Rip` nicht weiter wie bei einem Handler, der den Fehler überspringt. Seiten, auf die nie zugegriffen wird, müssen die Nutzdaten nicht im Speicher enthalten.<sup>[[11]](#references)</sup>

Bei einer Zugriffsverletzung kennzeichnet `ExceptionRecord->ExceptionAddress` die **Anweisung** , bei deren Ausführung der Fehler auftrat, während `ExceptionInformation[1]` die Adresse des Zugriffs angibt.<sup>[[10]](#references)</sup> Prüfen Sie den Ausnahmecode, die Parameteranzahl und den Bereich der Zugriffsadresse, bevor Sie eine Seite materialisieren; andernfalls kann ein nicht zusammenhängender Fehler fälschlich als Ladeanforderung interpretiert werden.<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD` löst beim ersten Zugriff `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`) aus, und Windows löscht das Guard-Bit automatisch, sodass das erneute Setzen ein separater Schritt und kein durchgehender Hook ist.<sup>[[12]](#references)</sup> Sorgen Sie dafür, dass der VEH und alle benötigten Metadaten während der Ausnahmebehandlung zugänglich sind.<sup>[[11]](#references)</sup> Unter x64 müssen Unwind-Daten möglicherweise bereits vor dem ersten Fehler verfügbar sein; der zitierte Loader materialisiert Seiten vor dem Aufruf von `DllMain`, um Initialisierungsrennen zu vermeiden.<sup>[[11]](#references)</sup> Leeren Sie den Instruktionscache nach dem Schreiben des Codes und bevor Sie ihn ausführen.<sup>[[13]](#references)</sup>

Um diesen Ablauf beim Reverse Engineering nachzuvollziehen, setzen Sie Haltepunkte bei Guard-Page- und Zugriffsverletzungen erster Chance und untersuchen Sie den Ausnahmedatensatz, leiten Sie das Ereignis dann mit `gn` an den Handler der Anwendung weiter.<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup> Verwenden Sie `!vprot` für die Zugriffsadresse, um den aktuellen Seitenschutz zu untersuchen.<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

Nachdem der Handler die Seite materialisiert hat, geben Sie ihre Bytes aus und vergleichen Sie sie mit dem Dateiabbild.<sup>[[11]](#references)</sup> Ein nach dem Fehler ausgeführtes `!vprot` kann nicht beweisen, dass die Seite zuvor mit Guard-Schutz versehen war, da dieser nur einmal gilt.<sup>[[11]](#references)[[12]](#references)</sup> Grenzen Sie die Ausnahmefilter oder Handler-Haltepunkte ein, sobald der relevante Abbildbereich bekannt ist, um nicht zusammenhängende Fehler zu vermeiden.<sup>[[16]](#references)</sup> Siehe [WinDbg-Ausnahmeautomatisierung](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception) zum Einrichten der Filter.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>Trap Flag als debuggerabhängige Sperre

Bit `0x100` in `EFLAGS`/`RFLAGS` ist das Trap Flag (TF). Wenn es gesetzt ist, löst die nächste Anweisungsgrenze `STATUS_SINGLE_STEP` (`0x80000004`) aus. Ein VEH- oder SEH-Zweig kann unterscheiden, ob ein Single-Step-Ereignis an die Anwendung weitergeleitet oder vom Debugger abgefangen wurde. Dies ist jedoch eine **Heuristik, die von der Ausnahmerichtlinie des Debuggers abhängt**, und kein zuverlässiger Beweis dafür, dass ein Debugger vorhanden ist.<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

Wenn der Handler nur einen Schritt ausführen soll, löschen Sie `0x100` im fortgesetzten Kontext in `EFlags`. Unterscheiden Sie außerdem TF-gesteuerte Einzelschritte von Hardware-Breakpoint-Ereignissen, indem Sie die auslösende Adresse und den Debugstatus prüfen; beide können als `EXCEPTION_SINGLE_STEP` auftreten.<sup>[[8]](#references)[[9]](#references)</sup> Informationen zu den Einstellungen für erste und zweite Chance von WinDbg mit `sxe`, `sxd` und `sxi` finden Sie unter [WinDbg-Ausnahmeautomatisierung](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception).

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Check Point Research – Anti-Debug: Ausnahmen](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn – Behandlung von Debugger-Ausnahmen](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Microsoft Learn – AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn – Vektorisierte Ausnahmebehandlung](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn – x64-Ausnahmebehandlung](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Microsoft Learn – !exchain](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn – Verwenden eines vektorisierten Ausnahmehandlers](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research – Anti-Debugging: Assembleranweisungen](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn – x86-Architektur](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Microsoft Learn – EXCEPTION_RECORD](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon – Fehlergesteuertes Laden von Images](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn – Erstellen von Schutzseiten](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Microsoft Learn – VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn – .exr (Ausnahmedatensatz anzeigen)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Microsoft Learn – !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn – sx-Ausnahmefilter](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn – gn (Mit nicht behandelter Ausnahme fortfahren)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
