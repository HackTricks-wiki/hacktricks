# <span class="translation-source-anchor" id="windows-process-injection-via-thread-names-and-waiting-threads"></span>Windows-Prozessinjektion über Threadnamen und wartende Threads

{{#include ../banners/hacktricks-training.md}}

Thread Name-Calling (TNC) überträgt Bytes in einen laufenden Prozess, ohne `WriteProcessMemory` zu verwenden; Waiting Thread Hijacking (WTH) führt sie in einem vorhandenen Thread aus, ohne `SetThreadContext` aufzurufen oder einen Remote-Thread zu erstellen.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Dabei handelt es sich um **Prozessinjektionsprimitive, nicht um Schwachstellen zur Rechteausweitung**: der injizierende Prozess benötigt weiterhin Zugriff auf den Zielprozess und den Zielthread. Die Thread-Beschreibungs-APIs erfordern Windows 10, Version 1607 oder höher.<sup>[[1]](#references)[[3]](#references)</sup> Weitere Ansätze für Injektion und Umgehung finden Sie unter [Antivirus-Umgehung (AV-Umgehung)](av-bypass.md).

## <span class="translation-source-anchor" id="thread-name-calling-target-side-payload-copying"></span>Thread Name-Calling: Kopieren der Nutzlast auf der Zielseite

`NtSetInformationThread(ThreadNameInformation)` kopiert einen übergebenen `UNICODE_STRING` in den Threadnamenspeicher. Ein Aufruf von `GetThreadDescription` **im Zielprozess** erstellt anschließend eine Kopie dieses Namens im User-Mode-Heap. Dadurch wird die Übertragung der Nutzlast vom abschließenden Kopiervorgang im Speicher getrennt: Der injizierende Prozess kann den zurückgegebenen Heap-**Zeiger** auslesen, während ein APC, der `RtlMoveMemory` im Zielprozess ausführt, die Bytes an ihr Ziel kopiert.<sup>[[1]](#references)</sup> Die ursprüngliche Technik unterstützt auch spezielle User-APCs; die WhisperHijack-Implementierung verwendet stattdessen `NtQueueApcThread` auf einem wartenden Thread.<sup>[[1]](#references)[[3]](#references)</sup>

Für jeden Block mit höchstens `0xFFFE` Bytes verwendet der PoC folgende Reihenfolge. Ein dupliziertes Ereignis mit automatischem Zurücksetzen signalisiert den Abschluss erst, nachdem das Ziel den Scratch-Slot befüllt hat; der injizierende Prozess wartet auf dieses Signal, bevor er den Zeiger ausliest. Das Ereignis bestätigt den APC, der den Heap-Zeiger ermittelt, nicht den nachfolgenden Kopier-APC. Der PoC alarmiert denselben Thread, nachdem er den Kopier-APC in die Warteschlange gestellt hat, und verlässt sich auf die APC-Reihenfolge statt auf ein zweites Abschlusssignal.<sup>[[3]](#references)[[4]](#references)</sup>

```text
NtSetInformationThread(ThreadNameInformation, chunk)
APC: RtlFillMemory(scratch, sizeof(void *), 0)
APC: GetThreadDescription(NtCurrentThread(), scratch)
APC: NtSetEvent(duplicated_event)
NtWaitForSingleObject(local_event); NtReadVirtualMemory(scratch, &heap_ptr, 8)
APC: RtlMoveMemory(destination + offset, heap_ptr, chunk_length)
NtAlertThread(thread)
```

Die Scratch-Adresse muss im Zielprozess beschreibbar und dem injizierenden Prozess bekannt sein, ohne dass dieser sie zuvor beschreiben muss. Der ursprüngliche PoC verwendet `PEB.SpareUlongs`.<sup>[[1]](#references)</sup> WhisperHijack bietet außerdem `PEB.PostProcessInitRoutine` an und verwendet standardmäßig `TEB.TlsSlots[63]` (ermittelt mit `NtQueryInformationThread(ThreadBasicInformation)`). Es ist **nicht garantiert, dass der TLS-Slot** in jedem Ziel unbenutzt ist; das Überschreiben eines aktiven Slots kann den Thread beeinträchtigen. Aktivieren Sie genau eine Option in `Main.c`. Die Prüfungen zur Kompilierzeit weisen fehlende oder widersprüchliche PEB/TEB-Auswahlen zurück.<sup>[[4]](#references)</sup>

Ein normaler Aufruf von `RtlInitUnicodeString` würde beim ersten eingebetteten breiten Nullzeichen abbrechen. Um Binärdaten zu übertragen, initialisieren Sie die Länge von `UNICODE_STRING` mithilfe eines gleich großen, nicht-nullwertigen Auffüllpuffers, ersetzen Sie anschließend die Bytes von `Buffer` durch den tatsächlichen Block und übergeben Sie ihn dann an `NtSetInformationThread`. Diese längenbasierte Übertragung unterscheidet sich davon, den Shellcode direkt als nullterminierte Zeichenfolge an `SetThreadDescription` zu übergeben.<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="waiting-thread-hijacking-return-from-a-queue-wait"></span>Waiting Thread Hijacking: Rückkehr aus einem Warteschlangen-Wartezustand

Ermitteln Sie Threads mit `NtQuerySystemInformation(SystemProcessInformation)` und suchen Sie nach `ThreadState == Waiting` mit `WaitReason == WrQueue`. Ein in einem Syscall-Wrapper wie `NtWaitForWorkViaWorkerFactory` blockierter Thread hat eine gespeicherte Rücksprungadresse des Aufrufers bei `[Rsp]`. Wenn dieser Stack-Slot ersetzt wird, leitet das `ret` des Wrappers zu einem Stub um, ohne `Rip` über `SetThreadContext` zu ändern. Der Stub muss Flags und Register sichern, eine Payload, die zurückkehrt, mit **call** aufrufen, den Zustand wiederherstellen und dann über die gespeicherte ursprüngliche Rücksprungadresse springen.<sup>[[2]](#references)[[3]](#references)</sup>

Im x64-PoC enthält der Stub einen 8-Byte-Slot für die gespeicherte Rücksprungadresse bei `+0x00`, Anweisungen bei `+0x08` und die Payload bei `+0x45`. Der Stack-Slot erhält `allocation_base + 0x08`, nicht die Adresse des Datenslots. `WrQueue` allein ist **kein Beweis** für ein Warten in einer Worker Factory: Auch die ursprüngliche Untersuchung nennt `NtRemoveIoCompletion`/`GetQueuedCompletionStatus` als Pfad für das Warten auf eine Warteschlange. Prüfen Sie den tatsächlichen Warte-/Aufruf-Stack und ob `[Rsp]` der vorgesehene Rücksprung-Slot ist, bevor Sie sich auf dieses Layout verlassen.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="combining-tnc-and-wth-without-cross-process-writes"></span>TNC und WTH ohne prozessübergreifende Schreibvorgänge kombinieren

WhisperHijack demonstriert den kombinierten Ablauf an einem vorhandenen nativen x64-Prozess. Der Writer wählt einen infrage kommenden Prozess/Thread aus, während ein Flipper-Kindprozess die für die abschließende Übergabe benötigten Handles erbt. Das Prozess-Handle fordert `PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE` an, **nicht** `PROCESS_VM_WRITE`; das aktuelle PoC öffnet den Thread dennoch mit `THREAD_ALL_ACCESS`. Zugriffsprüfungen und Prozessmitigationen gelten weiterhin.<sup>[[3]](#references)[[4]](#references)</sup>

Das kombinierte PoC verwendet die folgende Abfolge; die Speicher-Kopie-APCs werden im Ziel ausgeführt, nicht über ein Handle mit Schreibrechten für den Remote-Prozess.<sup>[[4]](#references)</sup>

1. Reservieren Sie im Ziel freie Blöcke, die an 64-KB-Grenzen ausgerichtet sind, und weisen Sie anschließend deren 4-KB-Seiten `PAGE_READWRITE` zu. Das PoC sondiert mit `NtQueryVirtualMemory` feste Kandidatenadressen; diese Adressen sind Implementierungsentscheidungen und keine Voraussetzung für TNC oder WTH.
2. Stellen Sie `[0x45-byte WTH stub][returning x64 payload][8-byte stub-entry pointer]` zusammen, wobei der abschließende Zeiger `allocation_base + 0x08` lautet. Übertragen Sie diesen Puffer mit der TNC-Chunk-Schleife.
3. Ermitteln Sie im Flipper mit `NtGetContextThread(CONTEXT_CONTROL)` den `Rsp` des wartenden Threads. Stellen Sie eine im Ziel ausgeführte `RtlMoveMemory`-APC ein, um den ursprünglichen 8-Byte-Wert bei `[Rsp]` in den Datenslot des Stubs zu kopieren.
4. Ändern Sie den bereitgestellten Speicherbereich mit `NtProtectVirtualMemory` in ausführbaren Speicher. Dieses PoC wählt `PAGE_EXECUTE_READWRITE`, weil sich seine polymorphe Payload selbst entschlüsselt; WTH selbst erfordert keine selbstmodifizierende Payload.
5. Stellen Sie eine weitere im Ziel ausgeführte `RtlMoveMemory`-APC ein, um den **vorab bereitgestellten Zeiger auf das Ende** nach `[Rsp]` zu kopieren, und rufen Sie dann `NtAlertThread` auf. Die FIFO-Reihenfolge der APCs speichert die ursprüngliche Rücksprungadresse, bevor sie ersetzt wird; die Rückkehr des Wrappers führt zum Stub, der nach der Rückkehr der Payload den ursprünglichen Aufrufer fortsetzt.

Dass `NtWriteVirtualMemory` fehlt, **bedeutet nicht** , dass keine Schreibvorgänge im Ziel stattfinden: `GetThreadDescription` und `RtlMoveMemory` führen sie im Ziel aus.<sup>[[1]](#references)[[3]](#references)</sup> Auch die Zustellung gewöhnlicher Benutzer-APCs hängt davon ab, ob der ausgewählte Thread seine APC-Warteschlange abarbeitet; Eine Momentaufnahme von `WrQueue` und ein Alert sind keine allgemeine Garantie für eine sofortige Ausführung.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Das Beispiel vermeidet das Erstellen eines Remote-Threads, das Anhalten von Threads und das direkte Ersetzen des Kontexts, bleibt aber durch seine APCs und den Übergang der Speicherschutzrechte beobachtbar.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Check Point Research – Beschimpfungen im Thread](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/)
- [2] [Check Point Research – Übernahme wartender Threads](https://research.checkpoint.com/2025/waiting-thread-hijacking/)
- [3] [Maldev Academy – WhisperHijack-PoC und README](https://github.com/Maldev-Academy/WhisperHijack)
- [4] [Maldev Academy – Implementierung von WhisperHijack Main.c](https://raw.githubusercontent.com/Maldev-Academy/WhisperHijack/main/WhisperHijack/Main.c)
